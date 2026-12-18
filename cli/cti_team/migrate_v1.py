"""Rebuild a workspace from a v1 lab tree. Copy only: the v1 tree is never changed.

    cti-team migrate-v1 <v1-root> <workspace> [--dry-run]

What goes where:
    samples/<sha256>                   -> samples/<sha256>.zip        (SHA256 of every copy verified, then zipped
                                                                       with password `infected` by `cti-team upgrade`)
    kb/<sha256>/*-trace.md             -> cases/<sha256>/traces/
    kb/<sha256>/summary.md             -> cases/<sha256>/casefile.md
    kb/<sha256>/ (everything else)     -> cases/<sha256>/
    python_sandbox/<sha256>/           -> cases/<sha256>/sandbox/     (out/ loses its execute bits)
    python_sandbox/devlibs/            -> sandbox-env/                (requirements and scripts, no environment)
    devops-utils/stix/requirements.txt -> sandbox-env/stix/
    kb/family-names.md                 -> registry/families.toml     (converted) and registry/family-names.v1.md
    kb/family-backlog.md, templates/data/*.md, DECISIONS.md -> registry/
    reports/                           -> reports/                    (each report.md as writeup.md)
    yaras/                             -> modules/yara/
    extractors/, unpackers/            -> modules/extractors/         (one folder per family, for both)

Never copied: `.env` and `*.env` files, virtual environments, `.git` folders, caches, symbolic links.
The workspace is created first if it does not exist (`cti-team init`); its `secrets/cti-team.env` stays empty for you
to fill. An existing destination file is kept when it has the same size, and reported as a conflict
when it differs: nothing in the workspace is ever overwritten. Safe to run again.

The text inside the copied documents is not rewritten, except the old names of the two renamed
files (`cti-team upgrade` runs at the end): other old paths in them (`kb/`, `python_sandbox/`)
are history. Exit code: 0 clean, 1 a verification failed or a conflict was found.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

from cti_team._lib.layout import CONFIG_NAME, Layout

SHA256_NAME = re.compile(r"^[0-9a-f]{64}$")
SKIPPED_FOLDERS = {".venv", ".git", "__pycache__", ".pytest_cache", "node_modules"}
V1_IDENTITY = "identity--73531319-904e-56d0-98ac-4357501c7452"


class Migration:
    def __init__(self, source: Path, target: Path, dry_run: bool) -> None:
        self.source, self.target, self.dry_run = source, target, dry_run
        self.copied = self.kept = self.bytes = 0
        self.skipped: dict[str, int] = {}
        self.problems: list[str] = []

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    # Copy one file unless the destination exists; True when the destination now holds it.
    def copy_file(self, source: Path, target: Path, mode: int | None = None) -> bool:
        if source.is_symlink():
            self.skip("symbolic link")
            return False
        if source.name == ".env" or source.suffix == ".env":
            self.skip("secrets file (.env)")
            return False
        size = source.stat().st_size
        if target.exists():
            if target.stat().st_size != size:
                self.problems.append(f"conflict, kept the workspace file: {target.relative_to(self.target)}")
                return False
            self.kept += 1
            return True
        self.copied += 1
        self.bytes += size
        if self.dry_run:
            return True
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        shutil.copystat(source, target)
        os.chmod(target, mode if mode is not None else target.stat().st_mode & 0o777)
        return True

    # Copy a folder. `route(relative path)` may return another destination for a file.
    def copy_tree(self, source: Path, target: Path, strip_execute: bool = False,
                  route=None) -> None:
        if not source.is_dir():
            return
        for folder, names, files in os.walk(source):
            for name in list(names):
                path = Path(folder) / name
                if name in SKIPPED_FOLDERS or path.is_symlink():
                    names.remove(name)
                    self.skip("symbolic link" if path.is_symlink() else f"{name} folder")
            for name in sorted(files):
                path = Path(folder) / name
                relative = path.relative_to(source)
                destination = (route(relative) if route else None) or target / relative
                mode = None
                if not path.is_symlink() and (strip_execute or "out" in relative.parts[:-1]):
                    mode = path.stat().st_mode & 0o666          # derived artifacts are never executable
                self.copy_file(path, destination, mode)


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# Every sample is hashed at the source and at the destination; a mismatch is a failure.
def migrate_samples(run: Migration) -> None:
    folder = run.source / "samples"
    names = sorted(path.name for path in folder.iterdir() if path.is_file()) if folder.is_dir() else []
    wrong_name = 0
    for name in names:
        source, target = folder / name, run.target / "samples" / name
        if not run.copy_file(source, target, mode=0o440):
            continue
        source_hash = sha256_of(source)
        if SHA256_NAME.match(name) and source_hash != name:
            wrong_name += 1
            run.problems.append(f"samples/{name[:12]}...: content hash differs from its name (already so in v1)")
        if not run.dry_run and sha256_of(target) != source_hash:
            run.problems.append(f"samples/{name[:12]}...: the copy differs from the source")
    print(f"samples   {len(names)} files, hashes verified" + (f", {wrong_name} misnamed in v1" if wrong_name else ""))


def migrate_cases(run: Migration) -> None:
    knowledge, sandboxes = run.source / "kb", run.source / "python_sandbox"
    cases = sorted(path.name for path in knowledge.iterdir() if path.is_dir() and SHA256_NAME.match(path.name))
    for sha256 in cases:
        case = run.target / "cases" / sha256

        def route(relative: Path, case: Path = case) -> Path | None:
            if len(relative.parts) == 1 and relative.name.endswith("-trace.md"):
                return case / "traces" / relative.name
            if relative == Path("summary.md"):
                return case / "casefile.md"
            return None

        run.copy_tree(knowledge / sha256, case, route=route)
    sandbox_names = sorted(path.name for path in sandboxes.iterdir()
                           if path.is_dir() and SHA256_NAME.match(path.name)) if sandboxes.is_dir() else []
    for sha256 in sandbox_names:
        run.copy_tree(sandboxes / sha256, run.target / "cases" / sha256 / "sandbox")
    only_sandbox = sorted(set(sandbox_names) - set(cases))
    print(f"cases     {len(cases)} from kb/, {len(sandbox_names)} sandboxes"
          + (f", {len(only_sandbox)} sandbox without a kb folder" if only_sandbox else ""))


# Family report folders; each report.md becomes writeup.md.
def run_reports(run: Migration, source: Path, target: Path) -> None:
    def route(relative: Path) -> Path | None:
        is_report = len(relative.parts) == 2 and relative.name == "report.md"
        return target / relative.parent / "writeup.md" if is_report else None

    run.copy_tree(source, target, route=route)


def toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def family_members(run: Migration, name: str) -> list[str]:
    path = run.source / "reports" / name / "csv" / "indicators.csv"
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        rows = csv.DictReader(handle)
        return sorted({row.get("sample_sha256", "") for row in rows if SHA256_NAME.match(row.get("sample_sha256", ""))})


# families.toml from the Markdown table. Nothing is dropped: the whole Notes cell is kept.
def convert_registry(run: Migration) -> None:
    source = run.source / "kb" / "family-names.md"
    if not source.is_file():
        return
    entries, retired = [], []
    for line in source.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
        if len(cells) != 6 or not re.match(r"^[A-Za-z0-9]+$", cells[0]) or cells[0] == "Name":
            continue
        name, kind, definition, reference, date, notes = cells
        status = "retired" if re.search(r"\bretired\b", notes, re.IGNORECASE) else "active"
        if status == "retired":
            retired.append(name)
        members = family_members(run, name)
        entry = ["[[family]]", f"name = {toml_string(name)}", f"type = {toml_string(kind)}",
                 "aliases = []", f"reference = {toml_string(reference)}",
                 "members = [" + ", ".join(toml_string(member) for member in members) + "]",
                 f"status = {toml_string(status)}", f"date = {toml_string(date)}",
                 f"definition = {toml_string(definition)}", f"notes = {toml_string(notes)}"]
        entries.append("\n".join(entry))
    header = ("# Family record, converted from the v1 table (registry/family-names.v1.md keeps the original).\n"
              "# `members` = the samples of the family's indicators.csv. `aliases` is empty: v1 kept public\n"
              "# names inside `notes`; move them when you next touch a family. `status` = retired when the\n"
              "# notes say so.\n\n")
    target = run.target / "registry" / "families.toml"
    template = "added only after" in target.read_text(encoding="utf-8") and "[[family]]\n" not in \
        "\n".join(line for line in target.read_text(encoding="utf-8").splitlines() if not line.startswith("#")) \
        if target.is_file() else True
    if not template:
        print("registry  families.toml already holds families: kept, not converted again")
    elif not run.dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(header + "\n\n".join(entries) + "\n", encoding="utf-8")
    if template:
        print(f"registry  {len(entries)} families converted, {len(retired)} retired ({', '.join(retired)})")
    run.copy_file(source, run.target / "registry" / "family-names.v1.md")


# Copy a v1 registry file over the file `init` seeded, only while that file is still the template.
def replace_seeded(run: Migration, source: Path, target: Path, template: Path) -> None:
    if not source.is_file():
        return
    if target.is_file() and template.is_file() and target.read_bytes() == template.read_bytes() and not run.dry_run:
        target.unlink()
    run.copy_file(source, target)


# Fill the v1 identity in cti-team.toml when it is still empty.
def set_stix_settings(run: Migration) -> None:
    path = run.target / CONFIG_NAME
    if run.dry_run or not path.is_file():
        return
    text = path.read_text(encoding="utf-8")
    updated = text.replace('identity = ""', f'identity = "{V1_IDENTITY}"', 1)
    if updated != text:
        path.write_text(updated, encoding="utf-8")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("v1_root")
    parser.add_argument("workspace")
    parser.add_argument("--dry-run", action="store_true", help="count what would be copied, write nothing")


def needs_layout(arguments: argparse.Namespace) -> bool:
    return False


def run(arguments: argparse.Namespace, layout: Layout | None) -> int:
    from cti_team import init, upgrade
    from cti_team._lib.layout import product_root, workspace_layout

    source = Path(arguments.v1_root).resolve()
    target = Path(arguments.workspace).expanduser().resolve()
    if not (source / "kb").is_dir() or not (source / "samples").is_dir():
        print(f"error: {source} is not a v1 lab tree (no kb/ or samples/)", file=sys.stderr)
        return 2
    if target == source or source in target.parents:
        print("error: the workspace must be outside the v1 tree", file=sys.stderr)
        return 2
    if not arguments.dry_run and not (target / CONFIG_NAME).is_file():
        init.run(argparse.Namespace(folder=str(target), org="somesota"), None)
    migration = Migration(source, target, arguments.dry_run)

    migrate_samples(migration)
    migrate_cases(migration)
    convert_registry(migration)
    templates = product_root() / "core" / "templates" / "registry"
    registry = target / "registry"
    replace_seeded(migration, source / "kb" / "family-backlog.md", registry / "family-backlog.md",
                   templates / "family-backlog.md")
    for name in ("mwdb-tags.md", "known-yara-noise.md"):
        replace_seeded(migration, source / "templates" / "data" / name, registry / name, templates / name)
    migration.copy_file(source / "DECISIONS.md", registry / "decisions.v1.md") \
        if (source / "DECISIONS.md").is_file() else None
    run_reports(migration, source / "reports", target / "reports")
    for old, new in (("yaras", "modules/yara"), ("extractors", "modules/extractors"),
                     ("unpackers", "modules/extractors"), ("python_sandbox/devlibs", "sandbox-env")):
        migration.copy_tree(source / old, target / new)
    stix_requirements = source / "devops-utils" / "stix" / "requirements.txt"
    if stix_requirements.is_file():
        migration.copy_file(stix_requirements, target / "sandbox-env" / "stix" / "requirements.txt")
    set_stix_settings(migration)
    if not arguments.dry_run:
        upgrade.run(argparse.Namespace(apply=True), workspace_layout(target))

    verb = "would copy" if arguments.dry_run else "copied"
    print(f"\n{verb} {migration.copied} files ({migration.bytes / 1e9:.2f} GB), "
          f"{migration.kept} already there")
    for reason, count in sorted(migration.skipped.items()):
        print(f"left out  {count:>6}  {reason}")
    for problem in migration.problems:
        print(f"PROBLEM   {problem}", file=sys.stderr)
    return 1 if migration.problems else 0
