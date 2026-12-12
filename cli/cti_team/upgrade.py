"""Bring a workspace's files to the current names. Dry run unless --apply.

    cti-team upgrade [--apply]

Steps (each one is safe to run again: what is already done is skipped):
    samples/<sha256> (plain)       -> samples/<sha256>.zip, password `infected` (2026-12-05); the plain
                                      file is deleted only after the zip gave back the same bytes
    cases/<sha256>/summary.md      -> cases/<sha256>/casefile.md   (renamed 2026-12-05)
    reports/<FamilyName>/report.md -> reports/<FamilyName>/writeup.md
    then every mention of the old names in the workspace's own text files (traces, case files,
    write-ups, CSV, STIX and other scripts) is rewritten to the new ones, and so is every
    mention of the command under its old name (`somesota check` -> `cti-team check`, renamed
    2026-12-05). The organisation name is left alone. The old `somesota.toml` is renamed by hand
    first (the command says so), since it is how a workspace is found.

Never touched: samples/, the adapter folder (rebuilt by `cti-team build`), virtual environments,
data that came from a sample or a provider (`out/`, `extract/`, `external/`, `raw/`, `hunts/`), STIX bundles
(`*.json`, rebuilt by their script) and the v1 history (`*.v1.md`). A rename whose target already
exists is reported as a conflict and left alone. Exit code: 0 clean, 1 a conflict was found.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from cti_team._lib import samplestore

RENAMES = (("cases", "summary.md", "casefile.md"), ("reports", "report.md", "writeup.md"))
NAME_PATTERNS = ((re.compile(r"(?<![\w.-])summary\.md\b"), "casefile.md"),
                 (re.compile(r"(?<![\w.-])report\.md\b"), "writeup.md"),
                 (re.compile(r"\bsomesota(?= (init|build|doctor|guard|mcp|check|hunt|upgrade|"
                             r"migrate-v1)\b)"), "cti-team"),
                 (re.compile(r"\bsomesota\.toml\b"), "cti-team.toml"),
                 (re.compile(r"\bSOMESOTA_HOME\b"), "CTI_TEAM_HOME"))
TEXT_SUFFIXES = {".md", ".py", ".csv", ".txt", ".toml", ".yar", ".sh"}
SKIPPED_FOLDERS = {"samples", ".claude", ".venv", "venv", "__pycache__", ".git", "node_modules",
                   "out", "extract", "external", "raw", "hunts"}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--apply", action="store_true", help="make the changes (default: only list them)")


def text_files(root: Path):
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in SKIPPED_FOLDERS for part in relative.parts[:-1]) or relative.parts[0] == "samples":
            continue
        if path.is_file() and not path.is_symlink() and path.suffix in TEXT_SUFFIXES \
                and not path.name.endswith(".v1.md"):
            yield path


def run(arguments: argparse.Namespace, layout) -> int:
    root, apply = layout.root, arguments.apply
    conflicts, renamed, zipped = [], 0, 0
    for plain in samplestore.plain_files(layout.samples):
        archive = samplestore.zip_path(layout.samples, plain.name)
        if samplestore.sha256_of_file(plain) != plain.name:
            conflicts.append(f"samples/{plain.name[:12]}...: content does not hash to its name, left plain")
            continue
        zipped += 1
        if not apply:
            continue
        try:
            if not archive.is_file():
                samplestore.write_zip(plain, archive, plain.name)
            elif samplestore.sha256_of(samplestore.read_zip_only(layout.samples, plain.name)) != plain.name:
                conflicts.append(f"{archive.name} exists with other content: left alone")
                continue
        except samplestore.StoreError as error:
            conflicts.append(str(error))
            continue
        plain.chmod(0o640)
        plain.unlink()
    for folder, old, new in RENAMES:
        for source in sorted((root / folder).glob(f"*/{old}")):
            target = source.with_name(new)
            if target.exists():
                conflicts.append(f"{target.relative_to(root)} exists next to {old}: left alone")
                continue
            renamed += 1
            if apply:
                source.rename(target)
    rewritten = mentions = 0
    for path in text_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        new_text, count = text, 0
        for pattern, name in NAME_PATTERNS:
            new_text, hits = pattern.subn(name, new_text)
            count += hits
        if count:
            rewritten, mentions = rewritten + 1, mentions + count
            if apply:
                path.write_text(new_text, encoding="utf-8")
    print(f"{'zipped' if apply else 'would zip'} {zipped} plain samples")
    verb = "renamed" if apply else "would rename"
    print(f"{verb} {renamed} files; {'rewrote' if apply else 'would rewrite'} {mentions} mentions "
          f"in {rewritten} files")
    for conflict in conflicts:
        print(f"CONFLICT  {conflict}")
    if not apply:
        print("dry run: add --apply to make the changes, then run `cti-team build`")
    return 1 if conflicts else 0
