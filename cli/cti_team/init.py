"""Create a workspace: the one folder an analyst works in, and the only one with private data.

    cti-team init <folder> [--org NAME]

Creates the folders, `cti-team.toml`, `secrets/cti-team.env` (mode 600) copied from
`core/templates/env.example` with empty values, the registry files and `sandbox-env/`, then runs
`cti-team build`. Existing files are never overwritten: running it again on a workspace only adds what is missing.
"""

from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

from cti_team._lib.layout import CONFIG_NAME, KEYS_FILE, Layout, product_root, workspace_layout

FOLDERS = ("samples", "samples/open", "secrets", "cases", "registry", "pirs", "modules/yara",
           "modules/extractors", "modules/unpackers",
           "overrides/roles", "overrides/skills", "overrides/integrations")
ENV_EXAMPLE = "env.example"            # in core/templates/: the one list of the key names
GITIGNORE = """# API keys: the folder is kept, its files never
secrets/*
!secrets/.gitkeep
.env
*.env
samples/
# To version the password-protected zips (never a plain file), replace the line above with:
#   samples/*
#   !samples/*.zip
samples/open/
# What the reverse-engineering tools keep per case (Ghidra projects, renamed .NET copies):
# it holds the bytes of the programs.
opencases/
cases/*/hunts/*/raw/
cases/*/sandbox/out/
cases/*/scratch/
__pycache__/
.venv/
CHANGELOG*
*.yarc
"""
DECISIONS = """# Decisions of this workspace

Your own dated decisions (a family's keys are AMBER, a name was chosen, a tag was retired).

| Date | Decision | Applies to |
|---|---|---|
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("folder")
    parser.add_argument("--org", required=True,
                        help="your organisation: namespace of your rules and modules, author of your outputs")


def needs_layout(arguments: argparse.Namespace) -> bool:
    return False


def create_if_missing(path: Path, text: str, created: list[str], mode: int | None = None) -> None:
    if path.exists():
        return
    path.write_text(text, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)
    created.append(path.name)


def run(arguments: argparse.Namespace, layout: Layout | None) -> int:
    from cti_team import build

    root = Path(arguments.folder).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    created: list[str] = []
    for folder in FOLDERS:
        (root / folder).mkdir(parents=True, exist_ok=True)
    os.chmod(root / "samples", 0o750)
    templates = product_root() / "core" / "templates"
    config = (templates / "cti-team.toml").read_text(encoding="utf-8").replace("{{ORG}}", arguments.org)
    create_if_missing(root / CONFIG_NAME, config, created)
    os.chmod(root / "secrets", 0o700)
    create_if_missing(root / "secrets" / ".gitkeep", "", created)
    keys, legacy = root / KEYS_FILE, root / ".env"
    if legacy.is_file() and not keys.exists():          # a workspace made before the secrets/ folder
        legacy.rename(keys)
        os.chmod(keys, 0o600)
        print(f"moved    .env to {KEYS_FILE}")
    create_if_missing(keys, (templates / ENV_EXAMPLE).read_text(encoding="utf-8"), created, mode=0o600)
    create_if_missing(root / ".gitignore", GITIGNORE, created)
    create_if_missing(root / "registry" / "decisions.md", DECISIONS, created)
    for name in ("families.toml", "family-backlog.md", "mwdb-tags.md", "known-yara-noise.md"):
        if not (root / "registry" / name).exists():
            shutil.copyfile(templates / "registry" / name, root / "registry" / name)
            created.append(name)
    if not (root / "pirs" / "README.md").exists():
        shutil.copyfile(templates / "pirs" / "README.md", root / "pirs" / "README.md")
        created.append("pirs/README.md")
    for source in sorted((templates / "sandbox-env").rglob("*")):      # what the sandbox image is built from
        target = root / "sandbox-env" / source.relative_to(templates / "sandbox-env")
        if source.is_file() and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            created.append(f"sandbox-env/{target.name}")
    print(f"workspace {root}: " + (f"created {', '.join(created)}" if created else "nothing to create"))
    result = build.run(argparse.Namespace(force=False), workspace_layout(root))
    print(f"next: fill {KEYS_FILE}, then run `cti-team doctor` from the workspace")
    return result
