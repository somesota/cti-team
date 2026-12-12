# Where things are: the product, the workspace, and the folders inside a workspace.
#
# Three places never share a tree (docs/concepts.md):
#   product    this repository, read-only in use (core/, integrations/, server/)
#   workspace  one analyst's private data, created by `cti-team init`
#   server     the platform's data, on the server
#
# Every command gets its paths from a `Layout`, never from a constant. Two layouts exist:
# the v2 workspace, and the v1 lab tree (`--v1-root`), read-only, used to compare results
# during the migration and by `cti-team migrate-v1`.

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_NAME = "cti-team.toml"
LEGACY_CONFIG_NAME = "somesota.toml"     # before 2026-12-05
HOME_VARIABLE = "CTI_TEAM_HOME"
KEYS_FILE = "secrets/cti-team.env"       # the API keys of a workspace, mode 600, outside git


# No usable workspace: the message says what to do.
class WorkspaceError(Exception):
    pass


# Folder holding core/, integrations/ and server/: the source tree, or the installed data.
def product_root() -> Path:
    package = Path(__file__).resolve().parent.parent
    source_tree = package.parent.parent
    if (source_tree / "core").is_dir():
        return source_tree
    return package / "_data"


# Paths of one lab tree. `case_label` is the folder name used in messages.
@dataclass(frozen=True)
class Layout:

    root: Path
    samples: Path
    cases: Path
    case_label: str
    reports: Path
    yara: Path
    extractors: Path
    unpackers: Path
    report_templates: Path
    registry: Path
    traces_subfolder: str = ""
    config: dict = field(default_factory=dict)

    @property
    def keys_file(self) -> Path:
        return self.root / KEYS_FILE

    def case_dir(self, sha256: str) -> Path:
        return self.cases / sha256

    def trace_dir(self, sha256: str) -> Path:
        case = self.case_dir(sha256)
        return case / self.traces_subfolder if self.traces_subfolder else case

    def case_documents(self, sha256: str) -> list[Path]:
        found = set(self.case_dir(sha256).glob("*.md")) | set(self.trace_dir(sha256).glob("*.md"))
        return sorted(found)

    def summaries(self) -> list[Path]:
        return sorted(self.cases.glob("*/casefile.md"))

    # Family names of the registry (TOML record in v2, Markdown table in v1).
    def registry_names(self) -> list[str]:
        if not self.registry.is_file():
            return []
        if self.registry.suffix == ".toml":
            data = tomllib.loads(self.registry.read_text(encoding="utf-8"))
            return [family["name"] for family in data.get("family", []) if "name" in family]
        import re

        text = self.registry.read_text(encoding="utf-8")
        return re.findall(r"^\| ([A-Za-z0-9]+) \|", text, re.MULTILINE)


def workspace_layout(root: Path) -> Layout:
    config_path = root / CONFIG_NAME
    config = tomllib.loads(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
    org = config.get("org", {}).get("name", "somesota")
    modules = root / "modules"
    return Layout(
        root=root,
        samples=root / "samples",
        cases=root / "cases",
        case_label="cases",
        reports=root / "reports",
        yara=modules / "yara" / org,
        extractors=modules / "extractors" / org,
        unpackers=modules / "unpackers" / org,
        report_templates=product_root() / "core" / "templates" / "reports",
        registry=root / "registry" / "families.toml",
        traces_subfolder="traces",
        config=config,
    )


# Layout of the v1 lab tree. Read-only use: comparison and migration.
def v1_layout(root: Path) -> Layout:
    return Layout(
        root=root,
        samples=root / "samples",
        cases=root / "kb",
        case_label="kb",
        reports=root / "reports",
        yara=root / "yaras" / "somesota",
        extractors=root / "extractors" / "somesota",
        unpackers=root / "unpackers" / "somesota",
        report_templates=root / "templates" / "reports",
        registry=root / "kb" / "family-names.md",
    )


# The workspace root: $CTI_TEAM_HOME, else the nearest parent holding cti-team.toml.
def find_workspace(start: Path | None = None) -> Path:
    from_environment = os.environ.get(HOME_VARIABLE)
    if from_environment:
        root = Path(from_environment).expanduser()
        if not (root / CONFIG_NAME).is_file():
            raise WorkspaceError(f"${HOME_VARIABLE}={root} holds no {CONFIG_NAME}; run: cti-team init {root}")
        return root
    current = (start or Path.cwd()).resolve()
    for folder in (current, *current.parents):
        if (folder / CONFIG_NAME).is_file():
            return folder
        if (folder / LEGACY_CONFIG_NAME).is_file():
            raise WorkspaceError(f"{folder} is a workspace of an older version: rename its "
                                 f"{LEGACY_CONFIG_NAME} to {CONFIG_NAME}, then run: cti-team upgrade")
    raise WorkspaceError(
        f"no workspace found (no {CONFIG_NAME} here or above, ${HOME_VARIABLE} not set); "
        "run: cti-team init <folder>"
    )


def resolve_layout(v1_root: str | None = None) -> Layout:
    if v1_root:
        root = Path(v1_root).expanduser().resolve()
        if not (root / "kb").is_dir():
            raise WorkspaceError(f"{root} does not look like a v1 lab (no kb/ folder)")
        return v1_layout(root)
    return workspace_layout(find_workspace())
