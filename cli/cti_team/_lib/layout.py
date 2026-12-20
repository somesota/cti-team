# Where things are: the product, the workspace, and the folders inside a workspace.
#
# Two places never share a tree:
#   product    this repository, read-only in use (core/, integrations/)
#   workspace  one analyst's private data, created by `cti-team init`
#
# Every command gets its paths from a `Layout`, never from a constant.

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_NAME = "cti-team.toml"
HOME_VARIABLE = "CTI_TEAM_HOME"
KEYS_FILE = "secrets/cti-team.env"       # the API keys of a workspace, mode 600, outside git


# No usable workspace: the message says what to do.
class WorkspaceError(Exception):
    pass


# Folder holding core/ and integrations/: the source tree, or the installed data.
def product_root() -> Path:
    package = Path(__file__).resolve().parent.parent
    source_tree = package.parent.parent
    if (source_tree / "core").is_dir():
        return source_tree
    return package / "_data"


# Paths of one workspace.
@dataclass(frozen=True)
class Layout:

    root: Path
    samples: Path
    cases: Path
    config: dict = field(default_factory=dict)

    @property
    def keys_file(self) -> Path:
        return self.root / KEYS_FILE

    def case_dir(self, sha256: str) -> Path:
        return self.cases / sha256


def workspace_layout(root: Path) -> Layout:
    config_path = root / CONFIG_NAME
    config = tomllib.loads(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
    return Layout(root=root, samples=root / "samples", cases=root / "cases", config=config)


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
    raise WorkspaceError(
        f"no workspace found (no {CONFIG_NAME} here or above, ${HOME_VARIABLE} not set); "
        "run: cti-team init <folder>"
    )


def resolve_layout() -> Layout:
    return workspace_layout(find_workspace())
