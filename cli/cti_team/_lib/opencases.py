# `opencases/<sha256>/`: the working state the reverse-engineering tools keep for a case.
#
#     opencases/<case sha256>/ghidra/<program sha256>.gpr + .rep/     one Ghidra project per program
#     opencases/<case sha256>/repythonnet/<copy sha256>.zip           a renamed or patched .NET copy
#     opencases/<case sha256>/repythonnet/saved.tsv                   when, which, from what name
#
# The case is the analysed sample; a payload or an artifact studied for it goes under the same case.
# Nothing here is evidence or a deliverable: it only makes a later opening faster and keeps renames
# and comments. Nothing deletes it: the analyst removes `opencases/<sha256>/` when they want to.
# Never versioned (`cti-team init` ignores the folder): it holds the bytes of the programs.

from __future__ import annotations

from pathlib import Path

from cti_team._lib import samplestore as store
from cti_team._lib.layout import Layout

FOLDER = "opencases"


def root(layout: Layout) -> Path:
    return layout.root / FOLDER


def tool_folder(layout: Layout, case: str, tool: str) -> Path:
    return root(layout) / case / tool


def make_tool_folder(layout: Layout, case: str, tool: str) -> Path:
    folder = tool_folder(layout, case, tool)
    folder.mkdir(mode=0o750, parents=True, exist_ok=True)
    return folder


def cases(layout: Layout) -> list[str]:
    base = root(layout)
    if not base.is_dir():
        return []
    return sorted(path.name for path in base.iterdir() if path.is_dir() and store.SHA256_NAME.match(path.name))


# The full SHA256 of a case from a unique prefix: a stored sample, or a case already kept here.
def resolve_case(layout: Layout, prefix: str) -> str:
    prefix = prefix.lower()
    names = {name for name in cases(layout) if name.startswith(prefix)}
    names |= {name for name in store.stored(layout.samples) if name.startswith(prefix)}
    if len(names) != 1:
        raise store.StoreError(f"{len(names)} cases match '{prefix}'")
    return names.pop()
