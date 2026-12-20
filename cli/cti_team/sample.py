"""Stored samples: open a plain copy for work, close it, add a new file. Static only, nothing runs.

    cti-team sample open <sha256>...         plain copy in samples/open/<sha256> (0440, hash checked);
                                             also restores the case's sandbox/out/extract/ if packed
    cti-team sample close <sha256>... | --all
                                             deletes the plain copies; packs each case's
                                             sandbox/out/extract/ into extract.zip; saves and stops
                                             the native tool serving a closed copy (with --all,
                                             whatever it serves) and warns about .NET binaries
                                             still loaded
    cti-team sample add <file>...            stores a file as samples/<sha256>.zip (password `infected`);
                                             the file itself is left where it is
    cti-team sample status                   what is stored, open, plain or unpacked

A <sha256> may be a unique prefix. Exit code: 0 done, 1 something failed (each failure is printed).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cti_team._lib import samplestore as store
from cti_team._lib import sessions
from cti_team._lib.layout import Layout

EXTRACT_FOLDER = ("sandbox", "out", "extract")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    actions = parser.add_subparsers(dest="action", required=True, metavar="<action>")
    opening = actions.add_parser("open", help="write plain copies to samples/open/")
    opening.add_argument("sha256", nargs="+")
    closing = actions.add_parser("close", help="delete plain copies, pack extracted folders")
    closing.add_argument("sha256", nargs="*")
    closing.add_argument("--all", action="store_true", help="every open sample and every unpacked folder")
    adding = actions.add_parser("add", help="store files as password-protected zips")
    adding.add_argument("file", nargs="+")
    actions.add_parser("status", help="what is stored, open, plain or unpacked")


def extract_folder(layout: Layout, sha256: str) -> Path:
    return layout.cases.joinpath(sha256, *EXTRACT_FOLDER)


def unpacked_folders(layout: Layout) -> list[Path]:
    return sorted(path for path in layout.cases.glob("*/sandbox/out/extract") if path.is_dir())


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    samples, failures = layout.samples, 0

    def fail(message: str) -> None:
        nonlocal failures
        failures += 1
        print(f"FAIL  {message}", file=sys.stderr)

    if arguments.action == "status":
        open_folder = samples / store.OPEN_FOLDER
        opened = sorted(path.name for path in open_folder.iterdir()) if open_folder.is_dir() else []
        print(f"stored    {len(store.stored(samples))} zips")
        print(f"open      {len(opened)}" + (f": {', '.join(name[:12] for name in opened)}" if opened else ""))
        plain = store.plain_files(samples)
        print(f"plain     {len(plain)}"
              + (" (not zipped: store each with `cti-team sample add <file>`)" if plain else ""))
        folders = unpacked_folders(layout)
        print(f"unpacked  {len(folders)} extract folders"
              + (f": {', '.join(path.parents[2].name[:12] for path in folders)}" if folders else ""))
        return 0

    if arguments.action == "add":
        for name in arguments.file:
            path = Path(name)
            if not path.is_file() or path.is_symlink():
                fail(f"{name}: not a regular file")
                continue
            try:
                sha256, new = store.add(samples, path)
            except store.StoreError as error:
                fail(str(error))
                continue
            print(f"{'stored' if new else 'known '}  samples/{sha256}.zip")
            if path.resolve().parent == (samples / store.OPEN_FOLDER).resolve():
                sessions.note_sample(sha256, True)       # an open copy this session brought in itself
        return 1 if failures else 0

    if arguments.action == "open":
        for prefix in arguments.sha256:
            try:
                sha256 = store.resolve(samples, prefix)
                target = store.open_sample(samples, sha256)
                sessions.note_sample(sha256, True)
                print(f"open    {target.relative_to(layout.root)}")
                packed = extract_folder(layout, sha256).with_suffix(".zip")
                if packed.is_file() and not extract_folder(layout, sha256).exists():
                    store.unpack_folder(packed, extract_folder(layout, sha256))
                    packed.chmod(0o640)
                    packed.unlink()
                    print(f"unpack  {extract_folder(layout, sha256).relative_to(layout.root)}/")
            except (store.StoreError, OSError) as error:
                fail(f"{prefix}: {error}")
        return 1 if failures else 0

    # close
    if arguments.all:
        open_folder = samples / store.OPEN_FOLDER
        names = sorted(path.name for path in open_folder.iterdir()) if open_folder.is_dir() else []
        names += [path.parents[2].name for path in unpacked_folders(layout)]
        # Two sessions in one workspace: `--all` is the end of this session's phase, never of the other's.
        mine, elsewhere = sessions.opened(), sessions.opened_elsewhere(layout.root)
        if mine is not None:
            names = [name for name in names if name in mine]
        for name in dict.fromkeys(name for name in names if name in elsewhere):
            print(f"left    samples/open/{name[:12]}... (open in another session)")
        names = [name for name in names if name not in elsewhere]
    elif arguments.sha256:
        names = arguments.sha256
    else:
        print("error: give one or more <sha256>, or --all", file=sys.stderr)
        return 2
    from cti_team import ghidra, repythonnet

    # A native tool that cti-team starts per program serves the open copy: it is saved and
    # stopped with it, so that the end of a phase never leaves renames and comments unsaved.
    # `--all` is the end of a phase: whatever it serves is saved and stopped.
    container = ghidra.container_profile(layout)
    served = ghidra.open_program() if container is not None else None
    if arguments.all:
        if served:
            clean, message = ghidra.close(container)
            print(f"{'closed ' if clean else 'WARN   '} native tool: {message}")
            failures += 0 if clean else 1
            served = None
        # The .NET server cannot save by itself: it is stopped only when nothing is loaded.
        loaded = repythonnet.loaded_sessions(layout)
        dotnet = repythonnet.container_profile(layout)
        if loaded:
            print(f"WARN    .NET tool: {len(loaded)} binary(ies) still loaded: {', '.join(loaded[:5])}. Renames "
                  "and patches not saved are lost at unload: `pythonnet_save_binary`, then "
                  "`cti-team repythonnet save <case sha256> <output_path>`"
                  + ("; then `cti-team repythonnet stop` (the server is left running)" if dotnet else ""))
        elif dotnet is not None and repythonnet.running():
            stopped, message = repythonnet.stop(layout, dotnet)
            print(f"{'stopped ' if stopped else 'WARN   '} {message}")
            failures += 0 if stopped else 1
    for prefix in dict.fromkeys(names):
        try:
            sha256 = store.resolve(samples, prefix) if store.SHA256_NAME.match(prefix) is None else prefix
            if served and sha256 == served:
                clean, message = ghidra.close(container)
                print(f"{'closed ' if clean else 'WARN   '} native tool: {message}")
                failures += 0 if clean else 1
                served = None
            if store.close_sample(samples, sha256):
                print(f"closed  samples/open/{sha256[:12]}...")
            sessions.note_sample(sha256, False)
            folder = extract_folder(layout, sha256)
            if folder.is_dir():
                store.pack_folder(folder, folder.with_suffix(".zip"))
                print(f"packed  {folder.with_suffix('.zip').relative_to(layout.root)}")
        except (store.StoreError, OSError) as error:
            fail(f"{prefix}: {error}")
    return 1 if failures else 0
