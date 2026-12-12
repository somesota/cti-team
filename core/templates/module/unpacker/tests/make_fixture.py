#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the template unpacker (toy format TOYPACK1 + zlib). Harmless data, never run.

Usage: cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR      (OUT_DIR inside the module folder)
Writes OUT_DIR/positive.bin (unpacks to CHILD_CONTENT), OUT_DIR/not_packed.bin (no magic: not applicable, nothing written)
and OUT_DIR/damaged.bin (magic, broken zlib stream: failed). Exit codes: 0 written, 2 usage.
A real unpacker replaces the three build_* functions with its own recipe (README section 5) and keeps the names.
"""

import sys
import zlib
from pathlib import Path

MAGIC = b"TOYPACK1"
CHILD_CONTENT = b"toy child: harmless synthetic bytes for the unpacker template\n" * 4


def build_positive() -> bytes:
    return MAGIC + zlib.compress(CHILD_CONTENT)


def build_not_packed() -> bytes:
    return b"PLAINFILE" + CHILD_CONTENT


def build_damaged() -> bytes:
    return MAGIC + b"\x78\x9c" + b"\x00" * 32


def main(argv: list) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, builder in (("positive", build_positive), ("not_packed", build_not_packed), ("damaged", build_damaged)):
        (out / f"{name}.bin").write_bytes(builder())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
