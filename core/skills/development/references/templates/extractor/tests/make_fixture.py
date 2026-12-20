#!/usr/bin/env python3
"""Build the SYNTHETIC inputs of the ToyFamily extractor (TEMPLATE). Harmless generated data.

Usage: cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR      (OUT_DIR inside the module folder)
Exit codes: 0 written, 2 usage.

    config_and_payloads.bin   a configuration and two payloads
    config_only.bin           a configuration, no payload
    payload_only.bin          the marker and one payload, no key=value line
    damaged_payload.bin       a configuration and a payload whose zlib data is cut
    not_this_family.bin       no marker
"""

import sys
import zlib
from pathlib import Path

CONFIG_MARKER = b"TOYCFG1\n"
CONFIG_LINES = b"version=1.2\ncnc=http://c2.example.test/gate\ncnc=http://backup.example.test/gate\nmutex=toy-mutex\n"
FIRST_PAYLOAD = b"first payload of the toy family: harmless text\n" * 4
SECOND_PAYLOAD = b"second payload of the toy family: harmless text\n" * 4


def payload_block(payload: bytes, cut_bytes: int = 0) -> bytes:
    """One payload as the toy format holds it: the marker with the length, then the zlib data."""
    compressed = zlib.compress(payload)
    if cut_bytes:
        compressed = compressed[:-cut_bytes]
    return b"TOYPAYLOAD " + str(len(compressed)).encode("ascii") + b"\n" + compressed + b"\n"


def build_fixtures() -> dict:
    """The content of each fixture, by file name."""
    return {
        "config_and_payloads.bin": (
            CONFIG_MARKER + CONFIG_LINES + payload_block(FIRST_PAYLOAD) + payload_block(SECOND_PAYLOAD)
        ),
        "config_only.bin": b"some leading bytes\n" + CONFIG_MARKER + CONFIG_LINES,
        "payload_only.bin": CONFIG_MARKER + payload_block(FIRST_PAYLOAD),
        "damaged_payload.bin": CONFIG_MARKER + CONFIG_LINES + payload_block(FIRST_PAYLOAD, cut_bytes=8),
        "not_this_family.bin": b"an ordinary file with no marker\n" * 8,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: make_fixture.py OUT_DIR", file=sys.stderr)
        return 2
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, content in build_fixtures().items():
        (out_dir / name).write_bytes(content)
        print(f"written: {out_dir / name} ({len(content)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
