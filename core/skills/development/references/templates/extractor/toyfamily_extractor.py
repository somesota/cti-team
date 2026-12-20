#!/usr/bin/env python3
"""ToyFamily extractor (TEMPLATE: a toy format stands in for a real family). Static: the file is read as data.

The core of the module: the logic and the command line. It needs no maco, so it runs on any machine. The MACO class
is in ``toyfamily_maco_extractor.py`` beside this file and only calls ``extract_with_payloads``.

An extractor gives what the file carries: its configuration, its payloads, or both. Start reading at
``extract_with_payloads``.

    cti-team sandbox run <folder>/toyfamily_extractor.py <file> [--unpack <directory>]

Input : one file, read as bytes.
Output: the configuration as one JSON object on stdout. With ``--unpack``, each payload is also written to the
        directory, named by its SHA-256. A payload of a real family is malware, written as data.
Exit codes: 0 a configuration was extracted, 10 not this family, 2 usage.

The toy format:

    TOYCFG1                      marker line
    version=1.2                  key=value lines
    cnc=http://c2.example.test/gate
    TOYPAYLOAD 31                optional, repeated: the length of the zlib data that follows the line
    <31 bytes of zlib data>

Flow:
    1. find the marker                      find_config_start
    2. read the key=value lines             read_config_lines
    3. read and decompress the payloads     read_payloads
    4. give the result in MACO field names  build_config
"""

import argparse
import hashlib
import json
import sys
import zlib
from pathlib import Path
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

FAMILY = "ToyFamily"  # family name in PascalCase ASCII: the name of the configuration in the pipeline
CONFIG_MARKER = b"TOYCFG1\n"
PAYLOAD_MARKER = b"TOYPAYLOAD "
C2_FIELD = "cnc"
VERSION_FIELD = "version"

# Every loop and every read that depends on the input has a bound: one hostile file must not hang or fill the memory.
MAX_INPUT_BYTES = 50 * 1024 * 1024  # the wrapper and the command line read no more
MAX_CONFIG_LINES = 64
MAX_PAYLOADS = 16
MAX_PAYLOAD_BYTES = 50 * 1024 * 1024  # of one decompressed payload


# ---------------------------------------------------------------------------------------------------------------------
# 1. Locate
# ---------------------------------------------------------------------------------------------------------------------
def find_config_start(data: bytes) -> Optional[int]:
    """The offset of the first byte after the marker line, or None when the file is not this family."""
    marker_offset = data.find(CONFIG_MARKER)
    if marker_offset < 0:
        return None
    return marker_offset + len(CONFIG_MARKER)


# ---------------------------------------------------------------------------------------------------------------------
# 2. Read the configuration
# ---------------------------------------------------------------------------------------------------------------------
def read_config_lines(data: bytes, config_start: int) -> Dict[str, List[str]]:
    """The values of each key, in file order. Reading stops at the first payload or after MAX_CONFIG_LINES lines."""
    values_by_key: Dict[str, List[str]] = {}
    for line in data[config_start:].split(b"\n", MAX_CONFIG_LINES)[:MAX_CONFIG_LINES]:
        if line.startswith(PAYLOAD_MARKER):
            break
        key, separator, value = line.strip().partition(b"=")
        if not separator:
            continue
        key_text = key.decode("ascii", "replace")
        values_by_key.setdefault(key_text, []).append(value.decode("utf-8", "replace"))
    return values_by_key


# ---------------------------------------------------------------------------------------------------------------------
# 3. Read the payloads
# ---------------------------------------------------------------------------------------------------------------------
def read_payloads(data: bytes, config_start: int, warnings: List[str]) -> List[bytes]:
    """Each payload, decompressed. A payload that cannot be read is skipped, with a warning that says why."""
    payloads: List[bytes] = []
    search_offset = config_start
    for _ in range(MAX_PAYLOADS):
        marker_offset = data.find(b"\n" + PAYLOAD_MARKER, search_offset - 1)
        if marker_offset < 0:
            return payloads
        length_start = marker_offset + 1 + len(PAYLOAD_MARKER)
        line_end = data.find(b"\n", length_start)
        length_text = data[length_start:line_end] if line_end >= 0 else b""
        if not length_text.isdigit():
            warnings.append(f"payload at offset {marker_offset + 1}: no length after the marker")
            return payloads
        compressed_start = line_end + 1
        compressed_end = compressed_start + int(length_text)
        payload = decompress_payload(data[compressed_start:compressed_end], compressed_start, warnings)
        if payload is not None:
            payloads.append(payload)
        search_offset = max(compressed_end, compressed_start)
    warnings.append(f"payloads: only the first {MAX_PAYLOADS} blocks were read")
    return payloads


def decompress_payload(compressed: bytes, offset: int, warnings: List[str]) -> Optional[bytes]:
    """The zlib data as bytes, or None when it is damaged or larger than MAX_PAYLOAD_BYTES."""
    decompressor = zlib.decompressobj()
    try:
        payload = decompressor.decompress(compressed, MAX_PAYLOAD_BYTES)
    except zlib.error as error:
        warnings.append(f"payload at offset {offset}: not zlib data ({error})")
        return None
    if not decompressor.eof:
        warnings.append(f"payload at offset {offset}: truncated, or larger than {MAX_PAYLOAD_BYTES} bytes")
        return None
    return payload


# ---------------------------------------------------------------------------------------------------------------------
# 4. Emit
# ---------------------------------------------------------------------------------------------------------------------
def build_config(values_by_key: Dict[str, List[str]], payloads: List[bytes], warnings: List[str]) -> dict:
    """The result in the field names of the MACO model (``maco.model.ExtractorModel``).

    Model fields where they fit (``version``, ``http``, ``tcp``, ``encryption``, ``campaign_id``, ``decoded_strings``),
    ``other`` for what has none, and no value stated twice. Values are JSON types: bytes go out as hex strings.
    """
    config: dict = {"family": FAMILY}
    if values_by_key.get(VERSION_FIELD):
        config["version"] = values_by_key[VERSION_FIELD][0]
    c2_urls = values_by_key.get(C2_FIELD, [])
    if c2_urls:
        config["http"] = [{"uri": url, "usage": "c2"} for url in c2_urls]
    other: dict = {}
    unnamed_fields = {key: values for key, values in values_by_key.items() if key not in (C2_FIELD, VERSION_FIELD)}
    if unnamed_fields:
        other["fields"] = unnamed_fields
    if payloads:
        other["payloads"] = [describe_payload(payload) for payload in payloads]
    if warnings:
        other["warnings"] = warnings
    if other:
        config["other"] = other
    return config


def describe_payload(payload: bytes) -> dict:
    """What names a payload in the configuration: the same SHA-256 as the file written by ``--unpack``."""
    return {"sha256": hashlib.sha256(payload).hexdigest(), "size_bytes": len(payload)}


# ---------------------------------------------------------------------------------------------------------------------
# Entry points: what the MACO wrapper and the command line call
# ---------------------------------------------------------------------------------------------------------------------
def extract_with_payloads(data: bytes) -> Tuple[Optional[dict], List[bytes]]:
    """The configuration and the payloads. ``(None, [])`` when the file is not this family."""
    warnings: List[str] = []
    if len(data) > MAX_INPUT_BYTES:
        warnings.append(f"input: only the first {MAX_INPUT_BYTES} bytes were read")
        data = data[:MAX_INPUT_BYTES]
    config_start = find_config_start(data)
    if config_start is None:
        return None, []
    values_by_key = read_config_lines(data, config_start)
    payloads = read_payloads(data, config_start, warnings)
    if not values_by_key and not payloads:
        return None, []
    return build_config(values_by_key, payloads, warnings), payloads


def extract(data: bytes) -> Optional[dict]:
    """The configuration in MACO field names, or None when the file is not this family."""
    return extract_with_payloads(data)[0]


def write_payloads(payloads: List[bytes], directory: Path) -> None:
    """Each payload as a file named by its SHA-256, not executable. The place is said on stderr: stdout is the config."""
    if not payloads:
        print("unpack: no payload was read, nothing is written", file=sys.stderr)
        return
    directory.mkdir(parents=True, exist_ok=True)
    for payload in payloads:
        path = directory / hashlib.sha256(payload).hexdigest()
        path.write_bytes(payload)
        path.chmod(0o600)
        print(f"unpack: payload written to {path} ({len(payload)} bytes)", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract the configuration and the payloads of a file, read as data only.",
        epilog="Exit codes: 0 extracted, 10 not this family, 2 usage.",
    )
    parser.add_argument("input", type=Path, help="file to read")
    parser.add_argument(
        "--unpack", type=Path, metavar="DIRECTORY", help="also write each payload there, named by its SHA-256"
    )
    arguments = parser.parse_args()
    if not arguments.input.is_file():
        print(f"error: input is not a readable file: {arguments.input}", file=sys.stderr)
        return 2
    if arguments.unpack and arguments.unpack.exists() and not arguments.unpack.is_dir():
        print(f"error: not a directory: {arguments.unpack}", file=sys.stderr)
        return 2
    with arguments.input.open("rb") as stream:
        config, payloads = extract_with_payloads(stream.read(MAX_INPUT_BYTES + 1))
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2))
    if arguments.unpack:
        write_payloads(payloads, arguments.unpack)
    return 0


if __name__ == "__main__":
    sys.exit(main())
