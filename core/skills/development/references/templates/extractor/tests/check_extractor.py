#!/usr/bin/env python3
"""Check the ToyFamily extractor on its synthetic inputs (TEMPLATE). No sample is needed.

Usage: cti-team sandbox run <folder>/tests/check_extractor.py
Exit codes: 0 every check passed, 1 a check failed.

Each check is a named function with its input and a line on what it proves.
"""

import hashlib
import sys
from pathlib import Path

if __name__ == "__main__" and not __package__:  # run as a script: the relative imports need the name of the folder
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = Path(__file__).resolve().parents[1].name + ".tests"

from ..toyfamily_extractor import extract
from ..toyfamily_extractor import extract_with_payloads
from .make_fixture import FIRST_PAYLOAD
from .make_fixture import SECOND_PAYLOAD
from .make_fixture import build_fixtures

FIXTURES = build_fixtures()


def check_reads_config_and_payloads() -> None:
    """Both parts of a full file come out, and the configuration names each payload by its SHA-256."""
    config, payloads = extract_with_payloads(FIXTURES["config_and_payloads.bin"])
    assert config["family"] == "ToyFamily" and config["version"] == "1.2"
    assert [entry["uri"] for entry in config["http"]] == [
        "http://c2.example.test/gate",
        "http://backup.example.test/gate",
    ]
    assert config["other"]["fields"] == {"mutex": ["toy-mutex"]}
    assert payloads == [FIRST_PAYLOAD, SECOND_PAYLOAD]
    named = [entry["sha256"] for entry in config["other"]["payloads"]]
    assert named == [hashlib.sha256(payload).hexdigest() for payload in payloads]


def check_reads_config_without_payload() -> None:
    """A file with no payload gives its configuration and an empty list: the marker may sit anywhere in the file."""
    config, payloads = extract_with_payloads(FIXTURES["config_only.bin"])
    assert config["version"] == "1.2" and payloads == []
    assert "payloads" not in config.get("other", {})


def check_reads_payload_without_config() -> None:
    """A file that only carries a payload is still this family: the module then works as an unpacker."""
    config, payloads = extract_with_payloads(FIXTURES["payload_only.bin"])
    assert config["family"] == "ToyFamily" and "http" not in config
    assert payloads == [FIRST_PAYLOAD]


def check_keeps_config_of_damaged_payload() -> None:
    """A payload that cannot be read does not lose the configuration, and a warning says what happened."""
    config, payloads = extract_with_payloads(FIXTURES["damaged_payload.bin"])
    assert config["version"] == "1.2" and payloads == []
    assert any("payload at offset" in warning for warning in config["other"]["warnings"])


def check_refuses_other_files() -> None:
    """A file without the marker is not this family."""
    assert extract(FIXTURES["not_this_family.bin"]) is None
    assert extract(b"") is None


CHECKS = [
    check_reads_config_and_payloads,
    check_reads_config_without_payload,
    check_reads_payload_without_config,
    check_keeps_config_of_damaged_payload,
    check_refuses_other_files,
]


def main() -> int:
    failed = 0
    for check in CHECKS:
        try:
            check()
            print(f"ok      {check.__name__}")
        except AssertionError as error:
            failed += 1
            print(f"FAILED  {check.__name__}: {error!r}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
