#!/usr/bin/env python3
"""Config extractor core (TEMPLATE: a toy marker format stands in for a real family). Static only (Rule 0).

The standalone extractor: the logic and the command line, standard library plus the libraries pinned in requirements.txt (pefile, capstone, dnfile, malduck...). It
exposes ``extract(data) -> dict | None``, which the MACO wrapper beside it (``extractor.py``) calls. No maco, no Karton
here, so this file runs anywhere:

    cti-team sandbox run <folder>/extractor_core.py <file>      (in the lab; plain `python -I` elsewhere)

``extract`` returns the configuration as a plain dict in the field names of the MACO model (``maco.model.ExtractorModel``):
the command line prints it, the wrapper validates it into the model. The input is only read as data: nothing in this file
may run it, or run what it decodes.

Inputs : one positional argument, the file (read as bytes).
Outputs: the config as one JSON object on stdout.
Exit codes: 0 a config was extracted, 10 not this family (``extract`` returned None), 2 usage or unreadable input.

To make a new extractor: copy this folder to ``modules/extractors/<org>/<family>/`` and change the block marked "PER-FAMILY"
here (``extract()`` and its constants) and the class in ``extractor.py``. Rules: README.md in this folder.
Name the entry ``extract``.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

# ----------------------------------------------------------------------------------------------------------------------
# PER-FAMILY block: the only part of the core that differs between extractors.
# ----------------------------------------------------------------------------------------------------------------------
FAMILY = "ToyConfig"  # internal family name (PascalCase ASCII): the MWDB config family becomes config:<FAMILY>
MARKER = b"TOYCFG1"
MAX_INPUT_BYTES = 50 * 1024 * 1024  # MWDB upload limit; the wrapper never reads more
MAX_LINES = 64  # a parser bounds every loop it runs over input-controlled data


def extract(data: bytes) -> Optional[dict]:
    """Return the configuration as a dict in MACO model field names, or None when the file is not this family.

    Use the model's fields where they fit (``http``, ``tcp``, ``encryption``, ``campaign_id``, ``version``,
    ``decoded_strings``...) and put everything else in ``other`` (the model forbids extra top-level keys). Keep the parser's
    nothing twice: ``other`` holds only what has no model field. Values must be JSON types (str, int, list, dict): bytes as hex strings.
    """
    start = data.find(MARKER)
    if start < 0:
        return None
    http: list = []
    raw: dict = {}
    for line in data[start + len(MARKER) :].split(b"\n")[:MAX_LINES]:
        key, separator, value = line.strip().partition(b"=")
        if not separator:
            continue
        name, text = key.decode("ascii", "replace"), value.decode("utf-8", "replace")
        if name == "cnc":
            http.append({"uri": text, "usage": "c2"})
        else:
            raw[name] = text
    if not (http or raw):
        return None
    config: dict = {"family": FAMILY, "other": {"raw": raw}}
    if http:
        config["http"] = http
    return config


# ----------------------------------------------------------------------------------------------------------------------
# Command line (identical in every core). Imports of this file must stay free of side effects: the wrapper imports it.
# ----------------------------------------------------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract the configuration of a file (static only, never runs the input).",
        epilog="Exit codes: 0 extracted, 10 not this family, 2 usage.\nExample: python extractor_core.py sample.bin",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", type=Path, help="file to read (as data)")
    return parser


def main(argv: Optional[list] = None) -> int:
    arguments = build_parser().parse_args(argv)
    if not arguments.input.is_file():
        print(f"error: input is not a readable file: {arguments.input}", file=sys.stderr)
        return 2
    config = extract(arguments.input.read_bytes()[: MAX_INPUT_BYTES + 1])
    if config is None:
        print("not this family", file=sys.stderr)
        return 10
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
