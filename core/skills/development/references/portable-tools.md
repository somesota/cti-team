# Portable tools

A portable tool is an **extractor**: a standalone MACO module that gives what a file of one
family carries. That is its configuration, its payloads (unpacking), or both. Any
configextractor-py based service loads it unchanged (the user's pipeline runs one,
`karton-config-extractor`), and the same folder runs on a plain machine with its own command
line.

It is written from proof scripts whose recipes are `verified` or `reproduced`. Nothing new is
reversed while writing it.

## Format
One folder per family, `modules/extractors/<org>/<familyname>/`, with `<familyname>` the full
family name in lowercase (`vidarstealer`, `gcleanerloader`).

| File | What it is |
|---|---|
| `<familyname>_extractor.py` | The **core**: `extract(data)` gives the configuration, `extract_with_payloads(data)` gives the configuration and the payloads, and the command line prints the first and writes the second with `--unpack <directory>`. It imports no `maco`, no Karton, no MWDB |
| `<familyname>_maco_extractor.py` | The **MACO wrapper**: one class, the `yara_rule`, the configuration mapped to the model and each payload to a binary of the model, with the tags of the input and of the payloads |
| `requirements.txt` | Exact pins of every third-party import, `maco` included |
| `README.md` | What the tool reads, what comes out, how to run it |
| `tests/` | `make_fixture.py` (a synthetic input per code path), `check_extractor.py` (the checks), `dataset.json` (the expected result per real build, keyed by SHA256) |

A module that only unpacks has the same two files and a short configuration. A large family may
split its core into folders beside it (one file per build, shared readers).

The loader decides the rest: no `__init__.py`, no `pyproject.toml`, no
`from __future__ import annotations`. The full list of what keeps a module loadable, with the
reason for each line, closes the template's README.

## Template
`references/templates/extractor/` is a working extractor on a toy format, with a configuration
and two payloads. Read its `README.md` and its two files, copy the folder, rename the files, and
replace the family's logic.

## What makes a good one
- **It reads like the proof script.** The core follows `style.md` and starts at
  `extract_with_payloads`, which reads as the flow of the sample. A simple family fits in one
  file of about 200 lines; a file grows by what the family does, not by plumbing.
- **It speaks MACO.** Standard model fields where they fit (`http`, `tcp`, `encryption`,
  `campaign_id`, `version`, `decoded_strings`), `other` only for what has none, and no value
  stated twice.
- **A payload is named in the configuration** by its SHA-256, the same as the file that
  `--unpack` writes and the binary the model carries.
- **It emits every indicator the analysis reported**, with the same value and form. An address
  the sample contacts is `c2` unless reversing shows it is a fallback or dead code.
- **It stands alone.** A reader outside the lab understands the folder: no case path, no hash
  used as a pointer, no reference to a question or a trace of the analysis, no history of
  earlier versions. Reasons are given in plain words.
- **The dead-drop resolver is an option** (`--resolve`), off by default, limited to the
  dead-drop hosts of this family among those `safety.md` allows, checked again on every
  redirect. The reply is decoded as data, and a failure shows as `resolve_error` without
  changing the extraction.

An existing tool folder is somebody's work: before a rewrite, copy it to
`modules/extractors/retired/<familyname>.<YYYYMMDD>/`.

## Environment and test
```bash
cti-team sandbox venv <folder>                                    # the folder's own .venv, built offline
cti-team sandbox run --case <sha256> <folder>/<familyname>_extractor.py samples/open/<sha256> [--unpack cases/<sha256>/sandbox/out]
cti-team sandbox run <folder>/tests/check_extractor.py
cti-team sandbox run --tool maco <folder> <fixture> --pretty [--binarydir <directory>]
```

| Step | Proves |
|---|---|
| The core on the real sample | The tool gives the proof script's result |
| The checks on the synthetic fixtures | Each code path, with no sample needed |
| `--tool maco` on the fixture | The class loads, its rule fires, and the model holds the same values (with `--binarydir`, the payloads under the same SHA256) |

The pins are those of the user's pipeline image; the sandbox image carries the same versions. A
missing import means `requirements.txt` is incomplete. Rebuild the `.venv` after a change to it.
A tool that needs an external program names it and its version in the README.
