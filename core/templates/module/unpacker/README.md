# Unpacker template (`templates/module/unpacker/`)

An unpacker is **two files** in one folder: a standalone **core** and a thin **MACO wrapper**. The split keeps the logic
readable and runnable on its own, and keeps the MACO glue tiny.

| File | What it is | Needs maco? |
|---|---|---|
| `unpacker_core.py` | the unpacker you read and run: `unpack(input_path, output_dir, limits) -> UnpackResult`, the per-packer `extract()` hook, and its own command line | no (stdlib + the libraries pinned in `requirements.txt`) |
| `unpacker.py` | the thin MACO wrapper: the `Extractor` class and `run_as_maco()`, `from .unpacker_core import unpack, ...` | yes (guarded import) |
| `requirements.txt` | exact pins of every third-party import, `maco` included; builds the folder's own `.venv/` | |

The lab's `karton-config-extractor` service loads the class in `unpacker.py` through configextractor-py; the folder's own `maco`
runs it the same way. This README gives the rules that keep a module loadable by the service unchanged. `tests/make_fixture.py`
builds the synthetic inputs (toy format `TOYPACK1` + zlib).

Rule 0: an unpacker only decompresses or parses. It never runs the packed file nor what it recovers.

## Environment
Each tool folder has its own `requirements.txt` (exact pins of every third-party import, `maco` included, one comment per line
naming the file and the use; only versions of the karton-config-extractor lock) and its own `.venv/`, built by
`cti-team sandbox venv <folder>`: inside the sandbox container, with no network, from the wheels the sandbox image keeps.
A library the image does not ship cannot be installed; it is a question for the user (pin in the image and the lock first).
Every command below runs in the sandbox, from the workspace root, with `<folder>` the module folder
(`modules/extractors/<org>/<familyname>`, the folder extractors and unpackers share): a script with `cti-team sandbox run <folder>/<script>.py`, which uses the folder's
venv, and the library view with `cti-team sandbox run --tool maco <folder>`. A run has no network and writes only inside
`<folder>` (and, with `--case <sha256>`, that case's `sandbox/`). The venv works in the sandbox only. The service ignores
`.venv/` and builds its own environment from `requirements.txt`, which is why every pin must equal the lock.

## 1. Use the core alone
```
cti-team sandbox run <folder>/tests/make_fixture.py <folder>/tests/toy
cti-team sandbox run <folder>/unpacker_core.py <folder>/tests/toy/positive.bin --output-dir <folder>/tests/toy/out [--verbose]
```
On the real sample, as data: `--case <sha256>`, `samples/open/<sha256>` as the input and
`cases/<sha256>/sandbox/out/` as the output directory.
Children are written to `out/<sha256>`. Exit codes: `0` unpacked, `10` identified (parent tags, no child), `11` not applicable
(nothing written), `12` refused (a guard), `13` failed (tool error, timeout), `2` usage. Run it on data you copied for the
purpose, never on a live system. Run the **core**, never the wrapper, from the command line: `unpacker.py` has no `__main__`
and its relative import only resolves under the service loader.

The library view (registers the class, fires its `yara_rule`, writes each child CaRT-neutered as `<sha256>.cart`):
```
mkdir -p <folder>/tests/toy/maco-out
cti-team sandbox run --tool maco <folder> <folder>/tests/toy/positive.bin --binarydir <folder>/tests/toy/maco-out --pretty
```
(For the template itself, copy the folder under `modules/extractors/<org>/` first, build its venv the same way, and run from there:
the sandbox runs only what lives in `modules/` or in a case.) An external binary the module calls must be in the sandbox
image to be tested here: `upx`, `innoextract`, `7z`, `cabextract` and `msiextract` are.

## 2. Write a new unpacker
Copy this folder to `modules/extractors/<org>/<familyname>/` (`<familyname>` = the full family name in lowercase, e.g. `arxcrypter`),
rename the core `unpacker_core.py` to `<familyname>_unpacker.py` and the wrapper `unpacker.py` to `<familyname>_maco_unpacker.py`.
Wrap the core logic in a class named the family (`class <FamilyName>`, no `author` attribute). Change the `PER-UNPACKER` block in
the core and the class attributes in the wrapper (keep it cleanly and lightly commented):

| Item | What to set |
|---|---|
| `UNPACKER_NAME`, `UNPACKER_VERSION` | internal family name lowercased (also the prefix of `UNPACKER_<NAME>_*` limits); your version |
| `CHILD_TAGS` | `["unpacker:<name>"]` (convention of 2026-11-25) |
| `PARENT_TAGS_ALLOWED` | every tag `extract()` may return, usually `["packer:<name>"]`. The service sends only tags listed here |
| `CHILD_RELATION` | `unpacked`, `extracted`, `decrypted` or `carved` (informative) |
| `MAGIC_PREFIX`, `MIN_INPUT_BYTES`, `DEFAULT_MAX_CHILDREN`, `DEFAULT_TIMEOUT_SECONDS` (core) | the module's own cheap gate and defaults |
| `extract()`, `describe_tool()` (core) | the recipe: hand every recovered file to `collector.add(name, data)`, return the parent tags |
| the MACO class (wrapper) | its name, `family` (PascalCase internal name), `last_modified`, its docstring, and `yara_rule` |

Leave the generic part of the core alone (limits, result contract, `ChildCollector`, `pre_gate`, `unpack()`, CLI) and the wrapper's
`run_as_maco()`: the service and the library rely on them. Replace the three `build_*` functions of `tests/make_fixture.py` with
your synthetic recipe.

## 3. Code guidelines (what makes it loadable by karton-config-extractor)
| Rule | Why |
|---|---|
| Two files: the core (`unpacker_core.py`) with `unpack()`/`extract()` and the CLI, the wrapper (`unpacker.py`) with the class; both importable with no side effect (CLI under `if __name__ == "__main__"` in the core) | the service imports both |
| Keep the wrapper's guarded import: `from maco.extractor import Extractor` inside `try`, `Extractor = object` in `except ImportError` | the wrapper needs maco; the core (and its CLI) must import without it |
| The wrapper imports the core by a **relative import**: `from .unpacker_core import unpack, ...`; keep the folder free of `__init__.py` | the service loads the wrapper under a dotted package name, so a plain `import unpacker_core` would not resolve; a relative import does, and with no `__init__.py` the library does not rewrite the file |
| Exactly one MACO class, in the wrapper, written `class Name(Extractor):` on one line (base spelled `Extractor`, colon right after `)`) | the library's text rule; another spelling is silently not registered |
| No other class with an `author` attribute | the library would register it as an extractor |
| Class attributes `family`, `author`, `last_modified` set; `yara_rule` set (yara-x syntax, never `global`) | MACO refuses the class without the first three; the lab refuses it without a rule (it would run on every file). Both show as `parser not usable` at startup |
| `run()` only calls `run_as_maco(self, stream)` | the mapping to the model, the status rules and the children are in the generic part |
| `yara_rule` is the real gate; `MAGIC_PREFIX`/`pre_gate` stays for the CLI | the service runs a module only on files its rule matches |
| Give every recovered file to `collector.add(name, data)`; never write children yourself, never re-implement a guard | size, count, duplicate and loop guards live there (the service checks again) |
| Tags: return only tags listed in `PARENT_TAGS_ALLOWED`, children get `CHILD_TAGS` | the service reads both lists from the source (never runs it for that) and drops anything else (Rule 1) |
| No Karton, Docker, MWDB or Redis import, no path like `/app`; settings only from `UNPACKER_*` environment variables | the same file runs on a plain machine |
| Use libraries (normal imports at the top of the file) rather than re-implementing a parser or cipher; every third-party import is pinned in `requirements.txt`; a library the lab does not use yet is a question for the user first | the service installs `requirements.txt` into the folder's own environment, so an import that is not pinned there fails at start. Libraries already in use: `pefile`, `lief`, `capstone`, `dnfile`, `malduck`, `yara-python`, `yara-x`, `pycryptodome(x)`, `cryptography`, `pyelftools` |
| An external binary (like `upx`, `innoextract`): find it with `shutil.which` or an `UPX_BINARY`-style variable, run it with a list of arguments, a `timeout=limits.timeout_seconds`, never `shell=True`; it must be in the service image first (the user's change) | the developer never ships a binary; `/tmp` is `noexec` in the service |
| Raise `NotApplicable` for "not mine" (quiet, frequent) and `ExtractionFailed` for "mine but broken" | `not_applicable` gives nothing in the library, `failed` an exception entry logged at WARNING |
| A name coming from the input is data: give it to `collector.add`, which cleans it; never build a path from it | Rule 1 |
| Static only, no network, no execution of the input or of a child; no print outside the CLI (use `LOG`) | Rule 0, and stdout stays pure JSON |
| Tests and fixtures use harmless generated data, never a sample | Rule 0 |

How `run_as_maco` maps the result: `not_applicable` raises `AnalysisAbortedException` (nothing reported), `failed` raises
`ExtractionFailed`, `unpacked`/`identified`/`refused` return `ExtractorModel(family, other={unpacker, unpacker_version, status,
message, parent_tags, child_tags, notes}, binaries=[Binary(datatype="payload", data, other={name, relation})])`.

## 4. Use it in a pipeline
The folder is self-contained. To run it in a configextractor-py based service (for example a
Karton config-extractor service), put it under a folder the service loads, restart the service and read its
startup line for this parser. That step is the pipeline owner's: nothing in the lab installs it.

What the service adds around your module: the depth gate (`UNPACKER_MAX_DEPTH`, 3), the `unpack_chain` loop check, a total
timeout and rlimits for the whole run, a second check of the children (count, size, duplicates, not the input), the tag
allowlist, then the Karton tasks (parent tags; each child as a new raw sample with `parent`, `extraction_level`+1,
`unpack_chain`, `tags`).

## 5. Test
- `cti-team sandbox run <folder>/tests/make_fixture.py OUT_DIR` writes `positive.bin`, `not_packed.bin`, `damaged.bin`
  (synthetic), with `OUT_DIR` inside `<folder>`.
- The module CLI on each: exit `0` / `11` / `13`, the child sha256 printed on `positive.bin`.
- `cti-team sandbox run --tool maco <folder>` on `positive.bin`: `extractors loaded: [<Class>]`, the rule name in `run ... from rules [...]`, one `.cart`
  named by the same sha256.
- Say what a fixture cannot prove (for example: a real build's constants). No real malware, packed or not, in tests.

## 6. Limits (environment variables)
Read by `Limits.from_env()`: `UNPACKER_<NAME>_<LIMIT>` (this module only, `<NAME>` = `UNPACKER_NAME` uppercased), else
`UNPACKER_<LIMIT>` (every module), else the default. Flags `--max-children` and `--timeout-seconds` override two of them in the CLI.

| Limit | Default | Meaning |
|---|---|---|
| `MAX_CHILDREN` | `DEFAULT_MAX_CHILDREN` (template 16) | children kept per input |
| `MAX_INPUT_BYTES` | 52428800 | input above it is refused (MWDB upload limit) |
| `MAX_CHILD_BYTES` | 52428800 | a child above it is refused |
| `MAX_TOTAL_BYTES` | 268435456 | all children together |
| `TIMEOUT_SECONDS` | `DEFAULT_TIMEOUT_SECONDS` (template 120) | budget of one tool run (subprocess timeout) |

Example: `UNPACKER_ARXCRYPTER_TIMEOUT_SECONDS=240`. The depth limit is not here any more: it belongs to the service
(`UNPACKER_MAX_DEPTH`), which knows the task's `extraction_level`.
