# Extractor template (`templates/module/extractor/`)

A config extractor is **two files** in one folder: a standalone **core** and a thin **MACO wrapper**. The split keeps the
logic readable and runnable on its own, and keeps the MACO glue tiny.

| File | What it is | Needs maco? |
|---|---|---|
| `extractor_core.py` | the extractor you read and run: `extract(data) -> dict \| None` plus its own command line | no (the libraries pinned in `requirements.txt`) |
| `extractor.py` | the thin MACO wrapper: the `Extractor` class, `from .extractor_core import extract` | yes (guarded import) |
| `requirements.txt` | exact pins of every third-party import, `maco` included; builds the folder's own `.venv/` | |

The lab's `karton-config-extractor` service loads the class in `extractor.py` through configextractor-py,
in an environment it builds from this folder's `requirements.txt`; the folder's own `maco` runs it the same way. The wrapper just maps the core's
`extract()` to the MACO model. The service runs MACO modules only.

Rule 0: an extractor only reads bytes. It never runs the input nor anything it decodes.

## Environment
Each tool folder has its own `requirements.txt` (exact pins of every third-party import, `maco` included, one comment per line
naming the file and the use; only versions of the karton-config-extractor lock) and its own `.venv/`, built by
`cti-team sandbox venv <folder>`: inside the sandbox container, with no network, from the wheels the sandbox image keeps.
A library the image does not ship cannot be installed; it is a question for the user (pin in the image and the lock first).
Every command below runs in the sandbox, from the workspace root, with `<folder>` the module folder
(`modules/extractors/<org>/<familyname>`): a script with `cti-team sandbox run <folder>/<script>.py`, which uses the folder's
venv, and the library view with `cti-team sandbox run --tool maco <folder>`. A run has no network and writes only inside
`<folder>` (and, with `--case <sha256>`, that case's `sandbox/`). The venv works in the sandbox only. The service ignores
`.venv/` and builds its own environment from `requirements.txt`, which is why every pin must equal the lock.

## 1. Use the core alone
```
cti-team sandbox run <folder>/extractor_core.py <folder>/tests/fixture.bin
```
It prints the dict as JSON, which is exactly the config
the service stores in MWDB. Exit codes: `0` extracted, `10` not this family, `2` usage. The template reads a toy `TOYCFG1` marker
followed by `key=value` lines (`printf 'TOYCFG1\ncnc=http://c2.example.test/gate\nversion=1.2\n' > <folder>/tests/fixture.bin`).
On the real sample, as data: add `--case <sha256>` and give `samples/open/<sha256>` as the file.

The library view (loads the wrapper): `cti-team sandbox run --tool maco <folder> <folder>/tests/fixture.bin --pretty`.
Run the **core**, never the wrapper, from the command line: `extractor.py` has no `__main__` and its relative import only resolves
under the service loader.

## 2. Write a new extractor
Copy the folder to `modules/extractors/<org>/<familyname>/` (`<familyname>` = the full family name in lowercase, e.g. `vidarstealer`),
rename the core `extractor_core.py` to `<familyname>_extractor.py` and the wrapper `extractor.py` to
`<familyname>_maco_extractor.py`, then:
- in `<familyname>_extractor.py`, wrap the logic in a class named the family (`class <FamilyName>`, no `author` attribute), change
  the `PER-FAMILY` block: `FAMILY` (PascalCase internal name: the MWDB config family becomes `config:<FAMILY>`), the constants, and
  the body of `extract()`;
- in `<familyname>_maco_extractor.py`, change `from .<familyname>_extractor import ...`, the `AUTHOR`/`LAST_MODIFIED`/`YARA_RULE`,
  and the MACO class name and docstring.
Keep it cleanly and lightly commented (names and structure over comment blocks).

Test the core on a small file you generate yourself (`tests/make_fixture.py` in your folder, written under `tests/`), never on a
sample alone. The parser id is
`somesota.<familyname>.<familyname>_maco_extractor.<Class>`.

## 3. Code guidelines (what makes it loadable by karton-config-extractor)
| Rule | Why |
|---|---|
| The **core** holds `extract(data) -> dict \| None` and the CLI; the **wrapper** holds exactly one MACO class, written `class Name(Extractor):` on one line | the library discovers the class in the wrapper; the core carries the logic |
| Keep the wrapper's guarded import: `from maco.extractor import Extractor` in `try`, `Extractor = object` in `except ImportError` | the wrapper needs maco; the core (and its CLI) must import without it |
| The wrapper imports the core **by a relative import**: `from .<familyname>_extractor import extract, FAMILY, ...` | the service loads the wrapper under a dotted package name, so a plain `import <family>_core` would not resolve; a relative import does, and (with no `__init__.py` in the folder) the library does not rewrite the file |
| `family`, `author`, `last_modified` and `yara_rule` set on the class (yara-x syntax, never `global`) | MACO refuses the class without the first three; the lab refuses it without a rule. Both show as `parser not usable` at startup |
| `extract(data)` returns a dict in MACO field names, or `None` when not yours; name it **`extract`**, never `extract_config` | the CLI prints it and `run()` validates it |
| Use the model fields that fit: `http` (`uri`, `hostname`, `protocol`, `usage`), `tcp`, `encryption` (`algorithm`, `key`, `seed`), `campaign_id`, `version`, `decoded_strings`, `password`...; everything else in `other`; no value stated twice (no `other["raw"]` copy of model fields) | analysts and MWDB read the standard fields (MACO best practice); a duplicate only bloats the config |
| Values are JSON types (str, int, list, dict); bytes as hex strings | the model and MWDB store JSON; a model over `CONFIG_EXTRACTOR_MAX_CONFIG_BYTES` or with the keys `in-blob`/`store-in-gridfs` is dropped |
| Both files importable with no side effect: no work, print or file access at import; the CLI under `if __name__ == "__main__"` in the core | the service imports both files |
| No relative import other than the wrapper→core one, and keep the folder free of `__init__.py`. Import libraries normally at the top of the file; every third-party import is pinned in `requirements.txt`; a library the lab does not use yet is a question for the user first | the folder must stay a plain (non-package) directory so the library imports it cleanly; the service installs `requirements.txt` into the folder's own environment, so an import that is not pinned there fails at start. Libraries already in use: `pefile`, `lief`, `capstone`, `dnfile`, `malduck`, `yara-python`, `yara-x`, `pycryptodome(x)`, `cryptography`, `pyelftools` |
| No Karton, Docker or MWDB import; no path like `/app`; no environment variable needed | the same files run on a plain machine |
| Bound every loop and read that depends on input values; `run()` reads at most `MAX_INPUT_BYTES + 1` | one hostile file must not hang or exhaust memory (the service kills a parser after 30 s) |
| No network, no fetch of a URL found in the input (Rule 1), no execution, no file write, no print of config values outside the CLI | Rule 0 and Rule 1; the mount is read-only |
| No file name starting with `test_`, ending in `.py.disable`, or in a `deprecated` folder | the service skips those |
| Tests use files you generate, never a sample | Rule 0 |

## 4. Move it to the service
Put the folder under `modules/extractors/<org>/<familyname>/`. The service mounts `modules/extractors/<org>` read-only;
restarting `karton-config-extractor` registers the new class: its startup log shows `parser somesota.<familyname>.<familyname>_maco_extractor.<Class>:
family <FAMILY>, yara rule yes (MACO extractor)` and the usable count up by one, `0 not usable`. The core file carries no MACO
class, so the library does not register it (it is imported only by the wrapper). Details and limits:
`mwdb/services/config-extractor/README.md` of the infra repository. This template folder is never mounted, so it is not registered.
