# Extractor template

An extractor gives what a file of one family carries: its configuration, its payloads, or both.
A module that only unpacks is the same module with a short configuration. The template works on
a toy format (`TOYCFG1`), described at the top of `toyfamily_extractor.py`.

| File | What it is | Needs maco |
|---|---|---|
| `toyfamily_extractor.py` | The **core**, the file a person reads and runs: `extract(data)`, `extract_with_payloads(data)` and the command line | no |
| `toyfamily_maco_extractor.py` | The **MACO wrapper**: one class that maps the core's result to the model, and the `yara_rule` | yes (guarded import) |
| `requirements.txt` | Exact pins of every third-party import, `maco` included. It builds the folder's own `.venv/` | |
| `tests/make_fixture.py` | Writes the synthetic inputs | no |
| `tests/check_extractor.py` | The checks on those inputs, one named function each | no |

## What comes out

| Run | Configuration | Payloads |
|---|---|---|
| Core, no option | JSON on stdout | not written |
| Core, `--unpack <directory>` | JSON on stdout | one file each in `<directory>/<sha256>`, not executable; the place is said on stderr |
| MACO class | the model fields | the `binaries` of the model (`datatype` `payload`), with `other.parent_tags` for the input and `other.child_tags` for the payloads |

A configextractor-py based service that reads `binaries` makes each payload a child of the input
and applies the two tag lists. `other.payloads` of the configuration names each payload by the
same SHA-256.

Exit codes of the core: `0` extracted, `10` not this family, `2` usage.

## Write a new extractor
1. Copy the folder to `modules/extractors/<org>/<familyname>/`, with `<familyname>` the full
   family name in lowercase (`vidarstealer`).
2. Rename the two files to `<familyname>_extractor.py` and `<familyname>_maco_extractor.py`, and
   the import in the wrapper and in `tests/check_extractor.py`.
3. In the core, replace sections 1 to 4 (locate, read the configuration, read the payloads,
   emit) with the family's logic. Keep `extract`, `extract_with_payloads`, `write_payloads` and
   `main` as they are. A family with no payload returns an empty list.
4. In the wrapper, set the class name and docstring, `LAST_MODIFIED`, the tags and `YARA_RULE`.
5. Replace the fixtures and the checks with the family's: one generated file per code path.
6. Write the folder's own `README.md`: what the tool reads, what comes out, how to run it.

A large family may split the core into folders beside it (one file per build, shared readers),
imported with relative imports. A file that is run as a script then starts with the three lines
at the top of `tests/check_extractor.py`, which give the relative imports the folder's name.

## Run
From the workspace root, with `<folder>` the module folder:

```
cti-team sandbox venv <folder>
cti-team sandbox run <folder>/tests/make_fixture.py <folder>/tests/fixtures
cti-team sandbox run <folder>/tests/check_extractor.py
cti-team sandbox run <folder>/toyfamily_extractor.py <folder>/tests/fixtures/config_and_payloads.bin --unpack <folder>/tests/out
cti-team sandbox run --tool maco <folder> <folder>/tests/fixtures/config_and_payloads.bin --pretty --binarydir <folder>/tests/maco-out
```

The last line is the view of a service: it loads the class, fires its rule, prints the model and
writes each payload as `<sha256>.cart`. On a real sample, add `--case <sha256>` and give
`samples/open/<sha256>` as the file. The template itself runs only after it is copied under
`modules/`.

## What keeps a module loadable

| Rule | Why |
|---|---|
| Exactly one MACO class, in the wrapper, written `class Name(Extractor):` on one line; no other class with an `author` attribute | The library finds the class by its text; another spelling is silently not registered, and a second class with `author` is registered as an extractor |
| The guarded import of `maco` stays in the wrapper only | The core and its command line run without maco |
| The wrapper imports the core with a relative import, and the folder has no `__init__.py` | The service loads the wrapper under a dotted name; with an `__init__.py` the library rewrites the files |
| No `from __future__ import annotations`; keep `typing.Optional` and `typing.List` | The library then drops the parser silently |
| `family`, `author`, `last_modified` and `yara_rule` are set on the class; the rule is in yara-x syntax and is not `global` | MACO refuses the class without the first three. Without a rule the class runs on every file |
| Every file imports with no side effect; the command line is under `if __name__ == "__main__"` | The service imports the files |
| Every third-party import is pinned in `requirements.txt`, with the versions of the pipeline image | The service builds the module's environment from that file; an import that is not pinned fails at start |
| No Karton, Docker or MWDB import, no fixed path, no environment variable needed | The same folder runs on a plain machine |
| Every loop and read that depends on the input has a bound | One hostile file must not hang or fill the memory; the service stops a parser after 30 seconds |
| Values are JSON types, bytes as hex strings; model fields where they fit, `other` for the rest | The model and the service store JSON |
| The core prints the configuration on stdout and nothing else there; it writes files only with `--unpack` | The output is piped; the service mounts the folder read-only |
| No file named `test_*`, `*.py.disable`, and no `deprecated` folder | The service skips them |
| An external program (`upx`, `innoextract`) is found with `shutil.which`, run with a list of arguments and a timeout, and named with its version in the folder's README | It must exist in the service image; the folder ships no binary |
| The file, its payloads and every address in them are data: nothing is run, loaded or contacted | `safety.md`, Rules 0 and 1 |
