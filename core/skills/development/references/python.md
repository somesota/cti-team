# Python toolset

## Code that reads sample data
It runs in the sandbox image (see `sandbox.md`), with the image's Python and its pinned
libraries. The list and the versions are in `sandbox-env/requirements.txt`.

| Need | Library |
|---|---|
| PE headers, sections, RVA and offset, read by virtual address, imports, resources, overlay | `pefile` |
| ELF, Mach-O, malformed PE | `lief`, `pyelftools` |
| Find instructions and their operands | `capstone` |
| .NET metadata, user strings, resources | `dnfile` |
| Standard ciphers, RC4 included | `Cryptodome`, `cryptography` |
| Anchor a parser on a rule's match offsets | `yara`, `yara_x` |
| Vectorised key search on the CPU | `numpy` (proof scripts only) |
| Emulate a routine of the sample on bytes the script maps (a string decoder, a key schedule) | `unicorn` (proof scripts only) |
| Office macros, shortcuts, AutoIt, frozen Python, `.pyc` | `oletools`, `LnkParse3`, `autoit-ripper`, `PyInstaller.archive.readers`, `xdis` (proof scripts only: the pipeline image does not ship them) |

A library that is not in the image is the user's decision: it is pinned in the image and in the
pipeline lock together, then the image is rebuilt. The sandbox has no network, so an install at
run time does not work.

- **Dependencies of a portable tool:** `requirements.txt` with exact pins, one comment per line
  naming the file and the use. No `pyproject.toml` and no `__init__.py` in a tool folder: the
  service that loads it decides the format (see `portable-tools.md`).
- **Tests:** `--selftest` in a proof script; `tests/make_fixture.py` and `tests/check_extractor.py`
  in a portable tool. Test data is generated, with no sample bytes in it.
- **Command line:** `argparse`, the input file as a positional argument, JSON on stdout, logs
  and errors on stderr, a documented exit code per outcome.
- **Typing:** type hints on every function. In a portable tool, keep `Optional[...]` and
  `List[...]` from `typing` and do not add `from __future__ import annotations`: the loader then
  drops the parser silently.

## Code that reads no sample data
A helper project of its own (a converter, a report generator, a client of a service) is a normal
Python project:

| Topic | Choice |
|---|---|
| Project and environment | `pyproject.toml`, managed with `uv` (`uv init`, `uv add`, `uv run`, `uv lock`) |
| Layout | `src/<package>/`, `tests/` |
| Lint and format | `ruff check` and `ruff format` |
| Tests | `pytest`, one behavior per test, named after what it proves |
| Entry point | `[project.scripts]` |
| Dependencies | as few as possible; the standard library first |
