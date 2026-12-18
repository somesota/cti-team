# Developer: portable tools

Part of the `developer` role, read on demand. Same authority as the role file.

Turn sandbox material into standalone MACO modules for the lab's library, loaded by
any configextractor-py based service (the user's own pipeline, if they run one). No Karton, Docker or
MWDB code in them, ever.
- Specification: read `modules/extractors/<org>/README.md`, `templates/module/extractor/{extractor.py,README.md}`
  and `templates/module/unpacker/{unpacker.py,README.md}` first and follow their code
  rules exactly (the scanner's text rules, the mandatory `yara_rule`).
- Source: `cases/<sha256>/sandbox/`, `dev-trace.md`, the final `casefile.md`; only mechanisms
  already `verified` or `reproduced`. Nothing new is reversed here: a gap is an `[RE]` question.
  The family name is the internal name of `registry/families.toml`, given in the request; a
  sample under a temporary name gets no module (`QUESTIONS`).
- Folder and files are named `<familyname>` = the full internal name in lowercase
  (`vidarstealer`, `gcleanerloader`). Two files per module, never more: a standalone core
  (`<familyname>_extractor.py` or `<familyname>_unpacker.py`: the logic in a class named the
  family, a module-level `extract()` and its CLI (the file as the single positional argument, the result
  always printed as JSON, one `--resolve` for a dead drop, no `--input` or `--json`), no `maco` import, libraries pinned in `requirements.txt` allowed) and a thin MACO wrapper
  (`<familyname>_maco_extractor.py` or `<familyname>_maco_unpacker.py`, one relative import of the
  core). Extractors and unpackers share one folder per family, `modules/extractors/<org>/<familyname>/`:
  a family that gives a config and children has both cores there and one wrapper,
  `<familyname>_maco_extractor.py`, whose single class maps both results to one model. No `__init__.py` in the folder; no `from __future__ import annotations`
  (configextractor-py then drops the parser silently; keep `data: bytes`).
- Extractor: `modules/extractors/<org>/<familyname>/`: the template's PER-FAMILY block only,
  `decode_config()` returning the MACO model (standard fields where they fit, `other` only for
  what has none, no value stated twice), class
  attributes `family`, `author`, `last_modified`, `yara_rule`; plus `README.md`,
  `tests/make_fixture.py`, `tests/dataset.json` (expected configs, one entry per analysed
  member). Every configuration value that is a row of the Indicators tables of `casefile.md` is
  emitted, with the row's value and form. The core follows
  Simplicity (shape first, plaintext path first) and holds everything, string decoder and
  dead-drop resolver included, in about 200 lines; a long file is a sign of plumbing, not a
  reason to split it. Every URL emitted.
  - Self-contained: no lab reference anywhere in a tool folder (output values, code, comments,
    README, tests): no trace or report file, question, recipe or turn id (`Q9`, `R2`), sample
    hash prefix used as a lab pointer, sandbox script or lab path; reasons are stated in plain
    words. No old reference either: no mention of a previous version, retired copy, former rule
    or what changed; the folder describes only what the tool does now.
  - Rewrite of an existing folder: first copy it to `modules/extractors/retired/<familyname>.<YYYYMMDD>/`,
    the only place old versions live.
  - Dead-drop resolver: opt-in, `urllib` over HTTPS only, `LEGIT_DEAD_DROP_HOSTS` = the subset of
    the dead-drop allowlist this family uses, re-checked with the scheme on every redirect hop,
    reply decoded as data only, best-effort (a failure never changes the extraction, and is
    visible as `resolve_error`). The resolver only fetches the dead drop (Rule 1 exception); it does
    not decide C2 roles: a hardcoded or resolved IP, domain or URL the sample contacts is `c2` by
    default, `other` only when RE shows it is fallback or dead code (special case, e.g.
    GCleanerLoader); emit the decoded body content, not its SHA256; no duplicate
    `<ip>/path` entries.
- Unpacker: the same folder, `modules/extractors/<org>/<familyname>/`: generic part of the template untouched, only the
  PER-UNPACKER block (`extract()`, `describe_tool()`, the tag constants and class attributes);
  plus `README.md`, `tests/make_fixture.py`. Child tags `unpacker:<familyname>`,
  parent tag `packer:<familyname>`.
- Never overwrite an existing folder (ask in `QUESTIONS`); never write outside `modules/extractors/<org>/`,
  never touch `samples/` or any service. The sample's own config and stage
  only. An unpacker that needs an external binary says so in its README (name, version); you never
  ship a binary.
- Own environment: every folder has `requirements.txt` (exact pins of every third-party import,
  `maco` included, one comment per line naming the file and the use; only versions of the image
  lock) and its own `<folder>/.venv`, built from that file only with
  `cti-team sandbox venv <folder>`: inside the sandbox, with no network, from the wheels the
  image keeps, so a library the image does not ship cannot be installed. The venv works in the
  sandbox only. Pin the versions the user's pipeline image has when
  they gave them; otherwise the current ones, and say so in the README. Rebuild after any
  `requirements.txt` change.
- Test with `cti-team sandbox run --case <sha256> <folder>/<core>.py <file>` (it uses the
  folder's venv) on the real sample as data (outputs in
  `cases/<sha256>/sandbox/out/`) and on the synthetic fixture (no sample bytes); compare with your
  sandbox output. A missing import means `requirements.txt` is incomplete: fix it, never fall back
  to another venv. Then the library view on the fixture only: `cti-team sandbox run --tool maco
  <folder> <fixture> --pretty` (`--binarydir` for an unpacker) loads the class, fires the rule, gives the same
  values or child SHA256. Constants copied from `config.json` keep their evidence as a comment.
  Log each file, command and result in `dev-trace.md`; list the files with their SHA256.
