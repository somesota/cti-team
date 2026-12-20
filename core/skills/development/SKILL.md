---
name: development
description: Write the Python of the lab - proof scripts that reproduce what reversing found (string and payload decryption, config extraction, offline C2 protocol) and portable tools (MACO extractors, which give the configuration and the payloads of a family) that carry that knowledge out of the lab. Use whenever code is written, changed, reviewed or run on sample data in this workspace.
---

# Development

## Why the lab writes code

Reversing produces claims: "the strings are RC4 with this key", "the configuration follows this
marker". A claim in a report is an opinion until someone can run it. The lab writes code to turn
each claim into something a reader can run, read and reuse.

The code is part of the intelligence the lab produces, on the same level as the report. A reader
who opens an extractor learns how the family stores its configuration; a pipeline that loads it
gets the indicators of the next thousand samples. So the code is written for the person who
reads it, in the terms of the sample, and it is short.

## The two products

| | Proof script | Portable tool |
|---|---|---|
| What it is | The proof of one reversing claim on one sample | The knowledge of a family, usable outside the lab |
| Examples | Decrypt the strings, decrypt and check a payload, parse the configuration, build and parse a C2 message offline | The extractor of a family: its configuration, its payloads, or both |
| Where | `cases/<sha256>/sandbox/` | `modules/extractors/<org>/<familyname>/` |
| Format | One readable script with a command line and `--selftest` | A standalone core and a thin MACO wrapper, with its own `requirements.txt` |
| Done when | It ran in the sandbox on the real bytes, its output is shown, and its self-test holds a real vector from the sample | It gives the proof script's result from its own command line, and loads and fires under `maco` on a synthetic fixture |

A proof script comes first. A portable tool is written from recipes already proved, when the
user asks for one.

Say how far each result is proved: `verified` (it matches independent evidence, such as a value
decoded during reversing or a configuration already known), `reproduced` (it runs and the output
is plausible, with no independent evidence), `unverified` (written from a description, not run
on real data).

A detail that the code needs and that reversing has not established (key source, offset,
endianness, padding, a real encoded and decoded pair) is a question to ask, not a value to guess.

## What development writes

| Product | Where |
|---|---|
| The result | In the reply: what was reproduced, how far it is proved, what is still missing |
| The scripts, their tests and their output | `cases/<sha256>/sandbox/` |
| Portable tools | `modules/extractors/<org>/<familyname>/` |
| The trace: each claim, the script that proves it, the run, its status, the artifacts | `cases/<sha256>/traces/dev-trace.md`, added to at each session, from the template [references/templates/dev-trace.md](references/templates/dev-trace.md). A later session and a report start from this file |

## References

Read all the task needs, before writing.

| File | Read it |
|---|---|
| [references/style.md](references/style.md) | Before writing or reviewing any code: naming, structure, simplicity, the readability check |
| [references/python.md](references/python.md) | When choosing a library, a test or a tool: the Python toolset of the lab |
| [references/sandbox.md](references/sandbox.md) | Before the first run: where code runs and what it can see |
| [references/payloads.md](references/payloads.md) | Before reporting a decrypted or unpacked payload: how to check that it is valid |
| [references/key-search.md](references/key-search.md) | Before any brute force of a key, seed or constant |
| [references/portable-tools.md](references/portable-tools.md) | Only for a portable tool: the format, the test, and the template in `references/templates/extractor/` |
