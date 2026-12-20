---
name: reverse-engineering
description: Read a sample statically and say what it does, with evidence - first look by file type (native PE or ELF, Go, Rust, .NET, installers and archives, shortcuts and scripts), disassembly and decompilation in the lab's tools, decryption recipes described so that they can be coded, payloads checked at their handover, comparison with a known build. Use whenever a question is answered from the code or the bytes of a sample or of an artifact.
---

# Reverse engineering

## Why the lab reverses

A sample is a set of questions: what is it, what does it start, where is its configuration, who
does it talk to. Reversing answers them from the code and the data of the file, read statically.

An answer is worth what its evidence is worth. "It decrypts its strings with RC4" is an opinion;
"`FUN_00403a10` at `0x403a10` is RC4, key at file offset `0x1f200`, 16 bytes; `0x4a21…` decodes
to `"Mozilla/5.0"`" can be checked by someone else, and coded. Everything the lab produces later
(proof scripts, extractors, detection rules, the report) stands on these references.

## What an answer holds

| Part | Content |
|---|---|
| Answer | Short and factual, in the terms of the question |
| Evidence | The program's SHA256, then function and address, file offset, string, constant or field, as the tool shows them |
| Confidence | `high` (read in the code, from end to end), `medium` (read in part, the rest inferred), `low` (inferred from signs) |

The three things a reader must be able to tell apart: **examined** (with its evidence),
**searched, not found** (with how it was searched) and **not examined**. Something noticed and
not explained (a function, a constant, a string, a field) is listed as such: it is often the
next question.

What only execution would show is answered "cannot be determined statically", with the reason.

## How the work goes

1. **First look, by file type.** The type comes from the file's own structure (first bytes, the
   tool's loader), not from its name. It decides the route:

   | The file is | Read |
   |---|---|
   | A native PE or ELF (C, C++, Go, Rust, Nim) | [references/first-look-native.md](references/first-look-native.md) |
   | A .NET assembly | [references/first-look-dotnet.md](references/first-look-dotnet.md) |
   | An installer, an archive, a self-extractor, a frozen program | [references/first-look-containers.md](references/first-look-containers.md) |
   | A shortcut or a script | [references/first-look-scripts.md](references/first-look-scripts.md) |

   A file that is two things (an installer holding a Go binary) takes the outer route first; the
   inner file is a payload, with its own first look.
2. **Overview before detail.** Structure, imports, strings, the function list by size and by
   number of references. Then the flow from the entry point, and depth only where a question
   asks for it.
3. **Depth follows the role of the file.** For a crypter, a loader or a dropper, the path to the
   handover is read in full and the rest gets one line. Stock code (a runtime, a library, an
   installer engine, a legitimate host binary) is identified, cited and not reversed.
4. **Name as you read.** A function understood is renamed and commented in the tool: the project
   is the working memory of the analysis, and the next opening starts from it.

## What reversing writes

| Product | Where |
|---|---|
| The answers | In the reply, each with its evidence and confidence |
| Names, comments, types | In the tool's project, saved when the program is closed |
| The trace: the first look, the flow with names and addresses, each recipe, the artifacts, the open points | `cases/<sha256>/traces/reverse-trace.md`, added to at each session, from the template [references/templates/reverse-trace.md](references/templates/reverse-trace.md). A later session, a proof script and a report start from this file |
| Payloads and embedded files | Stored samples (`cti-team sample add`), with hash, size, type and how the sample hands over to them |

## References

| File | Read it |
|---|---|
| [references/ghidra.md](references/ghidra.md) | Before the first tool call on native code: how Ghidra is opened, used and closed |
| [references/repythonnet.md](references/repythonnet.md) | Before the first tool call on a .NET assembly: how RePythonNET is started, used and stopped |
| [references/sandbox.md](references/sandbox.md) | Before the first look: the static tools of the sandbox and quick checks in Python |
| [references/recipes.md](references/recipes.md) | When a decryption, a decoding or a protocol is described: what the description must hold to be coded |
| [references/payloads.md](references/payloads.md) | When the sample holds or fetches another stage: what it expects, and the check of a decrypted artifact |
| [references/comparison.md](references/comparison.md) | When the sample is compared with a known build of a family |
