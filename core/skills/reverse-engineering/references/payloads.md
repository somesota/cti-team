# Payloads and other stages

A sample that carries, decrypts or fetches another file is analysed up to the handover: how its
own code obtains the payload, decrypts it and passes control. The payload is another sample,
with its own first look and its own questions.

## What the sample expects
Before any artifact exists, the code says what the payload must be:

| Read in the code | Example |
|---|---|
| Format | A PE mapped by a reflective loader, raw code entered at an offset, a .NET assembly given to `Assembly.Load`, a script written to disk |
| Architecture | From the stage itself and from how it calls the payload |
| Size used | The length passed to the decryption, the allocation, the copy |
| Handover target | Entry point, an export by name or hash, a fixed offset |
| What is passed | Stack arguments, registers, a structure, a command line |

This is what a decrypted artifact is checked against.

## Checking an artifact
An artifact stored with `cti-team sample add` is opened in the native tool as data (a PE, or a
raw blob with the handover architecture: see [ghidra.md](ghidra.md)).

**Validity**, at the handover target: coherent code over a bounded window (no invalid opcode,
no junk run, branches inside the buffer); for a PE, headers and entry point; and agreement with
what the sample expects (does the code at the target read the arguments the stage pushed?). The
result is `valid`, `invalid` (with the failing evidence) or `not established` (with the reason).

`invalid` says the recipe is wrong: the stage's decryption is re-examined (key, offsets,
chunking, tail, order of operations). An artifact whose hash agrees with a script's output is
not checked by that: both can share one mistake.

**Triage**, enough to say what comes next: format, architecture, entropy per region, the first
instructions at the handover and the technique they show (GetPC, PEB walk, API hashing,
decryption loop, reflective loading), embedded `MZ`/`PE` or other markers with their offsets.
Configuration, C2 and capabilities belong to the payload's own analysis.
