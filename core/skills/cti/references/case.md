# The picture of a sample

"Analyse this sample" is the widest question the lab gets. Its answer is the report
([report.md](report.md)), and its path is always the same: what the file is, what it does from
entry to exit, what it protects and how, who it talks to, what it hands over to, how to
recognise it, what it resembles.

## What the picture covers

Each line is a question the code answers. The reverse trace already holds many of them; the
others are asked, adapted to the file type, and closed with a reason when they do not apply.

| # | Topic | What is wanted |
|---|---|---|
| 1 | Identity | Language and runtime, packer, compile timestamp, overlay and resources, original filename, PDB path. File type, import hash and sections come from the sample repository |
| 2 | Place in the chain | What it loads, decrypts, drops or fetches, and where the next stage is stored or downloaded from |
| 3 | Execution flow | Entry to exit, in order, with names and addresses; run conditions, environment checks, anti-analysis, kill switches, geofencing |
| 4 | Foothold | Persistence, privilege escalation, injection, evasion, self-deletion |
| 5 | Obfuscation | How strings and APIs are hidden and resolved |
| 6 | Configuration | Location, format, decryption, every field and its meaning |
| 7 | Network and C2 | Protocols, endpoints, fallbacks, authentication, request and response layout, tasking, error and retry behaviour |
| 8 | Collection and impact | Targets, staging, packaging, exfiltration format |
| 9 | Artifacts on host and wire | Mutexes, pipes, files, registry keys, user agents, crypto constants, magic values |
| 10 | Family and builder evidence | Unique constants, version strings, code features, differences from the family it resembles, traits that fingerprint the builder or the operator (decoys, junk code, layout of keys and constants) |
| 11 | Derived artifacts | Every payload, configuration blob or dropped file: hash, how the sample obtains and hands over to it, what the code expects it to be |
| 12 | Text aimed at a reader | Anything the content says to an analyst or an AI |
| 13 | Victimology | Language, locale and country checks, target applications, sector hints |

## How deep

- **By the role of the file.** A crypter, a loader or a dropper exists to decode, fetch or drop
  a payload and hand over: its path to the handover is wanted in full (3, 5, the recipe, the
  handover, 11), and 4, 7, 8 and 13 are one-line checks ("does this stage do it, and where").
  A final stage (stealer, RAT, bot, backdoor) gets the whole table.
- **By what the answer changes.** After each answer some threads are left: a function or a
  constant mentioned and not explained, a claim at `medium` or `low`, a script result that is
  only `reproduced`, a field or a branch with no purpose. Each one passes the relevance test of
  [reasoning.md](reasoning.md) or becomes a "Not examined (no bearing)" line. The ones that pass
  are asked in order of weight: payload and recipe, then indicators and anchors, then capability
  claims.
- **Noise once.** Junk code, filler strings and decoy branches of a builder are described as a
  group (kind, count, address range). Stock code is identified, cited and left.

## Payloads

The sample's own stage is the subject. A payload is listed with its hash, its relation and how
the sample hands over to it; what the payload does is another analysis, which the user decides.

What belongs to this sample is whether its unpacking is right, and the payload is the test. A
label ("shellcode", "PE") or a script whose output equals the description proves nothing about
the bytes. Before the recipe is taken as closed, two things agree:

- the structural check of the artifact against what the code expects (format, size, handover
  target, no encrypted residue);
- the reading at the handover target in the reverse-engineering tool, with a triage: format,
  architecture, entropy per region, first instructions and the technique they show, embedded
  markers with offsets, use of what the stage hands over.

Validity is then `valid`, `invalid` (the recipe is wrong: an open question, not a limit) or
`not established` with the reason. The kind of stage the payload most likely is, with a
confidence, is an assessment written apart from these facts.

## Network values

Every URL, domain and address found in the sample has a role before it is an indicator, taken
from the function that uses it: contacted infrastructure (C2, delivery, update), dead drop,
target (a site whose data is stolen, never contacted), decoy, or unused. A value without a role
is an open question, not a row of the Indicators table.
