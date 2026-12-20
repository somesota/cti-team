---
name: stix
description: Build the STIX 2.1 bundle of an analysed sample for the knowledge base - one file generated from the Indicators tables and the text of the case's final report, with the sample's report, its malware, its observables and indicators, ATT&CK and Diamond objects. Use when the user asks for the STIX bundle of a case.
---

# STIX bundle

## Why the lab builds a bundle

The report of a case is read by people. The bundle is the same knowledge for the knowledge base:
the sample, what it is, what detects it, what it talks to, which files it hands over to. Once
imported, another analyst finds the C2 of this build from the family, or the family from a hash.

The work is a translation, done as a data engineer does it: what the lab established becomes
STIX 2.1, and nothing else. A fact that is not in the report is not in the bundle. A value that
is not a row of the Indicators tables is not an indicator and not an observable. No confidence
is raised.

## What a bundle holds

One file per case, every object marked `TLP:CLEAR`:

| Object | From |
|---|---|
| One `report` | The header and the Summary of `casefile.md` |
| One `malware` | The family reference, the Summary, the attribution |
| `file`, network and text observables, and their `indicator` | Every row of "Indicators of compromise" |
| `attack-pattern` and `malware uses` | The ATT&CK table |
| `infrastructure`, `targets`, `campaign`, an actor | The Diamond model and the attribution, at `medium` or higher |
| `file drops file`, `file downloads file` | The related files and the parent of the sample |

There is no YARA in it, no note, no label, no hunting indicator, and nothing of another family
but the hashes of the parent and of the payloads.

## How the work goes

1. **Check the case.** `casefile.md` exists and its status is `final`. Otherwise the sample is
   analysed first. Read the report, then the traces for context, then the earlier bundle and its
   generator when they exist.
2. **Look up the knowledge base**, read-only: the identifiers of the ATT&CK techniques of the
   report, of a named actor, of a sector or a country, and which relationship types exist
   between two kinds of object. The answers go in the trace. With no access to the knowledge
   base the bundle is built and declared not final.
3. **Generate.** The bundle is written by a script, never by hand: `build_bundle.py` reads the
   tables of `casefile.md` when it runs and holds no indicator value itself. It follows
   [references/mapping.md](references/mapping.md), [references/text.md](references/text.md) and
   [references/ids.md](references/ids.md).
4. **Validate** with a second script, `validate_bundle.py`, as
   [references/validation.md](references/validation.md) says. What it reports is fixed in the
   generator, and both run again.
5. **Rows that cannot be taken as written** are not fixed in the bundle: a row holding several
   values, a row with no confidence, a value that differs from the decoded configuration. Only
   the author of the report changes `casefile.md`. Then the two scripts run again.

Both scripts are scripts of the case: they are written and run as the `development` skill says,
in the sandbox, by a role that has a shell. They read `casefile.md` and JSON files as data, and
never a sample. The lookups of step 2 need the knowledge base's tools.

The work is done when every row of the Indicators tables is in the bundle or listed in the trace
with the decision that keeps it out, the validator passes, and the trace lists what was not
mapped and why.

## What STIX work writes

| Product | Where |
|---|---|
| The bundle: one file, rewritten at each run | `cases/<sha256>/sandbox/stix/bundle.json` |
| The generator and the validator | `cases/<sha256>/sandbox/stix/build_bundle.py`, `validate_bundle.py` |
| The trace: inputs, mapping decisions, lookups, validation output | `cases/<sha256>/traces/stix-trace.md`, from the template [references/templates/stix-trace.md](references/templates/stix-trace.md) |

Importing the bundle is the user's step. Markings, labels and every later change of the data are
managed in the knowledge base, never written back by the lab.

## References

| Read | When |
|---|---|
| [references/mapping.md](references/mapping.md) | Before writing the generator: which row and which section becomes which object and which link |
| [references/text.md](references/text.md) | Before writing any name or description: what the readers of the knowledge base see |
| [references/ids.md](references/ids.md) | Before writing the generator: identifiers, confidence values, what a second run keeps |
| [references/validation.md](references/validation.md) | Before writing the validator: the checks it makes |
