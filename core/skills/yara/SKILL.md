---
name: yara
description: Write and prove the YARA rules of an analysed sample - family, campaign and behavior rules built on the verified anchors of the case's report, validated on the sample. Use when the user asks for YARA rules or detection rules of a case.
---

# YARA rules

## Why the lab writes rules

A report says what a sample is. A rule finds the next one: another build of the family, another
file of the same operation, another program with the same behavior. The lab writes rules as a
detection engineer does: every string and every byte of a rule is a fact the analysis verified
in this sample, never a guess and never a copy of a public signature.

## What a rule file holds

One file per case, with rules on three levels:

| Level | It catches | It stands on |
|---|---|---|
| `family` | Other builds of the family | What the code needs whatever the build: an algorithm's constants, a decoding routine, the names of protocol or configuration fields |
| `campaign` | This build or this operation | What changes from one build to the next: a decoded configuration value, a mutex, a build identifier, a dead-drop marker |
| `behavior` | Other programs that do the same thing | A combination of imports, constants, strings and byte patterns that together mean one behavior the code shows |

A level with no verified anchor gets no rule, and the trace says why.

## How the work goes

1. **Read the case.** The report (`casefile.md`): its family reference, its attribution, and the
   Anchors table of "Detection and hunting". Then the traces of the reversing and of the
   development, and the rule file when one exists. No report: the sample is analysed first.
2. **Plan**, in the trace: for each level, what the rule must catch and which anchors carry it,
   each anchor with its source and whether it changes from build to build.
3. **Write** the rules the verified anchors allow, as [references/rules.md](references/rules.md)
   says.
4. **Ask for a missing anchor**, and only that. The reverse engineer gives the bytes of a
   routine with the build-dependent ones marked, a constant, a set of APIs. The developer gives
   what must be computed, such as the form of a decoded value as it sits in the file. A new
   anchor goes in the Anchors table of the report before a rule uses it.
5. **Prove** the file on the sample, as [references/validation.md](references/validation.md)
   says. The commands need a shell: a role that has none asks the developer to run them and to
   return their output as it is. Any change of the file needs a new proof.
6. **Report.** Fill the rules table of "Detection and hunting" in `casefile.md`: rule, level,
   confidence, what it catches, then the validation line and the limits. A rule is never copied
   in the report: the file is named.

The work is done when the file compiles, every rule matches the sample, the over-match scan is
done, and the trace lists what the rules do not cover and the anchors that stay missing. An
anchor nobody could give does not block the end: the rule is written without it or dropped.

## What YARA work writes

| Product | Where |
|---|---|
| The rule file of the case, revised in place | `cases/<sha256>/yara/<sha256 first 12>.yar`, from the template [references/templates/family.yar](references/templates/family.yar) |
| The trace: plan, anchors chosen and rejected, validation output, limits | `cases/<sha256>/traces/yara-trace.md`, from the template [references/templates/yara-trace.md](references/templates/yara-trace.md) |
| The rules table, the validation line and the limits | "Detection and hunting" of `cases/<sha256>/casefile.md` |

Payloads get their rules in their own case. Putting a rule in a detection pipeline is the user's
step: the file is copied from the case.

## References

| Read | When |
|---|---|
| [references/rules.md](references/rules.md) | Before writing a rule: the three levels, names, format, comments |
| [references/validation.md](references/validation.md) | Before proving the file: the commands, and how to read what they return |
