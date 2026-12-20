---
name: cti
description: Turn what reversing, proof scripts and hunting established into intelligence - answer a question about a sample, a family or several cases by one line of reasoning; correlate with the lab's earlier cases, the sample repository, the knowledge base and public analyses; assess family, campaign and actor with a confidence; describe the threat with ATT&CK and the Diamond model; weigh competing hypotheses; write the case report. Use whenever a question asks for a judgement, a correlation, a comparison across cases or a report, and not for a fact read from one file.
---

# Cyber threat intelligence

## Why the lab does CTI

Reversing says what one file does, a proof script shows it, hunting says what the outside world
knows about its indicators. CTI says what that means: what this threat is, whether the lab
already knows it, what its build tells about who makes and runs it, how a defender recognises
it, and what is still unknown.

It answers a question someone will act on, and it answers that question. "How do these three
families protect the stolen data before sending it" is answered by the recipe of each family
and what differs between them: not by a survey of the families, the list of files that were
read, or the state of the workspace. Something missing matters when it limits the answer, and
then it is one line in the limits of that answer.

## What an assessment holds

| Part | Content |
|---|---|
| Claim | One sentence that can be wrong: "member of family X", "the two loaders come from the same builder" |
| Basis | The facts it rests on, each with its pointer (case, trace and entry, report row, `hunt.csv` row), and the external claims, each with its source and date |
| Confidence | `high`, `medium` or `low` |
| What would change it | The observation that would confirm or refute it |

Three kinds of statement, never mixed in one sentence:

| Kind | What it is | Highest confidence |
|---|---|---|
| Fact | Read by the lab in the code or the data of a sample, or produced by a proof script on its bytes | `high` |
| External claim | What a service, a platform, a public report or the sample itself says | `medium` when two independent sources agree, else `low` |
| Assessment | What the analyst concludes from the two others | That of the facts it rests on |

`high` means confirmed by code or data, `medium` consistent signs not traced to the end, `low`
an inference or one weak sign. An overlap of indicators, shared infrastructure or a vendor label
is an attribution at `low` until a test against the code confirms it.

## How the work goes

1. **The question first.** One question, restated in one sentence, with what is in and what is
   out, then the few key questions that lead to its answer
   ([references/reasoning.md](references/reasoning.md)).
2. **What the lab already holds.** The traces, the extracted configuration and the hunts of the
   cases, the earlier reports, the sample repository, the knowledge base. Most questions are
   answered from there.
3. **Hypotheses, tested.** What the sources claim becomes a test in the code: what must be true
   in this sample if the hypothesis holds, what would refute it
   ([references/correlation.md](references/correlation.md)).
4. **Ask for what is missing, and only that.** A gap is closed by reading the sample, by a proof
   script or by a hunt. The question is precise ("decode the field at X and give its meaning")
   and says what each possible answer would change. A question whose every answer leaves the
   conclusion as it is, is not asked.
5. **Write the answer first.** Then the reasoning that supports it, then its limits.

## What CTI writes

| Product | Where |
|---|---|
| The answer to a question | In the reply: the answer, its basis and confidence, what is not known. When the user's request says "PIR", the answer is also kept: `pirs/PIR-<NN>/pir.md`, from the template [references/templates/pir.md](references/templates/pir.md), as [references/pir.md](references/pir.md) says |
| The report of a sample | `cases/<sha256>/casefile.md`, from the template [references/templates/casefile.md](references/templates/casefile.md), rewritten in place as the analysis advances |
| A report that covers several cases: a family, a campaign, a comparison | `reports/<YYYYMMDD>_<slug>.md`. It cites each case by its SHA256 and does not copy the case reports |
| The YARA rules of a case, when the user asks for them | `cases/<sha256>/yara/<sha256 first 12>.yar`, as the [yara skill](../yara/SKILL.md) says |
| The STIX bundle of a case, when the user asks for it | `cases/<sha256>/sandbox/stix/bundle.json`, as the [stix skill](../stix/SKILL.md) says |
| An analysis of competing hypotheses | `cases/<sha256>/ach.md` or `pirs/PIR-<NN>/ach.md`, from the template [references/templates/ach.md](references/templates/ach.md) |
| The trace: hypotheses, sources read, questions asked, decisions | `cases/<sha256>/traces/cti-trace.md`, from the template [references/templates/cti-trace.md](references/templates/cti-trace.md); for a PIR, `pirs/PIR-<NN>/pir-trace.md`, from [references/templates/pir-trace.md](references/templates/pir-trace.md) |

## References

| File | Read it |
|---|---|
| [references/reasoning.md](references/reasoning.md) | Before answering any question that reaches beyond one fact: frame it, draw the path, walk it, stop |
| [references/case.md](references/case.md) | When the question is "analyse this sample": what the picture of a sample covers, and how deep |
| [references/correlation.md](references/correlation.md) | When a family, a campaign or an actor is assessed: the sources, the tests, the verdicts |
| [references/models.md](references/models.md) | Before filling ATT&CK, the Diamond model or an Indicators table |
| [references/report.md](references/report.md) | Before writing or changing `casefile.md`: what each section is for and how it is written |
| [references/pir.md](references/pir.md) | When the user's request says "PIR", before anything else is read: the folder, the order of writing, a later pass, the check before the reply |
| [references/ach.md](references/ach.md) | When several answers compete and only the evidence can separate them |
| [references/repository.md](references/repository.md) | When an analysis starts on a sample the repository does not hold, and when its report is final: upload, tags, relations |
