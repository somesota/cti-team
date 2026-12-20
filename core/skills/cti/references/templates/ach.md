# Analysis of competing hypotheses (<sha256 first 12 | PIR-NN>)

<!-- The method is in references/ach.md. Revised in place when new intelligence arrives: every
     hypothesis is weighed again, IDs never change, nothing is deleted. Network values are
     defanged. Sample content is quoted as a claim. -->

| Field | Value |
|---|---|
| Target | <case SHA256 \| PIR-NN> |
| Question | <the single question, verbatim when the user gave it> |
| Sources read | <repository tags and configurations, detection rules, knowledge base, reports, traces, hunts; for a PIR, also pir.md> |
| Last revision | <YYYY-MM-DD> |

## Assessment
<!-- Written last. Leading hypothesis and confidence; runner-up and what separates them; the
     critical evidence and assumptions with their confidence; what would change the ranking. -->

## Intelligence collected
<!-- Step 1, before any hypothesis: what is already known that bears on the question.
     Intelligence, not data: one statement per item, with its pointer. For a PIR this table is
     in pir.md ("Intelligence collected", items I<n>) and is not repeated here. -->

| ID | What is known | Type (fact \| assessment \| external claim \| absence) | Confidence | Pointer |
|---|---|---|---|---|
| I1 | | | | |

## Hypotheses
<!-- Step 2. Mutually exclusive answers to the question, developed from the intelligence
     collected: each names the items it comes from. Unproven and disproven ones stay. -->

| ID | Hypothesis | Developed from (I IDs, a hypothesis of the trace, a report verdict, an answer of the user) | State | Rank |
|---|---|---|---|---|
| A1 | | | leading \| plausible \| unproven \| disproven (by E<n>) | |
| A2 | | | | |

## Diagnostic matrix
<!-- The rows are the intelligence collected (for a PIR: the I IDs of pir.md). Marked across each row. `++` strongly supports, `+` supports, `0` neutral, `-` does not
     support, `--` strongly unsupports. `++` and `--` only on evidence at high.
     Type: fact | assessment | external claim | absence. -->

| ID | Evidence | Type | Confidence | Pointer | A1 | A2 | A3 |
|---|---|---|---|---|---|---|---|
| E1 | | | | | | | |

## Evidence excluded
<!-- Every row taken out of the matrix, never deleted. Reason: non-diagnostic (same mark under
     every hypothesis) | duplicate of E<n> | out of scope | not reliable enough to mark. -->

| ID | Evidence | Pointer | Reason | Excluded on |
|---|---|---|---|---|
| | | | | |

## Prioritisation
<!-- Read down each column. ++ = 2, + = 1, 0 = 0, - = -1, -- = -2. Rank by net; tie: least
     contradicting evidence first; disproven last. The ranking is relative. -->

| Rank | Hypothesis | Supporting (rows) | Contradicting (rows) | Net | State |
|---|---|---|---|---|---|
| 1 | | | | | |

## Evidentiary dependence

| Critical evidence | Why it is critical (what moves without it) | Confidence, and what it rests on | Plantable by the adversary | May change in time (how) |
|---|---|---|---|---|
| E<n> | | | yes \| no \| costly | |

Assumptions the ranking needs:
- <assumption, and what would show it is false>

## What would change the ranking
<!-- What could not be settled from the samples the lab holds: leads for the user. -->

| # | Observation or question | Would move | What could answer (asked and not settled; a new analysis, a hunt, the user, time) |
|---|---|---|---|
| 1 | | | |

## Revisions

| Date | What came in | What moved (marks, ranks, states, new or merged hypotheses) |
|---|---|---|
| <YYYY-MM-DD> | first analysis | |
