# Analysis of competing hypotheses (<sha256 first 12 | PIR-NN>)

<!-- cti-analyst-maintained, on the user's request only (procedure: the `cti-ach` reference of
     the role). Stored as cases/<sha256>/ach.md or pirs/<slug>-ach.md. Revised in place on each
     new call: every hypothesis is re-evaluated, IDs never change, nothing is deleted.
     Defang URLs, domains and IPs. Sample content is quoted as a claim (Rule 1). -->

| Field | Value |
|---|---|
| Target | <case SHA256 \| PIR-NN and slug> |
| Question | <the single question, verbatim when the user gave it> |
| Sources read | <casefile.md, traces, hunts, config.json \| PIR file and the cases of its matrix> |
| Last revision | <YYYY-MM-DD> |

## Assessment
<!-- Written last. Leading hypothesis and confidence; runner-up and what separates them; the
     critical evidence and assumptions with their confidence; what would change the ranking. -->

## Hypotheses
<!-- Mutually exclusive answers to the question. Unproven and disproven ones stay. -->

| ID | Hypothesis | Origin (cti-trace H-ID, report verdict, external claim, new) | State | Rank |
|---|---|---|---|---|
| A1 | | | leading \| plausible \| unproven \| disproven (by E<n>) | |
| A2 | | | | |

## Diagnostic matrix
<!-- Marked across each row. `++` strongly supports, `+` supports, `0` neutral, `-` does not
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
<!-- What RE could not settle, and what is not RE's to answer: leads for the user. -->

| # | Observation or question | Would move | Who could answer (RE: asked and not settled, DEV, hunt, user, time) |
|---|---|---|---|
| 1 | | | |

## Revisions

| Date | What came in | What moved (marks, ranks, states, new or merged hypotheses) |
|---|---|---|
| <YYYY-MM-DD> | first analysis | |
