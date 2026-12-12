# PIR: <the question, one sentence>

<!-- Copied to pirs/<slug>.md by the user. A permanent PIR (permanent information
     request) is one standing question across cases and reports: one specific complement of
     information, never a theme. The user owns the header, the match criteria and the
     sub-questions; CTI writes only the matrix rows, the notes, the two conclusions and
     "What we do not know" (pirs skill). -->

| Field | Value |
|---|---|
| ID | PIR-<NN> |
| Status | open \| paused \| closed (date, reason) |
| Opened | <YYYY-MM-DD>, by the user |
| Question | <the single question this PIR answers> |
| Why | <what the answer is used for: a rule, a writeup, a decision> |

## Match criteria
When a case feeds this PIR. Observable in the sample's own stage, decidable statically.

- <criterion, for example: the sample reads `os_crypt.app_bound_encrypted_key`>

## Sub-questions
The columns of the matrix. Each one is closed and answerable per case.

| ID | Sub-question | Expected answer |
|---|---|---|
| Q1 | | yes / no / value / form |
| Q2 | | |

## Matrix
One row per matching case. A cell is a verdict and a pointer to the evidence in that case
(trace and entry); the evidence itself stays in the case. Verdicts: an answer (`yes`, `no`, a
value), `unknown` (not looked at yet), `n/a` (does not apply to this case), `static-limit`
(cannot be determined statically, reason in the notes).

| Case (SHA256 first 12) | Family | Pass (date) | Q1 | Q2 |
|---|---|---|---|---|
| | | | | |

## Notes
Dated, one line each: a static limit and its reason, a contradiction between cases, a
sub-question that no longer fits (a proposal to the user, never a silent change).

## Answer so far
The CTI conclusion: what the matrix says about the question and what separates the families.
<two or three sentences across the matrix, with the count of cases behind them; rewritten by CTI
after each new row>

## Detection conclusion
The defender's conclusion: what the matrix gives to detect, and where. Rewritten by CTI after
each new row, from the cells only; it names rules and telemetry, it does not change them.

| Marker | Where it is visible | Holds across | Use | Covered by |
|---|---|---|---|---|
| <marker from the matrix> | at rest packed / unpacked, in memory, at call time, runtime telemetry | all cases / a route / a family / a build | detection only, family attribution, hunting lead | <lab rule or telemetry source, or "gap"> |

<then, in a few lines: the anchor that crosses families, the blind spots (packed stages,
encoded or per-build values), and the confounders that produce the same signal>

## What we do not know
Rewritten by CTI after each new row. Everything the conclusions above cannot claim: every
`unknown`, partial and `static-limit` cell, every place, route or family with no case, every
claim that rests on a single build or on inference. A conclusion never says more than the
cells; what is missing is listed here, never left silent.

| # | What is not known | Kind | Affects | What would settle it |
|---|---|---|---|---|
| U1 | | unknown (a new static question would settle it) / static-limit / no case / user decision | <rows and cells, or the part of a conclusion> | <the question, the case or the observation needed> |

