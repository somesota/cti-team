# PIR-<NN>: <the question, one sentence>

<!-- The report of one standing question across cases: what the user reads. It is the state
     today, rewritten at each pass, with no history and no working notes (they are in
     pir-trace.md). The answer first; then the explanation, for a reader who knows the field
     but not these cases. Sections are named by their content and adapted to the question: a
     heading that does not serve the question is removed. Writing as in a case report
     (references/report.md). Network values are defanged. -->

| Field | Value |
|---|---|
| Question | <the question, verbatim> |
| Opened | <YYYY-MM-DD> |
| Status | open \| paused \| closed (date, reason) |
| Scope | <a limit the user set (families, period, cases), or "all cases"> |
| State as of | <YYYY-MM-DD> |
| Material read | <cases read / cases that bear on the question; repository searches; knowledge base; detection rules> |
| Reasoning path | <the links in one line each: the key question, how it was closed, at which confidence> |
| Question as read | <only when the question could be read two ways: the reading taken, and the one left out> |

## Answer

<the answer, in a few sentences a reader can stop at: what is established, at which confidence,
across how many cases. With nothing collected: that the lab holds nothing on the question, and
the kind of case that would bring some>

## Analysis

<!-- The line of reasoning behind the answer, along the path: one section per link or group of
     links, each with its claim, its evidence (pointers), the inference and the confidence.
     Nothing off the path. Shapes that fit the usual questions, to adapt:
     - a recipe: a flowchart, one row per step (input, operation, key or constant, output,
       pointer), a worked example on real values, what varies between builds or families, the
       script that reproduces it;
     - a protocol: one sequenceDiagram, one row per message, the constants, the variants;
     - a strategy (hunting, detection, triage): the pivots or rules in a table (seed or anchor,
       where to look, expected yield, false positives), their order, what each one misses;
     - a comparison: one table, a row per case or family and a column per trait, then what the
       differences mean;
     - a judgement between competing answers: the reasoning, then the hypotheses and the
       diagnostic matrix copied from ach.md with the same IDs. -->

## Intelligence collected

<!-- What the answer rests on. Intelligence, not data: one item is one statement about the
     question, with a pointer to the evidence, which stays in the case. -->

| ID | Link | Source (case, repository, knowledge base, rule, hunt) | What is known | Type (fact \| assessment \| external claim \| absence) | Confidence | Pointer |
|---|---|---|---|---|---|---|
| I1 | L<n> | | | | | |

## What is not known

<!-- Every link closed as not determinable or assumed, every family or route with no case,
     every claim that rests on a single build, and what the next cases should answer. -->

| # | What is not known | Affects | What would settle it |
|---|---|---|---|
| U1 | | | |
