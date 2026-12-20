# Analysis of competing hypotheses

An ACH tests several answers to one question against all the evidence at once, so that the
conclusion rests on the evidence that separates the answers, not on the first answer that fits.

It is for a question with several competing answers that only the evidence can separate, or a
contested or low-confidence judgement: "same developer or same builder", "which family", "who
is targeted". A question that asks to describe, explain, compare or build needs none. A
descriptive question with one contested point gets an ACH on that point only.

One file per target, from the template [templates/ach.md](templates/ach.md):
`cases/<sha256>/ach.md` or `pirs/PIR-<NN>/ach.md`. It is revised in place when new
intelligence arrives; a hypothesis keeps its ID, and nothing is deleted.

The frame and the discipline are those of [reasoning.md](reasoning.md): one question, the
evidence that separates, one next step at a time.

## The steps

| Step | What |
|---|---|
| 1 | Collect the available intelligence on the question |
| 2 | Develop the hypotheses from it |
| 3 | Diagnostic matrix: every piece of evidence against every hypothesis |
| 4 | Refine the matrix |
| 5 | Prioritise the hypotheses |
| 6 | Evidentiary dependence |
| 7 | Assessment |

**1. Collect.** No hypothesis is written before this is done. One item is one thing that is
known and bears on the question: a fact, an assessment of a report, an external claim, or an
absence (something looked for and not found, with where). A configuration or a table of
indicators is data; what it tells about the question is the item. Each has its pointer, its
type and its confidence. The material: the tags, relations and extracted configurations of the
sample repository, the extractors and detection rules of the lab, the knowledge base, the
reports, traces and hunts of the cases. Keep what contradicts the obvious answer, and the
absences. With nothing collected, no hypothesis is invented: the assessment says the lab holds
nothing on the question and which kind of case would bring some.

**2. Hypotheses.** Three to five, each one a complete answer that can be wrong, no two true
together, each naming the items it comes from. Evidence left without a hypothesis that it
supports is the sign of a missing one; more than five is the sign of a question that is too
wide. Always consider deception (the traits are planted or borrowed) and "something not
listed". Unproven and disproven hypotheses stay in the file.

**3. The matrix.** One row per item, one column per hypothesis. Work across each row: "if this
hypothesis were true, would I expect to see this?"

| Mark | Meaning |
|---|---|
| `++` | Hard to explain if the hypothesis were false |
| `+` | Expected if the hypothesis is true |
| `0` | Equally expected either way |
| `-` | Unexpected if the hypothesis is true |
| `--` | Could not be seen if the hypothesis were true |

`++` and `--` need evidence at `high`. What was looked for and not determined is a gap, not a
row. A family or a route with no case is an absence about the lab's corpus, not about the wild.

**4. Refine.** A row with the same mark under every hypothesis separates nothing: it moves to
"Evidence excluded" with the reason, as do duplicates of one observation. Reread the sources
with the hypotheses in hand: what was irrelevant before may bear now. A row that no hypothesis
supports calls for a new column, and every row is marked again.

**5. Prioritise.** Down each column: `++` = 2, `+` = 1, `0` = 0, `-` = -1, `--` = -2; give
the supporting count, the contradicting count and the net. Rank by net, the least contradicted
first on a tie. States: `leading`, `plausible`, `unproven` (no supporting row), `disproven` (a
`--` at `high` that nothing explains; ranked last). The ranking is relative: say how far the
first is from the second.

**6. Dependence.** For the top two, remove one row at a time, then each group of rows from one
source: a row whose removal changes the order is **critical**. For each critical row: what its
confidence rests on, whether the adversary could plant it cheaply (strings, timestamps, names,
paths, certificates), whether it may change in time (infrastructure reassigned, a source
corrected, a corpus that gains cases). List the assumptions the ranking needs.

**7. Assessment.** Short, written last: the leading hypothesis and its confidence, the
runner-up and what separates them; the critical evidence and the assumptions; what would
change the ranking and could not be settled. For a case, also what the report says today that
this analysis does not support: the report is not changed from here, the user decides.

## Filling the gaps

The matrix is built from what is documented. Then, at each pass, the single missing piece of
evidence that best separates the two leading hypotheses is asked for: a critical row that is
only an assessment and that the code can confirm, a trait that would split two hypotheses, a
prediction of a hypothesis nobody looked for. The answer is a new row or a new confidence;
every hypothesis is weighed again (steps 4 to 7), and one line goes to Revisions. The loop
stops when the ranking no longer moves with the evidence that can still be obtained.

A hypothesis leads because the others were weakened by evidence, never because it gathered
the most rows.
