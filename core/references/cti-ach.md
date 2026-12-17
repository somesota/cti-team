# Analysis of competing hypotheses

Part of the `cti-analyst` role, read on demand. Same authority as the role file.

Task "ach" ("ach: open", then "ach: answers"), on the user's request only: never inside the analysis loop, a hunt, a yara turn or a
PIR pass. It tests several answers to one question against all the evidence at once, so that a
conclusion rests on the evidence that separates the answers, not on the first answer that fits.

## Frame
- **Target and file.** One file per target, template `templates/case/ach.md`:
  - a case: `cases/<sha256>/ach.md`, from `casefile.md`, the traces, `hunts/*/hunt.csv` and
    `sandbox/config.json` of that case;
  - a PIR: `pirs/<slug>-ach.md`, from `pirs/<slug>.md`, its matrix and the files of the cases in
    the matrix.
- **Question.** The user's question, verbatim, when the call carries one. Otherwise the open
  question the target depends on most: for a case, the verdict of the report with the lowest
  confidence among family, purpose, operator and victim; for a PIR, the PIR's question. One
  question per section of the file; a second question is a second section.
- **Bounds.** You write this file, and the ledger and turn log of `cti-trace.md`. You may ask
  RE to fill a gap of the matrix (below, "Gaps for the reverse engineer"). No DEV, DATA or HUNT
  question, no change of `casefile.md`, of its Status or of a PIR file: what the report or the
  PIR should take from this analysis is listed for the user at the end.
- **Evidence** is what the files already hold, cited by its pointer (trace and entry, report
  table and row, `hunt.csv` row). Rule 1 stands: what the sample says about itself is evidence
  that the sample *claims* it, at `low`, never evidence that it is true.
- No `casefile.md` for the case, or no row in the PIR matrix: `STATUS: GOAL_BLOCKED` with the
  reason.

## Step 1: hypotheses
1. Start from what is available: the Hypotheses table of `cti-trace.md` (every state, refuted
   ones included), the verdicts of the report, the claims of external sources (MWDB, OpenCTI,
   hunter, web), and for a PIR the "Answer so far" and the notes.
2. Each hypothesis is one complete answer to the question, written so that it can be wrong.
   Two hypotheses are never both true.
3. Create as many as it takes for every piece of evidence to have a hypothesis it supports,
   even when no single hypothesis takes all of it. Evidence left without a home is the sign of
   a missing hypothesis.
4. Keep the unproven ones (nothing supports them yet) and the disproven ones (they stay in the
   file, with what disproved them). Always consider a deception hypothesis (the traits are
   planted or borrowed) and "something not listed".

## Step 2: diagnostic matrix
One row per piece of evidence, one column per hypothesis. Work **across each row**: take one
piece of evidence and ask, for each hypothesis in turn, "if this hypothesis were true, would I
expect to see this?"

| Mark | Meaning |
|---|---|
| `++` | strongly supports: hard to explain if the hypothesis were false |
| `+` | supports: expected if the hypothesis is true |
| `0` | neutral: equally expected either way, or does not bear on it |
| `-` | does not support: unexpected if the hypothesis is true |
| `--` | strongly unsupports: could not be seen if the hypothesis were true |

Each row carries its type (`fact` from RE, DEV or data; `assessment`; `external claim`;
`absence`: something looked for and not found, with where it was looked for) and its confidence
on the lab scale. A `++` or `--` needs evidence at `high`; at `medium` or `low` the mark is `+`
or `-`.

## Step 3: refine the matrix
Done once after the first marking, then again whenever a step below changes it.
1. **Remove non-diagnostic evidence**: a row with the same mark under every hypothesis separates
   nothing. Move it to the "Evidence excluded" table with the reason. Never delete it.
2. **Document every exclusion** in that table: non-diagnostic, duplicate of another row (same
   underlying observation counted twice), out of scope, or not reliable enough to mark.
3. **Add overlooked evidence**: reread the sources with the current hypotheses in hand. What
   was irrelevant before a hypothesis existed may bear on it now, absences included.
4. **Formulate new hypotheses** the matrix calls for: a row no hypothesis supports, or two
   hypotheses the evidence cannot separate (merge them, or name the evidence that would split
   them). A new hypothesis is a new column: mark every row again.

## Step 4: prioritise
Work **down each column**: each hypothesis is weighed for its relative likelihood on the
evidence in the matrix.
- Score: `++` = 2, `+` = 1, `0` = 0, `-` = -1, `--` = -2. Give the supporting count, the
  contradicting count and the net.
- Rank by net. The top hypothesis is the one with the most supporting evidence; on a tie, the
  one with the least contradicting evidence comes first.
- State of each: `leading`, `plausible`, `unproven` (no supporting row), `disproven` (a `--` at
  `high` that nothing explains). A disproven hypothesis is ranked last whatever its net, and
  stays in the table.
- The ranking is relative: it says which hypothesis the evidence favours, never that the first
  one is true. Say how far the first is from the second.

## Step 5: evidentiary dependence
Look at the evidence that weighs most in the ranking.
1. For each of the top two hypotheses, remove one row at a time: a row whose removal changes
   the order, or the state of a hypothesis, is **critical**. Do the same for a group of rows
   that come from one observation or one source.
2. For each critical row give: its confidence and what that confidence rests on; whether the
   adversary could plant or change it cheaply (strings, timestamps, names, paths, certificates);
   and **whether the confidence may change in time** (infrastructure that expires or is
   reassigned, a public source that may be corrected, a build trait a new version may drop, a
   corpus that may gain cases).
3. List the **assumptions** the ranking needs to hold (for example: the config was not altered
   after the build; the corpus is representative; the external source saw the same file).
4. The critical rows and the assumptions are named in the final assessment.

## Gaps for the reverse engineer
The matrix is built first from what the files hold. Then, as in any other task, you are free to
ask RE for what is missing, when the answer is in the sample and can move the matrix:
- a critical row (step 5) that is an assessment or sits at `medium` or `low`, which the code can
  confirm or refute;
- two hypotheses the evidence does not separate, when a trait of the code would split them;
- an absence nobody looked for: a hypothesis predicts something in the sample that no trace
  confirms or rules out;
- a new hypothesis (step 3) no trace was ever asked about.

One precise `[RE]` question each, marked `(gap)`, with a ledger row in `cti-trace.md`: what is
known, what is missing, and which hypotheses the answer separates. For a PIR, each question
names the SHA256 of the case it is asked on. At most five a turn. Never ask a question whose
every possible answer leaves the ranking as it is, and never for a second derivation of what a
trace establishes. Write the file with the matrix as it stands before you ask, then end the
turn with `STATUS: QUESTIONS`.

On "ach: answers": read the new `reverse-trace.md` entries, never only the reply. Each answer
is a new row or changes the confidence of an existing one; then re-evaluate every hypothesis
(steps 3 to 6) and log the turn in Revisions. An answer RE could not give (not determinable
statically, refused) stays a gap, written in "What would change the ranking".

## Step 6: assessment
A short text, written last, assessments apart from facts:
- the leading hypothesis and its confidence, the runner-up and what separates them;
- the critical evidence and the assumptions it rests on (step 5), each with its confidence;
- what would change the ranking and RE could not settle: the observation, the DEV question or
  the hunt that would, as leads for the user;
- what the report or the PIR says today that this analysis does not support, if anything.
  You do not change them: the user decides.

## When new intelligence arrives
A new call on the same target revises the file in place. Add the new evidence as rows, then
**re-evaluate every hypothesis**, not only the one the news concerns: redo steps 3 to 6. Add a
line to the Revisions table: date, what came in, which marks, ranks or states moved. A
hypothesis that changes state keeps its ID.

## End
- `STATUS: QUESTIONS` with the `[RE]` lines while a gap that can move the matrix is asked.
- `STATUS: GOAL_REACHED` with: the question, the ranking in one line per hypothesis, the
  critical evidence and assumptions, what RE added, what would change the ranking, and anything
  you would ask DEV, the hunter or the user.
- For a case, the turn log of `cti-trace.md` gets one entry per turn (date, question, questions
  asked, leading hypothesis).
