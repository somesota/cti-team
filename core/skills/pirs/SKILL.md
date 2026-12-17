---
name: pirs
description: Permanent PIRs (permanent information requests) - standing questions of the user across cases and reports, one file each in pirs/ with an analysis matrix of sub-questions. Loaded by the analyze orchestrator when pirs/README.md lists an open PIR, and by the main session when the user asks a PIR pass on named cases or on all.
---

# Permanent PIRs

A permanent PIR (permanent information request) is one standing question of the user across
cases and reports: `pirs/<slug>.md` (template `templates/pirs/pir.md`), listed in
`pirs/README.md`. One PIR is one specific question, never a theme, documented by its analysis
matrix: the sub-questions to complete, one row per matching case.

No `pirs/README.md`, or no `open` PIR in it: ignore this skill.

## Rules
- **Ownership**: the user owns the question, the match criteria and the sub-questions. CTI
  writes only matrix rows, notes, the two conclusions ("Answer so far" for CTI, "Detection
  conclusion" for the defender) and "What we do not know". A sub-question that no longer fits is a
  note to the user, never a silent change. On an "ach" task CTI also writes `pirs/<slug>-ach.md`, and nothing in the PIR file. No other role writes in `pirs/`.
- **Bounds**: a PIR never widens the Scope of an investigation (no parent, no payload) and
  never overrides Rules 0 and 1. A PIR that no case matches costs nothing: nothing is written.
- **Say what is not known**: a conclusion never says more than the cells. Every `unknown`,
  partial and `static-limit` cell, every place, route or family with no case, and every claim
  that rests on one build or on inference is listed in "What we do not know", with its kind
  and what would settle it. "No case" is a statement about the corpus, never about the wild.
- **Cells**: a verdict and a pointer to the evidence in the case (trace and entry); the evidence
  stays in the case. Verdicts: an answer (`yes`, `no`, a value), `unknown` (not looked at
  yet), `n/a` (does not apply to this case), `static-limit` (cannot be determined statically,
  reason in the notes).

## Watch (analysis)
1. At the end of workspace setup, read `pirs/README.md`. Record the `open` PIRs in
   `data-trace.md`.
2. Add the block "Brief for CTI" below, verbatim, to the first CTI prompt and to the CTI
   prompt of the closing check.
3. At Finish, say in one line which PIRs the case fed, or that none matched.

## Pass (on the user's request)
"PIR pass PIR-<NN> on <sha256 ...>" or "on all cases". Outside the analysis: no sample is
opened, no analysis is reopened.
1. List the cases: the named ones, or every `cases/<sha256>/` whose `casefile.md` is `final`.
2. Send CTI one "PIR pass" task per PIR with the case list. CTI decides the match of each case,
   answers from the files of that case only, then rewrites the two conclusions and "What we do
   not know".
3. Relay CTI's summary: rows added or updated, and the cells left `unknown` with what would
   settle them. The user decides whether an analysis is reopened for them.

## Brief for CTI
> Permanent PIRs are on. Read `pirs/README.md`, then each `open` PIR file. If the
> current sample meets the match criteria of a PIR, treat its sub-questions as ordinary
> questions of this investigation, within the Scope and Depth rules, and fill this case's row
> of its matrix: one verdict and one evidence pointer per sub-question, then rewrite "Answer so
> far", "Detection conclusion" and "What we do not know" across all rows. You write only matrix
> rows, notes and these three sections in `pirs/`. Say plainly what is not known. No match: write nothing and
> say so in one line.
