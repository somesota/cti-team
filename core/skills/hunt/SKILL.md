---
name: hunt
description: Hunt on an analysed case, on the user's request - a loop led by the cti-analyst, which sets the questions the hunt must answer and the seeds among the verified indicators of cases/<sha256>/casefile.md, asks the hunter for the pivots (hunts/, hunt-trace.md), folds each result into the report (hunting indicators, Diamond model, attribution, leads) and asks the next pivot until its questions are closed. Outside the analysis. Use when the user asks to hunt or pivot on a case or on its indicators, or invokes /hunt <sha256>.
---

# Hunt (on the user's request)

Load the `rules` and `data-rules` skills before the first agent call. You are the orchestrator:
you relay, and you log what you did in `data-trace.md`.

Input: a SHA256 (arguments or message; ask if missing), and optionally the seeds or the question
the user wants ("other hosts serving this certificate").
Variable: `max_iterations = 3`.

Outside the analysis: no sample is opened, no question goes to RE or DEV, nothing is written to
MWDB. Seeds are published to the providers, so the user's request is what allows them to leave.

## Step 1: Check the case
1. `cases/<sha256>/casefile.md` must exist. Missing: stop, the case is analysed first
   (`/analyze <sha256>`).
2. Status not `final`: say so to the user and go on. Only the rows of the Indicators tables are
   seeds, which are the verified ones.
3. A seed the user gives that is not in the Indicators tables or in `sandbox/config.json` is
   not a verified indicator of the sample: ask the user to confirm it before the first call.

## Step 2: Loop
One iteration = one CTI turn plus the hunter calls that answer it.
1. **Open**: call `cti-analyst` with the SHA256 and the task "hunt: open", with the user's
   seeds and question verbatim, or "no question from the user". Later calls carry the SHA256,
   the task "hunt: results" and every hunter reply verbatim.
2. Safeguard fallback and Summary check, then CTI's `STATUS:`: `QUESTIONS` -> 3;
   `GOAL_REACHED` or `GOAL_BLOCKED` -> Finish.
3. `iteration += 1`; above `max_iterations`: Finish as capped, with CTI's open questions.
4. **Route**: every `[HUNT]` line goes to `hunter`, in one call, verbatim. One hunter at a
   time (shared quotas), never two cases in parallel. A line with another prefix (`[RE]`,
   `[DEV]`, `[DATA]`) is not routed: tell CTI it is listed for the user.
   - Hunter `QUESTIONS` (a value it may not send, a seed to confirm): put them to the user,
     then call the hunter again with the answers verbatim. Never answer for the user.
   - Hunter `DONE`: check that the hunt folder holds a non-empty `hunt.csv` and that
     `hunt-trace.md` has the new entry (`ls -l`); say so to CTI if not.
   - Hunter `BLOCKED`: its reason is the answer.
   Then call CTI with the replies (back to 2).

## Finish
- State (reached, blocked, capped) and iterations used.
- CTI's hunt questions, each with its answer in one line or why it stays open.
- The hunt folders and the trace entries; counts (seeds, new indicators, hosts, samples); the
  providers that failed or hit a limit; the caps and open pivots.
- What CTI changed in `casefile.md`, and the attribution or Diamond verdicts that moved.
- What CTI listed for the user (a question for RE or DEV, a pivot needing a private value).
- Sibling samples and payloads are leads: the user decides which one becomes an analysis.
- Hunting indicators never enter the STIX bundle: a bundle built before this hunt is still
  current.
