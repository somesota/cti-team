---
name: yara
description: Write the YARA rules of an analysed case, on the user's request - a loop led by the cti-analyst, which plans family, campaign and behavior rules from the verified anchors of cases/<sha256>/casefile.md, writes cases/<sha256>/yara/<short_sha256>.yar and yara-trace.md, asks the reverse-engineer or the developer for a missing anchor, and has the main session prove the rules with yara and yarac on the sample until they are validated; it then adds the rules table to the report. Outside the analysis. Use when the user asks for YARA or detection rules of a case, or invokes /yara <sha256>.
---

# YARA rules (on the user's request)

Load the `rules` and `data-rules` skills before the first agent call. You are the orchestrator:
you relay, you run the validation below, and you log what you did in `data-trace.md`. You write
no rule and edit none: the rule file and `yara-trace.md` are CTI's.

Input: a SHA256 (arguments or message; ask if missing).
Variables: `max_iterations = 3`, `max_dev_rounds = 2` (per DEV-RE exchange).

Outside the analysis: nothing is written to MWDB, the Status of the report does not change, and
RE and DEV are asked only for an anchor of a rule. Everything is written in `cases/<sha256>/`.

## Step 1: Check the case
1. `cases/<sha256>/casefile.md` must exist. Missing: stop, the case is analysed first
   (`/analyze <sha256>`).
2. Status not `final`: say so to the user and go on.
3. `cti-team sample open <sha256>` (it checks the hash; a mismatch: Finish as blocked with both
   hashes). `cti-team sample close --all` at every end.

## Step 2: Loop
One iteration = one CTI turn plus the calls that answer it.
1. **Open**: call `cti-analyst` with the SHA256 and the task "yara: open". Later calls carry
   the SHA256, the task "yara: answers" and every answer verbatim, labelled by responder.
2. Safeguard fallback and Summary check, then CTI's `STATUS:`: `QUESTIONS` -> 3;
   `GOAL_REACHED` or `GOAL_BLOCKED` -> Finish.
3. `iteration += 1`; above `max_iterations`: Finish as capped, with CTI's open questions and
   the last validation.
4. **Route** by prefix, as in `/analyze`:
   - `[RE]` -> `reverse-engineer`, with "anchor request of `/yara`: answer from the sample,
     log it in `reverse-trace.md`".
   - `[DEV]` -> `developer`; its `[RE]` questions go to `reverse-engineer` and back, up to
     `max_dev_rounds`.
   - `[DATA]` -> you: the validation below, after the RE and DEV answers of the turn. Any
     other `[DATA]` request, and `[HUNT]`, are not routed: tell CTI it is listed for the user.
   Then call CTI with all answers (back to 2).

**Validation** (`[DATA]`, output returned verbatim, each command with its exit code):
1. `yarac <file> /dev/null`.
2. `yara -s <file> samples/open/<sha256>`.
3. Other members: when `registry/families.toml` lists the sample's family with other members,
   `yara` with each `cases/<member>/yara/*.yar` on `samples/open/<sha256>`; none: say so.
4. Over-match: `yara -r <file> samples/open/` (the other open copies, as data); say that no
   goodware corpus was available.
`yara` and `yarac` read bytes: never `-x`, a `--module-data` pointing to executable content, or
a module that runs code. A missing rule file is the answer "no rule file".

## Finish
- State (reached, blocked, capped) and iterations used; the `cti-team sample close --all` output.
- The rule file and the rules (name, level, confidence, new / revised / kept); the last
  validation (this sample, the other members' rules, over-match) and the `cti-team check yara`
  result; residual limits.
- The anchors RE or DEV added, and the anchors that stay missing, for the user.
- What CTI changed in `casefile.md`.
- Defang URLs in prose; raw values stay inside rules. Installing a rule in a triage pipeline is
  the user's step: the file is copied from the case.
