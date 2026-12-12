---
name: analyze
description: Run the analysis of a sample - preflight, workspace setup, the loop between cti-analyst, reverse-engineer and developer until every agent is satisfied (or blocked, or capped), then MWDB tagging and the next-investigations queue. The analysis is the only phase: hunting, YARA rules and STIX bundles run afterwards on the user's request, with /hunt, /yara and /stix. Use when the user asks to run the lab, analyze a sample end to end, or invokes /analyze <sha256>.
---

# Analysis

Load the `rules` and `data-rules` skills before the first agent call. You are
the orchestrator: you relay, run the data procedures below, and own `data-trace.md`.

Input: a SHA256 (arguments or message; ask if missing). Validate it.
Variables: `max_iterations = 5`, `max_dev_rounds = 4` (per DEV-RE exchange).

## Steps
0. Preflight (you, one command).
1. Workspace setup (you).
2. Loop: CTI leads, asks RE, DEV and `[DATA]`.
3. Closing check.
4. Satisfied end only: MWDB tagging, next-investigations queue.
5. Close: `cti-team sample close --all`, at every end (satisfied, blocked, capped).

Steps 0, 1, 4 and 5 are not counted in `max_iterations`.

## Step 0: Preflight
1. Run `cti-team doctor`. It checks, read-only, the workspace, the sample folder, the four tool
   slots (repository, CTI platform, native and .NET reverse-engineering tools).
2. Exit code 0: keep its table for step 1.
3. A `FAIL` on `samples/ file modes` caused by plain copies in `samples/open/` is yours to
   clear, never with `chmod`: `cti-team sample add` each copy that has no zip (hash checked as in
   step 1.2), then `cti-team sample close --all` once every copy has its zip, and run the doctor
   again (step 1.2 reopens the sample read-only).
4. Any other `FAIL` row: Finish as blocked with the table; the user repairs it and runs
   `/analyze <sha256>` again. Never install, repair or restart a service or a tool from here. A `warn` row (a
   .NET tool not installed) does not block: say so to CTI on the first call.
5. The native and .NET reverse-engineering tools are started on demand, so the assistant shows
   them as not connected (a connection timeout) when the session starts, and the doctor shows
   them as "nothing open" or "stopped". Both are their normal state (rules, Tool use): do not
   mention it to the user, to CTI or in a brief to the reverse engineer.

## Step 1: Workspace setup
Idempotent. Record every action in `data-trace.md`, starting with the `cti-team doctor` table verbatim.
1. `mkdir -p cases/<sha256>`.
2. **Local sample**: if `samples/<sha256>.zip` exists, `cti-team sample open <sha256>` (it checks the
   hash; a mismatch: Finish as blocked with both hashes, touch nothing). If missing and MWDB has
   it, `mwdb_download_sample` with `output_path=<workspace>/samples/open/<sha256>`, `sha256sum`,
   then `cti-team sample add samples/open/<sha256>`. If the zip is missing but the user left a
   plain copy at `samples/open/<sha256>`: `sha256sum` it (a mismatch with the name: Finish as
   blocked with both hashes, touch nothing), then `cti-team sample add samples/open/<sha256>`,
   without asking. Missing everywhere: ask the user where to obtain it; never fetch from a URL.
   Everyone works on `samples/open/<sha256>` from here.
3. **Lab parent**: `grep -l <sha256> cases/*/casefile.md` (other folders). A hit is a lab parent when
   the hash sits in a row of that report's "Derived artifacts and next investigations" table,
   the report is `final` and the row's Validity is `valid` or `observed`. Its red tag is its
   `Family reference` lowercased when internal `(final)`, else its `Marker`; no `Marker` and no
   internal name: ask the user, no `src:` tag yet. No lab parent: `src:<org>`.
4. **MWDB**: `mwdb_get_sample`; record name, size, type, upload time, tags and relations as
   claims. Found: add the missing `src:` tags (`mwdb_add_tag`); a missing parent edge is a
   finding for the user (never re-upload). Not found: `mwdb_upload_sample` with
   `file_path=<workspace>/samples/open/<sha256>`, `file_name=<sha256>`, `tags=` the `src:` tags only,
   `parent=` the lab parent (several: the first in hash order, the others reported to the user).
   Then `mwdb_get_sample` again: same SHA256, tags and relation present.
5. **Identity**: record the SHA256 (MWDB or `sha256sum`) and the temporary name
   `_<first 12 hex>`.
6. **Seed the report**: if `cases/<sha256>/casefile.md` is missing, copy
   `templates/case/casefile.md` there (CTI edits it in place).

## Step 2: Loop
One iteration = one CTI turn plus the calls that answer it.
1. **Open**: call `cti-analyst` with the SHA256: "open the investigation; the workspace is ready
   (`data-trace.md`: SHA256, SHA512, temporary name, MWDB claims)". Later calls carry the
   SHA256 and every answer verbatim, labelled by responder.
2. Safeguard fallback and Summary check, then CTI's `STATUS:`: `QUESTIONS` -> 3;
   `GOAL_REACHED` -> step 3; `GOAL_BLOCKED` -> Finish as blocked.
3. `iteration += 1`; above `max_iterations`: Finish as capped.
4. **Route** by prefix (none = `[RE]`). After each `DONE`, check its files exist and are
   non-empty (`ls -l`) and say so to CTI if not.
   - `[RE]` -> `reverse-engineer`.
   - `[DEV]` -> `developer`. `QUESTIONS` -> its `[RE]` questions to `reverse-engineer`, the
     answers back to `developer`, up to `max_dev_rounds` (then its partial report, marked
     capped). `DONE` or `BLOCKED` -> its report is the answer.
   - `[HUNT]`, `[YARA]` -> not routed: tell CTI that hunting and rules run on the user's
     request, with `/hunt` and `/yara`.
   - `[DATA]` -> you, by the procedures below; your result is the answer.
   - RE before DEV when DEV needs RE's answers; independent calls in parallel.
   Then call CTI with all answers (back to 2).

**`[DATA]` procedures** (each logged in `data-trace.md`):
- *Integrity or availability*: `cti-team check integrity <sha256>`, plus
  `mwdb_get_sample` (still present). Return the output. A payload listed but absent, or present
  but unlisted, is a finding for CTI.
- *MWDB re-analysis* (a Karton attribute missing): `mwdb_reanalyze_sample`,
  `mwdb_wait_for_analysis`, `mwdb_get_sample`; return the attributes and tags as claims.
- *Upload of other content*: only on the user's decision that it is the sample's own.
- Payload uploads are refused: each payload is uploaded by its own investigation.

## Step 3: Closing check
1. Call, in parallel, only the agents among RE and DEV that were tasked and left an open
   item: a CTI ledger row to them still `open`, or a last status other than `ANSWERED` / `DONE`.
   Prompt: "closing check: review your Done when items against the current state of
   `cases/<sha256>/` and the workspace; end with `SATISFIED: YES` or `SATISFIED: NO (<items>)`".
   A tasked agent with no open item is `YES` by its last turn; an agent never tasked is "not
   tasked". Log in `data-trace.md` who was called and why. Run the integrity procedure yourself.
   CTI's `GOAL_REACHED` is its `YES`. A missing or malformed line is `NO`.
2. All `YES` and integrity clean: Finish as satisfied (after step 4).
3. Otherwise `iteration += 1` (cap check), each unsatisfied agent acts on its own items
   verbatim (DEV's `[RE]` questions via the exchange), integrity findings go to CTI, then CTI
   with what changed (back to step 2.2).

## Step 4: Last steps (satisfied end only)
For a blocked or capped end, tell the user these run once the report is final.

**MWDB tagging** (the `data-rules` tag rules, `registry/mwdb-tags.md`):
1. `casefile.md` Status must be `final`.
2. Build the tags from the report: red identifier (`Marker` while the name is temporary),
   `src:` (present since setup; add if missing), `family:` only for an internal name or a
   `high` membership in a registry family.
3. A value you cannot source, or a `Marker` that is invalid: no tag, a question for the user in
   Finish (never back to CTI from here).
4. `mwdb_get_sample`, add only the missing tags, `mwdb_get_sample` again to verify. Stale red
   tags are listed for the user's removal. Log the convention row, report field, value, call
   and verification.

**Next-investigations queue**: never launch an analysis yourself.
1. From "Derived artifacts and next investigations" of `casefile.md`, take only payload hashes
   (64 hex) given by the report or the RE/DEV traces: never the parent, never hunter siblings.
2. Per hash: its Validity and Triage cells, and whether `samples/<hash>.zip` exists (`ls`). Queue
   `valid`; list `not established` separately with its reason; an `invalid` one in a satisfied
   report is an inconsistency for Finish, not queued.
3. Write `cases/<sha256>/next-investigations.md`: SHA256, relation (quoted from the report),
   validity, triage (quoted), artifact present or "no file: cannot be analysed until obtained",
   and `/analyze <hash>`. No payload: say so in the file.

## Step 5: Close
At every end: `cti-team sample close --all`. It deletes the plain copies in `samples/open/` and
packs each case's `sandbox/out/extract/` into `extract.zip` (a later run's `sample open` restores
it). It also saves and stops a reverse-engineering tool still serving a program, so that the
projects kept in `opencases/<sha256>/` hold the last renames and comments. If it warns that a
binary is still loaded in a reverse-engineering tool, send the `reverse-engineer` once to save
and unload it as its tool instructions say, then run the close again. A failure is reported in
Finish, never fixed by hand.

## Finish
- State (satisfied, blocked, capped) and iterations used; the preflight result; the close output.
- `cases/<sha256>/casefile.md` (and whether you wrote it as a fallback); any CTI safeguard downgrade.
- The mode CTI chose on turn 1 (full, or known-family with the reference build and the
  membership verdict) and the entries it added to `registry/family-backlog.md`.
- Satisfaction of CTI, RE, DEV (or "not tasked"); residual gaps with their reason.
- DEV: `cases/<sha256>/sandbox/`, script statuses, artifacts saved with their validity.
- If `cases/<sha256>/scratch/` exists: remind the user to delete it (the reverse engineer's
  throwaway checks; it can hold decoded sample data in plain form and nothing cleans it).
  Give the command, `rm -r cases/<sha256>/scratch`; never run it yourself.
- Tags applied (or the questions); `next-investigations.md` and its queue, each launched by the
  user in a new context.
- Satisfied: the analysis is complete. On the user's request, each in a new context:
  `/hunt <sha256>` pivots on the verified indicators, `/yara <sha256>` writes the rules,
  `/stix <sha256>` builds the bundle; their results stay in `cases/<sha256>/`. Blocked or
  capped: what is missing and who is not satisfied.
