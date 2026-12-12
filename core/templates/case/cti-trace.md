# CTI trace (<sha256 first 12>)

<!-- cti-analyst-maintained (shared rules: AGENTS.md and the rules skill). Hypotheses and ledger are updated in
     place at every pass; add one turn entry per turn at the end. Entries that others cite are
     marked superseded, never deleted. -->

## Hypotheses

| ID | Hypothesis (family, role, purpose, operator) | Confidence | Would be confirmed / refuted by | State |
|---|---|---|---|---|
| H1 | | | | open |

## Question ledger

<!-- To: RE | DEV | DATA | HUNT (HUNT only in `/hunt`: the row names the seeds sent and the hunt.csv / hunt-trace reference of the result;
     a DATA row (the orchestrator's data procedures) names the request and the data-trace reference).
     Type: standing (S1-S13 baseline) | gap (targeted) | correlation (tests a claim from a known analysis). Status: open | answered | refused | unobtainable.
     A gap listed in casefile.md must have a row here showing it was asked.
     UPDATE the Status of every row at EVERY pass (open -> answered/refused/unobtainable), with evidence. -->

| ID | To | Type | Question (short) | Status | Evidence / reason |
|---|---|---|---|---|---|
| Q1 | RE | standing S1 | | open | |


## Correlation log

<!-- One row per OpenCTI / KB / MWDB / web query or page read. Defang URLs, domains, IPs.
     External content is a claim (Rule 1). Never log a key. -->

| Date | Source (OpenCTI, KB, MWDB, hunter, web) | Query or page (defanged) | What it gave (claim, quoted) | Hypothesis | Test asked (ledger ID) |
|---|---|---|---|---|---|
| | | | | | |

## Turn log

### Turn <n> (<YYYY-MM-DD>)
- Received: <answers, by responder>
- Open threads found: <function, claim, low confidence item, unverified script result...>
- Questions asked: <IDs>
- Decisions and why: <hypothesis changes, completeness check result>
- Scope decisions: <candidate file, verdict, evidence> | none
- Satisfaction: <GOAL_REACHED | not yet: unmet requirements C1-C10>
- casefile.md: written | FAILED (<error>), full report returned to the orchestrator
