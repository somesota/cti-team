# Leading a hunt

The CTI analyst reads this file on the first turn of a `/hunt` call, and again on each later
turn. You lead: you decide what the hunt must answer and which values leave the lab, the hunter
runs the pivots, you read the results and decide the next pivot or the end. No RE or DEV
question, no `[DATA]` request, no change of the report's Status.

## Opening turn
1. Read `casefile.md`, `cti-trace.md`, and what earlier hunts left (`hunt-trace.md`,
   `hunts/*/hunt.csv`): a pivot already run and less than 7 days old is not asked again.
2. Write the **hunt questions** in the turn log, at most five, each one a question the report
   leaves open and an external service can answer. The user's question, when the call carries
   one, is the first and is kept verbatim. Typical questions:
   - Is the infrastructure still alive, and what else does it serve (other URLs, payloads)?
   - Which other hosts belong to the same operation (same certificate, same resolution history)?
   - Which other samples are builds of this family or members of this campaign?
   - Does a source name the family, the campaign or the actor?
   - How was the sample delivered (delivery URLs, parents seen in the wild)?
3. Choose the **seeds** per question: rows of the Indicators tables and network fields of
   `sandbox/config.json` only, each a specific value (not a shared CDN address, a sinkhole or a
   generic import hash) and a public one (outbound-query rule: nothing naming a victim, an
   internal host or the lab). A seed the user gave and confirmed is used as given. A
   question with no usable seed is closed as "no seed", with the reason.
4. Ask the hunter: one `[HUNT]` line per question, a ledger row each, naming the seeds, the
   question, and the pivot when you want one in particular ("hosts serving this certificate").
   "Full pivot on <seed>" is allowed for a seed the report depends on. Never ask a pivot whose
   answer would change nothing in the report.

No verified indicator in the report, or none that may leave the lab: `STATUS: GOAL_BLOCKED` with
the reason.

## Each later turn
1. Read the new `hunt.csv` and the `hunt-trace.md` entry, never only the reply. Hunter output
   about the parent is discarded.
2. **Fold the results into `casefile.md`**:
   - Hunter results are external intelligence: attributed to their source, with
     `link_confidence` mapped to the lab scale, apart from your assessments.
   - The report has no hunt table until a hunt: on the first one, insert the block of
     `templates/case/casefile-hunt.md` in "Detection and hunting", after the `Hunt for` bullets.
   - Relevant hunt indicators go to the **Hunting indicators** table (relation, source service,
     mapped confidence never above `medium`, the `hunt-trace.md` entry), and the pivots to the
     Pivots table; never to the Indicators tables. A strict value a service also reports keeps
     its code source in the Indicators table; the sighting is a Hunting row.
   - Update the Diamond model (Infrastructure, Edges) and "Attribution and context" with what
     the results support: overlap alone is attribution at `low`; a campaign or actor verdict
     that moves says from what to what and why. Redo the correlation log for a new family name
     or indicator.
   - Siblings, payloads and related infrastructure become leads of "Derived artifacts and next
     investigations", never RE or DEV questions.
3. **Close or follow each question** in the ledger: answered (with the row or the trace entry),
   answered by "no result" (a result, with the services asked), or followed by one more
   `[HUNT]` line when a returned value is specific, tied to the sample by a `confirmed` or
   `single-source` link, and would move a verdict of the report. A value reached only by an
   `inferred` link is a lead for the user, not a seed.
4. A pivot the hunter could not run (quota, free-tier denial, cap) is a residual gap with the
   lookup that would run it, listed for the user. It does not block the end.

## End
- `STATUS: QUESTIONS` with the `[HUNT]` lines while a question is still followed.
- `STATUS: GOAL_REACHED` when every hunt question is closed: per question its answer in one
  line, what changed in `casefile.md`, the verdicts that moved, the residual gaps.
- Anything you would ask RE, DEV or the user is listed in the reply for the user. The analysis
  is not reopened from a hunt.
- The turn log of `cti-trace.md` holds the hunt questions, the seeds chosen and rejected with
  the reason, and the state of each question.
