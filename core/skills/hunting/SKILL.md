---
name: hunting
description: Pivot on the indicators of a sample in external services (ThreatFox, URLhaus, MalwareBazaar, VirusTotal, Shodan, Censys, crt.sh, Joe Sandbox) and in the lab's own cases - what else the infrastructure serves, which other hosts and samples belong to the same operation, how the sample was delivered, which name a source gives the family. Use whenever a question is answered by what the outside world knows about an IP, a domain, a URL, a hash, a certificate or a family name.
---

# Hunting

## Why the lab hunts

Reversing says what one file does. It gives a few indicators: a C2 address, a download URL, a
certificate, a hash. Hunting asks what the outside world knows about them: is the server still
up, what else does it serve, which other samples talk to it, who named this family and when.

A hunt answers a question. "Pivot on everything" returns a thousand rows nobody reads; "which
other hosts serve this certificate" returns an answer. The question comes first, from the user
or from what the analysis left open, and it decides the seeds and where to stop.

Typical questions:

- Is the infrastructure still alive, and what else does it serve?
- Which other hosts belong to the same operation?
- Which other samples are builds of this family, or part of this campaign?
- Does a source name the family, the campaign or the actor?
- How was the sample delivered?

## What a result holds

| Part | Content |
|---|---|
| Indicator | The value, with its type and its role (C2, delivery, payload, sibling sample) |
| Link | Which indicator it was found from, and by which relation (hosts, resolves to, contacts, same certificate) |
| Source | The service that said it, and the raw file and record that hold it |
| Confidence of the link | `confirmed` (two independent sources show it), `single-source`, `inferred` (a shared attribute only: certificate, import hash, network) |

What a service says is external intelligence: a claim with a source and a date, kept apart from
what the lab read in the code. "VirusTotal: 17 engines flag it" is a result; "malicious" is not.
A lookup that returned nothing is a result too, and "no result" does not mean "clean".

## How the work goes

1. **The question and the seeds.** The seeds are the indicators the analysis established for
   this sample: the ones in its report, its trace or its extracted configuration. A seed the
   user gives is used as given.
2. **At home first.** The lab's earlier cases and the sample repository may already hold the
   value: a hit there costs nothing and tells no one.
3. **Pivot on specific values only.** A value shared by thousands (a CDN address, a parking
   page, a sinkhole, a common import hash, a public certificate issuer) links nothing. It is
   noted as generic, with the reason, and not expanded.
4. **Rounds.** Each lookup gives new indicators, which become the seeds of the next round when
   they are specific and serve the question. Two rounds from the sample is usually where the
   link to it becomes too thin to be useful. What was not expanded is listed with the lookup
   that would expand it.
5. **Corroborate.** A link shown by one service is checked in another before it is called
   `confirmed`.

Sibling samples and payloads found on the way are leads: they are listed with their hash and
their source, and the user decides which one becomes an analysis.

## What hunting writes

Every hunt writes all four, also a short one and one that continues an earlier hunt.

| Product | Where |
|---|---|
| The answer | In the reply: the answer to each question first, then counts, what failed or hit a limit, what stays open |
| The indicators and their links, for tools | `cases/<sha256>/hunts/<YYYYMMDD>_<slug>/hunt.csv`, from the header [references/templates/hunt.csv](references/templates/hunt.csv). One folder per hunt, never overwritten. The date has no separator: `20261219_sample-hash` |
| What the services answered, unmodified | `raw/` in the same folder |
| The trace, for people: questions, lookups run, findings, coverage, open pivots | `cases/<sha256>/traces/hunt-trace.md`, added to at each hunt, from the template [references/templates/hunt-trace.md](references/templates/hunt-trace.md) |

## References

| File | Read it |
|---|---|
| [references/pivots.md](references/pivots.md) | Before the first lookup: which lookups each kind of seed deserves, and what they give |
| [references/providers.md](references/providers.md) | Before the first command: the services behind `cti-team hunt`, their keys and their limits |
| [references/virustotal.md](references/virustotal.md) | Before a VirusTotal relationship: the sets per object, paging, and what to do when one is denied |
| [references/results.md](references/results.md) | Before writing `hunt.csv`: the columns, the confidence of a link, naming a family |
