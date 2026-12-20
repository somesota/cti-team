# Writing the results

Every hunt writes two files: `hunt.csv`, read by tools, and its entry in `hunt-trace.md`, read by
people. Both say the same thing.

## `hunt.csv`

One row per indicator and link. Values are written as they were searched (not defanged); a field
holding a comma is quoted.

| Column | Content |
|---|---|
| `indicator` | The value |
| `type` | `ipv4`, `domain`, `url`, `sha256`, `sha1`, `md5`, `imphash`, `tlsh`, `cert-sha256`, `cert-serial`, `family`, `port` |
| `role` | `seed`, `c2`, `payload-delivery`, `payload`, `dropper`, `infrastructure`, `cert`, `sibling`, `generic`, `unknown` |
| `family` | The family a source names, or empty |
| `first_seen`, `last_seen` | As the source gives them, in UTC, or empty |
| `status` | `online`, `offline`, `unknown` |
| `relation_to` | The indicator this one was found from; empty for a seed |
| `relation` | `hosts`, `resolves-to`, `served-by`, `contacts`, `dropped-by`, `same-cert`, `same-imphash`, `same-tlsh`, `same-family`, `kb-match` |
| `link_confidence` | `confirmed`, `single-source`, `inferred` |
| `source` | The services that returned it, joined by `;` |
| `evidence` | The raw file and the record in it (`raw/urlhaus_ip_….json:urls[3]`), or a trace entry |
| `note` | One short clause, or empty |

## The confidence of a link

| Value | When |
|---|---|
| `confirmed` | Two independent sources show the link: URLhaus lists the URL on the address, and VirusTotal shows the same file contacting it |
| `single-source` | One source shows it |
| `inferred` | Only a shared attribute ties them: same certificate, same import hash, same network |

Two services that copy each other are one source. A link the sample's own code shows (the C2 in
its decoded configuration) is not a hunting result: it is cited from the reversing or the proof
script.

## Roles and names

- `c2` is for an indicator a source classes as C2 (`botnet_cc`), or that the analysis of the
  sample established. A host that merely appears next to the sample is `infrastructure`.
- A family name is written when a source states it (ThreatFox `malware_printable`, MalwareBazaar
  `signature`, a URLhaus tag, an earlier case of the lab), with that source. Sources that
  disagree are each listed.
- Detections are quoted with their source and their numbers, not summed up as a verdict.

## Before finishing

Read `hunt.csv` back: the header, the same number of columns in each row, no empty `indicator`,
no row twice. The trace entry answers the questions first, and separates what was found, what
was asked and returned nothing, and what could not be asked.
