# From the report to STIX objects

## The Indicators tables are the only source of indicators

- `build_bundle.py` reads the tables of "## Indicators of compromise" of `casefile.md` as text,
  at run time. Adding or removing an indicator is a change of the report and a new run.
- The script refangs the values (`hxxp` to `http`, `[.]` to `.`, `[:]` to `:`) and rebuilds
  nothing else. A row that cites the decoded configuration takes the raw value from that JSON
  file; a difference between the two is a line of the trace and a row to fix.
- When a trace disagrees with the tables, the tables win, and the disagreement is a line of the
  trace. The Hunting indicators table and the `hunts/` folder are never a source.
- The rule file of the case is never read: no YARA pattern, no reference to a rule.

**Every row is an observable. It is also an indicator only when it detects.**

| The row's value | Observable | Indicator |
|---|---|---|
| Hashes of a file | One `file`, the hashes of one file merged in its `hashes` (TLSH and SSDEEP included) | Yes |
| Domain, IP address, URL | `domain-name`, `ipv4-addr`, `ipv6-addr`, `url` | Yes |
| Mutex, registry key, file path, user agent | `mutex`, `windows-registry-key`, `file`, the custom type `user-agent` | Yes |
| Certificate | `x509-certificate`, linked `related-to` the sample file | When it detects |
| String, bytes, constant, key, port, network pattern, a hash with no STIX key (imphash, authentihash) | A text observable (custom type `text`, `value` as the row writes it), linked `related-to` the sample file, the row's context as description | No |

"No clean pattern" never drops a row. Only a row a decision of the user keeps out has no object,
and the trace lists it. A row holding several values becomes one text observable as written, and
is a row to fix.

## Objects

| Object | Rules |
|---|---|
| `identity` (author) | The organisation of the workspace as the knowledge base knows it: the id of `[stix] identity` in `cti-team.toml`, `identity_class` `organization`, fixed `created` and `modified`. It is the `created_by_ref` of every other object |
| `marking-definition` | One, the standard `TLP:CLEAR`: id `marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9`, in its specification form. Every object carries it and no other |
| `report` | One. `report_types` `["malware"]`, `name` `<family reference> analysis <sha256 first 8>`, `published` the report's date, `confidence` the overall confidence, `object_refs` every object of the file except the identity and the marking |
| `malware` | One. `name` the family reference; `is_family` true when the user named the family, false under a temporary name; `description` two to four sentences from the Summary; `aliases` the public names the report assesses at `medium` or higher; `confidence` the family confidence; `sample_refs` the sample file. Types, languages and capabilities only with a vocabulary value the report states |
| `file` | One per hashed file: `hashes` (SHA-256 always), `size` from the basic properties. A compile timestamp, an original name, a PDB path are claims, not properties |
| `indicator` | One per row that detects: `pattern_type` `stix`, `valid_from` the report's date, `indicator_types` `["malicious-activity"]`, `confidence`, `description` what the value is and its role, linked `based-on` its observable |
| Network observables | `communicates-with` from the malware, one sentence from the row's role (live C2, dead drop, fallback, beacon). Every C2 value is also linked to the sample file, so that the graph shows which build holds which endpoint: a domain or an IP as `<sample file> communicates-with <observable>`, a URL or a text value as `<observable> related-to <sample file>` |
| `attack-pattern` | One per row of the ATT&CK table, with the identifier the knowledge base already has for the technique. `malware uses attack-pattern`: one sentence of procedure, `confidence` from the row (a technique the report only "indicates" is `low` at most) |
| `intrusion-set`, `threat-actor` | Only an actor the report names at `medium` or higher, looked up and reused. The adversary of the Diamond model is a fingerprint, never an actor object |
| `infrastructure` | One per Infrastructure row of the Diamond model at `medium` or higher, whose value is a row of the Indicators tables and which the attacker owns or controls. `infrastructure_types` from the vocabulary (`command-and-control` for a C2 and for the dead drop that resolves it, `hosting-malware`, `staging`, `exfiltration`). Links: `malware uses infrastructure`, `infrastructure consists-of` its observable, `indicator indicates infrastructure`. None for a fallback host, a connectivity probe, a hosting provider or a hunt lead |
| `targets` | One per Victim row at `medium` or higher that says who is reached: a sector, a country or a region (looked up, never created), an organisation, or the system `Microsoft Windows` for a platform row. A row saying who is spared gives nothing |
| `campaign` | Only when the report names a campaign or an operator identifier at `medium` or higher. Never for a bare build id or a compile stamp |
| `note` | None: claims, gaps and leads are already in the report's text |

## Links

- **The typed link whenever the knowledge base has one for the pair** (looked up): `indicates`,
  `based-on`, `communicates-with`, `uses`, `consists-of`, `derived-from`, `targets`, `drops`,
  `downloads`. `related-to` only for a pair that has no typed link, always with the observable
  as source.
- Never `malware -> file`, never `malware -> malware`.
- One plain sentence per link, `confidence` from the row it comes from.

## The chain of files

Cases are tied by file hashes only, as the files move:

- **Children.** A Related files row whose context says "as downloaded" gives
  `<sample file> downloads <file>`; "as written" or "as dropped" gives `drops`. A decrypted or
  decoded form of a payload is an observable, never a hop. A payload is "the next stage, not
  analysed in this report": a `file` with its hashes, never a malware object.
- **Parents.** Each hop from the root down to this sample, read in the parent's final report: a
  `file` with the hashes of that report's Sample hashes rows, nothing else of it. A parent that
  has no final report gives no object, and a line of the trace.
- **The sample and its malware.** `<sample file> related-to <malware>`, "The file is a sample of
  <family reference>.", with the family confidence. No other file has this link.
- One relationship per hop, with the same identifier in the bundle of the parent and in the
  bundle of the child ([ids.md](ids.md)), so that the knowledge base keeps one link whatever the
  order of import.
- Siblings and related infrastructure found by a hunt stay in the report's text.
