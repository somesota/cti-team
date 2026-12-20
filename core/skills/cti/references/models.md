# ATT&CK, the Diamond model, indicators

Three ways to describe the same facts, each for a different reader: ATT&CK for the defender who
maps coverage, the Diamond model for the analyst who compares threats, the indicators for the
tools that block and search.

## MITRE ATT&CK

Every capability of the sample is one row: one technique or sub-technique, grouped by tactic.

| Column | Content |
|---|---|
| Technique | ID and name, checked in the knowledge base: its ATT&CK version is the one the lab's objects use |
| Procedure | How this sample does it, in a few words |
| Status | `Confirmed` (traced in the code), `Indicated` (imports or strings only), `Dormant` (traced, not taken by this build) |
| Confidence | On the lab scale |
| Where | Function and address, or the recipe |

A capability that was looked for and refuted goes to the "Not present" line with its evidence.
A technique is listed because the code shows it, not because the family is known for it.

## The Diamond model

The threat through four vertices, from the facts of the report. It describes; naming a family,
a campaign or an actor is the work of "Attribution and context".

| Vertex | What goes there |
|---|---|
| Adversary | The actor fingerprint, never a name: what the build betrays about its builder and its operator. Toolkit and generator traits (decoys, junk code, the layout of keys and constants), tradecraft choices, mistakes, the language of the strings, timing claims. Each trait is per-build, per-toolkit or operator |
| Infrastructure | Delivery, hosting, C2, certificates, parent and payload relations: from the sample, and from a hunt when there is one, the source named |
| Victim | Who is reached and who is spared: geofence, locale, target applications, lures, sector hints |
| Capability | What the sample can do and with what technique, pointing to the rows, the recipes and ATT&CK |

Each vertex has one verdict sentence with its confidence, then its table. A vertex without
evidence says what was looked for and why nothing was found. The edges (adversary to
capability, capability to infrastructure, infrastructure to victim, and so on) are listed only
where the evidence supports the link. The lead of the section, one verdict per vertex, is what
the Summary of the report keeps.

## Indicators

Two tables that are never merged.

| | Indicators of compromise | Hunting indicators |
|---|---|---|
| What | A value read from the sample or derived from it by the lab: its hashes, strings, constants, decoded values of a proved recipe, hashes of the artifacts the lab extracted | A value known only from a service or from another sample: sandbox downloads, hosts a feed tags, sibling hashes, certificate links |
| Where | "Indicators of compromise" of the report | The table a hunt adds to "Detection and hunting" |
| Confidence | That of the fact | The hunt's link confidence on the lab scale: `confirmed` gives at most `medium`, `single-source` and `inferred` give `low` |

A value the sample holds and a service also reports stays an indicator of compromise with its
code source; the sighting is a hunting row.

- **Types**, lowercase and fixed, so that a search works: `sha256`, `md5`, `tlsh`, `imphash`,
  `ipv4`, `domain`, `url`, `url path`, `user-agent`, `http header`, `file path`, `registry`,
  `mutex`, `string`, `crypto constant`, `bytes`, `certificate`, `com iid`.
- **One value per row**, with its context in a few words (its role, from the code), its source
  and its confidence.
- Network values are written defanged in reports and traces (`hxxp`, `[.]`); the extracted
  configuration and `hunt.csv` hold them raw.
- External verdicts (detection counts, network owner, first seen) are context: they go to
  "Attribution and context".
