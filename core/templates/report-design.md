# Report design guide

Single source of truth for the layout of the lab's report, `cases/<sha256>/casefile.md` (the CTI
analyst's file). The template `templates/case/casefile.md` is its skeleton, and
`cti-team check design` measures its rules. Agent files point here and add nothing
about layout. The evidence rules of the `rules` skill hold in full: this guide decides where a fact
sits and what shape it takes, never whether it is cited or how confident it is.

## 1. Purpose and principles

A report is a guide and a reference analysis, not an inventory. A human reader cannot ingest
every detail, and is not expected to: the writer chooses what the reader needs to triage the
malware quickly and to follow the code with the file open. Four principles decide every choice:

- **Synthesis.** Each section and each topic opens with sentences that say the point in few
  words. The detail that supports the point follows, in the vehicle that fits it, and nothing
  else. A fact that does not change what the reader understands or does stays in the traces.
- **Content first, then the format.** Decide what the reader must take away, then choose the
  shape that makes it readable: prose for a claim and its reasoning, a numbered list for steps,
  a table for items that share attributes, a diagram for a flow, a code block for bytes. Never
  the reverse: no table for the sake of a table, no card for the sake of a card. Elegance is a
  requirement.
- **Light structure.** Few sections, fixed names, no repetition: a fact has one home and the
  other places point to it. No copy of a resource that exists elsewhere (YARA rules,
  scripts, hunt data, anchor bytes): the report names it. No section that only says it is empty
  except where the pipeline needs the statement.
- **Focus.** The reader follows one thread, from what the sample is to how it runs to how to
  recognise it. External context, process and edge cases never interrupt that thread: they sit
  in the reference part of the case file, or in a short note at the end of the block they
  qualify.

## 2. One document, two parts

| Part | Reader | Content |
|---|---|---|
| The guide part | the analyst triaging, the reverse engineer with the file open | items 1 to 6: Summary, Overview, Reverse guide, Recipes, C2 communication, Indicators of compromise |
| The reference part | the lab, the pipeline (hunt, YARA, STIX, next investigations), the analyst coming back | items 7 to 13 and the appendices |

The reference part comes after a horizontal rule and the italic caption
`*Reference part: for the lab and the pipeline.*`.

## 3. The guide part

Fixed order and names, `##` headings. A section that does not apply is one line.

**1. Summary.** Three or four short paragraphs, under 220 words in all, no address, byte or
register. In order: what the sample is and what family it is assessed to be; the result of the
Diamond model (item 8), the paragraph a CTI reader keeps: the actor fingerprint (what the
build betrays about its builder or operator), the infrastructure it relies on, the victims it
reaches or spares, and the capability it brings; how it works, as a reader can repeat it, and
how a defender recognises it on the wire and on disk; what is not known (campaign, operator,
delivery). Conclusions are stated plainly. A confidence appears
only where it changes what the reader does: an assessment below high carries one bracket
(`(medium)`), facts and unknowns carry none, and the lab's scale mechanics never appear. It is written last.

**2. Overview.** The execution in one screen. A lead of two or three sentences gives the shape
of the flow. Then the numbered steps, one line each (`**<n>.** <what happens> (<row or recipe>)`,
lines joined by `<br />`), then one Mermaid `flowchart` of 6 to 12 nodes carrying the same
numbers, dashed arrows for dormant or conditional paths. The numbers are those of the Reverse
guide table. No address in this section.

**3. Reverse guide.** For the reader with the file open. A lead that says what to look at first
(at most two addresses). One Mermaid `sequenceDiagram`, major steps only, with the step numbers
in the messages. The reverse table, `# | Function and address | What it does | In / out`, one
row per diagram arrow, sub-steps `8.1`, `8.2`. The table is the whole guide: a side table
(`Condition | Where | Effect`) is added only when a reader following the code would be lost
without it (a routing table, a stop rule), at most two per report. Everything else stays in the
trace. In a known-family analysis (cti-analyst.md), a row whose mechanism RE verified identical
to the reference build is one line: this sample's function and address, `as reference row <n>
(<sha256 first 12>)`, and the In / out. Only changed or added rows carry the full description.

**4. Recipes.** The data mechanisms a reader must reproduce. A lead of one or two sentences,
then one bullet per recipe stating what it protects and the one fact a reader needs (key, table,
input and output hashes). Then one `### R<n>. <name>` per recipe, in this order: the Mermaid
`flowchart` of the mechanism, the steps table `Step | Function and address | Operation |
Constants`, a worked example in a code block (real, or synthetic and marked so), a `Decoded
values` table when the recipe yields configuration or markers, and up to five `Notes` bullets
for what is not reproduced or not exercised. No recipe index table, no card. When no mechanism
exists, the section is one line. In a known-family analysis, a recipe verified identical to the
reference build keeps its bullet, worked example, `Decoded values` and `Notes` with this build's
values and DEV status; its flowchart and steps table are replaced by one line `Algorithm as
reference R<n> (<sha256 first 12>), verified identical at <address>`.

**5. C2 communication.** A lead of two or three sentences: protocol, port, authentication, and
the source of any observed run named once. A `Client constants` table (library, timeouts, flags,
headers, User-Agents). One `sequenceDiagram` of the exchange. The message table `Message |
Request | Function and address | Reply handling`, one row per message type. A bullet list
`Session, timing and server control`. A mechanism that matters to the reader (a bug, a
decompression path) gets a short `Step | Where | Fact` table and a two-paragraph assessment.
One line `none` when the sample has no network exchange, with what the code calls instead.

**6. Indicators of compromise.** One line with the count, then one table per
group that exists, under a bold run-in label, in this order: `Sample hashes`, `Network`, `Host
artifacts`, `Code and data constants`, `Related files` (payloads, derived artifacts, leads).
Columns `Type | Value (defanged) | Context | Source | Confidence` (no TLP or label column). **Strict indicators only** (user decision 2026-11-25):
a value read from the sample itself (its hashes, bytes, strings, constants, decoded values of a
verified recipe, hashes of artifacts the lab derived from it). A value known only from an
external service or another sample (sandbox downloads, dropped files seen by VirusTotal,
feed-tagged hosts, sibling hashes, certificate links, handles) is a hunting indicator: it goes
to the `Hunting indicators` table that a hunt update adds to "Detection and hunting", never
here, whatever its confidence. A strict value that a service also reports keeps its code source only; the
sighting is a hunting row. `Type` values are lowercase and fixed (`sha256`,
`md5`, `tlsh`, `imphash`, `ipv4`, `domain`, `url`, `url path`, `user-agent`, `http header`, `file path`,
`registry`, `mutex`, `string`, `crypto constant`, `bytes`, `certificate`, `com iid`), so a grep
works. Context under 15 words. A `Location detail` table (`Value | Where | Detail`) may follow
for constants a rule writer needs. External verdicts (VirusTotal counts, ASN, first seen) belong
to the reference part, never here.

## 4. The reference part

Written for the lab and the pipeline, in the same style, after the guide part. Fixed names.

**7. MITRE ATT&CK.** One table by tactic, `Tactic | Technique (ID, name) | Procedure in this
sample | Status | Confidence | Where`; every capability is a row (Confirmed, Indicated or
Dormant), refuted capabilities in one `Not present` line. IDs and names from OpenCTI. `/stix`
builds its attack patterns from it.

**8. Diamond model.** The threat through its four vertices, from the facts of the report. A
lead of two or three sentences gives the picture, one verdict per vertex with its confidence:
it is what the Summary highlights. Then one bold run-in label per vertex, in this order, each
with a verdict sentence and its table: `Adversary` (the actor fingerprint, never a name: what
the build betrays about its builder and its operator, `Trait | What it reveals | Where | Scope |
Confidence`, Scope per-build, per-toolkit or operator), `Infrastructure` (delivery, hosting,
C2, certificates, parent and payload relations, from the sample, and from the hunt once one ran, `Item | Role |
Source | Confidence`), `Victim` (who is reached and who is spared: geofence, locale, target
applications, lures, sector hints, `Evidence | Who is reached or spared | Where | Confidence`),
`Capability` (what the sample can do and how, `Capability | Phase | Implementation |
Confidence`, pointing to rows, recipes and ATT&CK). An `Edges` table `Edge | Evidence |
Confidence` for the links the evidence supports. A vertex without evidence says what was looked
for and why nothing was found. Attribution and context keeps the family, campaign and actor
assessment: the Diamond model describes, it does not name.

**9. Detection and hunting.** During the analysis: the verified anchors table `Anchor | What |
Where | Per-build or cross-build` for `/yara`, `Hunt for` bullets, a `Limits` list. A hunt
update (`/hunt`) adds, after the bullets, the block of `templates/case/casefile-hunt.md`: a `Pivots` table
`Pivot | Value | Result | Source` and the `Hunting indicators` table `Type | Value (defanged) |
Relation | Source | Confidence` (same `Type` list as the
Indicators table; `Relation` = the link to the sample in under 10 words, such as "dropped by
the same loader in a sandbox run" or "tagged with the sample's campaign marker"; `Source` = the
service, as "URLhaus (external)"; `Confidence` = the hunter's link confidence mapped to the lab
scale, never above `medium`); a report never hunted has neither. After `/yara`, CTI adds the rules table
`Rule | Level | Confidence | What it catches` and one validation line, naming
`cases/<sha256>/yara/<short_sha256>.yar`: never a copy of a rule. Anchor bytes go to an appendix.

**10. Attribution and context.** A lead, the assessment table `Assessment | Verdict |
Confidence | Basis` (Family, Campaign or actor, Intent or target), a `Chain` table when the
sample is part of one, a `Family evidence` table `Trait | In this sample | Public description |
Match`, and an `External sightings` table `Item | Observation | Source`.

**11. Derived artifacts and next investigations.** The table `SHA256 | Kind | Relation to the
sample | Validity | Triage | Artifact`, one row per payload or lead (similar leads grouped), then
one short `Item | Value` triage table per payload with an artifact and the assessment of its
kind. The orchestrator builds `next-investigations.md` from it.

**12. Basic properties.** The identity table (hashes, file type, size, timestamp claim,
language, signature, provenance claim), the sections table, the optional rows that apply, and a
`Third-party matches` table when scanners or public YARA rules fired, each explained in code.

**13. Sample claims and gaps.** Two bullet lists: claims quoted as data (names, timestamps,
labels, suspected prompt injection), and residual gaps with their reason; then a short "Not
examined (no bearing)" list (rules, Depth).

**Appendices.** `## Appendix: Related analyses` (one block per source: a bold label with the
source, date and defanged URL, then `Claim`, `Overlap`, `Test`, `Verdict` bullets), then
`## Appendix: YARA anchors`, `## Appendix: Recipe edge cases`, `## Appendix: External
observations`, only those that exist, in that order.

## 5. Tables

- At most 6 columns, 4 or 5 whenever the content allows. A seventh column is a second table.
- A cell is a fragment: about 15 words, never above 25 (the checker warns at 160 characters, a
  bare hash or URL excepted), no full stop, one idea per row.
- The lookup key is the left column. Hashes outside Indicators, Basic properties and Derived
  artifacts are their first 8 hex digits.
- A table of more than 12 rows is grouped by a first column or split under bold run-in labels.
- Addresses are written `name 0x45CF4F`, a range `0x45CF4F-0x45CFD2`, a file offset
  `file 0x5C34F` only where the reader needs the file. One column holds them. No `Evidence`
  column that would say "code": the address column is the evidence; an external fact gets a
  `Source` column.
- Two-column tables use `Field | Value` headers, never an empty header row.

## 6. Prose

- A paragraph holds 2 to 5 sentences and under 90 words. One idea per sentence, about 20
  words, none above 35. Conclusion first, support after.
- A paragraph with three or more addresses, three or more parallel items, or a "first X, then
  Y, then Z" walk is a table or a numbered list.
- No em-dash, no `->` or `=>` outside code and diagrams, at most one bracket per sentence at its
  end, no formulaic transition, no intensifier.
- Source and confidence appear once, where the claim is made: one Confidence cell or one
  bracket. A block of external material opens with one sentence naming the source and saying it
  is unverified; the items under it are not tagged again. "Claim" and "quoted as data" appear at
  most once per section.
- Lab process is absent: no iteration, turn, ledger row, "superseded", "post-loop", "earlier
  assessment", no count of lab rows, no agent name. The report states what is known as if
  written once; the history lives in the traces.
- Every section opens with its conclusion. A pointer to detail names the section or the
  label (`(R3)`, `(row 8.4)`, `(Appendix: Recipe edge cases)`) and never a section that the file
  does not contain.

## 7. Diagrams

- Mermaid only, inline. Never a semicolon anywhere in a diagram. No parenthesis, quote, `#` or
  `%` inside a flowchart node label. Short labels, detail in the table.
- Overview: `flowchart`, numbered nodes, dashed arrows (`-.->`) for dormant or conditional paths.
- Reverse guide: `sequenceDiagram`, participants are the sample's stages, the OS (one
  participant) and remote parties, `alt`/`opt`/`loop` for branches, step numbers in messages.
- Recipes: `flowchart` of the mechanism. C2: `sequenceDiagram` of the exchange.
- Every diagram arrow has a row in its table, every table row a place in its diagram.

## 8. Navigation and searchability

- Headings are the map: `##` sections and `###` recipes, nothing deeper. No nav line, no table
  of contents.
- GitHub alerts (`> [!NOTE]`, `> [!WARNING]`) at most two per report, only for a scope note or a
  caveat that changes what the reader does.
- One name per thing, written the same way everywhere: the payload is "the payload (d53e5cf9)"
  in every section, a function is `main_logic 0x4043a1`, a rule is its exact name in backticks.
  A label (`R1`, `S3`) is used only after the place that defines it.
- Every indicator value appears verbatim (defanged) in its Indicators table; every address of
  the Overview's steps is in the Reverse guide table.

## 9. Self-check

`cti-team check design <file>`: the CTI analyst runs it before ending a turn, the orchestrator
after it. It reports, with line numbers: section order and missing sections, the Summary's size
and content, the four vertices of the Diamond model,
the Overview's steps and flowchart, the Reverse guide's diagram, tables over 6 columns, cells
over 160 characters, prose lines over 400 characters, paragraphs over 90 words, em-dashes and
arrows in prose, log language, Mermaid semicolons, pointers to absent sections, alerts over two,
and the size of every section. `error` findings
block (`SATISFIED: NO`); `warn` findings are fixed or justified in the trace. A report that
passes the checker is not automatically good: the writer reads it once as the triage reader and
once as the reverse engineer, and the trace records it.
