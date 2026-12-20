# The report of a sample

`cases/<sha256>/casefile.md`, from the template [templates/casefile.md](templates/casefile.md).
The template is the skeleton and says, section by section, what goes in; this page says why
the report has that shape.

## What it is

A guide and a reference analysis, not an inventory. A reader cannot take in every detail and
is not expected to: the writer chooses what the reader needs to triage the malware quickly and
to follow the code with the file open.

- **Synthesis.** Each section opens with its conclusion in few words; the detail that supports
  it follows, and nothing else. A fact that does not change what the reader understands or
  does stays in the traces.
- **Content first, then the form.** Prose for a claim and its reasoning, a numbered list for
  steps, a table for items that share attributes, a diagram for a flow, a code block for bytes.
- **One home per fact.** The other places point to it. A resource that exists elsewhere (a
  rule file, a script, hunt data) is named, not copied.
- **One thread.** From what the sample is, to how it runs, to how to recognise it. External
  context and edge cases sit in the reference part.
- **A state, not a log.** The report says what is known as if written once, at the end. The
  sections that new answers touch are rewritten in place; no "addendum", no earlier assessment
  kept beside the new one, no turn or iteration. The history is in the trace.

## Two parts

| Part | Reader | Sections |
|---|---|---|
| The guide | The analyst triaging in one minute, the reverse engineer with the file open | Summary, Overview, Reverse guide, Recipes, C2 communication, Indicators of compromise |
| The reference | The lab coming back to the case, its tools (hunt, detection, bundles), the next analysis | MITRE ATT&CK, Diamond model, Detection and hunting, Attribution and context, Derived artifacts, Basic properties, Sample claims and gaps, appendices |

| Section | What it is for |
|---|---|
| Summary | Written last, under about 220 words, no address. What the sample is and the family assessment; the result of the Diamond model; how it works and how a defender recognises it; what is unknown. It stands alone for the reader who reads nothing else |
| Overview | The execution in one screen: a lead, numbered steps of one line, one flowchart with the same numbers. No address |
| Reverse guide | For the reader with the file open: one sequence diagram and a table with one row per arrow, numbered as the Overview |
| Recipes | Each data mechanism a reader must be able to reproduce: diagram, steps table, worked example, decoded values, the proof script and its status. Configuration values live here |
| C2 communication | The exchange: constants, sequence diagram, one row per message type. One line when there is none |
| Indicators of compromise | Values read from the sample or derived from it by the lab ([models.md](models.md)) |
| MITRE ATT&CK, Diamond model | [models.md](models.md) |
| Detection and hunting | The verified anchors a rule can stand on (per-build or cross-build, each with its trace entry), behaviours to hunt for, limits; later the rules table and the hunt's tables |
| Attribution and context | Assessments only: family, campaign or actor, intent, each with confidence and basis; the family evidence table; external sightings. The source-by-source detail is the appendix "Related analyses" ([correlation.md](correlation.md)) |
| Derived artifacts and next investigations | Every payload and lead, with validity and triage ([case.md](case.md)) |
| Basic properties | Identity of the file, sections, third-party matches each explained in the code |
| Sample claims and gaps | What the sample says about itself, quoted; what the report needed and could not get, with the reason; what was seen and has no bearing |

In the report of a member of a known family, a row or a recipe verified identical to the
reference build is one line pointing to it, with this sample's address; the per-build values
stay complete.

## Writing

- **Evidence placement.** The evidence of a fact is the address column of its table or one
  closing bracket, never inside a clause. Addresses are written `name 0x45CF4F`. An external
  fact has a `Source` column.
- **Confidence once.** Where the claim is made: one cell or one bracket. In the Summary, only
  an assessment below `high` carries one. A block of external material opens with one sentence
  naming the source and saying it is unverified; its items are not tagged again.
- **Tables.** Six columns at most; a cell is a fragment, one idea per row, no full stop. The
  lookup key is the left column. Hashes are their first 8 hex digits outside Indicators, Basic
  properties and Derived artifacts.
- **Prose.** Paragraphs of 2 to 5 sentences, conclusion first. A paragraph with three
  addresses or three parallel items is a table or a list. No em-dash, no arrow outside code and
  diagrams.
- **Diagrams.** Mermaid, inline: a flowchart for the Overview and for a recipe, a sequence
  diagram for the Reverse guide and the C2. Never a semicolon in a diagram, no parenthesis or
  quote in a flowchart node label. Every arrow has a row in its table.
- **One name per thing**, the same everywhere: "the payload (d53e5cf9)", `main_logic 0x4043a1`.
  A label (`R1`) is used after the place that defines it.

These are orders of magnitude. A table that needs a seventh column or a paragraph that runs
long is a sign to look again, not a fault.

## Before it is given

Read it once as each reader: the analyst who has one minute and stops after the Summary and
the Overview, then the reverse engineer who follows the Reverse guide with the file open. Fix
what stops either of them. Then check that every function and offset comes from a trace, that
every indicator has its source, and that nothing in the report contradicts the reverse trace
or the output of a proof script.
