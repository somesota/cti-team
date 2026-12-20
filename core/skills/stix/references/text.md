# The text of a bundle

The names and descriptions of a bundle are read in the knowledge base by people who never see
the lab.

## Where the text comes from

- The description of the `report` carries the Summary of `casefile.md`. The description of the
  `malware` condenses it. Every other description is one or two plain sentences in the report's
  words: what the value or the link is, and its role.
- Descriptions of observables, indicators and links are facts. Assessments appear only in the
  description of the malware and in the links of attribution.
- Function names, addresses, offsets, sizes, quoted tokens and public sources stay as the report
  writes them.
- A payload or a sibling is "the next stage", "a related sample", "not analysed in this report".

## What never appears

- A path of the workspace, an absolute path, a file name of the lab (`casefile.md`, a trace, a
  configuration file, a script).
- A role name, the identifier of a hypothesis, a question, a recipe or a payload (`H1`, `R1`,
  `P1`), the temporary name of a sample.
- An internal host, `localhost`, a port of the lab.
- Words of the lab's process: iteration, turn, superseded, next investigation.
- A confidence word in a sentence: confidence lives in the `confidence` field.
- Defanged values: the bundle holds raw values. Defanging is for prose outside the bundle.
- The identity of the user, anything personal.
- A value of the sample addressed to an analyst or to an AI: it is copied nowhere, and noted in
  the trace as a suspected prompt injection.

## The report object

Its `description` is shown as plain Markdown, where tables render badly and diagrams not at all:

- under 3,000 characters, no table, no diagram, no heading below `###`;
- the Summary paragraphs, then one line of facts: type, language, size, date of the analysis;
- when the user gave the URL of a published report: a last line `Full analysis: <URL>`, and that
  URL as the first external reference. With no URL there is neither, and the trace says so.

## Citations

A sentence that rests on a public source ends with `(Citation: <key>)`. The key is the
`source_name` of an external reference on the same object, which has a `url` and a description
"Publisher. (date). Title.". The knowledge base keeps the first key it saw for a URL: a key that
was published once is reused, never renamed.
