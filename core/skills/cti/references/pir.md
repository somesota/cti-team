# A PIR

A PIR is one question of the user that the lab keeps: its
answer stays in the workspace as a report, and a later pass brings it up to date. It is worked
as any question is ([reasoning.md](reasoning.md)). What differs is where the work is written,
and when.

## When a question is a PIR

Only when the user's request says "PIR": "PIR: how far back do these builds go?", "open a PIR
on ...", "update PIR-03". Every other question is answered in the reply, also a question across
several cases, also a long one. A question that looks worth keeping is not made a PIR: the reply
may say in one line that it can become one.

One PIR is one question. A request that holds two questions is two PIRs, opened in the order
they are asked.

## The folder

`pirs/PIR-<NN>/`, numbered from `PIR-01` with two digits. There is no index: the folders are the
list, and the first table of each `pir.md` gives the question and its status.

| File | What it is | Written |
|---|---|---|
| `pir-trace.md` | The working record: frame, path, parking list, one entry per pass. From [templates/pir-trace.md](templates/pir-trace.md) | First, then added to at the end. An entry is never rewritten |
| `pir.md` | The report, what the user reads: the state today. From [templates/pir.md](templates/pir.md) | When the first link is closed, then rewritten in place |
| `ach.md` | Only when answers compete ([ach.md](ach.md)) | Revised in place |
| A file the user gives for the question (a list of builds, an export) | Its source | Kept as given, named in "Material read" |

Before a PIR is opened, list `pirs/` and read the first table of each `pir.md`:

| What is found | What to do |
|---|---|
| A PIR with the same question, `open` or `paused` | No new folder: a new pass on it |
| A PIR whose answer the new question starts from | A new PIR that cites it as `PIR-<NN>`, with the item (`I<n>`) it uses. Its content is not copied |
| Nothing | The next free number. A number is never reused, also when a folder was deleted or a PIR closed |

## The order of writing

1. **Open.** Create `pir-trace.md` with the frame, the path and the method, before anything is
   read. The question is copied verbatim in `pir.md` later; the frame restates it.
2. **Walk.** One entry `T<n>` at the end of each pass: what was read or queried (sources that
   held nothing included), what was asked and to which role, what moved. The status of the link
   is changed in the path table in the same write.
3. **Report.** Write `pir.md` when the first link is closed, and rewrite it when a later link
   changes the answer. A session that stops early then leaves a report that is true, with its
   open links in "What is not known".
4. **Close the pass.** The check below, then the reply.

The report is a state, not a log, and is written as a case report is: the rules of
[report.md](report.md) ("What it is") apply. The reasoning of a pass, a rejected idea and the
order in which things were found stay in the trace.

## A later pass

Asked by the user ("update PIR-03", "PIR-03 on these two cases"), or needed because a case
analysed since "State as of" bears on the question.

1. Read `pir.md`, then `pir-trace.md` to its end. Read nothing else before.
2. The frame stays. A link is reopened only when new material can change its answer: its status
   goes back to `open` in the path table, and the entry says why.
3. Add the entries after the last one. `T<n>` goes on from the last number.
4. Rewrite in place the sections of `pir.md` that the pass changes, and "State as of". An item
   of "Intelligence collected" keeps its ID; one that is no longer true is corrected in its row,
   and the trace says what it said before. No addendum, no "update" section.

Only the user changes the question, the scope and the status. A question that no longer fits
what was found is said in the reply; it is not reworded in the file.

## Work that has no case of its own

The other roles write only in a case. A brief sent for a PIR therefore names one case, by its
SHA256: the case the indicator, the code or the bytes come from. A hunt on an indicator seen in
several cases goes to the case where it was first read; a measure across cases goes to the
`sandbox/` of one of them, named in the brief.

Nothing but the files of the table above is written in `pirs/`. `pir.md` points to the evidence
where it is (`<sha256 first 12>`, the trace and its entry, the `hunt.csv` row, the script) and
copies none of it.

When no analysed case bears on the question, the PIR is still opened: the answer says that the
lab holds nothing, and "What is not known" names the kind of case that would bring some.

## Before the reply

| Check | Where |
|---|---|
| Every link is `settled`, `not determinable` or `assumed`, with the entry that closed it | Path table of `pir-trace.md` |
| The last entry says what moved, or "nothing moved" | `pir-trace.md` |
| "Reasoning path" gives the same status and confidence for each link as the path table | Header of `pir.md` |
| "State as of" is today, and "Material read" counts what this pass read | Header of `pir.md` |
| Each sentence of "Answer" rests on an item of "Intelligence collected", and each item has a pointer | `pir.md` |
| Each link closed as `not determinable` or `assumed` has its row | "What is not known" |
| Network values are defanged, and no comment of the template is left | `pir.md` |

The reply then gives the answer as for any question, and one line more: the path of `pir.md`,
and for a later pass what changed since the last state.
