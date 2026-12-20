# Reasoning on one path

A focused analysis answers one question by one line of reasoning. It does not survey a topic.
What goes wrong is drift: the question grows, several directions are opened at once, each is
followed halfway, and the answer comes out wide and shallow. Five moves keep the line, and each
leaves a written mark.

## 1. Frame the question

Before anything is read, four lines:

- **Question**: the user's question restated in one sentence, as precise as its words allow.
- **In**: what the answer must cover.
- **Out**: what sits next to the question and is not asked. At least one thing.
- **Done when**: what a complete answer looks like, in terms a reader can check ("the recipe
  can be replayed on a build of each family").

The frame may become more precise later, never broader. A question that could be read two ways
is read one way, and the reading is written down: the user gave the question, the rest is the
analyst's work. An idea that needs a broader question is one line of the parking list.

## 2. Draw the path

The shortest chain of key questions from what is known to the answer: three to five links. Each
link is one closed question that evidence can answer, depends on the links before it, and is
necessary: if removing it leaves the answer unchanged, it is not on the path. Seven links, or
links that do not depend on each other, are a survey.

## 3. Walk it, one link at a time

A link is closed in one of three ways, with its evidence and its confidence:

| Closed as | Meaning |
|---|---|
| `settled` | The evidence answers it |
| `not determinable` | Said why, and what would settle it |
| `assumed` | Taken as true to go on, and named as an assumption in the answer |

Depth before breadth: one link open at a time.

## 4. The relevance test

Before a read beyond the first material, a question to someone, a paragraph of the answer:
which link does it serve, and can its result change the answer to that link? Twice yes: do it.
Otherwise it goes to the **parking list** in one line (what, where it was seen, why it is off
the path) and is not pursued, explained or reported. An interesting finding off the path is
still off the path.

The test is applied to each question of a brief before it is sent. "Does the file hold anything
besides the injection?" can change the report: it goes out. "Which relocation types does the
injector handle?" changes no verdict, indicator or detection: it is parked.

For the report of a sample the test reads: can the answer change the family verdict, a payload
(its recipe, handover or validity), an indicator, a detection anchor, a configuration field, a
C2 or capability claim, or the Summary? If not, it is a "Not examined (no bearing)" line.

## 5. Stop

The analysis ends when every link is closed: not when everything has been read, and not when
the answer looks complete. A pass that moved no link is the last one. A short, exact answer
with its limits is the result.

## Two examples

**A descriptive question.** "How do the stealer families of the lab protect the credentials
file before exfiltration?"

- Frame. In: the protection applied to the collected credentials, per family, between
  collection and sending. Out: how credentials are collected, the C2 protocol, persistence.
  Done when: the recipe of each family can be replayed and the differences are named.
- Path. L1: which cases build a credentials file before sending? L2: for each, which
  operations are applied, in which order? L3: where do the keys come from? L4: what is common
  and what differs?
- Walk. L1 settled from the reports and the extracted configurations. L2 settled for two
  families from the reverse traces; for the third the trace stops at "compressed, then
  encrypted": one question on that sample, for L2. L3 waits for L2.
- Parking list: "family B also encrypts its C2 traffic with the same routine: off the path,
  the question is about the file".

Drifting, same question: every report is read in full, "collection methods", "C2 encryption"
and "anti-analysis" are opened because they sit in the same chapters, five questions are asked
on four samples at once, and the result is a report on stealers in general where the recipe of
the third family is still "compressed, then encrypted".

**Competing answers.** "Are the loaders of cases A and B built by the same developer?" Three
answers compete (same developer; two developers using the same public builder; B copies A).
The shared string decoder fits all three, so it separates nothing. What separates the first
two is whether the shared code exists in a public builder: one hunt on the decoder's constant.
It is found in a leaked builder, the second answer leads, and the next step is one question on
a bug of A that B would inherit under the third. The method is in [ach.md](ach.md).

Drifting: twelve similarities are listed as evidence for "same developer" because each one
"supports" it, none is tested against the other answers, and the conclusion is "likely the
same actor" at a confidence nothing supports.
