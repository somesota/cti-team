# Correlation

Correlation compares the sample with what is known (family, campaign, actor, toolkit,
infrastructure, builder) to confirm or refute a hypothesis. It never replaces evidence: a
source that names the family gives a hypothesis to test, not a verdict.

## Sources, in order

Stop climbing once the code settles the hypothesis.

| Source | What it gives | How |
|---|---|---|
| Earlier cases of this workspace | What the lab itself established on a family, a recipe, an indicator | Search `cases/*/casefile.md`, the traces and `cases/*/hunts/*/hunt.csv`; use the spelling found there |
| The sample repository | Tags, configuration families, similar hashes, extracted configurations, parents and children | The repository's tools |
| The knowledge base | Malware, intrusion sets, campaigns, indicators, reports and their relations | The knowledge base's tools. Unavailable: said once in the trace, and the work goes on |
| Hunts of the case | Infrastructure and sibling samples, as external claims with their link confidence | `cases/<sha256>/hunts/`, `traces/hunt-trace.md` |
| Public analyses | Behaviour, algorithms, configuration layout, C2 pattern, constants, versions, timeline of a candidate | Web search on public names and public values; a page is read when a search or a knowledge-base reference led to it |
| The code | The test of what the sources claim | A question to reversing |

Each query and each page read is one line of the correlation log in the trace: date, source,
query, what it gave, the hypothesis it touches.

## From a claim to a test

For each open hypothesis:

1. Collect what the sources claim about the candidate.
2. Turn it into **discriminating tests**: what must be true in this code if the hypothesis
   holds, what would refute it. "This family's configuration is RC4 with a 4-byte key at the
   start of the overlay; the algorithm at X is AES." Prefer the tests that separate lookalikes.
3. Give the verdict:

   | Verdict | When |
   |---|---|
   | `confirmed` | At least two distinctive traits match, each named |
   | `refuted` | A distinctive trait contradicts |
   | `open` | Not testable statically, with the reason |

4. Write the verdict with its sources and its test, in the trace and in "Related analyses" of
   the report.

Sources that disagree are data: the hypotheses stay open until a test separates them. A
confident public label is one claim among the others. A related sample or report is a lead;
the tests are run on this sample.

## When to stop

Once the family is `high` from the code, correlation on the family stops. Versions, generations
and variants are tested only when the answer changes a detection anchor, an extractor or a
per-build value; a version that public sources give is quoted as their claim. Campaign and
actor are still looked at, on the earlier cases and on the hunts, without new tests in the code.

## A sample of a family the lab already analysed

When the correlation points to a family with a finished report in the workspace, the sample is
a candidate member, and the analysis establishes membership, the build and what is new. It does
not derive the toolkit again.

- Identity, place in the chain, configuration, network, artifacts, payloads and victimology are
  per sample: asked as usual.
- Flow, foothold, obfuscation and collection are replaced by one comparison with the reference
  build, named by its SHA256: the distinctive traits of the reference present, changed or
  absent here; for each row and recipe of its report, `identical`, `changed`, `absent` or
  `added`, from a comparison of the two codes; every difference with its address. The
  extractor and the detection rules of the reference are run on this sample, and each miss is
  explained in the code.
- `member` when two distinctive traits match and none contradicts. Otherwise the sample gets
  the full analysis.
- A mechanism verified identical is a fact of this sample at `high`, written in one line that
  points to the reference and carries this sample's address. Per-build values (keys, offsets,
  decoded values) are always given in full. The text of the reference report alone is no
  evidence for this sample.

## Names

A public family name is quoted with the source that gives it. The name the lab uses for a
family is the user's; until there is one, the sample is `_<sha256 first 12>`. Membership is
stated with its confidence and its basis, whatever the name.

The lab's names have the form `<Name><Type>`, in PascalCase ASCII: `LummaStealer`,
`GCleanerLoader`. The type is the role: `Stealer`, `Loader`, `Crypter`, `Packer`, `Dropper`,
`Backdoor`, `Rat`, `Miner`, `Ransomware`, `Botnet`, `Wiper`, `Clipper`. A stage that decrypts and
runs in its own process is a `Crypter`; one that fetches over the network is a `Loader`. A public
label is an alias of the name. The module folder of a family uses the name in lowercase
(`modules/extractors/<org>/gcleanerloader/`); everything else is keyed by SHA256.
