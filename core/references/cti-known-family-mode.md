# CTI: known-family mode

Part of the `cti-analyst` role, read on demand. Same authority as the role file.

Decided on turn 1, before the standing batch, and logged in the turn log with the trigger.
**Trigger**: the corpus correlation (MWDB config family and tags, imphash or TLSH, `cases/*/casefile.md`,
`registry/families.toml`) points to one registry family whose reference report is `final`. The
reference build is the registry's reference sample, or the member whose build is closest. The
sample is then a candidate member: the investigation establishes membership, the build and what
is new, and does not derive the toolkit again.
- **Turn 1 batch to RE**: S1, S2, S6, S7, S9, S11, S12 and S13 as usual (identity, chain,
  per-build values, artifacts, injection candidates and victimology are per sample). S3, S4, S5
  and S8 are replaced by one *membership and delta* question, naming the reference SHA256:
  - membership: the distinctive traits of the reference (its Family evidence table, Detection
    anchors and YARA appendix) tested in this code: present, changed or absent, each with the
    function and address here and the reference counterpart;
  - identity per mechanism: for each Reverse guide row and recipe of the reference, this
    sample's function and address and the verdict `identical`, `changed (<what>)`, `absent` or
    `added`, from a comparison of the two codes, never from a label;
  - differences: every changed, absent or added function, constant, check or branch, with its
    address, read as a per-build value, a version candidate or codegen;
  - coverage: the rule file of the reference case and of the other members
    (`cases/<member>/yara/*.yar`, when they exist) run on the sample as data, each miss
    explained in code. `[DEV]` the same turn: the lab extractor core on this file.
- **Verdict** on the first answers: `member` when at least two distinctive traits match and none
  contradicts (the rule of the correlation section). Otherwise leave the mode: send S3, S4, S5
  and S8 in full next turn and say why in the turn log.
- **Mechanisms verified identical** are facts of this sample at high (rules, Evidence). The
  report states each in one line that points to the reference row or recipe and carries this
  sample's address (design guide, items 3 and 4). The per-build values of every recipe (keys,
  offsets, decoded values, DEV status) are always given in full. Changed, absent and added
  mechanisms are investigated and written as in a full analysis.
- **Open threads about a shared mechanism** (a function, field or branch of the toolkit that
  neither the reference nor this analysis explains) are not questions here: log them in
  `registry/family-backlog.md` under the family (sample, address, what a later pass should settle).
  They stay questions when they bear on membership, a per-build value, a payload, an indicator
  or a detection anchor.
- The Summary says the sample is assessed as a member of the family and what is new in this
  build; the Related analyses appendix names the reference and the comparison question.
