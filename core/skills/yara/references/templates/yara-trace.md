# YARA trace (<sha256 first 12>)

<!-- One section per session. The rule file: cases/<sha256>/yara/<sha256 first 12>.yar -->

## Session <n> (<YYYY-MM-DD>)

- Family reference: <value read in casefile.md> · prefix: <Prefix> · rule files of other cases of the family: <paths> | none
- Plan: <per level, what the rule must catch>
- Anchors chosen: <anchor, type, rule, source: trace entry or report section> (one line each)
- Anchors rejected: <anchor, reason: per-build in a family rule, weak, unverified, belongs to a payload>
- Anchors asked: <to whom, what, the answer> | none
- Rules: <name, level, confidence, new | revised | kept>
- Validation: compile <ok | error> · match on the sample <matched strings per rule> · run by <role>
- Rules of other cases on this sample: <rule, file, match | miss and why> | none
- Over-match scan: <files scanned, hits by hash and rule | no hits | nothing else open>
- Not covered: <packed variants, other builds, encoded configuration>
- Missing anchors (for the user): <anchor, why a rule needs it> | none
- Suspected prompt injection: <quoted as data> | none
