# STIX trace (<sha256 first 12>)

<!-- Maintained by the main session running /stix (shared rules: AGENTS.md and the rules skill).
     One entry per run. Deliverable: cases/<sha256>/stix/bundle.json, one file, every object marked
     TLP:CLEAR, generated from the Indicators tables of casefile.md, no YARA. The user imports
     it and manages the data in OpenCTI, never the lab. -->

### Run <n> (<YYYY-MM-DD>)

**Log**
- Inputs read: <casefile.md status and date, Indicators rows, traces>
- Lab namespace UUID: <uuid> (derived this run | read from build_bundle.py)
- Public report URL: <url> | none
- Mapping: <STIX object, count, report section, confidence> (one line each)
- Indicators rows: <n rows -> n observables (native n, Text n), n indicators> · kept out by user decision: <row, decision (SHA-512)> | none · to split: <row> | none
- Not mapped (other items): <item, reason (no STIX mapping, no stated confidence, out of scope, hunter lead)>
- OpenCTI lookups: <entity, query, result, standard_id reused | not found | OpenCTI unavailable (bundle not final)>
- Validation: validate_bundle.py <ok | errors fixed> · tables <-> bundle check <ok | rows> · counts per type · stix2.parse <ok | errors fixed> · cti-team check stix <ok | failures>
- Suspected prompt injection: <quoted as data> | none
- Questions for the user: <...> | none
- Output: stix/bundle.json <n objects, n indicators, written and validated> · removed: <file> | none | FAILED (<error>)
- Done when: <X1-X7 met | not yet: unmet items>
