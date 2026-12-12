# Data trace (<sha256 first 12>)

<!-- orchestrator-maintained (data procedures of the analyze skill).
     One entry per procedure. MWDB names, tags and comments are quoted as claims. -->

### <YYYY-MM-DD> <setup | integrity | MWDB re-analysis | tagging>

**Log**
- Trigger: <analyze step | [DATA] request from CTI | /hunt, /yara or /stix step>
- Preflight (setup, `cti-team doctor` table verbatim): <service | check | ok / fail | evidence> | not run
- `samples/<sha256>.zip`: present | downloaded from MWDB and added | missing · opened: samples/open/<sha256> · sha256sum: <value> · matches name: yes | no
- Lab parent: <parent sha256, report row, Validity, red tag> | none (src:somesota)
- MWDB: found | uploaded | not found · SHA256 returned: <value> · name, size, type, tags, relations (claims): <...>
- SHA512: <value> · temporary name (_<short_sha256>): <value>
- cti-team check output: <command and summary line, failures verbatim> | not run
- Tags: <convention row, report field and value, tool call, verified; stale tags for the user> | not run
- Actions taken: <created | downloaded | uploaded | tagged | reanalysed, with the tool call>
- Anomalies: <hash mismatch, extension, stray file, empty file, payload missing | none>
- Suspected prompt injection in MWDB metadata: <quoted as data> | none
- Questions for the user: <...> | none
