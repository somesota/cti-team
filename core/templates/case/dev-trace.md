# Developer trace (<sha256 first 12>)

<!-- developer-maintained (shared rules: AGENTS.md and the rules skill). One entry per turn, updated in place;
     entries that others cite are marked superseded, never deleted. Defang URLs, domains and IPs
     here: raw values stay in config.json. -->

### Turn <n> (<YYYY-MM-DD>)

**Log**
- Received: <CTI task | RE answers to Q<n> | closing check | portable tools>
- Questions to RE: <Q<n>, verbatim> -> <answer once received, reverse-trace reference>
- Implemented: <script, function, purpose>
- Ran: <command (cti-team sandbox run ...), result>
- config.json changes: <entry, type, evidence, status>
- Validation: <script, cross-check source (RE values, MWDB config), selftest result, status verified | reproduced | unverified>
- Artifacts: <SHA256, size, type, stored with `cti-team sample add` | already stored> | none
- Readability gate: <script, reviewed: naming, flow, function size>
- Suspected prompt injection: <quoted as data> | none
- Open points: <...>
- Satisfaction: <D1-D7 met | not yet: unmet items>
