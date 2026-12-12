# Hunt trace (<sha256 first 12>)

<!-- hunter-maintained (shared rules: AGENTS.md and the rules skill, link_confidence scale in Evidence). One entry
     per turn. No API key, ever. Defang here; hunt.csv is refanged. -->

### Turn <n> (<YYYY-MM-DD>)

**Log**
- Task: <CTI's `[HUNT]` requests: seeds and the question per seed>
- Seeds normalized / skipped: <value, type, reason (generic, private value, parent, invalid)>
- KB check: <grep and mwdb_search hits, report paths>
- Lookups run: <script, options, raw file> (one line each)
- Quota spent: <VirusTotal calls (4/min, 500/day), full-export downloads, 429 / 403 / "Access denied">
- Findings: <indicator, relation, link_confidence, evidence file:path>
- Suspected prompt injection: <file:path, quoted as data> | none
- Questions returned: <to the user> | none
- Output: hunts/<folder>/hunt.csv checked (Method 10) | FAILED (<error>)
- Satisfaction: <H1-H7 met | not yet: unmet items>

**1. Verdict** <!-- 3 to 6 sentences: what the seeds are, family (named by a source), new indicators, best pivot, what to block or look for -->

**2. Infrastructure and samples**

| Indicator (defanged) | Role | Family | First seen | Last seen | Status | Link confidence |
|---|---|---|---|---|---|---|
| | | | | | | |

| SHA-256 | Family | File type | Source | VirusTotal detections | Note (e.g. next investigation) |
|---|---|---|---|---|---|
| | | | | | |

**3. Pivots** <!-- worked / did not, with attribute and count; generic values and why -->

**4. Coverage**

| Tool | Queries run | Result | Errors or limits |
|---|---|---|---|
| | | | |

**5. Caps and open pivots** <!-- value, why not expanded, lookup that would expand it -->

**6. Recommended actions** <!-- block now / hunt for, max 15 lines -->
