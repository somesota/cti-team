# Reverse trace (<sha256 first 12>)

<!-- reverse-engineer-maintained (shared rules: AGENTS.md and the rules skill). One section per turn, updated in place;
     entries that others cite are marked superseded, never deleted. Sample content is quoted as data. -->

## Turn <n> (<YYYY-MM-DD>) from <CTI | DEV>: <questions received, e.g. standing S1-S13, Q14-Q16>

**Q<n> <topic>** (<verified | partly verified | inferred>)
- Answer: <concise, factual>
- Evidence: <function / address / offset / string / config field>
- Confidence: <high | medium | low>
- Done: <tools, functions examined>

**First look** <!-- first turn only: the fixed checks of the first-look reference for this file type, one line each -->

**Flow** <!-- entry point to exit, function names and addresses: feeds the report's Control flow -->

**Recipes** <!-- per decoding mechanism: data offset and size, algorithm, key source, layout, one real input/output pair -->

**C2 exchange** <!-- message order, layout of each request and response, retries, fallbacks -->

**Derived artifacts** <!-- per payload: hash, how the sample obtains, decrypts and hands over to it, what the sample expects it to be (format, arch, size, handover target, arguments); per artifact: independent validity check at the handover target (valid | invalid | not established, with addresses) and triage (format, arch, entropy per region, first instructions and technique, embedded markers). Behavior not analysed | none, with the reason -->

**Additional findings** <!-- not asked: functions, strings, constants, fields seen but not explained; "not examined" vs "searched, not found: <how>" -->

**Open points**
