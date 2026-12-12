# Reproduction scripts (<sha256 first 12>)

<!-- Copy to cases/<sha256>/sandbox/README.md. Static values live in config.json next to it. -->

> Developer-maintained. Everything here is static and offline: nothing executes the sample
> or its derived payloads (Rule 0) and nothing contacts a host (Rule 1).
> Run in the sandbox, from the workspace root: `cti-team sandbox run` (no network, sample read-only).
> Updated: <YYYY-MM-DD>

<!--
One row per script. Status: verified (matches independent evidence: reverse engineer's
values or MWDB config) | reproduced (runs on real data, no independent evidence) |
unverified (implemented from a description, not run on real data).
Evidence points to reverse-trace.md entries (function / address). Sample-derived
constants stay in one labelled block, each with its evidence.
-->

## Scripts

| Script | Purpose | Input -> output | Status | Evidence |
|---|---|---|---|---|
| | | | | |

## Algorithm flow

<!-- For each script, the steps in the order the sample performs them (locate -> read -> decode ->
     validate -> emit), one line each, naming the step function. A human must be able to follow
     the logic without opening the code. -->

1.

## Usage

```
cti-team sandbox run cases/<sha256>/sandbox/<script>.py --help
cti-team sandbox run cases/<sha256>/sandbox/<script>.py --selftest
cti-team sandbox run cases/<sha256>/sandbox/<script>.py samples/open/<sha256>
```

## Test vectors

| Script | Input (offset / hex / SHA256) | Expected output (SHA256 or value) | Source |
|---|---|---|---|
| | | | |

## Derived artifacts

| SHA256 | Type | Size | Produced by | Stored in |
|---|---|---|---|---|
| | | | | `samples/<sha256>.zip` |

## config.json

| Entry | Type | Used by | Evidence | Status |
|---|---|---|---|---|
| | | | | |

## Dependencies and limits

- Dependencies: standard library plus the sandbox libraries used (`sandbox-env/requirements.txt`, list them here); run with `cti-team sandbox run cases/<sha256>/sandbox/<script>.py`.
- Not reproducible statically (Rule 0) / not validated:
