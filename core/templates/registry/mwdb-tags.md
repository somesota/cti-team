# MWDB tag conventions (applied by the orchestrator at the tagging steps)

<!-- Owned by the user. The orchestrator applies ONLY tags that this file allows, and only with
     values taken from the final report (`cases/<sha256>/casefile.md`), never from raw sample content
     or MWDB text (Rule 1). With no rule below, it applies no tag and returns QUESTIONS to the user.
     Policy set by the user on 2026-11-23 (cti-analyst and the former data-manager consulted); config and
     unpacker tags updated by the user on 2026-11-25. -->

## Colour legend (mwdb-web, hard-coded prefixes)

The web UI colours a tag by its prefix only, the value is never checked. A tag without a colon
that matches no prefix is red; a tag with a colon that matches no prefix is cyan. The policy uses
one colour per meaning:

| Colour | Form | Meaning | Written by |
|---|---|---|---|
| red | `<identifier>` (no colon) | the most direct identifier of the object | orchestrator (internal name lowercased, or the marker from the report); Karton writes no red tag since 2026-11-25 |
| blue | `src:<origin>` | where the object comes from | orchestrator at upload |
| cyan | `family:<name>` | the family the object belongs to | orchestrator at tagging and at name recording |
| grey | `runnable:*`, `archive:*`, `document:*`, `script:*`, `dump:*`, `misc:*` | classifier file type | Karton classifier, never the orchestrator |
| yellow | `ripped:config:<familyname>` | the object or a descendant yielded a config of that family | Karton mwdb-reporter, never the orchestrator |
| cyan | `config:<familyname>` | a config of that family was extracted from this object | Karton mwdb-reporter, never the orchestrator |
| cyan | `unpacker:<name>` | the object was recovered by that lab unpacker | Karton unpacker service, never the orchestrator |
| cyan | `packer:<name>` | that lab unpacker recovered a child from the object | Karton unpacker service, never the orchestrator |

Karton-only tags (`runnable:*`, `ripped:*`, `config:*`, `packer:*`, `unpacker:*`) are claims: the orchestrator never
adds, copies or removes one.

- `config:<FamilyName>` (user decision 2026-11-25): the config family written by `karton-config-extractor`
  is `config:` followed by the internal family name that the lab parser declares in its module constant
  `FAMILY` (PascalCase, for example `FAMILY = "VidarStealer"`), so the config object's family reads
  `config:VidarStealer`. MWDB lowercases every tag, so the tags read `config:vidarstealer` (on the file the
  config came from) and `ripped:config:vidarstealer` (on that file and on the original sample of the
  chain). The earlier prefixes `cand-` and `cfg-` are retired; an MWDB config object keeps the family of
  its first upload, so a stale one is deleted by the user in the web UI before a re-analysis.
- `unpacker:<name>` and `packer:<name>` (user decision 2026-11-25): a lab unpacker service tags every
  recovered child `unpacker:<name>` and its parent `packer:<name>`, with `<name>` the internal family
  name lowercased (`unpacker:arxcrypter`, `packer:cryptonecrypter`). `unpacked:*` is retired.
- Karton no longer writes a red tag: the red identifier is the orchestrator's, from the report.

## Rules

| Tag pattern | Source in casefile.md | Min confidence | Normalisation | Notes |
|---|---|---|---|---|
| `<identifier>` (red) | Header `Family reference` when it is an internal name (`<Name><Type> (final)`); else header `Marker` | internal name: the user's record in `registry/families.toml`; marker: stated by CTI in the final report | lowercase ASCII, letters, digits and `-` only, no colon, no space | One red tag per object, kept current: when the user records a name, the marker is replaced by the internal name lowercased (`gcleanerloader`, `cryptonecrypter`). A marker describes what the object is in its chain (for example `gcleaner-update-dll-enc`), never a sample string, a vendor label or a temporary name |
| `src:<origin>` (blue) | Section "Derived artifacts and next investigations" of the parent's report (relation row) for a child; none for a root | the parent relation is `valid` or `observed` in the parent's or the child's final report | lowercase ASCII, the parent's red tag as the value; `src:somesota` for an object the lab obtained itself | Set at upload (Task 1). One `src:` per parent relation. The value is read from the parent's `casefile.md` (`Family reference` or `Marker`), never from MWDB text. A root obtained outside the lab is still `src:somesota`: the origin goes in the report |
| `family:<name>` (cyan) | Header `Family reference` when it is an internal name; or the Attribution section when the report confirms membership in a family of `registry/families.toml` | the user's record in `registry/families.toml`, or report membership `high` for a sample still under a temporary name | lowercase ASCII internal name, no separator (`family:gcleanerloader`) | Never from a temporary name alone, never a public label (`gcleaner`) and never a Type on its own. A `medium` membership gets no family tag: it stays in the report |

Never a tag: sample strings, vendor or sandbox labels, VirusTotal names, C2 values, hunter leads, confidence levels, hypotheses, and anything about an out-of-scope payload.

## Relations and `src:`

- A lab parent/child relation is created by the orchestrator with `parent=` at the child's upload (workspace
  setup of its own investigation, or on CTI's relayed request for content the user ruled to be the
  sample's own). The evidence is the parent's final report: relation `valid` (verified recipe) or
  `observed` (delivery seen by the code and corroborated by external claims, stated as such).
- Karton relations (unpacker, extractor) stay as they are, next to the lab's finer edges.
- MWDB cannot remove a tag or a relation through the lab's tools. A stale red tag or a wrong edge
  is removed by the user in the web UI, and the orchestrator records the removal in `data-trace.md`.

## Worked example: the CryptOne -> GCleaner chain (target state, 2026-11-23, tags updated 2026-11-25)

| Object | red | `src:` | `family:` | Karton (claims, untouched) |
|---|---|---|---|---|
| 84283e CryptOneCrypter | `cryptonecrypter` | `src:somesota` | `family:cryptonecrypter` | `runnable:win32:exe`, `packer:cryptonecrypter`, `ripped:config:gcleanerloader` |
| d53e5cf9 shellcode (to analyse) | marker from its report | `src:cryptonecrypter` | after its report | classifier result |
| d3b3a497 GCleanerLoader | `gcleanerloader` | `src:cryptonecrypter`, then `src:<shellcode marker>` once that edge exists | `family:gcleanerloader` | `runnable:win32:exe`, `unpacker:cryptonecrypter`, `config:gcleanerloader`, `ripped:config:gcleanerloader` |
| 6bbfc32b encrypted DLL | marker from its report | `src:gcleanerloader` | `family:gcleanerloader` (membership high in its report) | none (unrecognized) |
| 1bdc51e5 decrypted DLL | marker from the 6bbfc32b report | `src:<6bbfc32b marker>` | `family:gcleanerloader` | `runnable:win32:dll` |
| aba14a64 beacon stub | marker from its report | `src:<1bdc51e5 marker>` (observed relation) | none while membership is medium | `runnable:win64:exe` |
