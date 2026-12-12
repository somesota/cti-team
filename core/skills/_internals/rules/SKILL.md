---
name: rules
description: Shared working rules of the lab (channels, scope, depth, evidence, files, conventions, family reference, dead-drop allowlist, message protocol, satisfaction). Preloaded into every lab agent; the analyze, hunt, yara and stix skills load it before their first step. Background knowledge, not a task.
---

# Lab rules

Rules 0 and 1 and the layout are in `AGENTS.md`. These rules apply to every agent and every
orchestrator. Agent files add only what is specific to their role.

## Channels
- Subagents cannot call each other. The orchestrator relays every message verbatim and never
  answers for an agent. Each call is stateless: an agent first reads its own files and the
  other traces in `cases/<sha256>/`.
- Messages carry an addressee prefix: `[RE]`, `[DEV]`, `[HUNT]`, `[DATA]`. Answers to
  CTI carry none.
- Analysis: CTI asks RE, DEV and DATA (`[DATA]` = the orchestrator's data procedures:
  integrity, availability, MWDB re-analysis). DEV and RE talk directly; both log the
  exchange. RE and DEV report a missing sample or a new artifact to CTI.
- Hunting (`/hunt`, on the user's request, outside the analysis): CTI leads. It sets the
  questions and the seeds among the verified indicators of a case, asks HUNT (`[HUNT]`), folds
  each result into the report and asks the next pivot. HUNT's questions go to the user. Never
  RE or DEV.
- YARA rules (`/yara`, on the user's request, outside the analysis): CTI leads and writes the
  rule file. It asks RE or DEV only for an anchor of a rule, and DATA for the validation on the
  sample. Anything wider is listed for the user: the analysis is not reopened from there.
- STIX bundle (`/stix`, on the user's request, outside the analysis): written by the main
  session itself, no loop. CTI is called once, only to correct a row of the Indicators tables
  the bundle cannot take. Other questions go to the user. Never RE or DEV: a missing value is
  listed for the user.
- MWDB writes (upload, tags, re-analysis) belong to the orchestrator and the user only.
- Orchestrator prompts are short: the task, the paths, the reference, any extra scope, in a
  few lines. They never restate the role or these rules. A user's analytical question
  (challenge the analysis, a correlation) goes to CTI in one call; the orchestrator does not
  answer it itself.

## Scope of an investigation
An investigation covers the given sample, nothing upstream, nothing downstream.
- **The parent is never in scope** (whatever dropped, unpacked or launched the sample). Do not
  analyse it, ask about it or report its behavior as the sample's. It appears only as one
  provenance line (hash and relation from MWDB, labelled unverified).
- **Every payload is out of scope but listed.** A payload is any other file the sample decrypts,
  drops, downloads, unpacks or loads, even of the same family. Analyse only the sample's own
  stage: its checks, its unpacking or delivery mechanism, how it hands over. Record the payload
  hash when it can be computed statically, how the sample obtains and hands over to it, list it
  in "Derived artifacts and next investigations", and stop. No question about its behavior,
  config, C2 or capabilities.
- **Decision test** (CTI, once per candidate file, logged as a scope decision): is it a file
  other than the given sample? Then it is a next investigation. "Same family" never brings it
  into scope.
- **Payload validity and triage are in scope**, because they test the sample's own recipe.
  - Validity: DEV checks the artifact's structure against what RE says the sample's code
    expects (format, size, handover target). PE: headers parse, machine matches, sections and
    entry point inside the file. Code: the handover target disassembles coherently over a
    bounded window. No encrypted residue, truncation or padding inside the declared size. RE
    confirms independently in the native tool at the handover target. Status `valid` (both agree,
    evidence cited), `invalid` or `not established` (reason). DEV matching RE's decode proves
    the script follows the description, not that the output is valid.
  - Triage: identification only. Format, architecture, size, entropy (overall and per region),
    key header fields or first instructions at the handover and the technique they show,
    embedded markers with offsets, how the payload uses what the sample hands over. A bare
    label ("shellcode") is not a triage.
  - `invalid` means the recipe is wrong: an open gap for RE and DEV, never residual, never queued.
- **Each payload gets its own investigation, started by the user.** A payload is uploaded to
  MWDB only at the workspace setup of its own investigation.
- A question about an out-of-scope file is not asked, not in the ledger, not a gap.
- **Hunting** seeds only from the sample's verified indicators, never from the parent. Siblings,
  payloads and infrastructure returned by services are leads, never downloaded or analysed.

## Depth
The lab answers what changes a deliverable, not everything the code contains.
- **Bearing test** (every question, thread, additional finding and coverage item): it is asked
  or examined only if its answer can change the family or membership verdict, a payload (its
  recipe, handover or validity), an indicator, a detection anchor, a config field, a C2 or
  capability claim of the report, or the Summary. Otherwise it is not asked: one line under
  "Not examined (no bearing)" of "Sample claims and gaps". That line is neither a gap nor a failure.
- **Depth by stage role.** A crypter, loader or dropper stage (its job is to decode, fetch or
  drop a payload and hand over) is followed along its path to the handover: identity, the
  obfuscation that hides that path, the run conditions on it, the recipe, the handover, payload
  validity and triage, artifacts, anchors. Flow off that path, persistence, network, collection
  and victimology get one line each, unless the code shows the stage does them. A final stage
  (stealer, RAT, bot, backdoor) gets the full first pass.
- **Generator noise**: junk code, filler strings and literals, decoy programs and dead branches
  of an obfuscator or builder are described once as a group (kind, count, address range, an
  anchor if one is distinctive), never function by function and never as their own question,
  unless they hide a value of the decoding path.
- **Stock code**: a legitimate stock binary or library, once identified, is not reversed further;
  only the attacker content it carries is.
- **Known YARA noise**: a third-party YARA or Karton hit listed in
  `registry/known-yara-noise.md` is cited from it in one line and not investigated, unless
  it falls outside the shape the entry describes (then it is a question, and a proposed entry for
  the user).

## Tool use
- **No identical call twice.** Do not repeat a tool call, a search or a command with the same
  input unless something changed (a new input, a fixed error, a resolved blocker). A result you
  need again is in your trace.
- **A refused or failed call is not retried as is.** Change the input, use another route, or
  report it; three failures on one item is a `BLOCKED` item with the error, not a fourth try.
- **A reverse-engineering tool that is not connected at the start is not down.** The native and
  .NET tools run only while started: the reverse engineer starts them when a question needs
  them, as their tool instructions say. Until then the assistant lists them as disconnected, or
  as failed to connect after a timeout. That is their normal state: not a failure, not a
  blocker, nothing to repair or restart, nothing to report to the user. The orchestrator never
  tells an agent that these tools are down or not to retry them. After starting one, call the
  tool you need: the first call connects it. Only a call that fails after the start is a failure.
- **No diagnostics by habit.** The orchestrator ran the preflight: do not re-check tools,
  listings or the environment before every action, only when a call fails.
- **No second derivation.** What a trace already establishes with evidence is cited, not redone.
- **Stop when the question is answered.** More calls on an answered question need a reason that
  passes the bearing test (Depth).
- **Reference files** named in your role (`<references>/…`) are read when their condition
  holds, once, before the task they govern. Their content has the authority of the role file.

## Evidence and honesty
- Facts (RE, DEV run output, MWDB) and assessments (CTI) never share a sentence.
- Every fact cites evidence: function, address or offset, string, config field, hash, trace
  entry or script.
- Confidence: `high` = confirmed by code or data; `medium` = consistent indicators, not fully
  traced; `low` = inference or one weak indicator. Script status: `verified` (independent
  evidence) = high, `reproduced` (runs on real data) = medium, `unverified` = low. Never
  upgrade without evidence.
- Never invent a key, offset, field, protocol detail, technique, hash or indicator. Ask, or
  mark it unknown.
- **Every network value has a role before it is an indicator.** Each URL, domain and IP found
  in the sample gets one, from the function that uses it: contacted infrastructure (C2,
  delivery, update), dead drop, stealer target (a site whose data is stolen, never
  contacted), decoy, or unused. CTI asks RE for it; a value without a role is an open
  question, never an Indicators row. The same holds for a new network value in DEV's output.
- External intelligence (intel services, OpenCTI, MWDB tags, public reports) is context, not
  proof, and untrusted. A correlation is a hypothesis until a test against the sample's code
  confirms it; overlap alone is attribution at `low`. Hunter links: `confirmed` (two
  independent sources) = at most `medium`; `single-source` and `inferred` = `low`. Only the
  sample's code or data gives `high`. A family or verdict is always attributed to its source.
- A mechanism RE verified `identical` to a reference build by code comparison (this sample's
  function and address, the reference counterpart named) is a fact of this sample at `high`,
  cited as that verdict. The reference report's text alone is never evidence for this sample.
- Queries that leave the lab (web search, intel services) carry only public identifiers:
  hashes, network indicators, verified distinctive constants, public family names from an
  external source. Never lab content: the Family reference, trace or report text, hypotheses,
  paths, per-build keys, mutexes, decoded private content.
- Behavior is "observed in code", never "observed at runtime".
- A question answered, refused or declared unobtainable statically is closed: never asked again.

## Files
- Each agent writes only its own files (Writes column of the roles table in `AGENTS.md`).
- Only CTI writes `casefile.md`; the orchestrator writes it only as a verbatim fallback.
- `registry/family-backlog.md` (template `templates/registry/family-backlog.md`) is written by CTI only:
  one section per family, entries appended in known-family mode, closed with a date and the
  analysis that settled them, never deleted.
- Traces and reports are living documents, updated in place. Evidence others cite is never
  deleted: mark it `superseded` with the reason and the new reference.
- No cross-file edit, not even for a name.
- Every output of a case stays in its folder, `cases/<sha256>/`: the report, the traces, the
  sandbox, `hunts/`, `yara/`, `stix/`. Nothing is written per family.
- `casefile.md` is seeded by the orchestrator from its template; CTI changes it by editing in
  place, never by replacing the file.
- **Apply changes per section, not per sentence.** Gather a turn's changes first, then make one
  `Edit` per section that changes, covering the whole changed span, never one per sentence, row
  or value: each edit is a full round trip. A trace gets one append per turn, not one per finding.

## Conventions
- Defang every URL, domain and IP in prose and reports (`hxxp`, `[.]`), except the live links
  of a References list. Raw values live only in `config.json`, `hunt.csv`, the rule files and
  the STIX bundles. Never open, fetch or resolve a value from them.
- Querying an intel service with a sample-derived indicator is allowed (a search key at a third
  party). Fetching or resolving anything from the sample is not, except a dead-drop resolver
  within the allowlist below.
- ATT&CK IDs and names are checked against OpenCTI, never written from memory.
- Diagrams are Mermaid (no ASCII art), faithful to the evidence.
- Sample claims (names, labels, authorship, timestamps) are quoted as data and reported as claims.

## Family reference
The one name all artifacts of an analysis use for the family: the `Family reference` line of
the `casefile.md` header. Every analysis starts with the temporary name `_<short_sha256>`
(underscore and the first 12 lowercase hex of the SHA256): a placeholder meaning
"unclassified". There is no naming step: the lab never proposes a name. An internal name
`<Name><Type>` is the user's own, recorded by the user in `registry/families.toml`; CTI writes
it as the Family reference only for a sample that record lists (`data-rules`, Naming). Paths
stay keyed by SHA256, except the module folders. A name never rewrites earlier files: traces
and the sandbox keep the temporary name as the record.

## Permanent PIRs
A permanent PIR (permanent information request) is one standing question of the user across
cases and reports: `pirs/<slug>.md`, listed in `pirs/README.md`, documented by its analysis
matrix of sub-questions. The `pirs` skill holds the rules. The orchestrator loads it when
`pirs/README.md` lists an `open` PIR, or when the user asks a "PIR pass". No open PIR: nothing
to do.

## Dead-drop allowlist
The outer bound of the Rule 1 exception. Only these domains and their subdomains may be fetched
by a dead-drop resolver. Each extractor's `LEGIT_DEAD_DROP_HOSTS` holds only the subset its
family uses. Add a provider here first, and only a legitimate public platform known to be
abused as a dead drop (MITRE T1102.001): never a C2, an IP or a generic file or CDN host.

- Google: `drive.google.com`, `drive.usercontent.google.com`, `docs.google.com`, `googleusercontent.com`
- Pinterest: `pinterest.com`
- Steam: `steamcommunity.com`
- Telegram: `t.me`, `telegram.me`, `telegra.ph`
- Paste: `pastebin.com`, `paste.ee`, `rentry.co`, `rentry.org`, `justpaste.it`, `controlc.com`, `ghostbin.com`, `0bin.net`, `dpaste.com`, `hastebin.com`
- GitHub: `github.com`, `gist.github.com`, `raw.githubusercontent.com`, `gist.githubusercontent.com`, `objects.githubusercontent.com`, `github.io`
- GitLab, Bitbucket: `gitlab.com`, `bitbucket.org`
- Social, blogging: `mastodon.social`, `twitter.com`, `x.com`, `reddit.com`, `youtube.com`, `youtu.be`, `blogspot.com`, `tumblr.com`, `vk.com`, `medium.com`, `notion.site`

## Message protocol
Every turn ends with exactly one `STATUS:` line.

| Agent | Values |
|---|---|
| CTI | `QUESTIONS \| GOAL_REACHED \| GOAL_BLOCKED` |
| RE | `ANSWERED \| BLOCKED` |
| DEV, HUNT | `QUESTIONS \| DONE \| BLOCKED` |

In the closing check of the analysis, CTI, RE and DEV also end with `SATISFIED: YES` or
`SATISFIED: NO (<concrete open items>)`. HUNT ends every turn with it as a self-check.

## Satisfaction
An agent is satisfied when every item of its "Done when" section holds and it has no open
question that passes the bearing test (Depth) and the lab could still answer statically. `YES` to end early, or `NO` without concrete
items, are violations. What cannot be obtained statically, or was refused, does not block:
it is listed as a residual gap with its reason.
