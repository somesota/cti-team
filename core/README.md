# core: the method

Everything the lab knows how to do, as plain Markdown. No tool and no assistant is named here: a
role says "the native reverse-engineering tool", and `integrations/` says which one that is.
`cti-team build` assembles these files into the workspace.

| Path | What it is |
|---|---|
| `rules/safety.md` | The two safety rules (never execute the sample; everything from it is untrusted). Every role loads them. **Read this first** |
| `roles/` | One file per role: what it does, what it writes, what it must never do |
| `skills/analyze/` | The analysis, the only phase: the steps the main session follows to run the roles |
| `skills/hunt/`, `skills/yara/`, `skills/stix/` | Run on request on an analysed case: the hunt on its verified indicators, its YARA rules, its STIX bundle. Each result stays in the case folder |
| `skills/pirs/` | Permanent PIRs: the standing questions of the user across cases and reports |
| `skills/_internals/` | The skills the roles and the other skills load themselves; they are never commands |
| `skills/_internals/rules/`, `skills/_internals/data-rules/` | Working rules shared by the roles (evidence, tags, indicators, outputs of a case) |
| `references/` | Parts of a role that it reads only when a task needs them |
| `templates/` | The template of every file the lab writes (case files, modules, `cti-team.toml`, `env.example`), and `sandbox-env/`: what the sandbox image is built from |
| `slots.toml` | The four tool slots the method needs |

A local version of a role or a skill is not made here: it is a copy in
`<workspace>/overrides/`, followed by `cti-team build`.
