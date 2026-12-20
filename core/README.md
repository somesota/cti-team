# core

What the workspace is built from. `integrations/` says
which product fills a slot.

| Path | What it is |
|---|---|
| `safety.md` | **The safety rules, and the only place where they are written.** Read this first |
| `slots.toml` | The four tool slots of the lab |
| `templates/` | The templates of the workspace files (`cti-team.toml`, `env.example`, the generated `AGENTS.md`), and `sandbox-env/`: what the sandbox image is built from |

| `skills/` | One folder per skill: `SKILL.md` and, for what is read on demand, a `references/` folder. Written so far: `development`, `reverse-engineering`, `hunting`, `cti`, `yara`, `stix` |

| `roles/` | One short file per role: which skill it loads, which tools it gets, and how it is called. `cti-analyst` is the role the main session runs as (`main: true`); it starts `reverse-engineer`, `developer` and `hunter` as agents, each one fresh at every call |

Not written yet: `references/` (files a role reads on demand). `cti-team build` assembles them
into the workspace when they exist. A role or a skill states no safety rule of its own.

A local version of a role or a skill is not made here: it is a copy in
`<workspace>/overrides/`, followed by `cti-team build`.
