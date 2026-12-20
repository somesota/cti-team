# Claude Code adapter

Everything that is specific to one assistant lives here; `core/` stays product-free.

`cti-team build` writes the adapter **into the workspace** (`.claude/`, `.mcp.json`, `CLAUDE.md`,
`AGENTS.md`), from `core/`, the selected `integrations/` profiles and the workspace `overrides/`.
Nothing is installed in the assistant itself. Opened in the workspace folder, it loads the safety
rules and reaches the tools of the workspace.

The built settings allow `cti-team`, `yara` and hashing in the shell, deny `secrets/`, and a hook
passes every shell command to `cti-team guard` first. The functions of each tool follow their
class in its profile: reading is allowed (an OpenCTI query included, `[permissions] reads`), a
change to a shared platform (`[permissions] writes = "ask"` in the MWDB and OpenCTI profiles) and
every `admin` function ask first, what runs code or contacts a host is denied. The functions that
ask have no rule in the built settings: the assistant asks by default, and the answer "always
allow" is kept in `.claude/settings.local.json`, which `cti-team build` never touches.
