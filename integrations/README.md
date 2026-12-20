# integrations: the tools the lab can use

One folder per tool. **None of these tools belongs to cti-team**: owners and licences are in
[`../THIRD-PARTY.md`](../THIRD-PARTY.md). They are installed and run by the user; a folder here only
tells the lab how to reach a tool and what it may do with it.

| Folder | Tool | Owner | Slot |
|---|---|---|---|
| `ghidra-headless/` | Ghidra headless in a container, with the GhidrAssistMCP extension | NSA; symgraph | `native` |
| `repythonnet/` | RePythonNET-MCP | SEKOIA.IO | `dotnet` |
| `mwdb/` | MWDB | CERT Polska | `repository` |
| `opencti/` | OpenCTI | Filigran | `cti` |
| `_template/` | The starting point to describe another tool | | |

The companion repository [infra](https://github.com/somesota/infra) starts an MWDB and an OpenCTI
with Docker Compose. cti-team does not depend on it: any MWDB and any OpenCTI reached by URL and
key will do.

The sandbox container (`cti-team sandbox`) is not an integration: it is part of the command, and
its image is built from the workspace's `sandbox-env/`.

## Folder content

| File | What it is |
|---|---|
| `profile.toml` | How to reach the tool (URL or launch command, names of the keys it needs) and **every function it offers, classified by effect**: `static`, `writes`, `admin`, `runs`, `fetches`. `runs` and `fetches` are always denied; a function that is not listed is given to no role |
| `usage.md` (optional) | How a role uses the tool, operation by operation. The two reverse-engineering tools have none: their pages are in the skill, `core/skills/reverse-engineering/references/ghidra.md` and `repythonnet.md` |
| `mcp-server/` (mwdb, opencti) | The server that exposes the tool to the assistant. MWDB's is cti-team's own code; OpenCTI's is an unmodified copy of Filigran's xtm-mcp (see its `VENDORED.md`). Started by `cti-team mcp <name>` |
| `container/` (repythonnet) | The recipe of the container that `cti-team repythonnet start` starts for an analysis and `stop` removes. Built from a local checkout of SEKOIA.IO's repository |
| `container/` (ghidra-headless) | The recipe of the container that `cti-team ghidra open` starts for one program at a time. Its build downloads the pinned Ghidra and GhidrAssistMCP releases |

## Tool state: `opencases/`

Both reverse-engineering tools keep their working state per case, in the workspace, so that a
later session reopens it instead of starting again. Nothing there is evidence, nothing is
versioned, and it is deleted only by hand.

| Folder | Holds | Written by |
|---|---|---|
| `opencases/<case sha256>/ghidra/` | One Ghidra project per program (the sample, its payloads), with renames, comments and types | `cti-team ghidra open --case`, saved at close |
| `opencases/<case sha256>/repythonnet/` | Renamed or patched .NET copies, each a zip with password `infected`, and `saved.tsv` (when, which, from what name) | `cti-team repythonnet save`; `load` sends one back to the server |

## Adding a tool

1. Copy `_template/` to `<workspace>/overrides/integrations/<name>/`.
2. Fill `profile.toml`: list every function under its effect.
3. Select it in `cti-team.toml` (`[tools]`), then run `cti-team build` and `cti-team doctor`.
