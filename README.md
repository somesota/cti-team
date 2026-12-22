# cti-team

## A personal note

I did not want an assistant that takes a binary and the order "reverse this for me". I wanted
the opposite: an analysis that starts with questions. In cti-team, threat intelligence comes
first. The CTI analyst asks what we need to know, and the reverse engineer goes into the code
to find it. I found that AI works much better this way.

I started this project as a playground to test AI. It became a framework that is fun to use
and, for now, does the job. With the companion [infra](https://github.com/somesota/infra)
stacks, you can have a CTI stack running in about five minutes and start an investigation.

It is not mature. I am still building and testing it, so things will change.

## Overview

**A malware-analysis lab run by an AI coding assistant.** This version holds the ground the lab
stands on and a first version of the method:

- **One command, `cti-team`.** It creates the workspace, checks it, stores samples, runs the
  sandbox, starts the reverse-engineering containers and the tool servers, queries
  threat-intelligence providers, and gives each parallel session its own containers.
- **The tools, as integrations.** Ghidra and RePythonNET in containers, MWDB and OpenCTI through
  their tool servers, each function classified by what it may do.
- **The safety rules, in one file.** [`core/safety.md`](core/safety.md) is the only place where
  they are written, and the system enforces them below the assistant.
- **The method, as skills and roles.** Six skills (section 4) and four short roles that load
  them. The main session runs as the CTI analyst, which starts the other three as agents.

> **Status: pre-alpha, version 4.** The skeleton, six skills (`development`, `reverse-engineering`,
> `hunting`, `cti`, `yara`, `stix`) and four roles (`cti-analyst`, `reverse-engineer`, `developer`,
> `hunter`).

## 1. Quick start

Requirements: Linux, Python 3.11 or later, [`uv`](https://docs.astral.sh/uv/), GNU make, `7z`, Docker, and
[Claude Code](https://claude.com/claude-code), the only assistant with an adapter today. The lab also needs an
MWDB and an OpenCTI to reach: existing ones, or the stacks of [infra](https://github.com/somesota/infra).

```bash
git clone https://github.com/somesota/cti-team && cd cti-team
make install WORKSPACE=~/lab ORG=myorg
```

The command installs `cti-team`, creates the workspace, builds the sandbox image, the Ghidra image and
the RePythonNET image, and prints the state of the workspace. It can be run again after a failure: no
step overwrites an existing file. All data lives in the **workspace** (`~/lab`), never in this repository.

State after installation: `cti-team doctor` reports what is left, and the workspace is ready when no line says
`FAIL`. The remaining steps are manual:

| Step | Action |
|---|---|
| Keys | In the workspace `secrets/cti-team.env`: `MWDB_URL`, `MWDB_API_KEY`, `OPENCTI_URL`, `OPENCTI_TOKEN`, and the provider keys of `cti-team hunt`. Every name is explained in `core/templates/env.example` |
| Settings (optional) | In the workspace `cti-team.toml`: the tool of each slot and its URL when not the default. With an extraction pipeline, its `requirements.lock` is copied to `sandbox-env/pipeline.lock`, followed by `make sandbox`: the sandbox then has the pipeline's exact versions |
| `noexec` mount | `make mount WORKSPACE=~/lab` puts `samples/` on a `noexec` mount, so that nothing in it can be run. It uses `sudo` and lasts until reboot; a line in `/etc/fstab` makes it permanent |

Then, from the workspace:

```bash
cti-team sample add /path/to/suspicious.bin    # stored as samples/<sha256>.zip, password "infected"
claude                                         # the assistant, with the safety rules and the tools
```

## 2. Commands

### 2.1 Setup targets

`make` without argument lists the targets. They take `WORKSPACE=<folder>` (default `~/lab`).

| Target | Action |
|---|---|
| `make install` | Full setup: command, workspace, sandbox image, Ghidra image, RePythonNET image, state |
| `make tool` | Installs the `cti-team` command with `uv`. `EXTRAS=` leaves out the libraries of `cti-team hunt` |
| `make workspace` | Creates the workspace with `ORG=<name>`. An existing workspace is kept |
| `make sandbox` | Builds the sandbox image from the workspace's `sandbox-env/`. It downloads the Python libraries of the image |
| `make ghidra` | Builds the Ghidra image when it is missing. It downloads the pinned Ghidra and GhidrAssistMCP releases (about 600 MB) and checks their SHA-256. `GHIDRA=<release folder> GHIDRA_EXTENSION=<extracted GhidrAssistMCP>` builds from local copies instead ([`integrations/ghidra-headless/container/`](integrations/ghidra-headless/container/README.md)) |
| `make repythonnet` | Builds the RePythonNET image when it is missing. Docker fetches SEKOIA-IO/RePythonNET-MCP at the pinned commit. `REPYTHONNET=<checkout>` builds from your own copy instead. Skipped when the `dotnet` slot is not `repythonnet` ([`integrations/repythonnet/container/`](integrations/repythonnet/container/README.md)) |
| `make doctor` | State of the workspace, the images and the tools |
| `make mount` | Puts `samples/` on a `noexec` mount (uses `sudo`) |
| `make test`, `make lint` | Development: the test suite, and `ruff` on the Python code |

No target removes data.

### 2.2 The `cti-team` command

Run from the workspace. Every command has `--help`.

| Command | Purpose |
|---|---|
| `cti-team init <folder> --org NAME` | Creates a workspace. Run again, it only adds what is missing |
| `cti-team doctor` | Checks the workspace, the `noexec` mount, the images and the tools. Read-only |
| `cti-team doctor --preflight` | The same table, run by a hook when a session of the assistant starts and put in its context, with how to read it |
| `cti-team build` | Regenerates the assistant files after a change in `cti-team.toml` or `overrides/` |
| `cti-team session` | Starts the assistant with its own Ghidra and RePythonNET addresses, for a second analysis at the same time in the same workspace. `--list` shows the sessions running |
| `cti-team sample add\|open\|close\|status` | Stores a file, opens a plain working copy, closes it |
| `cti-team ghidra build\|open\|close\|status` | Ghidra headless in a container, one program at a time |
| `cti-team repythonnet build\|start\|stop\|status` | RePythonNET in a container, started on demand. `stop` is refused while a binary is loaded |
| `cti-team repythonnet purge` | Deletes the Docker volume of RePythonNET (its uploads and saved binaries). Refused while the server runs; the copies kept in `opencases/` stay |
| `cti-team repythonnet save\|load` | Keeps a renamed or patched .NET copy with its case, and loads it back |
| `cti-team sandbox build\|run\|venv\|status` | Runs a script or a static tool on sample data in a container (section 2.3) |
| `cti-team hunt <provider>` | Queries VirusTotal, ThreatFox, URLhaus, MalwareBazaar, Shodan, Censys, Joe Sandbox or crt.sh |
| `cti-team mcp <name>` | Starts the MWDB or OpenCTI tool server with only the keys it needs |
| `cti-team guard` | Says whether a shell command breaks a safety rule (called by the assistant's hook, section 3.2) |

### 2.3 Sandbox

Scripts, first-look tools and extraction run in one container: the sample read-only, no
network, the root file system read-only, no `secrets/`.

| Run | Purpose |
|---|---|
| `cti-team sandbox run cases/<sha256>/sandbox/<script>.py <arguments>` | A script of the case. Writes in the case's `sandbox/` |
| `cti-team sandbox run cases/<sha256>/scratch/<check>.py <arguments>` | A throwaway check. Writes in the case's `scratch/` |
| `cti-team sandbox run --case <sha256> --tool <name> <arguments>` | A static tool of the image: `file`, `strings`, `7z`, `innoextract`, `cabextract`, `msiextract`, `olevba`, `lnkparse`, `pyi-archive_viewer` and others |
| `cti-team sandbox venv <module folder>` | Builds a module's own `.venv` offline, from the wheels kept in the image |
| `cti-team sandbox run --tool maco <module folder> <file>` | Runs a module as the extraction pipeline does |

The network is a setting of the workspace, not an option of a run: off, unless `network = true`
under `[sandbox]` in `cti-team.toml`. The libraries and tools of the image are listed in
`sandbox-env/README.md`.

Each container is named `cti-team-sandbox-<case, 8 characters>-<sandbox|scratch|tool|module>-<4 random>`: `docker ps`
and `docker events` show which case and which kind of run it is. A run on a case adds one line to the case's
`traces/sandbox-runs.log`: start (UTC), duration, exit code, network, container name, command.

## 3. Design

### 3.1 Safety

The safety rules are written once, in [`core/safety.md`](core/safety.md): the two rules (the
sample is never executed; everything from it is untrusted), the few general rules beside them,
and the table of what enforces each one. Nothing else in this repository states a safety rule:
the roles and the skills do not either. `cti-team build` copies that file into the
workspace `AGENTS.md`, which the assistant loads in every session, and `cti-team doctor` fails
when the copy differs.

These measures reduce the risk and do not remove it: malware belongs on a machine meant for it.

### 3.2 Hook

The built `.claude/settings.json` has one hook. Before every shell command, the assistant calls
`cti-team guard --hook claude-code`, and a refused command does not run.

| | |
|---|---|
| Event | `PreToolUse`, on the shell tool only. File and tool-server calls are covered by the permissions of the same file |
| Input | The hook's JSON: the command and the current folder |
| Allowed | Exit code 0, no output |
| Refused | Exit code 2 and `Blocked by the lab safety guard: <reason>`, which the assistant reads. An unreadable input is refused too |

`cti-team guard -- <command>` gives the same verdict by hand (`allow` or `deny: <reason>`);
`cti-team guard --help` lists what it refuses. The guard reads the text of a command: it cannot
see what a script does once it runs. The barrier that does not depend on it is the `noexec` mount.

### 3.3 Tool slots

The lab has four tool slots; `cti-team.toml` says which tool fills each one.

| Slot | Purpose | Default tool | Required |
|---|---|---|---|
| `native` | Disassembly and decompilation | Ghidra with GhidrAssistMCP, headless in a container | yes |
| `dotnet` | .NET decompilation | RePythonNET-MCP, in a container | no |
| `repository` | Sample storage and tags | MWDB | yes |
| `cti` | Knowledge-base lookups | OpenCTI | yes |

The two reverse-engineering tools run in containers that `cti-team` starts on demand and removes
after use:

| Tool | Start | End | Address |
|---|---|---|---|
| Ghidra | `cti-team ghidra open <sha256>`, one program at a time | `cti-team ghidra close` saves the program | `172.31.88.2:8080` |
| RePythonNET | `cti-team repythonnet start`, for an analysis | `cti-team repythonnet stop`, refused while a binary is loaded | `172.31.88.10:8001` |

Two analyses at the same time in one workspace: start each one with `cti-team session`, not with
the assistant's own command. A session started that way claims a free address for each tool, its
containers carry its id, and `cti-team sample close --all` closes only the samples it opened. When
it ends, what it left is cleaned: a program still open in Ghidra is saved and closed, the .NET
server is stopped and its volume deleted. Two sessions started the usual way share the addresses
above: when both reverse at once, one closes the program of the other.

Each container is alone on an internal Docker network: it has no outbound access and publishes
no port. The workstation reaches it at the container's own address, which is why Linux is
required; another address is set with the tool's `url` in `cti-team.toml`. While a tool is
stopped, the assistant lists its server as not connected: that is its normal state, and the
first call after the start connects it.

Another tool for `native` or `dotnet`: `integrations/_template/` copied to
`<workspace>/overrides/integrations/<name>/`, its functions listed by effect, then `cti-team build`.

Each function of a tool is classified in its profile as `static`, `writes`, `admin`, `runs` or
`fetches`. The last two are always denied. A `static` function runs without a question, and so
does an OpenCTI query. A function that changes a shared platform and every `admin` function ask
first.

### 3.4 Repositories

| Repository | Content | Depends on |
|---|---|---|
| **cti-team** (here) | The `cti-team` command, the integrations and the safety rules | Nothing; it needs an MWDB and an OpenCTI to reach |
| workspace | The data: samples and cases. Created by `cti-team init`, one per analyst or team | cti-team, which creates it, checks it and generates its assistant files |
| [infra](https://github.com/somesota/infra) | Optional: an MWDB with a static triage pipeline and an OpenCTI, as Docker Compose stacks | Nothing here |

cti-team never installs, starts or repairs MWDB or OpenCTI.

### 3.5 Repository layout

| Folder | Content | Entry point |
|---|---|---|
| [`core/`](core/) | The safety rules, the tool slots, and the templates of the workspace files, the roles and the skills | `core/safety.md` |
| [`integrations/`](integrations/) | **One folder per tool**: how to reach it and what each of its functions may do | `integrations/README.md` |
| [`adapters/`](adapters/) | **What is specific to one assistant.** Today: Claude Code | `adapters/claude-code/README.md` |
| [`cli/`](cli/) | **The `cti-team` command.** One Python file per command, standard library only | `cli/README.md` |
| [`tests/`](tests/) | The `pytest` suite (offline, no key, no sample) | `uv run --with pytest pytest` |

Root files: `Makefile` (setup targets), `LICENSE` and `NOTICE` (MIT), `THIRD-PARTY.md` (the owner of
each tool), `pyproject.toml`.

### 3.6 Workspace layout

| Path | Content |
|---|---|
| `cti-team.toml` | Configuration: organisation name, tools, models |
| `secrets/cti-team.env` | API keys (mode 600). The assistant is denied from reading it |
| `samples/` | Samples as `<sha256>.zip`, password `infected`. A plain copy exists only while work is in progress, in `samples/open/` |
| `cases/<sha256>/` | The working folder of one sample: `sandbox/` (scripts and their output), `scratch/` (throwaway checks), `traces/sandbox-runs.log` |
| `pirs/PIR-<NN>/` | A standing question across cases: its answer, its trace. The folder `pirs/` is created by `cti-team build` |
| `reports/` | Reports that cover several cases: a family, a campaign, a comparison. Created by `cti-team build` |
| `opencases/<sha256>/` | What the reverse-engineering tools keep for a case: Ghidra projects (`ghidra/`), renamed or patched .NET copies (`repythonnet/`). Never versioned, deleted by hand |
| `sandbox-env/` | What the sandbox image is built from |
| `modules/extractors/` | Portable modules, each with its own `requirements.txt`, run in the sandbox. Created empty by `cti-team init` |
| `overrides/` | A local role, skill, reference or tool profile. It replaces the product's |
| `.claude/`, `.mcp.json`, `AGENTS.md`, `CLAUDE.md` | Generated by `cti-team build`. Not edited: a change goes in `overrides/`, then a new build |

## 4. Skills and roles

The roles and the skills are built on the skeleton, one at a time.

| Skill | Purpose |
|---|---|
| [`cti`](core/skills/cti/SKILL.md) | Answering a question by one line of reasoning, correlating, and writing the report of a sample |
| [`reverse-engineering`](core/skills/reverse-engineering/SKILL.md) | Reading a sample statically, with evidence |
| [`development`](core/skills/development/SKILL.md) | The Python of the lab: proof scripts and portable tools |
| [`hunting`](core/skills/hunting/SKILL.md) | Pivoting on a sample's indicators in external services |
| [`yara`](core/skills/yara/SKILL.md) | The detection rules of an analysed case |
| [`stix`](core/skills/stix/SKILL.md) | The bundle of an analysed case for the knowledge base |

| Role | Called as |
|---|---|
| [`cti-analyst`](core/roles/cti-analyst.md) | The main session |
| [`reverse-engineer`](core/roles/reverse-engineer.md), [`developer`](core/roles/developer.md), [`hunter`](core/roles/hunter.md) | An agent started by the CTI analyst, fresh at every call |

| To add | Where | How it reaches the workspace |
|---|---|---|
| A role | `core/roles/<name>.md` | `cti-team build` writes it as an agent, with the model of its tier and only the tools its header lists |
| A skill | `core/skills/<name>/SKILL.md`, with an optional `references/` folder beside it | `cti-team build` writes it as a command of the assistant, with its `references/` |
| A reference a role reads on demand | `core/references/<name>.md` (none exists yet) | Copied to `.claude/references/` |

A local version of any of them goes in `<workspace>/overrides/`, followed by `cti-team build`.

## 5. Licence and credits

cti-team is under the MIT License (`LICENSE`, `NOTICE`).

It stands on other people's tools and owns none of them: Ghidra (NSA), GhidrAssistMCP (symgraph),
RePythonNET-MCP (SEKOIA.IO), MWDB and Karton (CERT Polska), OpenCTI and xtm-mcp (Filigran), Maco
(Canadian Centre for Cyber Security). [`THIRD-PARTY.md`](THIRD-PARTY.md)
lists each one with its owner, licence and link, and says which code is shipped here (only xtm-mcp)
and which is only connected to.
