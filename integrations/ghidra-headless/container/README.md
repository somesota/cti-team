# Ghidra headless container recipe

**Ghidra is written and owned by the [National Security Agency](https://github.com/NationalSecurityAgency/ghidra)**
(Apache-2.0) and **GhidrAssistMCP by [symgraph](https://github.com/symgraph/GhidrAssistMCP)** (MIT).
Neither is a cti-team project. This folder holds only cti-team's recipe to run them headless in a
container; neither product is in this repository: the build downloads their official releases.

## Behaviour

One container serves **one program at a time** over MCP at `172.31.88.2:8080`. It is never started
by hand: `cti-team ghidra open <sha256>` starts it for a sample, `cti-team ghidra close` saves
and stops it.

| Point | Choice |
|---|---|
| Network | internal only: no outbound access, no published port; reached at the container's own address |
| Sample | only the one file under analysis is mounted, read-only; the sample folder is never mounted |
| Projects | `<workspace>/opencases/<case sha256>/ghidra/`: one ordinary Ghidra project per program (`<sha256>.gpr` and `<sha256>.rep/`), the only thing the container can write |
| User | the analyst's uid and gid, no capabilities, no new privileges, read-only root filesystem |
| Limits | 6 GB of memory, 4 CPUs, 512 processes (change them in `cti-team.toml`, `[tools.ghidra-headless]`) |
| Tools | the extension's `agent_lab` profile: no script, import or project tool is offered |
| Saving | when the program is closed or switched, when its sample copy is closed (`cti-team sample close`), and on any stop signal (`docker stop`, a shutdown) |

**No way out.** The Ghidra container is alone on an internal Docker network: it has no route to
the internet or to the local network, and resolves no outside name. Docker does not publish a
port of such a network, so nothing listens on `127.0.0.1`: the workstation reaches the server at
the container's own address, `http://172.31.88.2:8080/mcp`, which exists only while a program is
open. Three consequences:

- The address is fixed. If `172.31.88.0/29` is taken on your machine, set another one in
  `cti-team.toml` (`[tools.ghidra-headless]`, `url = "http://<address>:8080/mcp"`) and run
  `cti-team build`: the network is the /29 around that address.
- Linux only: Docker Desktop (macOS, Windows) gives the workstation no route to a container.
- The container can still reach a service of the workstation that listens on every interface
  (`0.0.0.0`). Bind such services to `127.0.0.1`, or filter them.

## Build

```bash
cti-team ghidra build
```

The image holds everything: the build downloads the two release archives pinned in the `Dockerfile`
(Ghidra 12.2 and GhidrAssistMCP 3.1.0, about 600 MB from GitHub) and refuses an archive whose
SHA-256 differs. `make install` runs it when the image is missing.

| Case | Command |
|---|---|
| Another version | Change the four `ARG` lines of the `Dockerfile` (two URLs, two SHA-256) and `tested_with` in `profile.toml`, then build again |
| No download (offline, local copies) | `cti-team ghidra build --ghidra ~/ghidra_12.2_PUBLIC --extension <extracted GhidrAssistMCP>`: the release folder and the extension folder that holds `extension.properties` (a desktop Ghidra keeps it in `~/.config/ghidra/ghidra_<version>_PUBLIC/Extensions/GhidrAssistMCP`) |
| Older Ghidra | Ghidra 12.2 needs Java 25, the base image. An older Ghidra takes `--jdk-image eclipse-temurin:21-jdk-noble` |

The image is tagged `local/ghidra-headless-mcp` and is meant to stay on the machine: it bundles
Ghidra and the extension, each under its own licence. Read `THIRD-PARTY.md` at the root before
publishing an image.

## Use

```bash
cti-team sample open <sha256>          # the plain working copy
cti-team ghidra open <sha256>          # import and analyse (first time), then serve
cti-team ghidra open <payload sha256> --case <sha256>     # a payload, kept with its case
cti-team ghidra status
cti-team ghidra close                  # save and stop
```

## Projects in the Ghidra desktop

Each project is an ordinary one. After `cti-team ghidra close`, open
`<workspace>/opencases/<case sha256>/ghidra/<sha256>.gpr` in a desktop Ghidra: the program is there with its
renames and comments. Close it in the desktop before the next `cti-team ghidra open` of that
program: a Ghidra project is opened by one Ghidra at a time.

## Deleting a project

No command deletes a project. To drop everything kept for a case, delete
`opencases/<case sha256>/` while none of its programs is open; to drop one program, delete its
`<sha256>.gpr` and `<sha256>.rep/` in the case's `ghidra/` folder. The next
`cti-team ghidra open` of that sample imports and analyses it again, without its renames and
comments.

A project database holds the bytes of its program. Treat `opencases/` like `samples/open/`:
`cti-team init` keeps it out of git.

## Known limits

- One program at a time: comparing two builds means opening one after the other.
- The server answers only once the analysis is done. A large sample can take several minutes the
  first time; reopening it takes seconds.
- A killed container (out of memory, `docker kill`) loses the changes made since the program was
  opened. The `<sha256>.lock` files it leaves are harmless: Ghidra sees that no process holds them.
