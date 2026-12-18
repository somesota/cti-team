# RePythonNET container recipe (optional)

**RePythonNET-MCP is written and owned by [SEKOIA.IO](https://github.com/SEKOIA-IO/RePythonNET-MCP)**
(MIT licence, Copyright (c) 2026 SEKOIA.IO). It is not a cti-team or Somesota project. This folder
holds only cti-team's recipe to run it in a container; the server itself is not in this repository.

The server runs only during an analysis: `cti-team repythonnet start` starts the container,
`cti-team repythonnet stop` removes it. It is never started by hand.

| Point | Choice |
|---|---|
| Network | internal only: no outbound access, no published port; reached at the container's own address |
| Files | no sample mount: files reach the server by upload only |
| Kept across stops | the Docker volume `pythonnet_projects`: uploads and the binaries written by `pythonnet_save_binary` |
| Lost at a stop | what is only loaded: the open binaries, and their renames and patches not saved |
| Stop check | `stop` is refused while a binary is loaded; `--force` drops it |
| User | non-root, no capabilities, no new privileges, read-only root filesystem |
| Limits | 3 GB of memory, 2 CPUs, 512 processes |

**No way out.** The server is alone on an internal Docker network, with no route to the internet
or to the local network. Docker does not publish a port of such a network, so nothing listens on
`127.0.0.1`: the workstation reaches the server at the container's own address,
`http://172.31.88.10:8001` (MCP, uploads and downloads), which exists only while it runs. Three
consequences:

- The address is fixed. If `172.31.88.8/29` is taken on your machine, set another one in
  `cti-team.toml` (`[tools.repythonnet]`, `url = "http://<address>:8001/mcp"` and
  `upload_url = "http://<address>:8001/upload"`) and run `cti-team build`: the network is the
  /29 around that address.
- Linux only: Docker Desktop (macOS, Windows) gives the workstation no route to a container.
- The container can still reach a service of the workstation that listens on every interface
  (`0.0.0.0`). Bind such services to `127.0.0.1`, or filter them.

## Build

The project does not vendor the upstream server. The build takes it from
`https://github.com/SEKOIA-IO/RePythonNET-MCP` at commit `1056cfd`: Docker fetches that commit,
unmodified. `make install` runs it.

```bash
cti-team repythonnet build
```

| Need | How |
|---|---|
| No fetch (offline, your own copy) | `cti-team repythonnet build --source /path/to/RePythonNET-MCP`, a checkout at the pinned commit; or `make repythonnet REPYTHONNET=/path/to/RePythonNET-MCP` |
| Build again | the same command; `make repythonnet` keeps an existing image unless `REPYTHONNET` is given |

The image is tagged `local/repythonnet-mcp` and is meant to stay on the machine. It bundles the
upstream `dll/` folder (dnlib, ILSpy and dnSpy libraries, each under its own licence): read
`THIRD-PARTY.md` at the root before publishing an image.

## Use

```bash
cti-team repythonnet start             # start, wait until it answers
cti-team repythonnet status            # running or stopped, what is loaded, the copies kept
cti-team repythonnet stop              # refused while a binary is loaded
cti-team repythonnet purge             # delete the volume; refused while the server runs
```

`cti-team sample close --all`, the end of a phase, stops it too when nothing is loaded.
The volume holds what the server wrote: uploads and saved binaries, sample-derived programs in plain form.
Only `cti-team repythonnet purge` deletes it, and only you run it. The copies kept in
`opencases/<case sha256>/repythonnet/` are not in the volume: they stay.

A server started from an earlier version of this recipe (always on, port on `127.0.0.1:8001`,
outbound access) is not replaced by `start`: remove it once with `docker compose down` from the
folder it was started in.

Status: copied from the v1 lab as it runs there; **not rebuilt from this folder yet**.
