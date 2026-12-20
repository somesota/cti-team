# sandbox-env

What the sandbox image `cti-team-sandbox` is built from. The sandbox is a container where Python
scripts and static tools read sample data, with `cti-team sandbox run`.

| File | What it is |
|---|---|
| `requirements.txt` | The Python libraries of the image, with exact pins |
| `Dockerfile` | The image: Python, the system tools, the libraries |
| `pipeline.lock` (optional) | A copy of the `requirements.lock` of your config-extractor image, used as constraints |

## Build
Needs Docker, access to PyPI at build time, about 1 GB of disk.

```bash
cti-team sandbox build        # the only step that downloads anything
cti-team sandbox status       # is the image built, and from which requirements
```

The build installs the pinned libraries, imports each one as a check, and keeps their wheels in
the image. `docker run --rm cti-team-sandbox` prints the installed versions.

With `pipeline.lock`, every dependency has the version of the config-extractor image, so a script
behaves the same here and in the pipeline. Without it, the build warns and installs the direct
pins only.

## What the image holds

| Kind | What |
|---|---|
| Python libraries | Those of `requirements.txt`: binary formats, disassembly, ciphers, YARA, MACO, and readers for documents, shortcuts and packed scripts |
| System tools, run with `--tool <name>` | `7z`, `innoextract`, `cabextract`, `msiinfo`, `msiextract`, `unzip`, `unar`, `upx`, `file`, `strings`, `xxd`, `objdump`, `readelf`, `osslsigncode` |
| Python tools, run with `--tool <name>` | `maco`, `olevba`, `oleid`, `rtfobj`, `lnkparse`, `autoit-ripper`, `pyi-archive_viewer`, `pydisasm` |

## Run
```bash
cti-team sandbox run cases/<sha256>/sandbox/<script>.py samples/open/<sha256>
cti-team sandbox run --case <sha256> --tool innoextract -l samples/open/<sha256>
```

A script runs with `python -I`, as your own user, at the same paths as on the workstation. The
root file system of the container is read-only.

| Visible in a run | Access |
|---|---|
| `samples/open/` | read-only |
| `cases/<sha256>/` (the case of the script, or the one named with `--case`) | read-only |
| That case's `sandbox/`, or its `scratch/` for a script run from there | writable |
| The module folder of the script | writable |

Nothing else of the workspace is mounted.

The network is off. `network = true` under `[sandbox]` in `cti-team.toml` turns it on for every
run of the workspace.

## Modules
A module folder under `modules/` has its own `requirements.txt` and its own `.venv`:

```bash
cti-team sandbox venv <folder>                               # built with no network, from the wheels of the image
cti-team sandbox run <folder>/<script>.py <file>             # runs in that .venv
cti-team sandbox run --tool maco <folder> <file> --pretty    # the folder loaded by maco
```

The `.venv` uses the Python of the image, so it works in the sandbox only. It can hold only
libraries whose wheels the image keeps.

## Change a library
Edit the pin in `requirements.txt`, then run `cti-team sandbox build`. When you use
`pipeline.lock`, change the pin in the config-extractor image too, and copy its new
`requirements.lock` here before the build.

`cti-team sandbox --help` gives every option.
