# sandbox-env

Where the Python and the static tools of the roles run.

| Environment | For | Built from | Built by |
|---|---|---|---|
| The sandbox image `cti-team-sandbox` | Every developer script and reverse engineer's check: decoding, extraction, payload checks, CPU key searches, module tests | `requirements.txt` (exact pins, with `pipeline.lock` as constraints) and the system tools of the `Dockerfile` | `cti-team sandbox build` |
| `stix/.venv/` | The bundle scripts of `/stix` | `stix/requirements.txt` | `install.sh` |

## The sandbox image
Needs Docker, access to PyPI at build time, about 1 GB of disk.

```bash
cti-team sandbox build        # the only step that downloads anything; it never sees a sample
cti-team sandbox status
```

The build installs exactly the pinned libraries, replaces pefile (malduck pins
`pefile==2019.4.18`; the pipeline image overrides it the same way), imports every library, and
keeps the wheels in the image so a module's own `.venv` can be built later with no network.
`docker run --rm cti-team-sandbox` prints the installed versions.

Also in the image, for the first look and for extraction. They are for sandbox runs only, never
for a portable tool: the pipeline image does not ship them.

| Kind | What |
|---|---|
| Python readers (end of `requirements.txt`) | `oletools` (Office macros, OLE), `LnkParse3` (Windows shortcuts), `autoit-ripper` (compiled AutoIt scripts), `pyinstaller` (its archive readers, for a frozen Python program), `xdis` (`.pyc` bytecode) |
| System tools (`Dockerfile`), run with `cti-team sandbox run --case <sha256> --tool <name>` | `7z`, `innoextract`, `cabextract`, `msiinfo`/`msiextract`, `unzip`, `unar`, `upx`, `file`, `strings` and the other binutils, `xxd`, `osslsigncode` |

`pipeline.lock` is a copy of the config-extractor image's `requirements.lock`. With it, every
dependency equals the version in that image, so a script tested here behaves the same in the
pipeline. Without it the build warns and installs the direct pins only. Refresh the copy and
rebuild each time the pipeline image is rebuilt.

## Run
```bash
cti-team sandbox run cases/<sha256>/sandbox/<script>.py samples/open/<sha256>
```
It runs `python -I` in a container, as the analyst's own user, with paths as on the workstation.
A static tool runs the same way, on a named case:

```bash
cti-team sandbox run --case <sha256> --tool innoextract -l samples/open/<sha256>
cti-team sandbox run --case <sha256> --tool 7z x -ocases/<sha256>/sandbox/out/extract samples/open/<sha256>
```

| Visible in a run | Access |
|---|---|
| `samples/open/` | read-only |
| `cases/<sha256>/` (the case of the script, or `--case`) | read-only |
| that case's `sandbox/` (or `scratch/`, for a reverse engineer's quick check run from there) | writable |
| the module folder of the script | writable |

Nothing else of the workspace is mounted: no `secrets/`, no other case, no report. The root file
system is read-only.

The network is a setting of the workspace, not an option of a run. It is off, unless
`network = true` under `[sandbox]` in `cti-team.toml`, which gives it to every run. The build of a
module's `.venv` stays offline whatever the setting.

## Modules
A portable tool has its own `requirements.txt` and its own `.venv`, built and used inside the
sandbox:

```bash
cti-team sandbox venv modules/extractors/<org>/<familyname>            # offline, from the image's wheels
cti-team sandbox run --case <sha256> modules/extractors/<org>/<familyname>/<familyname>_extractor.py samples/open/<sha256>
cti-team sandbox run --tool maco modules/extractors/<org>/<familyname> <fixture> --pretty
```
Built offline, a module cannot install a library the image does not ship. Such a `.venv` works
in the sandbox only: its Python is the image's.

## The STIX venv
```bash
sandbox-env/install.sh                      # stix/.venv
```
Needs `uv` (or a `python3.12` on PATH). It is the only venv on the workstation.

## Maintain
- Adding or bumping a library: pin it here and in the config-extractor image requirements,
  rebuild both, then copy the image's new `requirements.lock` over `pipeline.lock` and run
  `cti-team sandbox build`. Nobody runs an ad-hoc `pip install`, the developer included.
- Never add a package that emulates or executes code (unicorn, speakeasy, qiling and the like): Rule 0.
- Rollback: restore the previous pin and rebuild.
