# Installers, archives and frozen programs

A container is not the malware: it is how the malware arrives. The job is to list what it holds,
find what it runs and in which order, and hand each real payload over as a sample of its own.
The container's own stock code (installer engine, self-extractor stub) is identified and not
reversed.

## Listing and extracting
The tools below run in the sandbox ([sandbox.md](sandbox.md)) and read the container as data:

```bash
cti-team sandbox run --case <sha256> --tool 7z l samples/open/<sha256>
cti-team sandbox run --case <sha256> --tool 7z x -ocases/<sha256>/sandbox/out/extract samples/open/<sha256>
```

Extraction goes to `cases/<sha256>/sandbox/out/extract/`; `cti-team sample close` packs that
folder and `cti-team sample open` restores it. A file worth analysing becomes a stored sample
with `cti-team sample add <file>`; note its hash, size, type and its path inside the container.

## Identify, then list before extracting
| Container | Signs | List | Extract | What decides the flow |
|---|---|---|---|---|
| Inno Setup | `Inno Setup Setup Data` | `innoextract -l <file>` | `innoextract -d <dir> <file>` (add `-m` for the embedded install script) | `[Run]`, `[Files]` flags and the Pascal `[Code]` in the install script |
| NSIS | `Nullsoft`, `NullsoftInst` | `7z l <file>` | `7z x -o<dir> <file>` | The NSIS script (`[NSIS].nsi` when 7z recovers it): `Exec`, `ExecWait`, plugin calls |
| MSI | OLE compound file, `.msi` | `msiinfo tables <file>`, `msiinfo export <file> CustomAction` | `msiextract -C <dir> <file>` | `CustomAction`, `InstallExecuteSequence`, `Binary` and `File` tables |
| CAB, IExpress | `MSCF`; IExpress stub `wextract` | `cabextract -l <file>` | `cabextract -d <dir> <file>` | IExpress: the `RUNPROGRAM` and `POSTRUNPROGRAM` resources |
| 7z, RAR, ZIP self-extractor | Archive magic after a small stub | `7z l <file>` | `7z x -o<dir> <file>` | The SFX configuration block (`RunProgram`, `Setup=`) between stub and archive |
| ZIP, JAR, APK, Office Open XML | `PK` | `unzip -l`, `7z l` | `7z x -o<dir> <file>` | Manifest or relationships |
| PyInstaller | `MEI` cookie near the end, `python3x.dll`, `PYZ` | `pyi-archive_viewer -l -r <file>` | A script with the package's readers (`PyInstaller.archive.readers`: `CArchiveReader`, `ZlibArchiveReader`), which read and do not import; `pydisasm <file.pyc>` for the bytecode | The entry script (first script entry of the archive) |
| AutoIt, AutoHotkey compiled | `AU3!`, `>AUTOHOTKEY SCRIPT<` | Resource listing | The script is a resource or appended blob (AutoIt: `autoit-ripper <file> <dir>`) | The script itself: [first-look-scripts.md](first-look-scripts.md) |

A password-protected archive: the password is in the delivery context or in the dropper's code.
Not found, it is a gap to report.

## What to report
1. The container type and version, with the sign that identifies it, and that its engine is stock.
2. The file list (path, size, type, hash), from the tool's listing.
3. **The execution order**: which file the container starts, with which arguments, and what
   starts next (script, side-loaded DLL beside a legitimate host, scheduled task).
4. Each payload as a stored sample, with what the container does with it ([payloads.md](payloads.md)).
5. Legitimate files identified (signed host binaries, runtimes) and left alone, in one line each.

## Traps
- A legitimate signed executable next to an unsigned DLL of a name it imports: side-loading. The
  DLL is the payload; which export the host calls is the entry.
- Files with a harmless extension and high entropy (`.dat`, `.png`, `.log`) are encrypted
  payloads read by the loader: find who opens them.
- An installer that only launches a script: the script is the stage, the installer is noise.
- Overlays after an installer's own data: check for a second appended container.
