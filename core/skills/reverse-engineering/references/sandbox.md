# The sandbox: static tools and quick checks

Two kinds of tools read a sample: the reverse-engineering tools ([ghidra.md](ghidra.md), [repythonnet.md](repythonnet.md)) and the
sandbox container, where static command-line tools and Python run with no network.
`cti-team sandbox --help` is the reference and `sandbox-env/README.md` lists what the image
holds.

## The sample
`cti-team sample open <sha256>` gives the plain copy `samples/open/<sha256>`;
`cti-team sample close <sha256>` removes it. `cti-team sample status` says what is stored and
open.

## Static tools
```bash
cti-team sandbox run --case <sha256> --tool file samples/open/<sha256>
cti-team sandbox run --case <sha256> --tool strings -el samples/open/<sha256>
cti-team sandbox run --case <sha256> --tool xxd -l 256 samples/open/<sha256>
```

| Need | Tool |
|---|---|
| Type, strings, a hex dump | `file`, `strings` (`-el` for UTF-16), `xxd` |
| Headers and sections without opening the tool | `objdump`, `readelf` |
| Authenticode signature | `osslsigncode` |
| Archives and installers | `7z`, `unzip`, `unar`, `cabextract`, `innoextract`, `msiinfo`, `msiextract`, `upx` |
| Documents, shortcuts, packed scripts | `olevba`, `oleid`, `rtfobj`, `lnkparse`, `autoit-ripper`, `pyi-archive_viewer`, `pydisasm` |

A tool run with `--case` reads the sample and the case, and writes in the case's `sandbox/`.

## Quick checks in Python
A question that a few lines settle (the entropy of a section, a XOR with a candidate key, a
structure parsed with `pefile`) is a throwaway script:

```bash
cti-team sandbox run cases/<sha256>/scratch/<name>.py samples/open/<sha256>
```

`scratch/` is for looking: nothing in it is evidence or a deliverable. A decoding that must be
kept, shown or reused is a proof script, written with the `development` skill from the
description of [recipes.md](recipes.md).
