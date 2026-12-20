# Running code in the workspace

Code that reads sample data runs in the sandbox container, with `cti-team sandbox run`. The
container has no network and a read-only root file system; paths inside it are the workspace's
own. `cti-team sandbox --help` is the reference, and `sandbox-env/README.md` describes the image.

```bash
cti-team sandbox run cases/<sha256>/sandbox/<script>.py samples/open/<sha256>
cti-team sandbox run --case <sha256> --tool file samples/open/<sha256>
```

| Where the code lives | What it is for | What a run can write |
|---|---|---|
| `cases/<sha256>/sandbox/` | Proof scripts that are kept, their `tests/` and their `out/` | that `sandbox/` |
| `cases/<sha256>/scratch/` | Throwaway checks | that `scratch/` |
| `modules/extractors/<org>/<familyname>/` | A portable tool, run in its own `.venv` | the tool folder, and with `--case` that case's `sandbox/` |

A run reads `samples/open/` and the case it belongs to (or the one named with `--case`), and
nothing else of the workspace.

## Artifacts
A file decoded from a sample (a payload, an embedded file) is written under the case's
`sandbox/out/` as inert bytes. To make it a sample of the lab, so that it can be reversed in its
turn, add it with `cti-team sample add <file>`; `cti-team sample --help` gives the details.
Record its SHA256, size and type.

Output paths come from arguments or fixed names, not from decoded content. When unpacking an
archive, refuse absolute paths, `..` and links, and bound the output size.
