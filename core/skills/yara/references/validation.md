# Proving the rule file

YARA matching reads bytes: it is one of the two things the safety rules allow on a sample outside
the sandbox. The sample is opened with `cti-team sample open <sha256>`, and closed when the work
ends.

## The commands

Run them in this order, and keep each output with its exit code, as it is:

| Step | Command | It shows |
|---|---|---|
| Compile | `yarac cases/<sha256>/yara/<file>.yar /dev/null` | Syntax errors and warnings |
| Match | `yara -s cases/<sha256>/yara/<file>.yar samples/open/<sha256>` | Which rules match, with the strings and their offsets |
| Other cases of the family | `yara -s cases/<other>/yara/<file>.yar samples/open/<sha256>`, for each earlier case whose report gives the same family | Whether rules already written catch this sample |
| Over-match | `yara -r cases/<sha256>/yara/<file>.yar samples/open/` | Hits on the other open samples, read as data |

Never `-x`, never `--module-data` pointing to something executable, never a module that runs
code.

## Reading the output

- A compile error or a warning that can be fixed is fixed.
- A rule that does not match the sample is fixed, or removed with the reason.
- A family or behavior rule that hits an unrelated file is narrowed. A hit on another open
  sample is a lead, noted by hash and rule; it is not analysed here.
- The campaign rule must not match a file the family rule matches because of another build. When
  no such file is available, say that it could not be tested.
- A rule of another case that matches this sample is not written again: the trace names the rule
  and its file. One that misses is a finding, explained from the code or listed as a limit.

## Limits to state

The lab has no corpus of clean files. The validation line of the report says so, with what was
scanned: "no goodware corpus; over-match scan on <n> open samples". It also says what the rules
do not cover: packed variants, other builds, a configuration that is encoded on disk.

The last validation in the trace is always the validation of the file as it stands.
