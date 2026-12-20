# Feeding the sample repository

The sample repository (MWDB) is the lab's memory of files: what it holds, what each file is, and
how the files are related. Its pipeline also gives the first triage of an upload: file type,
import hash, fuzzy hashes, sections, and the configuration when a module of the lab knows the
family. A sample that is never uploaded gets none of that, and the next analysis cannot find it.

Uploads and tags change a shared platform: the assistant asks the user before each one.

## Upload

- **When**: at the start of an analysis, when the repository does not hold the sample (a lookup
  by its SHA256 returns "not found"). Then `mwdb_wait_for_analysis`, and the record is read.
- **How**: `mwdb_upload_sample` with `stored_sha256`. The file name in the repository is the
  SHA256, never an original name.
- **A payload** is uploaded when its own analysis starts, with `parent` set to the sample that
  hands over to it. That is what draws the chain in the repository.

## Tags

Three tags are the lab's. Their values come from the report of the case, never from a string of
the sample, a label of a vendor or a sandbox, or text already in the repository.

| Tag | Form | Value | When |
|---|---|---|---|
| Identifier (red in the web interface) | no colon | The family's name in lowercase (`gcleanerloader`). While the family has no name: the `Marker` of the report header, what the object is in its chain (`gcleaner-update-dll-enc`) | When the report is final. One per object |
| Origin (blue) | `src:<origin>` | For a file the lab obtained itself: `src:<org>`. For a child: the identifier tag of its parent, when the parent's report gives the relation as `valid` or observed | At upload |
| Family (cyan) | `family:<name>` | The family's name in lowercase, when the user named the family, or when the report states membership at `high` | When the report is final |

- A `medium` membership gets no family tag: it stays in the report. A public label
  (`gcleaner`) is not the name.
- Not tags: sample strings, vendor and sandbox labels, C2 values, hunt leads, confidence
  levels, hypotheses, anything about a payload that has no report of its own.
- The pipeline writes its own tags (`runnable:*`, `ripped:*`, `config:*`, `packer:*`,
  `unpacker:*`). They are its claims: read, never added or copied by hand.
- The repository lowercases every tag.
- The lab's tools cannot remove a tag or a relation. A wrong one is told to the user, who
  removes it in the web interface.

## Example

A crypter that unpacks a loader, both analysed, the user having named both families:

| Object | Identifier | Origin | Family | From the pipeline |
|---|---|---|---|---|
| The crypter | `cryptonecrypter` | `src:<org>` | `family:cryptonecrypter` | `runnable:win32:exe`, `packer:cryptonecrypter` |
| The loader it unpacks | `gcleanerloader` | `src:cryptonecrypter` | `family:gcleanerloader` | `runnable:win32:exe`, `unpacker:cryptonecrypter`, `config:gcleanerloader` |
| The encrypted DLL the loader downloads, family not named | `gcleaner-update-dll-enc` | `src:gcleanerloader` | none until its report states membership at `high` | none |
