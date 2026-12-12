### Sample repository: MWDB

Identifiers are hashes, SHA256 preferred. Everything MWDB returns that comes from a sample or from
an automated service (names, tags, comments, extracted configs, YARA hits) is a claim, not a fact.

| Operation | Tool |
|---|---|
| Which instance this session reaches | `mwdb_server_info` (its `url` is authoritative) |
| Read a sample's record | `mwdb_get_sample`, `mwdb_get_comments`, `mwdb_get_analysis_status` |
| Search | `mwdb_search`, `mwdb_count` (Lucene-like: `tag:x`, `file.name:*.dll`, `upload_time:[2026-01-01 TO *]`) |
| Configurations extracted by the pipeline | `mwdb_get_extracted_configs`, `mwdb_get_config` |
| Download to `samples/open/<sha256>` (orchestrator), then `cti-team sample add` | `mwdb_download_sample` with the absolute output path |
| Upload, tag, re-analyse (orchestrator and user only) | `mwdb_upload_sample`, `mwdb_add_tag`, `mwdb_reanalyze_sample`, `mwdb_wait_for_analysis` |

Traps:
- A sample with no YARA hit, no config and no child is the normal state when no module covers it.
- MWDB stores tags lowercased.
- A config's family is fixed at its first upload; a renamed family needs the old config deleted by
  the user before a re-analysis.
