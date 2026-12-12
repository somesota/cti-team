# MWDB MCP server

An MCP server over the MWDB API, written for cti-team. MWDB itself is by CERT Polska and is not
part of this repository (`THIRD-PARTY.md` at the root).

It is started by `cti-team mcp mwdb`, which reads the keys from the workspace `secrets/cti-team.env` and passes
only those the server needs. It is never started by hand in the lab.

## Settings

| Variable | Value |
|---|---|
| `MWDB_URL` | The API address, for example `http://127.0.0.1:8081/api`. Required, no default |
| `MWDB_API_KEY` | An API key from the MWDB profile page. Required, secret |
| `MWDB_VERIFY_SSL` | `1` by default; `0` for a self-signed certificate |
| `MWDB_TIMEOUT` | Seconds per request, `60` by default |

`.env.example` lists them.

## Tools

Each tool is classified by effect in `../profile.toml`; a role receives only the classes it asks for.

| Effect | Tools |
|---|---|
| `static` (reads only) | `mwdb_server_info`, `mwdb_search`, `mwdb_count`, `mwdb_get_sample`, `mwdb_get_extracted_configs`, `mwdb_get_config`, `mwdb_get_comments`, `mwdb_get_analysis_status`, `mwdb_wait_for_analysis` |
| `writes` | `mwdb_download_sample`, `mwdb_upload_sample`, `mwdb_add_tag`, `mwdb_add_comment`, `mwdb_reanalyze_sample` |

No tool runs code or contacts a host other than the MWDB instance.
