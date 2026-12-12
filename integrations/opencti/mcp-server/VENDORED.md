# Vendored: OpenCTI MCP server (xtm-mcp)

| | |
|---|---|
| Upstream | https://github.com/FiligranHQ/xtm-mcp |
| Commit | `456c188af0f2034b1ca3144cd0aec9538fd71473` (2026-06-07) |
| Licence | Apache-2.0, Copyright (c) 2025 Filigran SAS (`LICENSE`) |
| Local changes | none |
| Copied | `opencti_mcp/`, `requirements.txt`, `pyproject.toml`, `LICENSE`, and the upstream README as `README.upstream.md` |
| Left out | tests, Dockerfile, compose file, CI and contribution files |

A copy, not a fork: do not edit these files. To update, replace them with the same paths of a newer upstream commit,
change the commit above, and run `cti-team doctor` in a workspace.

The lab starts it with `cti-team mcp opencti`, which gives it `OPENCTI_URL` and `OPENCTI_TOKEN` from the workspace
`.env` and nothing else.

**Read-only is your token's job.** The server has no mutation guard. Its query tool prefixes every request with
`query`, which in practice makes a mutation a syntax error, but that is a side effect of the code, not a promise. Give
the lab the token of an OpenCTI user that can only read, not the admin token.
