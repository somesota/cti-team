# cli: the `cti-team` command

Python 3.11 or later, standard library only (`cti-team hunt` alone needs `requests` and
`python-dotenv`, installed with the `[hunt]` extra).

```bash
make tool                               # from the repository root: uv tool install --editable '.[hunt]'
cti-team --help
cti-team <command> --help
```

| Path | What it is |
|---|---|
| `cti_team/main.py` | Entry point: the list of commands |
| `cti_team/<command>.py` | One file per command (`init`, `doctor`, `build`, `sample`, `ghidra`, `repythonnet`, `sandbox`, `session`, `hunt`, `check`, `mcp`, `guard`, `upgrade`, `migrate_v1`). The docstring at the top is the command's help |
| `cti_team/_lib/` | Shared code: workspace layout, tool profiles, the sample store, the session claims, the report design check, and `providers/` (one file per hunting provider) |

A command module offers `add_arguments(parser)` and `run(arguments, layout)`. To add a command,
write the module and add one line to `COMMANDS` in `main.py`.

Style: comments above a definition, no docstring except the one at the top of a command file.
Lint: `uvx ruff check cli tests` (settings in `pyproject.toml`).

Tests are in `../tests/`, run from the repository root: `uv run --with pytest pytest`.
