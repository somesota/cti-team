## Assistant notes (Claude Code)
- A subagent's `Write` to a file whose name starts with `summary`, `report`, `findings` or
  `analysis` (`.md`) is refused by the harness. The workspace files avoid those names
  (`casefile.md`); never create a file named that way.
