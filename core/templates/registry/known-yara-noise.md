# Known YARA noise

User-owned data. Third-party YARA and Karton hits that the lab has already explained as generic
matches across several analyses. A hit listed here is cited from this file in one line and not
investigated (rules, Depth), unless it falls outside the shape the entry describes: then it
is a question for RE, and RE proposes a new or changed entry to the user. Agents never edit this
file.

| Hit (source) | Why it matches (shape) | Investigate only if | Established in |
|---|---|---|---|
| `config:squirrelwaffle` tag, CAPE `SquirrelWaffle` extractor (Karton) | Go binaries: the extractor XOR-pairs adjacent chunks of the Go runtime string table (`.rdata` go:string data, no code xref) and emits garbage "CNCs" | the sample is a 32-bit C++ DLL, or a decoded value is a readable URL or dotted IP | 5 analyses (b10c774e, 21768f84, 9f9ecd85, 7a345961, 7a2073b3) |
| UnProtect `Qemu_Detection`, `VBox_Detection` | single `any of` string hit (`QEMU` nocase, `identifier`) inside random-letter overlays or Go errno text (`identifier removed`), no code xref | the hit is a registry path, `SystemBiosVersion`, a SCSI id, or has a code xref | 10 analyses (650c2b3e, 21768f84, b10c774e, ...) |
| UnProtect `Detect_Interrupt` | any single `CC`/`CD`/`03`/`2D`/`F1` byte in a PE under 1000 KB: `int3` alignment padding | an `int 2d`, `icebp` or `int 3` sits inside a function as a check | 14 analyses (650c2b3e, ...) |
| UnProtect `Detect_RDTSC` (`0F 31`) | the two bytes straddle instructions (rel32 of a call, `movzx` + `xor`) | `0F 31` decodes as an instruction in a function | 7 analyses (650c2b3e, ...) |
| UnProtect `XOR_hunt` | only `$s4` on the plain DOS stub (xor key 0) | another string hits | 18 analyses (650c2b3e, ...) |
| UnProtect `ParentProcessEvasion` / `UNPROTECT_disable_process` | Go binaries: API names in the concatenated string table, referenced only by never-initialised syscall LazyProc records | a LazyProc record is loaded and called from `main.*` code | 5 analyses (21768f84, ...) |
| UnProtect `Possible_GetForegroundWindow_Evasion` | import-only rule (`GetForegroundWindow` + `Sleep`): Delphi VCL runtime (`TWinControl.WMSetCursor`) | a non-runtime function calls `GetForegroundWindow` | 84283e59 |
