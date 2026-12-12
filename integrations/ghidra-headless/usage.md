### Native code: Ghidra headless (GhidrAssistMCP)

Ghidra runs without a window, in a container, on **one program at a time**. The server exists
only while a program is open. Everything here is static: Ghidra reads the file, nothing runs it.

| Operation | How |
|---|---|
| Open the sample (from its open copy `samples/open/<sha256>`) | shell: `cti-team ghidra open <sha256>`. The first time it imports and analyses, and returns when the analysis is done; later it reopens the saved program in seconds, unless the analyst deleted its project (then it is analysed again, without the earlier renames and comments) |
| Open a payload or a stored artifact of the case | shell: `cti-team ghidra open <artifact sha256> --case <sample sha256>`: its project is kept with the case |
| Open a raw blob (shellcode, a decrypted buffer stored with `cti-team sample add`) | shell: `cti-team ghidra open <sha256> --case <sample sha256> --raw <language> [--base 0x...]`, for example `--raw x86:LE:64:default`. Write the language and the base in the trace: they are needed to import it again |
| What is open | `list_open_programs`, or shell: `cti-team ghidra status` |
| Switch to another program | shell: `cti-team ghidra open <other sha256>`: it saves and closes the current one first |
| Finish | shell: `cti-team ghidra close`: it saves, then stops the server. `cti-team sample close` of the open program does it too |
| Check or tune the auto-analysis | `get_analysis_status`, `analyze_program`, `list_analysis_options` |
| Identity of the program | `get_program_info`, `list_memory_blocks`, `list_entry_points`, `list_imports`, `list_exports` |
| Find code | `list_functions`, `search_functions`, `search_strings`, `list_strings`, `search_bytes` |
| Read code | `get_pseudocode`, `get_pseudocode_batch` (several functions), `get_disassembly`, `get_pcode`, `get_control_flow_graph` |
| Follow references | `get_xrefs_to`, `get_xrefs_from`, `get_callers`, `get_callees`, `get_call_graph` |
| Read bytes | `get_hexdump` |
| Record what you learned | `rename_function`, `rename_symbols_batch`, `set_comment`, `set_function_comment`, `set_function_prototype`, `create_structure` |
| Compare two builds | one after the other: open the first, note `get_function_hash` and `get_function_byte_pattern` of the functions in the trace, open the second, compare |

Traps:
- The MCP tools answer only while a program is open. At the start of a session the assistant
  lists the server as failed to connect (a timeout): that is its normal state while nothing is
  open, not a fault, whatever a brief says. Run `cti-team ghidra open <sha256>`, then call the
  tool you need: the first call connects. Do not report the tool as broken, and do not work
  around it with scripts.
- The first `cti-team ghidra open` of a program imports and analyses it, which takes minutes. Run
  it in the background or with a long timeout and wait for its last line (`open ... after N s`);
  the tools answer as soon as it has returned. If the first call still fails, wait ten seconds
  and call once more; a second failure is a `BLOCKED` item with the error.
- One program at a time. Before reading, check with `list_open_programs` that the open program is
  the one you mean: another role may have switched it. Name the program (its SHA256) with every
  address you cite.
- **Always save.** Renames, comments, types and structures are written to the project only when
  the program is closed or switched (`cti-team ghidra close|open`), never before. Before you give
  your answer, run `cti-team ghidra close`, every time, whatever you changed: reopening takes
  seconds, and a session that ends with the program still open can lose the work. Never stop the
  container another way.
- The projects are kept in `opencases/<case sha256>/ghidra/` until the analyst deletes them. They
  are working notes: a name or a comment found in a reopened project is not evidence, and every
  claim still needs its function and address in the trace.
- Long operations return a task handle: poll `get_task_status`.
- Cite addresses as Ghidra shows them (image base included).
- There is no import, project or script tool: the first two are `cti-team ghidra open`, scripts
  are denied in this lab (Rule 0). `patch_bytes` and `assemble_instructions` change the listing
  only, never the file under `samples/`; use them only to test a decoding hypothesis and say so
  in the trace.
