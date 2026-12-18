### .NET code: RePythonNET

A server by SEKOIA.IO (`SEKOIA-IO/RePythonNET-MCP`) that parses assemblies with dnlib and decompiles them with the ILSpy engine. It loads the
parsing libraries, never the assembly under analysis. It runs in a container that exists only
during an analysis.

| Operation | Tool |
|---|---|
| Start the server | shell: `cti-team repythonnet start`. It returns when the tools answer, in seconds; already running, it does nothing |
| Bring a file to the server | upload it (`curl --form "file=@<absolute path>" <upload_url>`), then `pythonnet_load_binary` with the container path `/data/pythonnet_projects/_uploads/<name>` |
| What is loaded | `pythonnet_list_active_sessions`, `pythonnet_list_uploaded_files` |
| Identity of the assembly | `pythonnet_get_module_info`, `pythonnet_get_entry_point`, `pythonnet_get_custom_attributes`, `pythonnet_get_imports`, `pythonnet_find_pinvoke` |
| Find code | `pythonnet_list_all_classes`, `pythonnet_list_all_methods`, `pythonnet_search_method_by_name`, `pythonnet_search_string`, `pythonnet_get_strings` |
| Read code | `pythonnet_decompile_class`, `pythonnet_decompile_method`, `pythonnet_get_opcodes`, `pythonnet_decompile_all_classes` (large: prefer one class at a time) |
| Follow calls | `pythonnet_get_callers`, `pythonnet_get_method_calls`, `pythonnet_get_call_graph`, `pythonnet_find_reflection_calls` |
| Embedded data | `pythonnet_get_resources`, `pythonnet_extract_resource`, `pythonnet_find_large_byte_arrays`, `pythonnet_get_fields` |
| Record what you learned | `pythonnet_rename_class`, `pythonnet_rename_method`, `pythonnet_rename_field` |
| Keep a renamed or patched copy for a later opening | `pythonnet_save_binary`, then shell: `cti-team repythonnet save <sample sha256> <output_path>`. It is kept as a zip in `opencases/<sample sha256>/repythonnet/` |
| Finish | after the save and the unload below, shell: `cti-team repythonnet stop`. It is refused while a binary is loaded. `cti-team sample close --all` does it too |
| Reopen a kept copy | shell: `cti-team repythonnet status`, then `cti-team repythonnet load <sample sha256> <copy sha256>`, then `pythonnet_load_binary` with the path it prints |

Traps:
- The MCP tools answer only while the server runs. At the start of a session the assistant
  lists the server as failed to connect (a timeout): that is its normal state while stopped, not
  a fault, whatever a brief says. Run `cti-team repythonnet start`, then call the tool you need
  (`pythonnet_list_active_sessions` is a cheap first one): the first call connects. If it still
  fails, wait ten seconds and call once more; a second failure is a `BLOCKED` item with the
  error. Do not stop the server before you have called a tool, do not report the tool as
  broken, and do not replace it with scripts while it can be started.
- A stop keeps what the server wrote (uploads, files saved by `pythonnet_save_binary`) and drops
  what is only loaded. `cti-team repythonnet stop` refuses while a binary is loaded: save if you
  renamed or patched, unload, then stop. Never use `--force` on a binary another role loaded,
  and never stop the container another way. Never run `cti-team repythonnet purge`: deleting the
  server's volume is the user's.
- Paths given to the tools are paths inside the server, not workspace paths.
- An extracted resource is a derived artifact: store it with `cti-team sample add` before anyone
  else uses it, and never run it.
- **Always save if you renamed or patched.** Renames and patches live in the server's memory and
  are lost at unload. If you renamed or patched anything in a session, even one name, then before
  `pythonnet_unload_binary` and before you give your answer: `pythonnet_save_binary`, then
  `cti-team repythonnet save <sample sha256> <output_path>`, and write the kept copy's SHA256 in
  the trace. It is a rule, not a choice. A session you only read from needs no save.
- Before you rename in a new session, look for a kept copy (`cti-team repythonnet status`) and
  load it instead of the original: you continue from the earlier names.
- A kept copy is working state for reopening, not an artifact of the case: it is never written
  as a plain file and never run. Names read in a reopened copy are
  the lab's own, not the sample's: cite the original names, or the metadata tokens.
- The patch tools (`pythonnet_patch_*`, `pythonnet_nop_instructions`, `pythonnet_save_binary`) are
  for deobfuscating a copy so that it decompiles; say in the trace when a listing comes from a
  patched copy.
- `pythonnet_load_from_url` is denied in this lab (Rule 1).
- Unload what you loaded when the question is answered (`pythonnet_unload_binary`), after the
  save above.
