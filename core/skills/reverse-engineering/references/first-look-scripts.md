# Shortcuts and script stages

Scripts and shortcuts are first stages: short, obfuscated, and built to fetch or start the next
one. They are read as text. Decoding is done on the data, in the sandbox, by a quick check
([sandbox.md](sandbox.md)) or by a proof script.

## Windows shortcut (`.lnk`)
The structure (MS-SHLLINK) is decoded as data with the shortcut reader of the sandbox
(`lnkparse`). What matters:

| Field | Use |
|---|---|
| Target path and **arguments** | The command line is the stage: usually `cmd`, `powershell`, `mshta`, `rundll32`, `conhost` with an encoded payload. Arguments are often padded with spaces to hide them in the properties window |
| Working directory, icon location | The lure (a PDF or folder icon) and where it runs |
| Machine identifier, MAC address in the tracker data, volume serial, creation times | Facts about the machine that **built** the shortcut: attribution and clustering material, reported as observed claims |
| Data appended after the link structure | A payload carved by the command line (`findstr`, `more +N`, byte offsets): find the offset the command uses |

## Any script
1. **Identify the interpreter and the layers.** Each layer is one transform (Base64, XOR, string
   reversal, character codes, compression, `-EncodedCommand` in UTF-16LE). Peel one at a time;
   a layer is kept as an artifact only when it is a stage of its own.
2. **Find the sink.** The line that executes or fetches: `Invoke-Expression`, `iex`, `eval`,
   `Function(...)`, `Execute`, `Run`, `DllCall`, `Start-Process`, `WScript.Shell`, a download
   call. Everything before it is preparation; everything it receives is the next stage.
3. **Recover the next stage statically**: the URL, path or embedded blob, and how it is decoded.
   An embedded blob needs a recipe: [recipes.md](recipes.md).
4. **Role of every URL and host**: next-stage delivery, C2, dead drop, or decoy.
5. **Environment checks**: language, domain membership, process list, sandbox artefacts,
   sleep and date gates. They are findings, and they say who the script is meant for.

## By language
| Language | Notes |
|---|---|
| PowerShell | `-EncodedCommand` is Base64 of UTF-16LE. Look for string format reordering (`-f`), character arrays, `[Convert]::FromBase64String`, `IO.Compression`, reflection loading (`[Reflection.Assembly]::Load`): the loaded bytes are a .NET payload. AMSI or logging tampering is an evasion finding |
| JScript, VBScript, HTA | `WScript.Shell`, `ActiveXObject`, `GetObject`; long arrays of numbers or split strings are the payload; `eval` and `Execute` are the sinks |
| Batch | Variable substring tricks (`%var:~3,1%`), `set` chains, `call`, carets; rebuild the final command text |
| AutoHotkey, AutoIt | A stock interpreter plus a script: identify the interpreter and stop reversing it; the script holds the logic (`DllCall`, `Run`, file reads). A compiled one keeps the script as a resource or appended blob (AutoIt: `autoit-ripper` recovers it as data) |
| JavaScript for Node or a browser extension | `package.json` or the manifest gives the entry; bundles are long but plain: search the sinks (`child_process`, `fetch`, `eval`) |
| Office macros | The macro source is read with `olevba`; auto-run entry points (`AutoOpen`, `Document_Open`) are the start |

## What to report
The chain as a list: stage, how it is stored, how it is decoded, what it starts next; each
decoded stage with its hash; every command line verbatim in a code block.
