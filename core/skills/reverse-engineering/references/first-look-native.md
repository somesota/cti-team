# First look at a native binary (PE, ELF, Go, Rust, others)

The first look is cheap, fixed and done once per file. It answers "what is it and where does
its own code start"; it is not the analysis. What the sample repository says about the file
(classifier tag, attributes) is a starting claim, confirmed in the native tool. The results go
in the trace under "First look".

## Every PE
| Check | Why it matters | Where |
|---|---|---|
| TLS callbacks | Code that runs **before** the entry point: anti-analysis, early decryption | TLS directory; decompile each callback before the entry point |
| Entry point section and entropy per section | A writable, high-entropy or oddly named entry section says packed | Section table |
| Overlay (bytes after the last section) | Payload, config or padding: decide which, with its entropy and first bytes; an Authenticode table is not an overlay | End of image |
| Resources | Payloads and configs are kept there (type, size, entropy, language); text resources too | Resource directory |
| Imports, **delay-load imports**, and how few there are | A handful of imports with `LoadLibrary`/`GetProcAddress` means dynamic resolution or API hashing | Import and delay-import directories |
| Authenticode signer | A stolen or self-made certificate is an indicator: subject, serial, thumbprint, not "valid" | Security directory |
| Exports, for a DLL | The export the loader calls is the real entry (side-loading: which export does the host import?) | Export directory |
| .NET header | A managed image goes to the .NET tool: [first-look-dotnet.md](first-look-dotnet.md) | CLR directory |
| Debug directory | PDB path: an attribution lead, and a claim | Debug directory |

## Every ELF
Interpreter and needed libraries, init and fini arrays (code before `main`), sections and their
entropy, build-id and notes, whether it is stripped, static or dynamic. A statically linked,
stripped ELF: find `main` from the entry stub's first argument to the libc start routine.

## Language decides the route
| Sign | Language | Route |
|---|---|---|
| A Go build-info record, `Go build ID`, `runtime.` and `main.` names | **Go** | Below |
| `/rustc/<hash>/` paths, `.cargo/registry` paths, panic messages with `.rs` files | **Rust** | Below |
| `NimMain`, `.nim` file names in strings | Nim | Entry is `NimMain` → `NimMainModule`; strings are length-prefixed objects |
| `AutoHotkey`, `>AUTOHOTKEY SCRIPT<` | AutoHotkey | The script is a resource or an appended blob: [first-look-scripts.md](first-look-scripts.md) |
| `PyInstaller`, `MEI` cookie, `python3x.dll` | Python, frozen | A container: [first-look-containers.md](first-look-containers.md) |
| None of these, MSVC or MinGW runtime | C or C++ | The usual route: entry → `main`/`WinMain` → flow |

## Go
1. **Build info first.** Go version, main module path, the **dependency list** and the build
   settings (`GOOS`, `GOARCH`, `-ldflags`, `vcs.revision` when present). The dependency list is
   capability triage: a mail, WebSocket, screenshot, SQLite or browser-automation library says
   what the sample is for before any decompilation. The module path and revision are attribution
   leads and family markers. All of it is file content: a claim, and an obfuscator can remove or
   fake it. No record does not mean "not Go".
2. **User code is `main.*` and the module's own packages.** The runtime and the dependencies are
   the bulk of the file and are not reversed. Start at `main.main` and the `main.init*`
   functions; list the `main.*` functions and their sizes first.
3. **Stripped is not nameless.** Function names and source paths live in the line table
   (`pclntab`), which the runtime needs and stripping keeps. If the native tool shows no names,
   recover them from the line table before reading code blind.
4. **Hashed or meaningless names with no build info** mean an obfuscated build (garble): name
   routes are closed; go by strings, constants and call structure.
5. **Strings have no terminator.** A Go string is a pointer and a length: a plain strings dump
   gives one long run. Read a string through its reference (pointer, length), not from the dump.
6. **Calling convention**: arguments in registers on recent versions, on the stack on old ones;
   multiple return values. Decompiler output with too many or too few parameters is expected.
7. **Embedded data**: `embed` files and large byte slices in read-only data are where payloads
   sit; look for the slice header (pointer, length, capacity) that points at a high-entropy range.

## Rust
1. **Compiler and crates from paths.** `/rustc/<40 hex>/` gives the compiler commit (a version
   and an earliest build date). Paths of the form `…/registry/src/…/<crate>-<version>/…` give the
   crates and versions, even in a stripped binary: capability triage, like the Go dependency list.
2. **The author's own paths.** Panic messages carry source paths of the project itself
   (`src/….rs`, sometimes a home directory or project name): attribution leads and family
   markers, and claims.
3. **User code is the crate named by those paths.** The standard library and third-party crates
   are not reversed. Find `main` through the entry stub's call to the runtime start function
   (it receives the real `main` as an argument).
4. **Strings are pointer and length**, as in Go, and often stored back to back.
5. **Expect noise**: heavy inlining, monomorphised generics repeated per type, `Result` and
   `Option` checks, panic and unwind paths. Follow the data, not every branch.
6. **Async code** is a state machine: one large function with a state switch. Name the states
   from what each does rather than trying to restore the original functions.

## C and C++, and anything without a route
| Sign | What it usually is | Next move |
|---|---|---|
| Few imports, `GetProcAddress` or none, a loop over export names with a constant compared | API hashing | Find the hash function and its constants, and write its recipe |
| Strings absent, one small function called everywhere with an offset or an index | String encryption | Describe that function once; its callers give the test vectors |
| A large high-entropy range (section, resource, overlay) and an allocation, a copy, a jump | An embedded payload | Follow the range to its decryption and to the handover: [payloads.md](payloads.md) |
| One dispatcher loop with a state variable and many small blocks | Control-flow flattening | Follow the state values and the data, not the graph |
| Known constants (S-boxes, `0x9E3779B9`, `0x67452301`, CRC tables) | A standard cipher or hash | Name it, then check with a test vector: modified variants are common |
