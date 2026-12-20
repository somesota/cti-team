# First look at a .NET assembly

A .NET program is not machine code. It is bytecode (IL), stored with a full description of its
classes, methods and fields (the metadata). The .NET tool of the workspace reads both and gives
the code back as C#. The native tool is the wrong one here: it sees only the small stub that
starts the .NET runtime. How the .NET tool is started and used is in [repythonnet.md](repythonnet.md).

To cite a method, give its name and its metadata token: the number that identifies it in the
file, such as `0x06000042`. An obfuscator can rename everything, often to unprintable names;
the token does not change.

## What kind of file
| Sign | What it is | Route |
|---|---|---|
| A CLR header in the PE | A .NET Framework or .NET assembly | The checks below |
| A native executable with a `.dll` of the same name, or `hostfxr` strings | A .NET host (apphost): stock | The assembly beside it is the sample |
| A native executable ending with a bundle of assemblies (single-file) | A container | List the bundled files; the entry assembly is the sample: [first-look-containers.md](first-look-containers.md) |
| A CLR header and native code (mixed mode), or no metadata at all (Native AOT) | Partly or fully native | The native route: [first-look-native.md](first-look-native.md) |

## The fixed checks
| Check | Why it matters |
|---|---|
| Module information: runtime version, assembly name and version, custom attributes | Identity claims of the build; obfuscators leave their attribute or their marker here |
| Entry point, and the static constructor of `<Module>` | The module initialiser runs **before** `Main`: where protections decrypt methods, strings and resources |
| Resources: name, size, entropy | Payloads and configurations are kept there, often encrypted or compressed, sometimes as a bitmap |
| Large byte arrays and static fields with initial data | The other place for a payload or a key |
| P/Invoke declarations | The native API in use: injection (`VirtualAllocEx`, `WriteProcessMemory`, `NtUnmapViewOfSection`), evasion (`AmsiScanBuffer`, `EtwEventWrite`) |
| Reflection calls: `Assembly.Load`, `GetMethod`, `Invoke`, `DynamicMethod` | The handover to the next stage: what is loaded, from which bytes, which method is called with which arguments |
| Class and method list, by namespace | Readable names say what the program is; meaningless or unprintable names say obfuscated |

## Signs of protection
| Sign | What it is | Next move |
|---|---|---|
| One method taking an integer (or a string and an integer), called from everywhere a string should be | String encryption | Describe that method once ([recipes.md](recipes.md)); the calls give the test vectors |
| Methods whose body is one call through a delegate field | Proxy calls | Find where the delegates are filled (often the module initialiser) and read through them |
| `switch` inside `while (true)` with a state variable | Control-flow flattening | Follow the data; the opcodes are sometimes clearer than the decompiled text |
| Method bodies empty or invalid until a routine patches them | Method encryption | The decrypting routine is the recipe to write; the decompiled bodies are not the real code until it is redone |
| A resource decrypted, then `Assembly.Load` | A packed inner assembly | A payload: [payloads.md](payloads.md) |
| Arithmetic on constants where a number should be | Constant mutation | Noise: compute the value, cite the result |

A crypter is usually a thin layer over a payload: the path to the `Assembly.Load` or to the
injection is read in full, and the payload is another sample.

## Where the configuration is
A class of static fields (hosts, ports, keys, a mutex, an install path, flags), set in its
static constructor, often Base64 then AES with a key derived from another field. The class, the
field names with their tokens, and the decryption method are the recipe to write.
