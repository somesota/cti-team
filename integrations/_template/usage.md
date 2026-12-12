### <Kind of code>: <product>

One paragraph: what the tool is, how it runs, and that everything here is static.

| Operation | Tool |
|---|---|
| Bring a file in (the sample or an artifact: its open copy under `samples/open/`; a reference build) | |
| Identity of the program | |
| Find code | |
| Read code (decompiler, disassembly) | |
| Follow references | |
| Read bytes | |
| Record what you learned (rename, comment, types) | |
| Compare two builds | |

Traps:
- How addresses are written, and what a reader needs to find them again.
- Anything that changes state, and how it is saved.
- The operations that are denied in the lab (`runs` and `fetches` in the profile), and why.
