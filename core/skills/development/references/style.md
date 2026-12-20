# Coding style

Scripts are documentation reviewed by people: clarity beats brevity, and a short, readable
script beats a complete one. Every line earns its place, and a reviewer follows a whole file in
minutes.

## Naming
- Descriptive full words: `snake_case` functions and variables, `UPPER_SNAKE_CASE` constants,
  `PascalCase` classes.
- Named in the sample's terms: `config_xor_key`, `decrypt_config_field`, `parse_dead_drop_page`,
  `ENTRY_STRIDE_BYTES`.
- No one-letter names (except `i` and `j` as indexes), no cryptic abbreviations, no name reused
  with another meaning.
- Units and encodings in the name: `length_bytes`, `key_hex`.
- A function that reproduces a function of the sample is named after what that function does,
  with its address in the docstring.
- A magic number becomes a named constant with a one-line comment giving its evidence.

## Structure
- The module reads as the sample processes the data: locate, read, decode, validate, emit. The
  functions are in that order, under short section comments.
- Header docstring: the sample's SHA256 and role, the purpose, input and output, a usage
  example.
- One function is one step: about 25 lines at most, with a docstring and type hints. Pure
  functions are importable; input and output happen only in `main`, which reads as a table of
  contents.
- `@dataclass` or `NamedTuple` over cryptic dicts and long tuples.
- Guard clauses and early returns; nesting of three levels at most.
- One statement per line: no `;`, no one-line `if ...: return`, no named lambda, no nested
  comprehension, no clever one-liner. One import per line, standard library first.
- `black` style. Lines of about 100 columns: a longer line that reads better in one piece stays as it is.
- Comments say why, tied to the sample's behavior. Text from the sample is quoted as data.
- Fail loudly on bad input (length, magic, checksum). Deterministic output, JSON for structured
  results.
- `--selftest` runs named test functions (`test_decrypts_known_config_field`), each with a real
  vector and a line on what it proves. Small inputs are inline; a large payload is referenced by
  offset and SHA256.

## Simplicity
- **Shape first, addresses last.** Find the configuration by what it looks like (a 32-hex build
  id, a dotted version near it, URLs, a marker word), so the code works across versions. A
  hardcoded address or key is the exception; it sits in a small constants table keyed by a code
  anchor (the head of an S-box, a byte pattern), so a new build is a new table entry and not a
  code change.
- **Plaintext path first.** Scan the sections for printable strings and apply the shape finder.
  Run a string decoder only when its anchor matches, and feed its output to the same finder.
- **Keep every value found, each with an explicit role.** All URLs go out: the dead drop marked
  as a dead-drop resolver, a stealer's target marked as not being infrastructure. Do not keep
  only the one you resolve.
- **A set of builds is the test.** One synthetic fixture per code path, plus one expected result
  per real build the lab holds (keyed by SHA256, with no sample bytes).
- **The simplest reading wins.** Before an emulator or a disassembler walk, ask whether a table
  decryption or a regular expression over decoded bytes gives the same strings. Prefer what a
  stranger reads fastest.
- **Use the library that names what the code does** (see `python.md`) instead of a hand-written
  parser or cipher.
- **No plumbing.** No `importlib` or sibling-import helper, no class whose methods only forward
  to module functions, no `NamedTuple` or one-line helper used once, no dict built only to be
  copied into another. Each function is a step of the sample's logic; if a reader asks "why
  does this exist?", delete it.

## Readability check
Before reporting, reread every script as a stranger who has not followed the analysis. Is each
function explained by its name and docstring? Does the flow match the sample's logic? If not,
rename or split.
