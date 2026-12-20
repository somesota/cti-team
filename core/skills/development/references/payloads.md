# Checking a decrypted payload

A decrypted or unpacked payload is reported only after a check that it is what the sample's
code expects. A decryption with a wrong key or a wrong length also produces bytes.

Write `validate_payload.py` (or a `--validate` mode) that reads the artifact as data. It needs
to know what reversing established: the expected format (PE, DLL, .NET, raw code, script), the
architecture, the declared size, and where the stage hands over control. Ask when one is
missing.

| Check | What it shows |
|---|---|
| Size and boundaries | The output size equals the size the sample uses: no truncation, no trailing bytes still encrypted, no leftover filler |
| Entropy per region (256-byte or 4 KiB windows) | Code and headers drop well below the input. A region near 8 is an inner encrypted blob (say where) or a wrong decryption |
| PE, with `pefile` | MZ and PE signatures, a machine type matching the handover, sections and entry point inside the file, a sane `SizeOfImage`. Timestamps are quoted as claims |
| Code, with `capstone` | From the handover target over a bounded window (64 instructions, or to the first `ret` or indirect jump): no invalid opcode, no junk run, branches inside the buffer. Quote the first instructions |
| Markers | Offsets of embedded `MZ`, `PE\0\0` and other magic values |

The result is `valid`, `invalid` (with the failing check) or `not established` (with the
reason). `invalid` means the recipe or the reversing description is wrong: fix it before
reporting anything.

An embedded PE whose bounds are established (a size field, its own section table) is carved by a
small readable script: input checked by hash, bounds cross-checked with `pefile`, `--selftest`.
When the bounds are unknown, report the offsets and why.

A payload decoded with the algorithm that reversing described is not independent evidence of
that algorithm. A payload script is `verified` only when its output also passes this check.
