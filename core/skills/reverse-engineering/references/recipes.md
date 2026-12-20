# Writing a recipe

A recipe describes something the sample does to its data that someone will want to redo: decrypt its
strings, decode its configuration, unpack a payload, build a C2 message. The recipe is complete when
it can be coded from the description alone, without reopening the tool.

## What the description holds

| Part | Content |
|---|---|
| Where | The function and its address, and its callers when the arguments come from them |
| Algorithm | Name and mode when it is a standard one (and how it was recognised: constants, S-box, key schedule); the exact operations when it is custom or modified. A standard name is a claim until the test vector agrees |
| Key and IV | Where they come from: stored (file offset or address, length), derived (from what, how), received. The bytes when they are in the file |
| Data layout | Offset and size of the data, endianness, length prefixes, padding, checksums, chunking, the order of operations (decompress then decrypt, or the reverse) |
| Test vector | At least one real pair from this sample: the encoded bytes with their offset, and the decoded value read or worked out during reversing |

The test vector is what makes the description checkable: a script that reproduces the pair is
`verified`. Where a part is not established, say so: a gap named is filled by a question, a gap
hidden is filled by a guess.

A mismatch reported by the code is re-examined on both sides: the description may be wrong
(a tail handled differently, a key reused, a signed shift) as easily as the script.

## A value that must be searched
When the key is not in the file and not derivable (a short key, a seed, a checksum constant),
reversing gives what a search needs, and the search itself is a proof script:

- the algorithm, as above;
- the keyspace: length, character set, fixed bytes, as a number of candidates;
- the oracle: a known plaintext or a check the code itself makes, with its address.

## A C2 exchange
The order of the messages; for each request and each response, the layout (fields, sizes,
encodings, encryption and its key); what the sample does with each answer; retries, fallbacks,
timers. Every host and URL gets its role: next-stage delivery, C2, dead drop or decoy.
