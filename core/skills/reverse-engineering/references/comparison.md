# Comparing with a known build

When a sample is said to belong to a family the lab already analysed, the question becomes
"same code or not, and what changed". Identity comes from comparing code with code, not from a
label, a hash, a tag or the text of a report: those are claims.

## Method
1. Name the reference build by its SHA256 and open it in the native tool like any sample
   ([ghidra.md](ghidra.md) gives the way to compare two programs).
2. Take the family's traits and recipes one by one (string decryption, configuration
   storage, API resolution, C2 protocol, persistence). For each, name the function in this
   sample and in the reference.
3. Give one verdict per recipe:

   | Verdict | Meaning |
   |---|---|
   | `identical` | Same instruction sequence, up to addresses and per-build constants |
   | `changed (<what>)` | Same purpose, different code: say what differs |
   | `absent (searched: <how>)` | Looked for and not there |
   | `added` | In this sample, not in the reference |

4. List every difference with its address. The differences are where the detail goes: an
   identical recipe needs no second description, a changed one needs a full one
   ([recipes.md](recipes.md)).

## A claim from an outside analysis
A public report says "this family does X". Answer from this sample only: which traits match,
which contradict, which are absent, each with its evidence. A claim that sounds right and was
not found in the code is "not found (searched: how)".
