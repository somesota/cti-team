# Key search (brute force)

A key search recovers a value the code rebuilds or does not store: a short key, a seed, a
checksum constant, a wordlist entry. It is a proof script like any other: the candidate that
passes the oracle is reported, and what it decrypts is data.

## Before searching
A search is the last resort. Three things must be known first; ask when one is missing.

1. **Where the key comes from**: derived (machine name, date, hash of a string), stored in
   pieces, sent by the C2, or truly absent. A derived key is reproduced, not searched.
2. **The keyspace**: algorithm, key length, character set, fixed bytes, known structure. Write
   it as a number of candidates (for example 2^32, or 36^6 = 2.2 × 10^9).
3. **The oracle**: how a candidate is known to be right without a person looking. A known
   plaintext (`MZ`, a PE header, a JSON brace, a magic value, a checksum the code verifies), or
   a statistical test (printable ratio, entropy drop) with its false-positive rate.

With no oracle there is no search: report it as a gap. With a keyspace too large for the time
below, report the estimate and what would shrink it (one more constraint from reversing, a
second sample).

## Running it
1. **Reference first.** Write the plain-Python check of one candidate and prove it on a known
   pair (a test vector of the algorithm, or a value decoded during reversing). Every faster
   version gives the same answer as the reference on the same vectors.
2. **Measure, then estimate.** Time 10^5 to 10^6 candidates; give the rate and the time for the
   full keyspace before starting the full run.
3. **Pick the engine by the estimate.**

   | The full keyspace takes | Engine |
   |---|---|
   | under a minute in Python | the reference itself |
   | under ten minutes vectorised | `numpy`, or `multiprocessing` over chunks |
   | over two hours on the best engine | do not start: report the estimate and the constraint that would shrink it |

   The sandbox has CPUs only.
4. **Long runs** (over ten minutes): run in the background and write progress (candidates done,
   rate, time left) and a checkpoint to `out/`, so that a stopped run resumes.
5. **Report**: keyspace, oracle, engine, rate, time spent, the candidates found and the
   reference check of each on the real data. "Not found in the full keyspace" is a result too:
   it rules the hypothesis out.

The search code is written from the description of the algorithm. A wordlist comes from a
public source the user approved, recorded with the result. A portable tool does not search: it
derives the key as the code does.
