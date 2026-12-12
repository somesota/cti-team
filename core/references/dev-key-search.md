# Developer: key search (brute force)

Part of the `developer` role, read on demand. Same authority as the role file.

A key search recovers a value the code rebuilds or never stores: a short key, a seed, a
checksum constant, a wordlist entry. It is a script of yours on sample **data**, like any
decoding script: the candidate that passes the oracle is reported, and whatever it decrypts is
data (Rule 0: never run, load or import it).

## Before searching
A search is the last resort, not the first move. Ask RE first when any of these is unknown:
1. **Where the key comes from**: derived (machine name, date, hash of a string), stored in
   pieces, sent by the C2, or truly absent. A derived key is reproduced, not searched.
2. **The keyspace**: algorithm, key length, character set, fixed bytes, known structure. Write
   it as a number of candidates (for example 2^32, or 36^6 = 2.2 × 10^9).
3. **The oracle**: how a candidate is known to be right without a person looking: a known
   plaintext (`MZ`, a PE header, a JSON brace, a magic, a checksum the code verifies), or a
   statistical test (printable ratio, entropy drop) with its false-positive rate.

With no oracle there is no search: report it as a gap. With a keyspace too large for the time
below, report the estimate and what would shrink it (a constraint RE could find, a second
sample).

## Running it
1. **Reference first.** Write the plain-Python check of one candidate, and prove it on a known
   pair (a test vector of the algorithm, or a value RE gave you). Every faster version must
   give the same answer as the reference on the same vectors (`tests/`).
2. **Measure, then estimate.** Time 10^5 to 10^6 candidates, give the rate and the time for
   the full keyspace before starting the full run.
3. **Pick the engine by the estimate**:
   | Full keyspace takes | Engine |
   |---|---|
   | under a minute in Python | the reference itself |
   | under ten minutes vectorised | `numpy`, or `multiprocessing` over chunks |
   | longer than two hours on the best engine available | do not start: report the estimate and the constraint that would shrink it |
   A search runs in the sandbox like every script, on the CPU: there is no GPU engine. A
   search that would need one is reported with its estimate.
4. **Long runs** (over ten minutes): run in the background, write progress (candidates done,
   rate, ETA) and a checkpoint (last chunk) to `out/`, so a stopped run resumes and does not
   restart.
5. **Report**: keyspace, oracle, engine, rate, time spent, the candidate(s) found and the
   reference check of each on the real data; or "not found in the full keyspace", which rules
   the hypothesis out.

## Rules of the search
- The search code is your own: an algorithm you wrote from RE's description. Never compile,
  translate or load code taken from the sample (Rule 0).
- No wordlist or dictionary downloaded from a host the sample names (Rule 1). A public wordlist
  needs the user's approval and a recorded source.
- A portable tool never brute-forces: it receives the recovered key in its config or derives
  it as the code does.
- One search per question. A second run on the same keyspace needs a changed input (rules, Tool use).
