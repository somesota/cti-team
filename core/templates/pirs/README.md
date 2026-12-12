# Permanent PIRs

A permanent PIR (permanent information request) is one standing question the lab
keeps an eye on across cases and reports. One PIR is one specific question, documented by its
analysis matrix: the sub-questions to complete for every case that matches.

- One file per PIR: `pirs/<slug>.md`, copied from `templates/pirs/pir.md`.
- This index is what the team reads first: a PIR that is not listed here is not watched.
- The user opens, rewords, pauses and closes a PIR. CTI completes the matrix.
- A new pass on named cases, or on all of them, is asked by the user: "PIR pass PIR-<NN> on
  <sha256 ...>" or "PIR pass PIR-<NN> on all cases".

| ID | Question | Match in short | Status | File |
|---|---|---|---|---|
