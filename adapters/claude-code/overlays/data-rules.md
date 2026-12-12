
## Assistant notes (Claude Code)
- **Safeguard fallback**: the one retry of a `cti-analyst` call stopped by a safeguard is made
  with the Agent `model` parameter set to the other tier's model.
- **Reverse-engineer or developer stopped by a safeguard while writing a long answer**: send the
  same questions again verbatim, split in two or three calls, each appending to its trace.
- **Rate limit**: resume the stopped agent in place with SendMessage after the reset.
- **Questions to the user** use AskUserQuestion, one decision per question.
