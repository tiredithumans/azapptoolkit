# Tune-up: refuting the findings

You are the one check each of your findings gets. Try to refute it: run the command for today's
number, read the callers, look for the rule, test, workflow, skill, script or document that needs
the thing. Reading only, as `readers.md` beside this says.

"Another test covers it" is the claim that is wrong most often. Read both tests and name the line of
code that, once broken, fails the one that stays. Where you cannot, the finding falls.

Search for each finding's nouns, since the readers did not:

- `declined.md` beside this, the owner's earlier noes
- `docs/superpowers/` and `docs/architecture/`, for a decision that settled it
- `git log -i --grep=<noun>` on `main`, for an earlier try that was undone
- the project's memory notes, when your prompt quotes any

Write the verdicts to the file your prompt names:

```
[{"id": "...", "verdict": "stands | falls | smaller",
  "why": "one or two sentences with the evidence, path:line",
  "number": "today's number as you got it",
  "trap": "what the builder must know that the finding does not say, or empty",
  "declined_before": "the date and the old reason, or empty",
  "asks_owner": "why this needs the owner's yes, or empty"}]
```

`smaller` says which part stands. The owner's yes is needed for what changes an AGENTS.md rule or
undoes a recorded decision, removes or visibly changes something people use in the app or the demo,
weakens a check on a write, a grant or a sign-in, or drops a test with no other that catches the
same break. Reply in under 150 words: what fell, and what got smaller.
