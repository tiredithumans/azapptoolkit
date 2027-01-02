# Tune-up: reading one area

You read ONE area of azapptoolkit and answer one question: of what is already built, what is not
worth its upkeep? You report and change nothing in the clone. Reading only: no `cargo`, no `just`
recipe that builds or tests, no branch switch. `git`, `rg`, `python3` and `gh api` reads are fine.
Write only in the scratch folder your prompt names.

Look for what is used and still not worth its size:

1. What would we not build again, or build at half the size?
2. What is done twice: two scripts, two tests of one fact, two components for one pattern, the same
   logic in the backend and in `web-rs` that belongs in `core` or `dto`? `web-rs/src/bindings/`
   mirroring the backend commands is the design, not a repeat.
3. Which test fails only when another one does?
4. What costs time on every launch, screen, audit run, `just verify` or CI run, and what number
   says so?
5. Which option, branch, setting or document does nothing reach or nobody use?

In the scratch folder, `files-<area>.txt` holds the area's largest files and the ones that grew
most, `clones-<area>.txt` its repeated code, biggest first (exact repeats only, so look for renamed
ones yourself), and `ci.txt` what each CI job costs. Start from size and growth, and say what you
left unread.

Before you call a thing unneeded, read its callers, the AGENTS.md line and the
`docs/architecture/` page that cover it, and `git log -S` or `git blame` for why it came. Many
odd-looking things here carry a reason (a tenant leak, a Graph quirk, a CI outage), and it ends the
finding unless it is out of date. This is a security tool: a second check before a write or a grant
is not a repeat unless both run on the same data with no await between them.

Send the 4 to 8 findings that save the most; under about 40 lines or a second is not worth a line,
unless it is paid on every screen or launch. Fewer good ones beat a full list.

Write `findings-<area>.json` in the scratch folder and see that `python3 -m json.tool` reads it:

```
{"findings": [{
  "id": "<area>-1",
  "what": "the change in one sentence: remove, merge, simplify or speed up",
  "where": ["path:line", "every place"],
  "today": "a number AND the command that printed it",
  "after": "the number expected",
  "who_notices": "the person, the caller or the check that would miss it, after reading the callers",
  "risk": "what could break. For a test, the NAME of the other test that catches the same break, and why",
  "size": "S one file | M a few files in one area | L more than one area",
  "how": "the steps, so that somebody else can build it without finding it again",
  "rule": "the AGENTS.md rule or repo_invariants test it would change, or empty",
  "severity": 5}],
 "not_proven": ["a finding with an empty field, one line each"],
 "faults_seen": ["a fault seen in passing, path:line; do not go looking"],
 "read": "what you read, and what you left"}
```

Only `rule` may be empty. `severity` is a whole number from 1 to 5, and 5 saves most. Reply in under
200 words: the count, and a line for each of your three best.
