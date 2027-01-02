---
name: tune-up
description: >-
  Use when the user asks for a tune-up or a general improvement review of
  azapptoolkit: how to improve, optimize, simplify, slim down or clean up the
  project, or what is dead weight or not worth keeping. Reports and changes
  nothing. Not for one PR or diff (repo-review, simplify), a symptom (debug),
  dependency updates (maintain), rules and checks that slow the work (unstick) or
  new ideas (blue-sky).
argument-hint: "[area to read first]"
---

# tune-up — azapptoolkit

Ask of what is already built: is it worth its upkeep? The compiler and `just machete` catch code
nobody calls, so look for what is used and still not worth its size: the same thing done twice, a
mechanism bigger than its problem, a test another test already covers, seconds paid on every run.
This skill reports. It changes nothing but its own two records, `read.tsv` (when each area was last
read) and `declined.md` (what the owner said no to), which are tracked so that every machine and
cloud session has them.

**This repo is public.** The report stays out of git, and a fault that could be abused goes only in
the report, never in a record, a commit or a PR.

It needs `git`, `rg` and `python3`, the full history (`git fetch --unshallow origin main` in a
shallow clone) and, for CI times, a `gh` that can read this repo. It builds nothing.

## 1. Weigh, then choose what to read

```sh
git switch main && git pull --ff-only
W=.claude/skills/tune-up/weigh.py
python3 $W          # each area: lines, tests, what both gained since it was last read
python3 $W --ci     # what each CI job costs, and which got slower
```

- **First run** (every area says "never read"): read them all.
- **Later runs**: the one or two areas that gained most, or whose CI job got slower. An area the
  user names comes first. Say in a line which areas you left out and their numbers.
- `unplaced` files: add them to `AREAS` in `weigh.py`.

## 2. Read

```sh
T=<a new folder in the scratchpad>
python3 $W --ci >$T/ci.txt
python3 $W --clones $T                                            # clones-<area>.txt each
for a in <the areas>; do python3 $W --files $a >$T/files-$a.txt; done
```

One read-only agent an area, all started in one message. Its prompt is the path of
`.claude/skills/tune-up/readers.md`, its area, the folder, and what open PRs are changing; the file
holds the questions, the fields and the JSON it writes. A finding with an empty field goes under
"Not proven" and a fault seen in passing under "Faults seen".

## 3. Check once

Fresh read-only agents, about 5 findings each, get every finding you mean to send, each finding
once, with the path of `.claude/skills/tune-up/checkers.md`. They also match it against earlier
declines and decisions. Drop what falls and cut what got smaller. One round, and no second reader.

A finding declined before goes in the report under "Declined before", with the date and the old
reason. It joins the ranked list only when something changed since, and then its line says what.

## 4. Report

The whole list goes in `tune-up-<date>.md` outside the clone, in a project thread under
`/mnt/project-files/tune-up/`: ranked, then "Do not do" with reasons, "Declined before", "Not
proven", "Faults seen", and what the run cost. Attach it. The message holds the top seven at most,
in plain words:

> 1. **What to do.** What it saves (today → after). Risk. Size.

Rank by what is saved for good against risk and size. Mark one that an open PR touches as "after
#n", and one that changes an AGENTS.md rule or an earlier decision as "your rule". End by asking
for the numbers they want.

Then `python3 $W --done <area> …` with the areas that were read, so the next run measures those
from here. `read.tsv` lands by PR (the `land` skill), with any new rows of `declined.md`.

## 5. After the answer

- **Picked**: each is its own branch and PR through the `land` skill, in a thread of its own in a
  project, three building at once at most. A test goes only after its builder breaks the code it
  covers and sees the other named test fail; the PR's test plan says which.
- **Declined**: the same turn, a row in `declined.md` with the date and the user's reason.
- **No answer on an item**: it stays open, in the report. It is not a decline.
- **Asked to work through what is found**, not only to report it: send the list, then start with
  the best value at the lowest risk. What a checker marked for the owner's yes goes in the same
  message as one short list of questions, and waits.
