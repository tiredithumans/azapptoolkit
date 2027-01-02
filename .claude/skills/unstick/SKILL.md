---
name: unstick
description: >-
  Use when the user asks which rules, checks, hooks, CI jobs or habits hold azapptoolkit's
  development back, why the same error or refusal keeps coming up, or for a self-improvement or
  rules review. Not for the app's own code and tests (tune-up) or one failing run (debug).
---

# unstick — azapptoolkit

Weigh how we work against what it catches: rules, hooks, CI jobs, skills, instructions, and errors
that keep coming back. Any rule may be questioned. The user decides, and the next run checks whether
each change helped.

It runs on the user's own computer, where the session logs and the memory are. Cloud sessions leave
no log there, so their refusals are not counted; say so in the report.

**This repo is public.** The report and the log stay out of git.

## 1. Look back first

`evidence.py` (section 2) prints first where the log of earlier runs is: in the clone's own memory
folder, wherever this session was started. For each change the last run made, measure its number
again and say whether it helped. One that made things worse goes to the top of this run's list as
"put back". With no log this is the first run.

## 2. Gather

```sh
python3 .claude/skills/unstick/evidence.py --days 30   # red jobs, waits, releases, refused steps
python3 .claude/skills/tune-up/weigh.py --ci           # what each CI job costs
```

- A release that takes far longer than its longest job is jobs waiting for each other.
- A row whose last red day is weeks back may be fixed already. Look for the fix before weighing it.
- A cause that comes from one or two sessions may be a test of the rule itself. Open one
  (`~/.claude/projects/*/<session>*.jsonl`) before you call it a cost.

Count the days from the last run. Then read the user's own corrections since: the memory notes of
`type: feedback`, in the clone's memory folder and in that of the folder above it. The same
correction twice means a rule is missing, unread or wrong.

A candidate needs evidence from this window: three refusals or failures with one cause, an hour of
waiting, a correction made twice, or an improvement declined only because of a rule. Twelve
candidates at most. A rule that merely looks odd is not one.

## 3. Weigh each one

| | How to find it |
|---|---|
| **Cost** | times × minutes. For a refusal, read what it stopped: was that step wrong, or right and only spelled badly? |
| **Catch** | real faults it stopped in this window, each traced to the fix that followed: `gh run view RUN --log-failed` on the runs `evidence.py` names, then the branch's next commits. A run that was green when run again, a job that got no machine, or a fix to the check itself is not a catch |
| **Else** | what would catch the same fault without it |

A check with no catch is not useless when what it guards cannot be undone: a leaked secret, a write
to a customer's tenant or devices, a published release, a licence. Say what it guards and keep it.

The verdict is one of: **keep**, **loosen**, **merge**, **drop**, **fix the cause** (the rule is
right and the error keeps coming because something else is broken) or **put back**.

One fresh read-only agent tries to refute every loosen, merge and drop, and every "fix the cause"
that takes a guard away: which fault gets through without it? One round.

## 4. Report

At most seven, most time saved first, in plain words:

> 1. **The rule.** Verdict. It cost X and caught Y in N days. What could get through. How we will
>    know in a month.

Then one line for what was weighed and kept, with the numbers, so it is not weighed again without
new ones.

## 5. Who may change what

Nothing changes before the user picks. After that:

- **`.claude/rules/`, `AGENTS.md`, a test in `repo_invariants/`, a CI job or a skill**: a pull
  request through `land`. Its text lists each rule changed. `AGENTS.md` has a byte budget that a
  test holds; move detail out, do not raise it.
- **The safety rules** (how a write, a grant or a scope is checked, tenant cache keys, sign-in and
  tokens, how a release is built, signed and published, what `maintain` may publish): only on a yes
  that names that item. "Do them all" does not cover it. Put these in a list of their own.
- **Claude's permission rules, auto mode and branch protection on GitHub**: recommend only. The user
  makes that change.

## 6. Keep the loop

Add to the log that `evidence.py` names a row a change: date, rule, verdict, the number before, the
number that would bring it back, and the day to look again (a month, unless a reason is given). On a
first run make the file, and add its line to that folder's `MEMORY.md`. A loosened rule with no such
number is not ready to be loosened. Add the declines too, with the reason.
