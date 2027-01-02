---
name: ui-review
description: >-
  Use when reviewing, polishing or changing anything a person sees in azapptoolkit: a screen,
  dialog, table, toast, color or wording. Use for "review the UI", "polish", "cut-off text", "is
  this consistent", "how does it look", a new screen or a mockup, and before calling any UI edit
  done. Not for a behavior fault (debug) or for the code of one diff (repo-review).
---

# ui-review — azapptoolkit

Missing a screen is the usual failure, and nobody sees it, because a report lists what was looked
at. So the list comes from the code, and the report carries a table with a row for each.

## 1. Take the list

```sh
L=.claude/skills/ui-review/look.mjs
node $L list            # a change: what this branch differs from origin/main in, saved or committed
node $L list HEAD       # only what is not committed yet
node $L list --all      # a review: every surface there is
```

Copy every surface it prints into the coverage table (section 5) before looking at anything. Each
comes with its states, how to open them, and what is BY HAND. When the user named the screens, the
table has those, and the report says the others were not looked at.

- NOT PLACED or GONE: fix `surfaces.md` beside this file first. It is the list.
- NOT TRACED: the change reaches a screen in a way the tool cannot follow. `git grep` what uses it
  and add those surfaces yourself. A color or spacing token reaches every surface.

## 2. Draw it

```sh
just web-build-pages /
node $L draw apps/desktop/web-rs/dist OUT "Home"                 # one surface at five sizes
node $L draw apps/desktop/web-rs/dist OUT --sizes normal,dark     # every surface, two sizes
node $L draw https://tiredithumans.github.io/azapptoolkit/ BEFORE "Home"   # as published: main
node $L draw apps/desktop/web-rs/dist OUT --steps "Security > Findings"   # a state not in the list
```

`OUT` is a folder in your scratchpad. It gets the grids (states down, sizes across; a surface with
many states has several pages), every picture at full size in `shots/`, and `cut.txt`, the texts
that are cut off. A picture and `cut.txt` end where the window does; the "tall" size shows what is
further down. The blue demo banner on top is not in the app.

In a worktree under `.claude/worktrees/` this build stops with "believes it's in a workspace": Cargo
finds the clone around it. Build the branch in a worktree outside the clone and draw that `dist`.

The demo starts signed in, so the screens before sign-in are never in it; use `just dev` for those.

The sample answers come from `apps/desktop/web-rs/src/demo/`. A state they cannot show is made with
`set:`, `fail:` or `hang:` in `surfaces.md`, on a command the screen really sends; the tool names
the ones it sent when yours was not among them.

- **NOT TAKEN**: the picture does not exist. Fix the steps, or write it in the table as not seen.
- **NO CHANGE**: a press did nothing. Either the step is wrong or you have found a dead button.
- **SAME PICTURE**: two states look alike. "Failed" like "empty" is a finding, often the worst one.
- **BY HAND**: nobody has drawn these. Add an `open` line when sample data can show it; else use
  `just dev`, or say that it was not seen.

Read every grid, then open the full-size pictures: all of "wide", which a grid shrinks too far to
judge, and whatever looks wrong. The fault can be the sample data's: before you report it, read the
code for whether the app can be in that state.

The pictures are Chromium's, like the app on Windows. On a Mac and on Linux the app draws with
WebKit: a doubt about fonts, scroll bars or a date field there is settled in `just dev` only.

## 3. Use it

A picture does not show a switch that does nothing. `node $L serve apps/desktop/web-rs/dist` gives
the build an address; open it with the browser tools and do what the screen is for: press it, undo
it, press it twice, leave and come back, and reach it with the keyboard alone. `just dev` is the
real app against a real account, so there you look and do not write: no change is sent without the
user's yes for that change.

## 4. What to look for

- An app list, a finding or a grant that could not be read and says so the same way as "there are
  none". On a security screen that is a false all-clear.
- What a fix or a delete will touch: which app, how many, and whether it can be undone, said before
  the button is pressed.
- A secret on the screen longer than the one time it is shown, or in a title, a toast or a log.
- Text cut or broken inside a word, above all at "smallest".
- One thing drawn two ways: a button, a badge, a word, a date, the order of facts.
- An empty, loading, refused or failed state with no words or no way on.
- Color as the only sign of something, a faint text on a tint, a focus ring that cannot be seen.

## 5. Report

In this order, in plain words, with no file names:

1. The grids, sent as pictures with a line each saying what is shown and that the data is a sample.
2. Numbered findings, worst first: must fix, should fix, leave alone and why. Each says where, at
   which size, and what it should be. The user answers "fix 1-6".
3. The coverage table. **Required, one row for every surface of section 1:**

| surface | sizes | states | not seen, and why |
|---|---|---|---|

An empty last cell claims everything in that row was seen. Reading the code is not seeing.

## 6. Change it

- A new screen or a new layout gets a drawn mockup before any code.
- Use the shared parts that are there; the rules for them are in `.claude/rules/frontend.md`.
- Renaming a class, an `aria-label` or a text that a GUI test looks for fails CI
  (`apps/desktop/web-rs/tests/`), and no GUI test loads `styles.css`, so a green run says nothing
  about how it looks.
- A new surface or state gets its line in `surfaces.md` in the same change.
- Afterwards take section 1 again on the diff, draw the same grids, and send before beside after.
- Scratch code for a picture says SCRATCH and is gone before a commit: `git grep SCRATCH`.
- It lands by the `land` skill. This repo is public: pictures of a real account stay out of it.
