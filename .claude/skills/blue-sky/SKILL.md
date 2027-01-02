---
name: blue-sky
description: >-
  Use when the user wants blue-sky ideas, creative brainstorming, bold new features, or a
  from-scratch rethink of azapptoolkit, free of today's rules and past decisions. Not for building
  an idea already chosen (feature) or for improving what is there (tune-up).
---

# blue-sky — azapptoolkit

Think first, judge later, build nothing. The session that runs this has read the rules and the old
declines, so it does not do the dreaming. `dreamer` agents do: they start with no project
instructions and hold no tool that opens the repo.

## 1. Write the brief

Half a page in your own words, from "Features" in `README.md`: what an administrator does with the
app, what it shows them, and which computers it runs on. Add the user's theme if they gave one.

**The brief holds facts about the app and nothing else.** No rule, limit, licence, security promise,
roadmap, earlier idea or decline, nothing about the access the app itself asks for, and no "keep in
mind". Some lines of the README carry one: leave it out. Read the brief once more for those before
you send it. A limit in the brief is the one way this skill fails.

It names no customer, account or person: the agents put their words into web searches.

## 2. Dream

Three `dreamer` agents in one message, the same brief, a different start each:

1. **The person.** An administrator opens it on a Monday with forty apps nobody owns. What would
   make them gasp, finish by lunch, or call a colleague over?
2. **The world.** What can Entra, Microsoft Graph, on-device models, browsers and other security
   tools do now that no app-management tool has used? Search the web, and link what you find.
3. **From zero.** The app does not exist. Build it today: what is it, what runs where, and what do
   you leave out? At least three of these ideas are ways to build the whole thing, not features.

If no `dreamer` is listed, stop and say that Claude Code has to be started in this repo's folder: any
other agent reads the rules when it starts. If one says the web was refused, tell the user: its ideas
then rest on memory, "The world" most of all.

## 3. Collect, and keep everything

Join ideas that are the same and name what was joined. Drop none, tame none, and add no doubt to the
wording. State the count: how many came in, how many were joined, how many are listed.

Rank them now, before any note is written, on one question: would an Entra administrator call
another admin over to see this? Then the order is fixed.

## 4. Add the notes

Only now bring in what the project knows. Under each idea, a line apiece where there is something to
say:

- **Size**: S, M or L, and the hardest part.
- **In the way**: the rule, design decision or earlier decline, and what would have to change. An
  earlier decline is news here, never a reason to leave the idea out.
- **Access**: which Graph, Exchange, SharePoint, Key Vault or Azure permission or admin role it
  needs that the app does not ask for today.
- **What could go wrong**: what it could change, break or expose if it is wrong once.
- **Money**: what it would cost to run.

A note never moves, softens or removes an idea.

## 5. Send

The whole list with its notes goes in a document outside this public repo, somewhere that lasts. The
message holds the top five, a sentence each on what a person would see, then the wildest one, then
the from-zero design in three sentences. Ask which ones they want to go further with.

Each pick gets a short design that the user says yes to, and then the `feature` skill. The rest stay
in the document. No code, branch or prototype comes out of this skill; a prototype is the user's
next ask.
