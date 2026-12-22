---
name: land
description: Land the current working-tree changes on main — branch, conventional commits, push, PR, merge, branch cleanup. Use when the user says "land it", "ship it", "/land", or asks for the full commit → PR → merge flow. Claude Code's built-in /ship opens and watches a PR and never merges; this skill is the one that merges.
argument-hint: "[optional scope hint or PR title]"
---

# Land — commit → push → PR → merge → cleanup

Land the current changes on `main` using this repo's exact flow, end to end, without stopping to
ask between steps. If arguments were passed, treat them as guidance (what to include, scope hint,
or PR title). Stop and ask only if the working tree mixes clearly unrelated work and the split is
ambiguous, or if a gate fails.

## 0. Preflight

- `git status --short` and `git log origin/main..HEAD --oneline`. Nothing to commit **and**
  nothing unpushed → report "nothing to land" and stop.
- **Gate check:** if any Rust/WASM source changed (`crates/`, `apps/desktop/src-tauri/`,
  `apps/desktop/web-rs/`), run `just verify` (every CI gate, in CI order) and stop on failure. For full CI parity, `just verify-full`
  adds audit/web-audit/deny/web-deny/web-itest (web-itest needs a browser). Changes limited to
  docs, `.claude/`, or `.github/` skip verify — say so in the PR test plan. Remote CI still runs
  the required checks on the PR; the merge waits on them (step 4).
- **Changelog check:** if the changes include a user-facing feature, fix, or behavior change, make
  sure `CHANGELOG.md` `[Unreleased]` has an entry for it (add one proactively — the advisory
  `changelog-check.sh` hook only nudges after the fact). Internal/docs/CI-only changes don't need
  one. An entry is one line of at most 120 characters saying what the user will notice; the cause
  and the fix go in the commit body (`.claude/rules/release-and-dependencies.md`).

## 1. Branch

- On `main`? Create `git checkout -b <type>/<short-slug>`, where `<type>` matches the dominant
  conventional-commit type (`feat`/`fix`/`docs`/`chore`/`refactor`/…). Already on a topic branch?
  Stay on it.

## 2. Commit

- Group the changes into one or more **logical** commits — one concern per commit — each following
  Conventional Commits (AGENTS.md → Git & version control). Pass multi-line bodies with the
  `-m "$(cat <<'EOF' … EOF)"` heredoc form; the commit-validator hook understands it, including
  double quotes inside the body.
- Stage explicitly (`git add <paths>`), never a blind `git add -A` — leave unrelated files behind.

## 3. Push + PR

- `git push -u origin <branch>`
- `gh pr create --base main --title "<conventional subject>" --body …` — body is `## Summary`
  (what + why, bulleted) and `## Test plan` (checkboxes for what was *actually* run; an unchecked
  box is better than a false one).

## 4. Wait on CI, then merge + cleanup

- Branch protection on `main` is **strict** with required checks — the merge waits on remote CI.
  Wait in the background, starting about a minute after the PR is opened (before the checks exist
  `gh pr checks` exits 1 with "no checks reported"):

  ```bash
  until gh pr checks <num> --required --json name --jq '.[].name' | grep -x 'Frontend (Leptos/WASM)'; do sleep 20; done
  gh pr checks <num> --watch --required
  ```

  Both lines, always: `Frontend (Leptos/WASM)` is created only when the three jobs it sums up have
  ended. Until then `--watch` does not know it is missing and reports that everything passed.
- `Rust workspace (macos-latest)` is **not** required, because GitHub often has no machine for it.
  Don't wait for it, but look at it once before merging. Still waiting, running, or `cancelled`
  with the annotation "not acquired by Runner": merge. `retry-macos.yml` asks for a machine again,
  and `main`'s own run tests it too. Failed for any other reason: a red check like the others.
- Before any `gh run rerun` of a PR's `ci.yml` run, check that no newer run of that PR is queued or
  running. A re-run joins the PR's concurrency group again, so re-running an old run cancels the
  newer one. On `main` every run has a group of its own, and a re-run cancels nothing.
- If strict mode marks the branch behind (another PR merged first): `gh pr update-branch <num>`,
  then re-wait — that spawns a fresh CI cycle. With multiple PRs open, merges are therefore
  **sequential**, one CI cycle each (every merge re-behinds the others) — batch related changes
  into fewer PRs.
- **Stacked-PR footgun:** before merging, check `gh pr list --base <branch>` — deleting a branch
  that another open PR bases on can CLOSE that PR for good, and the repo deletes every merged PR's
  branch by itself (`delete_branch_on_merge`), so leaving out `--delete-branch` protects nothing.
  Move each PR it lists to `main` first: `gh pr edit <num> --base main`. Merge once the list is empty.
- `gh pr merge <num> --merge --delete-branch` — this repo uses merge commits. GitHub
  deletes the remote branch either way; the flag is for this clone: it checks out `main`,
  fast-forwards it, and deletes the local branch.
- `git fetch --prune` to drop the stale remote-tracking ref it leaves behind.
- Sweep what earlier work left: `git worktree prune`, then `git branch -d <name>` for each local
  branch `git branch -vv` marks `: gone]`. `-d` refuses unmerged work; leave those and list them.
- Confirm `git status` is clean on the updated `main`, then report the PR URL and merge commit.

## Failure handling

- Commit blocked by the validator hook → fix the message; never bypass with `--no-verify`.
- `just verify` fails → stop, report the failing gate's output, do not push.
- A required remote check goes red → fix on the branch and push (CI re-runs); never merge over
  failing checks.
- PR not mergeable (conflict, branch protection) → stop and report; never force-push or merge with
  admin overrides.
