---
name: release
description: Cut and publish a release — finalize CHANGELOG.md [Unreleased] → [X.Y.Z], bump the 3 guarded manifests + sync both lockfiles with `just bump`, release PR, tag the merge commit, verify the 3-OS draft, publish on human sign-off. Use when the user says "release", "bump version", or asks to publish a new release.
argument-hint: "[version bump type: patch, minor, major]"
---

# Release — changelog → bump (manifests + lockfiles) → PR → tag → draft → publish

The pipeline: release PR onto `main` → annotated tag on the **merge commit** →
`release.yml` builds a 3-OS **draft** with one aggregated `latest.json` → a human publishes.
Publishing is the only step that reaches users: it flips `/releases/latest`, so every
installed copy but the MSI and `.deb` ones offers the update on its next launch. `main` is
strictly protected — never commit to it directly; everything lands via the release PR.

## 0. Determine the bump type

- If argument given: use it (`patch`, `minor`, or `major`).
- If no argument, look at commits since the last release tag:
  - `feat:` → minor bump.
  - Breaking changes (`!` types or CHANGELOG notes) → major bump.
  - Only `fix:` / `chore:` / `docs:` → patch bump.

## 1. Finalize the changelog (before the bump — the bump verifies against it)

- Roll `## [Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD` — **no `v` prefix, ASCII hyphen**
  (e.g. `## [0.15.0] - 2026-07-04`). This exact shape is load-bearing: `release.yml` (line
  ~229) extracts the updater's in-app changelog notes by matching the `## [X.Y.Z]` header —
  a `v` prefix or an em-dash silently ships fallback notes instead of the changelog. It also
  matches every existing entry in `CHANGELOG.md`.
- Re-add an empty `## [Unreleased]` stub above the new section.
- Tidy the rolled section: merge lines that describe the same change, drop a line a later entry
  undoes, and keep every line to one user-facing sentence (`changelog_entries_are_one_line_each`
  fails on anything longer).

Roll first because `just bump` (next step) ends with the `release.rs` identity tests, which
require the newest CHANGELOG header to equal the manifests. After the roll they go green on
the happy path; a malformed or missing header then fails there instead of on the PR.

## 2. Bump the 3 guarded manifests + sync BOTH lockfiles — `just bump X.Y.Z`

One recipe (`scripts/bump.sh` / `bump.ps1`) rewrites the three version literals, runs
`just lock-sync` (`cargo update --workspace` in both trees), then the identity tests.
Hand-typing `cargo update` is what AGENTS.md forbids — the recipes exist so you never have to.
A partial bump is caught by the recipe itself on unix/windows dev boxes and by
`every_manifest_states_the_same_version` in `just test` on the release PR (the guard job
plus this test are why partial bumps fail PR CI, not only after a tag push).

The three it rewrites — `release.yml`'s `guard` job fails the whole build unless ALL THREE
equal the tag:

- `apps/desktop/src-tauri/tauri.conf.json` — `"version"`
- root `Cargo.toml` — `[workspace.package] version`
- `apps/desktop/web-rs/Cargo.toml` — `version` (also feeds the in-app version line)

These three are the complete set — there is no other version manifest in the repo.

Lockfile context if the lockfile leg ever needs re-running on its own: `just lock-sync`.
Every verify/CI gate runs `--locked`, so a stale lockfile fails CI after a version bump. For a
version bump the workspace-only update touches only the `azapptoolkit-*` member version
lines — no dep churn. Don't `cargo build`/`check` just to refresh a lock (needs the frontend-dist stub).

## 3. Verify, commit, PR

- `just verify` (lockfiles now match). Prefer `just verify-full` for full CI parity
  (adds audit/web-audit/deny/web-deny/web-itest) — the guard job re-runs the RustSec scan
  against this exact lockfile, so catching a fresh advisory locally saves a full cut cycle.
- Branch `release/vX.Y.Z`, commit `chore: release vX.Y.Z` — the type must be `chore`:
  a `release` commit type is not in the validator hook's accepted list.
- Push, then `gh pr create --base main` with the usual Summary/Test-plan body.

## 4. Wait for the required checks, merge

- 7 required checks: Rust workspace (ubuntu/windows), Frontend (Leptos/WASM), actionlint,
  cargo-audit, cargo-deny, secrets + hooks. The macOS leg is not required to merge, but it is to
  tag (step 5). Wait with the two commands in the `land` skill's step 4, in the background, so
  the CI run doesn't burn a tool timeout.
- Strict protection: if another merge lands first, this PR goes "behind" →
  `gh pr update-branch <num>` and re-wait (a fresh CI cycle).
- `gh pr merge <num> --merge --delete-branch`; never merge with `--admin`.

## 5. Tag the merge commit

First the macOS leg has to have passed on that commit, because no PR waited for it:

```bash
gh api -X GET repos/{owner}/{repo}/commits/<merge-sha>/check-runs \
  -f check_name='Rust workspace (macos-latest)' --jq '.check_runs[] | "\(.status) \(.conclusion)"'
```

Tag only on `completed success`. Nothing printed, or not completed: wait. `cancelled` because GitHub
had no machine: `retry-macos.yml` asks again, up to five times, but not once a later merge has
landed. Then `gh run rerun <run> --failed` yourself; on `main` that cancels no other run. `failure`:
fix it first.

```bash
git checkout main && git pull origin main
git tag -a vX.Y.Z -m "vX.Y.Z" <merge-sha>   # the MERGE COMMIT on main, not the branch head
git push origin vX.Y.Z
```

The tag push triggers `release.yml`: guard (version/pubkey/audit) → 3-OS build matrix —
each leg runs `just compile-<os>` (no signing env) then `just bundle-<os>` (updater
signing key scoped to that step; the paired `build-<os>-updater` recipe chains the two
for local rehearsal) → a **draft**
release with ONE aggregated `latest.json` + `SHA256SUMS`.

## 6. Verify the draft

Wait until the whole `release.yml` run is green, `update-test` included: the draft can be there
before that job has shown that the new version can still update itself. `update-test-macos` is
`skipped` when the macOS build passed that test itself. A macOS job `cancelled` with
"not acquired by Runner" makes the run red, but nothing failed: `retry-macos.yml` asks again, up to
five times. After that, `gh run rerun <run> --failed`. Then:

```bash
just verify-draft vX.Y.Z    # prints ok or FAIL for each check
```

Any `FAIL` means the draft is not published. `no macOS test result` is the one that a re-run can
clear: re-run that job on the tag's commit as in step 5, then check again.

## 7. Pre-publish checklist (human gates — surface, never skip silently)

The maintenance run's own dependency-only draft goes without these: `just deps-only` has shown that
no screen changed.

- Surface the open walkthrough backlog: `gh issue list --label walkthrough` → the issue
  titled **"Live walkthrough backlog"**. Put its contents in front of the human alongside
  the draft.
- The `just dev` UI eyeball is a **human-only** gate (GUI + Entra sign-in — cannot run
  headless). Remind the human it's outstanding; publishing offers the update to users, so
  skipping it must be their explicit call, never a silent omission.

## 8. Publish — ONLY on explicit human instruction

The one exception is the maintenance run's own dependency-only draft, under the "Publish" rule in
`.claude/skills/maintain` §4.

```bash
gh release edit vX.Y.Z --draft=false --latest
```

Never `gh release create` — the workflow already made the draft; creating a second release
bypasses the assembled `latest.json`/assets and confuses the updater endpoint.

## Re-cut pattern (broken draft, not yet published)

Validated on v0.11.0, where pre-publish testing caught a bug:

1. Fix on a **new** release branch, PR + merge as usual (steps 3–4).
2. Delete the stale draft + tag: `gh release delete vX.Y.Z --yes`, then
   `git push origin :refs/tags/vX.Y.Z` and `git tag -d vX.Y.Z`.
3. Re-tag the new merge commit (step 5). The same version number is fine — the first draft
   never published.

## Optional local packaging checks

Per-host only (each recipe builds its own OS's leg) and each needs the updater signing key
in `TAURI_SIGNING_PRIVATE_KEY[_PASSWORD]`: `just build-windows-updater` /
`just build-macos-updater` / `just build-linux-updater`. Not required for a release — the
matrix builds all three legs from the tag.

## Output format

```
release: v0.15.0 (minor)

✅ changelog rolled · `just bump` green (3 manifests + both lockfiles + identity tests)
✅ just verify green · PR #NNN merged · tagged v0.15.0 on <merge-sha> · release.yml running
✅ draft verified (just verify-draft)

⏸ awaiting human: walkthrough backlog + `just dev` eyeball, then publish with
   gh release edit v0.15.0 --draft=false --latest
```

## Failure handling

- `just verify` fails → stop, report the failing gate's output.
- `guard` job fails (tag/manifest drift, placeholder updater pubkey, fresh RustSec
  advisory) → fix on a new branch and follow the re-cut pattern; never re-point a pushed
  tag with a force-push.
- Tag already exists → re-cut pattern (delete draft + tag, re-tag); never overwrite
  silently.
- Tag push 403s (the SSH remote can resolve to a no-write account) → per-command token
  workaround, without touching the saved remote:
  `git -c url."https://x-access-token:$(gh auth token)@github.com/".insteadOf="git@github.com:" push origin vX.Y.Z`.
