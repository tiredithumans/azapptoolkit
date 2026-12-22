# Unmaintained crates Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Clear the five RustSec "unmaintained" notices from the maintenance report's "Needs you":
accept `paste`, and track `chrono` and the zbus trio as dated waits.

**Architecture:** One advisory ignore (in both ignore lists) for `paste`, plus a dated
"Waiting on upstream" table in the maintain skill that moves a known, upstream-blocked notice from
"Needs you" to "Held and why" until its checkpoint. Tasks 1–3 land now as one PR. Task 4 runs when
upstream ships.

**Tech Stack:** cargo-audit (`.cargo/audit.toml`), cargo-deny (`deny.toml`), `just`, the
`/maintain` skill (Markdown).

**Spec:** `docs/superpowers/specs/2026-12-15-unmaintained-crates-design.md`

## Global Constraints

- `deny.toml` and `.cargo/audit.toml` ignore the same advisory set (`dependency_policy.rs::the_two_advisory_ignore_lists_stay_in_sync`).
- No square brackets in any comment inside an `ignore = [ ... ]` array; the test's parser stops at the first `]`.
- No `Cargo.toml` edit and no new dependency, except Task 4's version bump of `zbus-secret-service-keyring-store`.
- No CHANGELOG line: nothing here is user-visible.
- Conventional Commits; omit the scope (none of the nine fits).
- zbus checkpoint: **2027-01-29**. Fallback named at the checkpoint: switch the Linux store to `dbus-secret-service-keyring-store`.
- Work happens in the maintenance clone on `docs/unmaintained-crates-design`. Leave the tree clean
  (everything committed) before stopping, because the daily scheduled `/maintain` run needs a clean tree.

## Review Focus

1. The `paste` ignore covers both lockfiles. The root lock has no `paste` today; Task 1 checks that, so a later root crate that pulls it in isn't silently waved through.
2. After Task 1, `just deny` / `web-deny` print `advisory-not-detected` for RUSTSEC-2024-0436. That is expected (`unmaintained = "workspace"`), and the comment must say so, as the glib entry's does.
3. A store 2.0 that renames or drops `crypto-rust` would silently change session encryption. Task 4 checks the feature survives.
4. A store 2.0 that changes its Secret Service attributes would orphan every Linux user's saved sign-in. Task 4 compares the attributes before and after.
5. A checkpoint passing while upstream has merged but not released must still escalate. Task 2's rule keys on the advisory still being reported, not on the PR state.

---

### Task 1: Accept `paste` (RUSTSEC-2024-0436)

**Files:**
- Modify: `.cargo/audit.toml`, `deny.toml`, `justfile` (comment at ~line 501)
- Test: `apps/desktop/src-tauri/tests/dependency_policy.rs` (existing, unchanged)

**Interfaces:** Produces the ignored id `RUSTSEC-2024-0436` in both lists.

- [ ] **Step 1: Baseline.** Run `just web-audit`. Expected: lists `paste` 1.0.15 RUSTSEC-2024-0436 and `1 allowed warning found`. Run `grep -c '^name = "paste"$' Cargo.lock`. Expected: `0`.
- [ ] **Step 2: Add the entry to `.cargo/audit.toml`**, after the glib entry. The comment holds the spec's rationale: a build-time proc-macro, so nothing of it ships in the WASM bundle; web-rs only, under `leptos`/`tachys`/`reactive_graph`/`reactive_stores`/`either_of`; Leptos declined to replace it (leptos-rs/leptos#3685, closed as not planned); the 0.9 release candidates still depend on it. It states the drop condition: `cargo tree -i paste` finds nothing in `apps/desktop/web-rs` and the root lock has no `paste`. It also notes that `just deny` prints `advisory-not-detected` for this id, which is expected. Then the line `"RUSTSEC-2024-0436",`.
- [ ] **Step 3: Run the sync test and watch it fail.** `just test-crate desktop -- the_two_advisory_ignore_lists_stay_in_sync`. Expected: FAIL, `deny.toml and .cargo/audit.toml ignore different advisory sets`.
- [ ] **Step 4: Add the same id to `deny.toml`**, with a short comment pointing at `.cargo/audit.toml` for the full rationale (same shape as the glib entry).
- [ ] **Step 5: Run the sync test again.** Expected: PASS.
- [ ] **Step 6: Run the four scans.** Run `just audit web-audit deny web-deny`. Expected: all exit 0. `web-audit` no longer prints `paste` or `allowed warning`. `audit` still lists `chrono` and the zbus trio (4 allowed warnings). Both deny runs print `advisory-not-detected` for `RUSTSEC-2024-0436`.
- [ ] **Step 7: Fix the `justfile` comment.** Change "plus three reviewed RUSTSEC ignores" to wording without a count (the count is wrong today and would drift again).
- [ ] **Step 8: Commit.** `build: accept the unmaintained paste notice under Leptos`, with the rationale in the body.

### Task 2: Track upstream-blocked notices in `/maintain`

**Files:**
- Modify: `.claude/skills/maintain/SKILL.md` (§1 and §5)

**Interfaces:** Produces a "Waiting on upstream" table that Task 4 edits. Columns: Advisories · Crates ·
Waits on · Checkpoint · At the checkpoint.

- [ ] **Step 1: Add the table** under §1. It has two rows. The `chrono` row is my addition, so the next three runs don't list it under "Needs you" before the refresh can take it.

| Advisories | Crates | Waits on | Checkpoint | At the checkpoint |
|---|---|---|---|---|
| RUSTSEC-2026-0370, -0371, -0372 | `zvariant`, `zbus_names`, `zvariant_derive` | `zbus-secret-service-keyring-store` on zbus 6 (open-source-cooperative/zbus-secret-service-keyring-store#46) | 2027-01-29 | revisit: switch the Linux store to `dbus-secret-service-keyring-store` |
| RUSTSEC-2026-0543 | `chrono` | `tauri-utils` 2.11.1, taken by the lockfile refresh from 2026-12-19 | 2026-12-23 | the refresh did not remove `chrono`: find why |

- [ ] **Step 2: Amend §1's "No patched version" bullet.**
  - An advisory listed in the table, before its checkpoint, goes under "Held and why" with its "Waits on" text.
  - On or after the checkpoint, while it is still reported, it goes under "Needs you" with that row's "At the checkpoint" text.
  - Any other advisory without a fix stays under "Needs you" as today.
- [ ] **Step 3: Amend §5's "Needs you" item** "an advisory with no fix" to "an advisory with no fix that the table does not hold".
- [ ] **Step 4: Check it reads as one rule.** Read §1 and §5 together. A run on 2026-12-16 must put all four root advisories under "Held and why" and leave "Needs you" empty. A run on 2027-01-30, with zbus still at 5, must put the zbus row under "Needs you".
- [ ] **Step 5: Commit.** `chore: hold upstream-blocked unmaintained notices in the maintain report`.

### Task 3: Land

- [ ] **Step 1:** Run `just verify`. Expected: PASS (the browser GUI legs run if this box can run them; CI runs them regardless).
- [ ] **Step 2:** Use the `land` skill on `docs/unmaintained-crates-design`. The PR carries the spec, this plan and Tasks 1–2. Title: `build: accept paste and hold the upstream-blocked unmaintained notices`. Merge only on green required checks.
- [ ] **Step 3:** Rewrite the "Maintenance status" issue (#458) the way `/maintain` §5 would. "Needs you" becomes empty, and "Held and why" gains the two table rows.

### Task 4 (later): take the zbus 6 store when it ships

Trigger: a `zbus-secret-service-keyring-store` release that depends on `zbus` 6. `/maintain` §1 looks
for one on every run; until this task has landed, Dependabot ignores the crate.

- [ ] **Step 1: Compare the attributes.** Diff the attribute names the store writes (its `cred.rs`) between 1.0.1 and the new version. Expected: identical. If they differ, stop and bring it back as a design question.
- [ ] **Step 2: Bump the store (2.0 only).** In `crates/azapptoolkit-auth/Cargo.toml`, set `zbus-secret-service-keyring-store = { version = "<new major>", features = ["crypto-rust"] }`, then run `just lock-sync`. For a 1.x, run `just lock-pin zbus-secret-service-keyring-store <version>`.
- [ ] **Step 3: Check the dependency tree.**
  - `cargo tree --locked --target all -i zvariant`: finds nothing.
  - `cargo tree --locked --target all -i zbus`: only 6.x.
  - `cargo tree --locked --target all -e features -i secret-service`: shows feature `crypto-rust`.
- [ ] **Step 4: Run `just verify-full`.** Expected: PASS. Then re-derive the `sha2` paragraph in `docs/architecture/release-updater-demo.md` (~line 266) against `secret-service` 6's crypto line.
- [ ] **Step 5 (owner, if a Linux desktop is available):** sign in with the current release, install the new build, relaunch. Expected: no sign-in prompt.
- [ ] **Step 6:** Delete the zbus row and the paragraph under it from the maintain skill, and the crate's `ignore` entry from `.github/dependabot.yml`. Commit `deps: move the Linux keyring store to zbus 6`, then land it.

After the 2026-12-19 refresh merges, `grep -c '^name = "chrono"$' Cargo.lock` prints `0`. The next
human edit of the maintain skill deletes the `chrono` row.
