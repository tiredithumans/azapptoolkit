# Unmaintained crates: `chrono`, the zbus 5 trio, `paste` — design

Date: 2026-12-15. Status: approach approved; this short design awaits approval.

## Intent

The daily maintenance report lists five RustSec "unmaintained" notices under "Needs you". None is a
vulnerability and `just audit` / `web-audit` / `deny` / `web-deny` all pass. The aim is to clear that
line: each notice leaves the dependency graph, or is accepted with a written reason and a drop
condition that something actually checks. It must not be done with blanket ignores.

| Advisory | Crate | Tree | Pulled in by |
|---|---|---|---|
| RUSTSEC-2026-0543 | `chrono` 0.4.46 | root, lockfile only (not compiled) | `tauri-utils` 2.11.0 (optional deps) |
| RUSTSEC-2026-0370 / -0371 / -0372 | `zvariant`, `zbus_names`, `zvariant_derive` | root, Linux/FreeBSD only | `zbus` 5 ← `secret-service` 5 ← `zbus-secret-service-keyring-store` 1.0.1 ← `azapptoolkit-auth` |
| RUSTSEC-2024-0436 | `paste` 1.0.15 (proc-macro) | web-rs | Leptos 0.8 (`leptos`, `tachys`, `reactive_graph`, `reactive_stores`, `either_of`) |

## Goals, non-goals, anti-goals

- **Goal:** no unmaintained notice sits under "Needs you" without a dated reason to be there.
- **Non-goals:** forking Leptos; writing our own Secret Service keyring store.
- **Anti-goals:** Linux users losing their saved sign-in; a C library added to the Linux build; an
  ignore that stays after its crate is gone, with nothing to notice it.

## Constraints

- `deny.toml` and `.cargo/audit.toml` must ignore the same advisory set
  (`dependency_policy.rs::the_two_advisory_ignore_lists_stay_in_sync`). `web-audit` reads the root
  `.cargo/audit.toml`, and `web-deny` reads the root `deny.toml`.
- `deny.toml` has `unmaintained = "workspace"`, so cargo-deny never reports a transitive
  unmaintained crate. An ignore for one prints `advisory-not-detected` (the glib entry does already).
- The maintenance run never adds an ignore or edits a `Cargo.toml` requirement unattended. A major
  version reaches the repo as a Dependabot PR after a 7-day cooldown.
- The Secret Service store is the only Linux refresh-token store (`docs/DEVELOPMENT.md:509`).

## Approaches (for the zbus trio; the other two have one sensible way)

- **A. Wait for upstream — picked.** [open-source-cooperative/zbus-secret-service-keyring-store#46](https://github.com/open-source-cooperative/zbus-secret-service-keyring-store/pull/46)
  moves the store to `secret-service` 6 / `zbus` 6 and is ready apart from review. Nothing is
  exposed while it waits, and the fix lands as one version bump.
- **B. Switch to `dbus-secret-service-keyring-store` 1.1.0 now.** Removes zbus today, but adds libdbus
  (C) to the Linux build. It might force a re-sign-in (we haven't checked whether the stores share
  saved entries). We would likely switch back once A ships.
- **C. Our own store on `secret-service` 6.** Leaves a security-critical adapter for this repo to
  maintain. Rejected.

## Design

1. **`chrono` — no work.** `tauri-utils` 2.11.1 drops it, along with 15 other lockfile-only crates.
   The maintenance refresh can take it from 2026-12-19. Done when the root `Cargo.lock` has no
   `name = "chrono"`.
2. **zbus trio — wait (A).**
   - Release as a semver-compatible 1.x: the maintenance refresh takes it.
   - Release as 2.0: Dependabot opens the PR. Land it with `just verify-full` plus a check on a Linux
     desktop that a sign-in saved before the bump still loads after it.
   - Done when `cargo tree -i zvariant` (root, `--target all`) finds nothing.
   - Until then the maintenance report lists the three under "Held and why", with the upstream PR
     link, not under "Needs you".
   - If the store hasn't shipped on zbus 6 by **2027-01-29**, they return to "Needs you" as "revisit
     B".
3. **`paste` — accept.**
   - Add one `RUSTSEC-2024-0436` ignore to both `.cargo/audit.toml` and `deny.toml`, laid out like
     the glib entry.
   - Rationale: a build-time proc-macro, so nothing of it ships in the WASM bundle. Leptos declined to
     replace it ([leptos-rs/leptos#3685](https://github.com/leptos-rs/leptos/issues/3685), not
     planned), and the 0.9 release candidates still depend on it.
   - Drop condition: `cargo tree -i paste` in `apps/desktop/web-rs` finds nothing.
4. **Stale-ignore check (my call).** Each maintenance run confirms every ignored advisory's crate is
   still in one of the two lockfiles. A crate that has gone is reported as "remove the ignore" under
   "Needs you". This also covers the existing glib entry, which has the same blind spot.

Items 2 and 4 change `.claude/skills/maintain/SKILL.md` (§1 and §5). Item 3 changes the two config
files. No CHANGELOG line: nothing here is user-visible.

## Left to the builder

- Wording of the ignore rationale comments.
- Where the waiting-upstream entry and its 2027-01-29 date live inside the maintain skill. It should
  be a short, dated list the run reads, not prose.
