---
paths:
  - ".github/**"
  - "CHANGELOG.md"
  - "Cargo.toml"
  - "crates/*/Cargo.toml"
  - "apps/desktop/**/Cargo.toml"
  - "deny.toml"
  - "justfile"
  - "apps/desktop/src-tauri/tauri.conf.json"
  - "apps/desktop/src-tauri/build.rs"
  - "apps/desktop/web-rs/build.rs"
---

# Release, updater & dependencies — what to know before the first edit

Detail: `docs/architecture/release-updater-demo.md`; CI in `docs/DEVELOPMENT.md` "CI". Pinned by `repo_invariants/release.rs` and `tests/dependency_policy.rs`.

- **Release = 3-OS matrix → one draft with one `latest.json`.** A human publishes, except a dependency-only patch cut by the `maintain` skill (§4). The three version manifests (`tauri.conf.json`, root `Cargo.toml`, `web-rs/Cargo.toml`) must agree with the tag.
- **CHANGELOG headers are `## [X.Y.Z] - YYYY-MM-DD`** (no `v`, ASCII hyphen, one space): two parsers read them, in `release.yml` and `web-rs/build.rs`. The build script deliberately does NOT `rerun-if-changed` on `CHANGELOG.md`, or every entry would recompile the frontend.
- **CHANGELOG entries are one `- ` line of at most 120 characters** under `### Added` / `Changed` / `Fixed` / `Removed` / `Security`: no wrapping, nesting or bold lede. Write what the user will notice, in the app's own words. Leave out function, crate, file and test names, version numbers, advisory IDs and the cause, which goes in the commit body and PR description. Merge related changes; a dependency refresh gets one `### Security` line only when it fixes an advisory.
- **Crypto/encoding deps:** no `rsa` (RUSTSEC-2023-0071; `cert.rs` uses `rcgen` on `aws_lc_rs`), `p12-keystore` held at 0.2.x, `sha2` held. Don't move one we declare onto a major nothing else in the tree is on, and re-derive that from the graph each time: `rand` and `base64` were released that way. `base64` stays `default-features = false` (its default turns on `simd-unsafe`). Reasons and drop conditions: `dependabot.yml`'s `ignore` blocks and the deep-dive.
- **A new dependency** goes in `[workspace.dependencies]` and is used as `"name".workspace = true`; check `Cargo.lock` for a duplicate major. `web-rs` has its own lockfile, which root `audit` / `deny` never read (`web-audit` / `web-deny` do). After any manifest edit run `just lock-sync`; pin an advisory fix with `just lock-pin <crate> <version>`. `just machete` fails on an unused one; a macro-only use goes in `[package.metadata.cargo-machete] ignored` with a comment.
- **CI gating:** docs-only changes skip the compile jobs, except files a test `include_str!`s (the exceptions arm in `ci.yml`'s change detector). Every required check must still report, and the secrets + hooks job is never gated. `Rust workspace (macos-latest)` is not required, but a tag waits for it and `verify-draft` fails without it. Every `just` recipe `ci.yml` runs is also in `verify-full`. Don't re-run an old PR run while a newer one is queued or running: it cancels the newer one.
- **Auto-update is interactive:** never a silent `download_and_install`. `update_policy` gates both commands before any network call, so MSI/.deb/.rpm installs are never offered the NSIS/AppImage payload. Only a transfer failure (`network_error`) is retryable. A team build with baked IDs ships as MSI/.deb or with the opt-out, because an update installs the public build.
- **The Linux release leg stays on `ubuntu-22.04`:** the build host sets the glibc floor. `*-updater` recipes need `TAURI_SIGNING_PRIVATE_KEY[_PASSWORD]`; `build-windows` is keyless.
