# Development

This document covers building azapptoolkit from source, running tests,
packaging a release MSI, and managing the updater signing keys.

For end-user installation and tenant configuration, see the
[project README](../README.md).

## Repository layout

The annotated tree lives in [AGENTS.md → Repo map](../AGENTS.md#repo-map) (one source, kept
current by the staleness hook). In one line: `crates/` holds the eight shared libraries,
`apps/desktop/src-tauri/` the Tauri backend, `apps/desktop/web-rs/` the Leptos/WASM frontend
(excluded from the root workspace), and the `justfile` every build/dev/verify command.

## Prerequisites

The Rust-side tooling reduces to **two manual steps** — `just setup` provisions everything else:

1. **Rust**, via [rustup](https://rustup.rs). `rust-toolchain.toml` pins the channel (1.100), the
   `rustfmt` + `clippy` components, **and** the `wasm32-unknown-unknown` target, so rustup installs all
   of them automatically the first time you build in the repo — no `rustup target add` by hand.
2. **`just`**, the cross-platform task runner: `cargo install just` (or `brew install just` /
   `winget install Casey.Just`). This is the one bootstrap command; with `just` on your PATH,
   `just setup` installs Trunk (the WASM bundler) and the Tauri CLI if missing and runs a smoke build.

System dependencies that no `cargo`/`rustup` command can install — `just setup` detects and warns about
these, but you provide them via your OS package manager:

- A C toolchain: MSVC on Windows, Xcode CLT on macOS, gcc/clang on Linux (`just setup` checks
  `cc`/`gcc`/`clang`, `xcode-select -p`, or the MSVC build tools via `vswhere`)
- On Linux: `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`;
  and, to sign in under `just dev`, a running Secret Service provider (e.g. `gnome-keyring`) in the
  desktop session — the refresh token has no other store on Linux
- On Windows, for MSI packaging: WiX Toolset 3.11+ (the NSIS target needs no manual prereq — Tauri
  downloads its toolchain on first build)

`just test` also runs the release checks on macOS and Linux. They need `jq` and OpenSSL 3, which
`just setup` does not look for; on macOS, `brew install openssl`, because the one that comes with
the system cannot check an updater signature.

## Quick setup

With `just` installed, the `setup` recipe installs the Tauri CLI and trunk if missing, adds the wasm
target + rustfmt/clippy, checks OS build deps, and runs `just check` + `just web-build` as a smoke test. It is
idempotent (safe to rerun after pulling) and picks the right `[unix]`/`[windows]` variant automatically:

```bash
just setup
```

Run `just` (or `just --list`) at any time to see every available recipe.

## Running locally

```bash
# Point the app at the single-tenant Entra ID public client you control
export AZAPPTOOLKIT_CLIENT_ID=<your-client-guid>
export AZAPPTOOLKIT_TENANT_ID=<your-tenant-guid>

# Launch in dev mode. `just dev` runs `cargo tauri dev`, whose
# beforeDevCommand (`just web-serve`) builds and serves the Leptos
# frontend, then launches the Tauri shell against it.
just dev
```

See the README for the Entra app-registration requirements. Both
`AZAPPTOOLKIT_CLIENT_ID` and `AZAPPTOOLKIT_TENANT_ID` are required — without the
tenant id, sign-in is rejected.

### Baking the client/tenant IDs into a build

For team distribution it is usually easier to bake the GUIDs into the
binary so recipients don't have to set environment variables. Copy
`.env.example` at the repo root to `.env`, fill in the two values, and
build as normal:

```bash
cp .env.example .env       # then edit .env with your client/tenant GUIDs
just build-windows         # (or `just build-macos` / `just build-linux` on those hosts)
```

The desktop crate's `build.rs` reads `.env` at the workspace root and
emits the values via `cargo:rustc-env=AZAPPTOOLKIT_BUILD_*`. At runtime
`state.rs` resolves each ID as a non-empty `AZAPPTOOLKIT_*` env var, then
the value saved in the user's `settings.json` (written by the first-run
**Configure your tenant** screen and by Settings → Tenant connection; it
lives in `%APPDATA%\azapptoolkit\` on Windows,
`~/Library/Application Support/azapptoolkit/` on macOS and
`~/.local/share/azapptoolkit/` on Linux),
then the baked-in value, then the placeholder. So a packaged build "just
works", developers can still override locally with `export`, and a stale
in-app save beats a freshly baked `.env`: clear its `client_id` /
`tenant_id` or re-save in the Tenant connection tab. The startup log line
`resolved auth config` records which tier won for each ID, and Settings →
Tenant connection names an active env or baked source. `build.rs` prints a
`cargo:warning` when a `.env` ID is empty or not a GUID, or when
`AZAPPTOOLKIT_CLOUD` names a cloud `CloudEnvironment::parse` does not know.
`.env` is git-ignored; check in only `.env.example`.

**A baked build must not take in-app updates.** The updater installs the
public release from `latest.json`, which has no IDs or cloud baked in, so an
updated team build drops to the first-run config screen (and the commercial
cloud). Ship the MSI (Windows) or `.deb` (Linux) — `update_policy` never
offers those an update — or have the team set `"auto_update": false` in
`settings.json` (the route for the macOS `.app`, which doesn't inherit shell
environment variables when opened from Finder or the Dock) or, on Windows and
Linux, `AZAPPTOOLKIT_AUTO_UPDATE=0`.

A sovereign-cloud team build can bake the cloud the same way: uncomment
`AZAPPTOOLKIT_CLOUD=usgov` (or `usgovdod` / `china`) in `.env`, and
`build.rs` emits it as `AZAPPTOOLKIT_BUILD_CLOUD`. At runtime the cloud
resolves as env var → baked-in value → commercial
(`CloudEnvironment::from_env_or`); an unrecognized value logs a warning
and falls through to the next layer, and `get_auth_config` reports it
(`cloud_warning`, from `CloudEnvironment::select_with_warning`) so the
sign-in card names the ignored value and the valid ones beside the cloud it
will use.

## Bulk create from a file

**Bulk Actions → Create apps → Load from file…** reads a `.csv` or `.json` file (5 MiB
max) and fills the page's textarea with the parsed apps. Nothing is created until you
click **Validate** / **Create apps**, so you can review or edit every row first.

CSV: a header row, then one app per row. Columns match case-insensitively and may come
in any order; an unknown or repeated column is an error (a misspelt `Owner` would
otherwise drop every owner silently). A UTF-8 BOM and CRLF line endings are fine;
quote a cell that contains a comma, quote or line break (`""` escapes a quote).

| Column | Required | Value |
|---|---|---|
| `DisplayName` | yes | The app's display name. |
| `SignInAudience` | no | `AzureADMyOrg`, `AzureADMultipleOrgs`, `AzureADandPersonalMicrosoftAccount` or `PersonalMicrosoftAccount`. |
| `Description` | no | Free text. |
| `Owners` | no | User principal names, `;`-separated. |
| `Permissions` | no | `Kind:Resource/Value` entries, `;`-separated. `Kind` is `Application` (or `Role`) or `Delegated` (or `Scope`); `Resource` is the API's appId or its name in the permission picker (e.g. `Microsoft Graph`); `Value` is the permission (e.g. `User.Read.All`). |

```csv
DisplayName,SignInAudience,Owners,Permissions
Payroll Sync,AzureADMyOrg,alice@contoso.com;bob@contoso.com,Application:Microsoft Graph/User.Read.All;Delegated:Microsoft Graph/openid
```

JSON: the same array the textarea takes, with the optional `ownerUpns` and
`permissions` (`{"resource", "value", "kind": "application" | "delegated"}`) keys.

Each owner and permission is resolved against the tenant **before** its app is created,
and that check runs in **Validate** as well, so a dry run proves the names exist. A row
that names an unknown user, resource or permission is rejected whole, so nothing is
created for it. Permissions are **declared** in the new app's `requiredResourceAccess`,
not consented: grant consent afterwards by selecting the apps in App Registrations and
using **Grant admin consent**. An owner that could not be added is listed on its row.

## Testing

Run every CI gate, in CI order, with one command:

```bash
just verify        # the core gates + the browser GUI tests when Chrome + chromedriver are present
just verify-ui     # same, browser tests mandatory
just verify-full   # full CI parity: adds the dependency audit/deny/machete gates (audit/deny need network) + the shard-size ceiling (loud-skipped on Windows; CI runs it on Linux)
```

`just --list` names every individual gate (`fmt-check`, `clippy`, `test`, `web-fmt-check`,
`web-clippy`, `web-test`, `web-build`, `web-itest`, …) — the justfile is the single source for
what each one runs. For the inner loop while iterating:

```bash
just check                        # type-check both trees (incl. the GUI test harness), no build, no tests
just test-crate azapptoolkit-core # one crate's tests (append `-- <filter>` to narrow)
```

Every new scoring rule added to `azapptoolkit-core::audit` must come with
a matching table-driven test that cites the PowerShell source
`file:line` it was ported from — this is how rule-for-rule parity with
the legacy module is maintained.

### Bumping the Rust toolchain

`rust-toolchain.toml` pins the exact toolchain, so a lint the compiler is phasing out stays a
warning until someone bumps it — and then fails in a transitive crate, not in our code. Bump
deliberately:

1. Run `just future-incompat` and resolve, or plan for, every crate it lists. Known today:
   nothing in either tree. The fallback when a bump must land before an upstream fix is a
   `[patch.crates-io]` to a fixed fork, which also needs a `deny.toml` `allow-git` entry.
2. Advance `rust-toolchain.toml`, the `rust-version` in `/Cargo.toml` and
   `apps/desktop/web-rs/Cargo.toml` (when the MSRV moves), and every `dtolnay/rust-toolchain`
   SHA pin across `.github/workflows/` together (precedent: the 0.30.2 "Changed" entry).
3. Run `just verify-full`.

## Packaging installers

The release workflow builds packages for all three platforms — Windows
(MSI + NSIS), macOS (`.dmg` + `.app` updater payload), and Linux
(`.AppImage` + `.deb`) — each on its native GitHub-hosted runner. Locally
you can build for your own host with the keyless recipes (`just build-windows`,
`just build-macos`, `just build-linux`); the `-updater` variants need the signing key.

Each `-updater` recipe is a **compile → bundle pair**, not one command:
`cargo tauri build --no-bundle` (frontend + Rust, no signing) followed by
`cargo tauri bundle --config updater-build.json` (bundling + updater
signatures). The release workflow runs the two steps separately and scopes
`TAURI_SIGNING_PRIVATE_KEY[_PASSWORD]` to the **bundle step only**, so the
minisign key is not in the environment of the ~600-crate dependency compile
(every `build.rs` and proc-macro) which never reads it. Running just the
`bundle-*` recipe on its own expects the binary to already be built —
`cargo tauri bundle` does not compile Rust, so chain it or compile first.

### Windows

The build produces both an MSI and an NSIS installer in one pass.
WebView2 is provisioned via Tauri's `downloadBootstrapper` mode: it ships
with current Windows 10/11, so the installer uses what's already there; on
an older box that lacks it, the installer downloads it from Microsoft
during setup. (The heavier `offlineInstaller` mode — which embeds the full
~127 MB runtime — was dropped because its WiX/MSI custom action fails with
error 1722 "a program run as part of the setup did not finish as expected"
on machines that already have WebView2.)

```bash
# `just build-windows` runs `cargo tauri build --target x86_64-pc-windows-msvc`.
# Its beforeBuildCommand (`just web-build-release`) builds the Leptos frontend
# automatically before bundling.
just build-windows
```

Outputs:

| Path | Purpose |
|---|---|
| `target/x86_64-pc-windows-msvc/release/bundle/msi/azapptoolkit_<version>_x64_en-US.msi` | Classic per-machine installer (admin). Best for enterprise deployment / Group Policy. |
| `target/x86_64-pc-windows-msvc/release/bundle/nsis/azapptoolkit_<version>_x64-setup.exe` | Lightweight NSIS installer. Supports per-user install without admin — best for handing to a tester. |
| `target/x86_64-pc-windows-msvc/release/azapptoolkit.exe` | Raw binary. Needs the WebView2 runtime on the target machine; use only if you're bundling the app in a larger distribution container. |

`just build-windows` does **not** produce updater artifacts. The
release workflow uses `just build-windows-updater`, which chains
`compile-windows` (`cargo tauri build --no-bundle --target
x86_64-pc-windows-msvc -- --locked`) with `bundle-windows`
(`cargo tauri bundle --target x86_64-pc-windows-msvc --config
updater-build.json`); with the signing key in the bundle step's
environment, that pair writes `-setup.exe.sig` next to the NSIS
installer. (The override lives in
`apps/desktop/src-tauri/updater-build.json` rather than inline
`--config '{...}'`: PowerShell, the Windows recipe shell, strips the
JSON's inner double quotes when handing args to `cargo.exe`, so inline
JSON parses as invalid — a file path has no quoting to mangle.) Neither
`cargo tauri build` nor `cargo tauri bundle` emits
`latest.json` — the workflow assembles it (see [CI](#ci) below). The
auto-update target is the **NSIS `-setup.exe`** (per-user, no admin);
the MSI is published for manual/enterprise download only.

### macOS

`just build-macos-updater` chains `compile-macos` (`cargo tauri build
--no-bundle --target aarch64-apple-darwin -- --locked`) with
`bundle-macos` (`cargo tauri bundle --target aarch64-apple-darwin
--config updater-build.json --bundles app,dmg`), writing a `.dmg`
(under `bundle/dmg/`) plus the `.app.tar.gz` updater
payload + `.sig` (under `bundle/macos/`). **Apple Silicon only** — a
universal binary is deliberately not built (it's the historically-flaky
bundling step on this stack; an Intel `macos-13` matrix leg can be added
later). The builds are **unsigned / not notarized**, so first launch hits
Gatekeeper — see the README's [Install → macOS](../README.md#install) note
for the one-time `xattr` / right-click-Open workaround. (Apple notarization
can be layered on later by adding the Developer-ID secrets + `APPLE_*` env
to the macOS leg, exactly as Authenticode is optional on Windows.) Unsigned
also means macOS asks for keychain access again after **every** update: the
refresh token's legacy-keychain ACL trusts the binary that wrote it, and an
unsigned binary has no stable designated requirement, so the updated `.app`
is a stranger to it. Developer-ID **signing** (a stable `identifier + team`
designated requirement) is what fixes that prompt — notarization alone does
not.

### Linux

`just build-linux-updater` chains `compile-linux` (`cargo tauri build
--no-bundle --target x86_64-unknown-linux-gnu -- --locked`) with
`bundle-linux` (`cargo tauri bundle --target x86_64-unknown-linux-gnu
--config updater-build.json --bundles appimage,deb`), writing a
`.AppImage` (+ `.sig`, the updater payload) and
a `.deb`. The build host needs the GTK/WebKit dev libraries + `patchelf`
(`libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
libssl-dev patchelf`); the release runner installs them. `rpm` is omitted
for now (add it to the recipe's `--bundles` when needed).

The release leg builds on **`ubuntu-22.04` on purpose**: glibc symbol
versions bind to the build host's libc, so the runner image *is* the oldest
distro the AppImage/.deb can start on (glibc 2.35 — Ubuntu 22.04 / Debian 12).
A floating `ubuntu-latest` silently raised that floor to 2.38. A post-build
`objdump -T` step fails the release if the shipped `desktop` binary needs a
GLIBC symbol version above 2.35, and `repo_invariants/release.rs` pins the
runner, the guard and the README's stated floor together. GitHub retires
`ubuntu-22.04` runners around Ubuntu 22.04's April 2027 EOL — before then,
move the leg into a container (e.g. `debian:bookworm`, glibc 2.36) and update
`GLIBC_FLOOR`, the README and the release-body rows together.

### Which installer to ship

For most "just run it" cases, use the **NSIS `-setup.exe`** — the
tester double-clicks it, it installs per-user with no prompt and no admin
rights (Tauri's default `currentUser` NSIS mode — keep it: it is what the
README and release body promise, and it keeps the passive update UAC-free;
`repo_invariants/release.rs` pins it), and the app is on their Start menu
within seconds. WebView2 is already
present on current Windows 10/11, so there's no prompt; setup only reaches
the internet to fetch WebView2 on an older machine that lacks it.

The **MSI** is the right choice when IT wants to roll the app out via
SCCM/Intune/Group Policy or needs the classic Windows Installer
properties for inventory.

### Building without a Windows machine

You don't need a local Windows box to produce installers. Tag a release
(`git tag v0.x.y && git push --tags`) and `.github/workflows/release.yml`
builds both the NSIS and MSI installers on a GitHub-hosted Windows runner
and attaches them to the GitHub release — this is the flow the README's
Releases-page distribution relies on. With the updater signing secrets
configured (see below), the workflow also generates the signed
`-setup.exe.sig` and the `latest.json` manifest; Authenticode signing of
the installers is layered on when those secrets are present too.

### Generating icons

`apps/desktop/src-tauri/icons/icon.svg` is the source. Regenerate every
bundled format with:

```bash
just icon
```

This replaces the placeholder PNGs checked into the repo with proper
32/128/256 raster assets plus `icon.ico` (Windows) and `icon.icns`
(macOS).

### Authenticode signing (Windows)

The release workflow signs both installers with `signtool.exe` when
`WINDOWS_CERTIFICATE` (base64-encoded PFX) and
`WINDOWS_CERTIFICATE_PASSWORD` are configured as GitHub Actions
secrets. The step fails if either signature fails, and the decoded PFX is
deleted from the runner before the step ends. A self-signed test certificate is fine for internal
distribution; an EV cert is recommended for external distribution.

## Updater keys

The auto-updater is **enabled** in
`apps/desktop/src-tauri/tauri.conf.json` (`plugins.updater.active =
true`) with this project's committed `pubkey`. The matching **private**
key is held in GitHub Actions secrets (plus the offline backup below), so
an official tagged build produces signed artifacts the installed app
will accept.

> **The private key is the single trust root for the whole install
> base — treat key loss and key leak as incidents.** GitHub Actions
> secrets are *write-only*: they cannot be read back out. If the secret
> is lost (org migration, accidental deletion, account loss) the
> installed base is **permanently cut off from auto-update**, because a
> build that rotates to a new pubkey must itself be signed with the
> *old* key to be accepted.
>
> - **Escrow (do this at generation time):** keep an offline, encrypted
>   backup of the private key file and its password — e.g. in a password
>   manager entry or an age/GPG-encrypted copy on storage that is not
>   this repo and not only the CI secret store. Verify the backup
>   restores before deleting any local copy.
> - **If the key leaks:** until clients install a new-pubkey build, every
>   installed app trusts the leaked key plus the floating
>   `releases/latest/download/latest.json` endpoint — anyone with the
>   leaked key *and* release-write access to this repo could push a
>   malicious "update". Respond immediately: (1) audit/revoke release
>   write access and rotate any exposed repo credentials; (2) generate a
>   new key pair; (3) ship a forward-fix release — **signed with the old
>   key** so existing installs accept it — whose only change is the new
>   `pubkey` in `tauri.conf.json` and a version bump; (4) replace the CI
>   secrets with the new key; (5) watch the Releases page for assets you
>   didn't publish until the install base has moved.

To cut a signed release you only need the two updater secrets below set
on the repo; the public key is already in the config. The release
workflow fails fast (the "Guard updater pubkey" step) if `active` is
true while the pubkey is still a placeholder.

**Forking / rotating the key.** If you maintain a fork or need to
rotate, generate your own key pair, swap in the new public key, and
re-set the secrets:

1. Generate a Tauri updater signing key pair (safe to run on any OS,
   no Windows toolchain needed):

   ```bash
   cargo tauri signer generate -w ~/.tauri/azapptoolkit-updater.key
   ```

2. Paste the emitted base64 **public** key into `tauri.conf.json`
   under `plugins.updater.pubkey`. Commit the edit. (Leave `active:
   true`; set it to `false` only to ship a build with no auto-update.)
3. Push the **private** key (the file's contents) + its password into
   GitHub Actions as secrets — see table below.
4. Tag the release; the workflow in `.github/workflows/release.yml`
   produces signed artifacts and a **draft** release. The draft appears
   before the update tests end, so wait until the whole run is green.
   Review the generated notes (paste the matching `CHANGELOG.md` entry),
   run `just verify-draft vX.Y.Z`, then publish — nothing reaches the
   updater endpoint until you do.

Required secrets for `release.yml`, stored on the **`release` environment**
(Settings → Environments → `release`, deployment rule: tags matching `v*`),
not as repository secrets — so only a `v*` tag run can read them. The
workflow is read-only by default; only the `release` job holds
`contents: write` and the two permissions that sign the attestation, and no
checkout persists its token. `pages.yml` follows the same split:
its build job holds no Pages write or OIDC token; only `deploy` does
(pinned by `pages_workflow_grants_the_deploy_token_only_to_the_deploy_job`):

| Secret                                 | Purpose                                            |
|----------------------------------------|----------------------------------------------------|
| `TAURI_UPDATER_PRIVATE_KEY`            | Private key produced by `cargo tauri signer generate` |
| `TAURI_UPDATER_PRIVATE_KEY_PASSWORD`   | Password set during `signer generate`              |
| `WINDOWS_CERTIFICATE` (optional)       | Base64-encoded `.pfx` for Authenticode signing     |
| `WINDOWS_CERTIFICATE_PASSWORD` (opt.)  | Password for the above PFX                         |

The release workflow passes the private key through
`TAURI_SIGNING_PRIVATE_KEY` / `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`
environment variables **on the bundle step only** (the compile step runs
without them; see "Packaging installers"). With those set, the macOS and
Linux legs' `bundle-macos`/`bundle-linux` steps and, on Windows,
`bundle-windows` sign the updater payloads; the workflow then (re)signs
the final binary — Authenticode
signing changes the bytes — and assembles the `latest.json` the installed
app pulls from the `endpoints` URL in `tauri.conf.json` (only when
`active: true`).

## Pulling a bad release

The updater only moves **forward** (it installs versions greater than the installed one), and the
endpoint is the floating `releases/latest/download/latest.json`, so a bad build is remediated by
shipping a *higher-versioned* fix — not by deleting the release:

1. **Stop the bleeding**: delete the bad GitHub release *and its tag*. `releases/latest` falls
   back to the previous release's `latest.json`; users who already installed the bad build stay on
   it (their version exceeds what `latest` now advertises), but nobody else picks it up.
2. **Forward-fix immediately**: branch from the last good commit (or revert the bad change on
   `main`), bump the version in `tauri.conf.json` + the workspace `Cargo.toml`, and tag — the
   normal release flow ships the fix, and every user (including those on the bad build) updates on
   next launch.
3. **Manual downgrade path** (users who can't wait): the MSI/NSIS installers from any previous
   release install over a newer build only if Windows allows the downgrade — document the specific
   release to grab in the incident notes. Users with auto-update disabled
   (`AZAPPTOOLKIT_AUTO_UPDATE=0` or `"auto_update": false` in settings.json), and MSI/.deb
   installs, are unaffected throughout.

Never re-tag or re-upload different bytes under an existing version: the updater signature and
Authenticode timestamps make the history auditable — keep it that way.

## CI

`.github/workflows/ci.yml` runs on every push and pull request. Each job installs `just` and calls the
same recipes you run locally, so CI and local builds can't drift:

- Rust workspace (`just fmt-check`, `just clippy`, `just doc`, `just test`) on Linux, Windows, and macOS
- Frontend, on Linux, as three parallel jobs: lint + build (`just web-fmt-check`, `just web-clippy`,
  `just web-build`, `just web-doc`), unit tests (`just web-test`), and the browser GUI tests
  (`just web-itest`) + the shard ceiling (`just web-itest-size`). The required check
  `Frontend (Leptos/WASM)` is a fourth job that passes only when those three did
- actionlint over the workflow files; shellcheck over `.claude/hooks/` and `scripts/` plus a
  whole-history secrets scan (never gated on the change detector)
- Dependency policy: `just audit` + `just web-audit` (RustSec advisories — root workspace **and**
  the frontend's own lockfile), `just deny` + `just web-deny` (license/source/bans for both trees)
  and `just machete` (declared-but-unused dependencies, both trees). A daily run on `main` repeats
  this group, so a new advisory shows up there before it turns an unrelated PR red
- CodeQL (`codeql.yml`) is separate and not required: it scans `main` once a week, or by hand from the
  Actions tab

Every one of these is required to merge except `Rust workspace (macos-latest)`. GitHub regularly has
no macOS machine and cancels that job after 15 minutes, which blocked #488 for over an hour. It still
runs on every PR and push, `retry-macos.yml` asks again for a machine (up to five times, and only for
that error), and a release is tagged only once it has passed on `main` (`.claude/skills/release` §5).
A macOS-only break can therefore reach `main`; `just verify` on a Mac is what catches it earlier.

On a push to `main` whose PR passed on the identical tree, only the macOS leg and the secrets scan run
again. `scripts/pr-proved-push.sh` decides, and anything it cannot prove gets the full run, as does a
change to a manifest, a lockfile, the toolchain or `ci.yml`: `main`'s runs fill the caches every PR
restores. To refill them by hand, start the CI workflow on `main` from the Actions tab.

How the runs are gated (each rule pinned by the named test in `repo_invariants/release.rs`):

- **Docs-only changes skip the compile jobs** (`*.md`, `docs/`, `.claude/`), and every required check
  still reports. A file that a test reads with `include_str!` counts as code, because a change to it
  can break `just test`: those are the exceptions arm of the change detector in `ci.yml`
  (`docs_only_ci_detector_runs_the_tests_that_pin_docs`).
- **Only a PR's runs share a concurrency group** (`a_newer_run_cancels_only_a_pull_requests_run`).
  Re-running an old run cancels a newer one that is still going, so re-run one only when nothing newer
  on that PR is queued or running. On `main` no run cancels another.
- **The required frontend check needs every `web-*` job** (`the_frontend_check_covers_every_frontend_job`).
- **`just verify-full` runs every recipe `ci.yml` runs** (`verify_full_runs_every_gate_ci_runs`).

`just machete` fails on a dependency that is declared but not used. One that only a macro names goes in
`[package.metadata.cargo-machete] ignored`, with a comment naming the macro.

`.github/workflows/release.yml` runs on `v*` tags: a `guard` job (tag ⇔ manifests, updater pubkey,
RustSec) → a 3-OS build matrix (Windows NSIS + MSI, macOS Apple Silicon `.dmg` + `.app.tar.gz`,
Linux AppImage + `.deb`, each with signed updater artifacts) → one **draft** release with a single
aggregated `latest.json`, a `SHA256SUMS` over every other file, and an attestation for each file.
`retry-macos.yml` asks again for a Mac here too, while the tag is still on that commit and no newer
release run exists.
`just verify-draft vX.Y.Z` checks it. Publishing is the deliberate human step, except for a
dependency-only patch that the maintenance run cut (`.claude/skills/maintain` §4). Details:
[docs/architecture/release-updater-demo.md](architecture/release-updater-demo.md).

### Dependabot auto-merge

One `cargo` entry in `.github/dependabot.yml` covers both Cargo trees (`directories`), so a bump of
a crate both lockfiles resolve arrives as one PR that updates both. Two entries split it into two
PRs, and each failed CI's `--locked` build on the other lockfile. By hand, the same rule holds: after
editing any `Cargo.toml`, run `just lock-sync`; to pin a crate for an advisory, run
`just lock-pin <crate> <version>`. Either updates every lockfile the change reaches.

`main` requires a PR to be up to date before it merges, and GitHub's auto-merge never updates a
branch, so two workflows keep auto-merge moving:

- `dependabot-auto-merge.yml` turns on auto-merge (merge commit) for Dependabot's compatible
  updates, the `cargo-minor-patch` and `actions` groups. Breaking bumps, a 0.x minor included, wait
  until they are 30 days old and someone has read them (`.claude/skills/maintain` §3). So does a PR
  whose lockfile holds a version less than a week old, which Dependabot's cooldown does not prevent.
  It skips a draft, which is what the maintenance run turns a PR into when its read stops it.
- `update-behind-prs.yml` runs after every push to `main` (or by hand from the Actions tab) and
  updates each open auto-merge PR that has fallen behind, which re-runs its CI.

Both use `AUTOMERGE_TOKEN`, a fine-grained personal access token, because pushes and merges made
with the built-in `GITHUB_TOKEN` start no workflows. To create it:

1. GitHub → Settings → Developer settings → Fine-grained tokens → Generate new token. Resource
   owner `tiredithumans`, **Only select repositories** → `azapptoolkit`. Repository permissions:
   **Contents**, **Pull requests** and **Workflows**, each Read and write. Give it 90 days: the
   maintenance run asks for a new one two weeks before, counting from the day the secret was saved.
2. Repo → Settings → Secrets and variables → **Actions** → New repository secret named
   `AUTOMERGE_TOKEN` with the token.
3. Repo → Settings → Secrets and variables → **Dependabot** → the same name and token
   (Dependabot-triggered runs read only Dependabot secrets).

A missing token fails the two workflows with an error naming the secret, and an expired one fails
them with `Bad credentials`. Neither is a required check, so nothing else is blocked; the weekday
maintenance run reports the failure and lands the waiting PRs itself.

## Token & secret security model

Invariants every change must preserve (the audit/review baseline for auth-adjacent code):

- **No secret values to disk, ever.** Access tokens live in memory only and are zeroized on drop
  (`Zeroize` on `AccessToken` in `azapptoolkit-auth/src/token_cache.rs`); their `Debug` impl prints
  `<redacted>`. Refresh tokens go to the OS keyring — chunked across numbered entries because
  Windows Credential Manager caps a blob at 2560 UTF-16 bytes (don't collapse the chunking).
  On Linux the only store is the Secret Service via zbus (`zbus_secret_service_keyring_store`); a
  missing provider surfaces as `keyring_unavailable` (`AuthError::KeyringUnavailable`, memoised for
  the process), distinct from `keyring` (a store that exists but refused, e.g. locked); `sign_in`
  checks for it before opening the browser. There is no in-memory fallback for the refresh token.
  Exactly what is wiped from the heap: `AccessToken` on drop; the refresh token on load (each
  keyring chunk and the combined buffer) and on save (each chunk string); the `/token` response
  body buffer and the parsed access/refresh/id tokens (`TokenResponse`'s token fields are
  `Zeroizing`); and the PKCE verifier (moved into `Zeroizing`, never copied). Not wiped, and outside
  our control: transport buffers inside hyper/rustls, serde_json's scratch space for escaped strings
  (tokens carry none), and oauth2's random verifier pre-image.
- **Build-time baking is for non-secrets only.** `src-tauri/build.rs` bakes `AZAPPTOOLKIT_CLIENT_ID`
  / `_TENANT_ID` (public-client identifiers) and `_CLOUD` (a cloud name, not a secret). Never route
  a credential through `build.rs` or `.env`.
- **Errors are sanitized before they're shown or logged.** AAD errors are redacted to the AADSTS
  code (`azapptoolkit_auth::service::wire::redacted_aad_error`); every client's error bodies —
  Graph (including `$batch` sub-responses), ARM, Key Vault and Exchange — are control-char-stripped
  and capped at 800 characters by the one helper, `azapptoolkit_core::http_error::sanitize_error_body`
  — log the `ui_code`/status/request id, never a raw body that could carry token material. The
  shared retry loop logs the status and reason, and a network failure's cause chain (it has no body).
- **Response bodies are read under a size cap.** The workspace `reqwest` inflates gzip, and drops
  `Content-Length` when it does, so no client calls `.bytes()`/`.text()`/`.json()` on a response:
  each transport reads through a `resp.chunk()` loop over `azapptoolkit_core::http_body::BodyCap`,
  the running total of decoded bytes. A success body past 64 MiB (`MAX_SUCCESS_BODY_BYTES`, about twice
  the estimated worst-case `/applications` page — unmeasured, so confirm against real tenants
  before tightening) is the client's `Protocol` error, never retried; an error body is cut at
  64 KiB; the `/token` reader runs its own 64 KiB loop into a `Zeroizing` buffer, and the SSO
  metadata probe reads through `BodyCap` at 1 MiB. Pinned by
  `repo_invariants/trust.rs::no_client_reads_an_unbounded_body`.
- **Owner-only on disk.** `settings.json`, exports, backups, restore reports and `.pfx` files go
  through `azapptoolkit_core::private_file::write_owner_only` (0600 on unix; written to an
  unpredictably named temp created exclusively — never following a planted symlink — then renamed
  into place). The config and log directories are created, and existing ones tightened, to 0700 on
  unix by `private_file::create_owner_only_dir`: the log files themselves are written at the umask,
  and they carry tenant ids, app names and Graph error bodies. Windows relies on the per-user
  profile ACL.
- **Tokens stay scoped to their resource.** Write scopes are consented incrementally; optional
  admin scopes ride `ScopedTokenAdapter`, never the sign-in scope set. A missing consent surfaces
  as `consent_required` — it must not purge the refresh token (see AGENTS.md).

## Contributing

1. Run `just setup` once on a fresh clone (install `just` first — see Prerequisites).
2. `just fmt` before submitting.
3. `just verify` must pass — it runs the CI gates, in CI order.
4. Synchronous locks are `parking_lot` (`Mutex`/`RwLock`: no poisoning, const `new` for statics);
   a lock held across `.await` is `tokio::sync`. `std::sync::Mutex`/`RwLock` are kept out of the
   root workspace by `apps/desktop/src-tauri/tests/dependency_policy.rs`.

Changes that port behavior from the legacy PowerShell module should
reference the source file and line range in the commit message or PR
description.
