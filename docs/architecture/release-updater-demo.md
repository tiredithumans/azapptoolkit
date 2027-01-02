# Release pipeline, auto-update & the GitHub Pages demo

Deep-dive companion to the release/updater/demo gotchas in [AGENTS.md](../../AGENTS.md). Read this
before editing `release.yml`, `pages.yml`, `commands/updater.rs`, the `demo` feature, or the
crypto-dependency pins in `src-tauri/Cargo.toml`.

## Release: a 3-OS matrix → one aggregated `latest.json`

`release.yml` runs four stages:

1. **`guard`** — version/pubkey/audit checks, fails fast before any build minutes are spent.
2. **`build` matrix** — `windows-latest` runs `just build-windows-updater`; `macos-latest` runs
   `build-macos-updater` (native **aarch64** only); `ubuntu-22.04` runs `build-linux-updater`
   (needs the GTK/WebKit + `patchelf` apt deps). The Linux runner pin is **load-bearing**: glibc
   symbol versions bind to the build host's libc, so it sets the AppImage/.deb's glibc floor
   (2.35 — Ubuntu 22.04 / Debian 12); a post-build `objdump -T` step fails the release above
   `GLIBC_FLOOR`, and `repo_invariants/release.rs` pins the runner, the guard and the README
   floor together (move to a `debian:bookworm` container before GitHub retires the runner around
   April 2027, and `update-test`'s Linux leg with it). Each leg uploads its `bundle/` tree as an
   artifact.
3. **`update-test`** — starts the Windows and Linux builds with `--test-updater` (see "Can this build
   still update itself?" below). `release` does not wait for it, but a red leg makes the run red.
   The macOS leg of `build` tests its own app after the upload, because a second Mac took up to 41
   minutes to get. Only when that fails does **`update-test-macos`** ask for a fresh one.
4. **`release`** — downloads all three artifacts and assembles ONE `latest.json` with
   `windows-x86_64` (NSIS `-setup.exe`) + `darwin-aarch64` (`.app.tar.gz`) + `linux-x86_64`
   (`.AppImage`) updater entries from each platform's `.sig`. It then puts exactly the files to
   publish into one folder, `release-files/`; `SHA256SUMS`, the build-provenance attestation and
   the upload all take that folder, so none of them can miss a file. The result is one draft
   release.

`bundle.targets` in `tauri.conf.json` is `"all"`; the mac/Linux recipes pin formats via
`--bundles` (`app,dmg` / `appimage,deb`). macOS ships **unsigned** (the Gatekeeper bypass is
documented in the README) — Authenticode (Windows) and notarization (macOS) are both optional,
secret-gated, and never blocking. Adding a platform/arch = a matrix leg + a `latest.json`
platform key + a justfile recipe.

## Before a draft is published

Published releases are immutable here, so a bad draft has to be caught while it is one. Two scripts
do that. Neither publishes anything, and each prints a `FAIL` line for every reason to say no.

- **`just verify-draft vX.Y.Z`**: the release holds exactly what its tag built. It checks the build
  run, the macOS tests on the tag's commit, the set of files, every checksum and attestation, the
  links on the page and `latest.json`.
  Every updater signature has to verify with the public key of the **latest published release**,
  because that is the key installed copies have. The file names are written in the script, so a new
  platform needs a line there.
- **`just deps-only vX.Y.Z`**: since the latest published release nothing changed but versions and
  files that are no part of the app, such as docs and tests. In a manifest or a workflow everything
  except the versions has to be the same, workflow comments included. A new `tauri-cli`, `trunk` or
  `tauri-plugin-updater` also fails it: the first two write the installers, and nothing tests how a
  new updater installs.

`tests/release_checks.rs` runs both against small made-up releases.

## CHANGELOG header contract

Version headers are `## [X.Y.Z] - YYYY-MM-DD` — **no `v` prefix, ASCII hyphen**. The `release`
job's notes-extraction step (`release.yml`, the `^##\s+\[$version\]` match) pulls the lines
between this version's header and the next `## [` header to populate the updater manifest's
`notes`; a `[vX.Y.Z]` header silently matches nothing and the splash falls back to a generic
"see the release notes" line. Keep the format in lockstep with the existing CHANGELOG entries
and that regex.

**Two parsers now depend on that header**, and they must agree: `release.yml` (above) and
`web-rs/build.rs`, which slices the *running* version's section the same way and bakes it into
the wasm bundle for the in-app "What's new" (below). Their agreement is pinned by
`both_changelog_extractors_produce_the_same_notes` (`repo_invariants/release.rs`), which mounts
the real `build_support.rs` parser. `web-rs`'s
`the_running_versions_changelog_section_is_baked_in` test fails the build when the manifest
version has no finalized section — the same mistake that would otherwise ship blank in-app notes.

`web-rs/build.rs` deliberately has no `rerun-if-changed` on `CHANGELOG.md`: every `[Unreleased]` entry
would otherwise recompile the whole frontend crate three times per verify. A version bump re-runs it
on its own.

## Writing CHANGELOG entries

An entry tells the person running the app what they will notice. It is one line, nothing more:

- **One `- ` line per change, at most 120 characters.** No wrapped continuation lines, no nested
  bullets, no paragraphs, no bold lede.
- **Sections are `### Added`, `### Changed`, `### Fixed`, `### Removed` and `### Security` only.**
  Internal, test, refactor, CI and tooling work gets no entry.
- **Say what changed for the user, in the app's own words** (tab, button and list names): what
  they can now do, or what no longer goes wrong. Leave out function, crate, file and test names,
  version numbers, advisory IDs and the cause.
- **Merge related changes into one line.** A dependency refresh gets one `### Security` line
  when it fixes an advisory ("Security fixes in the connection library behind every Microsoft
  service call.") and no entry otherwise.
- **The cause and the fix go in the commit body and the PR description.**

`changelog_entries_are_one_line_each` (`repo_invariants/release.rs`) enforces the shape from
`[Unreleased]` down to its `CONCISE_SINCE` header (0.34.1). That release and every older one
predate the rule and stay as shipped.

## Auto-update is interactive, never silent

The front-end checks once on launch (`commands::updater::check_for_update`, swallowed silently
on failure and in dev). If an update waits, it toasts a notification whose action opens the
`UpdateSplash` (`web-rs/components/update_splash.rs`): changelog notes + an explicit
**Update & restart** button (`perform_update`: `download_and_install` → `app.restart()`, byte
progress on the `updater-progress` channel). A manual "Check for updates" item lives in the
account menu that drops from the top-bar tenant pill (`shell.rs`, alongside the version string).

The splash's changelog text is the updater manifest's `notes` (populated per the contract above),
so it only lights up for releases from **v0.8.0 onward** — v0.7.0's `latest.json` predates it.

**Do not reintroduce a silent background `download_and_install` in `lib.rs` setup** — it was
removed in favour of this flow and would race the prompt.

The webview holds no updater or dialog permission: `capabilities/default.json` grants only
`core:default`, so webview script cannot call `plugin:updater|download_and_install` — the
backend's `perform_update` (a Rust API, not capability-gated) is the only install path. The CSP's
`connect-src` is `'self'` only; the frontend makes no network calls. Both are pinned by
`repo_invariants/webview.rs`. The manifest's `notes` is **not** covered by the minisign signature
(which signs the bundle, not `latest.json`) — it is trusted via TLS only — so `ChangelogNotes`
builds elements, never raw HTML, and turns a link into an anchor only for an `https://` href.

### Who is offered an update

`commands::updater::update_policy(auto_update, bundle_type())` gates **both** commands before any
network call (`update_gate()` precedes `app.updater_builder()`; pinned by
`repo_invariants/release.rs::updater_commands_consult_the_update_gate_before_the_network`):

- `Msi` → the deployment tooling owns updates; `Deb | Rpm | Pacman` → the package manager. `latest.json`
  only carries the NSIS / AppImage keys, so the plugin would otherwise hand an MSI install a
  second, per-user NSIS copy and a `.deb` install an AppImage it rejects after the download.
- `Nsis | AppImage | App | Dmg` → updatable unless the opt-out is set (`"auto_update": false` in
  `settings.json` or `AZAPPTOOLKIT_AUTO_UPDATE=0`, resolved by `UserSettings::load` on each call).
- `None` (a dev build or raw binary — no baked bundle marker) stays **updatable**, never blocked.
- The match is exhaustive with no wildcard, so a new Tauri bundle type must be classified; the
  install format wins over the opt-out as the more specific explanation.

`check_for_update` returns the tri-state `UpdateCheck` (`UpToDate` / `Available { info }` /
`Disabled { reason }`); the shell records `Disabled` silently and relabels the account-menu item
with `UpdatesDisabled::menu_label()` (tooltip: `description()`, one definition shared with the
backend's `updates_disabled` error from `perform_update`). The updater plugin logs check failures
itself; the command layer logs only what it does not — building the updater and install failures.

A team build (IDs or cloud baked from `.env`) that takes an in-app update is replaced by the
**public** build, which bakes nothing, and drops to the first-run config screen: team builds ship
the MSI / `.deb` (never offered an update) or set the opt-out — README "Baked into a team build".

### Transfer budget and failure classes

The plugin sets no HTTP timeout, so both commands build the updater through
`app.updater_builder()` + `with_transfer_budget` (the shared `http_retry::CONNECT_TIMEOUT` and a
60 s **read** timeout, `UPDATE_READ_TIMEOUT` — not a total one, which would cut a slow but moving
download); the gate-ordering pin accepts either `.updater()` or `.updater_builder(` as the first
touch of the plugin. `update_error_class` maps the plugin's error: a signature that does not verify
or a signed-version mismatch → `update_unverified`; a transfer failure (`Reqwest`, `Network`,
`ReleaseNotFound`) → `network_error`, the one retryable class (`http_retry::is_retryable_code`);
everything else → `updater`. For a non-retryable error the splash disables **Update & restart**
(a retry would fail the same way), links the Releases page for a manual install and shows the log
folder (`components::support_paths`); a newer `info` clears the error.

### Can this build still update itself?

A build whose updater is broken strands every copy that installs it: a later fix only arrives by
hand. A bump of `reqwest`, `rustls`, `hyper` or `aws-lc` is enough to break it, because the updater
connects through them. So `release.yml` starts the NSIS install, the `.app` and the AppImage with the hidden
switch `--test-updater`. `commands::updater::test_updater` then does what
`perform_update` does up to the install, before any window opens: gate, live feed, download,
signature check with the key in `tauri.conf.json`. It also changes one byte of the file and expects
the signature check to refuse it. The draft is newer than the live feed, so this one check accepts
any version. The switch takes no address or key and never installs, so it is safe in the shipped
app. By hand: `<app> --test-updater` prints `updater OK: …` and exits 0, or `updater FAILED: …` and
exits 1. **Not covered:** the install step itself, and whether installed copies accept the new
release. A red leg after a network failure needs only a re-run of the failed jobs, on the same day
(the artifacts last one day).

The macOS test runs on the Mac that built the app, so it moves `target/` away first and refuses an
app that loads a library from outside macOS. It tries three times and never fails the build leg. The
leg's `macos_update_tested` output is `true` only after the app printed `updater OK`; anything else
starts `update-test-macos`, whose result counts.

### Release notes are rendered summary-first

Releases up to 0.34.1 wrote every `CHANGELOG.md` entry as a one-sentence lede followed by
paragraphs of rationale and implementation detail, plus whole `### Internal` sections about tests
and refactors. Rendered verbatim, an update splash answers "what does this change for me?" with
several screens of backend detail. Newer entries are one line each (above), so for them the
condensing below usually changes nothing and the toggle stays hidden.

`components/changelog_notes.rs` therefore condenses by default — internal sections dropped, every
bullet cut to its first sentence, nested bullets (always elaboration) dropped — with a **Show
technical details** toggle that renders the section verbatim. The toggle only appears when the two
differ, and a release that condenses to nothing says so rather than rendering an empty box. Two
consequences worth knowing:

- **The transform is at render time, not in `release.yml`'s extraction.** The manifest keeps the
  full section, so the toggle has something to show and already-published releases summarise too.
- **The lede sentence is the whole user-facing summary.** `first_sentence` treats a `.`/`!`/`?` as
  a sentence end only when what follows can start one (uppercase, `**`, backtick, quote, `[`), so
  `e.g.`, `v0.22.4` and `1.2.1 → 1.2.2` survive. Writing an entry whose first sentence is *not* a
  self-contained statement of what changed is what makes these notes read badly — the renderer
  cannot recover it.

### "What's new" for the version already installed

The splash is a one-shot: once the update installs, the notes it showed are gone. `web-rs/build.rs`
bakes the running version's `CHANGELOG.md` section into the bundle at compile time and
`components/release_notes.rs` renders it — through the same `ChangelogNotes` component — in a
dialog opened from **What's new** on the version line of the account menu (`shell.rs`).

Compile-time, not an IPC call, deliberately: it works offline, on first launch, and in the Pages
demo, where an unfixtured infallible `invoke()` takes down the whole page. A version with no
CHANGELOG section bakes an empty string and the dialog degrades to its "Full changelog on GitHub"
link — but the web-rs test above fails first, so that state should never ship.

## GitHub Pages demo: the WASM frontend with the backend mocked

`just web-build-pages` builds `web-rs` with the `demo` feature; `.github/workflows/pages.yml`
deploys it (needs Settings → Pages → Source = "GitHub Actions"). The `demo` feature is off in
`web-build`/desktop builds, so the mock, fixtures, and banner never ship in releases.

- **The bridge** — the demo installs the shared `ipc_mock` bridge, the same
  `window.__TAURI_INTERNALS__` mock the GUI test harness uses. It lives in
  `web-rs/src/ipc_mock/` (not inside `test_support`), gated by the internal `mock-ipc` feature
  that both `test-support` and `demo` enable. Fixtures cross it as JSON (`serde_json` →
  `JSON.parse`), the same shape Tauri delivers and `bindings/tauri_bridge.rs` (`JSON.stringify` + `serde_json`)
  decodes; a JS `Map` would arrive as `{}`.
- **Boot** — fixtures are pre-loaded from `demo/mod.rs`; a demo tenant is seeded so the
  config/sign-in gates fall through to the shell (`lib.rs`); a read-only banner renders
  (`shell.rs`, `.demo-banner`).
- **Unregistered commands** (every mutation) degrade to a friendly `demo_unsupported` error via
  `ipc_mock::Unmocked::DemoFriendly`. A *read* must not rely on that: every read-shaped
  `invoke_result` (`list_`/`get_`/`search_`/`check_`/`find_`/`probe_`/`current_`) is either
  fixtured or listed, with its reason, in `DEMO_READS_LEFT_UNFIXTURED` — and every fixture must name
  a command some binding still invokes. `web-rs/tests/demo_fixture_coverage.rs` enforces both over
  comment-stripped source, walking all of `src/`.
- **One catalog, many surfaces** — the audit run, the credential-expiry and SSO-certificate boards,
  the site sweep and the mailbox lookup are built from (or re-keyed onto) the demo's own
  app/enterprise catalogs, so every "Open" lands on the object it names; credential and certificate
  expiries are offsets from today (`fixtures::days_from_now`), never fixed dates that age into the
  past. `demo::tests` pins both; `just web-test` runs them natively with `--features demo`, which is
  also the demo's only compile gate before `pages.yml`.
- **Args-aware detail fixtures** — `get_application_detail` / `get_enterprise_application_detail`
  / `get_mail_permission_scopes` are registered with `ipc_mock::mock_each` (the handler reads the
  call's camelCase args → returns a per-id fixture) so the detail pane switches per selection. A
  plain `mock_ok` returns one payload for every id — the wrong-detail bug to avoid. Ids are
  synthetic-but-realistic GUIDs from `fixtures::guid(seed)`.
- **Footgun: infallible invokes panic without a fixture.** The infallible `invoke()` reads
  (`get_cached_audit` / `get_cached_audit_summary` / `cache_stats` / `get_auth_config` /
  `get_tenant_defaults`) and the
  `()`-returning ones (`invalidate_list_cache` — fired by every list Refresh — `clear_cache`,
  `cancel_*`, …) must be registered in `demo::register_fixtures`, or they **panic** on the
  rejected-promise fallback. Adding a new infallible `invoke()`/`invoke::<()>` reachable in the
  demo → register a fixture for it.
- **No SPA fallback needed** — nav is signal-based (no router), so there is no `404.html`; only
  the `--public-url` subpath base-href matters.

## Shipped frontend size

`just web-size` prints the raw and `gzip -9` bytes of the built `dist/*.wasm`, `*.js` and `*.css`
as a markdown table. It measures whatever `dist/` holds, so build first:
`just web-build-release && just web-size`. `pages.yml` (after the demo build) and the release
workflow's Linux leg (after "Build bundles") append the table to the job summary. It is not in
`verify-full`, which builds the frontend in debug like CI's `web-check` job; `web-itest-size` gates only
the debug GUI-test shards.

Baseline, 2026-09-27 (0.30.2 + `minify = "on_release"`, Trunk 0.21.14):

| file | bytes | gzip -9 |
|---|---:|---:|
| desktop `_bg.wasm` | 4,990,548 | 1,817,338 |
| desktop JS glue | 57,009 | 9,494 |
| `styles.css` | 69,111 | 11,434 |
| **desktop total** | **5,116,668** | **1,838,266** |
| Pages demo total (`--features demo`) | 5,279,325 | 1,905,422 |

Before minification the stylesheet shipped verbatim at 121,586 bytes (28,206 gzipped). The JS
glue is not minified: Trunk's JS minifier cannot parse wasm-bindgen's `export { .. as default }`
and ships it as written (a `WARN Failed to minify JS` in the build log). The recipe's soft
ceiling, `WASM_WARN_KB=7300` (~1.5x the release wasm), prints a `WARN` line and still exits 0 —
find what grew before raising it, and re-record the table here when it moves materially.

## TLS: 1.3 and hybrid post-quantum key exchange, by default

Every backend HTTPS client, the updater's included, is `reqwest` on `rustls` with `aws-lc-rs`. That
build offers TLS 1.3 and 1.2, and puts the hybrid post-quantum group `X25519MLKEM768` first with its key
share already in the ClientHello. Nothing here configures that (rustls's `prefer-post-quantum` feature is
obsolete and has no effect), so two tests hold it:

- `dependency_policy.rs::the_client_hello_offers_tls13_and_hybrid_post_quantum` reads the ClientHello a
  bare client really sends.
- `repo_invariants/trust.rs::no_http_client_overrides_the_tls_defaults` keeps the app's own clients on
  those defaults.

**TLS 1.2 stays as a fallback on purpose.** The endpoints below all negotiate 1.3 already, so requiring it
gains nothing there, and it could lock out an operator behind a TLS-inspecting proxy that only speaks 1.2.
TLS 1.3's downgrade protection stops an attacker forcing 1.2 between two ends that both support 1.3.

Whether a connection is post-quantum is the server's choice. Probed on 2026-12-15, offering the hybrid
group first:

| Endpoint | TLS | Key exchange |
|---|---|---|
| Entra, Graph, Exchange, ARM (commercial and US Gov) | 1.3 | P-384 |
| Log Analytics (commercial) | 1.3 | P-256 |
| `github.com` (update check) | 1.3 | X25519 |
| `objects.` / `release-assets.githubusercontent.com` (update download) | 1.3 | X25519MLKEM768 |

Key Vault, the China and DoD clouds, and US Gov Log Analytics were not checked. A server that enables the
hybrid group gets it with no app update. Re-probe with OpenSSL 3.5 or later:
`openssl s_client -connect <host>:443 -groups X25519MLKEM768:X25519:P-256:P-384`.

## Crypto dependencies: no `rsa`; a deliberate `sha2` pin

Self-signed cert generation (`src-tauri/src/cert.rs`) uses `rcgen` on the **`aws_lc_rs`** backend
(already in-tree via rustls) *specifically* to keep the `rsa` crate (RUSTSEC-2023-0071) out of
the dependency graph — **do not reintroduce `rsa`** (the `src-tauri/Cargo.toml` comment records
why).

The rule this section exists to apply is narrow: **do not move a crypto/encoding dep we declare
onto a major nothing else in the tree is on**, because that adds a duplicate major rather than
removing one. It is a statement about the *graph*, so it has to be re-derived against the graph,
not inherited. Two of the three holds it used to cover were retired on **2026-09-14** when exactly
that re-derivation showed their premise had lapsed:

- **`rand` 0.8 → 0.10 (taken).** The hold assumed 0.10 would be a new major. It was not: the
  `.pfx` writer `p12-keystore` 0.2.1 already pulled `rand 0.10`, so the tree carried 0.8 *and*
  0.10 with our own two call sites sitting on the older one. Declaring 0.10 unified our direct
  dep with the copy already compiled in and added **zero crates** to the lock file. `rand 0.8`
  stayed at the time, reachable only through `oauth2` 5.0.0; it left the graph when that crate
  did (its three types now come from `azapptoolkit-auth::pkce`, on `aws-lc-rs`).
  The migration is small but not mechanical — 0.9 renamed `thread_rng()` to `rng()`, 0.10 renamed
  `rngs::OsRng` to `rngs::SysRng` and split the fallible half of `RngCore` into `TryRng`, so
  `cert.rs`'s `.pfx` password now calls `try_fill_bytes` and `expect`s (an unavailable OS entropy
  source is not something a credential generator may paper over, and it is what the old `OsRng`
  did internally anyway).
- **`base64` 0.22 → 0.23 (taken, `default-features = false`).** This one was never a
  duplicate-major argument — the graph already carried 0.23 via `rcgen`→`pem`. The real objection
  was that 0.23 defaults to `["std", "simd-unsafe"]`, and unaudited SIMD has no business in the
  JWT-claim, certificate-thumbprint and client-secret decode paths of a workspace that lints
  `unsafe_code = "deny"`. `default-features = false, features = ["std"]` answers that directly:
  the scalar `GeneralPurpose` engine every call site already uses, on the current major, sharing
  `pem`'s copy. `web-rs` declares it the same way rather than holding at 0.22 — it depends on
  `azapptoolkit-core`, which inherits the root pin, so 0.23 is compiled into the wasm bundle
  either way and a split would only scatter our own code across both.

What remains held:

- **`sha2` (0.10.9 → 0.11.x):** the lock file carries both lines. `sha2 0.10.9` is there only for
  the `p12-keystore` chain (`pkcs5`, `scrypt`), on `digest 0.10`. `sha2 0.11` comes in through
  Tauri (`tauri-codegen`, at build time only) and through `secret-service` 6, whose
  `crypto-rust` feature encrypts the Linux keyring session with the pure-Rust `aes`, `cbc`, `hkdf`
  and `sha2`. So on Windows and macOS `sha2 0.11` is a build-time dependency only and is not in the
  shipped app. Note `sha2` is **not** a direct dependency: both certificate thumbprints digest on
  `aws-lc-rs`, the same backend rcgen signs with (`src-tauri/Cargo.toml` says so at the
  `aws-lc-rs` block). **Re-evaluate together with the `p12-keystore` pin below, the last thing on
  0.10.**

As of a full `cargo update` on **2026-09-14**, the only direct deps behind a major anywhere in the
repo are `p12-keystore` (below) and the transitive-only `sha2` above; both lockfiles otherwise
track the latest semver-compatible versions, so a plain `cargo update` is a no-op. `cargo audit`
is clean on every version named here.

### `p12-keystore` is pinned to 0.2.x — the same rule, applied to a new dep

The `.pfx` export (`cert.rs::build_pfx`) needs a PKCS#12 writer. `p12-keystore` **0.2.1** was
taken over the current **0.3.1** deliberately, and the pin is enforced in `dependabot.yml`.

0.3.x depends on `cms ^0.3.0-pre.1`, which requires `der 0.8.0-rc`, `spki 0.8.0-rc` and
`x509-cert 0.3.0-rc` as **non-optional** deps — four pre-release crates in the dependency graph
of a tool that handles tenant credentials. `deny.toml` sets `yanked = "deny"` as a required
check, and RustCrypto routinely retires superseded release candidates, so that combination lets
an upstream yank break CI with no change on our side. 0.3.x also rides the RustCrypto 0.11 hash
line, which would add a second `sha2` **and** `digest` major to the Windows and macOS graphs —
exactly what the `sha2` reasoning above exists to avoid. (Those majors reached the *Linux*
graph anyway when `secret-service` 5.2.0 moved; that does not extend to the two platforms this
pin is protecting.)

0.2.1 is all-stable and lands entirely on majors the lock file already carries — `sha2 0.10`,
`hmac 0.12`, `cbc 0.1`, `rand 0.10`, `x509-parser 0.18`, `base64 0.22`, `thiserror 2` — the
`rand 0.10` edge is in fact why the direct `rand` pin could move off 0.8 for free — so
`cargo tree -d` gains **no new duplicate major at all**. The 16 crates it does add (`cms 0.2.3`,
`pkcs12 0.1`, `pkcs5 0.7`, `der 0.7`, `spki 0.7`, `x509-cert 0.2`, `const-oid 0.9`, `sha1 0.10`,
`pbkdf2`, `scrypt`, `salsa20`, `base64ct`, `pem-rfc7468`, `flagset`, `der_derive`) are all
stable releases under `Apache-2.0 OR MIT`.

The output is identical either way: **PBES2 / AES-256-CBC with an HMAC-SHA256 MAC** at 10 000
iterations is both versions' default, and `build_pfx` sets it explicitly regardless so a future
default change cannot silently downgrade a bundle.

`default-features = false` drops the crate's `pbes1` feature (RC2/DES) — those decrypt *legacy*
stores, and this app only ever writes its own.

**`rsa` stays out.** `cms` carries `rsa` as an optional dep, reachable only through its `builder`
feature, which nothing here enables — `cargo tree -i rsa` returns "did not match any packages".
That is a property to verify, not assume: `deny.toml`'s `[[bans.deny]] name = "rsa"` is what
actually holds the line.

**Drop this pin once `cms 0.3.0` ships final**, then take `p12-keystore` 0.3.x in one deliberate
commit (its `PrivateKeyChain::new` reverses to `(local_key_id, key, certs)` and takes a typed
`PrivateKey`, so the swap does not compile silently — but see
`the_generated_pfx_is_the_same_identity_as_the_revealed_pem`, which is what proves it either way).
