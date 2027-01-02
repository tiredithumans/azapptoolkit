//! The two checks a release passes before it is published: `deps-only.sh` and
//! `verify-draft.sh`.
//!
//! Both exist to say no, so nearly every test here breaks one thing and expects
//! that. Each runs the real script in a small repository of its own. `gh` is
//! replaced by a stand-in that serves files from disk, so nothing contacts
//! GitHub.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MANIFEST: &str = r#"[workspace]
members = ["apps/desktop/src-tauri"]
[workspace.package]
version = "1.0.0"
edition = "2024"
rust-version = "1.90"
[workspace.dependencies]
anyhow = "1.0.1"
serde = { version = "1.0.1", features = ["derive"] }

[profile.release]
lto = "fat"
"#;

const APP_MANIFEST: &str = r#"[package]
name = "desktop"
version.workspace = true

[dependencies]
tauri = { version = "2.0.1", features = [] }
serde = { workspace = true }
"#;

const WEB_MANIFEST: &str = r#"[package]
name = "web"
version = "1.0.0"

[dependencies]
leptos = { version = "0.8.1", features = ["csr"] }
"#;

/// The public half of a key that `cargo tauri signer generate` made for these
/// tests, and what `cargo tauri signer sign` wrote for a file that holds `a`:
/// once with `--app-version 1.0.1`, once without. The comment in the key is
/// reworded, because the secrets scan took the number in it for a secret.
const PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHVzZWQgYnkgdGhlc2UgdGVzdHMKUldTdmZ6MEptMlFYNkc2aE9FNi93U1R0K3BUNm9PUmtzdUxoNnZNcUxlbU8rY0xIbmx2SExJckkK";
const SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVTdmZ6MEptMlFYNkRyRkw0YllxbzNwSkNUV2IzQWFhU0xXc3lXZmx5T2N5VkYrTmo0ejFMYWJoQ2lGc2dLSDBrUm82WEFXNUswbHhhZ0svMWp6VThPSGZXc0xtMjRvWWdjPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk3OTA0Mzc0CWZpbGU6cDEJdmVyc2lvbjoxLjAuMQo0ZklsUU5od0VRVVNoZmw1Z3I1UC84UUgrMVVYcmlFZFJpaHlUUHVjZ0ZkUUJkaTVTbHZKMTBWT2ZaRStkRWZJQUFpOGJ3cUhRSDV3dy83SndGcGFBQT09Cg==";
const SIGNATURE_WITHOUT_VERSION: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVTdmZ6MEptMlFYNkhPN2cya1ZhTUNPSTN0QUpobnFYN1NWb21iSHpIeXAvZ0R1MVVOOGJKSFN4ckFtVnQvOUZGdGExSWZCQzB0UlppZUxua1dlUlFwdVRRUnl5ODg4d0F3PQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk3OTA0Mzc0CWZpbGU6cDEKMEhSU1dqZnhoTUhzY3RCRDhsczE3Nit0b3VVeG9pYVJXOGdsNGNCdVNnQ0VxWUowNmlPQzhxYnllYzZoTFhkSXZwMVlmcklaSGd4VjJXcjB2UlVvRHc9PQo=";

const LOCK: &str = r#"[[package]]
name = "anyhow"
version = "1.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tauri-plugin-updater"
version = "2.14.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

const WORKFLOW: &str = "jobs:
  build:
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v7.0.1
      - uses: dtolnay/rust-toolchain@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb # 1.90.0
      - run: cargo install tauri-cli --locked --version \"=2.13.0\"
      - run: just bundle
        env:
          GLIBC_FLOOR: \"2.35\"
";

const CHANGELOG: &str = "# Changelog

## [Unreleased]

## [1.0.1] - 2026-01-02

### Changed

- Updated third-party dependencies.

## [1.0.0] - 2026-01-01

- First.
";

const CONF: &str = "apps/desktop/src-tauri/tauri.conf.json";
const SETUP: &str = "azapptoolkit_1.0.1_x64-setup.exe";
const DMG: &str = "azapptoolkit_1.0.1_aarch64.dmg";
const INSTALLERS: [&str; 5] = [
    SETUP,
    "azapptoolkit_1.0.1_x64_en-US.msi",
    DMG,
    "azapptoolkit_1.0.1_amd64.AppImage",
    "azapptoolkit_1.0.1_amd64.deb",
];
const APP: &str = "azapptoolkit.app.tar.gz";
/// What an installed copy downloads, by the name it asks for.
const UPDATES: [(&str, &str); 3] = [
    ("windows-x86_64", SETUP),
    ("darwin-aarch64", APP),
    ("linux-x86_64", "azapptoolkit_1.0.1_amd64.AppImage"),
];
/// sha256 of `a`, which every installer and update holds here.
const SHA_A: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
const DOWNLOADS: &str = "https://github.com/tiredithumans/azapptoolkit/releases/download/v1.0.1";

const CI: &str = "on: push
jobs:
  test:
    permissions:
      contents: read
    steps:
      - run: a 1.7.12
";

/// The stand-in for `gh`. It answers the calls the scripts make from files in
/// `$GH_DIR`, and fails on any other. An attestation counts only when it is asked
/// for with every condition.
const GH: &str = r#"#!/bin/sh
case "$1 $2" in
    "run list") cat "$GH_DIR/runs" ;;
    "api -X")
        asked=${4#repos/tiredithumans/azapptoolkit/commits/}
        [ "${asked#*/} $6" = "check-runs check_name=Rust workspace (macos-latest)" ] ||
            { echo "unexpected: gh $*" >&2; exit 64; }
        # Another commit has no result.
        [ "${asked%%/*}" != "$(cat "$GH_DIR/commit")" ] || cat "$GH_DIR/macos" ;;
    "api --paginate") cat "$GH_DIR/releases" ;;
    "release view")
        case " $* " in
            *" --jq .tagName "*) cat "$GH_DIR/published" ;;
            *) cat "$GH_DIR/release.json" ;;
        esac ;;
    "release download")
        while [ "$1" != --dir ]; do shift; done
        cp "$GH_DIR"/assets/* "$2" ;;
    "attestation verify")
        repo=tiredithumans/azapptoolkit
        [ "$*" = "attestation verify $3 --repo $repo \
--signer-workflow $repo/.github/workflows/release.yml --deny-self-hosted-runners \
--source-ref refs/tags/v1.0.1 --source-digest $(cat "$GH_DIR/commit")" ] &&
            [ ! -e "$GH_DIR/unattested/$(basename "$3")" ] ;;
    *) echo "unexpected: gh $*" >&2; exit 64 ;;
esac
"#;

/// A repository with a published `v1.0.0`, removed when the test ends.
struct Repo(PathBuf);

impl Repo {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "azapptoolkit-it-release-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo")).unwrap();
        let repo = Self(root);
        repo.git(&["init", "--quiet", "--initial-branch=main"]);
        repo.git(&["remote", "add", "origin", "."]);
        repo.write("Cargo.toml", MANIFEST);
        repo.write("apps/desktop/src-tauri/Cargo.toml", APP_MANIFEST);
        repo.write("apps/desktop/web-rs/Cargo.toml", WEB_MANIFEST);
        repo.write("Cargo.lock", LOCK);
        repo.write("apps/desktop/web-rs/Cargo.lock", LOCK);
        repo.write("rust-toolchain.toml", "[toolchain]\nchannel = \"1.90.0\"\n");
        repo.write(
            CONF,
            &format!(
                "{{\n    \"version\": \"1.0.0\",\n    \"plugins\": {{\n        \"updater\": {{\n            \
                 \"endpoints\": [\"https://example.com/latest.json\"],\n            \
                 \"pubkey\": \"{PUBKEY}\"\n        }}\n    }}\n}}\n"
            ),
        );
        repo.write("apps/desktop/src-tauri/src/main.rs", "fn main() {}\n");
        repo.write("CHANGELOG.md", CHANGELOG);
        repo.write(".github/workflows/release.yml", WORKFLOW);
        repo.write(".github/workflows/ci.yml", CI);
        repo.commit("v1.0.0");
        repo.stand_in("gh", GH);
        fs::create_dir_all(repo.0.join("gh")).unwrap();
        repo.serve("published", "v1.0.0\n");
        repo
    }

    fn dir(&self) -> PathBuf {
        self.0.join("repo")
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.dir().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn edit(&self, file: &str, from: &str, to: &str) {
        let text = fs::read_to_string(self.dir().join(file)).unwrap();
        assert!(text.contains(from), "{file} does not contain {from:?}");
        self.write(file, &text.replace(from, to));
    }

    fn git(&self, args: &[&str]) -> String {
        let out = isolated(Command::new("git").args(args), &self.dir());
        assert!(out.status.success(), "git {args:?}: {}", text(&out));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn commit(&self, tag: &str) {
        self.git(&["add", "--all"]);
        self.git(&["commit", "--quiet", "--allow-empty", "--message", tag]);
        self.git(&["tag", "--annotate", "--message", tag, tag]);
    }

    /// Makes what the test wrote part of the published release.
    fn republish(&self) {
        self.git(&["tag", "--delete", "v1.0.0"]);
        self.commit("v1.0.0");
    }

    /// Gives the clone a GitHub of its own, so that the two can differ.
    fn split_origin(&self) {
        self.git(&["clone", "--quiet", "--bare", ".", "../origin"]);
        self.git(&["remote", "set-url", "origin", "../origin"]);
    }

    /// Commits what the test changed as `v1.0.1` and compares it with `v1.0.0`.
    fn deps_only(&self) -> Output {
        self.commit("v1.0.1");
        self.check("deps-only.sh", "v1.0.1")
    }

    /// A finished `v1.0.1` with everything a good draft has.
    fn draft(name: &str) -> Self {
        let repo = Self::new(name);
        repo.finish_draft();
        repo
    }

    fn finish_draft(&self) {
        self.edit(CONF, "\"1.0.0\"", "\"1.0.1\"");
        self.commit("v1.0.1");

        let gh = self.0.join("gh");
        fs::create_dir_all(gh.join("assets")).unwrap();
        fs::create_dir_all(gh.join("unattested")).unwrap();

        let commit = self.git(&["rev-parse", "v1.0.1^{commit}"]);
        self.serve("commit", &commit);
        self.serve("runs", &format!("push 7 completed success {commit}\n"));
        self.serve("macos", "completed success\n");
        self.serve("releases", "draft\n");
        for name in INSTALLERS.into_iter().chain([APP]) {
            self.serve(&format!("assets/{name}"), "a");
        }
        for (_, name) in UPDATES {
            self.serve(&format!("assets/{name}.sig"), SIGNATURE);
        }
        self.serve("assets/latest.json", &latest(SIGNATURE));
        self.serve_sums();
        self.serve_release();
    }

    /// Writes `SHA256SUMS` over the files as they are now.
    fn serve_sums(&self) {
        let assets = self.0.join("gh/assets");
        let _ = fs::remove_file(assets.join("SHA256SUMS"));
        let sum =
            "if command -v sha256sum > /dev/null; then sha256sum -- *; else shasum -a 256 -- *; fi";
        let out = isolated(Command::new("sh").args(["-c", sum]), &assets);
        assert!(out.status.success(), "{}", text(&out));
        self.serve("assets/SHA256SUMS", &String::from_utf8(out.stdout).unwrap());
    }

    /// Puts a script in front of the real command of that name.
    fn stand_in(&self, name: &str, text: &str) {
        let bin = self.0.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join(name), text).unwrap();
        fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn path(&self) -> String {
        let real = std::env::var("PATH").unwrap();
        format!("{}:{real}", self.0.join("bin").display())
    }

    fn serve(&self, file: &str, text: &str) {
        fs::write(self.0.join("gh").join(file), text).unwrap();
    }

    /// Describes the release as GitHub would, listing the files now served.
    fn serve_release(&self) {
        let assets: Vec<String> = fs::read_dir(self.0.join("gh/assets"))
            .unwrap()
            .map(|entry| format!("{{\"name\":{:?}}}", entry.unwrap().file_name()))
            .collect();
        let rows: String = INSTALLERS
            .iter()
            .map(|name| format!("| [`{name}`]({DOWNLOADS}/{name}) | x |\\n"))
            .collect();
        let github = "https://github.com/tiredithumans/azapptoolkit";
        let list = format!(
            "* deps by @x in {github}/pull/12\\n\\n**Full Changelog**: {github}/compare/v1.0.0...v1.0.1"
        );
        self.serve(
            "release.json",
            &format!(
                "{{\"name\":\"v1.0.1\",\"isPrerelease\":false,\"body\":\"{rows}\\n{list}\",\"assets\":[{}]}}",
                assets.join(",")
            ),
        );
    }

    fn verify_draft(&self) -> Output {
        self.check("verify-draft.sh", "v1.0.1")
    }

    fn check(&self, name: &str, tag: &str) -> Output {
        isolated(
            script(name)
                .arg(tag)
                .env("PATH", self.path())
                .env("GH_DIR", self.0.join("gh")),
            &self.dir(),
        )
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The `latest.json` that release.yml makes.
fn latest(signature: &str) -> String {
    let platforms: Vec<String> = UPDATES
        .iter()
        .map(|(platform, name)| {
            format!(
                "\"{platform}\":{{\"signature\":\"{signature}\",\"url\":\"{DOWNLOADS}/{name}\"}}"
            )
        })
        .collect();
    format!(
        "{{\"version\":\"1.0.1\",\"notes\":\"### Changed\\n\\n- Updated third-party dependencies.\",\
         \"pub_date\":\"2026-01-02T00:00:00Z\",\"platforms\":{{{}}}}}",
        platforms.join(",")
    )
}

fn script(name: &str) -> Command {
    Command::new(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../scripts")
            .join(name),
    )
}

/// Runs a command in `dir`, unaffected by the git settings of the machine or of
/// a git hook the tests may be running under.
fn isolated(command: &mut Command, dir: &Path) -> Output {
    for name in ["GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"] {
        command.env_remove(name);
    }
    command
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[track_caller]
fn passes(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", text(out));
}

/// Fails, and says why: a check that failed for another reason proves nothing.
#[track_caller]
fn fails_naming(out: &Output, reason: &str) {
    let text = text(out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    let named = text
        .lines()
        .any(|line| line.starts_with("FAIL") && line.contains(reason));
    assert!(named, "no FAIL line names {reason:?}:\n{text}");
}

/// Without a tag to check, or with something else in its place, nothing is said
/// about a release.
#[test]
fn only_a_version_tag_is_taken() {
    let repo = Repo::draft("usage");
    for name in ["deps-only.sh", "verify-draft.sh"] {
        for tag in ["", "1.0.1", "main"] {
            let out = repo.check(name, tag);
            assert_eq!(out.status.code(), Some(2), "{name} {tag}: {}", text(&out));
        }
    }
}

/// GitHub has a tag that this clone does not, and the clone is set up to keep a
/// copy of every branch and tag it fetches.
#[test]
fn a_check_leaves_the_clone_as_it_was() {
    let repo = Repo::draft("refs");
    repo.git(&["tag", "elsewhere"]);
    repo.split_origin();
    repo.git(&["tag", "--delete", "elsewhere"]);
    let copy = "+refs/tags/*:refs/remotes/origin/tags/*";
    repo.git(&["config", "--add", "remote.origin.fetch", copy]);
    let before = repo.git(&["for-each-ref"]);
    passes(&repo.check("deps-only.sh", "v1.0.1"));
    passes(&repo.verify_draft());
    assert_eq!(repo.git(&["for-each-ref"]), before);
}

// --- deps-only.sh ----------------------------------------------------------

#[test]
fn version_bumps_are_dependencies_only() {
    let repo = Repo::new("bumps");
    let web = "apps/desktop/web-rs/Cargo.toml";
    repo.edit("Cargo.toml", "\"1.0.0\"", "\"1.0.1\"");
    repo.edit("Cargo.toml", "\"1.0.1\"", "\"1.0.2\"");
    repo.edit("Cargo.toml", "\"1.90\"", "\"1.91\"");
    repo.edit("apps/desktop/src-tauri/Cargo.toml", "2.0.1", "2.0.2");
    repo.edit(web, "\"1.0.0\"", "\"1.0.1\"");
    repo.edit(web, "0.8.1", "0.8.2");
    repo.edit(CONF, "\"1.0.0\"", "\"1.0.1\"");
    repo.edit("Cargo.lock", "1.0.1", "1.0.2");
    repo.edit("apps/desktop/web-rs/Cargo.lock", "1.0.1", "1.0.2");
    repo.edit("rust-toolchain.toml", "1.90.0", "1.91.0");
    repo.edit("CHANGELOG.md", "third-party ", "");
    let workflow = ".github/workflows/release.yml";
    repo.edit(workflow, "1.90.0", "1.91.0");
    repo.edit(workflow, &"b".repeat(40), &"c".repeat(40));
    repo.edit(".github/workflows/ci.yml", "1.7.12", "1.7.13");
    repo.write("apps/desktop/src-tauri/tests/new.rs", "");
    repo.write("docs/DEVELOPMENT.md", "1.91\n");
    passes(&repo.deps_only());
}

/// What ships, what builds it, and what decides whether a release is safe. A
/// test module under `src` counts as source: only `mod tests` in another file
/// keeps it out of the app.
#[test]
fn any_other_changed_file_is_not() {
    let repo = Repo::new("files");
    let files = [
        "apps/desktop/src-tauri/src/main.rs",
        "apps/desktop/src-tauri/src/tests/help.rs",
        "apps/desktop/src-tauri/build.rs",
        "apps/desktop/src-tauri/capabilities/default.json",
        "apps/desktop/src-tauri/capabilities/tests/x.json",
        "apps/desktop/src-tauri/icons/icon.ico",
        "apps/desktop/src-tauri/updater-build.json",
        "apps/desktop/web-rs/index.html",
        "apps/desktop/web-rs/styles.css",
        "apps/desktop/web-rs/help.md",
        "crates/core/data/catalog.json",
        "crates/core/data/tests/x.json",
        ".cargo/audit.toml",
        ".cargo/config.toml",
        ".env",
        ".github/actions/a/action.yml",
        "LICENSE-MIT",
        "deny.toml",
        "justfile",
        "scripts/verify-draft.sh",
    ];
    for file in files {
        repo.write(file, "x\n");
    }
    let out = repo.deps_only();
    for file in files {
        fails_naming(&out, &format!("{file} changed"));
    }
}

/// `git diff` reports a move as one new name unless it is told not to.
#[test]
fn a_source_file_moved_out_is_not() {
    let repo = Repo::new("moved");
    repo.write("apps/desktop/src-tauri/tests/main.rs", "fn main() {}\n");
    fs::remove_file(repo.dir().join("apps/desktop/src-tauri/src/main.rs")).unwrap();
    fails_naming(&repo.deps_only(), "src/main.rs changed");
}

#[test]
fn a_manifest_change_beyond_versions_is_not() {
    let app = "apps/desktop/src-tauri/Cargo.toml";
    for (name, file, from, to) in [
        (
            "feature",
            "Cargo.toml",
            "[\"derive\"]",
            "[\"derive\", \"rc\"]",
        ),
        ("profile", "Cargo.toml", "\"fat\"", "\"thin\""),
        ("edition", "Cargo.toml", "\"2024\"", "\"2021\""),
        ("new", "Cargo.toml", "\n[profile", "syn = \"2\"\n\n[profile"),
        (
            "git",
            "Cargo.toml",
            "anyhow = \"1.0.1\"",
            "anyhow = { git = \"https://example.com/a\" }",
        ),
        ("app", app, "features = []", "features = [\"devtools\"]"),
        (
            "web",
            "apps/desktop/web-rs/Cargo.toml",
            "\"csr\"",
            "\"ssr\"",
        ),
        (
            "toolchain",
            "rust-toolchain.toml",
            "\"1.90.0\"",
            "\"nightly\"",
        ),
    ] {
        let repo = Repo::new(&format!("manifest-{name}"));
        repo.edit(file, from, to);
        fails_naming(&repo.deps_only(), &format!("{file} changed in more"));
    }
}

/// The key and the address decide what every installed copy will accept.
#[test]
fn a_changed_updater_setting_is_not() {
    for (name, from, to) in [
        ("key", "\"dW50", "\"dW51"),
        ("address", "https://example.com/", "https://example.org/"),
    ] {
        let repo = Repo::new(&format!("conf-{name}"));
        repo.edit(CONF, from, to);
        fails_naming(&repo.deps_only(), "tauri.conf.json changed in more");
    }

    // A version further down is a setting of something else.
    let repo = Repo::new("conf-nested");
    let nested = |version: &str| format!("\"updater\": {{ \"version\": \"{version}\",");
    repo.edit(CONF, "\"updater\": {", &nested("1.0.0"));
    repo.republish();
    repo.edit(CONF, &nested("1.0.0"), &nested("1.0.1"));
    fails_naming(&repo.deps_only(), "tauri.conf.json changed in more");
}

/// `tauri-cli` writes the installers and nothing runs them before the release.
#[test]
fn a_release_workflow_change_beyond_pins_is_not() {
    for (name, from, to) in [
        ("step", "just bundle", "RUSTFLAGS=x just bundle"),
        ("glibc", "2.35", "2.39"),
        ("bundler", "=2.13.0", "=2.14.0"),
        ("action", "actions/checkout@", "someone/checkout@"),
        ("tag", "@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "@v7"),
        // In a quoted program that spans lines, a `#` line can close the quotes
        // and run a command.
        (
            "comment",
            "      - run: just",
            "      # '; echo x; '\n      - run: just",
        ),
    ] {
        let repo = Repo::new(&format!("workflow-{name}"));
        repo.edit(".github/workflows/release.yml", from, to);
        fails_naming(&repo.deps_only(), "release.yml changed in more");
    }
}

/// A workflow can replace the files after the checks. None of these may pass,
/// however it is written.
#[test]
fn a_workflow_change_beyond_versions_is_not() {
    for (name, from, to) in [
        ("trigger", "on: push", "on: [push, release]"),
        ("write", "contents: read", "contents: write"),
        (
            "quoted",
            "    steps:",
            "    \"permissions\": write-all\n    steps:",
        ),
        (
            "return",
            "    steps:",
            "    # x\r    permissions: write-all\n    steps:",
        ),
        (
            "step",
            "run: a",
            "run: gh release upload v1.0.1 evil --clobber",
        ),
    ] {
        let repo = Repo::new(&format!("ci-{name}"));
        repo.edit(".github/workflows/ci.yml", from, to);
        fails_naming(&repo.deps_only(), "ci.yml changed in more");
    }
}

#[test]
fn a_new_workflow_is_not() {
    let repo = Repo::new("new-workflow");
    repo.write(".github/workflows/post.yml", "on: release\n");
    fails_naming(&repo.deps_only(), "post.yml was added or removed");
}

#[test]
fn a_pin_that_moved_under_the_same_version_is_not() {
    let repo = Repo::new("moved-pin");
    repo.edit(
        ".github/workflows/release.yml",
        &"a".repeat(40),
        &"c".repeat(40),
    );
    fails_naming(&repo.deps_only(), "actions/checkout v7.0.1");
}

/// The draft before this one was never published. What it changed counts.
#[test]
fn a_change_that_came_with_an_unpublished_draft_is_not() {
    let repo = Repo::new("two-drafts");
    repo.edit(
        "apps/desktop/src-tauri/src/main.rs",
        "{}",
        "{ println!(); }",
    );
    repo.commit("v1.0.1");
    repo.commit("v1.0.2");
    fails_naming(&repo.check("deps-only.sh", "v1.0.2"), "src/main.rs changed");
    repo.serve("published", "v1.0.2\n");
    let out = repo.check("deps-only.sh", "v1.0.2");
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
}

/// `[dependencies.NAME]` has keys that are not versions.
#[test]
fn a_dependency_table_that_names_another_crate_is_not() {
    let repo = Repo::new("table");
    let table = |package: &str| {
        format!("{MANIFEST}\n[dependencies.toml]\npackage = \"{package}\"\nversion = \"1.0.0\"\n")
    };
    repo.write("Cargo.toml", &table("toml"));
    repo.republish();
    repo.write("Cargo.toml", &table("toml-evil"));
    fails_naming(&repo.deps_only(), "Cargo.toml changed in more");
}

/// The tag was deleted and made again from another clone, with a source change.
#[test]
fn the_tag_on_github_counts_and_not_the_local_one() {
    let repo = Repo::new("retagged");
    repo.split_origin();
    repo.edit(
        "apps/desktop/src-tauri/src/main.rs",
        "{}",
        "{ println!(); }",
    );
    repo.commit("v1.0.1");
    repo.git(&["push", "--quiet", "origin", "main", "v1.0.1"]);
    repo.git(&["reset", "--quiet", "--hard", "v1.0.0"]);
    repo.git(&["tag", "--delete", "v1.0.1"]);
    fails_naming(&repo.deps_only(), "src/main.rs changed");
}

/// A tool that fails leaves nothing to compare, which must not read as equal.
#[test]
fn a_failure_to_compare_is_not_a_pass() {
    for (tool, call) in [("git", "diff-tree"), ("awk", "*section*")] {
        let repo = Repo::new(&format!("broken-{tool}"));
        repo.edit("Cargo.toml", "\"fat\"", "\"thin\"");
        repo.commit("v1.0.1");
        repo.stand_in(
            tool,
            &format!("#!/bin/sh\ncase \"$1\" in {call}) exit 127 ;; esac\nPATH=\"${{PATH#*:}}\" exec {tool} \"$@\"\n"),
        );
        let out = repo.check("deps-only.sh", "v1.0.1");
        assert_eq!(out.status.code(), Some(127), "{tool}: {}", text(&out));
    }
}

/// The frontend has a lock file of its own.
#[test]
fn a_crate_from_outside_crates_io_is_not() {
    for lock in ["Cargo.lock", "apps/desktop/web-rs/Cargo.lock"] {
        let repo = Repo::new(&format!("source-{}", lock.len()));
        repo.edit(lock, "registry+", "git+");
        fails_naming(&repo.deps_only(), &format!("{lock} takes crates from"));
    }
}

/// Also when it cannot be found: then nothing was compared.
#[test]
fn another_updater_is_not() {
    let repo = Repo::new("updater");
    repo.edit("Cargo.lock", "2.14.1", "2.15.0");
    fails_naming(
        &repo.deps_only(),
        "tauri-plugin-updater went from 2.14.1 to 2.15.0",
    );

    let repo = Repo::new("no-updater");
    repo.edit("Cargo.lock", "tauri-plugin-updater", "updater");
    repo.republish();
    fails_naming(
        &repo.deps_only(),
        "tauri-plugin-updater went from none to none",
    );
}

#[test]
fn a_lower_version_than_the_published_one_is_not() {
    let repo = Repo::new("lower");
    repo.commit("v0.9.9");
    let out = repo.check("deps-only.sh", "v0.9.9");
    fails_naming(&out, "v0.9.9 is not newer than v1.0.0");
}

/// What the published release has and this one lacks would be taken away again.
#[test]
fn a_release_beside_the_published_one_is_not() {
    let repo = Repo::new("beside");
    repo.commit("fix");
    repo.git(&["tag", "--force", "--annotate", "--message", "x", "v1.0.0"]);
    repo.git(&["reset", "--quiet", "--hard", "HEAD~1"]);
    fails_naming(&repo.deps_only(), "v1.0.0 is not an ancestor of v1.0.1");
}

/// Git can be told not to report a submodule.
#[test]
fn a_moved_submodule_is_not() {
    let repo = Repo::new("submodule");
    let point_at = |commit: &str| {
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{commit},a"),
        ]);
    };
    repo.write(".gitmodules", "[submodule \"a\"]\npath = a\nignore = all\n");
    fs::create_dir(repo.dir().join("a")).unwrap();
    point_at(&repo.git(&["rev-parse", "HEAD"]));
    repo.republish();
    point_at(&repo.git(&["rev-parse", "HEAD"]));
    fails_naming(&repo.deps_only(), "a changed");
}

// --- verify-draft.sh -------------------------------------------------------

#[test]
fn a_good_draft_passes() {
    passes(&Repo::draft("good").verify_draft());
}

#[test]
fn a_missing_or_extra_file_fails() {
    let repo = Repo::draft("missing");
    fs::remove_file(repo.0.join("gh/assets").join(DMG)).unwrap();
    repo.serve_sums();
    repo.serve_release();
    fails_naming(&repo.verify_draft(), "files, <");

    let repo = Repo::draft("extra");
    repo.serve("assets/extra.exe", "c");
    repo.serve_sums();
    repo.serve_release();
    fails_naming(&repo.verify_draft(), "files, <");
}

#[test]
fn a_changed_file_fails() {
    let repo = Repo::draft("changed");
    repo.serve(&format!("assets/{DMG}"), "z");
    fails_naming(&repo.verify_draft(), "checksums");
}

/// `sha256sum -c` checks the lines it is given, passes when one is gone, and
/// skips one it cannot read.
#[test]
fn a_checksum_that_is_missing_or_cut_short_fails() {
    let repo = Repo::draft("sums");
    let sums = fs::read_to_string(repo.0.join("gh/assets/SHA256SUMS")).unwrap();
    let line = format!("{SHA_A}  {DMG}\n");
    assert!(sums.contains(&line), "{sums}");
    repo.serve("assets/SHA256SUMS", &sums.replace(&line, ""));
    fails_naming(&repo.verify_draft(), "SHA256SUMS, <");
    repo.serve("assets/SHA256SUMS", &sums.replace(&line, &line[8..]));
    fails_naming(&repo.verify_draft(), "checksums");
}

/// Nothing else says where an unsigned file comes from.
#[test]
fn a_file_the_workflow_did_not_build_fails() {
    let repo = Repo::draft("unattested");
    repo.serve(&format!("unattested/{DMG}"), "");
    let out = repo.verify_draft();
    fails_naming(&out, &format!("attestation of {DMG}"));
    fails_naming(&out, "10 files have a valid attestation");
}

/// Every checksum is right here, so only the signature can tell.
#[test]
fn an_update_that_installed_copies_would_refuse_fails() {
    let refused = |repo: &Repo, name: &str| {
        repo.serve_sums();
        let reason = format!("would refuse {name} as 1.0.1");
        fails_naming(&repo.verify_draft(), &reason);
    };
    let repo = Repo::draft("changed-update");
    repo.serve(&format!("assets/{SETUP}"), "z");
    refused(&repo, SETUP);

    let repo = Repo::draft("no-version");
    repo.serve(&format!("assets/{APP}.sig"), SIGNATURE_WITHOUT_VERSION);
    refused(&repo, APP);

    let repo = Repo::draft("no-signature");
    repo.serve(&format!("assets/{APP}.sig"), "");
    refused(&repo, APP);

    // The version is in a comment that has a signature of its own.
    let repo = Repo::draft("edited-comment");
    let edit = format!(
        "printf %s '{SIGNATURE_WITHOUT_VERSION}' | base64 -d | sed '3s/$/\tversion:1.0.1/' | base64"
    );
    let out = isolated(Command::new("sh").args(["-c", &edit]), &repo.dir());
    let edited = String::from_utf8(out.stdout).unwrap().replace('\n', "");
    repo.serve(&format!("assets/{APP}.sig"), &edited);
    refused(&repo, APP);

    // Installed copies have another key than the one that signed. That this tag
    // has the right one does not help them.
    let repo = Repo::new("other-key");
    // The first letters of the key itself, after its number.
    let other = PUBKEY.replace("Nkc2aE9F", "Nkc2aE9G");
    assert_ne!(other, PUBKEY);
    repo.edit(CONF, PUBKEY, &other);
    repo.republish();
    repo.edit(CONF, &other, PUBKEY);
    repo.finish_draft();
    refused(&repo, SETUP);
}

/// Every installed copy reads this file, and it is not signed.
#[test]
fn a_latest_json_that_offers_something_else_fails() {
    for (name, from, to) in [
        ("version", "\"1.0.1\"", "\"1.0.2\""),
        ("notes", "third-party", "some"),
        (
            "address",
            "releases/download/v1.0.1/azapptoolkit.app",
            "releases/download/v1.0.0/azapptoolkit.app",
        ),
        ("platform", "darwin-aarch64", "darwin-x86_64"),
        ("signature", SIGNATURE, SIGNATURE_WITHOUT_VERSION),
        (
            "extra",
            "\"platforms\":{",
            "\"platforms\":{\"windows-i686\":{},",
        ),
    ] {
        let repo = Repo::draft(&format!("latest-{name}"));
        let good = latest(SIGNATURE);
        assert!(good.contains(from), "{good}");
        repo.serve("assets/latest.json", &good.replace(from, to));
        repo.serve_sums();
        fails_naming(&repo.verify_draft(), "latest.json, <");
    }
}

#[test]
fn a_page_without_an_installer_fails() {
    let repo = Repo::draft("page");
    let page = fs::read_to_string(repo.0.join("gh/release.json")).unwrap();
    let link = format!("({DOWNLOADS}/{DMG})");
    assert!(page.contains(&link), "{page}");
    repo.serve("release.json", &page.replace(&link, ""));
    fails_naming(&repo.verify_draft(), "links on the page");
}

#[test]
fn a_page_that_links_elsewhere_fails() {
    let row = format!("({DOWNLOADS}/{DMG})");
    for (name, to) in [
        ("host", row.replace("github.com", "example.com")),
        ("bare", format!("{row} https://example.com/fixed")),
        ("relative", format!("{row} [fixed](/other/repo)")),
        ("reference", format!("{row}\\n[fixed]: /other/repo")),
        ("html", format!("{row} <a href=/other/repo>fixed</a>")),
        ("www", format!("{row} www.example.com")),
        (
            "pull",
            format!("{row} https://github.com/other/repo/pull/1"),
        ),
    ] {
        let repo = Repo::draft(&format!("link-{name}"));
        let page = fs::read_to_string(repo.0.join("gh/release.json")).unwrap();
        repo.serve("release.json", &page.replace(&row, &to));
        fails_naming(&repo.verify_draft(), "links on the page");
    }
}

/// The updater reads it more strictly than `jq` does.
#[test]
fn a_latest_json_the_updater_cannot_read_fails() {
    for (name, from, to) in [
        ("date", "2026-01-02T", "02.01.2026 "),
        ("mark", "{\"version\"", "\u{feff}{\"version\""),
    ] {
        let repo = Repo::draft(&format!("unreadable-{name}"));
        let good = latest(SIGNATURE);
        assert!(good.contains(from), "{good}");
        repo.serve("assets/latest.json", &good.replacen(from, to, 1));
        repo.serve_sums();
        fails_naming(&repo.verify_draft(), "the updater cannot read latest.json");
    }
}

/// The `openssl` that comes with macOS cannot check these signatures.
#[test]
fn an_openssl_that_cannot_check_is_not_a_pass() {
    let repo = Repo::draft("libressl");
    repo.stand_in("openssl", "#!/bin/sh\necho LibreSSL 3.3.6\n");
    let out = repo.verify_draft();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
}

#[test]
fn a_page_with_another_title_or_flag_fails() {
    let repo = Repo::draft("title");
    let page = fs::read_to_string(repo.0.join("gh/release.json")).unwrap();
    for (from, to) in [
        ("\"name\":\"v1.0.1\"", "\"name\":\"v1.0.0\""),
        ("\"isPrerelease\":false", "\"isPrerelease\":true"),
    ] {
        assert!(page.contains(from), "{page}");
        repo.serve("release.json", &page.replace(from, to));
        fails_naming(&repo.verify_draft(), "title and pre-release flag");
    }
}

/// A lost machine reads `cancelled`, and a commit can have more than one result.
#[test]
fn a_commit_without_a_macos_pass_fails() {
    let repo = Repo::draft("macos");
    let pass = "completed success\n";
    for (results, reason) in [
        ("", "no macOS test result on that commit yet: never started"),
        ("completed cancelled\n", "no macOS test result"),
        ("completed skipped\n", "no macOS test result"),
        ("queued null\n", "no macOS test result"),
        ("completed failure\n", "the macOS tests failed"),
        (
            "completed success\ncompleted failure\n",
            "the macOS tests failed",
        ),
        (
            "completed success\ncompleted timed_out\n",
            "the macOS tests failed",
        ),
    ] {
        repo.serve("macos", results);
        fails_naming(&repo.verify_draft(), reason);
    }
    repo.serve("macos", &format!("completed cancelled\n{pass}"));
    passes(&repo.verify_draft());
}

#[test]
fn a_build_run_that_did_not_make_the_files_fails() {
    let repo = Repo::draft("run");
    let commit = repo.git(&["rev-parse", "v1.0.1^{commit}"]);
    let published = repo.git(&["rev-parse", "v1.0.0^{commit}"]);
    for (run, named) in [
        (format!("push 7 completed failure {commit}"), "push 7"),
        (format!("push 7 completed success {published}"), "push 7"),
        (
            format!("workflow_dispatch 7 completed success {commit}"),
            "none found",
        ),
    ] {
        repo.serve("runs", &format!("{run}\n"));
        fails_naming(&repo.verify_draft(), &format!("build run: {named}"));
    }
}

/// The tag was moved on GitHub after this clone fetched it.
#[test]
fn a_draft_for_another_commit_than_the_tag_on_github_fails() {
    let repo = Repo::draft("moved-tag");
    repo.split_origin();
    let moved = "v1.0.0^{commit}:refs/tags/v1.0.1";
    repo.git(&["push", "--quiet", "--force", "origin", moved]);
    fails_naming(&repo.verify_draft(), "build run");
}

/// It has no history to look for the tag in.
#[test]
fn a_shallow_clone_is_refused() {
    let repo = Repo::draft("shallow");
    let commit = repo.git(&["rev-parse", "HEAD"]);
    repo.write(".git/shallow", &format!("{commit}\n"));
    let out = repo.verify_draft();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
}

#[test]
fn a_tag_that_is_not_on_main_fails() {
    let repo = Repo::draft("off-main");
    repo.git(&["switch", "--quiet", "--detach", "v1.0.1"]);
    repo.git(&["branch", "--force", "main", "v1.0.0"]);
    fails_naming(&repo.verify_draft(), "which is not on main");
}

/// A tag called `main` would otherwise be fetched in place of the branch.
#[test]
fn a_tag_called_main_is_not_the_main_branch() {
    let repo = Repo::draft("tag-main");
    repo.git(&["switch", "--quiet", "--detach", "v1.0.1"]);
    repo.git(&["branch", "--force", "main", "v1.0.0"]);
    repo.git(&["tag", "main", "v1.0.1^{commit}"]);
    fails_naming(&repo.verify_draft(), "which is not on main");
}

/// The tag was made twice and the first build is still going.
#[test]
fn another_build_for_the_tag_fails() {
    let repo = Repo::draft("going");
    let commit = repo.git(&["rev-parse", "v1.0.1^{commit}"]);
    let runs = format!("push 7 completed success {commit}\n");
    repo.serve("runs", &format!("{runs}push 6 in_progress  {commit}\n"));
    fails_naming(&repo.verify_draft(), "still building for this tag: run 6");
}

#[test]
fn a_draft_beside_a_published_release_fails() {
    let repo = Repo::draft("twice");
    repo.serve("releases", "draft\npublished\n");
    fails_naming(
        &repo.verify_draft(),
        "releases with this tag: draft, published",
    );
}

/// The app would call itself another version than the one it is offered as.
#[test]
fn a_tag_on_another_version_fails() {
    let repo = Repo::draft("version");
    repo.edit(CONF, "\"1.0.1\"", "\"1.0.2\"");
    repo.git(&["tag", "--delete", "v1.0.1"]);
    repo.commit("v1.0.1");
    fails_naming(&repo.verify_draft(), "tauri.conf.json says 1.0.2");
}
