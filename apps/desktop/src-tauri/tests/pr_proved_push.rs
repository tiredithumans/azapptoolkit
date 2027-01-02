//! `scripts/pr-proved-push.sh` lets CI skip most of a run on `main`. It exists to
//! say no, so every test but the first breaks one thing and expects that. Each
//! runs the real script in a repository of its own, with a stand-in for `gh`.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const CHECKS: &str = "success\tRust workspace (ubuntu-latest)
success\tRust workspace (windows-latest)
cancelled\tRust workspace (macos-latest)
success\tFrontend (Leptos/WASM)
success\tactionlint
success\tcargo-audit
success\tcargo-deny
success\tsecrets + hooks
";

/// A folder of its own, gone when the test is.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pr-proved-push-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn write(dir: &Path, file: &str, text: &str) {
    let path = dir.join(file);
    fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    fs::write(path, text).expect("write");
}

/// A `main` with one merged branch that changed `file`, `before` the merge.
fn merged(file: &str) -> (Dir, String) {
    let repo = Dir::new();
    let dir = repo.path();
    git(dir, &["init", "-q"]);
    write(dir, "src/a.rs", "1");
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "one"]);
    let before = git(dir, &["rev-parse", "HEAD"]);
    git(dir, &["switch", "-qc", "topic"]);
    write(dir, file, "2");
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "two"]);
    git(dir, &["switch", "-q", "main"]);
    git(dir, &["merge", "-q", "--no-ff", "-m", "merge", "topic"]);
    (repo, before)
}

/// Whether the script calls the push proven, and what it said. `checks` is what
/// `gh` prints; `None` makes `gh` fail.
fn proved(dir: &Path, before: &str, checks: Option<&str>) -> (bool, String) {
    let bin = Dir::new();
    let gh = bin.path().join("gh");
    // Answers only for the merged branch's own commit.
    let body = checks.map_or("exit 1".to_owned(), |c| {
        write(bin.path(), "checks", c);
        let tested = git(dir, &["rev-parse", "HEAD^2"]);
        format!(
            "case \"$2\" in repos/o/r/commits/{tested}/check-runs*) cat '{}' ;; *) exit 1 ;; esac",
            bin.path().join("checks").display()
        )
    });
    fs::write(&gh, format!("#!/bin/sh\n{body}\n")).expect("write gh");
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).expect("chmod");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts/pr-proved-push.sh");
    let path = format!(
        "{}:{}",
        bin.path().display(),
        std::env::var("PATH").expect("PATH")
    );
    let out = Command::new("bash")
        .arg(script)
        .current_dir(dir)
        .env("PATH", path)
        .env("REPO", "o/r")
        .env("BEFORE_SHA", before)
        .output()
        .expect("the script runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.success(), said)
}

#[track_caller]
fn refused(dir: &Path, before: &str, checks: Option<&str>, reason: &str) {
    let (ok, said) = proved(dir, before, checks);
    assert!(!ok && said.contains(reason), "expected `{reason}`: {said}");
}

#[test]
fn a_merge_of_what_its_pr_passed_on_is_proven() {
    let (repo, before) = merged("src/a.rs");
    let (ok, said) = proved(repo.path(), &before, Some(CHECKS));
    assert!(ok, "{said}");
}

#[test]
fn a_required_check_that_did_not_succeed_is_not() {
    let (repo, before) = merged("src/a.rs");
    for name in CHECKS.lines().filter_map(|l| l.strip_prefix("success\t")) {
        let line = format!("success\t{name}\n");
        for other in ["skipped", "cancelled", "failure", "null"] {
            let checks = CHECKS.replace(&line, &format!("{other}\t{name}\n"));
            refused(repo.path(), &before, Some(&checks), name);
        }
        refused(repo.path(), &before, Some(&CHECKS.replace(&line, "")), name);
        // Two runs of one check that disagree.
        let both = format!("{CHECKS}failure\t{name}\n");
        refused(repo.path(), &before, Some(&both), name);
    }
}

#[test]
fn a_push_that_is_not_one_plain_merge_is_not() {
    let (repo, before) = merged("src/a.rs");
    let dir = repo.path();
    refused(dir, &"0".repeat(40), Some(CHECKS), "more than this merge");

    // The merge commit itself changed something no PR run has seen.
    write(dir, "src/a.rs", "3");
    git(dir, &["commit", "-qa", "--amend", "-m", "merge"]);
    refused(dir, &before, Some(CHECKS), "differs from the branch");

    git(dir, &["commit", "-q", "--allow-empty", "-m", "direct"]);
    let parent = git(dir, &["rev-parse", "HEAD^"]);
    refused(dir, &parent, None, "not a merge");
}

#[test]
fn a_change_that_moves_a_cache_or_ci_itself_is_not() {
    for file in [
        "Cargo.lock",
        "Cargo.toml",
        "apps/desktop/web-rs/Cargo.lock",
        "rust-toolchain.toml",
        ".github/workflows/ci.yml",
    ] {
        let (repo, before) = merged(file);
        refused(repo.path(), &before, Some(CHECKS), "a lockfile");
    }
}

#[test]
fn no_answer_from_github_is_not() {
    let (repo, before) = merged("src/a.rs");
    refused(repo.path(), &before, None, "did not answer");
}

/// The script's list is branch protection's, and ci.yml's jobs carry the names.
#[test]
fn ci_falls_back_to_the_full_run() {
    let ci = include_str!("../../../../.github/workflows/ci.yml");
    for line in [
        "rust=$code",
        "rust_os='[\"ubuntu-latest\",\"windows-latest\",\"macos-latest\"]'",
        "if [ \"$EVENT\" = \"push\" ] && [ \"$code\" = \"true\" ] && scripts/pr-proved-push.sh; then",
    ] {
        assert!(
            ci.lines().any(|l| l.trim() == line),
            "ci.yml must ask scripts/pr-proved-push.sh on a push alone, and build on all three \
             systems unless it says yes; `{line}` is gone"
        );
    }
}
