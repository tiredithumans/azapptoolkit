//! Pins that Thaw stays gone: the crate is not a dependency, and nothing in
//! `src/` imports from it.
//!
//! Thaw (a pre-1.0 Fluent UI port whose last release is a beta) was retired a
//! few components at a time; each replacement is a primitive in
//! `components::ui` that renders the same plain HTML element (see
//! `docs/architecture/frontend-workspace.md`, "Moving off Thaw"). It was the
//! only path to `chrono` and to the archived `proc-macro-error2`, whose
//! future-incompat warning printed on every web-rs build. [`RETIRED`] is kept
//! so a stray `use thaw::Spinner` fails with the name of what to use instead.
//!
//! The scan reads every `use thaw::…;` (single or brace group, across lines)
//! and every fully qualified `thaw::Name` path in `src/`, skipping comments so
//! a doc comment may name what it replaced.
//!
//! Runs natively under `just web-test` (no WASM, no browser); gated off for
//! wasm32 like `dialogs_use_modal_shell.rs`, because it reads the filesystem.

#![cfg(not(target_arch = "wasm32"))]

use std::fs;
use std::path::{Path, PathBuf};

/// Thaw items the app still imports: none. Kept (empty) because the scan
/// below is written against it, and an empty list is the claim being pinned.
const STILL_ON_THAW: &[&str] = &[];

/// Thaw items the app no longer uses, each with the primitive that replaced it.
const RETIRED: &[(&str, &str)] = &[
    ("Body1", "a <span class=\"ui-text …\">"),
    ("Button", "components::ui::Button"),
    ("ButtonAppearance", "components::ui::ButtonAppearance"),
    (
        "ButtonRef",
        "a NodeRef<html::Button> passed as Button's node_ref",
    ),
    ("Card", "a plain element carrying the view's own class"),
    (
        "ComponentRef",
        "a NodeRef on the primitive (Button's node_ref)",
    ),
    (
        "ConfigProvider",
        "the .app-root div and its rule in styles.css",
    ),
    ("DatePicker", "components::ui::DateInput"),
    ("Field", "components::ui::Field"),
    ("Input", "components::ui::Input"),
    ("InputSuffix", "the suffix prop of components::ui::Input"),
    ("ProgressBar", "components::ui::ProgressBar"),
    ("Select", "components::ui::Select"),
    ("Spinner", "components::ui::Spinner"),
    ("SpinnerSize", "nothing: ui::Spinner has one size"),
    ("Textarea", "components::ui::Textarea"),
    (
        "Theme",
        "the data-theme attribute and the dark palette in styles.css",
    ),
];

/// Drops whole-line `//` comments (doc comments included) and cuts a trailing
/// ` //` comment, keeping newlines so reported line numbers stay true.
fn strip_line_comments(src: &str) -> String {
    src.lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                ""
            } else if let Some(i) = line.find(" //") {
                &line[..i]
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Every item name taken from `thaw` in `src` (comment-stripped): the names in
/// each `use thaw::…;` and the first segment of each other `thaw::` path.
fn thaw_items(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(at) = rest.find("thaw::") {
        let preceded_by_ident = rest[..at].chars().next_back().is_some_and(is_ident_char);
        let tail = &rest[at + "thaw::".len()..];
        if preceded_by_ident {
            rest = tail;
            continue;
        }
        if let Some(group) = tail.strip_prefix('{') {
            let end = group.find('}').unwrap_or(group.len());
            out.extend(
                group[..end]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.split("::").next().unwrap_or(s).to_string()),
            );
            rest = &group[end..];
        } else {
            let end = tail.find(|c: char| !is_ident_char(c)).unwrap_or(tail.len());
            out.push(tail[..end].to_string());
            rest = &tail[end..];
        }
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_retired_thaw_component_is_imported() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();

    let mut offenders = Vec::new();
    for file in &files {
        let src = strip_line_comments(&fs::read_to_string(file).expect("read source"));
        for item in thaw_items(&src) {
            if let Some((name, instead)) = RETIRED.iter().find(|(name, _)| *name == item) {
                offenders.push(format!(
                    "{}: thaw::{name} (use {instead})",
                    file.strip_prefix(root).unwrap_or(file).display()
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these files import a Thaw component the app has retired:\n  {}",
        offenders.join("\n  ")
    );
}

/// A Thaw item the app has not imported before is a step backwards: the set
/// of items still on Thaw only shrinks.
#[test]
fn no_new_thaw_item_is_imported() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();

    let mut offenders = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for file in &files {
        let src = strip_line_comments(&fs::read_to_string(file).expect("read source"));
        for item in thaw_items(&src) {
            seen.insert(item.clone());
            let known = STILL_ON_THAW.contains(&item.as_str())
                || RETIRED.iter().any(|(name, _)| *name == item);
            if !known {
                offenders.push(format!(
                    "{}: thaw::{item}",
                    file.strip_prefix(root).unwrap_or(file).display()
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these files import a Thaw item the app did not use before; build on a `components::ui` \
         primitive instead, or retire the item and move it to RETIRED:\n  {}",
        offenders.join("\n  ")
    );
    let stale: Vec<&&str> = STILL_ON_THAW
        .iter()
        .filter(|name| !seen.contains(**name))
        .collect();
    assert!(
        stale.is_empty(),
        "no file imports {stale:?} any more: move them to RETIRED so they stay retired"
    );
}

#[test]
fn reads_single_grouped_multiline_and_qualified_imports() {
    let src = "use thaw::Card;\nuse thaw::{\n    Body1, Spinner,\n    SpinnerSize,\n};\nlet t = thaw::Theme::light();\nuse mythaw::Card;\n";
    assert_eq!(
        thaw_items(src),
        ["Card", "Body1", "Spinner", "SpinnerSize", "Theme"]
    );
}

#[test]
fn a_comment_does_not_count() {
    let src = strip_line_comments("/// Replaces `thaw::Spinner`.\nlet x = 1; // was thaw::Card\n");
    assert!(thaw_items(&src).is_empty());
}

/// The dependency itself is gone, from the manifest and so from the lockfile:
/// a `thaw` line back in `Cargo.toml` brings 37 crates, among them `chrono`
/// and `proc-macro-error2`, each under a RustSec advisory when it was removed.
#[test]
fn thaw_is_not_a_dependency() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let declared: Vec<&str> = manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| {
            line.split('=')
                .next()
                .is_some_and(|key| key.trim().starts_with("thaw"))
        })
        .collect();
    assert!(
        declared.is_empty(),
        "Cargo.toml declares Thaw again: {declared:?}"
    );
    let lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    let locked: Vec<&str> = lock
        .lines()
        .filter(|line| line.starts_with("name = \"thaw"))
        .collect();
    assert!(locked.is_empty(), "Cargo.lock still carries {locked:?}");
}
