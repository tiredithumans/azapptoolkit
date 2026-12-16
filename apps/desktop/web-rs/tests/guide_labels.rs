//! Every control a guide names must exist. The guides (`views/guides_view/
//! content.rs`) mark on-screen labels as `**label**`; this requires each to be
//! a whole string literal somewhere else in `src/`, so renaming a button, tab
//! or group fails here until the guide that mentions it is updated.
//!
//! It proves the label exists, not that it is on the screen the step describes.
//! Runs natively under `just web-test`; gated off for wasm32 because it reads
//! the filesystem.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use azapptoolkit_web_rs::views::guides_view::content::{GUIDES, text_parts};

/// All Rust source under `dir` except the guides, without comment lines.
fn collect(dir: &Path, out: &mut String) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let file = entry.expect("dir entry").path();
        if file.is_dir() {
            if !file.ends_with("guides_view") {
                collect(&file, out);
            }
        } else if file.extension().is_some_and(|e| e == "rs") {
            let src = fs::read_to_string(&file).expect("read source file");
            for line in src.lines().filter(|l| !l.trim_start().starts_with("//")) {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
}

#[test]
fn every_label_a_guide_names_exists_in_the_app() {
    let mut src = String::new();
    collect(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut src);
    let labels: BTreeSet<String> = GUIDES
        .iter()
        .flat_map(|g| g.steps.iter().chain([&g.check]))
        .flat_map(|s| text_parts(s.text, ""))
        .filter_map(|(is_label, text)| is_label.then_some(text))
        .collect();
    assert!(labels.len() > 20, "the label scan found almost nothing");
    let missing: Vec<_> = labels
        .iter()
        .filter(|l| !src.contains(&format!("\"{l}\"")))
        .collect();
    assert!(
        missing.is_empty(),
        "guides name controls that no longer exist: {missing:?}"
    );
}
