//! Release identity and the hand-mirrored definitions around it: the three
//! manifests, the web-rs lint block, the CHANGELOG header format and entry
//! style, the AGENTS.md and rule-file size budgets — and who the shipped
//! artifacts reach: the update gate, the Linux glibc floor and the NSIS install
//! mode.

/// The non-comment, non-blank lines of a TOML block, sorted.
///
/// `header` must be the exact table line; the block ends at the next table.
fn table_body(toml_src: &str, header: &str) -> Vec<String> {
    let Some(start) = toml_src.find(header) else {
        return Vec::new();
    };
    let mut out: Vec<String> = toml_src[start + header.len()..]
        .lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    out.sort();
    out
}

/// web-rs is EXCLUDED from the root workspace (it targets `wasm32` and carries
/// its own lockfile), so it cannot inherit `[workspace.lints]` and restates the
/// block by hand. AGENTS.md says "keep it in sync with the root block"; nothing
/// but this test actually did. Checked per table — today `[lints.rust]`,
/// `[lints.rustdoc]` and `[lints.clippy]` (a deny or gated lint added in one
/// table but not its mirror is exactly the silent drift this test exists to
/// catch).
#[test]
fn web_rs_lint_block_matches_the_workspace_block() {
    let root = include_str!("../../../../../Cargo.toml");
    let web = include_str!("../../../web-rs/Cargo.toml");
    for (root_h, web_h) in [
        ("[workspace.lints.rust]", "[lints.rust]"),
        ("[workspace.lints.rustdoc]", "[lints.rustdoc]"),
        ("[workspace.lints.clippy]", "[lints.clippy]"),
    ] {
        let root_block = table_body(root, root_h);
        let web_block = table_body(web, web_h);
        assert!(
            !root_block.is_empty(),
            "no {root_h} block found in the root Cargo.toml — this test is checking nothing"
        );
        assert_eq!(
            root_block, web_block,
            "apps/desktop/web-rs/Cargo.toml's {web_h} has drifted from the root \
             {root_h}. web-rs is outside the workspace, so it cannot inherit \
             the block — restate it verbatim."
        );
    }
}

/// `## [X.Y.Z] - YYYY-MM-DD`, exactly — no `v` prefix, ASCII hyphen, one space.
///
/// TWO parsers depend on this and they cannot be merged (one is PowerShell in
/// `release.yml`, one is Rust in `web-rs/build.rs`), so the format contract is
/// checked here instead of by a comment in each. They already differ in
/// tolerance — the PowerShell matches `^##\s+\[` while the Rust requires a
/// single space — so a header the workflow accepts can bake empty in-app.
#[test]
fn changelog_headers_match_what_both_parsers_require() {
    let changelog = include_str!("../../../../../CHANGELOG.md");
    let mut bad: Vec<&str> = Vec::new();
    let mut releases = 0usize;
    for line in changelog
        .lines()
        .filter(|l| l.trim_start().starts_with("##"))
    {
        // Section headers inside a release (### Added, …) aren't version rows.
        if !line.starts_with("## [") {
            if line.starts_with("##") && line.contains('[') && !line.starts_with("###") {
                bad.push(line);
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("## [") else {
            bad.push(line);
            continue;
        };
        let Some((version, tail)) = rest.split_once(']') else {
            bad.push(line);
            continue;
        };
        if version.starts_with('v')
            || version.split('.').count() != 3
            || !version
                .split('.')
                .all(|p| p.chars().all(|c| c.is_ascii_digit()))
        {
            // `[Unreleased]` is the one legal non-version header.
            if version != "Unreleased" {
                bad.push(line);
            }
            continue;
        }
        releases += 1;
        // ` - YYYY-MM-DD`, ASCII hyphen both as separator and inside the date.
        let date = tail.trim();
        if !date.starts_with("- ") || date.len() != "- YYYY-MM-DD".len() {
            bad.push(line);
        }
    }
    assert!(
        bad.is_empty(),
        "CHANGELOG.md header(s) that one of the two parsers will mis-read: {bad:#?}\n\
         Required shape: `## [X.Y.Z] - YYYY-MM-DD` (no `v`, ASCII hyphen, single space)."
    );
    assert!(
        releases > 0,
        "no release headers found in CHANGELOG.md — this test is checking nothing"
    );
}

/// Every CHANGELOG entry from `[Unreleased]` down to [`CONCISE_SINCE`] is one
/// line saying what the person using the app will notice. Entries used to carry
/// a bold lede plus paragraphs of cause and fix (0.31.0 ran to ~15 000 words),
/// which buried the change in the update splash, on GitHub and in the file; that
/// detail belongs in the commit body. Releases up to and including
/// `CONCISE_SINCE` stay as shipped.
const CONCISE_SINCE: &str = "## [0.34.1]";

#[test]
fn changelog_entries_are_one_line_each() {
    const MAX_ENTRY_CHARS: usize = 120;
    const SECTIONS: &[&str] = &[
        "### Added",
        "### Changed",
        "### Fixed",
        "### Removed",
        "### Security",
    ];
    let changelog = include_str!("../../../../../CHANGELOG.md");
    let start = changelog
        .find("## [Unreleased]")
        .expect("CHANGELOG.md has no `## [Unreleased]` header");
    let end = changelog.find(CONCISE_SINCE).unwrap_or_else(|| {
        panic!(
            "CHANGELOG.md has no {CONCISE_SINCE} header — if it moved to the archive, point \
             CONCISE_SINCE at the oldest release still in CHANGELOG.md"
        )
    });
    assert!(
        start < end,
        "`## [Unreleased]` must come before {CONCISE_SINCE} in CHANGELOG.md"
    );

    let mut bad: Vec<&str> = Vec::new();
    for line in changelog[start..end].lines() {
        if line.trim().is_empty() || line.starts_with("## [") {
            continue;
        }
        let ok = if line.starts_with("###") {
            SECTIONS.contains(&line.trim_end())
        } else if let Some(entry) = line.strip_prefix("- ") {
            entry.chars().count() <= MAX_ENTRY_CHARS
        } else {
            // A wrapped continuation, a nested bullet or a paragraph.
            false
        };
        if !ok {
            bad.push(line);
        }
    }
    assert!(
        bad.is_empty(),
        "CHANGELOG.md line(s) that break the one-line entry style: {bad:#?}\n\
         Each change is a single `- ` line of at most {MAX_ENTRY_CHARS} characters under \
         {SECTIONS:?}, saying what the user will notice — no wrapped lines, nested bullets or \
         paragraphs. The cause and the fix go in the commit body \
         (docs/architecture/release-updater-demo.md, \"Writing CHANGELOG entries\")."
    );
}

/// AGENTS.md is the index every agent loads on session start, and it documents
/// its own 18 000-byte budget. It had grown past an earlier 28 000-byte one,
/// which is precisely when the file stops being an index and starts being the
/// manual it tells you not to write — so the budget is enforced rather than
/// advertised, and it was lowered once the per-subsystem elaborations moved to
/// `docs/architecture/` and the path-scoped `.claude/rules/`, and again once its
/// per-bullet doc links, repo-map tree and duplicated command lists were folded.
#[test]
fn agents_md_stays_within_its_own_budget() {
    const BUDGET: usize = 18_000;
    // Measured with `\r` stripped: git checks this file out CRLF on Windows, so
    // a raw byte count would charge the file one extra byte per line and make
    // the budget platform-dependent (it failed on windows-latest alone).
    let size = include_str!("../../../../../AGENTS.md")
        .bytes()
        .filter(|b| *b != b'\r')
        .count();
    assert!(
        size <= BUDGET,
        "AGENTS.md is {size} bytes, over its documented {BUDGET}-byte budget by {}. \
         Move the deep detail into docs/architecture/ and leave one invariant + a pointer.",
        size - BUDGET
    );
}

/// Each `.claude/rules/` file loads into every session that touches a matching
/// path, and AGENTS.md documents a size for them. Without one they grew back
/// into copies of the deep-dives they point to (one reached 20 KB). A rule file
/// keeps what an editor must know before a test says it; the rest belongs in
/// `docs/architecture/`.
#[test]
fn claude_rule_files_stay_within_their_budget() {
    /// `auth.md` has its own: a lost sign-in rule costs more than it saves.
    const BUDGET: usize = 9_000;
    const AUTH_BUDGET: usize = 10_500;
    // `include_str!` rather than a directory read, so that ci.yml's change
    // detector has to count these files as code and a rules-only PR runs this.
    let files = [
        (
            "auth.md",
            include_str!("../../../../../.claude/rules/auth.md"),
            AUTH_BUDGET,
        ),
        (
            "backend-commands-and-caches.md",
            include_str!("../../../../../.claude/rules/backend-commands-and-caches.md"),
            BUDGET,
        ),
        (
            "frontend.md",
            include_str!("../../../../../.claude/rules/frontend.md"),
            BUDGET,
        ),
        (
            "release-and-dependencies.md",
            include_str!("../../../../../.claude/rules/release-and-dependencies.md"),
            BUDGET,
        ),
        (
            "scoping-and-audit.md",
            include_str!("../../../../../.claude/rules/scoping-and-audit.md"),
            BUDGET,
        ),
    ];

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.claude/rules");
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .expect(".claude/rules is readable")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".md"))
        .collect();
    on_disk.sort();
    assert_eq!(
        on_disk,
        files.map(|(name, ..)| name),
        "a .claude/rules file was added or removed: update the list in this test"
    );

    for (name, text, budget) in files {
        // `\r` stripped for the reason given in the AGENTS.md test above.
        let size = text.bytes().filter(|b| *b != b'\r').count();
        assert!(
            size <= budget,
            ".claude/rules/{name} is {size} bytes, over its {budget}-byte budget by {}. \
             Move the detail into docs/architecture/ and leave the rule and a pointer.",
            size - budget
        );
    }
}

/// The shipped version number is stated in four places and hand-synced across
/// all of them.
///
/// `apps/desktop/src-tauri/Cargo.toml` already does the right thing
/// (`version.workspace = true`), which proves the single-source mechanism
/// exists here and is simply not applied to the rest. Cargo has no equivalent
/// for `tauri.conf.json` or for the excluded `web-rs` workspace, so the
/// remaining three genuinely are separate literals — and correctness of the
/// bump was delegated to a release *ritual* rather than to any check.
///
/// The failure mode is not cosmetic. `tauri.conf.json`'s version is what goes
/// into the bundle and into the updater's `latest.json`; the crate versions are
/// what the binaries report. A partial bump ships an installer whose update
/// metadata disagrees with the binary inside it, and the updater compares
/// versions to decide whether to offer an update at all — so a missed bump can
/// leave every existing install convinced it is already current.
///
/// The newest CHANGELOG release header is included because `web-rs/build.rs`
/// bakes that section into the in-app "What's new": a version with no matching
/// section renders an empty panel to the user.
#[test]
fn every_manifest_states_the_same_version() {
    /// First `version = "X.Y.Z"` at the start of a line, TOML-style.
    fn toml_version(src: &str) -> Option<&str> {
        src.lines()
            .map(str::trim)
            .find_map(|l| l.strip_prefix("version"))
            .and_then(|rest| rest.trim_start().strip_prefix('='))
            .and_then(|rest| rest.trim().strip_prefix('"'))
            .and_then(|rest| rest.split('"').next())
    }

    let root = toml_version(include_str!("../../../../../Cargo.toml"))
        .expect("root Cargo.toml has no [workspace.package] version");
    let web = toml_version(include_str!("../../../web-rs/Cargo.toml"))
        .expect("web-rs/Cargo.toml has no version");

    // Hand-scanned rather than parsed: this test must not pull a JSON
    // dependency into the dev tree just to read one field.
    let conf = include_str!("../../tauri.conf.json");
    let tauri = conf
        .lines()
        .find_map(|l| l.trim().strip_prefix("\"version\":"))
        .and_then(|rest| rest.trim().strip_prefix('"'))
        .and_then(|rest| rest.split('"').next())
        .expect("tauri.conf.json has no \"version\" field");

    // The newest `## [X.Y.Z]` header, skipping `[Unreleased]`.
    let changelog = include_str!("../../../../../CHANGELOG.md")
        .lines()
        .filter_map(|l| l.strip_prefix("## ["))
        .filter_map(|rest| rest.split_once(']').map(|(v, _)| v))
        .find(|v| *v != "Unreleased")
        .expect("CHANGELOG.md has no release header");

    assert_eq!(
        root, web,
        "Cargo.toml says {root}, apps/desktop/web-rs/Cargo.toml says {web}"
    );
    assert_eq!(
        root, tauri,
        "Cargo.toml says {root}, apps/desktop/src-tauri/tauri.conf.json says {tauri} — \
         tauri.conf.json is what the bundle and the updater's latest.json carry"
    );
    assert_eq!(
        root, changelog,
        "Cargo.toml says {root} but the newest CHANGELOG.md release header is {changelog} — \
         web-rs/build.rs bakes that section into the in-app \"What's new\", so a mismatch \
         ships an empty panel"
    );
}

/// The Conventional Commits scope allowlist has two copies that cannot be
/// merged: AGENTS.md documents it (the cross-agent contract every tool reads)
/// and `.claude/hooks/conventional-commit-validator.sh` enforces it (a hook
/// cannot parse prose reliably). CONTRIBUTING.md and the skills point at
/// AGENTS.md rather than carrying a third. This is what keeps the two honest.
#[test]
fn commit_scope_allowlist_agrees_between_agents_md_and_the_hook() {
    fn backticked(line: &str) -> Vec<String> {
        line.split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }
    let agents = include_str!("../../../../../AGENTS.md");
    let line = agents
        .lines()
        .find(|l| l.trim_start().starts_with("- Scopes"))
        .expect("AGENTS.md has a `- Scopes …` line under Git & version control");
    // Only the list after the explanatory parenthetical counts: the prose before
    // it may itself name a file in backticks (this test, for one).
    let list = line.rsplit_once("):").map_or(line, |(_, rest)| rest);
    let mut documented = backticked(list);
    documented.sort_unstable();

    let hook = include_str!("../../../../../.claude/hooks/conventional-commit-validator.sh");
    let start = hook
        .find("scopes = {")
        .expect("the commit validator defines `scopes = {…}`");
    let block = &hook[start..];
    let block = &block[..block.find('}').expect("scopes set closes")];
    let mut enforced: Vec<String> = block
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    enforced.sort_unstable();

    assert!(
        documented.len() >= 5,
        "parsed only {documented:?} from AGENTS.md — the line format changed and this test is \
         checking nothing"
    );
    assert_eq!(
        documented, enforced,
        "commit scope allowlist drift: AGENTS.md documents {documented:?} but conventional-commit-validator.sh enforces {enforced:?}. Change both."
    );
}

/// `web-rs/build_support.rs` — the parser `web-rs/build.rs` bakes "What's new"
/// with — mounted so the differential below runs the real `section_for`, not a
/// copy of it.
#[path = "../../../web-rs/build_support.rs"]
mod build_support;

/// The two CHANGELOG section extractors agree.
///
/// There are two, in different languages, and they are expected to produce
/// identical text for a release. This is the check that they do.
///
/// * Rust — `web-rs/build_support.rs::section_for`, bakes the in-app
///   "What's new" panel at compile time. The real function is mounted above
///   via `#[path]`, so an edit to the parser changes this differential.
/// * PowerShell — `release.yml`, fills the updater manifest's `notes` field,
///   which is what the update splash shows.
///
/// So the same release can describe itself two ways: one text in the installed
/// app, a different one in the update prompt that offered it. They drifted
/// apart in tolerance already — PowerShell matches `^##\s+\[` (any run of
/// whitespace) while Rust requires the exact `## [`, so a header written
/// `##  [1.2.3]` yields notes from one and silence from the other.
///
/// This pins agreement rather than removing the duplication: single-sourcing
/// would mean the release workflow shelling out to a Rust binary across the
/// 3-OS matrix, which costs more than it saves. `powershell_semantics` below is
/// a faithful port of the workflow's loop — if you change the workflow's
/// extraction, change this with it, and the differential over the real
/// CHANGELOG will tell you whether the two still match.
#[test]
fn both_changelog_extractors_produce_the_same_notes() {
    /// A port of `release.yml`'s loop: skip until the target header, collect
    /// until the next `## [` header, trim. Empty ⇒ the workflow substitutes its
    /// own fallback sentence, which is `None` here.
    fn powershell_semantics(changelog: &str, version: &str) -> Option<String> {
        fn is_header(l: &str) -> Option<&str> {
            let t = l.strip_prefix("##")?;
            if !t.starts_with(char::is_whitespace) {
                return None;
            }
            let rest = t.trim_start();
            rest.starts_with('[').then_some(rest)
        }
        let mut collecting = false;
        let mut buf: Vec<&str> = Vec::new();
        for line in changelog.lines() {
            if let Some(rest) = is_header(line) {
                if collecting {
                    break;
                }
                if rest.starts_with(&format!("[{version}]")) {
                    collecting = true;
                }
                continue;
            }
            if collecting {
                buf.push(line);
            }
        }
        let body = buf.join("\n").trim().to_string();
        (!body.is_empty()).then_some(body)
    }

    let changelog = include_str!("../../../../../CHANGELOG.md");

    // Every released version in the repo's own CHANGELOG, plus the shapes that
    // have historically differed.
    let mut versions: Vec<String> = changelog
        .lines()
        .filter_map(|l| l.strip_prefix("## ["))
        .filter_map(|r| r.split_once(']'))
        .map(|(v, _)| v.to_string())
        .collect();
    assert!(
        versions.len() > 3,
        "found {} version headers — the differential would be near-vacuous",
        versions.len()
    );
    versions.push("9.9.9-absent".into());

    for v in &versions {
        assert_eq!(
            build_support::section_for(changelog, v),
            powershell_semantics(changelog, v),
            "the in-app 'What's new' panel and the updater's release notes would show DIFFERENT \
             text for {v}. One is baked by web-rs/build_support.rs, the other by release.yml — \
             reconcile them."
        );
    }

    // The known tolerance gap, pinned as a fixture so it stays a deliberate
    // decision rather than a surprise: a two-space header is legal to the
    // workflow and invisible to the bake. `changelog_headers_match_what_both_
    // parsers_require` is what keeps it out of the real file.
    let sloppy = "##  [1.2.3] - 2026-01-01\n\n- note\n";
    assert_eq!(build_support::section_for(sloppy, "1.2.3"), None);
    assert_eq!(
        powershell_semantics(sloppy, "1.2.3"),
        Some("- note".to_string()),
        "if this stops differing, the header-format rule can be relaxed"
    );
}

/// The frontend lint gate also compiles the SHIPPED configuration: release
/// profile, no features. Code under `cfg(not(any(debug_assertions, feature =
/// "demo")))` is compiled by nothing else before a tag (`web-build` is debug,
/// the Pages build is demo), which is how v0.37.2's first cut failed to compile
/// on all three release legs after every PR check had passed.
#[test]
fn web_clippy_also_lints_the_shipped_configuration() {
    let justfile = include_str!("../../../../../justfile");
    let body: Vec<&str> = justfile
        .lines()
        .skip_while(|line| *line != "web-clippy:")
        .skip(1)
        .take_while(|line| line.starts_with("    "))
        .collect();
    assert!(
        !body.is_empty(),
        "no `web-clippy:` recipe body found in the justfile"
    );
    assert!(
        body.iter().any(|line| line.contains("--release")
            && line.contains("wasm32-unknown-unknown")
            && line.contains("-D warnings")
            && !line.contains("--features")),
        "`just web-clippy` no longer lints the release, feature-less frontend build; \
         release-only code would then first be compiled by release.yml: {body:?}"
    );
}

/// `verify-full` runs every gate CI runs.
///
/// The recipe's own comment promises "full CI parity", and it is what a
/// contributor runs before opening a PR. It was missing `web-itest-size` — the
/// per-shard wasm ceiling the whole GUI-test sharding strategy depends on — so a
/// shard that had grown past the limit passed locally and failed in CI, which is
/// precisely the round trip the recipe exists to avoid.
///
/// Derived from `ci.yml` rather than listed here, so adding a gate to CI without
/// adding it to `verify-full` fails immediately instead of at someone's next PR.
#[test]
fn verify_full_runs_every_gate_ci_runs() {
    let justfile = include_str!("../../../../../justfile");
    let ci = include_str!("../../../../../.github/workflows/ci.yml");

    /// The dependency list on a recipe's header line: `name: dep1 dep2`.
    fn deps<'a>(justfile: &'a str, recipe: &str) -> Vec<&'a str> {
        justfile
            .lines()
            .find(|l| l.starts_with(&format!("{recipe}:")))
            .and_then(|l| l.split_once(':'))
            .map(|(_, rest)| rest.split_whitespace().collect())
            .unwrap_or_default()
    }

    let mut covered: Vec<&str> = deps(justfile, "verify-full");
    assert!(
        !covered.is_empty(),
        "verify-full has no dependencies — did the recipe move or get renamed?"
    );
    // One level of expansion is enough: `_verify-core` is the only aggregate
    // `verify-full` depends on.
    for agg in covered.clone() {
        covered.extend(deps(justfile, agg));
    }

    // Recipes CI invokes that are not gates `verify-full` should run. Empty:
    // every `just` recipe CI runs is a gate contributors should be able to run
    // too. It previously held `triggered`, which was never a recipe at all —
    // the scan below matched `just ` anywhere on a line, so the phrase "the run
    // it just triggered" in a comment at the top of ci.yml read as an
    // invocation. An allowlist entry papered over a detector bug, which is the
    // failure mode this suite exists to avoid.
    const NOT_A_GATE: &[&str] = &[];

    let mut missing: Vec<&str> = Vec::new();
    let mut invocations = 0usize;
    for line in ci.lines() {
        // Only a real invocation counts: `run: just <recipe>`, or `just
        // <recipe>` at the start of a line inside a `run: |` block. Matching
        // `just ` anywhere also matched English.
        let trimmed = line.trim_start();
        let Some(rest) = trimmed
            .strip_prefix("run: just ")
            .or_else(|| trimmed.strip_prefix("just "))
        else {
            continue;
        };
        let recipe: &str = rest
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_matches(|c: char| !(c.is_alphanumeric() || c == '-'));
        if recipe.is_empty() || NOT_A_GATE.contains(&recipe) {
            continue;
        }
        invocations += 1;
        if !covered.contains(&recipe) && !missing.contains(&recipe) {
            missing.push(recipe);
        }
    }
    assert!(
        // fmt-check, clippy, test, doc, web-fmt-check, web-clippy, web-test,
        // web-build, web-doc, web-itest, web-itest-size, audit, web-audit,
        // deny, web-deny. A scan finding far fewer has stopped recognising
        // the shape.
        invocations >= 10,
        "the scan found only {invocations} `just` invocation(s) in ci.yml — the recipe detector \
         is broken, and a parity rule that sees no gates passes vacuously"
    );
    missing.sort_unstable();
    assert!(
        missing.is_empty(),
        "ci.yml runs gate(s) `verify-full` does not: {missing:?}\n\
         `verify-full` documents itself as full CI parity and is what contributors run before \
         opening a PR. Add them to the recipe, or add them to NOT_A_GATE with a reason if they \
         are helpers rather than checks."
    );
}

/// The CI change detector must not classify as docs a file a test here pins.
///
/// ci.yml's `changes` job skips `just test` when a diff is docs-only (`*.md`,
/// `docs/`, `.claude/`, …) — yet AGENTS.md, CHANGELOG.md, README.md, an
/// architecture doc and the commit hook are all `include_str!`d by these tests.
/// A PR touching only one of them merged green with the test that pins it
/// skipped, and the failure surfaced on the next unrelated code PR (or, for the
/// CHANGELOG header, at release time). The detector therefore carries an
/// exceptions arm ahead of its docs arm.
///
/// Derived, not listed: every `include_str!` under `tests/` is resolved, and each
/// path the docs arm would match must also be matched by the exceptions arm. So
/// a new test that pins another doc fails here until the detector learns it.
#[test]
fn docs_only_ci_detector_runs_the_tests_that_pin_docs() {
    use std::path::{Path, PathBuf};

    let ci = include_str!("../../../../../.github/workflows/ci.yml");
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo = manifest
        .join("../../..")
        .canonicalize()
        .expect("repo root resolves");

    /// A `case` arm's patterns: the text before `)`, split on `|`.
    fn arm_patterns(line: &str) -> Vec<&str> {
        line.trim()
            .split_once(')')
            .map(|(pats, _)| pats.split('|').map(str::trim).collect())
            .unwrap_or_default()
    }
    /// The subset of shell `case` globbing the detector uses: a leading `*` is a
    /// suffix match, a trailing `*` a prefix match (`*` crosses `/` in `case`),
    /// anything else exact.
    fn glob(pattern: &str, path: &str) -> bool {
        if let Some(suffix) = pattern.strip_prefix('*') {
            path.ends_with(suffix)
        } else if let Some(prefix) = pattern.strip_suffix('*') {
            path.starts_with(prefix)
        } else {
            path == pattern
        }
    }

    // The exceptions arm (`… ) code=true ;;`, not the `*)` catch-all) and the
    // docs arm (`… ) : ;;`).
    let exceptions = ci
        .lines()
        .map(str::trim)
        .find(|l| l.ends_with(") code=true ;;") && !l.starts_with("*)"))
        .map(arm_patterns)
        .unwrap_or_default();
    let docs = ci
        .lines()
        .map(str::trim)
        .find(|l| l.contains(") : ;;"))
        .map(arm_patterns)
        .unwrap_or_default();
    assert!(
        !exceptions.is_empty(),
        "ci.yml's change detector has no exceptions arm (`<paths>) code=true ;;` ahead of the \
         docs arm) — the rule below would pass vacuously"
    );
    assert!(
        !docs.is_empty(),
        "ci.yml's change detector docs arm (`<globs>) : ;;`) not found — did the detector move?"
    );

    // Every `.rs` under tests/, recursively (same walk as `sources.rs`).
    let mut sources: Vec<PathBuf> = Vec::new();
    let mut stack = vec![manifest.join("tests")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                sources.push(path);
            }
        }
    }

    let needle = concat!("include_str", "!(");
    let mut pinned_docs: Vec<String> = Vec::new();
    for file in &sources {
        let src = std::fs::read_to_string(file).expect("test source is readable");
        // Comments may mention the macro; only code pins a file.
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut rest = code.as_str();
        while let Some(at) = rest.find(needle) {
            rest = rest[at + needle.len()..].trim_start();
            let Some(lit) = rest.strip_prefix('"') else {
                continue;
            };
            let Some(end) = lit.find('"') else {
                break;
            };
            let target = file
                .parent()
                .expect("a source file has a parent")
                .join(&lit[..end]);
            rest = &lit[end + 1..];
            let Ok(abs) = target.canonicalize() else {
                continue;
            };
            let Ok(rel) = abs.strip_prefix(&repo) else {
                continue;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            if docs.iter().any(|p| glob(p, &rel)) && !pinned_docs.contains(&rel) {
                pinned_docs.push(rel);
            }
        }
    }
    pinned_docs.sort();
    assert!(
        // AGENTS.md, CHANGELOG.md, README.md, caching-and-search.md and the
        // commit hook today. Far fewer means the scan stopped seeing the pins.
        pinned_docs.len() >= 4,
        "found only {pinned_docs:?} docs-classified file(s) pinned by `include_str!` under tests/ \
         — the scan is broken, and this rule would pass vacuously"
    );

    let unguarded: Vec<&String> = pinned_docs
        .iter()
        .filter(|path| !exceptions.iter().any(|p| glob(p, path)))
        .collect();
    assert!(
        unguarded.is_empty(),
        "these files are `include_str!`d by a test yet ci.yml's change detector classifies them \
         as docs, so a PR touching only them skips `just test`: {unguarded:?}\n\
         Add each to the detector's exceptions arm (`… ) code=true ;;`, ahead of the docs arm) \
         in .github/workflows/ci.yml."
    );
}

/// The documented opt-out and the MSI / .deb / .rpm formats are honoured only
/// if both updater commands, and `--test-updater`'s `fetch_and_verify`, ask
/// `update_gate` BEFORE they touch the updater plugin — building the updater
/// (`app.updater()`, or `app.updater_builder()` to give its client a transfer
/// budget) is the first step towards the release endpoint. The gate was once
/// documented but never read by either command.
#[test]
fn updater_commands_consult_the_update_gate_before_the_network() {
    let commands = super::sources::command_functions();
    for name in ["check_for_update", "perform_update", "fetch_and_verify"] {
        let cmd = commands.iter().find(|c| c.name == name).unwrap_or_else(|| {
            panic!(
                "updater function `{name}` not found under src/commands — renamed? Update this \
                     rule rather than letting it pass vacuously"
            )
        });
        let gate = cmd.body.find("update_gate(").unwrap_or_else(|| {
            panic!(
                "`{name}` never calls `update_gate()`: the auto-update opt-out and the \
                 MSI/.deb gate would be ignored"
            )
        });
        // The FIRST touch of the plugin, whichever spelling: a body that kept
        // a late `.updater_builder(` but grew an early `.updater()` must fail.
        let network = [".updater()", ".updater_builder("]
            .into_iter()
            .filter_map(|needle| cmd.body.find(needle))
            .min()
            .unwrap_or_else(|| {
                panic!(
                    "`{name}` no longer calls `.updater()` or `.updater_builder(` — the \
                     scan cannot place the gate"
                )
            });
        assert!(
            gate < network,
            "`{name}` builds the updater before `update_gate()`: an opted-out or \
             externally managed install would still contact the release endpoint"
        );
    }
}

/// Auto-update is interactive (AGENTS.md): only the UpdateSplash's click
/// handler may install. A launch-time `perform_update` — or a second installer
/// path in the backend — would reintroduce the silent install.
#[test]
fn only_the_update_splash_installs_an_update() {
    let callers: Vec<String> = super::sources::web_modules()
        .into_iter()
        .filter(|(path, src)| path != "bindings/updater.rs" && src.contains("perform_update("))
        .map(|(path, _)| path)
        .collect();
    assert_eq!(
        callers,
        vec!["components/update_splash.rs".to_string()],
        "only the UpdateSplash may call `perform_update`: any other caller can install \
         without the operator's click"
    );
    let splash = super::sources::web_modules()
        .into_iter()
        .find(|(path, _)| path == "components/update_splash.rs")
        .map(|(_, src)| src)
        .expect("update_splash.rs");
    let handler = splash.find("let do_update").expect(
        "UpdateSplash no longer defines `do_update` — renamed? Update this rule rather than \
         letting it pass vacuously",
    );
    let call = splash.find("updater::perform_update(").expect(
        "UpdateSplash no longer calls `updater::perform_update(` — renamed? Update this rule \
         rather than letting it pass vacuously",
    );
    assert!(
        handler < call,
        "`perform_update` must be called from inside the `do_update` click handler"
    );
    assert!(
        splash.contains("on_click=Box::new(do_update)"),
        "`do_update` must be the Update button's click handler, not run on mount"
    );

    let installers: Vec<String> = super::sources::commands()
        .into_iter()
        .filter(|c| c.body.contains("download_and_install"))
        .map(|c| c.name.to_string())
        .collect();
    assert_eq!(
        installers,
        vec!["perform_update".to_string()],
        "only the `perform_update` command may download and install an update"
    );
    // `.install(` takes bytes fetched earlier, as `--test-updater` holds them.
    let count = |call: &str| -> usize {
        super::sources::command_modules()
            .iter()
            .map(|(_, src)| src.matches(call).count())
            .sum()
    };
    assert_eq!(
        (count(".download_and_install("), count(".install(")),
        (1, 0),
        "the one call under src/commands that installs is `.download_and_install(` in \
         `perform_update`"
    );
}

/// glibc symbol versions bind to the BUILD host's libc, so the Linux release
/// runner IS the oldest distro the AppImage/.deb can start on. A floating
/// `ubuntu-latest` silently raised the floor to glibc 2.38; the pin, the
/// guard's floor and the README's stated floor must move together.
#[test]
fn the_linux_release_leg_is_pinned_to_its_glibc_floor() {
    let release = include_str!("../../../../../.github/workflows/release.yml");
    assert!(
        release_job("build").contains(&"- os: ubuntu-22.04"),
        "release.yml's Linux matrix leg must build on ubuntu-22.04 (glibc 2.35), the floor the \
         README documents"
    );
    assert!(
        !release.contains("- os: ubuntu-latest"),
        "a release matrix leg builds on floating ubuntu-latest: its glibc floor moves with \
         GitHub's runner image"
    );
    assert!(
        release.contains("GLIBC_FLOOR: \"2.35\""),
        "release.yml lost the objdump guard that fails a build needing glibc newer than 2.35"
    );
    let readme = include_str!("../../../../../README.md");
    assert!(
        readme.contains("glibc 2.35"),
        "README no longer states the Linux glibc floor (2.35) the release leg is pinned to"
    );
}

/// release.yml starts each build and has it fetch and verify a real update: in
/// `update-test`, and for macOS in `build` itself, with `update-test-macos` for
/// when that fails. This refuses the likeliest changes that would leave the run
/// green while it proves less: a platform left out, a step that can be skipped
/// or cannot fail, no try with a changed file, or a feed or key other than the
/// users'.
#[test]
fn every_release_tests_that_its_builds_can_update_themselves() {
    let build = release_job("build");
    let test = release_job("update-test");
    let fresh_mac = release_job("update-test-macos");
    let legs = |job: &[&'static str]| -> Vec<&'static str> {
        job.iter()
            .copied()
            .filter(|e| e.starts_with("- os: ") || e.starts_with("artifact: "))
            .collect()
    };
    let mac = ["- os: macos-latest", "artifact: macos"];
    let build_legs = legs(&build);
    assert!(mac.iter().all(|entry| build_legs.contains(entry)));
    let others: Vec<_> = build_legs
        .into_iter()
        .filter(|entry| !mac.contains(entry))
        .collect();
    assert_eq!(
        legs(&test),
        others,
        "`update-test` must start the bundle of every `build` leg but macOS, on the same runner \
         image"
    );

    // With pipefail (`shell: bash`), so an app that fails is not hidden by `tee`.
    // An app that says nothing and exits 0 has proven nothing.
    let unless_the_build_did = "if: needs.build.outputs.macos_update_tested != 'true'";
    for (name, job, needed) in [
        (
            "update-test",
            &test,
            vec![
                "needs: build",
                "shell: bash",
                "\"${app[@]}\" --test-updater | tee out.txt",
                "grep '^updater OK' out.txt",
            ],
        ),
        (
            "update-test-macos",
            &fresh_mac,
            vec![
                "needs: build",
                unless_the_build_did,
                "runs-on: macos-latest",
                "name: bundle-macos",
                "shell: bash",
                "azapptoolkit.app/Contents/MacOS/desktop --test-updater | tee out.txt",
                "grep '^updater OK' out.txt",
            ],
        ),
    ] {
        for needed in needed {
            assert!(job.contains(&needed), "`{name}` lost `{needed}`");
        }
        for entry in job {
            let key = entry.trim_start_matches("- ");
            assert!(
                *entry == unless_the_build_did
                    || !key.starts_with("if:") && !key.starts_with("continue-on-error:"),
                "`{name}` has `{entry}`: it must run, and count, on every release"
            );
        }
    }

    // The step in `build` may fail, so only its `true` may stand for a pass: in
    // one place, straight after the app said OK, away from the build tree.
    let in_order = [
        "id: update",
        "if: runner.os == 'macOS'",
        "timeout-minutes: 5",
        "shell: bash",
        "mv target \"$RUNNER_TEMP/built\"",
        "cd \"$RUNNER_TEMP/app\"",
        "if \"$app\" --test-updater | tee out.txt && grep '^updater OK' out.txt; then",
        "echo \"tested=true\" >> \"$GITHUB_OUTPUT\"",
    ];
    let mut rest = build.iter();
    for needed in in_order {
        assert!(
            rest.any(|entry| *entry == needed),
            "the macOS update test in `build` lost `{needed}`, or has it in another place"
        );
    }
    assert!(build.contains(&"macos_update_tested: ${{ steps.update.outputs.tested }}"));
    assert_eq!(
        build.iter().filter(|e| e.contains("tested=")).count(),
        1,
        "only the macOS update test may say that it passed"
    );

    assert!(
        include_str!("../../src/lib.rs").contains("arg == \"--test-updater\""),
        "lib.rs no longer handles `--test-updater`"
    );
    let body = super::sources::command_functions()
        .into_iter()
        .find(|f| f.name == "fetch_and_verify")
        .expect("`fetch_and_verify` is what `--test-updater` runs")
        .body;
    assert!(
        body.contains("bytes[0] ^= 1;") && body.contains("if update.verify(&bytes).is_ok() {"),
        "`fetch_and_verify` no longer checks that a changed file is refused"
    );
    for (module, src) in super::sources::command_modules() {
        for call in [".endpoints(", ".pubkey("] {
            assert!(
                !src.contains(call),
                "{module} calls `{call}`: the updater uses the feed and key in tauri.conf.json"
            );
        }
    }
}

/// Every permission the auth crate's scope catalog names, or what in it cannot
/// be read.
///
/// Read: each string literal whose last `/` segment is shaped like a permission
/// (words joined by dots), and the members of each `*_SCOPES` constant the
/// catalog uses. Refused, so that a scope is not missed quietly: a
/// `graph_scopes` argument that is neither a list of literals nor such a
/// constant, such a constant that is not a list of literals, and a `format!`
/// outside the three functions that put a resource in front of a name.
fn catalog_scopes(
    catalog: &str,
    constants: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    const BUILDERS: [&str; 3] = [
        "graph_scopes",
        "default_exchange_scopes",
        "resource_default_scopes",
    ];
    fn permissions(code: &str) -> impl Iterator<Item = String> {
        let word = |part: &str| {
            !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        };
        code.split('"')
            .skip(1)
            .step_by(2)
            .filter_map(|literal| literal.rsplit('/').next())
            .filter(move |name| name.contains('.') && name.split('.').all(word))
            .map(str::to_string)
    }
    /// The list opening at the start of `code`, if it holds only literals.
    fn literal_list(code: &str) -> Option<&str> {
        let (list, _) = code.strip_prefix("&[")?.split_once(']')?;
        list.split('"')
            .step_by(2)
            .all(|between| between.chars().all(|c| c.is_whitespace() || c == ','))
            .then_some(list)
    }
    let without_comments =
        |src: &str| super::sources::code_lines(src).fold(String::new(), |out, l| out + l + "\n");
    let catalog = without_comments(&super::sources::strip_tests(catalog));
    let constants = without_comments(constants);

    let mut scopes: std::collections::BTreeSet<String> = permissions(&catalog).collect();
    let named: std::collections::BTreeSet<&str> = catalog
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| word.ends_with("_SCOPES"))
        .collect();
    for name in &named {
        let list = constants
            .split_once(&format!("const {name}: &[&str] = "))
            .and_then(|(_, value)| literal_list(value))
            .ok_or(format!("{name} is not a list of literals in constants.rs"))?;
        scopes.extend(permissions(list));
    }
    for (at, call) in catalog.match_indices("graph_scopes(") {
        if catalog[..at].ends_with("fn ") {
            continue;
        }
        let argument = catalog[at + call.len()..].trim_start();
        let word = argument.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        if literal_list(argument).is_none() && !word.take(1).any(|w| named.contains(w)) {
            let argument = argument.lines().next().unwrap_or_default();
            return Err(format!("graph_scopes is called with `{argument}`"));
        }
    }
    let in_builders: usize = super::sources::functions_in(&catalog)
        .iter()
        .filter(|f| BUILDERS.contains(&f.name.as_str()))
        .map(|f| f.body.matches("format!(").count())
        .sum();
    if catalog.matches("format!(").count() != in_builders {
        return Err(format!("a `format!` outside {BUILDERS:?}"));
    }
    Ok(scopes)
}

/// [`catalog_scopes`] reads the forms the catalog uses, and refuses the ones
/// that would hide a scope from it.
#[test]
fn the_scope_scan_refuses_what_it_cannot_read() {
    const BUILDER: &str = r#"
fn graph_scopes(&self, permissions: &[&str]) -> Vec<String> {
    permissions.iter().map(|s| format!("{resource}/{s}")).collect()
}
"#;
    let constants = r#"
pub const READ_SCOPES: &[&str] = &["Directory.Read.All"];
pub const OPAQUE_SCOPES: &[&str] = &[DIRECTORY_READ];
"#;
    let scan = |body: &str| {
        catalog_scopes(
            &format!("{BUILDER}\npub fn feature(&self) -> Vec<String> {{\n    {body}\n}}\n"),
            constants,
        )
        .map(|scopes| scopes.into_iter().collect::<Vec<_>>())
    };
    for (body, scope) in [
        (
            r#"self.graph_scopes(&["User-Mail.Read.All"])"#,
            "User-Mail.Read.All",
        ),
        ("self.graph_scopes(READ_SCOPES)", "Directory.Read.All"),
        (
            r#"vec!["https://graph.microsoft.com/Sites.Read.All".to_string()]"#,
            "Sites.Read.All",
        ),
    ] {
        assert_eq!(scan(body), Ok(vec![scope.to_string()]), "{body}");
    }
    for hidden in [
        r#"vec![format!("{resource}/{}", self.extra())]"#,
        "self.graph_scopes(&[SITES_READ])",
        r#"self.graph_scopes(&["Sites.Read.All", SITES_READ])"#,
        "self.graph_scopes(&extra)",
        "self.graph_scopes(OPAQUE_SCOPES)",
        "self.graph_scopes(UNKNOWN_SCOPES)",
    ] {
        assert!(scan(hidden).is_err(), "{hidden}: {:?}", scan(hidden));
    }
}

/// The README's Permissions table and OPERATOR-ROLES.md's scope list are what
/// an admin reads before approving the app. Three scopes shipped without a row,
/// among them `RoleManagement.ReadWrite.Directory`, which can assign any Entra
/// role. Every scope [`catalog_scopes`] finds in the auth crate's catalog must
/// be in both, so a new one there fails here until they say what it is for. The
/// `.default` audiences (Key Vault, Azure, Log Analytics) are asked for from
/// other files and are not checked.
#[test]
fn the_docs_an_admin_approves_from_name_every_scope_in_the_catalog() {
    // A Windows checkout has CRLF endings; the headings below are found by `\n`.
    let unix = |text: &str| text.replace("\r\n", "\n");
    let scopes = catalog_scopes(
        &unix(include_str!(
            "../../../../../crates/azapptoolkit-auth/src/service/scopes.rs"
        )),
        &unix(include_str!(
            "../../../../../crates/azapptoolkit-core/src/constants.rs"
        )),
    )
    .unwrap_or_else(|why| panic!("scopes.rs builds a scope set this test cannot read: {why}"));
    assert!(
        scopes.len() >= 15
            && ["Directory.Read.All", "Exchange.Manage"]
                .iter()
                .all(|s| scopes.contains(*s)),
        "the scan no longer sees the catalog: {scopes:?}"
    );

    let readme = unix(include_str!("../../../../../README.md"));
    let table = readme
        .split_once("\n### Permissions\n")
        .and_then(|(_, rest)| rest.split_once("\n### "))
        .expect("README.md has a Permissions section")
        .0;
    let requested: Vec<&str> = table
        .lines()
        .filter(|line| line.starts_with('|'))
        .filter_map(|row| row.split('|').nth(2))
        .collect();
    let undocumented: Vec<&String> = scopes
        .iter()
        .filter(|scope| {
            let scope = format!("`{scope}`");
            !requested.iter().any(|cell| cell.contains(&scope))
        })
        .collect();
    assert!(
        undocumented.is_empty(),
        "README.md's Permissions table has no row for {undocumented:?}: an admin approves the app \
         from it, so say what each is for"
    );

    let roles = unix(include_str!(
        "../../../../../docs/operator-rbac/OPERATOR-ROLES.md"
    ));
    let consented = roles
        .split_once("**Delegated OAuth scopes still required**")
        .and_then(|(_, rest)| rest.split_once("\n\n"))
        .expect("OPERATOR-ROLES.md lists the delegated scopes")
        .0;
    let unlisted: Vec<&String> = scopes
        .iter()
        // Exchange's is written with its resource in front.
        .filter(|scope| {
            !consented.contains(&format!("`{scope}`")) && !consented.contains(&format!("/{scope}`"))
        })
        .collect();
    assert!(
        unlisted.is_empty(),
        "OPERATOR-ROLES.md's list of delegated OAuth scopes lacks {unlisted:?}"
    );
}

/// Tauri's default NSIS `installMode` is `currentUser`: per-user, no prompt, no
/// admin rights — what the README and release body promise, and what keeps the
/// passive `/P /UPDATE` relaunch UAC-free. Parsed, not string-matched:
/// `plugins.updater.windows.installMode` is an unrelated key of the same name.
#[test]
fn nsis_install_mode_stays_current_user() {
    for (file, src) in [
        ("tauri.conf.json", include_str!("../../tauri.conf.json")),
        (
            "updater-build.json",
            include_str!("../../updater-build.json"),
        ),
    ] {
        let conf: serde_json::Value =
            serde_json::from_str(src).unwrap_or_else(|e| panic!("{file} is not JSON: {e}"));
        let mode = &conf["bundle"]["windows"]["nsis"]["installMode"];
        assert!(
            mode.is_null() || mode == "currentUser",
            "{file} sets bundle.windows.nsis.installMode = {mode}; keep Tauri's default \
             `currentUser` (per-user, no admin, UAC-free passive updates)"
        );
    }
}

/// The `tauri-cli` version is one hand-mirrored literal in three files
/// (release.yml's `Install Tauri CLI` step and both setup scripts) plus
/// Cargo.lock's `tauri` runtime — and Dependabot bumps the lockfile weekly while
/// being blind to a `cargo install --version` string, so the CLI pin rots
/// independently of the runtime it is supposed to track. Every other
/// hand-mirrored literal here has a test; this adds the missing one.
///
/// The contract the comments state is "the newest published `tauri-cli` **at or
/// below** the locked `tauri` runtime" — patch digits may differ (upstream does
/// not cut a CLI release for every runtime patch), so this pins (a) all three
/// literals agreeing and (b) CLI `<=` runtime, nothing stricter.
#[test]
fn tauri_cli_pin_agrees_across_files_and_tracks_the_locked_runtime() {
    /// Extract the version from a `cargo install tauri-cli --locked --version
    /// "=X.Y.Z"` literal wherever it appears (workflow `run:` line, shell line,
    /// or inside a PowerShell string).
    fn cli_pin(src: &str) -> Option<&str> {
        let marker = "tauri-cli --locked --version \"=";
        let at = src.find(marker)?;
        let rest = &src[at + marker.len()..];
        rest.split('"').next()
    }

    /// Semver tuple compare; returns None for anything not `X.Y.Z`.
    fn semver(s: &str) -> Option<(u32, u32, u32)> {
        let mut parts = s.split('.');
        Some((
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        ))
    }

    let release = include_str!("../../../../../.github/workflows/release.yml");
    let setup_sh = include_str!("../../../../../scripts/setup.sh");
    let setup_ps = include_str!("../../../../../scripts/setup.ps1");
    let lock = include_str!("../../../../../Cargo.lock");

    let wf = cli_pin(release).expect("release.yml lost its `cargo install tauri-cli` step");
    let sh = cli_pin(setup_sh).expect("scripts/setup.sh lost its `cargo install tauri-cli` line");
    let ps = cli_pin(setup_ps).expect("scripts/setup.ps1 lost its `cargo install tauri-cli` line");
    assert_eq!(
        wf, sh,
        "release.yml pins tauri-cli {wf} but scripts/setup.sh pins {sh} — dev and release \
         would bundle with different CLIs"
    );
    assert_eq!(
        wf, ps,
        "release.yml pins tauri-cli {wf} but scripts/setup.ps1 pins {ps} — dev and release \
         would bundle with different CLIs"
    );

    // The locked `tauri` runtime, read from its `[[package]]` block so
    // `tauri-utils`/`tauri-plugin-*` lines cannot shadow it.
    let runtime = lock
        .split("[[package]]")
        .find(|block| block.lines().any(|l| l.trim() == "name = \"tauri\""))
        .and_then(|block| {
            block
                .lines()
                .find(|l| l.trim().starts_with("version ="))
                .map(|l| {
                    l.trim()
                        .trim_start_matches("version =")
                        .trim()
                        .trim_matches('"')
                })
        })
        .expect("Cargo.lock has no `tauri` package — where is the runtime pinned?");

    let (cli, rt) = match (semver(wf), semver(runtime)) {
        (Some(c), Some(r)) => (c, r),
        _ => panic!("unparsable versions: cli={wf} runtime={runtime}"),
    };
    assert!(
        cli <= rt,
        "tauri-cli {wf} is NEWER than the locked tauri runtime {runtime}; the release \
         workflow documents its pin as 'at or below the locked tauri runtime' — either bump \
         the runtime in Cargo.lock or lower the pin in release.yml + both setup scripts"
    );
}

/// The release workflow restores no build cache. rust-cache keys are per job
/// and `main` only ever saves `rust`, `web-*` and `analyze` caches, so a tag run's
/// `guard` and `build` jobs find none (every leg of v0.33.3–v0.34.0 logged "No
/// cache found"); what they saved went under the tag ref, which no later run
/// can restore, and each tag's ~1.7 GiB crowded main's caches out of the 10 GB
/// quota. A cache step here is pure cost, and the signed updater build is
/// better off never depending on a restored one.
#[test]
fn release_workflow_restores_no_build_cache() {
    let release = include_str!("../../../../../.github/workflows/release.yml");
    let offenders: Vec<&str> = release
        .lines()
        .filter(|l| {
            l.contains("uses:") && (l.contains("rust-cache") || l.contains("actions/cache@"))
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "release.yml restores a build cache that no tag can ever hit: {offenders:?}"
    );
    // The rule must be looking at the right file: the CI workflow DOES cache.
    let ci = include_str!("../../../../../.github/workflows/ci.yml");
    assert!(
        ci.lines()
            .any(|l| l.contains("uses:") && l.contains("rust-cache")),
        "ci.yml lost its rust-cache step, or the include path is wrong"
    );
}

/// The build matrix compiles every dependency's build script and proc-macro,
/// so it must hold neither a write token nor a persisted checkout credential:
/// with either, third-party code could replace release assets or `latest.json`.
/// Only the `release` job (which only downloads artifacts and uploads) writes
/// and signs the statement of what the run built, and the signing secrets are
/// readable only by jobs bound to the `release` environment (whose deployment
/// rule admits `v*` tags only).
#[test]
fn release_workflow_grants_write_and_secrets_only_where_needed() {
    let release = include_str!("../../../../../.github/workflows/release.yml");
    let lines: Vec<&str> = release.lines().collect();

    // Top-level permissions block is read-only.
    let top = lines
        .iter()
        .position(|l| *l == "permissions:")
        .expect("release.yml lost its top-level `permissions:` block");
    assert_eq!(
        lines.get(top + 1).map(|l| l.trim()),
        Some("contents: read"),
        "release.yml's top-level permissions must be `contents: read`; grant write per job"
    );

    let jobs = workflow_jobs(&lines, "release.yml");
    assert!(
        jobs.iter().any(|(n, _)| n == "release"),
        "no `release` job found"
    );

    for (name, body) in &jobs {
        let entries: Vec<&str> = body.iter().map(|l| yaml_entry(l)).collect();
        assert!(
            !entries.iter().any(|e| e.contains("write-all")),
            "job `{name}`: `write-all` grants every scope at once"
        );
        for grant in ["contents: write", "id-token: write", "attestations: write"] {
            assert_eq!(
                entries.contains(&grant),
                name == "release",
                "job `{name}`: `{grant}` belongs to the `release` job and to no other"
            );
        }
        for (i, l) in body.iter().enumerate() {
            if l.contains("uses: actions/checkout@") {
                let next = body[i + 1..]
                    .iter()
                    .take(3)
                    .any(|n| n.trim() == "persist-credentials: false");
                assert!(
                    next,
                    "job `{name}`: actions/checkout must set `persist-credentials: false`"
                );
            }
        }
        let reads_signing_key = body
            .iter()
            .any(|l| l.contains("secrets.TAURI_UPDATER_PRIVATE_KEY"));
        if reads_signing_key {
            assert!(
                body.iter().any(|l| l.trim() == "environment: release"),
                "job `{name}` reads the updater signing key but is not bound to the `release` \
                 environment"
            );
        }
    }
}

/// The entries of one release.yml job ([`yaml_entry`]).
fn release_job(name: &str) -> Vec<&'static str> {
    let lines: Vec<&str> = include_str!("../../../../../.github/workflows/release.yml")
        .lines()
        .collect();
    let (_, body) = workflow_jobs(&lines, "release.yml")
        .into_iter()
        .find(|(job, _)| job == name)
        .unwrap_or_else(|| panic!("release.yml has no `{name}` job"));
    body.into_iter().map(yaml_entry).collect()
}

/// Split a workflow's `jobs:` section into `(job name, body lines)` pairs: a job
/// is a two-space-indented `name:` key, and its body runs to the next one.
fn workflow_jobs<'a>(lines: &[&'a str], file: &str) -> Vec<(String, Vec<&'a str>)> {
    let jobs_at = lines
        .iter()
        .position(|l| *l == "jobs:")
        .unwrap_or_else(|| panic!("{file} lost `jobs:`"));
    let mut jobs: Vec<(String, Vec<&'a str>)> = Vec::new();
    for l in &lines[jobs_at + 1..] {
        let is_job_key = l.starts_with("  ")
            && !l.starts_with("   ")
            && l.trim_end().ends_with(':')
            && !l.trim_start().starts_with('#');
        if is_job_key {
            jobs.push((l.trim().trim_end_matches(':').to_string(), Vec::new()));
        } else if let Some((_, body)) = jobs.last_mut() {
            body.push(l);
        }
    }
    jobs
}

/// One workflow line with any trailing `# comment` and surrounding whitespace
/// removed, so `pages: write # why` still reads as the grant it is.
fn yaml_entry(line: &str) -> &str {
    line.split(" #").next().unwrap_or(line).trim()
}

/// The entries of the top-level `permissions:` mapping: every indented,
/// non-blank, non-comment line that follows it, up to the next top-level key.
fn top_level_permissions<'a>(lines: &[&'a str], file: &str) -> Vec<&'a str> {
    let top = lines
        .iter()
        .position(|l| *l == "permissions:")
        .unwrap_or_else(|| panic!("{file} lost its top-level `permissions:` block"));
    lines[top + 1..]
        .iter()
        .take_while(|l| l.trim().is_empty() || l.starts_with(' '))
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| yaml_entry(l))
        .collect()
}

/// The Pages `build` job compiles both Rust trees — every dependency's build
/// script and proc-macro — so it must hold neither the Pages write token (which
/// also edits the site's settings) nor an OIDC token (which any federated
/// credential trusting this repo would accept). Only `deploy`, which runs no
/// third-party code, may carry `pages: write` + `id-token: write` (the same
/// split #293 gave release.yml), and no job may take `write-all` or persist
/// its checkout token.
#[test]
fn pages_workflow_grants_the_deploy_token_only_to_the_deploy_job() {
    let pages = include_str!("../../../../../.github/workflows/pages.yml");
    let lines: Vec<&str> = pages.lines().collect();

    assert_eq!(
        top_level_permissions(&lines, "pages.yml"),
        ["contents: read"],
        "pages.yml's top-level permissions must be exactly `contents: read`; grant write per job"
    );

    let jobs = workflow_jobs(&lines, "pages.yml");
    assert!(
        jobs.iter().any(|(n, _)| n == "deploy"),
        "no `deploy` job found"
    );
    for (name, body) in &jobs {
        let entries: Vec<&str> = body.iter().map(|l| yaml_entry(l)).collect();
        assert!(
            !entries.iter().any(|e| e.contains("write-all")),
            "job `{name}`: `write-all` grants every scope at once"
        );
        for grant in ["pages: write", "id-token: write"] {
            assert_eq!(
                entries.contains(&grant),
                name == "deploy",
                "job `{name}`: only the `deploy` job may hold `{grant}`"
            );
        }
        for (i, l) in body.iter().enumerate() {
            if l.contains("uses: actions/checkout@") {
                let next = body[i + 1..]
                    .iter()
                    .take(3)
                    .any(|n| n.trim() == "persist-credentials: false");
                assert!(
                    next,
                    "job `{name}`: actions/checkout must set `persist-credentials: false`"
                );
            }
        }
    }
}

/// Branch protection requires ONE frontend check, `Frontend (Leptos/WASM)`: the
/// `web` job, which runs nothing itself and passes only when every `web-*` job
/// did. A `web-*` job missing from its `needs` could fail and still merge. So
/// could every one of them without `always()`: a job whose `needs` failed is
/// skipped, and a skipped job satisfies its required check.
#[test]
fn the_frontend_check_covers_every_frontend_job() {
    let ci = include_str!("../../../../../.github/workflows/ci.yml");
    let lines: Vec<&str> = ci.lines().collect();
    let jobs = workflow_jobs(&lines, "ci.yml");

    let parts: Vec<&str> = jobs
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| name.starts_with("web-"))
        .collect();
    assert!(
        parts.len() >= 3,
        "found only {parts:?} as `web-*` jobs in ci.yml; were they renamed? This rule finds \
         them by that prefix"
    );

    let (_, body) = jobs
        .iter()
        .find(|(name, _)| name == "web")
        .expect("ci.yml lost its `web` job, the required `Frontend (Leptos/WASM)` check");
    let entries: Vec<&str> = body.iter().map(|l| yaml_entry(l)).collect();
    assert!(
        entries.contains(&"name: Frontend (Leptos/WASM)"),
        "branch protection requires a check named exactly `Frontend (Leptos/WASM)`; under any \
         other name it never reports and every PR stays blocked"
    );
    let needs: Vec<&str> = entries
        .iter()
        .find_map(|e| e.strip_prefix("needs: [")?.strip_suffix(']'))
        .expect("the `web` job has no `needs: [...]` list")
        .split(',')
        .map(str::trim)
        .collect();
    for job in parts.iter().chain(&["changes"]) {
        assert!(
            needs.contains(job),
            "job `{job}` is not in the `web` job's `needs`, so its failure would not block a merge"
        );
    }
    assert!(
        entries.contains(
            &"if: always() && github.event_name != 'schedule' && needs.changes.outputs.code != 'false'"
        ),
        "the `web` job must run whenever a frontend job failed, the run was cancelled, or the \
         change detector died without an answer (hence `!= 'false'`): in each of those a \
         narrower `if:` skips it, and a skipped required check counts as passed"
    );
    for (name, body) in jobs
        .iter()
        .filter(|(n, _)| n == "web" || n.starts_with("web-"))
    {
        assert!(
            !body
                .iter()
                .any(|l| yaml_entry(l).starts_with("continue-on-error")),
            "job `{name}`: `continue-on-error` reports a failure as `success`"
        );
    }
    assert!(
        entries.contains(&"RESULTS: ${{ join(needs.*.result, ' ') }}")
            && entries.contains(&"if [ \"$result\" != success ]; then exit 1; fi"),
        "the `web` job no longer fails on a `needs` result other than `success`"
    );
}

/// Only a PR's runs share a group, so only a PR's run is cancelled by a newer
/// one. With one group for the branch, each merge to `main` cancelled the run of
/// the merge before it, and that commit never got its verdict. The `release` and
/// `land` skills rely on it too: a re-run on `main` cancels nothing.
#[test]
fn a_newer_run_cancels_only_a_pull_requests_run() {
    let ci = include_str!("../../../../../.github/workflows/ci.yml");
    let block: Vec<&str> = ci
        .lines()
        .skip_while(|l| *l != "concurrency:")
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .map(yaml_entry)
        .collect();
    assert_eq!(
        block,
        [
            "group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}",
            "cancel-in-progress: true",
        ],
        "ci.yml's concurrency group must be the PR for a pull request and the run itself for \
         every other event"
    );
}

/// `workflow_run` finds a workflow by its `name:`, and a name nothing has is no
/// error: a rename would end the retries without a word.
#[test]
fn the_retry_workflow_watches_every_workflow_that_needs_a_mac() {
    let name = |yaml: &'static str| {
        yaml.lines()
            .find_map(|l| l.strip_prefix("name: "))
            .expect("a workflow lost its `name:`")
    };
    let ci = name(include_str!("../../../../../.github/workflows/ci.yml"));
    let release = name(include_str!("../../../../../.github/workflows/release.yml"));
    let watched = include_str!("../../../../../.github/workflows/retry-macos.yml")
        .lines()
        .map(yaml_entry)
        .find(|l| l.starts_with("workflows:"))
        .expect("retry-macos.yml lost its `workflows:`");
    assert!(
        watched.starts_with(&format!("workflows: [{ci}, {release}]")),
        "retry-macos.yml must watch `{ci}` and `{release}`, not `{watched}`"
    );
}

/// `retry-macos.yml` runs on `workflow_run`: main's copy of the file, with a
/// token that can write, also when the run it answers came from a fork. It is
/// safe only while it runs none of that run's code and never splices one of its
/// values (a branch name is the author's to choose) into the script.
#[test]
fn the_retry_workflow_runs_no_code_from_the_run_it_retries() {
    let retry = include_str!("../../../../../.github/workflows/retry-macos.yml");
    let lines: Vec<&str> = retry.lines().collect();
    assert_eq!(
        top_level_permissions(&lines, "retry-macos.yml"),
        ["actions: write", "checks: read", "pull-requests: read"],
        "retry-macos.yml needs exactly these grants"
    );

    let jobs = workflow_jobs(&lines, "retry-macos.yml");
    assert_eq!(jobs.len(), 1, "retry-macos.yml has one job");
    let (_, body) = &jobs[0];
    let entries: Vec<&str> = body.iter().map(|l| yaml_entry(l)).collect();
    assert!(
        !entries
            .iter()
            .any(|e| e.contains("uses:") || e.starts_with("permissions:")),
        "retry-macos.yml must check out nothing, use no action and widen no grant"
    );
    let script = entries
        .iter()
        .position(|e| *e == "run: |")
        .expect("retry-macos.yml lost its `run: |` step");
    assert!(
        !entries[script..].iter().any(|e| e.contains("${{")),
        "retry-macos.yml's script takes event values through `env`, never spliced in"
    );
}
