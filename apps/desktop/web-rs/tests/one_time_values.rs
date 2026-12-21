//! Pins the one-time value rule: a call whose reply can carry a secret or
//! private key that Entra returns once is made through `OneTimeValue::mint`
//! (`src/hooks/one_time.rs`), which holds its view until the value is dismissed
//! and speaks up when the reply lands after the view is gone. A plain
//! `use_command` runner drops such a reply without a word, leaving a live
//! credential nobody can use.
//!
//! Which calls those are is derived, not listed. The shared crates hand-write
//! `Debug` for every type that carries a secret, printing `<redacted>`; a
//! struct or enum holding one of those carries it too; and a binding that
//! returns one is in scope. So a new create command is caught by its DTO, and
//! has to go through `mint` or say in [`NOT_ONE_TIME`] why its value is not lost
//! with the view.
//!
//! Runs natively under `just web-test`; gated off for wasm32 because it reads
//! the filesystem.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// `(type, why its secret field is always empty when it is read back)`. Graph
/// never returns a stored secret's text, so these do not pass the property on.
const READ_BACK: &[(&str, &str)] = &[
    (
        "Application",
        "its passwordCredentials are metadata: Graph returns secretText as null on every read",
    ),
    (
        "ServicePrincipal",
        "its passwordCredentials are metadata: Graph returns secretText as null on every read",
    ),
    (
        "EnterpriseApplicationDto",
        "copies the passwordCredentials of a ServicePrincipal that was read",
    ),
];

/// `(binding, why a reply lost with its view loses nothing for good)`.
const NOT_ONE_TIME: &[(&str, &str)] = &[
    (
        "kv_get_secret",
        "reads a value the vault keeps; it can be revealed again",
    ),
    (
        "create_application",
        "returns a secret only when asked for one, which no view does \
         (`no_view_asks_a_plain_create_for_a_secret`)",
    ),
    (
        "get_sso_config",
        "reads the settings of an existing app, whose summary has no secret",
    ),
    (
        "restore_tenant",
        "the restore card is kept alive across pages, holds its report until Done, guards \
         Sign Out through `dr_unsaved_secrets` and reports a report it could not keep",
    ),
];

fn web_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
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
    out.sort();
}

/// The file's source without whole-line comments (doc comments name types).
fn read(file: &Path) -> String {
    fs::read_to_string(file)
        .unwrap_or_else(|e| panic!("read {}: {e}", file.display()))
        .replace("\r\n", "\n")
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The byte index just past the `close` that matches the `open` before `from`,
/// skipping string literals.
fn matching(src: &str, from: usize, open: u8, close: u8) -> usize {
    let bytes = src.as_bytes();
    let (mut depth, mut i) = (1i32, from);
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b if b == open => depth += 1,
            b if b == close => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i.min(src.len())
}

fn words(src: &str) -> impl Iterator<Item = &str> {
    src.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

/// `(name, body)` of every block opened by `prefix Name … {` in `src`.
fn blocks(src: &str, prefix: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = src[from..].find(prefix) {
        let start = from + at + prefix.len();
        from = start;
        let Some(name) = words(&src[start..]).next() else {
            continue;
        };
        // A unit or tuple struct has no named fields to read.
        let Some(open) = src[start..].find(['{', ';']) else {
            continue;
        };
        if src.as_bytes()[start + open] == b';' {
            continue;
        }
        let body = start + open + 1;
        let end = matching(src, body, b'{', b'}');
        out.push((name.to_string(), src[body..end].to_string()));
    }
    out
}

/// The types of the shared crates that can carry a secret: those whose
/// hand-written `Debug` redacts a field, and every struct or enum that holds
/// one.
fn secret_carriers() -> BTreeSet<String> {
    let crates = web_root().join("../../../crates");
    let mut files = Vec::new();
    for name in ["azapptoolkit-core", "azapptoolkit-dto"] {
        rust_files(&crates.join(name).join("src"), &mut files);
    }
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut carriers = BTreeSet::new();
    for file in &files {
        let src = read(file);
        types.extend(blocks(&src, "pub struct "));
        types.extend(blocks(&src, "pub enum "));
        for (name, body) in blocks(&src, "Debug for ") {
            if body.contains("<redacted>") {
                carriers.insert(name);
            }
        }
    }
    let direct = carriers.len();
    loop {
        let more: Vec<String> = types
            .iter()
            .filter(|(name, fields)| {
                !carriers.contains(*name)
                    && !READ_BACK.iter().any(|(t, _)| t == name)
                    && words(fields).any(|w| carriers.contains(w))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        carriers.extend(more);
    }
    for (name, _) in READ_BACK {
        assert!(
            types
                .get(*name)
                .is_some_and(|fields| words(fields).any(|w| carriers.contains(w))),
            "`{name}` no longer holds a secret-carrying type; drop it from READ_BACK"
        );
    }
    // A scan that silently matched nothing would pass forever.
    for known in [
        "PasswordCredential",
        "GeneratedCertificateResult",
        "OidcSsoSummary",
    ] {
        assert!(
            carriers.contains(known),
            "{known} is no longer seen as carrying a secret; has the `<redacted>` Debug moved?"
        );
    }
    assert!(
        carriers.len() > direct,
        "no type holds a secret-carrying one; has the field scan broken?"
    );
    carriers
}

/// The binding functions whose reply can carry a secret.
fn secret_bindings() -> BTreeSet<String> {
    let carriers = secret_carriers();
    let mut files = Vec::new();
    rust_files(&web_root().join("src/bindings"), &mut files);
    let mut out = BTreeSet::new();
    for file in &files {
        let src = read(file);
        let mut from = 0;
        while let Some(at) = src[from..].find("pub async fn ") {
            let start = from + at + "pub async fn ".len();
            from = start;
            let name = words(&src[start..]).next().expect("a function name");
            let args = start + src[start..].find('(').expect("an argument list") + 1;
            let after = matching(&src, args, b'(', b')');
            let returns = &src[after..after + src[after..].find('{').expect("a body")];
            if words(returns).any(|w| carriers.contains(w)) {
                out.insert(name.to_string());
            }
        }
    }
    out
}

/// The app's own source: everything but the bindings themselves and the mocks.
fn app_sources() -> Vec<(String, String)> {
    let root = web_root().join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files
        .iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&root)
                .unwrap_or(f)
                .to_string_lossy()
                .replace('\\', "/");
            (rel, read(f))
        })
        .filter(|(rel, _)| {
            !["bindings/", "ipc_mock/", "demo/", "test_support/"]
                .iter()
                .any(|dir| rel.starts_with(dir))
        })
        .collect()
}

/// The `[start, end)` ranges of the arguments of every `.mint(…)` call.
fn mint_ranges(src: &str) -> Vec<(usize, usize)> {
    src.match_indices(".mint(")
        .map(|(at, call)| {
            let start = at + call.len();
            (start, matching(src, start, b'(', b')'))
        })
        .collect()
}

/// `(line, inside a mint)` of every call of `binding` in `src`, by its bare name
/// or any module path.
fn calls(src: &str, binding: &str) -> Vec<(usize, bool)> {
    let minted = mint_ranges(src);
    src.match_indices(binding)
        .filter(|(at, _)| {
            let word_start = !src[..*at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            word_start && src[at + binding.len()..].starts_with('(')
        })
        .map(|(at, _)| {
            (
                src[..at].matches('\n').count() + 1,
                minted.iter().any(|(s, e)| (*s..*e).contains(&at)),
            )
        })
        .collect()
}

#[test]
fn a_call_that_returns_a_one_time_value_goes_through_mint() {
    let bindings = secret_bindings();
    for (exempt, _) in NOT_ONE_TIME {
        assert!(
            bindings.contains(*exempt),
            "`{exempt}` no longer returns a secret-carrying type; drop it from NOT_ONE_TIME"
        );
    }
    let sources = app_sources();
    let mut minted = 0usize;
    let mut offenders = Vec::new();
    for binding in &bindings {
        if NOT_ONE_TIME.iter().any(|(b, _)| b == binding) {
            continue;
        }
        for (rel, src) in &sources {
            for (line, inside) in calls(src, binding) {
                if inside {
                    minted += 1;
                } else {
                    offenders.push(format!("src/{rel}:{line}: `{binding}(`"));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these calls return a secret Entra shows once, outside `OneTimeValue::mint`: a reload or \
         a close while one runs loses the value and leaves the credential live. Create it through \
         `hooks::one_time::use_one_time_value`, or say in NOT_ONE_TIME why nothing is lost:\n{}",
        offenders.join("\n")
    );
    assert!(
        minted >= 3,
        "only {minted} minted calls found (a client secret, a certificate and the SSO wizard's \
         secret are expected); has the scan broken?"
    );
}

/// The exemption of `create_application` holds only while no view asks it for a
/// first secret: the create dialog closes on success and would drop the value.
#[test]
fn no_view_asks_a_plain_create_for_a_secret() {
    let askers: Vec<String> = app_sources()
        .into_iter()
        .filter(|(_, src)| words(src).any(|w| w == "initial_secret_display_name"))
        .map(|(rel, _)| format!("src/{rel}"))
        .collect();
    assert!(
        askers.is_empty(),
        "a create that asks for an initial secret returns its value once: run it through \
         `OneTimeValue::mint` and drop `create_application` from NOT_ONE_TIME: {askers:?}"
    );
}

#[test]
fn the_scanner_reads_the_shapes_the_tree_uses() {
    assert_eq!(
        blocks(
            "pub struct A {\n    x: Vec<B>,\n}\npub struct Unit;\npub struct C<T> { y: T }",
            "pub struct "
        ),
        [
            ("A".to_string(), "\n    x: Vec<B>,\n}".to_string()),
            ("C".to_string(), " y: T }".to_string()),
        ]
    );
    let src = "secret.mint(\n    Minted::client_secret(\"a)\", app),\n    move |t| async move { api::add_password(&t).await },\n);\ncmd.run(ok, |t| api::add_password(&t));\nre_add_password(1);";
    assert_eq!(calls(src, "add_password"), [(3, true), (5, false)]);
}
