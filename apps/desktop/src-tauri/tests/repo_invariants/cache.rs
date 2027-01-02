//! Tenant-scoped cache lifecycle: invalidate only on `Ok`, pin only the
//! tenant-wide indexes, take the generation watch **before** the fetch it
//! guards, and forget every per-tenant map on sign-out.
//!
//! AGENTS.md calls cross-tenant leakage "the #1 footgun"; these are the rules
//! that keep it mechanical rather than remembered.

use super::sources::{code_lines, code_mask, is_fn_header};

// No `include_str!` table here on purpose: every rule below derives its subject
// from `sources::command_modules()`, the same source-tree walk `sources.rs` was
// written to replace the fan-out/cancel tables with. Three hand-maintained
// tables outlived that change in this file — `COMMAND_SOURCES`,
// `PINNED_WRITE_SITES` and `WATCH_CAPTURE_SITES` — so these rules only ever
// looked at the files someone had remembered to list. See `sources.rs`: "A list
// you must remember to extend is not a ratchet."

/// Cache invalidation runs **only on `Ok`** — AGENTS.md's rule, and until now
/// prose only.
///
/// A failed write that clears the cache throws away data that is still correct
/// and forces a full tenant re-fetch to rebuild it; worse, on the tiered paths
/// it discards the two indexes the tier exists to preserve. The check is
/// deliberately narrow — it catches the unambiguous shape, an invalidation
/// lexically inside an `Err(...)` arm — rather than trying to prove reachability
/// from a text scan. A narrow check that never cries wolf is worth more here
/// than a broad one someone learns to suppress.
#[test]
fn cache_invalidation_never_runs_on_an_error_path() {
    let invalidators = invalidators();
    let mut offenders: Vec<String> = Vec::new();
    for (name, src) in super::sources::command_modules() {
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") || !invalidators.iter().any(|f| line.contains(f)) {
                continue;
            }
            // Skip the definitions themselves: a derived name is a function
            // whose header this scan would otherwise read as a call site.
            if is_fn_header(trimmed) {
                continue;
            }
            let indent = line.len() - trimmed.len();
            // Nearest enclosing branch marker at shallower indentation decides.
            for previous in lines[..i].iter().rev().take(20) {
                let ptrim = previous.trim_start();
                if ptrim.is_empty() || ptrim.starts_with("//") {
                    continue;
                }
                let pindent = previous.len() - ptrim.len();
                if pindent >= indent {
                    continue;
                }
                if ptrim.starts_with("Err(") || ptrim.starts_with("Err ") {
                    offenders.push(format!("{name}:{} — {}", i + 1, trimmed));
                }
                break;
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "cache invalidation on an error path: {offenders:#?}\n\
         Invalidate only after the mutation succeeded — a failed write must leave fresh data \
         alone. See AGENTS.md, \"Invalidate caches only on `Ok`\"."
    );
}

/// The tiered invalidators every rule here must at least cover — a floor, not
/// the set. The set itself is derived from the source ([`invalidators`]), so a
/// new helper that drops or patches a cache entry is covered the day it is
/// written; this floor only stops the derivation from silently shrinking.
const INVALIDATORS: &[&str] = &[
    "invalidate_app_lists(",
    "invalidate_app_credentials(",
    "invalidate_app_detail_state(",
    "invalidate_app_details(",
    "invalidate_app_role_resources(",
    "invalidate_kv_sweep(",
];

/// What a function must call to count as touching the cache.
const CACHE_MUTATORS: &[&str] = &[
    ".invalidate(",
    ".invalidate_prefix(",
    ".invalidate_tenant(",
    ".clear_kind(",
    // No `(`: the patch tier calls it with a turbofish
    // (`.patch_typed_index::<Vec<…>>(`) and as `.patch_typed_index_with`,
    // neither of which contains `.patch_typed_index(`.
    ".patch_typed_index",
];

/// Every synchronous, non-command function under `commands/` that drops or
/// patches a cache entry — directly, or through another such function — as
/// `name(` needles.
///
/// Derived to a fixpoint from the source, not listed: the patch tier
/// (`record_created_apps`, `record_deleted_apps`, `record_renamed_app`) and
/// six `invalidate_*` helpers in other modules were outside the hand-kept
/// list, so the "only on `Ok`" rule never looked at their call sites.
/// Synchronous only: an async core that writes to Graph and then busts is a
/// mutation, and a fallback to one inside an `Err` arm is legitimate.
fn invalidators() -> Vec<String> {
    use std::collections::BTreeSet;
    let commands: BTreeSet<String> = super::sources::commands()
        .into_iter()
        .map(|c| c.name)
        .collect();
    let functions: Vec<super::sources::Function> = super::sources::command_modules()
        .iter()
        .flat_map(|(_, src)| super::sources::functions_in(src))
        .collect();
    // Seeded empty: the floor below is then a real check on the derivation,
    // not something it was handed.
    let mut names: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = names.len();
        for f in &functions {
            if f.is_async || commands.contains(&f.name) || names.contains(&f.name) {
                continue;
            }
            let calls_mutator = CACHE_MUTATORS.iter().any(|m| f.body.contains(m))
                || names.iter().any(|n| f.body.contains(&format!("{n}(")));
            if calls_mutator {
                names.insert(f.name.clone());
            }
        }
        if names.len() == before {
            break;
        }
    }
    for floor in INVALIDATORS {
        assert!(
            names.contains(floor.trim_end_matches('(')),
            "the derived invalidator set lacks `{floor}` — the derivation is broken, or the \
             helper was renamed (update the floor)"
        );
    }
    assert!(
        [
            "record_created_apps",
            "record_deleted_apps",
            "record_renamed_app"
        ]
        .iter()
        .all(|n| names.contains(*n)),
        "the patch tier must derive as an invalidator: {names:?}"
    );
    names.into_iter().map(|n| format!("{n}(")).collect()
}

/// The Graph client's own source files — `client.rs` and `client/*.rs`, not
/// its tests — as (name, source).
fn graph_client_modules() -> Vec<(String, String)> {
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../crates/azapptoolkit-graph/src");
    let mut files = vec![src_root.join("client.rs")];
    for entry in std::fs::read_dir(src_root.join("client"))
        .expect("graph client dir")
        .flatten()
    {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    let mut out = Vec::new();
    for path in files {
        let src = std::fs::read_to_string(&path).expect("read graph client source");
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        out.push((name, super::sources::strip_tests(&src)));
    }
    assert!(
        out.len() >= 5,
        "walked {} graph client files — the walk is broken",
        out.len()
    );
    out.sort();
    out
}

/// A read-through in the Graph client stores through a watch captured before
/// its first await, never a plain `put` after one — and no other Graph client
/// function stores with a plain `put` either.
///
/// `invalidate_prefix` bumps only the watches it finds, so an unwatched store
/// that lost the race with a mutator's sweep kept the pre-mutation object for
/// the TTL — the per-appId SP lookups, the resource-SP resolver and both grant
/// matrices did exactly that. A synchronous `put` is the same race with the
/// await in the caller: the audit's lean-SP seeding stored a run-start SP
/// index, minutes old, over whatever sweep had landed since, and this rule
/// (which then flagged only a `put` beside an `.await`) did not see it. The
/// batch prewarm (`prewarm_sps`) guards all its keys with one prefix watch
/// (`put_under_watch_if_current`). Every `cache.put*` method counts — the
/// rule once matched only `.cache.put(`, so a `put_typed` slipped past it.
#[test]
fn graph_client_read_throughs_store_through_a_watch() {
    let mut offenders = Vec::new();
    let mut stores = 0;
    for (file, src) in graph_client_modules() {
        for f in super::sources::functions_in(&src) {
            let body: String = f.body.split_whitespace().collect();
            for (at, _) in body.match_indices(".cache.put") {
                let method: String = body[at + ".cache.".len()..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                stores += 1;
                if !method.ends_with("_if_current") {
                    offenders.push(format!("{file}::{} ({method})", f.name));
                }
            }
        }
    }
    // Floor from the count at the time (2026-11): a walk that sees no stores
    // is broken, not clean.
    assert!(
        stores >= 10,
        "saw only {stores} cache stores in the graph client"
    );
    assert!(
        offenders.is_empty(),
        "Graph client functions that store with a plain `cache.put*`: {offenders:?}\n\
         Capture `self.cache.generation_for(kind, &key)` before the fetch and store through \
         `put_if_current(watch, &value)`, so a sweep that lands mid-fetch wins. Data a caller \
         fetched earlier cannot be watched here at all: keep it in the caller (the audit holds \
         its SP index in `ScoreCtx`) instead of writing it to the shared cache."
    );
}

/// Every Graph write that changes a service principal — or deletes/restores an
/// app registration, which deletes/restores its SP — sweeps the SP cache.
///
/// `invalidate_sp_cache` is keyed by appId while the mutators take object
/// ids, so the sweep lives in the client (the AGENTS.md rule) and every such
/// mutator has to call it: `delete_application` and `restore_deleted_item`
/// did not, leaving a deleted SP and its grants cached for the TTL.
#[test]
fn graph_client_sp_mutators_sweep_the_sp_cache() {
    let mut offenders = Vec::new();
    let mut found = 0usize;
    for (file, src) in graph_client_modules() {
        for f in super::sources::functions_in(&src) {
            let body: String = f.body.split_whitespace().collect();
            // The object itself (`"/servicePrincipals/{id}"`), not a child
            // collection under it (`…/owners/…/$ref`, `…/appRoleAssignedTo/…`),
            // which other sweeps own.
            let exact = |collection: &str| {
                let needle = format!("\"/{collection}/{{");
                body.match_indices(&needle).any(|(at, _)| {
                    body[at + needle.len()..]
                        .split('"')
                        .next()
                        .is_some_and(|rest| rest.ends_with('}') && !rest.contains('/'))
                })
            };
            let sp_write = exact("servicePrincipals")
                && (body.contains("Method::DELETE") || body.contains("Method::PATCH"));
            let app_delete = exact("applications") && body.contains("Method::DELETE");
            let restore = body.contains("/restore\"") && body.contains("Method::POST");
            if !(sp_write || app_delete || restore) {
                continue;
            }
            found += 1;
            if body.contains("invalidate_sp_cache(")
                || body.contains("invalidate_principal_caches(")
            {
                continue;
            }
            offenders.push(format!("{file}::{}", f.name));
        }
    }
    // Tags, delete SP, patch SP, remove SP key credential, delete app, restore.
    assert!(
        found >= 6,
        "found {found} SP-affecting writes — the scan is broken"
    );
    assert!(
        offenders.is_empty(),
        "SP-affecting Graph writes that never sweep the SP cache: {offenders:?}\n\
         Call `self.invalidate_sp_cache()` (or `invalidate_principal_caches()` when grants are \
         affected) on the `Ok` path."
    );
}

/// An **in-place** write on one app never busts the list tier.
///
/// `invalidate_app_lists` drops the two tenant-wide indexes (`sp_index`,
/// `app_name_index`) that cost a full `/applications` + `/servicePrincipals`
/// re-enumeration — tens of seconds on a large tenant — and exists for writes
/// that add, remove or rename an app or SP. A credential add/remove, an
/// identifier/redirect-URI PATCH, an exposed-scope edit or a claims-policy
/// re-assignment changes one app in place and none of that; it takes the
/// credential tier (`invalidate_app_credentials`) or the detail tier
/// (`invalidate_app_details`). The tiering is documented in
/// `applications/cache.rs`, and four commands had drifted off it unnoticed —
/// the bulk expired-secret sweep and the three SSO URL/claims writers — because
/// nothing mechanical pinned which command may call which tier.
///
/// Lexical, like its siblings: a command body that contains one of the
/// in-place mutation calls and **no** set-changing call is an in-place writer,
/// and must not name `invalidate_app_lists(`. The set-changing fragments are
/// the reads-and-writes that can add or remove an object (`.create_`,
/// `.delete_`, `ensure_service_principal(`, `instantiate_application_template(`)
/// plus `_core(` — a body that delegates to a `*_core` helper is either a
/// create flow (`create_application_core`) or has its body checked by that
/// helper's own tests, so it is out of this rule's lexical reach on purpose. A
/// body that mixes an in-place write into a create flow is therefore excused
/// here, which is right: a create IS a set change.
///
/// An SP PATCH (`patch_service_principal`, `set_service_principal_tags`) is an
/// in-place write too, with one exception derived from the graph source: a
/// PATCH that names a field the SP index selects (`SP_INDEX_SELECT`, today
/// `accountEnabled`) changes a list row, so it IS a list-tier write and is left
/// out of this rule. Tags, `appRoleAssignmentRequired` and the signing-key
/// thumbprint are on no list row, and busting the list tier for them cost a
/// full directory rescan per toggle.
#[test]
fn an_in_place_write_never_busts_the_list_tier() {
    const IN_PLACE_WRITES: &[&str] = &[
        ".add_password(",
        ".remove_password(",
        ".add_key_credential(",
        ".remove_key_credential(",
        ".patch_application_web(",
        ".patch_application_expose_api(",
        "apply_claims_policy(",
        ".patch_service_principal(",
        ".set_service_principal_tags(",
    ];
    const SP_PATCHES: &[&str] = &[".patch_service_principal(", ".set_service_principal_tags("];
    let sp_index_select: Vec<String> = {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../crates/azapptoolkit-graph/src/client/service_principals.rs");
        let src = std::fs::read_to_string(&path).expect("read the SP index projection");
        let (_, rest) = src
            .split_once("const SP_INDEX_SELECT: &[&str] = &[")
            .expect("SP_INDEX_SELECT in service_principals.rs");
        let (list, _) = rest.split_once("];").expect("SP_INDEX_SELECT end");
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_matches('"').to_string())
            .collect()
    };
    assert!(
        sp_index_select.len() >= 5 && sp_index_select.iter().any(|f| f == "accountEnabled"),
        "SP_INDEX_SELECT read as {sp_index_select:?} — the projection scan is broken"
    );
    const SET_CHANGING_WRITES: &[&str] = &[
        ".create_",
        ".delete_",
        "ensure_service_principal(",
        "instantiate_application_template(",
        "_core(",
    ];

    let mut offenders: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for cmd in super::sources::commands() {
        let in_place = IN_PLACE_WRITES.iter().any(|w| cmd.body.contains(w));
        let set_changing = SET_CHANGING_WRITES.iter().any(|w| cmd.body.contains(w));
        // An SP PATCH whose JSON body names an indexed field (`"accountEnabled":`)
        // rewrites a list row: a list-tier write. The key form, not a bare
        // string, so a message or comment naming a field does not exempt a body.
        let indexed_sp_write = SP_PATCHES.iter().any(|w| cmd.body.contains(w))
            && sp_index_select
                .iter()
                .any(|f| cmd.body.contains(&format!("\"{f}\":")));
        if !in_place || set_changing || indexed_sp_write {
            continue;
        }
        checked += 1;
        if cmd.body.contains("invalidate_app_lists(") {
            offenders.push(format!("{}::{}", cmd.module, cmd.name));
        }
    }
    offenders.sort();

    assert!(
        checked >= 16,
        "only {checked} in-place writer(s) found (16 at 2026-10-30, once the expired-credential \
         sweep's per-key writes moved into `sweep_one` and the Key Vault rotation's into \
         `rotate_app_credential_core`, whose handler tests check its tier) — the source walk or \
         the fragment list is broken, and a rule that scans nothing passes vacuously"
    );
    assert!(
        offenders.is_empty(),
        "in-place write(s) that bust the LIST tier: {offenders:#?}\n\
         A write that changes one app in place adds, removes or renames no app or SP, so it must \
         not call `invalidate_app_lists` — that tier drops the two tenant-wide indexes, which cost \
         a full directory re-enumeration (tens of seconds on a large tenant) to rebuild. Use the \
         tier that matches the write: credential-only → `invalidate_app_credentials(cache, tenant, \
         object_id)`; in-place PATCH (URIs, exposed scopes/roles, claims, an SP field the index \
         does not select) → `invalidate_app_details(cache, tenant)`; a scoping/grant/owner write → \
         `invalidate_app_detail_state`. See `applications/cache.rs`."
    );
}

/// Every writer of an app's exposed roles refreshes the Grant-access picker's
/// tenant-app directory.
///
/// `list_app_role_resources` caches which tenant SPs expose ≥1 enabled
/// Application role (plus a count) under its own `Lists` key. The App roles
/// tab's two writers change exactly that set — the first Application role added
/// moves an SP in, the last one disabled or removed moves it out — and for a
/// while called only `invalidate_app_details`, so a freshly published API was
/// missing from the picker (and a deleted role still counted) for up to the
/// Lists TTL. `write_roles(` is the one seam both go through.
#[test]
fn an_exposed_app_role_write_refreshes_the_role_resource_directory() {
    let mut offenders: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for cmd in super::sources::commands() {
        if !cmd.body.contains("write_roles(") {
            continue;
        }
        checked += 1;
        if !cmd.body.contains("invalidate_app_role_resources(") {
            offenders.push(format!("{}::{}", cmd.module, cmd.name));
        }
    }
    assert!(
        checked >= 2,
        "only {checked} app-role writer(s) found (expected the upsert and the delete) — the          source walk or the `write_roles(` seam moved, and a rule that scans nothing passes          vacuously"
    );
    assert!(
        offenders.is_empty(),
        "exposed-app-role writer(s) that leave the role-resource directory stale: {offenders:#?}\n\
         Call `invalidate_app_role_resources(&state.cache, &tenant_id)` on the `Ok` path next to \
         `invalidate_app_details`, or the Grant-access picker's \"Tenant app registrations\" group \
         misses the new API (and keeps a removed one) until the Lists TTL."
    );
}

/// Every Azure role assignment made from this app busts the Key Vault sweep.
///
/// The sweep (`{tenant}|keyvault_sweep`, `CacheKind::Audit`) answers "who can
/// touch this vault?" and is reached by neither `invalidate_app_lists` nor
/// `invalidate_audit_cache`. It is read-only about vault roles, but
/// `assign_managed_identity_azure_role` changes the answer — and an assignment
/// at resource-group or subscription level reaches every vault beneath it, so
/// the bust is unconditional rather than gated on a vault-shaped scope.
#[test]
fn an_azure_role_assignment_busts_the_key_vault_sweep() {
    let mut offenders: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for cmd in super::sources::commands() {
        if !cmd.body.contains(".create_role_assignment(") {
            continue;
        }
        checked += 1;
        if !cmd.body.contains("invalidate_kv_sweep(") {
            offenders.push(format!("{}::{}", cmd.module, cmd.name));
        }
    }
    assert!(
        checked >= 1,
        "no command creates an Azure role assignment — the source walk or the ARM call moved, and          a rule that scans nothing passes vacuously"
    );
    assert!(
        offenders.is_empty(),
        "Azure role assignment(s) that leave the Key Vault sweep cache stale: {offenders:#?}\n\
         Call `keyvault_rbac::invalidate_kv_sweep(&state.cache, &tenant_id)` on the `Ok` path — \
         the cached sweep otherwise serves the pre-assignment answer for the rest of the audit TTL."
    );
}

/// The key builders allowed to claim a tenant-wide index, and so a pin: one
/// entry per tenant, costing a full directory scan to rebuild.
///
/// This is the rule itself, not a place to look: adding an entry means claiming
/// a new key is tenant-wide, which is exactly the review the pin deserves.
const INDEX_KEY_BUILDERS: &[&str] = &[
    "app_name_index_key",
    "apps_pairing_key",
    "credential_expirations_key",
    "enterprise_key",
    // The application gallery: a static, tenant-independent catalog.
    "gallery_corpus_key",
    "mi_key",
    "search_corpus_key",
    "sp_index_key",
];

/// An `IndexKey` is made only by the [`INDEX_KEY_BUILDERS`], each from the
/// tenant id alone.
///
/// A pinned entry is invisible to LRU, so a pinned per-object key is
/// unevictable junk that crowds out the indexes pinning exists to protect. The
/// compiler does most of this: every pinned store, read and patch takes an
/// `IndexKey<T>` (or the `PinWatch<T>` made from one), so a plain string key
/// cannot be pinned, and one index's watch cannot store another's rows. What a
/// type cannot see is a per-object string wrapped in `IndexKey::new`, so that
/// call is confined here.
#[test]
fn index_keys_are_built_only_by_the_known_builders() {
    let mut builders: Vec<String> = Vec::new();
    let mut offenders: Vec<String> = Vec::new();
    let modules = super::sources::backend_modules()
        .into_iter()
        .chain(graph_client_modules());
    for (name, src) in modules {
        if mounted_test_only(&name) {
            continue;
        }
        let total = index_key_constructions(&src);
        let mut in_fns = 0;
        for f in super::sources::functions_in(&src) {
            let here = index_key_constructions(&f.body);
            if here == 0 {
                continue;
            }
            in_fns += here;
            if INDEX_KEY_BUILDERS.contains(&f.name.as_str()) && takes_only_a_tenant(&src, &f.name) {
                builders.push(f.name);
            } else {
                offenders.push(format!("{name}::{}", f.name));
            }
        }
        if in_fns != total {
            offenders.push(format!(
                "{name}: {total} construction(s), {in_fns} inside a function"
            ));
        }
    }
    assert!(
        offenders.is_empty(),
        "`IndexKey` built outside the known key builders: {offenders:#?}\n\
         An `IndexKey` entry is pinned, which LRU never evicts, so it must be a tenant-wide INDEX \
         (one per tenant), never a per-object key: those belong in an unpinned `put_if_current`. \
         If this really is a new tenant-wide index, give it a `fn …_key(tenant_id: &str)` builder \
         and add that to INDEX_KEY_BUILDERS."
    );
    builders.sort();
    assert_eq!(
        builders, INDEX_KEY_BUILDERS,
        "each known builder makes its `IndexKey` exactly once (one missing here moved or was \
         removed, or the scan is broken)"
    );
}

/// How many times code (not comments or strings) in `src` calls an associated
/// function of `IndexKey` — `IndexKey::new(` or `IndexKey::<T>::new(`.
fn index_key_constructions(src: &str) -> usize {
    flat_code(src).matches("IndexKey::").count()
}

/// Whether `fn name` in `src` takes `tenant_id: &str` and nothing else, so the
/// key it builds cannot name an object.
fn takes_only_a_tenant(src: &str, name: &str) -> bool {
    let flat = flat_code(src);
    ["", ","]
        .iter()
        .any(|comma| flat.contains(&format!("fn{name}(tenant_id:&str{comma})->IndexKey<")))
}

/// `src` with comments and string literals blanked and whitespace removed.
fn flat_code(src: &str) -> String {
    let mask = code_mask(src);
    let code: String = src
        .char_indices()
        .map(|(i, c)| if mask[i] { c } else { ' ' })
        .collect();
    flatten_out_whitespace(&code).0
}

#[test]
fn the_index_key_rule_sees_a_wrapped_per_object_key() {
    let builder = "pub(crate) fn sp_index_key(\n    tenant_id: &str,\n) -> IndexKey<Vec<Sp>> {\n    \
                   IndexKey::new(CacheKind::Lists, format!(\"{tenant_id}|sp_index\"))\n}\n";
    assert_eq!(index_key_constructions(builder), 1);
    assert!(takes_only_a_tenant(builder, "sp_index_key"));

    let per_object = "fn sp_index_key(tenant_id: &str, id: &str) -> IndexKey<Sp> {\n    \
                      IndexKey::<Sp>::new(CacheKind::Lists, format!(\"{tenant_id}|{id}\"))\n}\n";
    assert_eq!(index_key_constructions(per_object), 1, "a turbofish counts");
    assert!(
        !takes_only_a_tenant(per_object, "sp_index_key"),
        "a known builder that gains an object id is no longer tenant-wide"
    );

    let prose = "// IndexKey::new(kind, key)\nlet s = \"IndexKey::new(\";\n\
                 fn f(k: IndexKey<Sp>) {}\n";
    assert_eq!(index_key_constructions(prose), 0);
}

/// The unguarded pinned store is called once, by the static gallery corpus.
///
/// Every other pinned index is built from a live scan that takes seconds under
/// no lock, so a mutation can land mid-flight and `invalidate_app_lists` drops
/// the key — and an unconditional store then re-pins the *pre-mutation*
/// snapshot. Pinned means LRU cannot evict it, so the list shows a deleted app,
/// or misses a new one, until the 60-minute TTL. The three list caches all had
/// this. The gallery is a static, tenant-independent catalog that no mutation
/// in this app can invalidate, so it has no race to lose.
///
/// The method's name says so, but a name does not stop another caller.
#[test]
fn pinned_index_writes_are_guarded_except_the_static_gallery_corpus() {
    let mut callers: Vec<String> = Vec::new();
    for (name, src) in super::sources::backend_modules()
        .into_iter()
        .chain(graph_client_modules())
    {
        if mounted_test_only(&name) {
            continue;
        }
        let calls = flat_code(&src).matches("put_static_index").count();
        callers.extend(std::iter::repeat_n(name, calls));
    }
    assert_eq!(
        callers,
        ["commands/gallery.rs"],
        "`put_static_index` is the UNGUARDED pinned store, for the static application gallery \
         alone. Capture `cache.watch_index(&key)` BEFORE the fetch and store through \
         `put_index_if_current`, so a snapshot that raced a mutation is dropped instead of \
         re-pinned for the full TTL."
    );
}

/// A command that reads a long-scan result from the cache (the
/// `CacheKind::Audit` bucket: the audit run, the site sweep, the Key Vault
/// sweep) is an `async fn`.
///
/// Tauri runs a sync command on the main thread. These entries are the largest
/// the app caches — up to 10 000 scored items, or every site's grants — and the
/// four cached readers were sync: hydrating the Security tab copied and
/// serialized the whole run with the window frozen. AGENTS.md's command shape
/// (`async fn` → `Result<T, UiError>`) already says so; this makes it
/// mechanical for the bucket where it costs the most.
#[test]
fn cached_scan_reads_are_async_commands() {
    let modules: std::collections::HashMap<String, String> =
        super::sources::command_modules().into_iter().collect();
    let mut checked: Vec<String> = Vec::new();
    let mut offenders: Vec<String> = Vec::new();
    for cmd in super::sources::commands() {
        let mask = code_mask(&cmd.body);
        let code: String = cmd
            .body
            .char_indices()
            .map(|(i, c)| if mask[i] { c } else { ' ' })
            .collect();
        let (flat, _) = flatten_out_whitespace(&code);
        if !flat.contains("CacheKind::Audit") || first_cache_read(&flat).is_none() {
            continue;
        }
        checked.push(format!("{}::{}", cmd.module, cmd.name));
        let header = format!("fn {}(", cmd.name);
        let is_async = modules[&cmd.module]
            .lines()
            .find(|l| l.contains(&header) && is_fn_header(l.trim_start()))
            .is_some_and(|l| l.contains("async fn "));
        if !is_async {
            offenders.push(format!("{}::{}", cmd.module, cmd.name));
        }
    }
    // get_cached_audit, get_cached_audit_summary, save_audit_to_file,
    // get_cached_site_sweep, get_app_site_access, get_cached_key_vault_access.
    const KNOWN_AUDIT_CACHE_READERS: usize = 6;
    assert!(
        checked.len() >= KNOWN_AUDIT_CACHE_READERS,
        "found only {checked:?} reading the Audit bucket — the scan is broken"
    );
    assert!(
        offenders.is_empty(),
        "sync command(s) reading a cached scan result run on the MAIN thread — make them \
         `async fn … -> Result<_, UiError>`:\n  {}",
        offenders.join("\n  ")
    );
}

/// The calls that start a watch: on a plain key, and on a pinned index.
const WATCH_CAPTURES: &[&str] = &["generation_for(", "watch_index("];

/// The guard is only a guard if the watch is taken **before** the fetch it is
/// meant to cover.
///
/// The types (and `pinned_index_writes_are_guarded_except_the_static_gallery_corpus`)
/// pin the *shape* — that a pinned write goes through `put_index_if_current`
/// rather than the unguarded store — and that is what let the real
/// bug through: a call site can use the guarded form and still capture the
/// generation *after* the awaited scan, at which point the window being checked
/// is empty and the guard cannot ever fire. Two production sites (the App
/// Registrations pairing join and the audit's SP prefetch) had quietly drifted
/// to exactly that, and every test kept passing, because a capture-after-fetch
/// is textually indistinguishable from a capture-before-fetch unless you look
/// at the order.
///
/// So this checks the order: inside an `async fn`, a capture must be separated
/// from the store it authorizes by at least one `.await` — the fetch. A capture
/// that sits after the fetch has nothing between it and the store, and fails
/// here.
///
/// Synchronous helpers are out of scope by construction: with no `.await` there
/// is no window to lose, which is why the scan only enters `async fn` bodies.
#[test]
fn a_watch_is_captured_before_the_fetch_it_guards_not_after() {
    /// Whether the function enclosing `at` is an `async fn`.
    fn in_async_fn(src: &str, at: usize) -> bool {
        match src[..at].rfind("fn ") {
            Some(f) => src[..f].trim_end().ends_with("async"),
            None => false,
        }
    }

    let mut bad: Vec<String> = Vec::new();
    let mut checked = 0usize;

    // Derived, like both rules above. This used to iterate a hand-maintained
    // `WATCH_CAPTURE_SITES` table of six `include_str!`d files, so a seventh
    // module capturing a watch across a fetch was invisible to the rule.
    for (name, src) in super::sources::command_modules() {
        let src = src.as_str();
        let mut from = 0usize;
        while let Some((rel, form)) = WATCH_CAPTURES
            .iter()
            .filter_map(|form| src[from..].find(form).map(|at| (at, form)))
            .min()
        {
            let capture = from + rel;
            from = capture + form.len();
            if !in_async_fn(src, capture) {
                continue;
            }
            checked += 1;
            let Some(rel_store) = src[capture..].find("_if_current(") else {
                bad.push(format!(
                    "{name}: a watch is captured in an async fn but never reaches a store"
                ));
                continue;
            };
            let window = &src[capture..capture + rel_store];
            if !window.contains(".await") {
                let line = src[..capture].lines().count();
                bad.push(format!(
                    "{name}:{line}: nothing is awaited between the capture and the store"
                ));
            }
        }
    }

    assert!(
        checked > 0,
        "no watch captures found in any async fn — this test is checking nothing. \
         Did `generation_for` or `watch_index` get renamed?"
    );
    assert!(
        bad.is_empty(),
        "cache watch(es) captured AFTER the fetch they are supposed to guard: {bad:#?}\n\
         Capture `cache.watch_index(&key)` (or `cache.generation_for(kind, &key)` for an \
         unpinned entry) BEFORE the awaited scan and hand the returned watch to \
         `put_*_if_current`. Captured after, the guarded window is \
         empty: the store can never detect the mutation it raced, and re-pins a pre-mutation \
         snapshot that LRU cannot evict for the full TTL."
    );
}

/// A long scan's result is stored through the guard too — unpinned.
///
/// The pinned rules above cover the tenant-wide indexes; these keys hold what
/// a scan of minutes produces (the audit run, the site and Key Vault sweeps,
/// the SSO certificate board, the per-app mailbox-scope verdicts). Each was
/// stored with a plain `put`/`put_typed` after the last await, so a mutation's
/// invalidation that landed mid-scan — a remediation, a grant, a scope change,
/// sign-out's tenant sweep — was undone by the pre-mutation result, which then
/// served (say) a stale "all clear" or org-wide verdict for the TTL.
///
/// Rule: a function that builds one of these keys writes no cache entry except
/// through the unpinned `put_if_current` / `put_typed_if_current` — no plain
/// write, and no pinned one (a per-object key is never pinned). The key set is
/// [`GUARDED_SCAN_KEYS`] plus every key builder a command already watches for
/// an unpinned guarded store, so a new guarded scan joins on its own; the
/// listed keys must each still have such a store, so the list cannot rot.
#[test]
fn long_scan_results_store_through_the_guard() {
    use std::collections::BTreeSet;

    let modules = super::sources::command_modules();
    let fns: Vec<_> = modules
        .iter()
        .flat_map(|(name, src)| {
            super::sources::functions_in(src)
                .into_iter()
                .map(move |f| (name.as_str(), f))
        })
        .collect();
    let builders: BTreeSet<&str> = fns
        .iter()
        .map(|(_, f)| f.name.as_str())
        .filter(|n| n.ends_with("_key"))
        .collect();

    // Derived: the key builders behind the watches of unpinned guarded stores.
    let mut watched: BTreeSet<String> = BTreeSet::new();
    for (_, f) in &fns {
        if !UNPINNED_GUARDED_WRITES.iter().any(|w| f.body.contains(w)) {
            continue;
        }
        for (at, _) in f.body.match_indices("generation_for(") {
            let arg = &f.body[at..];
            let arg = &arg[..arg.find(';').unwrap_or(arg.len())];
            let named = key_builders_in(arg, &builders);
            if !named.is_empty() {
                watched.extend(named);
                continue;
            }
            // `generation_for(kind, &key)`: resolve `let key = …_key(…)`.
            let var: String = arg
                .rsplit('&')
                .next()
                .unwrap_or_default()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if let Some(bind) = f.body[..at].rfind(&format!("let {var} ="))
                && let Some(first) = key_builders_in(&f.body[bind..at], &builders).first()
            {
                watched.insert(first.clone());
            }
        }
    }
    for key in GUARDED_SCAN_KEYS {
        assert!(
            watched.contains(*key),
            "`{key}` is a long-scan key, but no command stores it through an unpinned \
             `put_if_current` / `put_typed_if_current` behind a `generation_for` watch \
             (derived: {watched:?})"
        );
    }

    assert!(
        mounted_test_only("commands/test_support.rs")
            && mounted_test_only("commands/sso/handler_tests.rs")
            && !mounted_test_only("commands/sharepoint.rs"),
        "the test-only module detector no longer recognises the fixtures (or flags production)"
    );

    // Ordering, stricter than the general watch rule: the watch is captured
    // before the FIRST await of the function, not merely before some await
    // ahead of the store. A scan's result depends on everything it awaited, so
    // a capture after a leading await leaves that read outside the window.
    let mut late: Vec<String> = Vec::new();
    for (module, f) in &fns {
        if !UNPINNED_GUARDED_WRITES.iter().any(|w| f.body.contains(w)) {
            continue;
        }
        let capture = f.body.find("generation_for(");
        let first_await = f.body.find(".await");
        match (capture, first_await) {
            (Some(c), Some(a)) if c < a => {}
            (Some(_), None) => {}
            _ => late.push(format!("{module}::{}", f.name)),
        }
    }
    assert!(
        late.is_empty(),
        "an unpinned guarded store whose watch is not captured before the function's first \
         `.await`: {late:#?}\nMove `let watch = ….generation_for(kind, &key);` above the first \
         await (right after `claim()` / the cache miss)."
    );

    let mut offenders: Vec<String> = Vec::new();
    for (module, f) in &fns {
        // Fixtures seed these keys directly; they are production code to the
        // walk only because their test cfg sits on the parent's `mod` line.
        if mounted_test_only(module) {
            continue;
        }
        let keys: Vec<&String> = watched
            .iter()
            .filter(|k| f.body.contains(&format!("{k}(")))
            .collect();
        if keys.is_empty() {
            continue;
        }
        for write in PLAIN_OR_PINNED_WRITES {
            if f.body.contains(write) {
                offenders.push(format!("{module}::{} — `{write}` beside {keys:?}", f.name));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "a long scan's result is cached without the generation guard: {offenders:#?}\n\
         Capture `cache.generation_for(kind, &key)` BEFORE the scan's first await (right after \
         its `claim()`) and store through `put_if_current` / `put_typed_if_current`, so a \
         mutation's invalidation during the scan is not undone by the pre-mutation result."
    );
}

/// The key builders that name a long scan's (unpinned) result. Adding one
/// claims its writes must ride the guard; see
/// `long_scan_results_store_through_the_guard`.
const GUARDED_SCAN_KEYS: &[&str] = &[
    "audit_cache_key",
    "sweep_cache_key",
    "kv_sweep_cache_key",
    "mail_scopes_key",
    "sso_certificate_expirations_key",
    "app_role_resources_key",
    "app_detail_key",
    "workspace_cache_key",
];

/// The unpinned guarded store forms.
const UNPINNED_GUARDED_WRITES: &[&str] = &["put_if_current(", "put_typed_if_current("];

/// Every other write form: unguarded, or pinned (a guarded scan key is never an
/// index).
const PLAIN_OR_PINNED_WRITES: &[&str] = &[
    ".put(",
    ".put_typed(",
    ".put_static_index(",
    "put_index_if_current(",
];

/// Whether the command module `name` (`commands/…/x.rs`) is mounted by a
/// `#[cfg(test)] mod x;` in its parent. `strip_tests` cannot see that — the
/// cfg is in another file — so `test_support.rs` and the `tests.rs` /
/// `handler_tests.rs` siblings reach the walk whole.
fn mounted_test_only(name: &str) -> bool {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let file = std::path::Path::new(name);
    let (Some(dir), Some(stem)) = (file.parent(), file.file_stem().and_then(|s| s.to_str())) else {
        return false;
    };
    if stem == "mod" {
        return false;
    }
    let decl = [format!("mod {stem};"), format!("pub(crate) mod {stem};")];
    [
        src.join(dir).join("mod.rs"),
        src.join(dir.with_extension("rs")),
    ]
    .iter()
    .filter_map(|p| std::fs::read_to_string(p).ok())
    .any(|parent| {
        let lines: Vec<&str> = parent.lines().map(str::trim).collect();
        lines
            .windows(2)
            .any(|w| w[0] == "#[cfg(test)]" && decl.iter().any(|d| w[1] == d))
    })
}

/// The known key builders called in `text`, in order of appearance.
fn key_builders_in(text: &str, builders: &std::collections::BTreeSet<&str>) -> Vec<String> {
    let mut found: Vec<(usize, String)> = builders
        .iter()
        .flat_map(|b| {
            let call = format!("{b}(");
            text.match_indices(&call)
                // A whole identifier: `sweep_cache_key(` inside
                // `kv_sweep_cache_key(` is not a call of it.
                .filter(|(at, _)| {
                    !text[..*at]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
                .map(|(at, _)| (at, (*b).to_string()))
                .collect::<Vec<_>>()
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, b)| b).collect()
}

/// Sign-out stops every in-flight **read** sweep, through the one sweep.
///
/// A sweep running when the operator signs out belongs to the forgotten
/// session: its guarded store will refuse (the tenant sweep bumps its watch),
/// but left running it keeps issuing requests for minutes. Derived from the
/// `CancelFlag` fields on `AppState`, so a new run kind fails here until it is
/// either cancelled in `forget_tenant` or listed as a write run.
#[test]
fn sign_out_stops_every_read_sweep() {
    // Write runs, deliberately NOT cancelled on sign-out: stopping a
    // multi-step write between steps is the operator's call, and with the
    // tokens purged each stops on its own at the dead-session latch.
    // `scope_move_cancel` is the "Move to managed group" member copy — writes
    // into a group, and a stopped copy already keeps the scope where it was.
    const WRITE_RUNS: [&str; 4] = [
        "bulk_cancel",
        "migration_cancel",
        "scope_move_cancel",
        "restore_cancel",
    ];

    let state = include_str!("../../src/state.rs").replace("\r\n", "\n");
    let (_, after) = state
        .split_once("pub struct AppState {")
        .expect("AppState struct in state.rs");
    let (body, _) = after.split_once("\n}\n").expect("end of AppState struct");
    let flags: Vec<&str> = code_lines(body)
        .filter(|l| l.contains(": CancelFlag,"))
        .filter_map(|l| l.split_once(':'))
        .filter_map(|(before, _)| before.split_whitespace().last())
        .collect();
    assert!(
        flags.len() >= 8,
        "expected the eight run-kind cancel flags on AppState, found {flags:?} — the field scan \
         has gone vacuous"
    );
    for write in WRITE_RUNS {
        assert!(
            flags.contains(&write),
            "WRITE_RUNS names `{write}`, which is not a CancelFlag on AppState: {flags:?}"
        );
    }

    let (_, after) = state
        .split_once("pub fn forget_tenant(")
        .expect("AppState::forget_tenant in state.rs");
    let (forget, _) = after.split_once("\n    }\n").expect("end of forget_tenant");
    let forget = code_lines(forget).collect::<Vec<_>>().join("\n");
    for flag in flags.iter().filter(|f| !WRITE_RUNS.contains(f)) {
        assert!(
            forget.contains(&format!("self.{flag}.cancel()")),
            "`AppState::{flag}` is a read sweep sign-out does not stop — call \
             `self.{flag}.cancel()` in `AppState::forget_tenant` (or, for a write run, add it to \
             WRITE_RUNS with the reason)"
        );
    }
}

/// Every watch must be released, so it must reach a store or be dropped.
///
/// `IndexWatch` is `#[must_use]` and releases on `Drop`, which is what makes an
/// early `?` on a failed fetch safe. This pins the type-level half of that: a
/// watch handed out by value, never `Copy`, so the compiler can enforce single
/// ownership. If `generation_for` is ever reverted to returning a bare counter,
/// the leak comes back — silently, and unrecoverably once the table fills.
#[test]
fn generation_for_hands_out_an_owned_guard_not_a_bare_counter() {
    let cache_src = include_str!("../../../../../crates/azapptoolkit-core/src/cache.rs");
    assert!(
        cache_src
            .contains("pub fn generation_for(&self, kind: CacheKind, key: &str) -> IndexWatch<'_>"),
        "generation_for must return an owned IndexWatch. A bare counter cannot release \
         itself, so a failed or cancelled fetch leaks its registration — and once the watch \
         table fills, EVERY pinned-index store refuses for the life of the process."
    );
    assert!(
        cache_src.contains("impl Drop for IndexWatch<'_>"),
        "IndexWatch must release its watch on Drop — that is what covers the error paths \
         that never reach a store."
    );
}

/// `CacheKind::ServicePrincipal` self-invalidates **in the graph client**, and
/// `invalidate_app_lists` must not touch it.
///
/// AGENTS.md states this as its own invariant, and it was the one cache rule in
/// that list with no mechanical backstop. It is easy to get wrong in a way that
/// looks like a tidy-up: the SP cache is keyed by `appId`, but every SP mutator
/// takes an SP *object* id, so a targeted bust is impossible and the client
/// sweeps the whole `{tenant}|` prefix instead. Someone "completing"
/// `invalidate_app_lists` by adding the missing kind to it would move the sweep
/// to the aggregators, where the object-id/appId mismatch makes it a silent
/// no-op — leaving a patched or deleted SP cached for up to the 60-minute TTL,
/// skewing the audit's `accountEnabled` read and the detail pane's paired-SP
/// fields.
#[test]
fn service_principal_cache_self_invalidates_in_the_client() {
    let client_src =
        include_str!("../../../../../crates/azapptoolkit-graph/src/client/service_principals.rs");
    assert!(
        client_src.contains("fn invalidate_sp_cache(&self)")
            && client_src.contains("invalidate_prefix(CacheKind::ServicePrincipal"),
        "the graph client must keep sweeping its own `{{tenant}}|` prefix for \
         CacheKind::ServicePrincipal. The SP mutators know only the SP object id while the cache \
         is keyed by appId, so the prefix sweep is the only bust that can't miss."
    );

    let body = invalidate_app_lists_body();
    assert!(
        !body.contains("CacheKind::ServicePrincipal"),
        "invalidate_app_lists must NOT invalidate CacheKind::ServicePrincipal. That kind is keyed \
         by appId and is swept by the graph client itself (`invalidate_sp_cache`); an \
         aggregator-side bust here is keyed wrong, so it silently clears nothing while reading as \
         though it covered the case."
    );
}

/// The body of `invalidate_app_lists` in the applications cache facade — from
/// its header to the next `pub(crate) fn` (the next function's doc comment
/// rides along, which callers skip as comment lines).
fn invalidate_app_lists_body() -> &'static str {
    let cache_facade = include_str!("../../src/commands/applications/cache.rs");
    let lists = cache_facade
        .split_once("pub(crate) fn invalidate_app_lists")
        .expect("invalidate_app_lists moved")
        .1;
    lists
        .split_once("\npub(crate) fn ")
        .map(|(b, _)| b)
        .unwrap_or(lists)
}

/// Every function a code line calls whose name ends in `_key` or starts with
/// `invalidate_` — the keys and sub-tiers a list-tier bust drops. A path
/// prefix (`crate::commands::audit::`) is stripped; the method `.invalidate(`
/// itself does not match (no `invalidate_` prefix).
fn called_keys_and_tiers(body: &str) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for line in body.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let bytes = line.as_bytes();
        for (open, _) in line.match_indices('(') {
            let mut start = open;
            while start > 0 {
                let c = bytes[start - 1];
                if c.is_ascii_alphanumeric() || c == b'_' || c == b':' {
                    start -= 1;
                } else {
                    break;
                }
            }
            let path = &line[start..open];
            let name = path.rsplit("::").next().unwrap_or(path);
            if name.ends_with("_key") || name.starts_with("invalidate_") {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// `caching-and-search.md`'s list-tier paragraph must name every key and
/// sub-tier `invalidate_app_lists` drops.
///
/// That paragraph exists because reviewers mis-read an incomplete list as a
/// missing invalidation; the list then drifted three times (four keys, then
/// "seven", then "eight", against a body that dropped more each time). A count
/// word invites the drift, so it is banned outright; the names are checked
/// against the function body, so a key added there without a doc line fails
/// here. The runtime half is `detail_cache_tests::
/// invalidate_app_lists_drops_every_app_set_key_and_nothing_else`.
#[test]
fn the_list_tier_doc_names_every_key_invalidate_app_lists_drops() {
    let names = called_keys_and_tiers(invalidate_app_lists_body());
    assert!(
        names.len() >= 8,
        "expected invalidate_app_lists to call at least 8 key/tier functions, parsed {names:?} — \
         the body split or the call parser broke, so this rule would pass vacuously"
    );

    let doc = include_str!("../../../../../docs/architecture/caching-and-search.md");
    let marker = "`invalidate_app_lists` drops";
    let from = doc.find(marker).unwrap_or_else(|| {
        panic!(
            "caching-and-search.md lost the paragraph starting {marker:?} (the \
             \"Invalidation — only on `Ok`\" section) — restore it"
        )
    });
    let rest = &doc[from..];
    let paragraph = rest.split_once("\n\n").map(|(p, _)| p).unwrap_or(rest);

    for name in &names {
        assert!(
            paragraph.contains(&format!("`{name}`")),
            "invalidate_app_lists calls `{name}`, but the caching-and-search.md paragraph \
             starting {marker:?} (\"Invalidation — only on `Ok`\") does not name it in \
             backticks — add it there so the list can't drift into a false missing-invalidation \
             report again"
        );
    }
    for count in ["**seven**", "**eight**", "**nine**", "**ten**"] {
        assert!(
            !paragraph.contains(count),
            "the list-tier paragraph states a count ({count}); name the keys instead — every \
             past count went stale"
        );
    }
}

#[test]
fn a_function_header_is_recognised_at_any_depth_or_visibility() {
    for header in [
        "fn f() {",
        "pub fn f() {",
        "pub(crate) fn f() {",
        "pub(super) fn f() {",
        "async fn f() {",
        "pub async fn f() {",
        "const fn f() {",
        "unsafe fn f() {",
    ] {
        assert!(
            is_fn_header(header),
            "not recognised as a function: {header}"
        );
    }
    for other in ["let fn_name = 1;", "// fn f() {", "pub struct S {", "}"] {
        assert!(!is_fn_header(other), "wrongly read as a function: {other}");
    }
}

/// A command that answers from the cache must prove the session itself.
///
/// Every ordinary read reaches a service through a client factory, so a tenant
/// with no session fails at the token and no data comes back — the session
/// check is implicit in the round trip. A command that answers from cache alone
/// skips that entirely, and then the `tenant_id` **argument** is the only thing
/// deciding whose directory data is returned. A stale or wrong id from the
/// webview (a tenant switch mid-flight is the realistic one) serves another
/// tenant's data: the cross-tenant leak AGENTS.md calls the #1 footgun.
///
/// So: prove the session first (`prove_tenant_session`, or `tenant_context`
/// directly). Building a client is not a proof — see [`first_session_proof`].
#[test]
fn a_command_answering_from_cache_alone_checks_the_session() {
    // Detection is whitespace-insensitive and the proof must DOMINATE the read.
    //
    // Both properties were added after a wavelet run found this rule passing
    // vacuously. The old detector was a literal `cache.get(` substring scan over
    // the raw body, which rustfmt defeats: `state\n.cache\n.get(...)` and the
    // turbofish form `cache.get::<Vec<T>>(...)` both contain no such substring.
    // It matched exactly ONE command — the compliant one — which cleared its own
    // `found >= 1` floor while four unproven reads went unseen.
    //
    // Dominance matters for the same reason: `get_mail_scopes_*` returns from the
    // cache and only then builds a Graph client, so a body-wide `graph_for(`
    // search "proved" a session the cache-hit path never reaches.
    let mut offenders: Vec<String> = Vec::new();
    let mut checked: Vec<String> = Vec::new();

    for cmd in super::sources::commands() {
        let Some((line, proven_before)) = first_cache_read_and_proof(&cmd.body) else {
            continue;
        };
        checked.push(format!("{}::{}", cmd.module, cmd.name));
        if !proven_before {
            offenders.push(format!(
                "{}::{} (cache read at body line {line})",
                cmd.module, cmd.name
            ));
        }
    }

    // An explicit floor, not `>= 1`. The old floor was cleared by a single
    // compliant command, so a detector that had gone blind still passed. These
    // are the commands that genuinely answer from cache; if the walk or the
    // matcher breaks, the count drops and this fires.
    // The real count, not a token floor. The rule this replaced asserted
    // `found >= 1` and was cleared by the single compliant command while the
    // detector was blind to fifteen others. It rose again when reads through the
    // index accessors ([`CACHED_ACCESSORS`]) started counting: search, the
    // directory-status probe and eight other tenant-wide scans read the cache
    // one call away from the command body, where a `cache.get` scan cannot see.
    // 40 once every Graph-client read-through counted too (not only the
    // `*_cached` one): seven commands answered through them with no proof
    // (`list_app_permission_grants`, `list_resource_permissions`,
    // `list_resource_permission_counts`, `get_app_sign_in_activity`,
    // `list_conditional_access_for_app`, `remediate_scope_sharepoint_access`,
    // `remediate_disable_sign_in`), and `get_app_credential_policy` /
    // `list_credential_usage` already proved theirs. 41 with
    // `get_cached_directory_index_status`, the pairing notice's cache-only read.
    const KNOWN_CACHE_READING_COMMANDS: usize = 41;
    assert!(
        checked.len() >= KNOWN_CACHE_READING_COMMANDS,
        "the cache-read detector found only {} command(s) but at least {} answer from cache \
         ({:?}) — the source walk or the matcher is broken, and a rule that scans nothing \
         passes vacuously",
        checked.len(),
        KNOWN_CACHE_READING_COMMANDS,
        checked
    );
    assert!(
        offenders.is_empty(),
        "these commands answer from the cache without FIRST proving the tenant has a session, \
         so the `tenant_id` argument alone decides whose data is returned:\n  {}",
        offenders.join("\n  ")
    );
}

/// The body line of the first cache read in `body`, and whether a session
/// proof dominates it — `None` when the body reads no cache.
///
/// Comments and string literals are blanked first ([`code_mask`], newlines
/// kept so the line number still points at the body): a `// …
/// tenant_context(…)` in the prose explaining the proof used to count as the
/// proof itself — trailing `//` and `/* */` comments included.
fn first_cache_read_and_proof(body: &str) -> Option<(usize, bool)> {
    let mask = code_mask(body);
    let code: String = body
        .char_indices()
        .map(|(i, c)| if mask[i] || c == '\n' { c } else { ' ' })
        .collect();
    let (flat, map) = flatten_out_whitespace(&code);
    let read_at = first_cache_read(&flat)?;
    let line = code[..map[read_at]].matches('\n').count() + 1;
    Some((
        line,
        first_session_proof(&flat).is_some_and(|p| p < read_at),
    ))
}

/// Strips every whitespace character, returning the stripped text plus a map
/// from each stripped index back to its offset in the original — so a match can
/// still be reported at the right line.
fn flatten_out_whitespace(body: &str) -> (String, Vec<usize>) {
    let mut flat = String::with_capacity(body.len());
    let mut map = Vec::with_capacity(body.len());
    for (i, c) in body.char_indices() {
        if !c.is_whitespace() {
            flat.push(c);
            map.push(i);
        }
    }
    (flat, map)
}

/// Helpers that read the cache on the caller's behalf. A command calling one
/// reads the cache exactly as if it had written the `cache.get` itself — the hit
/// path returns before any request is sent — so the call counts as the read.
///
/// Module-level so `every_index_accessor_counts_as_a_cache_read` can hold it to
/// the accessor definitions: a new `*_cached` / `*_hit` accessor, or a new Graph
/// client read-through, that is missing here would make every command reading
/// through it invisible to this rule.
const CACHED_ACCESSORS: [&str; 28] = [
    "sp_index_cached(",
    "app_name_index_cached(",
    "apps_pairing_cached(",
    "credential_expirations_cached(",
    // Home's App Registrations counts: the cached rows, or the scan's pre-join
    // counts when the SP index is unreadable.
    "app_registration_counts_cached(",
    "apps_pairing_hit(",
    "credential_expirations_hit(",
    "indexes_cached(",
    "sp_index_hit(",
    "app_name_index_hit(",
    "search_corpus(",
    "load_gallery_corpus(",
    "resolve_mail_scopes_audit_cached(",
    // Lives in `commands/arm_roles.rs`, not `applications/cache.rs`: the ARM
    // role-name lookup the MI Azure-roles view and the Key Vault sweep share.
    "resolve_role_names_cached(",
    // The Enterprise Apps and Managed Identities rows, shared by each list
    // command and its Home counts command (`enterprise_application.rs`,
    // `managed_identity.rs`).
    "enterprise_rows_cached(",
    // The scan behind `list_app_permission_grants` (`consent.rs`).
    "app_permission_rows_cached(",
    "managed_identity_rows_cached(",
    // The Graph client's read-throughs, whatever their names: each hit returns
    // before any token is minted, so a command answering through one answers
    // from cache alone exactly like one reading an index. Seven commands did,
    // with no session proof, while this list named only the commands tree's
    // accessors (`list_app_permission_grants`, `list_resource_permissions`,
    // `list_resource_permission_counts`, `get_app_sign_in_activity`,
    // `list_conditional_access_for_app`, `remediate_scope_sharepoint_access`,
    // `remediate_disable_sign_in`).
    "list_app_role_assigned_to_cached(",
    "list_all_oauth2_grants(",
    "list_admin_consent_grants(",
    "resolve_resource_sp(",
    "get_service_principal_by_app_id(",
    "get_service_principal_by_app_id_lean(",
    "list_service_principal_sign_in_activities(",
    "list_app_credential_sign_in_activities(",
    "get_default_app_management_policy(",
    "list_app_management_policies(",
    "list_app_management_policies_for_app(",
];

/// First cache read in flattened text: a direct `…cache.get(`,
/// `…cache.get_typed(`, `…cache.get_index(` or `…cache.get::<T>(` ([`first_direct_cache_read`]), or
/// a call to one of the [`CACHED_ACCESSORS`] that reads the cache on the
/// caller's behalf.
fn first_cache_read(flat: &str) -> Option<usize> {
    let direct = first_direct_cache_read(flat);
    let via_accessor = CACHED_ACCESSORS.iter().filter_map(|a| flat.find(a)).min();
    match (direct, via_accessor) {
        (Some(d), Some(a)) => Some(d.min(a)),
        (d, a) => d.or(a),
    }
}

/// First direct cache read in flattened text: `…cache.get(`,
/// `…cache.get_typed(`, `…cache.get_index(` or `…cache.get::<T>(`. A scan rather than a substring
/// list because the turbofish carries an arbitrary type between `::<` and `(`
/// — including nested generics like `Vec<MailScopeEntry>`, whose `>>` defeats
/// a naive pattern.
fn first_direct_cache_read(flat: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(hit) = flat[from..].find("cache.get") {
        let at = from + hit;
        let rest = &flat[at + "cache.get".len()..];
        if ["(", "_typed", "_index", "::<"]
            .iter()
            .any(|form| rest.starts_with(form))
        {
            return Some(at);
        }
        from = at + "cache.get".len();
    }
    None
}

/// The first session proof: `prove_tenant_session`, or the `tenant_context`
/// lookup it wraps, which is `None` unless that tenant signed in this session.
///
/// A client factory (`graph_for` / `exchange_for` / `arm_for` / `keyvault_for`)
/// is deliberately NOT a proof. It only builds `ScopedTokenAdapter`s; no token
/// is fetched until a request is sent, so a factory call ahead of a cache read
/// proves nothing. That is how a dead session (`known_tenants` purged on
/// `RefreshTokenMissing`, data caches kept) kept being served search results
/// from cache: `global_search` called `graph_for` first, and this rule counted
/// it. Neither is `ensure_*_token(` a proof: a caller may swallow its non-fatal
/// error, and text position cannot tell a real proof from a swallowed one.
///
/// The same goes for the proofs themselves: a call counts only in a shape that
/// returns on a missing session — `prove_tenant_session(…)?`,
/// `tenant_context(…)?` (Option-returning commands use the raw lookup), or
/// `let Some(…) = ….tenant_context(…) else`. A bare mention used to count, so
/// `let _ = state.auth.tenant_context(&t);` or `….is_some();` — which discard
/// the answer and fall through to the read — "proved" the session.
fn first_session_proof(flat: &str) -> Option<usize> {
    const SESSION_PROOFS: [&str; 2] = ["prove_tenant_session(", "tenant_context("];
    SESSION_PROOFS
        .iter()
        .flat_map(|p| flat.match_indices(p).map(|(at, _)| (at, p.len())))
        .filter(|&(at, len)| {
            // A whole identifier: not `foo_tenant_context(`.
            if flat[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                return false;
            }
            let Some(close) = matching_paren(flat, at + len - 1) else {
                return false;
            };
            let after = &flat[close + 1..];
            if after.starts_with('?') {
                return true;
            }
            after.starts_with("else{") && let_some_binds(flat, at)
        })
        .map(|(at, _)| at)
        .min()
}

/// Whether the call at `at` is the right-hand side of a `let Some(pattern) =`
/// — any pattern, including a struct one (`let Some(Ctx { oid, .. }) =`),
/// whose braces a "statement starts after the last `;`/`{`/`}`" search would
/// stop inside. Between the `=` and the call only a receiver path may sit
/// (`state.auth.`, `crate::x::`), so this `let` is the call's own.
fn let_some_binds(flat: &str, at: usize) -> bool {
    let Some(let_at) = flat[..at].rfind("letSome(") else {
        return false;
    };
    let Some(close) = matching_paren(flat, let_at + "letSome".len()) else {
        return false;
    };
    close + 2 <= at
        && flat[close + 1..].starts_with('=')
        && flat[close + 2..at]
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '&' | '*'))
}

/// The index of the `)` closing the `(` at `open`.
fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + i);
                }
            }
            _ => {}
        }
    }
    None
}

#[test]
fn the_cache_read_detector_sees_the_forms_rustfmt_actually_produces() {
    // The regression guard for the guard. Each of these is a shape that existed
    // in the tree while the old literal scan reported zero.
    assert!(first_cache_read("state.cache.get(CacheKind::Audit,&k)").is_some());
    assert!(first_cache_read("state.cache.get_typed(CacheKind::Lists,&k)").is_some());
    assert!(first_cache_read("state.cache.get_index(&k)").is_some());
    assert!(
        first_cache_read("state.cache.get::<Vec<MailScopeEntry>>(CacheKind::Lists,&k)").is_some(),
        "nested generics in the turbofish must not defeat the matcher"
    );
    assert!(first_cache_read("self.cache.getter_helper()").is_none());
    assert!(first_cache_read("no_cache_here()").is_none());

    // A read one call away, through an index accessor, is still a read.
    assert!(first_cache_read("letc=search_corpus(&state,&client,&t).await;").is_some());
    assert!(first_cache_read("cache::sp_index_cached(&state,&client,&t)").is_some());
    assert!(first_cache_read("app_name_index_hit(&state.cache,&t)").is_some());
    assert!(
        first_cache_read("search_corpus_key(&t)").is_none(),
        "building a cache key is not a read"
    );
    assert!(
        first_session_proof("letclient=state.graph_for(&t);").is_none(),
        "a client factory is not a session proof"
    );

    // Only a proof that RETURNS on a missing session counts. Each of these
    // passed the old bare-mention detector.
    let read = "\nstate.cache.get(CacheKind::Audit, &k)";
    for (body, why) in [
        (
            "// First: state.auth.tenant_context(&tenant_id)?;",
            "a comment mentioning the proof",
        ),
        (
            "let _ = state.auth.tenant_context(&tenant_id);",
            "`let _ =` discards the answer",
        ),
        (
            "state.auth.tenant_context(&tenant_id).is_some();",
            "`.is_some();` discards the answer",
        ),
        (
            "let _ = crate::commands::session::prove_tenant_session(&state, &tenant_id);",
            "an unpropagated `prove_tenant_session` result",
        ),
        (
            "let x = 1; // state.auth.tenant_context(&tenant_id)?;",
            "a trailing comment",
        ),
        (
            "/* state.auth.tenant_context(&tenant_id)?; */",
            "a block comment",
        ),
        (
            "let msg = \"state.auth.tenant_context(&tenant_id)?;\";",
            "a string literal",
        ),
        (
            "let Some(a) = x else { return; }; let b = state.auth.tenant_context(&t) else { return; };",
            "a `let Some` that binds a different call",
        ),
    ] {
        assert_eq!(
            first_cache_read_and_proof(&format!("{body}{read}")),
            Some((2, false)),
            "not a session proof: {why}"
        );
    }
    for body in [
        "crate::commands::session::prove_tenant_session(&state, &tenant_id)?;",
        "crate::commands::session::prove_tenant_session(\n    &state,\n    &tenant_id,\n)?;",
        "state.auth.tenant_context(&tenant_id)?;",
        "let Some(ctx) = state.auth.tenant_context(&tenant_id) else {\n    return Ok(None);\n};",
        "if x {\n}\nlet Some(TenantCtx { account_oid, .. }) = state\n    .auth\n    .tenant_context(&tenant_id)\nelse {\n    return Ok(None);\n};",
    ] {
        assert!(
            first_cache_read_and_proof(&format!("{body}{read}")).is_some_and(|(_, ok)| ok),
            "a real session proof must still count: {body}"
        );
    }

    // And the flattener must survive the wrapping rustfmt applies.
    let (flat, map) = flatten_out_whitespace("state\n    .cache\n    .get(CacheKind::Audit)");
    assert!(first_cache_read(&flat).is_some(), "wrapped read must match");
    assert_eq!(flat.len(), map.len());
}

/// Every tenant-wide index accessor is in [`CACHED_ACCESSORS`], and nothing
/// else is.
///
/// The session rule sees a read through an accessor only by name, so an
/// accessor missing from the list makes every command that reads through it
/// invisible — the vacuous pass this rule was hardened against. The accessors
/// are named for what they are (`*_cached` reads through, `*_hit` reads only),
/// plus the two unsuffixed corpora, and they live in several command modules
/// (`applications/cache.rs`, `enterprise_application.rs`, `managed_identity.rs`,
/// `arm_roles.rs`, `exchange/mail_scopes.rs`, `search.rs`, `gallery.rs`), so the
/// ratchet walks the whole commands tree rather than one file: a production fn
/// with the suffix whose body reads the cache — directly, or through another
/// accessor — is an accessor.
///
/// The Graph client is walked too, without the suffix gate: its read-throughs
/// are named for what they fetch (`resolve_resource_sp`,
/// `list_all_oauth2_grants`), not for the cache, so any production fn there
/// whose own body reads the cache directly is an accessor — not transitively,
/// since a client method calling a read-through is itself one only if a
/// command can reach the hit through it, and every such method reads the
/// cache in its own body. The prewarm helpers ([`GRAPH_PREWARMS`]) are
/// exempt: they return `()`, so no answer comes back from their hits. The
/// discovered set must equal the list in both directions.
/// `command_modules()` already leaves out the `tests.rs`
/// siblings and strips inline test modules; `test_support` and the handler-test
/// modules are skipped by [`mounted_test_only`]; and a suffixed helper that
/// reads no cache (`search::probe_hit`) is not an accessor.
#[test]
fn every_index_accessor_counts_as_a_cache_read() {
    const UNSUFFIXED: &[&str] = &["search_corpus", "load_gallery_corpus"];
    let mut discovered: std::collections::BTreeSet<String> = Default::default();
    let mut modules: std::collections::BTreeSet<String> = Default::default();
    for (name, src) in super::sources::command_modules() {
        if mounted_test_only(&name) {
            continue;
        }
        for f in super::sources::functions_in(&src) {
            let candidate = f.name.ends_with("_cached")
                || f.name.ends_with("_hit")
                || UNSUFFIXED.contains(&f.name.as_str());
            if !candidate {
                continue;
            }
            let (flat, _) = flatten_out_whitespace(&f.body);
            if first_cache_read(&flat).is_some() {
                discovered.insert(f.name.clone());
                modules.insert(name.clone());
            }
        }
    }
    let mut prewarms_seen: Vec<String> = Vec::new();
    for (name, src) in graph_client_modules() {
        for f in super::sources::functions_in(&src) {
            let (flat, _) = flatten_out_whitespace(&f.body);
            if first_direct_cache_read(&flat).is_none() {
                continue;
            }
            if GRAPH_PREWARMS.contains(&f.name.as_str()) {
                assert!(
                    returns_unit(&src, &f),
                    "`{}` is exempt as a prewarm that returns `()`, but now returns a value                      a command could answer from — list it in CACHED_ACCESSORS instead",
                    f.name
                );
                prewarms_seen.push(f.name.clone());
                continue;
            }
            discovered.insert(f.name.clone());
            // Prefixed so a graph file never aliases a commands module of the
            // same name in the module floor below.
            modules.insert(format!("graph::{name}"));
        }
    }
    for prewarm in GRAPH_PREWARMS {
        assert!(
            prewarms_seen.iter().any(|p| p == prewarm),
            "`{prewarm}` is exempt but no longer reads the cache — drop the exemption"
        );
    }
    // 16 commands-tree accessors (15 plus the App Registrations counts reader)
    // and the Graph client's 10 read-throughs = 26, across at least the five
    // commands modules plus four graph files (directory, policies,
    // roles_grants, service_principals).
    assert!(
        discovered.len() >= 26 && modules.len() >= 9,
        "found only {discovered:?} across {modules:?} — the scan is broken"
    );
    let listed: std::collections::BTreeSet<String> = CACHED_ACCESSORS
        .iter()
        .map(|a| a.trim_end_matches('(').to_string())
        .collect();
    let missing: Vec<&String> = discovered.difference(&listed).collect();
    assert!(
        missing.is_empty(),
        "these index accessors read the cache but are not in CACHED_ACCESSORS, so a command \
         reading through them escapes the session rule: {missing:?}"
    );
    let stale: Vec<&String> = listed.difference(&discovered).collect();
    assert!(
        stale.is_empty(),
        "CACHED_ACCESSORS names fns that no longer read the cache (or no longer exist): \
         {stale:?}"
    );
}

/// Graph-client fns that read the cache only to skip what is already cached and
/// return `()`: no answer comes back from their hits, so a command calling one
/// is not answering from cache. Each must still return `()`
/// ([`returns_unit`]).
const GRAPH_PREWARMS: &[&str] = &["prewarm_sps"];

/// Whether `f`, found in `src`, declares no return type: nothing but
/// whitespace (and no `->`) between its parameter list and its body.
fn returns_unit(src: &str, f: &super::sources::Function) -> bool {
    let header = format!("fn {}(", f.name);
    let Some(at) = src.find(&header) else {
        return false;
    };
    let after_params = at + header.len() + f.params.len() + 1;
    src[after_params..]
        .split('{')
        .next()
        .is_some_and(|between| !between.contains("->"))
}

/// A full `/applications` list scan has exactly one caching home:
/// `applications::scan_app_list`, behind `app_scan_gate`.
///
/// Launch used to page the whole collection three times concurrently — the App
/// Registrations list, the credential-expiry roll-up and the app-name index each
/// ran their own scan, although one `$select` superset covers all three and the
/// same mutation tiers bust them. The one other caller is deliberate: the audit
/// run needs `$expand=owners`. Counted per module on non-comment lines; the
/// total is asserted exactly so the rule cannot pass vacuously.
#[test]
fn the_full_application_list_scan_has_one_home() {
    const EXPECTED: [(&str, usize); 2] = [
        ("commands/applications/mod.rs", 1),
        ("commands/audit/run.rs", 1),
    ];
    let mut offenders: Vec<String> = Vec::new();
    let mut total = 0usize;
    for (name, src) in super::sources::command_modules() {
        let found = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//") && l.contains("list_applications_all("))
            .count();
        total += found;
        let expected = EXPECTED
            .iter()
            .find(|(m, _)| *m == name)
            .map_or(0, |(_, n)| *n);
        if found != expected {
            offenders.push(format!("{name}: {found} scan(s), expected {expected}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "full `/applications` list scan(s) outside their homes: {offenders:#?}\n\
         Read the app list through `apps_pairing_cached` / `credential_expirations_cached` / \
         `app_name_index_cached`, which share one gated scan (`scan_app_list`). A new bare scan \
         is the third-concurrent-scan bug this rule exists for. The audit's `$expand=owners` run \
         is the deliberate exception."
    );
    assert_eq!(
        total,
        EXPECTED.iter().map(|(_, n)| n).sum::<usize>(),
        "the scan counter found {total} call site(s) — the source walk or the matcher is broken"
    );
}

/// The service-principal index scan has exactly one home,
/// `applications::scan_sp_index`, and only runs behind the index's single-flight
/// gate: from `sp_index_cached` on a miss, or `sp_index_reread` for a reader
/// with proof the cached copy is out of date.
///
/// Six surfaces read the index, and on a cold tenant they fire together. The
/// audit's prefetch checked the cache and then ran the scan itself, outside
/// the gate, so an audit started while a list, search or backup reader was
/// mid-scan paged all of `/servicePrincipals` a second time beside it and
/// raced it to the same pinned key. Counted per module on non-comment lines;
/// the total is asserted exactly so the rule cannot pass vacuously.
#[test]
fn the_sp_index_scan_has_one_home() {
    const HOME: &str = "commands/applications/cache.rs";
    let mut offenders: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut callers: Vec<String> = Vec::new();
    for (name, src) in super::sources::command_modules() {
        for f in super::sources::functions_in(&src) {
            if f.body.contains("scan_sp_index(") {
                if !f.body.contains(".single_flight(") {
                    offenders.push(format!("{name}: `{}` scans outside the gate", f.name));
                }
                callers.push(f.name);
            }
        }
        let found = src
            .lines()
            .filter(|l| {
                !l.trim_start().starts_with("//") && l.contains("list_service_principals_index(")
            })
            .count();
        total += found;
        let expected = usize::from(name == HOME);
        if found != expected {
            offenders.push(format!("{name}: {found} scan(s), expected {expected}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "service-principal index scan(s) outside their home: {offenders:#?}\n\
         Read the index through `sp_index_hit` / `sp_index_cached` / `indexes_cached`: a bare \
         `list_service_principals_index` skips the single-flight gate, so a cold reader pages \
         the whole collection again beside the one already in flight."
    );
    assert_eq!(
        total, 1,
        "the scan counter found {total} call site(s) — the source walk or the matcher is broken"
    );
    callers.sort();
    assert_eq!(callers, ["sp_index_cached", "sp_index_reread"]);
}

/// `run_audit` replaces an out-of-date index before anything joins on it: the
/// SP-only candidates, the per-app lookups and the count of flagged principals
/// with no row. A join above that line would work on the old copy, and a
/// service principal added since would be missing or counted as unmatched.
/// `run_audit` needs an `AppHandle`, so only its source can show the order.
#[test]
fn the_audit_uses_the_index_only_once_it_is_current() {
    let (_, src) = super::sources::command_modules()
        .into_iter()
        .find(|(name, _)| name == "commands/audit/run.rs")
        .expect("the audit runner moved");
    let run = super::sources::functions_in(&src)
        .into_iter()
        .find(|f| f.name == "run_audit")
        .expect("run_audit moved");
    let (flat, _) = flatten_out_whitespace(&run.body);
    let refreshed = flat
        .find("refresh_outdated_sp_index(")
        .expect("run_audit no longer refreshes an out-of-date index");
    for joined in [
        "sp_audit_candidates(&sp_index,",
        "RunSps::new(Arc::clone(&sp_index))",
        "risky.unmatched(&sp_index,",
    ] {
        let at: Vec<usize> = flat.match_indices(joined).map(|(at, _)| at).collect();
        assert_eq!(at.len(), 1, "`{joined}` is used {} times", at.len());
        assert!(at[0] > refreshed, "`{joined}` runs before the refresh");
    }
}

/// The audit run is written to the cache **only** inside
/// `if run_is_cacheable(…) { … }`.
///
/// AGENTS.md: "a cancelled/truncated/degraded run is never cached nor shown as
/// an all-clear". `run_is_cacheable` is exhaustively unit-tested in
/// `commands/audit/tests.rs`, but that pins the predicate, not its use — a refactor
/// that moved the write out of the `if`, or added a second one for a "partial
/// snapshot", compiled and passed every test.
///
/// Keyed on the audit-run KEY rather than on `CacheKind::Audit`: that kind is
/// shared with the site and Key Vault sweeps, which carry their own guards. The
/// key is passed by value only on a direct write (reads and invalidations
/// borrow it as `&audit_cache_key(…)`), so the match below sees exactly those
/// writes; the guarded write names no key, so it is found through the watch
/// minted for the audit-run key (`let <w> = ….generation_for(CacheKind::Audit,
/// &audit_cache_key(…))` → `…_if_current(<w>,`).
#[test]
fn the_audit_run_is_cached_only_behind_run_is_cacheable() {
    const WRITES: [&str; 3] = [".put(", ".put_typed(", ".put_static_index("];
    const KEY_ARG: &str = "CacheKind::Audit,audit_cache_key(";
    const WATCH: &str = "generation_for(CacheKind::Audit,&audit_cache_key(";
    let mut sites = 0usize;
    let mut offenders: Vec<String> = Vec::new();
    for (name, src) in super::sources::command_modules() {
        let code: String = code_lines(&src).collect::<Vec<_>>().join("\n");
        let (flat, _) = flatten_out_whitespace(&code);
        let mut writes: Vec<(usize, usize)> = Vec::new();
        let mut from = 0usize;
        while let Some(hit) = flat[from..].find(KEY_ARG) {
            let at = from + hit;
            from = at + KEY_ARG.len();
            if WRITES.iter().any(|w| flat[..at].ends_with(w)) {
                writes.push((at, from));
            }
        }
        let mut from = 0usize;
        while let Some(hit) = flat[from..].find(WATCH) {
            let at = from + hit;
            from = at + WATCH.len();
            // `let<ident>=…generation_for(` — the binding the store will name.
            let Some(watch) = flat[..at]
                .rfind("let")
                .and_then(|l| flat[l + 3..at].split_once('='))
                .map(|(ident, _)| ident.to_string())
                .filter(|i| !i.is_empty() && i.chars().all(|c| c.is_alphanumeric() || c == '_'))
            else {
                continue;
            };
            let store = format!("_if_current({watch},");
            let mut s = from;
            while let Some(hit) = flat[s..].find(&store) {
                let at = s + hit;
                s = at + store.len();
                writes.push((at, s));
            }
        }
        for (at, end) in writes {
            sites += 1;
            if !guarded_by_run_is_cacheable(&flat, at) {
                let start = at.saturating_sub(80);
                let start = (start..at)
                    .find(|&i| flat.is_char_boundary(i))
                    .unwrap_or(at);
                offenders.push(format!("{name}: …{}", &flat[start..end]));
            }
        }
    }
    assert!(
        sites >= 1,
        "no audit-run cache write (a guarded store through the audit-run watch, or \
         `.put(CacheKind::Audit, audit_cache_key(…)`) found in any command module — the walk or \
         the matcher is broken, and this rule is checking nothing"
    );
    assert!(
        offenders.is_empty(),
        "an audit-run cache write is not directly inside `if run_is_cacheable(…) {{ … }}`:\n  {}\n\
         AGENTS.md: \"a cancelled/truncated/degraded run is never cached\" — `run_is_cacheable` \
         is the one predicate that says so; write the run only inside its `if`.",
        offenders.join("\n  ")
    );
}

/// How often `body` names a token pre-acquire: any identifier of the form
/// `ensure_…_token`, whatever it is called on or passed to, so a renamed
/// receiver, `AppState::ensure_…_token(state, …)` and a bare function reference
/// all count.
fn token_pre_acquires(body: &str) -> usize {
    body.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|ident| ident.starts_with("ensure_") && ident.ends_with("_token"))
        .count()
}

#[test]
fn a_token_pre_acquire_is_recognised_however_it_is_written() {
    for body in [
        "match state.ensure_audit_log_token(t).await {",
        "app\n    .ensure_feature_token(t, f)\n    .await",
        "AppState::ensure_arm_token(state, t).await",
        "with(AppState::ensure_arm_token)",
    ] {
        assert_eq!(token_pre_acquires(body), 1, "{body}");
    }
    for body in [
        "state.ensure_scope(t)",
        "my_ensure_arm_token(t)",
        "token(t)",
    ] {
        assert_eq!(token_pre_acquires(body), 0, "{body}");
    }
}

/// Every token the audit pre-acquires has its failure classified by
/// `pre_acquire_gap`, so a sign-in service that never answered is a coverage
/// gap and the run stays out of the cache.
///
/// The risky-service-principal check mapped EVERY token failure to "not
/// available in this tenant" while its siblings each carried their own copy of
/// the split: a network blip switched the compromised-principal check off and
/// the run cached itself as a clean, complete scan.
///
/// Derived from the `ensure_…_token` names in `commands/audit/`. The rule
/// judges a whole function, so a function may hold only one: a second one,
/// dropped, would hide behind the first one's classifier (or its exemption).
/// `PRE_ACQUIRES` counts them, so one the scan stops seeing fails too. `EXEMPT`
/// names the two whose loss is documented as never a gap. Not seen: a token
/// taken in a helper outside `commands/audit/`.
#[test]
fn every_audit_pre_acquire_failure_is_classified() {
    use super::sources::{calls, command_modules, functions_in};
    const CLASSIFIER: &str = "pre_acquire_gap";
    const PRE_ACQUIRES: usize = 5;
    // Both only add advice and never degrade a run by design: see "Unavailable
    // disables, never degrades" in docs/architecture/audit-findings-and-remediation.md
    // and `UsagePrefetch`'s doc.
    const EXEMPT: [&str; 2] = ["prefetch_credential_activity", "prefetch_graph_usage"];

    let mut acquiring: Vec<(String, usize)> = Vec::new();
    let mut offenders: Vec<String> = Vec::new();
    let mut spelled: Vec<String> = Vec::new();
    for (module, src) in command_modules() {
        if !module.starts_with("commands/audit/") {
            continue;
        }
        let fns = functions_in(&src);
        // One helper level: the classifier itself, or a function that calls it.
        let classifies = |body: &str| {
            calls(body, CLASSIFIER)
                || fns
                    .iter()
                    .any(|f| calls(&f.body, CLASSIFIER) && calls(body, &f.name))
        };
        for f in &fns {
            // The codes are spelled in the classifier alone; a second copy is
            // how the three checks drifted apart.
            if f.body.contains("\"unexpected_responder\"") {
                spelled.push(f.name.clone());
            }
            let held = token_pre_acquires(&f.body);
            if held == 0 {
                continue;
            }
            acquiring.push((f.name.clone(), held));
            if !EXEMPT.contains(&f.name.as_str()) && !classifies(&f.body) {
                offenders.push(format!("{module}::{}", f.name));
            }
        }
    }
    for exempt in EXEMPT {
        assert!(
            acquiring.iter().any(|(f, _)| f == exempt),
            "`{exempt}` no longer pre-acquires a token; drop it from EXEMPT"
        );
    }
    let crowded: Vec<&(String, usize)> = acquiring.iter().filter(|(_, held)| *held > 1).collect();
    assert!(
        crowded.is_empty(),
        "one token pre-acquire per function, or a dropped one hides behind the other's \
         classifier: {crowded:?}. Give each its own function."
    );
    assert!(
        offenders.is_empty(),
        "these audit reads pre-acquire a token and drop why it failed:\n  {}\n\
         Pass the error through `{CLASSIFIER}` and return its gap, or an unreachable sign-in \
         service reads as \"not available in this tenant\" and the run is cached as complete.",
        offenders.join("\n  ")
    );
    assert_eq!(
        acquiring.len(),
        PRE_ACQUIRES,
        "the audit's token pre-acquires changed: {acquiring:?}. If that is meant, update \
         PRE_ACQUIRES; if not, the scan no longer recognises one and stopped checking it."
    );
    assert_eq!(
        spelled,
        [CLASSIFIER],
        "the codes that mean \"the token endpoint never answered\" belong in `{CLASSIFIER}` only"
    );
}

/// Whether the flattened code at `at` sits DIRECTLY in the block of an
/// `if run_is_cacheable(…)`: walk back to the nearest unmatched `{`, and the
/// statement text before it must be that `if`. Rejects a negated condition, an
/// `else` block, a write after the block, and a write nested in another `if`.
fn guarded_by_run_is_cacheable(flat: &str, at: usize) -> bool {
    let bytes = flat.as_bytes();
    let mut depth = 0usize;
    let mut open = None;
    for i in (0..at).rev() {
        match bytes[i] {
            b'}' => depth += 1,
            b'{' if depth == 0 => {
                open = Some(i);
                break;
            }
            b'{' => depth -= 1,
            _ => {}
        }
    }
    let Some(open) = open else {
        return false;
    };
    let head_start = flat[..open].rfind([';', '{', '}']).map_or(0, |i| i + 1);
    flat[head_start..open].starts_with("ifrun_is_cacheable(")
}

#[test]
fn the_run_is_cacheable_guard_detector_rejects_every_escape() {
    // The regression guard for the guard: each rejected shape is a refactor that
    // compiles and would otherwise pass.
    fn check(src: &str) -> bool {
        let (flat, _) = flatten_out_whitespace(src);
        let at = flat
            .find("CacheKind::Audit,audit_cache_key(")
            .expect("fixture carries a write");
        guarded_by_run_is_cacheable(&flat, at)
    }
    assert!(check(
        "let run = x;\nif run_is_cacheable(c, t, &d) {\n    state\n        .cache\n        \
         .put(CacheKind::Audit, audit_cache_key(&t), &run);\n}"
    ));
    for escape in [
        "fn f() { let run = x; state.cache.put(CacheKind::Audit, audit_cache_key(&t), &run); }",
        "fn f() { if !run_is_cacheable(c, t, &d) { state.cache.put(CacheKind::Audit, \
         audit_cache_key(&t), &run); } }",
        "fn f() { if run_is_cacheable(c, t, &d) {} else { state.cache.put(CacheKind::Audit, \
         audit_cache_key(&t), &run); } }",
        "fn f() { if run_is_cacheable(c, t, &d) { if other { state.cache.put(CacheKind::Audit, \
         audit_cache_key(&t), &run); } } }",
        "fn f() { if run_is_cacheable(c, t, &d) { log(); } state.cache.put(CacheKind::Audit, \
         audit_cache_key(&t), &run); }",
    ] {
        assert!(
            !check(escape),
            "detector accepted an unguarded write: {escape}"
        );
    }
}

/// The `sign_out` command's own steps are fenced on the epoch its keyring
/// delete moved to, like the service's sweep (N12).
///
/// A sign-in that landed while a sign-out ran used to keep its session but
/// lose `last_account` (the next launch showed the sign-in card) and its
/// freshly swept tenant caches, because the command cleared both
/// unconditionally after the service call. The remembered account is now
/// cleared only inside the settings write, while the epoch is still the
/// sign-out's (`forget_account_after_sign_out`), and the tenant sweep runs only
/// while it still is.
#[test]
fn the_sign_out_command_fences_its_steps_on_its_own_bump() {
    let auth = include_str!("../../src/commands/auth.rs").replace("\r\n", "\n");
    let (_, after) = auth
        .split_once("pub async fn sign_out(")
        .expect("the sign_out command");
    let (body, _) = after.split_once("\n}\n").expect("the end of sign_out");
    let code: String = code_lines(body).collect::<Vec<_>>().join("\n");
    assert!(
        code.contains("let bumped = state.auth.sign_out("),
        "sign_out binds the epoch the service moved to as `bumped`"
    );
    assert!(
        code.contains("forget_account_after_sign_out(bumped)")
            && !code.contains("forget_account()"),
        "sign_out clears the remembered account only through the fenced helper"
    );
    let (before_sweep, _) = code
        .split_once("forget_tenant(")
        .expect("sign_out still sweeps the tenant");
    assert!(
        before_sweep.contains("if state.auth.session_epoch() == bumped"),
        "sign_out sweeps the tenant only while its own bump is the latest"
    );

    let state = include_str!("../../src/state.rs").replace("\r\n", "\n");
    let (_, after) = state
        .split_once("pub async fn forget_account_after_sign_out(")
        .expect("AppState::forget_account_after_sign_out");
    let (helper, _) = after.split_once("\n    }\n").expect("its end");
    let (_, inside) = helper
        .split_once("mutate_settings_off_worker(")
        .expect("the helper writes through mutate_settings_off_worker");
    let (check, clear) = inside
        .split_once("settings.last_account = None")
        .expect("the helper clears last_account");
    assert!(
        check.contains("session_epoch() == bumped") && !clear.is_empty(),
        "the epoch check runs inside the settings write, before the clear"
    );
}

/// Sign-out forgets **every** per-tenant map on `AppState`, through one sweep.
///
/// `sign_out` used to drop two of the five client maps by hand and leave the Key
/// Vault / ARM / Log Analytics clients (and the tenant's single-flight gates)
/// behind — harmless today, since a client holds no token, but a list someone
/// must remember to extend. `AppState::forget_tenant` is the one sweep; this rule
/// derives the field list from the struct itself, so a new `Mutex<HashMap<…>>`
/// fails here until the sweep names it.
#[test]
fn sign_out_forgets_every_per_tenant_map_on_app_state() {
    // A Windows checkout has CRLF line endings, and the block ends below are
    // found by splitting on "\n}\n", so normalise before scanning.
    let state = include_str!("../../src/state.rs").replace("\r\n", "\n");
    let state = state.as_str();
    let (_, after) = state
        .split_once("pub struct AppState {")
        .expect("AppState struct in state.rs");
    let (body, _) = after.split_once("\n}\n").expect("end of AppState struct");
    let names: Vec<&str> = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && l.contains("Mutex<HashMap<"))
        .filter_map(|l| l.split_once(':'))
        .filter_map(|(before, _)| before.split_whitespace().last())
        .collect();
    assert!(
        names.len() >= 6,
        "expected the single-flight map plus five client maps on AppState, found {names:?} \
         — the field scan has gone vacuous"
    );
    assert!(
        names.contains(&"kv_clients"),
        "field scan missed kv_clients: {names:?}"
    );

    let (_, after) = state
        .split_once("pub fn forget_tenant(")
        .expect("AppState::forget_tenant in state.rs");
    let (forget, _) = after.split_once("\n    }\n").expect("end of forget_tenant");
    for name in &names {
        assert!(
            forget.contains(&format!("self.{name}")),
            "`AppState::{name}` is a per-tenant map sign-out does not forget — \
             name it in `AppState::forget_tenant`"
        );
    }
    assert!(
        forget.contains("invalidate_tenant("),
        "`AppState::forget_tenant` must sweep every cache kind via `invalidate_tenant`"
    );

    let auth = include_str!("../../src/commands/auth.rs").replace("\r\n", "\n");
    let (_, after) = auth
        .split_once("pub async fn sign_out(")
        .expect("sign_out command in commands/auth.rs");
    let (sign_out, _) = after.split_once("\n}\n").expect("end of sign_out");
    assert!(
        sign_out.contains("forget_tenant("),
        "`sign_out` must call `AppState::forget_tenant`, the one sign-out sweep"
    );
    assert!(
        !sign_out.contains("_clients.lock()"),
        "`sign_out` re-inlines a partial client sweep — call `AppState::forget_tenant` instead, \
         or a per-tenant map sign-out does not forget slips back in"
    );
}

/// Sign-in sweeps the tenant's data caches; re-authentication never does.
///
/// The account picker can hand back a different operator on the same tenant,
/// and every cache key is `{tenant_id}|{kind}` — no account — so without the
/// sweep the new operator was served the previous one's lists and audit run.
/// `reauthenticate` is the opposite contract (same account, enforced by an
/// oid check; the caches are the point of re-authenticating in place), so it
/// must not grow the same call.
#[test]
fn sign_in_forgets_the_tenant_but_reauthenticate_keeps_its_caches() {
    let auth = include_str!("../../src/commands/auth.rs").replace("\r\n", "\n");
    let body = |name: &str| -> String {
        let (_, after) = auth
            .split_once(&format!("pub async fn {name}("))
            .unwrap_or_else(|| panic!("{name} command in commands/auth.rs"));
        let (body, _) = after
            .split_once("\n}\n")
            .unwrap_or_else(|| panic!("end of {name}"));
        // Comments stripped, so prose that mentions the call can't satisfy
        // (or trip) the rule.
        code_lines(body).collect::<Vec<_>>().join("\n")
    };
    assert!(
        body("sign_in").contains("forget_tenant("),
        "`sign_in` must call `AppState::forget_tenant`: a different account on the same tenant \
         would otherwise read the previous account's cached data"
    );
    assert!(
        !body("reauthenticate").contains("forget_tenant("),
        "`reauthenticate` restores the SAME account in place and must keep the data caches"
    );
}

/// Every service-principal tag writer (the HideApp toggle, the grant-expiry
/// commands) re-reads and writes back the whole collection, so each holds the
/// one per-SP gate, `grant_expiry::sp_tags_gate_key`: two unserialized writers
/// drop each other's tags (a HideApp toggle racing an expiry write loses one).
#[test]
fn every_sp_tag_writer_holds_the_shared_gate() {
    use super::sources::{calls, command_functions};
    /// `(writer, why it needs no gate)`.
    const EXEMPT: &[(&str, &str)] = &[(
        "restore_enterprise_app",
        "writes the backup's tags onto a service principal this restore created moments \
         earlier: no other writer can know its id yet",
    )];
    let writers: Vec<_> = command_functions()
        .into_iter()
        .filter(|f| calls(&f.body, "set_service_principal_tags"))
        .filter(|f| !EXEMPT.iter().any(|(name, _)| *name == f.name))
        .collect();
    assert!(
        writers.len() >= 3,
        "expected the HideApp toggle and both grant-expiry writers, found {:?}",
        writers.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    for f in &writers {
        assert!(
            calls(&f.body, "sp_tags_gate_key"),
            "`{}` writes service-principal tags without holding the per-SP gate \
             (`grant_expiry::sp_tags_gate_key`)",
            f.name
        );
    }
}

/// A grant expiry outlives a grant revoked anywhere else, and a later grant of
/// the same permission would inherit its date (and Rule 25 would revoke it).
/// So every path that revokes an app-role assignment prunes the expiries the
/// service principal no longer holds a grant for — or, for a downgrade,
/// carries the expiry onto the narrower grant it made. The org-wide strip every
/// scoping goes through ends the expiries of exactly the grants it removed
/// (`end_expiries`): it leaves them declared, so a prune would keep one past its
/// date, and the audit would list access the app no longer has.
#[test]
fn every_app_role_revoke_prunes_unheld_expiries() {
    use super::sources::{calls, command_functions};
    /// `(revoker, why it needs no prune)`.
    const EXEMPT: &[(&str, &str)] = &[(
        "revoke_expired",
        "the Rule 25 Fix clears the expiries of the grants it ends itself",
    )];
    /// `(stateless core, the caller that prunes for it)`.
    const DELEGATED: &[(&str, &str)] = &[(
        "downgrade_application_permission_core",
        "downgrade_application_permission",
    )];
    let functions = command_functions();
    let prunes = |name: &str| {
        functions.iter().any(|f| {
            f.name == name
                && (calls(&f.body, "prune_unheld_expiries") || calls(&f.body, "carry_expiry"))
        })
    };
    let revokers: Vec<_> = functions
        .iter()
        .filter(|f| calls(&f.body, "remove_app_role_assignment"))
        .filter(|f| !EXEMPT.iter().any(|(name, _)| *name == f.name))
        .collect();
    assert!(
        revokers.len() >= 4,
        "expected the Permissions-tab revoke, the downgrade, the redundant-permissions Fix and \
         the org-wide strip, found {:?}",
        revokers.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    // Every scoping's removal is the strip's, so it ends the expiries for all
    // its callers: they can't forget to, and must word what the date's end means.
    let strip = revokers
        .iter()
        .find(|f| f.name == "strip_app_role_grants")
        .expect("the org-wide strip revokes app-role assignments");
    assert!(
        calls(&strip.body, "end_expiries") && !calls(&strip.body, "prune_unheld_expiries"),
        "`strip_app_role_grants` must end the expiries of the grants it removed whatever their \
         date (`grant_expiry::end_expiries`); a prune keeps a passed one that is still declared"
    );
    for f in revokers.iter().filter(|f| f.name != strip.name) {
        let pruner = DELEGATED
            .iter()
            .find(|(core, _)| *core == f.name)
            .map_or(f.name.as_str(), |(_, caller)| caller);
        assert!(
            prunes(pruner),
            "`{pruner}` revokes an app-role assignment without pruning the expiries it no longer \
             holds (`grant_expiry::prune_unheld_expiries` / `carry_expiry`)"
        );
    }
}
