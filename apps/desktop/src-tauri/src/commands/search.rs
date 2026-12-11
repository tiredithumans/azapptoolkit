//! Global-search command backing the top-bar search input.
//!
//! If the query parses as a GUID, runs exact lookups by object id and app id.
//! Otherwise it substring-matches ("contains anywhere") on display name, appId,
//! and object id across all three identity kinds. Microsoft Graph OData has no
//! `contains()` for directory objects (only `startswith` / token-based
//! `$search`), so true match-anywhere is done in memory over the tenant's
//! cached app-registration and service-principal indexes — the same cached
//! enumerations the App Registrations / Enterprise Apps lists populate, so a
//! warm tenant filters instantly.
//!
//! Both caps this path is subject to are reported, never just applied: the
//! per-kind display cap through the `*_total` counts and either tenant-wide
//! index cap the corpus inherits through `corpus_truncated`. A GUID lookup that
//! failed for any reason but "not found" is reported too, through
//! `lookup_degraded`. This is the fastest input in the app, and an operator
//! treats its silence as an answer — so a result set that quietly omits rows is
//! the one failure mode it cannot have.

use std::sync::Arc;

use azapptoolkit_core::cache::CacheKind;
use azapptoolkit_core::models::{Application, ServicePrincipal};
use azapptoolkit_graph::client::SP_INDEX_MAX;
use azapptoolkit_graph::{GraphClient, GraphError};
use tauri::State;

use crate::commands::applications::{APPS_MAX, search_corpus_key};
use crate::commands::guid::is_guid;
use crate::dto::UiError;
use crate::dto::search::{GlobalSearchResults, SearchHit};
use crate::state::AppState;

/// Per-kind cap on rows returned to the dropdown. Keeps the response small
/// and the UI predictable.
///
/// The cap is fine; hiding it was not. Every bucket also reports its **pre-cap**
/// match count (`*_total` on [`GlobalSearchResults`]) so the dropdown can say
/// "10 of 47" instead of presenting a truncated set as the whole answer.
const SEARCH_TOP: u32 = 10;

// `corpus_cap` reports ONE number for a corpus built from two capped indexes.
// That is honest only while the two caps are equal (caching-and-search.md: they
// "must not drift"), so the assumption is pinned where it is made.
const _: () = assert!(
    APPS_MAX == SP_INDEX_MAX,
    "corpus_cap names one cap for both indexes the corpus is built from"
);

/// Which result bucket a corpus row belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchKind {
    AppReg,
    Enterprise,
    ManagedIdentity,
}

/// One pre-lowercased search-corpus row: the display fields plus their
/// lowercased forms (computed once at build time, not per query) and the
/// result bucket. Typed-cached as `Arc<Vec<SearchRow>>` so a debounced
/// keystroke reuses it via a refcount clone — no per-query deserialize of the
/// full SP/Application models and no per-query re-lowercasing.
struct SearchRow {
    id: String,
    app_id: String,
    display_name: String,
    name_lc: String,
    app_id_lc: String,
    id_lc: String,
    kind: SearchKind,
}

/// The tenant's search corpus: the pre-lowercased rows plus what the snapshot
/// could NOT see.
///
/// `index_truncated` covers BOTH halves: the service-principal index at
/// `SP_INDEX_MAX` (the signal the Enterprise Applications and Managed Identities
/// lists render through `IndexCapNotice`, and App Registrations through
/// `PairingCapNotice` for its pair links) and the app-registration index at
/// `APPS_MAX`. It is carried here rather than re-derived per query for two
/// reasons: after the two halves are merged the rows are indistinguishable, so
/// the count is unrecoverable; and re-asking the
/// index would put a second tenant-wide read back on the debounced keystroke
/// path this whole cache exists to keep clear. It is a property of the snapshot,
/// so it is cached with the snapshot.
struct SearchCorpus {
    rows: Vec<SearchRow>,
    index_truncated: bool,
}

/// One half of the corpus, degrading a failed index read to no rows for that
/// half instead of failing the search. Named rather than a closure because the
/// two halves hold different element types.
///
/// Returns whether the half actually loaded. The caller **must** carry that
/// through: degrading the current query is the documented contract, but caching
/// the degraded result is not. An empty half is indistinguishable from a tenant
/// with no such objects once it is stored, so a single transient Graph error
/// used to hide every app registration (or every enterprise app) from search for
/// the whole `Lists` TTL — pinned, so LRU could not evict it either.
fn corpus_half<T>(
    index: Result<Arc<Vec<T>>, azapptoolkit_graph::GraphError>,
    which: &str,
) -> (Arc<Vec<T>>, bool) {
    match index {
        Ok(v) => (v, true),
        Err(err) => {
            tracing::warn!(
                ?err,
                index = which,
                "global search: corpus half unavailable — serving partial results, not caching"
            );
            (Arc::new(Vec::new()), false)
        }
    }
}

/// Returns the tenant's typed-cached search corpus, building it from the SP +
/// app-name indexes on a miss (and seeding those indexes if cold). Invalidated
/// alongside its source indexes by `invalidate_app_lists`.
async fn search_corpus(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
) -> Arc<SearchCorpus> {
    let corpus_key = search_corpus_key(tenant_id);
    if let Some(corpus) = state
        .cache
        .get_typed::<SearchCorpus>(CacheKind::Lists, &corpus_key)
    {
        return corpus;
    }

    // Single-flight, like the two indexes below and the gallery corpus. A cold
    // corpus is the slow path (two directory scans), and it is reached from the
    // *keystroke* path: the debounce fires per burst, a resource re-run doesn't
    // cancel the command already in flight, and the focus prewarm races the
    // first query. Every one of those missed, so each rebuilt the corpus and
    // raced to overwrite the same pinned key.
    let gate = state.single_flight(&corpus_key);
    let _held = gate.lock().await;
    // Re-check: the build we queued behind has already populated the cache.
    if let Some(corpus) = state
        .cache
        .get_typed::<SearchCorpus>(CacheKind::Lists, &corpus_key)
    {
        return corpus;
    }

    // Captured BEFORE the (possibly multi-second) index fetch below. The two
    // indexes each refuse to store a snapshot older than a mutation that landed
    // mid-flight; the corpus is derived from them and must refuse on the same
    // terms, or `invalidate_app_lists` would drop all three and this would
    // immediately re-pin a pre-mutation corpus for the full `Lists` TTL — where
    // LRU cannot reach it, so a deleted app stayed searchable for an hour.
    let watch = state.cache.generation_for(CacheKind::Lists, &corpus_key);

    // Both halves of the corpus are the shared tenant-wide indexes the App Reg /
    // Enterprise lists populate — app registrations without a paired SP appear
    // only in the application index, which is why both are needed.
    //
    // `join`, not `try_join` (and not the paired `indexes_cached` the lists
    // use): on a double-cold tenant these still fetch concurrently, but a
    // failure on ONE index must degrade only its own half of the corpus. A
    // short-circuiting join would let an unreadable `/applications` blank the
    // service-principal results too — search's contract is partial results, not
    // an error.
    let (sps, apps) = futures_util::future::join(
        crate::commands::applications::sp_index_cached(state, client, tenant_id),
        crate::commands::applications::app_name_index_cached(state, tenant_id),
    )
    .await;
    let (sps, sps_ok) = corpus_half(sps, "service_principals");
    let (apps, apps_ok) = corpus_half(apps, "applications");

    let mut rows: Vec<SearchRow> = Vec::with_capacity(sps.len() + apps.len());
    for a in apps.iter() {
        rows.push(SearchRow {
            name_lc: a.display_name.to_lowercase(),
            app_id_lc: a.app_id.to_lowercase(),
            id_lc: a.id.to_lowercase(),
            id: a.id.clone(),
            app_id: a.app_id.clone(),
            display_name: a.display_name.clone(),
            kind: SearchKind::AppReg,
        });
    }
    for sp in sps.iter() {
        let kind = if sp.service_principal_type.as_deref() == Some("ManagedIdentity") {
            SearchKind::ManagedIdentity
        } else {
            SearchKind::Enterprise
        };
        rows.push(SearchRow {
            name_lc: sp.display_name.to_lowercase(),
            app_id_lc: sp.app_id.to_lowercase(),
            id_lc: sp.id.to_lowercase(),
            id: sp.id.clone(),
            app_id: sp.app_id.clone(),
            display_name: sp.display_name.clone(),
            kind,
        });
    }
    // Recorded at build time, from each half's own length. Both indexes are
    // bounded, and a tenant that hit either cap has objects the corpus never saw.
    // Only the SP half used to be checked, so a tenant with more registrations
    // than service principals lost registrations silently. Without this the
    // dropdown answers "No matches." for an object that is genuinely present —
    // the one lie this path must not tell, and the one the three inventory lists
    // already refuse to. A failed half is empty (len 0), which is right: failure
    // is reported by not caching, not as truncation.
    let corpus = Arc::new(SearchCorpus {
        rows,
        index_truncated: sps.len() >= SP_INDEX_MAX || apps.len() >= APPS_MAX,
    });
    // Pinned: rebuilding this corpus costs two full directory scans. Stored
    // only if this key was not invalidated since `watch` (see above) AND both
    // halves loaded — a partial corpus is served to this caller but never
    // cached, so the next keystroke retries the failed half instead of reading
    // a silent all-clear for the rest of the TTL.
    if sps_ok && apps_ok {
        state
            .cache
            .put_typed_index_if_current(watch, Arc::clone(&corpus));
    } else {
        tracing::warn!(
            tenant_id,
            "global search: corpus incomplete — serving it without caching"
        );
    }
    corpus
}

/// Warms the tenant's search corpus (and, transitively, the two tenant-wide
/// indexes it is built from) without running a query.
///
/// The corpus is `Lists`-TTL'd and dropped by every `invalidate_app_lists`, so
/// the first search after an idle hour — or after any app mutation — paid for
/// two full directory scans *on the keystroke path*, which is the multi-second
/// "search hung" the top bar showed. The front-end fires this when the search
/// box takes focus, so the rebuild overlaps the operator typing instead of
/// blocking the query. Best-effort by construction: a warm corpus returns
/// immediately, a cold one is built exactly once (single-flight), and an
/// unreadable index degrades to a partial corpus rather than an error — the
/// same contract `global_search` itself has.
#[tauri::command]
pub async fn prefetch_search_corpus(
    state: State<'_, AppState>,
    tenant_id: String,
) -> Result<(), UiError> {
    // A warm corpus answers before any request is sent; `graph_for` only builds
    // token adapters, so it is not a session proof.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    let client = state.graph_for(&tenant_id);
    search_corpus(&state, &client, &tenant_id).await;
    Ok(())
}

#[tauri::command]
pub async fn global_search(
    state: State<'_, AppState>,
    tenant_id: String,
    query: String,
) -> Result<GlobalSearchResults, UiError> {
    // A warm corpus answers below before any request is sent, and `graph_for`
    // only builds token adapters — so without this a dead session (or a stale
    // tenant id) kept being answered from cache instead of `not_signed_in`.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    let trimmed = query.trim().to_string();
    if trimmed.is_empty() {
        return Ok(GlobalSearchResults {
            query: trimmed,
            ..Default::default()
        });
    }

    let client = state.graph_for(&tenant_id);

    if is_guid(&trimmed) {
        // GUID branch: probe ALL FOUR identities in parallel — a single GUID
        // can be an App Reg object id, an App Reg appId (shared with its
        // paired SP), or an SP object id / appId. The appId → SP probe is what
        // finds an enterprise app that has no local app registration at all
        // (gallery / third-party apps). Each probe is best-effort — a failed
        // lookup contributes no hit — but a failure other than "not found" also
        // flags the result (`lookup_degraded`): an unanswered probe is not a miss.
        let (app_by_app_id, app_by_obj_id, sp_by_obj_id, sp_by_app_id) =
            futures_util::future::join4(
                client.find_application_by_app_id(&trimmed),
                client.get_application(&trimmed),
                client.get_service_principal_by_object_id(&trimmed),
                client.get_service_principal_by_app_id(&trimmed),
            )
            .await;

        let (app_by_app_id, d1) = probe_hit(app_by_app_id, "application_by_app_id");
        let (app_by_obj_id, d2) = probe_hit(app_by_obj_id.map(Some), "application_by_object_id");
        let (sp_by_obj_id, d3) = probe_hit(sp_by_obj_id, "service_principal_by_object_id");
        let (sp_by_app_id, d4) = probe_hit(sp_by_app_id, "service_principal_by_app_id");
        let lookup_degraded = d1 || d2 || d3 || d4;

        let (app_registrations, enterprise_apps, managed_identities) =
            assemble_guid_hits(app_by_app_id, app_by_obj_id, sp_by_obj_id, sp_by_app_id);

        return Ok(GlobalSearchResults {
            query: trimmed,
            looked_up_as_guid: true,
            // A GUID probe is four exact Graph lookups, not a corpus filter: it
            // returns at most one hit per bucket, nothing is capped, and the
            // index cap cannot hide the object from it (an exact read reaches a
            // principal past the 10 000th just fine). So the totals are the
            // bucket lengths and no cap can hide anything — but a failed probe
            // can, and that is `lookup_degraded`.
            app_registrations_total: app_registrations.len(),
            enterprise_apps_total: enterprise_apps.len(),
            managed_identities_total: managed_identities.len(),
            corpus_truncated: false,
            corpus_cap: SP_INDEX_MAX,
            lookup_degraded,
            app_registrations,
            enterprise_apps,
            managed_identities,
        });
    }

    // Substring ("contains anywhere") branch. Graph can't do this server-side,
    // so filter the tenant's pre-lowercased search corpus in memory on display
    // name / appId / object id (the latter two also give partial-GUID matching).
    // A warm corpus is a refcount clone — no per-query deserialize or lowercasing.
    let needle = trimmed.to_lowercase();
    let corpus = search_corpus(&state, &client, &tenant_id).await;

    // Rank each match (lower = better) and keep the best SEARCH_TOP per kind.
    let mut matched = Matches::of(&corpus.rows, &needle);

    // Counted BEFORE `finalize` truncates — that ordering is the whole point.
    // Ten rows and a full stop is read as "there are ten"; ten rows under
    // "10 of 47" is read as "narrow the query", which is the truth.
    let app_total = matched.app_registrations.len();
    let ent_total = matched.enterprise_apps.len();
    let mi_total = matched.managed_identities.len();

    Ok(GlobalSearchResults {
        query: trimmed,
        looked_up_as_guid: false,
        app_registrations: finalize(&mut matched.app_registrations),
        enterprise_apps: finalize(&mut matched.enterprise_apps),
        managed_identities: finalize(&mut matched.managed_identities),
        app_registrations_total: app_total,
        enterprise_apps_total: ent_total,
        managed_identities_total: mi_total,
        corpus_truncated: corpus.index_truncated,
        corpus_cap: SP_INDEX_MAX,
        // Corpus-half failures are handled by serving the partial corpus
        // uncached; this flag is the GUID branch's exact-lookup signal.
        lookup_degraded: false,
    })
}

/// One exact GUID probe's answer, and whether it could NOT answer. Only a 404
/// (`GraphError::NotFound`, or the `Ok(None)` the lookups map 404 to) means
/// "not there"; a 429 past the retry budget, a 403, a network or session error
/// is an unanswered question, and search must say so rather than read as a miss.
fn probe_hit<T>(probe: Result<Option<T>, GraphError>, which: &str) -> (Option<T>, bool) {
    match probe {
        Ok(hit) => (hit, false),
        Err(GraphError::NotFound(_)) => (None, false),
        Err(err) => {
            tracing::warn!(
                ?err,
                probe = which,
                "global search: GUID lookup failed — reporting results as incomplete"
            );
            (None, true)
        }
    }
}

/// Buckets the four GUID-probe results into (app registrations, enterprise
/// apps, managed identities) hits, deduping within a bucket by object id.
/// Pure and unit-tested — the original GUID branch probed only two of the four
/// identities, which made an enterprise app unfindable by its appId (the exact
/// lookup an admin pastes from the portal).
fn assemble_guid_hits(
    app_by_app_id: Option<Application>,
    app_by_obj_id: Option<Application>,
    sp_by_obj_id: Option<ServicePrincipal>,
    sp_by_app_id: Option<ServicePrincipal>,
) -> (Vec<SearchHit>, Vec<SearchHit>, Vec<SearchHit>) {
    let mut app_registrations: Vec<SearchHit> = Vec::new();
    for a in [app_by_app_id, app_by_obj_id].into_iter().flatten() {
        if app_registrations.iter().any(|h| h.id == a.id) {
            continue;
        }
        app_registrations.push(SearchHit {
            id: a.id,
            app_id: Some(a.app_id),
            display_name: a.display_name,
        });
    }

    let mut enterprise_apps: Vec<SearchHit> = Vec::new();
    let mut managed_identities: Vec<SearchHit> = Vec::new();
    for sp in [sp_by_obj_id, sp_by_app_id].into_iter().flatten() {
        if enterprise_apps
            .iter()
            .chain(managed_identities.iter())
            .any(|h| h.id == sp.id)
        {
            continue;
        }
        let hit = SearchHit {
            id: sp.id,
            app_id: Some(sp.app_id),
            display_name: sp.display_name,
        };
        if sp.service_principal_type.as_deref() == Some("ManagedIdentity") {
            managed_identities.push(hit);
        } else {
            enterprise_apps.push(hit);
        }
    }
    (app_registrations, enterprise_apps, managed_identities)
}

/// Relevance rank for a substring match (lower = better), or `None` when the
/// needle occurs in none of the fields. Tiers: exact name, name prefix, GUID
/// prefix (appId / object id), then a substring anywhere. All inputs are
/// already lowercased — `needle` by the caller, the field forms at corpus build
/// time — so this does only comparisons, no per-call allocation.
fn relevance(needle: &str, name_lc: &str, app_id_lc: &str, id_lc: &str) -> Option<u8> {
    if name_lc == needle {
        Some(0)
    } else if name_lc.starts_with(needle) {
        Some(1)
    } else if app_id_lc.starts_with(needle) || id_lc.starts_with(needle) {
        Some(2)
    } else if name_lc.contains(needle) || app_id_lc.contains(needle) || id_lc.contains(needle) {
        Some(3)
    } else {
        None
    }
}

/// One corpus row the needle matched, borrowed from the corpus for the length
/// of the query. Ranking and the cap work on these, and a [`SearchHit`] (three
/// `String` copies) is built only for a row that survives the cap: a one- or
/// two-letter needle matches most of a large tenant (a hex letter is in nearly
/// every appId and object id), and a hit per match came to tens of thousands
/// of allocations, and a full sort, per query.
struct Ranked<'a> {
    rank: u8,
    /// Position in the corpus. The last sort key: rows tied on rank and name
    /// keep corpus order, as the stable sort this replaced kept them, and the
    /// order is total, so the unstable partial select is deterministic.
    pos: usize,
    row: &'a SearchRow,
}

impl Ranked<'_> {
    fn key(&self) -> (u8, &str, usize) {
        (self.rank, self.row.name_lc.as_str(), self.pos)
    }
}

/// Every corpus row a needle matches, bucketed by kind in corpus order.
#[derive(Default)]
struct Matches<'a> {
    app_registrations: Vec<Ranked<'a>>,
    enterprise_apps: Vec<Ranked<'a>>,
    managed_identities: Vec<Ranked<'a>>,
}

impl<'a> Matches<'a> {
    fn of(rows: &'a [SearchRow], needle: &str) -> Self {
        let mut matched = Self::default();
        for (pos, row) in rows.iter().enumerate() {
            let Some(rank) = relevance(needle, &row.name_lc, &row.app_id_lc, &row.id_lc) else {
                continue;
            };
            let bucket = match row.kind {
                SearchKind::AppReg => &mut matched.app_registrations,
                SearchKind::Enterprise => &mut matched.enterprise_apps,
                SearchKind::ManagedIdentity => &mut matched.managed_identities,
            };
            bucket.push(Ranked { rank, pos, row });
        }
        matched
    }
}

/// The best [`SEARCH_TOP`] of a bucket, best first: by rank, then lowercased
/// display name, then corpus position. A partial select finds them and only
/// they are sorted and copied out. The caller counts the bucket *before*
/// calling this — the count is what the dropdown needs, and it is
/// unrecoverable afterwards.
fn finalize(hits: &mut Vec<Ranked<'_>>) -> Vec<SearchHit> {
    let top = SEARCH_TOP as usize;
    if hits.len() > top {
        hits.select_nth_unstable_by(top - 1, |a, b| a.key().cmp(&b.key()));
        hits.truncate(top);
    }
    hits.sort_unstable_by(|a, b| a.key().cmp(&b.key()));
    hits.iter()
        .map(|h| SearchHit {
            id: h.row.id.clone(),
            app_id: Some(h.row.app_id.clone()),
            display_name: h.row.display_name.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str, app_id: &str, name: &str) -> Application {
        Application {
            id: id.into(),
            app_id: app_id.into(),
            display_name: name.into(),
            ..Default::default()
        }
    }

    fn sp(id: &str, app_id: &str, name: &str, sp_type: Option<&str>) -> ServicePrincipal {
        ServicePrincipal {
            id: id.into(),
            app_id: app_id.into(),
            display_name: name.into(),
            service_principal_type: sp_type.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn guid_hits_find_enterprise_app_by_app_id() {
        // The regression: an enterprise app with NO local app registration
        // (gallery / third-party) must be findable by its appId.
        let (apps, ents, mis) = assemble_guid_hits(
            None,
            None,
            None,
            Some(sp("sp-1", "guid-1", "Salesforce", Some("Application"))),
        );
        assert!(apps.is_empty());
        assert_eq!(ents.len(), 1);
        assert_eq!(ents[0].id, "sp-1");
        assert!(mis.is_empty());
    }

    #[test]
    fn guid_hits_pair_app_reg_and_enterprise_app_for_one_app_id() {
        // A tenant-owned app's appId identifies both halves of the pairing.
        let (apps, ents, _) = assemble_guid_hits(
            Some(app("obj-1", "guid-1", "Contoso API")),
            None,
            None,
            Some(sp("sp-1", "guid-1", "Contoso API", Some("Application"))),
        );
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].id, "obj-1");
        assert_eq!(ents.len(), 1);
        assert_eq!(ents[0].id, "sp-1");
    }

    #[test]
    fn guid_hits_find_app_reg_by_object_id_and_mi_by_type() {
        let (apps, ents, mis) = assemble_guid_hits(
            None,
            Some(app("obj-2", "app-2", "By Object Id")),
            Some(sp("sp-2", "app-3", "Build MI", Some("ManagedIdentity"))),
            None,
        );
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].id, "obj-2");
        assert!(ents.is_empty());
        assert_eq!(mis.len(), 1);
        assert_eq!(mis[0].id, "sp-2");
    }

    #[test]
    fn guid_hits_dedupe_within_buckets() {
        // The same object returned by two probes appears once.
        let (apps, ents, _) = assemble_guid_hits(
            Some(app("obj-1", "guid-1", "Contoso API")),
            Some(app("obj-1", "guid-1", "Contoso API")),
            Some(sp("sp-1", "guid-1", "Contoso API", Some("Application"))),
            Some(sp("sp-1", "guid-1", "Contoso API", Some("Application"))),
        );
        assert_eq!(apps.len(), 1);
        assert_eq!(ents.len(), 1);
    }

    #[test]
    fn probe_hit_counts_only_not_found_as_a_miss() {
        let found: Result<Option<u32>, GraphError> = Ok(Some(7));
        assert_eq!(probe_hit(found, "t"), (Some(7), false));
        assert_eq!(probe_hit::<u32>(Ok(None), "t"), (None, false));
        assert_eq!(
            probe_hit::<u32>(Err(GraphError::NotFound("x".into())), "t"),
            (None, false),
            "a 404 is a real miss"
        );
        assert_eq!(
            probe_hit::<u32>(
                Err(GraphError::Throttled {
                    retry_after_secs: Some(30)
                }),
                "t"
            ),
            (None, true),
            "a throttled lookup is unanswered, not a miss"
        );
        assert_eq!(
            probe_hit::<u32>(Err(GraphError::Forbidden("x".into())), "t"),
            (None, true),
            "a forbidden lookup is unanswered, not a miss"
        );
    }

    async fn corpus_for(
        tenant: &str,
        apps: usize,
        sps: usize,
    ) -> (wiremock::MockServer, Arc<SearchCorpus>) {
        use crate::commands::applications::{app_name_index_store, sp_index_store};
        let (server, state) = crate::commands::test_support::mock_state(tenant).await;
        app_name_index_store(&state.cache, tenant, vec![Application::default(); apps]);
        sp_index_store(&state.cache, tenant, vec![ServicePrincipal::default(); sps]);
        // Both indexes are warm, so building the corpus sends no request.
        let client = state.graph_for(tenant);
        let corpus = search_corpus(&state, &client, tenant).await;
        (server, corpus)
    }

    #[tokio::test]
    async fn a_capped_app_registration_index_marks_the_corpus_truncated() {
        // The SP half is tiny, so only the app-registration cap can set the flag
        // — the half that used to be ignored.
        let (_server, corpus) = corpus_for("t1", APPS_MAX, 1).await;
        assert!(corpus.index_truncated);

        let (_server, corpus) = corpus_for("t2", 1, 1).await;
        assert!(!corpus.index_truncated, "a small tenant is not truncated");
    }

    /// A corpus row as the build makes it: the display fields plus their
    /// lowercased forms.
    fn row(id: &str, app_id: &str, name: &str, kind: SearchKind) -> SearchRow {
        SearchRow {
            id: id.into(),
            app_id: app_id.into(),
            display_name: name.into(),
            name_lc: name.to_lowercase(),
            app_id_lc: app_id.to_lowercase(),
            id_lc: id.to_lowercase(),
            kind,
        }
    }

    #[test]
    fn finalize_caps_the_bucket_and_the_pre_cap_count_survives_it() {
        // The honesty of the dropdown rests on this ordering: the total is taken
        // from the bucket BEFORE `finalize` truncates it, because afterwards
        // twenty-five matches and exactly ten are byte-identical. Ten rows and a
        // full stop is how an operator concludes the eleventh app doesn't exist.
        // Stored out of order, so the cap has to find the best ten.
        let rows: Vec<SearchRow> = (0..25)
            .rev()
            .map(|i| {
                let name = format!("svc-{i:02}");
                row(&name, &format!("app-{i:02}"), &name, SearchKind::AppReg)
            })
            .collect();
        let mut matched = Matches::of(&rows, "svc");

        let total = matched.app_registrations.len();
        let shown = finalize(&mut matched.app_registrations);

        assert_eq!(total, 25);
        assert_eq!(shown.len(), SEARCH_TOP as usize);
        assert!(total > shown.len(), "the group footer's condition");
        // Same rank throughout, so the tie-break is the lowercased name.
        assert_eq!(shown[0].display_name, "svc-00");
        assert_eq!(shown[9].display_name, "svc-09");
    }

    /// The ranking before the partial select, kept as the oracle: a
    /// `SearchHit` for every match of `kind`, a full STABLE sort on (rank,
    /// lowercased name), then the first [`SEARCH_TOP`]. Returns the shown rows
    /// and the pre-cap count.
    fn ranked_by_full_sort(
        rows: &[SearchRow],
        needle: &str,
        kind: SearchKind,
    ) -> (Vec<(String, Option<String>, String)>, usize) {
        let mut hits: Vec<(u8, &str, SearchHit)> = Vec::new();
        for row in rows.iter().filter(|r| r.kind == kind) {
            let Some(r) = relevance(needle, &row.name_lc, &row.app_id_lc, &row.id_lc) else {
                continue;
            };
            let hit = SearchHit {
                id: row.id.clone(),
                app_id: Some(row.app_id.clone()),
                display_name: row.display_name.clone(),
            };
            hits.push((r, row.name_lc.as_str(), hit));
        }
        let total = hits.len();
        hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        let shown = hits
            .into_iter()
            .take(SEARCH_TOP as usize)
            .map(|(_, _, h)| (h.id, h.app_id, h.display_name))
            .collect();
        (shown, total)
    }

    /// The partial select returns exactly what the full sort did, row for row
    /// and count for count, on a corpus built to tie: names repeated in
    /// different cases across all three kinds, more matches per bucket than
    /// the cap, and needles that hit every rank tier. Rows tied on rank and
    /// name must keep corpus order, which only the position key preserves.
    #[test]
    fn the_partial_select_returns_exactly_what_the_full_sort_did() {
        const NAMES: [&str; 8] = [
            "App",
            "app",
            "Apple",
            "Contoso App",
            "APP",
            "Zeta",
            "Pineapple",
            "app",
        ];
        const KINDS: [SearchKind; 3] = [
            SearchKind::AppReg,
            SearchKind::Enterprise,
            SearchKind::ManagedIdentity,
        ];
        let rows: Vec<SearchRow> = (0..96usize)
            .map(|i| {
                row(
                    &format!("obj-{i:03}"),
                    &format!("{:08x}-0000-4000-8000-{i:012}", i * 2_654_435_761 % 65_536),
                    NAMES[i % NAMES.len()],
                    KINDS[(i / 2) % KINDS.len()],
                )
            })
            .collect();

        for needle in [
            "app",
            "a",
            "e",
            "contoso app",
            "obj-0",
            "000",
            "8000-0",
            "zzz",
        ] {
            let mut matched = Matches::of(&rows, needle);
            let buckets = [
                (SearchKind::AppReg, &mut matched.app_registrations),
                (SearchKind::Enterprise, &mut matched.enterprise_apps),
                (SearchKind::ManagedIdentity, &mut matched.managed_identities),
            ];
            for (kind, bucket) in buckets {
                let total = bucket.len();
                let shown: Vec<(String, Option<String>, String)> = finalize(bucket)
                    .into_iter()
                    .map(|h| (h.id, h.app_id, h.display_name))
                    .collect();
                assert_eq!(
                    (shown, total),
                    ranked_by_full_sort(&rows, needle, kind),
                    "needle {needle:?}"
                );
            }
        }
    }

    #[test]
    fn relevance_matches_substring_anywhere_and_ranks() {
        // All fields are pre-lowercased (the corpus build lowercases them; the
        // caller lowercases the needle), so these are passed lowercased.
        let aid = "1234abcd-0000-0000-0000-000000000000";
        let oid = "99887766-0000-0000-0000-000000000000";
        // Mid-word substring (the win over startswith/$search): "duction" is
        // inside "production" but is neither a prefix nor a whole token.
        assert_eq!(relevance("duction", "production app", aid, oid), Some(3));
        // Tiering: exact < name-prefix < guid-prefix < substring.
        assert_eq!(
            relevance("production app", "production app", aid, oid),
            Some(0)
        );
        assert_eq!(relevance("prod", "production app", aid, oid), Some(1));
        assert_eq!(relevance("1234ab", "production app", aid, oid), Some(2)); // appId prefix
        assert_eq!(relevance("7766", "production app", aid, oid), Some(3)); // object-id substring
        assert_eq!(relevance("zzz", "production app", aid, oid), None);
    }
}
