use jiff::Timestamp;
use std::collections::HashMap;
use std::sync::Arc;

use tauri::{AppHandle, State};

use azapptoolkit_core::cache::CacheKind;
use azapptoolkit_core::models::{Application, Organization, RequiredResourceAccess};
use azapptoolkit_graph::GraphError;
use azapptoolkit_graph::client::{AppListQuery, AppPatch, CreateApplicationRequest, SP_INDEX_MAX};

use crate::dto::UiError;
use crate::dto::applications::{
    AppRegistrationCounts, ApplicationDetail, ApplicationListRowDto, CreateApplicationInput,
    CreateApplicationResult, DirectoryIndexStatus, UpdateApplicationInput,
};
use crate::dto::credentials::CredentialRowDto;
use crate::state::AppState;

mod authentication;
mod cache;
mod credentials;
mod deleted;
mod federated;
mod owners;
mod permissions_resolve;

// Glob re-exports keep every item reachable at `crate::commands::applications::*`
// (the pre-split path) — crucially including the hidden `__cmd__<name>` items
// that `#[tauri::command]` generates, which `generate_handler!` resolves at
// `commands::applications::<fn>` alongside the function itself.
pub use authentication::*;
pub(crate) use cache::*;
pub use credentials::*;
pub use deleted::*;
pub use federated::*;
pub use owners::*;

// ---------------- Reads ----------------

#[tauri::command]
pub async fn get_organization(
    state: State<'_, AppState>,
    tenant_id: String,
) -> Result<Organization, UiError> {
    let client = state.graph_for(&tenant_id);
    client.get_organization().await.map_err(Into::into)
}

/// `$select` for the App Registrations list rows. Drops `requiredResourceAccess`
/// and `description` (not rendered by the list; the detail pane re-fetches the
/// full application). Keeps the credential arrays — the credential-status
/// classification, per-kind counts, and soonest expiry are computed from them
/// *here* so only those scalars cross IPC (the arrays dominate the payload at
/// thousands of rows) — plus `createdDateTime` (the created-after filter) and
/// the scalar `signInAudience` / `publisherDomain` (the inventory export
/// reports them).
fn list_row_select() -> Vec<&'static str> {
    vec![
        "id",
        "appId",
        "displayName",
        "signInAudience",
        "publisherDomain",
        "createdDateTime",
        "passwordCredentials",
        "keyCredentials",
    ]
}

/// Page size for the browse-list scan — the shared `/applications` maximum.
const APPS_PAGE_SIZE: u32 = azapptoolkit_graph::client::DEFAULT_APP_PAGE_SIZE;
/// Safety cap on total apps materialized for a tenant-wide enumeration. One
/// definition, in `azapptoolkit_dto::applications` (see its doc), so the
/// frontend's cap notice reads the same value.
pub(crate) const APPS_MAX: usize = crate::dto::applications::APPS_MAX;

/// Reports whether the shared SP index truncated for this tenant.
///
/// Reads through the same cache entry the lists populate, so on a warm tenant
/// this is free and on a cold one it seeds the index the caller is about to
/// need anyway. Deliberately fallible (`invoke_result`): a failure here must
/// only cost the notice, never the list.
#[tauri::command]
pub async fn get_directory_index_status(
    state: State<'_, AppState>,
    tenant_id: String,
) -> Result<DirectoryIndexStatus, UiError> {
    // A warm SP index answers below before any request is sent; `graph_for`
    // only builds token adapters, so it is not a session proof.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    let client = state.graph_for(&tenant_id);
    let sps = cache::sp_index_cached(&state, &client, &tenant_id).await?;
    Ok(directory_index_status(sps.len()))
}

/// [`get_directory_index_status`] from the cache alone: `None` when the SP
/// index is not cached for this tenant, and never a scan.
///
/// For the App Registrations list's pairing notice. Its rows join the SP index
/// on the scan that produced them, so a list that loaded had the index in hand;
/// on a warm visit whose index has since been dropped (a per-list Refresh of an
/// SP-index list drops only `sp_index`), the fetching form would start a full
/// directory scan just to draw a notice. No index cached means no notice.
#[tauri::command]
pub async fn get_cached_directory_index_status(
    state: State<'_, AppState>,
    tenant_id: String,
) -> Result<Option<DirectoryIndexStatus>, UiError> {
    // Cache-only by construction: nothing here would ever need a token.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    Ok(cache::sp_index_hit(&state.cache, &tenant_id).map(|sps| directory_index_status(sps.len())))
}

/// The coverage an SP index of `sp_count` rows reports.
fn directory_index_status(sp_count: usize) -> DirectoryIndexStatus {
    DirectoryIndexStatus {
        sp_index_truncated: sp_count >= SP_INDEX_MAX,
        sp_index_cap: SP_INDEX_MAX,
    }
}

/// One full `/applications` list scan, projected three ways (plus the Home
/// counts). See [`scan_app_list`].
pub(crate) struct AppListScan {
    /// The App Registrations list rows (`apps_pairing`) — the same `Arc` the
    /// typed cache entry holds. The only projection that needs the SP index
    /// (the paired-Enterprise-App join), so the only one an unreadable index
    /// fails: the rest still landed.
    pub(crate) rows: Result<Arc<Vec<ApplicationListRowDto>>, GraphError>,
    /// Home's App Registrations counts, taken from the rows BEFORE the pairing
    /// join ([`AppRegistrationCounts::of`] reads no pair), so an unreadable SP
    /// index fails the list but not the card. Not cached on its own: a warm
    /// read counts the cached rows, and a degraded one scans again, as the
    /// list does.
    pub(crate) counts: AppRegistrationCounts,
    /// The tenant-wide credential-expiry roll-up (`credential_expirations`).
    pub(crate) credentials: Arc<Vec<CredentialRowDto>>,
    /// The app-name index (`app_name_index`), stripped to
    /// `id,appId,displayName`.
    pub(crate) names: Arc<Vec<Application>>,
}

/// The ONE full `/applications` list scan behind the App Registrations list,
/// the credential-expiry roll-up and the app-name index.
///
/// [`list_row_select`] is a strict superset of both other projections, and all
/// three keys are busted by the same mutation tiers, so a single paged scan
/// seeds all three. Launch used to run three concurrent scans of the same
/// collection (the Home App Registrations, Enterprise Apps and Credential
/// health cards) — 18 serial round trips at 5,000 apps, two of them selecting
/// the throttled `keyCredentials`. A cold name-index reader runs THIS scan too
/// (it used to run a lean one, and when it won the gate on a cold Home the
/// full scan then followed it serially: `/applications` paged twice).
///
/// The SP index is joined, not required: an unreadable one fails only
/// [`AppListScan::rows`], so global search's "one unreadable index degrades
/// only its own half" still holds for the name index produced here.
///
/// Caller contract:
/// - Hold [`app_scan_gate`] and re-check your own key before calling, so a
///   concurrent reader queues behind this scan instead of starting another.
/// - Never call `app_name_index_cached` or `indexes_cached` from here: both take
///   the same gate, and tokio's `Mutex` is not re-entrant, so that would
///   self-deadlock.
/// - Lock order is scan gate, then the SP-index gate (`sp_index_cached`), never
///   the reverse.
///
/// Each store has its own per-key watch, captured before the scan, so a
/// credential write landing mid-scan drops only the two credential-bearing
/// entries and leaves the two tenant-wide indexes this scan also produced.
pub(crate) async fn scan_app_list(
    state: &AppState,
    tenant_id: &str,
) -> Result<AppListScan, GraphError> {
    let client = state.graph_for(tenant_id);
    let query = AppListQuery::default()
        .with_select(list_row_select())
        .with_top(APPS_PAGE_SIZE);

    // Captured BEFORE the scan: all three entries are PINNED, so a snapshot that
    // loses the race to a mutation is not a stale read that ages out, it is out
    // of LRU's reach for the full TTL. Watches are per KEY — one per store.
    let rows_watch = state
        .cache
        .generation_for(CacheKind::Lists, &apps_pairing_key(tenant_id));
    let creds_watch = state
        .cache
        .generation_for(CacheKind::Lists, &credential_expirations_key(tenant_id));
    let name_watch = state
        .cache
        .generation_for(CacheKind::Lists, &app_name_index_key(tenant_id));

    // The pairing join reads the shared SP index through its gated accessor
    // (hit-check, single-flight, its own per-key watch), fetched concurrently
    // with the app scan so a cold join waits on one directory scan, not two
    // serial ones. Both sides follow `@odata.nextLink` to completion.
    //
    // `_truncated`: the App Registrations list is a browse surface with its own
    // "showing N of M" affordance, and the credential roll-up covers the first
    // APPS_MAX registrations. A tenant past that cap loses the tail, which
    // understates expiries — acceptable only because the same cap governs every
    // other tenant-wide view, so the numbers shown are consistent with them
    // rather than silently different.
    //
    // `join`, not `try_join`: the credential roll-up and the name index need no
    // SP, so an unreadable SP index must fail only the pairing rows.
    let (apps, sps) = futures_util::future::join(
        timed(client.list_applications_all(query, Some(APPS_MAX))),
        timed(cache::sp_index_cached(state, &client, tenant_id)),
    )
    .await;
    let ((apps, _truncated), apps_took) = apps?;
    // Which side of the join a cold launch waited on: the slower one gates
    // every list built from this scan.
    tracing::debug!(
        target: "azapptoolkit::cache",
        apps = apps.len(),
        apps_ms = millis(apps_took),
        sps = sps.as_ref().ok().map(|(sps, _)| sps.len()),
        sp_ms = sps.as_ref().ok().map(|(_, took)| millis(*took)),
        "app list scan joined"
    );

    let now = Timestamp::now();

    // The credential roll-up, pinned and guarded: a credential add/remove that
    // raced this scan dropped the key, and the pre-mutation snapshot must not
    // re-land for the full TTL.
    //
    // Typed (`put_typed_index_if_current`): a warm read is a refcount clone,
    // not a decode of the whole roll-up from JSON.
    let credentials = Arc::new(crate::commands::credentials::credential_rows(&apps, now));
    state
        .cache
        .put_typed_index_if_current(creds_watch, Arc::clone(&credentials));

    // The app-name index, stripped to the three fields it carries: six surfaces
    // hold an `Arc` to this entry, and the credential arrays must not be pinned
    // into it. Stored every time; the store is guarded, so a warm index is
    // simply left as it is.
    let lean: Vec<Application> = apps.iter().map(cache::app_name_index_row).collect();
    let names = cache::app_name_index_store_if_current(&state.cache, lean, name_watch);

    // The rows are built unpaired and counted before the join: the counts read
    // no pair, so Home's App Registrations card survives an SP index the list
    // cannot.
    let mut unpaired: Vec<ApplicationListRowDto> = apps
        .into_iter()
        .map(|application| ApplicationListRowDto::from_application(application, None, now))
        .collect();
    let counts = AppRegistrationCounts::of(&unpaired);

    let rows = sps.map(|(sps, _)| {
        let by_app_id: HashMap<&str, &str> = sps
            .iter()
            .map(|sp| (sp.app_id.as_str(), sp.id.as_str()))
            .collect();
        for row in &mut unpaired {
            row.paired_service_principal_id = by_app_id
                .get(row.app_id.as_str())
                .map(|id| (*id).to_string());
        }
        let rows: Arc<Vec<ApplicationListRowDto>> = Arc::new(unpaired);

        // Pinned: a tenant-wide index (one paginated scan over every app
        // registration), not a per-object entry — it must not be evictable by
        // the thousands of `app_detail|…` writes that share this bucket. The
        // caller still gets these rows; only the caching of a snapshot that
        // lost the race is skipped. Typed, like the roll-up above.
        state
            .cache
            .put_typed_index_if_current(rows_watch, Arc::clone(&rows));
        rows
    });

    Ok(AppListScan {
        rows,
        counts,
        credentials,
        names,
    })
}

/// Runs `fut`, pairing its value with how long it took (for the scan log).
async fn timed<T, E>(
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<(T, std::time::Duration), E> {
    let started = std::time::Instant::now();
    let value = fut.await?;
    Ok((value, started.elapsed()))
}

/// A duration as whole milliseconds for a log field, saturating.
fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Lean list-row variant of [`list_applications`]: each row is flattened to
/// the scalars the list renders, with credential status/counts/soonest-expiry
/// pre-computed here, and carries the paired Enterprise Application
/// service-principal object id (when one exists in this tenant). The list's
/// search/date/credential filters all run in the frontend over this result,
/// so a search keystroke never re-enters Graph.
///
/// The rows come from the shared App Registrations scan ([`scan_app_list`]),
/// which follows `@odata.nextLink` to completion (bounded by [`APPS_MAX`]) and
/// also seeds the credential-expiry roll-up and the app-name index, so one
/// paginated scan serves repeated browsing and the Home cards until the TTL.
/// (Credential statuses are classified at fetch time, so within the TTL a row's
/// bucket can lag reality by at most that long; Refresh re-classifies.)
#[tauri::command]
pub async fn list_applications_with_pairing(
    state: State<'_, AppState>,
    tenant_id: String,
) -> Result<Arc<Vec<ApplicationListRowDto>>, UiError> {
    // The cache-HIT path returns before any client is built, so it needs its
    // own session proof.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    Ok(cache::apps_pairing_cached(&state, &tenant_id).await?)
}

/// Home's App Registrations card: the three numbers, reduced here from the
/// same cached rows [`list_applications_with_pairing`] returns, so the webview
/// never decodes the whole list to count it. They read no pairing, so an
/// unreadable SP index, which fails the list, still answers them (see
/// [`cache::app_registration_counts_cached`]).
#[tauri::command]
pub async fn get_app_registration_counts(
    state: State<'_, AppState>,
    tenant_id: String,
) -> Result<AppRegistrationCounts, UiError> {
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    Ok(cache::app_registration_counts_cached(&state, &tenant_id).await?)
}

#[tauri::command]
pub async fn get_application_detail(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
) -> Result<ApplicationDetail, UiError> {
    // The cache-HIT path below returns before any client is built, so the
    // `graph_for` on the miss path is not a session proof for it.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    // Read-through cache: clicking between apps re-runs this ~6-call fan-out, so
    // a 60-minute (LISTS_CACHE_TTL) entry makes back-and-forth navigation free.
    // Every mutation that touches detail-visible state busts it (see
    // `invalidate_app_details` / `invalidate_app_lists`).
    let detail_key = app_detail_key(&tenant_id, &object_id);
    if let Some(cached) = state
        .cache
        .get::<ApplicationDetail>(CacheKind::Lists, &detail_key)
    {
        return Ok(cached);
    }
    // Before the fan-out: a grant, owner or remediation landing during its
    // waves busts this key, and the store below must not re-cache the
    // pre-mutation detail over it.
    let watch = state.cache.generation_for(CacheKind::Lists, &detail_key);

    let detail = fetch_application_detail(&state, &tenant_id, &object_id).await?;
    // A degraded run is never cached nor shown as all-clear (AGENTS.md): a
    // resource SP that couldn't be read leaves its granted permissions reading
    // "Not granted", and caching that would pin the wrong answer for the whole
    // Lists TTL. The flag rides the payload so the tab can say so instead.
    if !detail.resolution_degraded {
        state.cache.put_if_current(watch, &detail);
    }
    Ok(detail)
}

/// The Graph fan-out behind [`get_application_detail`]'s cache: the manifest,
/// owners, paired service principal, its role assignments and delegated
/// grants, and the resolved permissions.
///
/// The SP lookup keys off `appId`, which only the manifest carried, so a cold
/// open waited three serial waves (manifest and owners, then the SP, then its
/// grants). An object id names its `appId` for life, and the app-name index a
/// list visit pinned already maps one to the other, so when the index holds
/// this app the SP lookup joins the first wave. The manifest still has the
/// last word: an SP read for any other `appId` is discarded (its error with
/// it) and read again for the manifest's.
pub(crate) async fn fetch_application_detail(
    state: &AppState,
    tenant_id: &str,
    object_id: &str,
) -> Result<ApplicationDetail, UiError> {
    let client = state.graph_for(tenant_id);

    // HIT-ONLY: `app_name_index_cached` would, on a cold deep link, page every
    // application in the tenant to save one round trip. A miss keeps the
    // serial order.
    let indexed_app_id = cache::app_name_index_hit(&state.cache, tenant_id).and_then(|index| {
        index
            .iter()
            .find(|a| a.id == object_id)
            .map(|a| a.app_id.clone())
    });

    // Wave 1: the owners list keys off the application OBJECT id — the same id
    // the caller passed — so it never needed the fetched application. The SP
    // lookup joins it when the index already named the `appId`.
    let manifest_and_owners = futures_util::future::try_join(
        client.get_application(object_id),
        client.list_owners(object_id),
    );
    let (wave_one, early_sp) = match indexed_app_id.as_deref() {
        Some(app_id) => {
            let (wave_one, sp) = futures_util::future::join(
                manifest_and_owners,
                client.get_service_principal_by_app_id(app_id),
            )
            .await;
            (wave_one, Some((app_id, sp)))
        }
        None => (manifest_and_owners.await, None),
    };
    let (application, owners) = wave_one?;

    // Wave 2, only when wave 1 could not answer it: no index entry, or one
    // naming another `appId` than the manifest does.
    let service_principal = match early_sp {
        Some((app_id, sp)) if app_id == application.app_id => sp?,
        _ => {
            client
                .get_service_principal_by_app_id(&application.app_id)
                .await?
        }
    };

    // Wave 3: role assignments and delegated grants both key off the SP id and
    // are independent of each other.
    let (app_role_assignments, oauth2_permission_grants) = match service_principal.as_ref() {
        Some(sp) => {
            futures_util::future::try_join(
                client.list_app_role_assignments(&sp.id),
                client.list_oauth2_grants(&sp.id),
            )
            .await?
        }
        None => (Vec::new(), Vec::new()),
    };

    let (resolved_permissions, resolution_degraded) =
        permissions_resolve::resolve_required_resource_access(
            &client,
            &application.required_resource_access,
            &app_role_assignments,
            &oauth2_permission_grants,
        )
        .await;

    Ok(ApplicationDetail {
        application,
        service_principal,
        owners,
        app_role_assignments,
        oauth2_permission_grants,
        resolved_permissions,
        resolution_degraded,
    })
}

/// Drops the cached detail payload for a *single* application so the next
/// `get_application_detail` re-fetches it from Graph. Backs the detail-pane
/// Refresh button: unlike `invalidate_app_details` (whole-tenant prefix), this
/// targets one app, so refreshing one open detail leaves other apps' caches
/// warm.
#[tauri::command]
pub async fn invalidate_application_detail(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
) -> Result<(), UiError> {
    state
        .cache
        .invalidate(CacheKind::Lists, &app_detail_key(&tenant_id, &object_id));
    Ok(())
}

// ---------------- M3 mutations ----------------

#[tauri::command]
pub async fn create_application(
    state: State<'_, AppState>,
    tenant_id: String,
    input: CreateApplicationInput,
) -> Result<CreateApplicationResult, UiError> {
    create_application_in_state(&state, &tenant_id, input).await
}

/// The body of [`create_application`], taking `&AppState` so the partial-create
/// rule is reachable from a test (the `add_password_core` seam; the `_core`
/// name is the Graph-only helper below).
///
/// Once the registration POST has landed the app exists, so the list caches
/// change **whatever** happens after it — a partial success is a real write —
/// and only then is a later step's error surfaced, naming the new app's object
/// id so the operator can finish or delete it instead of creating a duplicate.
///
/// A clean create patches the new app (and its SP and initial secret) into the
/// cached lists, so the reload that follows is a cache hit, not a tenant-wide
/// rescan. A partial one busts the list tier: the failed step (an SP POST, a
/// secret) may still have landed, and nothing in hand describes it.
pub(crate) async fn create_application_in_state(
    state: &AppState,
    tenant_id: &str,
    input: CreateApplicationInput,
) -> Result<CreateApplicationResult, UiError> {
    let client = state.graph_for(tenant_id);
    let (result, error) = create_application_core(&client, input).await?;
    match error {
        Some(e) => {
            invalidate_app_lists(&state.cache, tenant_id);
            Err(augment_with_object_id(e, &result.application.id))
        }
        None => {
            record_created_apps(
                &state.cache,
                tenant_id,
                &[CreatedApp {
                    application: &result.application,
                    service_principal: result.service_principal.as_ref(),
                    added_password: result.initial_secret.as_ref(),
                }],
            );
            Ok(result)
        }
    }
}

/// Annotates an error message with the created object id so a partial failure
/// after a create tells the user which half-configured app to finish/clean up.
/// Shared by the plain create and the SSO create flows.
pub(crate) fn augment_with_object_id(mut err: UiError, object_id: &str) -> UiError {
    err.message = format!(
        "{} (the application was created — object id {object_id}; you can finish or delete it from the list).",
        err.message
    );
    err
}

/// Shared application-creation logic, reused by the single-app command and the
/// bulk path so both have identical semantics.
///
/// Returns `(result, error)` rather than `Result<result>` for the reason
/// `downgrade_application_permission_core` does: a failure *after* the
/// registration POST still has a real write to report. A failure of the POST
/// itself is a plain `Err` (nothing landed). After it, the first failing step
/// (service principal, initial secret, a re-auth-fatal owner add) stops the
/// run and comes back as `Some(error)` beside what did land; the caller busts
/// the list tier on the `Ok` and then surfaces the error. A minted initial
/// secret is never paired with an error: its value is returned only once, so
/// an owner failure after it is reported through `failed_owner_ids` alone.
pub(crate) async fn create_application_core(
    client: &azapptoolkit_graph::GraphClient,
    input: CreateApplicationInput,
) -> Result<(CreateApplicationResult, Option<UiError>), UiError> {
    create_application_core_with(client, input, CreateExtras::default()).await
}

/// Fields written in the create POST itself, beside [`CreateApplicationInput`]
/// (which crosses IPC and so stays the single-app dialog's shape).
#[derive(Default)]
pub(crate) struct CreateExtras {
    /// The DR restore stamps its restore marker here, so no app it creates can
    /// exist untagged (a follow-up PATCH would leave that window open).
    pub tags: Vec<String>,
    /// Bulk create's declared permissions, for the same reason: the app never
    /// exists with half its manifest. Declaration only — no runtime grant.
    pub required_resource_access: Vec<RequiredResourceAccess>,
}

/// [`create_application_core`] with [`CreateExtras`] written in the POST.
pub(crate) async fn create_application_core_with(
    client: &azapptoolkit_graph::GraphClient,
    input: CreateApplicationInput,
    extras: CreateExtras,
) -> Result<(CreateApplicationResult, Option<UiError>), UiError> {
    let body = CreateApplicationRequest {
        display_name: input.display_name,
        sign_in_audience: input.sign_in_audience,
        description: input.description,
        tags: extras.tags,
        required_resource_access: extras.required_resource_access,
    };
    let application = client.create_application(&body).await?;
    // The registration exists from here on: a later failure is collected, not
    // `?`-returned, so the caller still sees the app it must invalidate for.
    // Nothing after a failed step is attempted — a secret minted after an
    // error would be lost, since its value only travels in the `Ok` result.
    let mut error: Option<UiError> = None;

    let service_principal = if input.create_service_principal {
        // The caller busts the list tier for the new app anyway, so the
        // `created` flag is unused here.
        match client.ensure_service_principal(&application.app_id).await {
            Ok((sp, _)) => Some(sp),
            Err(e) => {
                error = Some(e.into());
                None
            }
        }
    } else {
        None
    };

    let mut initial_secret = None;
    if error.is_none()
        && let Some(name) = input.initial_secret_display_name.as_deref()
    {
        let end = preset_secret_end(input.initial_secret_lifetime_days, Timestamp::now());
        match client
            .add_password_window(&application.id, name, None, end)
            .await
        {
            Ok(secret) => initial_secret = Some(secret),
            Err(e) => error = Some(e.into()),
        }
    }

    let mut added_owner_ids = Vec::with_capacity(input.initial_owner_ids.len());
    let mut failed_owner_ids = Vec::new();
    // Set by an earlier step's error or by a dead session below.
    let mut stopped = error.is_some();
    for owner in input.initial_owner_ids {
        // After a stop the remaining owners are reported as failed without
        // being attempted.
        if stopped {
            failed_owner_ids.push(owner);
            continue;
        }
        match client.add_owner(&application.id, &owner).await {
            Ok(()) => added_owner_ids.push(owner),
            Err(err) => {
                tracing::warn!(%owner, ?err, "failed to add initial owner on create");
                let e = UiError::from(err);
                failed_owner_ids.push(owner);
                // A dead session fails every remaining owner identically, so
                // the loop stops, and the caller must see the code to offer
                // Re-authenticate. The one exception: once a secret has been
                // minted, the run must stay `Ok`, because an error would drop
                // the only copy of its value. The failed owners are still
                // listed, and the next command meets the dead session anyway.
                if e.is_reauth_fatal() {
                    stopped = true;
                    if initial_secret.is_none() {
                        error = Some(e);
                    }
                }
            }
        }
    }

    Ok((
        CreateApplicationResult {
            application,
            service_principal,
            initial_secret,
            added_owner_ids,
            failed_owner_ids,
        },
        error,
    ))
}

#[tauri::command]
pub async fn update_application(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
    patch: UpdateApplicationInput,
) -> Result<(), UiError> {
    // A patch that names nothing is not a write (F342): a clean Overview form
    // used to dispatch `{}`, which cost a Graph round trip AND busted every
    // list-tier cache for zero change. `None` means "untouched" on every
    // field, so a default patch can only ever be a no-op — skip it entirely.
    if patch == UpdateApplicationInput::default() {
        return Ok(());
    }
    let client = state.graph_for(&tenant_id);
    let graph_patch = AppPatch {
        display_name: patch.display_name,
        sign_in_audience: patch.sign_in_audience,
        description: patch.description,
        notes: patch.notes,
        required_resource_access: None,
    };
    client.update_application(&object_id, &graph_patch).await?;
    if graph_patch.display_name.is_some() || graph_patch.sign_in_audience.is_some() {
        // The list rows carry the name and audience: rewrite them in place.
        record_renamed_app(
            &state.cache,
            &tenant_id,
            &object_id,
            graph_patch.display_name.as_deref(),
            graph_patch.sign_in_audience.as_deref(),
        );
    } else {
        // Description and notes show only in the detail pane.
        invalidate_app_details(&state.cache, &tenant_id);
    }
    Ok(())
}

#[tauri::command]
pub async fn delete_application(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
) -> Result<(), UiError> {
    let client = state.graph_for(&tenant_id);
    match client.delete_application(&object_id).await {
        Ok(()) => {
            record_deleted_apps(&state.cache, &tenant_id, &[object_id]);
            Ok(())
        }
        Err(err) => {
            // A 404 means the app is gone (a replayed DELETE whose first
            // attempt had committed answers one), and an outcome Graph never
            // reported may have landed too. Either way the pinned lists may
            // still hold the app, so they are dropped — the error is still
            // returned, since this call cannot say the delete was its own.
            if matches!(err, GraphError::NotFound(_)) || err.may_have_committed() {
                invalidate_app_lists(&state.cache, &tenant_id);
            }
            Err(err.into())
        }
    }
}

// ---------------- Inventory export ----------------

/// Serializes the app-registration list as CSV for an access review. Display
/// names are app-controllable, so every text field goes through `csv_field`
/// (formula-injection guard + delimiter quoting), reused from the audit export.
fn applications_to_csv(rows: &[ApplicationListRowDto]) -> String {
    use super::export::csv_field;
    let mut out = String::new();
    out.push_str("DisplayName,AppId,ObjectId,SignInAudience,PublisherDomain,Created,Secrets,Certificates,SoonestCredentialExpiry,PairedEnterpriseAppId\n");
    for r in rows {
        let row = [
            csv_field(&r.display_name),
            csv_field(&r.app_id),
            csv_field(&r.id),
            csv_field(r.sign_in_audience.as_deref().unwrap_or("")),
            csv_field(r.publisher_domain.as_deref().unwrap_or("")),
            csv_field(
                &r.created_date_time
                    .map(|d| d.to_string())
                    .unwrap_or_default(),
            ),
            r.password_credential_count.to_string(),
            r.key_credential_count.to_string(),
            csv_field(
                &r.soonest_credential_expiry
                    .map(|d| d.to_string())
                    .unwrap_or_default(),
            ),
            csv_field(r.paired_service_principal_id.as_deref().unwrap_or("")),
        ]
        .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

/// Exports the (frontend-filtered) app-registration list to a CSV/JSON file via
/// the OS save dialog. The rows are passed from the frontend so the export
/// reflects exactly the active filters (which live there). Returns the path, or
/// `None` if the user cancelled.
#[tauri::command]
pub async fn save_applications_to_file(
    app_handle: AppHandle,
    rows: Vec<ApplicationListRowDto>,
    format: String,
) -> Result<Option<String>, UiError> {
    super::export::save_export_via_dialog(
        &app_handle,
        "app-registrations",
        &format,
        || applications_to_csv(&rows),
        || serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_string()),
    )
    .await
}

#[cfg(test)]
mod export_tests {
    use super::*;
    use azapptoolkit_core::models::{Application, PasswordCredential};

    fn row(name: &str, paired: Option<&str>) -> ApplicationListRowDto {
        let now = str::parse::<Timestamp>("2024-06-01T00:00:00Z").unwrap();
        let app = Application {
            id: "obj-1".into(),
            app_id: "app-1".into(),
            display_name: name.into(),
            password_credentials: vec![PasswordCredential {
                end_date_time: Some(str::parse::<Timestamp>("2024-09-01T00:00:00Z").unwrap()),
                ..Default::default()
            }],
            ..Default::default()
        };
        ApplicationListRowDto::from_application(app, paired.map(str::to_string), now)
    }

    #[test]
    fn csv_has_header_and_one_row_per_app() {
        let csv = applications_to_csv(&[row("App A", Some("sp-1")), row("App B", None)]);
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines[0].starts_with("DisplayName,AppId,ObjectId"));
        assert_eq!(lines.len(), 3); // header + 2 rows
        assert!(lines[1].starts_with("App A,"));
        // Soonest-expiry column is populated from the credential.
        assert!(lines[1].contains("2024-09-01"));
        // Per-kind counts come from the pre-computed scalars.
        assert!(lines[1].contains(",1,0,"));
    }

    #[test]
    fn csv_neutralizes_formula_injection_in_display_name() {
        let csv = applications_to_csv(&[row("=cmd|'/c calc',A1", None)]);
        assert!(csv.contains("\"'=cmd|'/c calc',A1\""));
        assert!(!csv.lines().skip(1).any(|l| l.starts_with('=')));
    }

    #[test]
    fn json_round_trips_rows() {
        let rows = vec![row("App A", Some("sp-1"))];
        let json = serde_json::to_string_pretty(&rows).unwrap();
        let back: Vec<ApplicationListRowDto> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].display_name, "App A");
        assert_eq!(back[0].paired_service_principal_id.as_deref(), Some("sp-1"));
    }
}

/// Partial-write tests: `create_application_core` takes `&GraphClient`, so a
/// mock Graph drives it as-is; `create_application_in_state` adds the command's
/// cache rule on an [`AppState::for_test`].
#[cfg(test)]
mod handler_tests {
    use super::*;

    use azapptoolkit_core::cache::Cache;
    use azapptoolkit_core::token::StaticTokenProvider;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::commands::test_support::{
        dies_after, indexes_intact, mock_graph, mock_graph_rw, mock_state,
        mock_state_with_write_token, sample_app_json, seed_indexes_and_detail,
    };

    const TENANT: &str = "t1";

    /// One app with a secret that has an end date, as the list scan returns it.
    fn app_page() -> serde_json::Value {
        serde_json::json!({ "value": [{
            "id": "obj-1",
            "appId": "app-1",
            "displayName": "Demo App",
            "passwordCredentials": [{
                "keyId": "k1",
                "displayName": "secret",
                "endDateTime": "2099-01-01T00:00:00Z"
            }],
            "keyCredentials": []
        }]})
    }

    /// The SP index: one principal paired with `app-1`.
    async fn mount_sp_index(server: &MockServer, hits: u64) {
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{ "id": "sp-1", "appId": "app-1", "displayName": "Demo App" }]
            })))
            .expect(hits)
            .mount(server)
            .await;
    }

    /// Three cold readers firing together (the Home App Registrations,
    /// Credential health and Enterprise Apps cards) share ONE `/applications`
    /// scan and one SP scan, and the name index it seeds is stripped to the
    /// fields it carries.
    #[tokio::test]
    async fn one_scan_serves_the_list_the_credential_rollup_and_the_name_index() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .expect(1)
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;

        let (rows, creds, names) = tokio::join!(
            apps_pairing_cached(&state, TENANT),
            credential_expirations_cached(&state, TENANT),
            app_name_index_cached(&state, TENANT),
        );
        let rows = rows.expect("pairing rows");
        let creds = creds.expect("credential roll-up");
        let names = names.expect("name index");

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].paired_service_principal_id.as_deref(), Some("sp-1"));
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].app_object_id, "obj-1");
        assert_eq!(names.len(), 1);
        let indexed = app_name_index_hit(&state.cache, TENANT).expect("name index seeded");
        assert_eq!(indexed[0].app_id, "app-1");
        assert!(indexed[0].password_credentials.is_empty());
        assert!(indexed[0].key_credentials.is_empty());
        server.verify().await;
    }

    /// The Enterprise card winning the gate on a cold Home: the name-index
    /// reader runs first, and it runs the FULL list scan (the list-row
    /// `$select`), so the App Registrations and Credential health cards queued
    /// behind it are served without `/applications` being paged a second time.
    #[tokio::test]
    async fn a_cold_name_index_reader_runs_the_one_full_list_scan() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .and(query_param("$select", list_row_select().join(",")))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .expect(1)
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;

        let (names, rows, creds) = tokio::join!(
            app_name_index_cached(&state, TENANT),
            apps_pairing_cached(&state, TENANT),
            credential_expirations_cached(&state, TENANT),
        );

        assert_eq!(names.expect("name index").len(), 1);
        let rows = rows.expect("pairing rows");
        assert_eq!(rows[0].paired_service_principal_id.as_deref(), Some("sp-1"));
        assert_eq!(creds.expect("credential roll-up").len(), 1);
        let indexed = app_name_index_hit(&state.cache, TENANT).expect("name index seeded");
        assert!(
            indexed[0].password_credentials.is_empty(),
            "the name index must stay stripped to id/appId/displayName"
        );
        server.verify().await;
    }

    /// An unreadable SP index fails only the pairing rows: the credential
    /// roll-up and the name index need no SP, so they land (and global search
    /// keeps its application half) while the App Registrations list errors.
    #[tokio::test]
    async fn an_unreadable_sp_index_fails_only_the_pairing_rows() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Insufficient privileges"))
            .mount(&server)
            .await;

        let scan = scan_app_list(&state, TENANT)
            .await
            .expect("the app side read");

        assert!(scan.rows.is_err(), "rows need the SP join");
        // Home's counts read no pairing, so they come back with the rest.
        let counts = AppRegistrationCounts {
            total: 1,
            with_secrets: 1,
            with_certs: 0,
        };
        assert_eq!(scan.counts, counts);
        assert_eq!(scan.credentials.len(), 1);
        assert_eq!(scan.names.len(), 1);
        assert!(credential_expirations_hit(&state.cache, TENANT).is_some());
        assert!(app_name_index_hit(&state.cache, TENANT).is_some());
        assert!(apps_pairing_hit(&state.cache, TENANT).is_none());
        // Served from the entry the failed join still stored.
        assert_eq!(
            app_name_index_cached(&state, TENANT)
                .await
                .expect("hit")
                .len(),
            1
        );
        // The counts reader answers through the failed join too. Nothing new
        // was pinned for it, so it scans again — the second `/applications`
        // read — exactly as the list's next attempt would.
        assert_eq!(
            app_registration_counts_cached(&state, TENANT)
                .await
                .expect("counts survive an unreadable SP index"),
            counts
        );
        assert!(apps_pairing_hit(&state.cache, TENANT).is_none());
    }

    /// Answers the `/applications` page after running a credential-only
    /// invalidation, as if a secret were removed while the scan was in flight.
    struct CredentialWriteMidScan(std::sync::Arc<Cache>);

    impl wiremock::Respond for CredentialWriteMidScan {
        fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
            invalidate_app_credentials(&self.0, TENANT, "obj-1");
            ResponseTemplate::new(200).set_body_json(app_page())
        }
    }

    /// A credential write that lands mid-scan must not be re-pinned by the
    /// scan's pre-write snapshot: the two credential-bearing entries refuse,
    /// while the SP index and the name index — which the credential tier keeps
    /// — still land, because every store watches its own key.
    #[tokio::test]
    async fn a_credential_write_mid_scan_is_not_re_pinned() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(CredentialWriteMidScan(state.cache.clone()))
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;

        let scan = scan_app_list(&state, TENANT).await.expect("scan");

        assert_eq!(
            scan.rows.expect("rows").len(),
            1,
            "the caller still gets its rows"
        );
        // Through the typed accessors: an untyped `get` on these entries
        // always misses, which would make both assertions pass vacuously.
        assert!(
            credential_expirations_hit(&state.cache, TENANT).is_none(),
            "the credential roll-up re-pinned a pre-write snapshot"
        );
        assert!(
            apps_pairing_hit(&state.cache, TENANT).is_none(),
            "the list rows re-pinned a pre-write snapshot"
        );
        assert!(sp_index_hit(&state.cache, TENANT).is_some());
        assert!(app_name_index_hit(&state.cache, TENANT).is_some());
    }

    /// Answers an index scan after sweeping the index, as if a service
    /// principal were changed while the scan was in flight.
    struct SpWriteMidScan(std::sync::Arc<Cache>);

    impl wiremock::Respond for SpWriteMidScan {
        fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
            self.0.invalidate(CacheKind::Lists, &sp_index_key(TENANT));
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{ "id": "sp-1", "appId": "app-1" }]
            }))
        }
    }

    /// A forced re-read replaces the cached index, waits for a scan already in
    /// flight, and like any scan is not stored over a write that landed
    /// meanwhile.
    #[tokio::test]
    async fn a_forced_index_reread_replaces_the_copy_only_if_current() {
        let (server, state) = mock_state(TENANT).await;
        let client = state.graph_for(TENANT);
        sp_index_store(&state.cache, TENANT, Vec::new());
        mount_sp_index(&server, 1).await;
        let gate = state.single_flight(&sp_index_key(TENANT));
        let held = gate.lock().await;
        let reread = sp_index_reread(&state, &client, TENANT);
        tokio::pin!(reread);
        let early = tokio::time::timeout(std::time::Duration::from_millis(50), &mut reread).await;
        assert!(early.is_err(), "scanned beside the reader holding the gate");
        drop(held);
        assert_eq!(reread.await.expect("reads").len(), 1);
        assert_eq!(sp_index_hit(&state.cache, TENANT).expect("kept").len(), 1);
        server.verify().await;

        let (server, state) = mock_state(TENANT).await;
        let client = state.graph_for(TENANT);
        sp_index_store(&state.cache, TENANT, Vec::new());
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .respond_with(SpWriteMidScan(state.cache.clone()))
            .mount(&server)
            .await;
        let read = sp_index_reread(&state, &client, TENANT).await;
        assert_eq!(read.expect("the caller gets its rows").len(), 1);
        assert!(
            sp_index_hit(&state.cache, TENANT).is_none(),
            "re-pinned a pre-write snapshot"
        );
    }

    /// The roll-up is pinned like the other tenant-wide list caches: per-app
    /// churn in its bucket cannot evict it. Mirrors
    /// `per_app_churn_cannot_evict_the_index` in `cache.rs`.
    #[tokio::test]
    async fn the_credential_rollup_survives_per_app_churn() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;
        state.cache.configure(None, None, None, None, None, Some(8));

        scan_app_list(&state, TENANT).await.expect("scan");
        for i in 0..200 {
            state.cache.put(
                CacheKind::Lists,
                format!("{TENANT}|app_detail|{i}"),
                &i.to_string(),
            );
        }

        assert!(credential_expirations_hit(&state.cache, TENANT).is_some());
    }

    /// When each recorded request arrived, by label.
    #[derive(Clone, Default)]
    struct Arrivals(Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>);

    impl Arrivals {
        fn at(&self, label: &str) -> std::time::Instant {
            self.0
                .lock()
                .unwrap()
                .iter()
                .find(|(l, _)| *l == label)
                .map(|(_, at)| *at)
                .unwrap_or_else(|| panic!("no {label} request arrived"))
        }

        fn answer(&self, label: &'static str, response: ResponseTemplate) -> Recorded {
            Recorded {
                arrivals: self.clone(),
                label,
                response,
            }
        }
    }

    /// Records its request's arrival, then answers with `response`.
    struct Recorded {
        arrivals: Arrivals,
        label: &'static str,
        response: ResponseTemplate,
    }

    impl wiremock::Respond for Recorded {
        fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
            self.arrivals
                .0
                .lock()
                .unwrap()
                .push((self.label, std::time::Instant::now()));
            self.response.clone()
        }
    }

    /// How long the manifest GET is held. An SP lookup that waited for the
    /// manifest arrives at least this long after it.
    const MANIFEST_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

    /// One app's detail reads: `obj-1` / `app-1` (held [`MANIFEST_DELAY`]), no
    /// owners, and its service principal `sp-1`, read once, with no grants.
    async fn mount_detail(server: &MockServer, arrivals: &Arrivals) {
        let empty = || ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] }));
        Mock::given(method("GET"))
            .and(path("/v1.0/applications/obj-1"))
            .respond_with(
                arrivals.answer(
                    "manifest",
                    ResponseTemplate::new(200)
                        .set_body_json(sample_app_json())
                        .set_delay(MANIFEST_DELAY),
                ),
            )
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications/obj-1/owners"))
            .respond_with(empty())
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", "appId eq 'app-1'"))
            .respond_with(arrivals.answer(
                "sp",
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{ "id": "sp-1", "appId": "app-1" }]
                })),
            ))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals/sp-1/appRoleAssignments"))
            .respond_with(empty())
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/oauth2PermissionGrants"))
            .respond_with(empty())
            .mount(server)
            .await;
    }

    /// The app-name index entry a list visit pinned, mapping `obj-1` to
    /// `app_id`.
    fn index_names(state: &AppState, app_id: &str) {
        app_name_index_store(
            &state.cache,
            TENANT,
            vec![Application {
                id: "obj-1".into(),
                app_id: app_id.into(),
                ..Default::default()
            }],
        );
    }

    /// A cold detail open with the app-name index warm starts the SP lookup in
    /// the first wave: it no longer waits a round trip for the manifest to
    /// name the `appId` the index already held.
    #[tokio::test]
    async fn a_warm_name_index_starts_the_sp_lookup_beside_the_manifest() {
        let (server, state) = mock_state(TENANT).await;
        let arrivals = Arrivals::default();
        mount_detail(&server, &arrivals).await;
        index_names(&state, "app-1");

        let detail = fetch_application_detail(&state, TENANT, "obj-1")
            .await
            .expect("detail");

        assert_eq!(
            detail.service_principal.map(|sp| sp.id).as_deref(),
            Some("sp-1")
        );
        let waited = arrivals
            .at("sp")
            .saturating_duration_since(arrivals.at("manifest"));
        assert!(
            waited < MANIFEST_DELAY,
            "the SP lookup waited {waited:?} for the manifest"
        );
        server.verify().await;
    }

    /// With no index entry the order stays serial, and the index is read
    /// hit-only: a cold one is not filled by paging every application.
    #[tokio::test]
    async fn a_cold_name_index_keeps_the_serial_order_and_scans_nothing() {
        let (server, state) = mock_state(TENANT).await;
        let arrivals = Arrivals::default();
        mount_detail(&server, &arrivals).await;

        let detail = fetch_application_detail(&state, TENANT, "obj-1")
            .await
            .expect("detail");

        assert_eq!(
            detail.service_principal.map(|sp| sp.id).as_deref(),
            Some("sp-1")
        );
        assert!(arrivals.at("sp") >= arrivals.at("manifest") + MANIFEST_DELAY);
        assert_eq!(count(&server, "GET", "/v1.0/applications").await, 0);
        server.verify().await;
    }

    /// The manifest has the last word. An index entry naming another `appId`
    /// (not something a live object id does, so this is the guard) has its
    /// speculative SP read discarded, failure included, and the SP is read for
    /// the manifest's `appId`.
    #[tokio::test]
    async fn an_index_naming_another_app_id_yields_to_the_manifest() {
        let (server, state) = mock_state(TENANT).await;
        let arrivals = Arrivals::default();
        mount_detail(&server, &arrivals).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", "appId eq 'app-stale'"))
            .respond_with(ResponseTemplate::new(500).insert_header("Retry-After", "0"))
            .mount(&server)
            .await;
        index_names(&state, "app-stale");

        let detail = fetch_application_detail(&state, TENANT, "obj-1")
            .await
            .expect("a discarded speculative read cannot fail the detail");

        assert_eq!(
            detail.service_principal.map(|sp| sp.id).as_deref(),
            Some("sp-1")
        );
        let stale_reads = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.query().is_some_and(|q| q.contains("app-stale")))
            .count();
        assert!(stale_reads > 0, "the index's appId was read speculatively");
        server.verify().await;
    }

    /// The app POST lands (`obj-new` / `app-new`), no SP exists yet, and the
    /// SP POST is refused.
    async fn mount_app_created_sp_refused(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "obj-new",
                "appId": "app-new",
                "displayName": "New",
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", "appId eq 'app-new'"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })),
            )
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/servicePrincipals"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Insufficient privileges"))
            .mount(server)
            .await;
    }

    fn with_sp() -> CreateApplicationInput {
        CreateApplicationInput {
            display_name: "New".into(),
            create_service_principal: true,
            initial_secret_display_name: None,
            initial_owner_ids: vec![],
            ..Default::default()
        }
    }

    async fn count(server: &MockServer, verb: &str, suffix: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.method.as_str() == verb && r.url.path().ends_with(suffix))
            .count()
    }

    #[tokio::test]
    async fn create_application_core_reports_the_landed_app_when_sp_creation_fails() {
        let server = MockServer::start().await;
        mount_app_created_sp_refused(&server).await;
        let client = mock_graph(&server);

        let (res, err) = create_application_core(&client, with_sp())
            .await
            .expect("the registration landed, so the run is Ok with an error beside it");
        let err = err.expect("the SP failure is reported");
        assert_eq!(err.code, "forbidden");
        assert_eq!(res.application.id, "obj-new");
        assert!(res.service_principal.is_none());
        assert_eq!(
            count(&server, "POST", "/v1.0/applications").await,
            1,
            "the app registration was created once"
        );
    }

    /// The command half of the rule: the app exists, so the list tier (and
    /// with it both tenant-wide indexes) is busted even though the command
    /// errs — and the error names the new object id so a retry is not a
    /// blind duplicate create.
    #[tokio::test]
    async fn create_application_command_busts_the_list_tier_and_names_the_app_after_a_partial_create()
     {
        let (server, state) = mock_state(TENANT).await;
        mount_app_created_sp_refused(&server).await;
        seed_indexes_and_detail(&state, TENANT, "obj-1");

        let err = create_application_in_state(&state, TENANT, with_sp())
            .await
            .expect_err("the SP failure still surfaces");
        assert_eq!(err.code, "forbidden");
        assert!(err.message.contains("obj-new"), "{}", err.message);
        assert!(
            !indexes_intact(&state, TENANT),
            "a landed create must bust the list tier even when a later step failed"
        );
    }

    /// A failure of the registration POST itself landed nothing: plain `Err`,
    /// nothing busted.
    #[tokio::test]
    async fn a_refused_create_busts_nothing() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Insufficient privileges"))
            .mount(&server)
            .await;
        seed_indexes_and_detail(&state, TENANT, "obj-1");

        let err = create_application_in_state(&state, TENANT, with_sp())
            .await
            .expect_err("a refused create is an error");
        assert_eq!(err.code, "forbidden");
        assert!(!err.message.contains("was created"), "{}", err.message);
        assert!(indexes_intact(&state, TENANT), "invalidate only on Ok");
    }

    /// A dead session on the first initial owner stops the loop: the rest are
    /// reported failed without being sent, and the fatal code comes back.
    #[tokio::test]
    async fn create_application_core_stops_the_owner_loop_on_a_dead_session() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "obj-new",
                "appId": "app-new",
                "displayName": "New",
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications/obj-new/owners/$ref"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        // One write bearer: the app POST gets it, the first owner add dies.
        let client = mock_graph_rw(
            &server,
            StaticTokenProvider::new("tok"),
            dies_after(1),
            Cache::new(),
        );

        let (res, err) = create_application_core(
            &client,
            CreateApplicationInput {
                display_name: "New".into(),
                initial_owner_ids: vec!["u1".into(), "u2".into()],
                ..Default::default()
            },
        )
        .await
        .expect("the registration landed");
        let err = err.expect("the dead session is reported");
        assert_eq!(err.code, "refresh_missing");
        assert!(res.added_owner_ids.is_empty());
        assert_eq!(res.failed_owner_ids, ["u1", "u2"]);
        assert_eq!(
            count(&server, "POST", "/owners/$ref").await,
            0,
            "no owner add reached Graph after the session died"
        );
    }

    /// Once the initial secret is minted, a dead session in the owner loop
    /// must not turn the command into an `Err`: that would drop the only copy
    /// of the secret value. The loop still stops and lists every owner as
    /// failed, and the new app still reaches the cached lists.
    #[tokio::test]
    async fn a_dead_session_after_the_initial_secret_keeps_the_secret() {
        // Two write bearers: the app POST and the addPassword get them, the
        // first owner add dies.
        let (server, state) = mock_state_with_write_token(TENANT, dies_after(2)).await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "obj-new",
                "appId": "app-new",
                "displayName": "New",
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications/obj-new/addPassword"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keyId": "k1",
                "displayName": "initial",
                "secretText": "s3cret",
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications/obj-new/owners/$ref"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        seed_indexes_and_detail(&state, TENANT, "obj-1");

        let res = create_application_in_state(
            &state,
            TENANT,
            CreateApplicationInput {
                display_name: "New".into(),
                initial_secret_display_name: Some("initial".into()),
                initial_owner_ids: vec!["u1".into(), "u2".into()],
                ..Default::default()
            },
        )
        .await
        .expect("a minted secret keeps the command Ok");
        let secret = res.initial_secret.expect("the secret value is returned");
        assert_eq!(secret.secret_text.as_deref(), Some("s3cret"));
        assert!(res.added_owner_ids.is_empty());
        assert_eq!(res.failed_owner_ids, ["u1", "u2"]);
        assert_eq!(
            count(&server, "POST", "/owners/$ref").await,
            0,
            "no owner add reached Graph after the session died"
        );
        // No owner add reached Graph, so the create is fully described by what
        // came back: it is patched into the cached index, not rescanned.
        let names = app_name_index_hit(&state.cache, TENANT).expect("the index is kept");
        assert!(
            names.iter().any(|a| a.id == "obj-new"),
            "the landed create reaches the cached lists"
        );
    }

    /// What the patch tier is for. A clean create (app + SP + initial secret)
    /// lands in every scanned cache, so the list reload that follows is
    /// served without paging `/applications` or `/servicePrincipals` again.
    /// Both scan mocks expect exactly the one warm-up scan.
    #[tokio::test]
    async fn a_clean_create_is_patched_into_the_warm_lists_without_a_rescan() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .expect(1)
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;
        apps_pairing_cached(&state, TENANT)
            .await
            .expect("warm-up scan");

        Mock::given(method("POST"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "obj-new",
                "appId": "app-new",
                "displayName": "New",
                "passwordCredentials": [],
                "keyCredentials": [],
            })))
            .mount(&server)
            .await;
        // Ahead of the index mock, which matches every SP GET.
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", "appId eq 'app-new'"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/servicePrincipals"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sp-new",
                "appId": "app-new",
                "displayName": "New",
                "servicePrincipalType": "Application",
                "tags": ["WindowsAzureActiveDirectoryIntegratedApp"],
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications/obj-new/addPassword"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keyId": "k-new",
                "displayName": "initial",
                "endDateTime": "2099-06-01T00:00:00Z",
                "secretText": "s3cret",
            })))
            .mount(&server)
            .await;

        let res = create_application_in_state(
            &state,
            TENANT,
            CreateApplicationInput {
                display_name: "New".into(),
                create_service_principal: true,
                initial_secret_display_name: Some("initial".into()),
                ..Default::default()
            },
        )
        .await
        .expect("a clean create");
        assert_eq!(
            res.initial_secret.and_then(|s| s.secret_text).as_deref(),
            Some("s3cret"),
            "the patch must not consume the show-once value"
        );

        let rows = apps_pairing_cached(&state, TENANT)
            .await
            .expect("cache hit");
        let row = rows.iter().find(|r| r.id == "obj-new").expect("new row");
        assert_eq!(row.paired_service_principal_id.as_deref(), Some("sp-new"));
        assert_eq!(
            row.password_credential_count, 1,
            "the initial secret counts"
        );
        assert!(
            rows.iter().any(|r| r.id == "obj-1"),
            "the scanned row stays"
        );

        let creds = credential_expirations_cached(&state, TENANT)
            .await
            .expect("cache hit");
        assert_eq!(
            creds
                .iter()
                .map(|c| c.app_object_id.as_str())
                .collect::<Vec<_>>(),
            ["obj-1", "obj-new"],
            "the new secret joins the roll-up in expiry order"
        );

        let sps = sp_index_hit(&state.cache, TENANT).expect("the SP index is kept");
        let sp = sps.iter().find(|s| s.id == "sp-new").expect("new SP");
        // The index selects tags (grant expiries live there), so the patched
        // row carries them — exactly what the next scan would return.
        assert_eq!(
            sp.tags,
            vec!["WindowsAzureActiveDirectoryIntegratedApp".to_string()],
            "the patched SP carries the index's fields"
        );
        let names = app_name_index_hit(&state.cache, TENANT).expect("the name index is kept");
        assert!(names.iter().any(|a| a.id == "obj-new"));
    }

    /// A delete removes the app's rows and its home-tenant SP (Graph deletes
    /// it along with the app) from the warm caches, again without a rescan.
    #[tokio::test]
    async fn a_delete_is_patched_out_of_the_warm_lists_without_a_rescan() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .expect(1)
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;
        apps_pairing_cached(&state, TENANT)
            .await
            .expect("warm-up scan");

        record_deleted_apps(&state.cache, TENANT, &["obj-1".to_string()]);

        let rows = apps_pairing_cached(&state, TENANT)
            .await
            .expect("cache hit");
        assert!(rows.is_empty());
        let creds = credential_expirations_cached(&state, TENANT)
            .await
            .expect("cache hit");
        assert!(creds.is_empty());
        let sps = sp_index_hit(&state.cache, TENANT).expect("the SP index is kept");
        assert!(
            sps.iter().all(|s| s.app_id != "app-1"),
            "the paired SP left"
        );
        let names = app_name_index_hit(&state.cache, TENANT).expect("the name index is kept");
        assert!(names.is_empty());
    }

    /// A rename rewrites the name wherever the scanned caches carry it.
    #[tokio::test]
    async fn a_rename_is_patched_into_the_warm_lists_without_a_rescan() {
        let (server, state) = mock_state(TENANT).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(app_page()))
            .expect(1)
            .mount(&server)
            .await;
        mount_sp_index(&server, 1).await;
        apps_pairing_cached(&state, TENANT)
            .await
            .expect("warm-up scan");

        record_renamed_app(
            &state.cache,
            TENANT,
            "obj-1",
            Some("Renamed"),
            Some("AzureADMultipleOrgs"),
        );

        let rows = apps_pairing_cached(&state, TENANT)
            .await
            .expect("cache hit");
        assert_eq!(rows[0].display_name, "Renamed");
        assert_eq!(
            rows[0].sign_in_audience.as_deref(),
            Some("AzureADMultipleOrgs")
        );
        let creds = credential_expirations_cached(&state, TENANT)
            .await
            .expect("cache hit");
        assert_eq!(creds[0].app_display_name, "Renamed");
        let names = app_name_index_hit(&state.cache, TENANT).expect("the name index is kept");
        assert_eq!(names[0].display_name, "Renamed");
        let sps = sp_index_hit(&state.cache, TENANT).expect("the SP index is kept");
        assert_eq!(
            sps[0].display_name, "Demo App",
            "Graph syncs the SP's name later; the index keeps what Graph returns"
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::dto::applications::UpdateApplicationInput;

    /// The no-op gate in `update_application` compares against `default()`
    /// field-by-field (derived `PartialEq`). Pin the two directions that
    /// matter: a clean Overview form must be skipped, and any field the form
    /// actually touched — including a deliberate `Some("")` clear — must not
    /// be.
    #[test]
    fn only_an_all_none_patch_reads_as_no_change() {
        assert_eq!(
            UpdateApplicationInput::default(),
            UpdateApplicationInput::default()
        );
        let clear_notes = UpdateApplicationInput {
            notes: Some(String::new()),
            ..Default::default()
        };
        assert_ne!(UpdateApplicationInput::default(), clear_notes);
        for touched in [
            UpdateApplicationInput {
                display_name: Some("x".into()),
                ..Default::default()
            },
            UpdateApplicationInput {
                sign_in_audience: Some("AzureADMultipleOrgs".into()),
                ..Default::default()
            },
            UpdateApplicationInput {
                description: Some("d".into()),
                ..Default::default()
            },
        ] {
            assert_ne!(UpdateApplicationInput::default(), touched);
        }
    }
}
