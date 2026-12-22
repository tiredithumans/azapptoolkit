//! Tenant-wide reads resolved once, before the per-app fan-out. Each is
//! best-effort: a failure degrades coverage, it never fails the run.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use azapptoolkit_core::audit::{
    CredentialActivity, MailPermissionScope, ResourcePermission, SpCredentialRow, USAGE_FAMILIES,
    USAGE_WINDOW_DAYS, UsageUnknownReason, graph_usage_kql, graph_usage_window_kql,
};
use azapptoolkit_core::models::{
    ConditionalAccessPolicy, ServicePrincipal, ServicePrincipalSignInActivity,
};
use azapptoolkit_core::scoping::{
    OFFICE365_EXCHANGE_ONLINE_APP_ID, OFFICE365_SHAREPOINT_ONLINE_APP_ID,
};
use azapptoolkit_exchange::ExchangeClient;
use azapptoolkit_exchange::verdict::aap_verdict_for;
use azapptoolkit_graph::GraphClient;
use azapptoolkit_graph::GraphError;
use jiff::Timestamp;

use crate::commands::exchange::exchange_client;
use crate::commands::graph_err::looks_like_missing_license;
use crate::commands::graph_roles::graph_role_index;
use crate::dto::UiError;
use crate::dto::audit::AuditCoverageGap;
use crate::state::{AppState, ConsentFeature};

use super::{AppPolicyData, RiskyPrincipals};

/// Best-effort Exchange client for mailbox-scoping resolution. `None` (with an
/// info log) when the Exchange client can't be built — the signed-in user isn't
/// an Exchange admin, or there's no UPN for the anchor mailbox — so mail
/// permissions score at their full org-wide weight.
pub(crate) fn audit_exchange_client(
    state: &AppState,
    tenant_id: &str,
) -> Option<Arc<ExchangeClient>> {
    match exchange_client(state, tenant_id) {
        Ok(exo) => Some(exo),
        Err(err) => {
            tracing::info!(?err, "audit: Exchange scoping unavailable");
            None
        }
    }
}

/// ONE tenant-wide `oauth2PermissionGrants` read → (AllPrincipals client ids,
/// per-client delegated scope values, the coverage gap when the read failed).
/// The scope strings are kept per client so the SP-only phase can score
/// high-risk delegated permissions (an SP has no manifest to resolve them
/// from), and so phase 1 can tell an admin-consented scope from a merely
/// declared one.
///
/// Best-effort — a failure must not abort the run — but it is REPORTED as
/// [`AuditCoverageGap::DelegatedConsentGrants`]. Empty maps read exactly like
/// "nothing admin-consented", so swallowing the error (it used to log at
/// `info!`) dropped every admin-consent flag and the SP-only delegated
/// scoring while the run cached itself as a complete scan.
///
/// Every failure is a gap, a 403 included: the sign-in scope
/// `Directory.Read.All` (`GRAPH_READ_SCOPES`) is exactly the scope that reads
/// `/oauth2PermissionGrants`, so no legitimately signed-in operator lacks it —
/// unlike the premium reports, there is no "not entitled here" state to spare
/// from the banner. The Graph `appRoleAssignedTo` read on the same token is
/// always-gap for the same reason.
pub(crate) async fn prefetch_admin_consent_grants(
    client: &GraphClient,
) -> (
    HashSet<String>,
    HashMap<String, Vec<String>>,
    Option<AuditCoverageGap>,
) {
    match client.list_admin_consent_grants().await {
        Ok(grants) => {
            let mut clients: HashSet<String> = HashSet::new();
            let mut scopes: HashMap<String, Vec<String>> = HashMap::new();
            for g in grants {
                if !g.is_admin_consent() {
                    continue;
                }
                scopes
                    .entry(g.client_id.clone())
                    .or_default()
                    .extend(g.scope.split_whitespace().map(str::to_string));
                clients.insert(g.client_id);
            }
            (clients, scopes, None)
        }
        Err(err) => {
            tracing::warn!(
                ?err,
                "audit: tenant-wide grants read failed; admin-consent flags unavailable"
            );
            (
                HashSet::new(),
                HashMap::new(),
                Some(AuditCoverageGap::DelegatedConsentGrants),
            )
        }
    }
}

/// ONE tenant-wide `appRoleAssignedTo` read on the Microsoft Graph SP →
/// `spObjectId -> granted Graph permission values`. Feeds the SP-only scoring
/// phase, `score_one`'s granted-but-undeclared merge, and (via
/// [`derive_orgwide_mail_scopes`]) its scoped-mail reconciliation.
///
/// Still best-effort — a failure must not abort the whole audit — but it now
/// REPORTS the failure alongside the empty map. An empty map is
/// indistinguishable from "this tenant has no such grants", so swallowing the
/// error made the run score LOWER risk and present the result as complete.
pub(crate) async fn prefetch_graph_app_roles(
    client: &GraphClient,
) -> (HashMap<String, Vec<String>>, Option<AuditCoverageGap>) {
    let mut graph_roles_by_sp: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok((graph_sp_id, role_value_by_id)) = graph_role_index(client).await {
        match client.list_app_role_assigned_to_cached(&graph_sp_id).await {
            Ok(assigned) => {
                for a in assigned {
                    // App permissions held by an app's SP — Users/Groups can't
                    // hold Graph app roles.
                    if a.principal_type.as_deref() != Some("ServicePrincipal") {
                        continue;
                    }
                    if let Some(v) = role_value_by_id.get(&a.app_role_id) {
                        graph_roles_by_sp
                            .entry(a.principal_id)
                            .or_default()
                            .push(v.clone());
                    }
                }
            }
            Err(err) => {
                tracing::info!(
                    ?err,
                    "audit: tenant-wide app-role assignments read failed; SP coverage and org-wide mail reconciliation unavailable"
                );
                return (
                    graph_roles_by_sp,
                    Some(AuditCoverageGap::GraphAppRoleAssignments),
                );
            }
        }
    } else {
        // The role index itself failed, so nothing below could run either.
        return (
            graph_roles_by_sp,
            Some(AuditCoverageGap::GraphAppRoleAssignments),
        );
    }
    (graph_roles_by_sp, None)
}

/// Every app role granted on the two legacy Office 365 resources — Exchange
/// Online and SharePoint Online — per service principal, each carrying its
/// resource: ONE tenant-wide `appRoleAssignedTo` read per resource, the two
/// overlapped.
///
/// Neither resource is Microsoft Graph, so [`prefetch_graph_app_roles`] can't
/// see these grants. Exchange Online holds the EWS `full_access_as_app` scope
/// (reaches every mailbox, defeating any RBAC scope on the same principal) and
/// `Exchange.ManageAsApp`; SharePoint Online holds its own org-wide `Sites.*`.
/// The read used to keep only `full_access_as_app` and skip SharePoint Online
/// entirely, so a foreign app or managed identity holding only those roles was
/// never scored.
///
/// Best-effort per resource: a tenant where nothing consented to a resource
/// has no service principal for it at all, which is normal — an empty answer,
/// not a gap. A failed read on a resource that DOES exist is a gap
/// (`EwsFullAccessGrants` / `SharePointOnlineGrants`).
pub(crate) async fn prefetch_office365_role_grants(
    client: &GraphClient,
) -> (
    HashMap<String, Vec<ResourcePermission>>,
    Vec<AuditCoverageGap>,
) {
    let (exo, spo) = futures_util::join!(
        prefetch_resource_role_grants(
            client,
            OFFICE365_EXCHANGE_ONLINE_APP_ID,
            AuditCoverageGap::EwsFullAccessGrants,
        ),
        prefetch_resource_role_grants(
            client,
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            AuditCoverageGap::SharePointOnlineGrants,
        ),
    );
    let mut out: HashMap<String, Vec<ResourcePermission>> = HashMap::new();
    let mut gaps = Vec::new();
    for (grants, gap) in [exo, spo] {
        for (sp_id, perms) in grants {
            out.entry(sp_id).or_default().extend(perms);
        }
        gaps.extend(gap);
    }
    (out, gaps)
}

/// One resource's half of [`prefetch_office365_role_grants`]: every app role
/// on `resource_app_id` held by a service principal, keyed by the holder's
/// object id. `gap` is reported only when the resource exists and its read
/// failed.
async fn prefetch_resource_role_grants(
    client: &GraphClient,
    resource_app_id: &str,
    gap: AuditCoverageGap,
) -> (
    HashMap<String, Vec<ResourcePermission>>,
    Option<AuditCoverageGap>,
) {
    let mut out: HashMap<String, Vec<ResourcePermission>> = HashMap::new();
    let sp = match client.resolve_resource_sp(resource_app_id).await {
        Ok(Some(sp)) => sp,
        // No service principal for the resource ⇒ nothing in this tenant
        // consented to it. An ordinary empty answer, NOT a gap — reporting it
        // as one would flag most tenants as degraded and teach operators to
        // ignore the banner.
        Ok(None) => return (out, None),
        // A failed LOOKUP is not that answer: whether the resource exists is
        // unknown, so its grants may be missing. It used to share the
        // `Ok(None)` arm and vanish without a gap.
        Err(err) => {
            tracing::warn!(
                ?err,
                resource_app_id,
                "audit: Office 365 resource lookup failed; its grants are missing from this run"
            );
            return (out, Some(gap));
        }
    };
    let value_by_role_id: HashMap<&str, &str> = sp
        .app_roles
        .iter()
        .map(|r| (r.id.as_str(), r.value.as_str()))
        .collect();
    if value_by_role_id.is_empty() {
        return (out, None);
    }
    match client.list_app_role_assigned_to(&sp.id).await {
        Ok(assigned) => {
            for a in assigned {
                if a.principal_type.as_deref() != Some("ServicePrincipal") {
                    continue;
                }
                if let Some(value) = value_by_role_id.get(a.app_role_id.as_str()) {
                    out.entry(a.principal_id)
                        .or_default()
                        .push(ResourcePermission::on(resource_app_id, *value));
                }
            }
            (out, None)
        }
        Err(err) => {
            tracing::warn!(
                ?err,
                resource_app_id,
                "audit: Office 365 resource app-role assignments read failed; \
                 its grants are missing from this run"
            );
            // The SP exists, so this tenant DOES use the resource — the read
            // genuinely failed.
            (out, Some(gap))
        }
    }
}

/// ONE tenant-wide `Get-ApplicationAccessPolicy` read → the legacy scoping
/// verdict per **appId**: `Scoped { LegacyApplicationAccessPolicy }` for every
/// app a `RestrictAccess` policy confines (`DenyAccess` is a blocklist — still
/// effectively org-wide — so [`aap_verdict_for`] leaves it out).
///
/// A policy gates the whole application, so one cmdlet answers for every app in
/// the tenant. The per-app RBAC probe skips this lookup on the audit path (it
/// would be an extra admin-API call per app), which is why an app confined only
/// by a policy used to read org-wide here while the Permissions tab reported it
/// scoped.
///
/// Best-effort: no Exchange client, no Exchange-admin rights, or a failed read
/// all yield an empty map — every mail permission then scores at its full
/// org-wide weight, the same never-under-report degradation the rest of the
/// Exchange path takes. The `bool` is `true` only when a client existed and the
/// read FAILED: an app confined only by a policy then reads org-wide, which
/// the run reports as unresolved mailbox scoping.
pub(crate) async fn prefetch_legacy_access_policies(
    exo: Option<&ExchangeClient>,
) -> (HashMap<String, MailPermissionScope>, bool) {
    let mut out = HashMap::new();
    let Some(exo) = exo else {
        return (out, false);
    };
    let policies = match exo.get_application_access_policies().await {
        Ok(policies) => policies,
        Err(err) => {
            tracing::info!(
                code = err.ui_code(),
                "audit: legacy Application Access Policy read failed; legacy-scoping findings unavailable"
            );
            return (out, true);
        }
    };
    for app_id in policies.iter().filter_map(|p| p.app_id.clone()) {
        if out.contains_key(&app_id) {
            continue;
        }
        if let Some(verdict) = aap_verdict_for(&policies, &app_id) {
            out.insert(app_id, verdict);
        }
    }
    (out, false)
}

/// Whether an SP index of `len` rows stopped at the cap, so the tenant may hold
/// service principals it does not list.
pub(crate) fn sp_index_capped(len: usize) -> bool {
    len >= azapptoolkit_graph::client::SP_INDEX_MAX
}

/// The tenant's service-principal index (get-or-fetch, cached under
/// `CacheKind::Lists` — the same shared index as `list_enterprise_applications`),
/// the candidate pool for the SP-only scoring phase. Best-effort: on failure the
/// run covers app registrations only.
///
/// Read through `sp_index_cached`, the accessor every other reader uses, so a
/// cold audit queues behind a list, search or backup reader's in-flight scan
/// (its single-flight gate) instead of paging all of `/servicePrincipals` a
/// second time beside it. The audit's own `/applications` scan runs outside
/// `app_scan_gate`, so taking only the SP gate here cannot invert the
/// scan → SP lock order.
pub(crate) async fn prefetch_sp_index(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
) -> (Arc<Vec<ServicePrincipal>>, Option<AuditCoverageGap>) {
    match crate::commands::applications::sp_index_cached(state, client, tenant_id).await {
        Ok(sps) => {
            // The index stops at `SP_INDEX_MAX` rows and still answers `Ok`. A
            // principal past the cap is never an SP-only candidate — whatever
            // it holds — so a capped index is a coverage gap like a failed one:
            // the run must not be cached or shown as an all-clear.
            let gap = sp_index_capped(sps.len()).then_some(AuditCoverageGap::ServicePrincipalIndex);
            if gap.is_some() {
                tracing::warn!(
                    cap = azapptoolkit_graph::client::SP_INDEX_MAX,
                    "audit: SP index hit its cap; service principals past it were not scored"
                );
            }
            (sps, gap)
        }
        Err(err) => {
            // NOT just a log. Returning an empty index silently drops the whole
            // SP-only scoring phase — enterprise apps, managed identities and
            // orphaned service principals — and without a gap the run reported
            // itself complete and `run_is_cacheable` cached it as authoritative,
            // so an operator could not tell "no findings" from "never looked".
            // The sibling `prefetch_graph_app_roles` already returns a gap for
            // exactly this consequence.
            tracing::warn!(
                ?err,
                "audit: SP index unavailable; scanning app registrations only"
            );
            (
                Arc::new(Vec::new()),
                Some(AuditCoverageGap::ServicePrincipalIndex),
            )
        }
    }
}

/// How many live principals none of `indexes` holds. `rows` is the run's
/// credential read: every service principal, whatever it holds, read straight
/// from Graph.
fn missing_from_index(indexes: &[&[ServicePrincipal]], rows: &[SpCredentialRow]) -> usize {
    let indexed: HashSet<&str> = indexes
        .iter()
        .flat_map(|sps| sps.iter())
        .map(|sp| sp.id.as_str())
        .collect();
    rows.iter()
        .filter(|row| !indexed.contains(row.id.as_str()))
        .count()
}

/// `sp_index`, read again once when the credential read lists a principal it
/// lacks. The index can be an hour old, while roles and credentials are read
/// live, so a service principal added since would hold a secret or an admin
/// role and appear nowhere.
///
/// An app registered here counts too. Its row falls back to a per-app lookup,
/// but that one can still answer "no service principal" from its own cache.
///
/// A principal neither index holds leaves the run with the
/// [`AuditCoverageGap::ServicePrincipalIndex`] gap, and so does a second read
/// that fails. One only the old index held was deleted during the run, so it
/// needs no row and is no gap. An index that already has the gap (failed, or
/// stopped at its cap) is left alone: the run says so, and a capped one would
/// miss rows every time.
pub(crate) async fn refresh_outdated_sp_index(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
    (sp_index, gap): (Arc<Vec<ServicePrincipal>>, Option<AuditCoverageGap>),
    rows: &[SpCredentialRow],
) -> (Arc<Vec<ServicePrincipal>>, Option<AuditCoverageGap>) {
    const GAP: AuditCoverageGap = AuditCoverageGap::ServicePrincipalIndex;
    if gap.is_some() || missing_from_index(&[&sp_index], rows) == 0 {
        return (sp_index, gap);
    }
    match crate::commands::applications::sp_index_reread(state, client, tenant_id).await {
        Ok(fresh) => {
            let missing = missing_from_index(&[&sp_index, &fresh], rows);
            if missing > 0 {
                tracing::warn!(
                    missing,
                    "audit: live service principals are missing from both SP index reads"
                );
            }
            let gap = (missing > 0 || sp_index_capped(fresh.len())).then_some(GAP);
            (fresh, gap)
        }
        Err(err) => {
            tracing::warn!(
                code = err.ui_code(),
                "audit: SP index is out of date and could not be read again"
            );
            (sp_index, Some(GAP))
        }
    }
}

/// What the run learned from the sign-in activity report: `(available,
/// consent_required, appId -> last sign-in, gap)`.
pub(crate) type SignInPrefetch = (
    bool,
    bool,
    Arc<HashMap<String, Option<Timestamp>>>,
    Option<AuditCoverageGap>,
);

/// The `servicePrincipalSignInActivities` report → [`SignInPrefetch`].
/// Pre-acquires the `AuditLog.Read.All` token with a typed call so a
/// *missing-consent* failure (→ `consent_required`, a "Grant consent" button)
/// is distinguishable from a license/availability one. Any failure disables
/// unused-app detection (`available = false` ⇒ no app is flagged "unused").
///
/// **Unavailable ≠ gap**, the [`prefetch_risky_service_principals`] split: a
/// tenant that has not consented the scope, lacks Entra ID P1/P2 or whose
/// operator holds no reporting role reads as *unavailable* — no gap, no
/// degraded banner, since most tenants are not entitled. A **transient**
/// failure — the report throttled, failing (5xx) or unreachable once its
/// pages' retry budget is spent, or the token endpoint unreachable, busy or
/// answered by something other than Entra ID — on a
/// tenant that can read it IS
/// [`AuditCoverageGap::SignInActivity`]: unused-app detection silently stopped
/// working for this run, so it must not be cached or shown as an all-clear,
/// and nothing should tell the operator to grant a consent already in place.
pub(crate) async fn prefetch_sign_in_activity(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
) -> SignInPrefetch {
    match state.ensure_audit_log_token(tenant_id).await {
        Ok(()) => {
            sign_in_activity_outcome(client.list_service_principal_sign_in_activities().await)
        }
        Err(err) => sign_in_pre_acquire_outcome(&UiError::from(err)),
    }
}

/// `gap` when a token pre-acquire failed because the token endpoint never gave
/// Entra's verdict, which says nothing about the tenant's entitlement:
///
/// * `network` (`AuthError::Http`) — unreachable;
/// * `service_unavailable` (`AuthError::ServiceUnavailable`) — a 429/5xx the
///   token POST's own retry budget did not clear;
/// * `unexpected_responder` (`AuthError::UnexpectedResponder`) — a proxy,
///   firewall or portal answered in Entra's place (a block page is the
///   network's doing, not the tenant's licensing).
///
/// Anything else — a missing consent, `token_exchange` (an unrecognised
/// non-2xx, 4xx included), a keyring failure — is `None`: the feature is
/// *unavailable*, rather than a permanent refusal called transient.
///
/// The one home of this split: every audit pre-acquire passes its failure
/// through here (pinned by
/// `repo_invariants/cache.rs::every_audit_pre_acquire_failure_is_classified`),
/// except [`prefetch_credential_activity`] and [`prefetch_graph_usage`], whose
/// loss is documented as never a gap.
fn pre_acquire_gap(ui: &UiError, gap: AuditCoverageGap) -> Option<AuditCoverageGap> {
    matches!(
        ui.code.as_str(),
        "network" | "service_unavailable" | "unexpected_responder"
    )
    .then_some(gap)
}

/// The token half of [`prefetch_sign_in_activity`]: a failed `AuditLog.Read.All`
/// pre-acquire. A missing consent sets `consent_required` (the "Grant consent"
/// button); the gap is [`pre_acquire_gap`]'s.
pub(crate) fn sign_in_pre_acquire_outcome(ui: &UiError) -> SignInPrefetch {
    tracing::info!(
        code = %ui.code,
        "AuditLog.Read.All token unavailable; skipping unused-app detection"
    );
    (
        false,
        ui.is_consent_required(),
        Arc::new(HashMap::new()),
        pre_acquire_gap(ui, AuditCoverageGap::SignInActivity),
    )
}

/// The report read's half of [`prefetch_sign_in_activity`], once the token is
/// in hand: rows → the appId map; a transient failure (`is_retryable`:
/// throttled, 5xx, network — the lazy refresh's `network_error` included) → the
/// coverage gap; any other failure (403 license / role, an opaque token
/// failure) → unavailable. Never `consent_required`: the pre-acquire answered
/// that.
pub(crate) fn sign_in_activity_outcome(
    read: azapptoolkit_graph::Result<Vec<ServicePrincipalSignInActivity>>,
) -> SignInPrefetch {
    match read {
        Ok(items) => {
            let map: HashMap<String, Option<Timestamp>> = items
                .into_iter()
                .filter_map(|a| {
                    a.app_id.map(|id| {
                        (
                            id,
                            a.last_sign_in_activity
                                .and_then(|s| s.last_sign_in_date_time),
                        )
                    })
                })
                .collect();
            (true, false, Arc::new(map), None)
        }
        Err(err) if err.is_retryable() => {
            tracing::warn!(
                code = err.ui_code(),
                "sign-in activity report read failed; unused-app coverage gap"
            );
            (
                false,
                false,
                Arc::new(HashMap::new()),
                Some(AuditCoverageGap::SignInActivity),
            )
        }
        Err(err) => {
            tracing::info!(
                code = err.ui_code(),
                "sign-in activity report unavailable; skipping unused-app detection"
            );
            (false, false, Arc::new(HashMap::new()), None)
        }
    }
}

/// The audit's Microsoft Graph activity usage: where the logs it read start,
/// and the latest call per (lower-case appId, path family).
pub(crate) struct GraphUsage {
    pub(crate) since: Timestamp,
    pub(crate) by_app: HashMap<String, HashMap<&'static str, Timestamp>>,
}

/// Usage, or why it is unknown. Never a coverage gap: usage is advisory
/// evidence, and `Unknown` claims nothing.
pub(crate) type UsagePrefetch = Result<GraphUsage, UsageUnknownReason>;

/// How old the newest Graph activity row may be before "no call since X"
/// stops being trustworthy: Microsoft delivers these logs within about two
/// hours, so a day of silence means the export stopped.
const USAGE_STALE_AFTER_HOURS: i64 = 24;

/// Why usage is unknown after a token or discovery failure: a missing consent
/// (Log Analytics, or the ARM one workspace discovery needs) is the
/// operator's to grant; anything else is a failed read.
pub(crate) fn usage_reason(err: &UiError) -> UsageUnknownReason {
    if err.is_consent_required() {
        UsageUnknownReason::NoConsent
    } else {
        UsageUnknownReason::Failed
    }
}

/// The tenant's Graph activity usage for the "no built-in scoping" grants: the
/// Log Analytics consent, the cached workspace discovery, then the two static
/// queries. Every failure is a reason, never an error. The run spawns this as
/// it starts and bounds the whole thing (token, discovery and queries) with
/// one deadline in `run::await_usage`.
pub(crate) async fn prefetch_graph_usage(state: &AppState, tenant_id: &str) -> UsagePrefetch {
    if let Err(err) = state.ensure_log_analytics_token(tenant_id).await {
        return Err(usage_reason(&UiError::from(err)));
    }
    let workspace = match crate::commands::usage::discover_workspace(state, tenant_id).await {
        Ok(Some((id, _name))) => id,
        Ok(None) => return Err(UsageUnknownReason::NoWorkspace),
        Err(err) => {
            tracing::info!(code = %err.code, "audit: usage workspace discovery failed");
            return Err(usage_reason(&err));
        }
    };
    let la = state.log_analytics_for(tenant_id);
    let timespan = format!("P{USAGE_WINDOW_DAYS}D");
    let (usage_kql, window_kql) = (graph_usage_kql(), graph_usage_window_kql());
    let (rows, window) = match futures_util::try_join!(
        la.query(&workspace, &usage_kql, &timespan),
        la.query(&workspace, &window_kql, &timespan),
    ) {
        Ok(tables) => tables,
        Err(err) => {
            tracing::info!(code = err.ui_code(), "audit: usage query failed");
            return Err(UsageUnknownReason::Failed);
        }
    };
    graph_usage_from_tables(&rows, &window, Timestamp::now())
}

/// Maps the two query tables by **column name** (the service may reorder
/// columns), failing CLOSED: "no call since X" is the one claim this feature
/// makes, so it never rests on an invented window. No logs in the window (no
/// row, or nulls) → `NoLogs`; a newest row older than
/// [`USAGE_STALE_AFTER_HOURS`] → `Stale`; a missing column or an unreadable
/// cell → `Failed`. A family string this build doesn't know is skipped.
/// AppIds are lower-cased.
pub(crate) fn graph_usage_from_tables(
    rows: &azapptoolkit_arm::LogsQueryTable,
    window: &azapptoolkit_arm::LogsQueryTable,
    now: Timestamp,
) -> UsagePrefetch {
    let (Some(since_col), Some(until_col)) =
        (window.column_index("Since"), window.column_index("Until"))
    else {
        return Err(UsageUnknownReason::Failed);
    };
    let window_cell = |i: usize| {
        window
            .rows
            .first()
            .and_then(|r| r.get(i))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<Timestamp>().ok())
    };
    let (Some(since), Some(until)) = (window_cell(since_col), window_cell(until_col)) else {
        return Err(UsageUnknownReason::NoLogs);
    };
    if until < now - jiff::SignedDuration::from_hours(USAGE_STALE_AFTER_HOURS) {
        return Err(UsageUnknownReason::Stale);
    }
    let (Some(app), Some(family), Some(last)) = (
        rows.column_index("AppId"),
        rows.column_index("Family"),
        rows.column_index("LastSeen"),
    ) else {
        return Err(UsageUnknownReason::Failed);
    };
    let mut by_app: HashMap<String, HashMap<&'static str, Timestamp>> = HashMap::new();
    for row in &rows.rows {
        let cell = |i: usize| row.get(i).and_then(|v| v.as_str());
        let (Some(app_id), Some(fam), Some(at)) = (
            cell(app),
            cell(family),
            cell(last).and_then(|s| s.parse::<Timestamp>().ok()),
        ) else {
            return Err(UsageUnknownReason::Failed);
        };
        let Some(fam) = USAGE_FAMILIES.iter().find(|x| x.key == fam) else {
            continue;
        };
        let slot = by_app
            .entry(app_id.to_ascii_lowercase())
            .or_default()
            .entry(fam.key)
            .or_insert(at);
        if at > *slot {
            *slot = at;
        }
    }
    Ok(GraphUsage { since, by_app })
}

/// What the run learned from the tenant's Conditional Access policies:
/// `(available, policies, gap)`. Feeds the per-grant network-lock verdict of
/// the "no built-in scoping" finding (Rule 24).
pub(crate) type CaPrefetch = (
    bool,
    Arc<Vec<ConditionalAccessPolicy>>,
    Option<AuditCoverageGap>,
);

/// ONE tenant-wide Conditional Access policy read (`Policy.Read.All`, the
/// same on-demand consent the Conditional Access tab uses) → [`CaPrefetch`].
///
/// The availability split is the sign-in report's
/// ([`sign_in_activity_outcome`]), not the risky-SP one: a missing consent, a
/// tenant without Entra ID P1/P2, or an operator whose roles can't read
/// policies is *unavailable* — every lock reads "unknown", no gap, so the run
/// still caches and no permanent banner trains operators to ignore it. Only a
/// transient failure on a tenant that CAN read them is
/// [`AuditCoverageGap::ConditionalAccess`].
pub(crate) async fn prefetch_conditional_access(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
) -> CaPrefetch {
    match state
        .ensure_feature_token(tenant_id, ConsentFeature::Policy)
        .await
    {
        Ok(()) => conditional_access_outcome(client.list_conditional_access_policies().await),
        Err(err) => ca_pre_acquire_outcome(&UiError::from(err)),
    }
}

/// The token half of [`prefetch_conditional_access`], split by
/// [`pre_acquire_gap`].
pub(crate) fn ca_pre_acquire_outcome(ui: &UiError) -> CaPrefetch {
    tracing::info!(
        code = %ui.code,
        "Policy.Read.All token unavailable; network locks unknown this run"
    );
    (
        false,
        Arc::new(Vec::new()),
        pre_acquire_gap(ui, AuditCoverageGap::ConditionalAccess),
    )
}

/// The read half of [`prefetch_conditional_access`]: policies → available; a
/// retryable failure (throttled, 5xx, network) → the gap; any other failure
/// (403 license / role) → unavailable.
pub(crate) fn conditional_access_outcome(
    read: azapptoolkit_graph::Result<Vec<ConditionalAccessPolicy>>,
) -> CaPrefetch {
    match read {
        Ok(policies) => (true, Arc::new(policies), None),
        Err(err) if err.is_retryable() => {
            tracing::warn!(
                code = err.ui_code(),
                "Conditional Access read failed; network-lock coverage gap"
            );
            (
                false,
                Arc::new(Vec::new()),
                Some(AuditCoverageGap::ConditionalAccess),
            )
        }
        Err(err) => {
            tracing::info!(
                code = err.ui_code(),
                "Conditional Access unavailable; network locks unknown this run"
            );
            (false, Arc::new(Vec::new()), None)
        }
    }
}

/// What the run learned from the risky-service-principal report: `(available,
/// the flagged principals, gap)`.
pub(crate) type RiskyPrefetch = (bool, Arc<RiskyPrincipals>, Option<AuditCoverageGap>);

/// The tenant-wide Identity Protection risky-service-principal report →
/// `(available, the flagged principals, gap)`.
///
/// The availability split follows the sign-in/report precedent, NOT the
/// grant-matrix reads: a tenant that has not consented `IdentityRiskyService
/// Principal.Read.All` (or lacks a Workload Identities premium license — the
/// endpoint 403s `Authentication_RequestFromNonPremiumTenantOrB2CTenant` for
/// unlicensed tenants) reads as *unavailable*, no gap, so most tenants do not
/// get a permanent "degraded" banner that would train operators to ignore it.
/// A genuine failed read on an entitled tenant IS a coverage gap, and so is a
/// token endpoint that never answered ([`risky_pre_acquire_outcome`]): the
/// risky-SP check silently stopped working there, so the run must not be
/// cached or shown as an all-clear.
///
/// Only `confirmedCompromised` / `atRisk` rows are kept — the report ships
/// every principal it tracks, and Rule 22 fires on those two states only.
/// Deliberately not cached (unlike the sign-in report): a compromised-SP flag
/// must be re-read by every run, and the payload is one row per flagged
/// principal.
pub(crate) async fn prefetch_risky_service_principals(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
) -> RiskyPrefetch {
    // Pre-acquire the scoped token so a missing consent/license surfaces
    // before the read.
    match state.ensure_risky_service_principal_token(tenant_id).await {
        Ok(()) => risky_service_principals_outcome(client.list_risky_service_principals().await),
        Err(err) => risky_pre_acquire_outcome(&UiError::from(err)),
    }
}

/// The token half of [`prefetch_risky_service_principals`], split by
/// [`pre_acquire_gap`]: a tenant that can't use the feature today is
/// unavailable, a sign-in service that didn't answer is the gap. Every failure
/// used to read as unavailable, so a network blip switched the
/// compromised-principal check off and the run was cached as complete.
pub(crate) fn risky_pre_acquire_outcome(ui: &UiError) -> RiskyPrefetch {
    tracing::info!(
        code = %ui.code,
        "IdentityRiskyServicePrincipal.Read.All token unavailable; skipping risky-SP check"
    );
    (
        false,
        Arc::default(),
        pre_acquire_gap(ui, AuditCoverageGap::RiskyServicePrincipals),
    )
}

/// The report read's half of [`prefetch_risky_service_principals`], once the
/// token is in hand: rows → the flagged principals; a 403 that says the tenant is not
/// licensed → unavailable; any other failure → the coverage gap. The read
/// rides the retrying transport, so a throttled or failing page reaches this
/// only once its retries ran out.
pub(crate) fn risky_service_principals_outcome(
    read: azapptoolkit_graph::Result<Vec<azapptoolkit_core::models::RiskyServicePrincipal>>,
) -> RiskyPrefetch {
    match read {
        Ok(rows) => {
            let risky = RiskyPrincipals::new(rows);
            // The run reports these with the unmatched ones; only the log says
            // which of the two causes it was.
            if risky.unknown_state > 0 {
                tracing::warn!(
                    unknown_state = risky.unknown_state,
                    "audit: risky-service-principal rows carry a risk state this version doesn't know; not flagged"
                );
            }
            (true, Arc::new(risky), None)
        }
        Err(err) if matches!(&err, GraphError::Forbidden(body) if looks_like_missing_license(body)) =>
        {
            // Entitlement failed at the endpoint, not the token: the tenant is
            // not on Workload Identities premium (or the feature is not
            // provisioned). Same "unavailable" class as the token arm.
            tracing::info!(
                ?err,
                "audit: risky-service-principal report not licensed in this tenant; skipping risky-SP check"
            );
            (false, Arc::default(), None)
        }
        Err(err) => {
            tracing::warn!(
                ?err,
                "audit: risky-service-principal read failed; risky-SP coverage gap"
            );
            (
                false,
                Arc::default(),
                Some(AuditCoverageGap::RiskyServicePrincipals),
            )
        }
    }
}

/// ONE tenant-wide per-credential last-used read (beta
/// `appCredentialSignInActivities`, **global cloud only**) → `(available,
/// "appId|keyId" -> CredentialActivity)`. Rides the same `AuditLog.Read.All`
/// token as [`prefetch_sign_in_activity`]; a missing-consent failure there
/// already surfaces the "Grant consent" button, so this report has no consent
/// state of its own — either way `available = false` just disables the
/// unused-credential advisory, and on a sovereign build the 404 lands here as
/// the same graceful degradation.
///
/// An app's own credential can appear twice (once per `credentialOrigin`);
/// the fold keeps the NEWEST date per credential, and a credential with any
/// dated row never collapses to `Never`. A credential absent from the report
/// has no key at all and scores `Unknown` — never "unused": the preview
/// report's coverage of never-used credentials is not contractual, so
/// inferring non-use from absence would flag live credentials whose use it
/// simply does not surface.
pub(crate) async fn prefetch_credential_activity(
    state: &AppState,
    client: &GraphClient,
    tenant_id: &str,
) -> (bool, Arc<HashMap<String, CredentialActivity>>) {
    let unavailable = || (false, Arc::new(HashMap::new()));
    match state.ensure_audit_log_token(tenant_id).await {
        Ok(()) => match client.list_app_credential_sign_in_activities().await {
            Ok(rows) => {
                let mut map: HashMap<String, CredentialActivity> = HashMap::new();
                for row in rows {
                    let (Some(app_id), Some(key_id)) =
                        (row.app_id.as_deref(), row.key_id.as_deref())
                    else {
                        continue;
                    };
                    if app_id.is_empty() || key_id.is_empty() {
                        continue;
                    }
                    // A present row says the credential IS tracked: no dated
                    // activity reads as `Never` (the one case the advisory may
                    // flag alongside stale-but-used). Any dated row upgrades —
                    // and refreshes — that, newest date winning across origins.
                    let entry = map
                        .entry(format!("{app_id}|{key_id}"))
                        .or_insert(CredentialActivity::Never);
                    if let Some(dt) = row
                        .sign_in_activity
                        .as_ref()
                        .and_then(|s| s.last_sign_in_date_time)
                    {
                        let fresher = match *entry {
                            CredentialActivity::LastSeen(prev) => dt > prev,
                            _ => true,
                        };
                        if fresher {
                            *entry = CredentialActivity::LastSeen(dt);
                        }
                    }
                }
                (true, Arc::new(map))
            }
            Err(err) => {
                tracing::info!(
                    ?err,
                    "audit: credential sign-in report unavailable; skipping unused-credential checks"
                );
                unavailable()
            }
        },
        Err(err) => {
            tracing::info!(
                code = %UiError::from(err).code,
                "audit: AuditLog.Read.All token unavailable; skipping unused-credential checks"
            );
            unavailable()
        }
    }
}

/// ONE tenant-wide app-management policy pair (default policy + custom
/// policies with their `appliesTo` targets, both v1.0 on the `Policy.Read.All`
/// token) → `(available, policy data)`. Either read failing makes the pair
/// unavailable: without the target map, a default-policy cap could mis-flag an
/// app that adopted an override, so partial policy data is no data.
///
/// Like the credential reports, a failure here is an unavailable advisory, not
/// a coverage gap: the lifetime signal is operator context on top of the
/// expiry findings, its absence never hides a finding, and a tenant that never
/// consented `Policy.Read.All` would otherwise carry a permanent "degraded"
/// banner that trains operators to ignore it. The token rides the client's
/// policy bearer (acquired on demand, like Conditional Access) — no
/// consent-state UI is needed because no audit finding depends on this pair.
pub(crate) async fn prefetch_app_management_policy(
    client: &GraphClient,
) -> (bool, Arc<AppPolicyData>) {
    let unavailable = || (false, Arc::new(AppPolicyData::default()));
    let (default_read, custom_read) = tokio::join!(
        client.get_default_app_management_policy(),
        client.list_app_management_policies()
    );
    let (default_policy, policies) = match (default_read, custom_read) {
        (Ok(default_policy), Ok(policies)) => (default_policy, policies),
        (Err(err), _) | (_, Err(err)) => {
            tracing::info!(
                ?err,
                "audit: app-management policy pair unavailable; skipping credential-lifetime checks"
            );
            return unavailable();
        }
    };
    let mut by_target: HashMap<String, Vec<_>> = HashMap::new();
    for policy in policies {
        // A policy with no listed targets is assigned to nobody; a disabled
        // override still lands in the map, because "assigned but disabled"
        // still replaces the default in a way the audit cannot resolve —
        // `secret_cap_for` then returns no verdict for that app.
        for target in &policy.applies_to {
            if !target.id.is_empty() {
                by_target
                    .entry(target.id.clone())
                    .or_default()
                    .push(policy.clone());
            }
        }
    }
    (
        true,
        Arc::new(AppPolicyData {
            default: default_policy,
            by_target,
        }),
    )
}

/// Rule 28: every service principal's own credentials. A failure is always a
/// gap, a refusal included: the sign-in scope covers this read, so there is no
/// consent or license that could make it merely unavailable. A truncated read
/// is the same gap and keeps the rows it found, and so is a row Graph sent
/// without one of its two collections, unless it is an AI agent principal,
/// which has none (`SpCredentialRow::is_complete`): unread is not "none". Only
/// the code is logged; the rows carry no key material to begin with.
pub(crate) async fn prefetch_sp_credentials(
    client: &GraphClient,
) -> (Vec<SpCredentialRow>, Option<AuditCoverageGap>) {
    const GAP: AuditCoverageGap = AuditCoverageGap::ServicePrincipalCredentials;
    match client.list_service_principal_credentials().await {
        Ok((rows, truncated)) => {
            let incomplete = rows.iter().filter(|r| !r.is_complete()).count();
            if incomplete > 0 {
                tracing::warn!(
                    incomplete,
                    "service principals came back without their credentials; those are not judged"
                );
            }
            let gap = (truncated || incomplete > 0).then_some(GAP);
            (rows, gap)
        }
        Err(err) => {
            tracing::warn!(
                code = err.ui_code(),
                "service principal credentials unreadable; none are judged this run"
            );
            (Vec::new(), Some(GAP))
        }
    }
}

/// Rules 26, 27 and 29: each principal's direct, active directory roles, keyed by
/// service principal object id. Tenant and admin-unit scope only: a role scoped
/// to one object (an app, say) neither covers nor limits a directory write, and
/// reaches only that object.
/// Units are named from `unit_names`, else by id.
pub(crate) fn held_directory_roles(
    assignments: &[azapptoolkit_core::models::DirectoryRoleAssignment],
    unit_names: &HashMap<String, String>,
) -> HashMap<String, Vec<azapptoolkit_core::audit::HeldDirectoryRole>> {
    let mut out: HashMap<String, Vec<azapptoolkit_core::audit::HeldDirectoryRole>> = HashMap::new();
    for a in assignments {
        let admin_unit = match a.admin_unit_id() {
            Some(id) => Some((
                id.to_string(),
                unit_names
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| id.to_string()),
            )),
            None if a.is_tenant_scope() => None,
            None => continue,
        };
        out.entry(a.principal_id.to_ascii_lowercase())
            .or_default()
            .push(azapptoolkit_core::audit::HeldDirectoryRole {
                role_template_id: a.role_template_id().to_string(),
                admin_unit,
            });
    }
    out
}

/// The roles prefetch: each principal's held roles (`None` = unknown, never
/// "no roles"), and the run's coverage gap.
pub(crate) type DirectoryRolesPrefetch = (
    Option<Arc<HashMap<String, Vec<azapptoolkit_core::audit::HeldDirectoryRole>>>>,
    Option<AuditCoverageGap>,
);

/// Whether the roles read was refused rather than failed: unknown roles with no
/// gap to say so, which the run must then say itself.
pub(crate) fn directory_roles_refused<T>(roles: Option<&T>, gap: Option<AuditCoverageGap>) -> bool {
    roles.is_none() && gap.is_none()
}

/// One tenant-wide read of the direct directory role assignments, plus the
/// admin units' names (sign-in `Directory.Read.All` token). Unreadable →
/// unknown, never "no roles": no limit is inferred, and no principal is called
/// clear of admin roles. A refusal (403, no role) is unavailable, no gap (the
/// runner sets `AuditRunResult::directory_roles_unavailable`, which every
/// surface says); a transient failure is [`AuditCoverageGap::DirectoryRoles`].
/// An unreadable unit list only loses the names.
pub(crate) async fn prefetch_directory_roles(client: &GraphClient) -> DirectoryRolesPrefetch {
    let assignments = match client.list_directory_role_assignments().await {
        Ok(a) => a,
        Err(err) => {
            let transient = err.is_retryable();
            tracing::info!(
                code = err.ui_code(),
                transient,
                "directory role assignments unreadable; admin roles unknown this run"
            );
            return (None, transient.then_some(AuditCoverageGap::DirectoryRoles));
        }
    };
    let unit_names: HashMap<String, String> =
        if assignments.iter().any(|a| a.admin_unit_id().is_some()) {
            client
                .list_admin_units()
                .await
                .map(|units| {
                    units
                        .into_iter()
                        .filter_map(|u| u.display_name.map(|n| (u.id, n)))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
    (
        Some(Arc::new(held_directory_roles(&assignments, &unit_names))),
        None,
    )
}
