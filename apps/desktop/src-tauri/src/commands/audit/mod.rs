//! Security audit: the run fan-out, its cache, and its exporter.
//!
//! Split by concern: `run` (the capped fan-out + Cancel), `cache` (the run
//! entry, its cacheability guard and the read-only serve commands), `export`
//! (the save-file dialog + JSON/HTML/CSV renderers), `prefetch` (tenant-wide
//! reads resolved before the fan-out), `score` (per-object scoring). The
//! failure classification, the shared `ScoreCtx` and the `ResourceResolver`
//! are used by several of those files, so they live here.

mod cache;
mod export;
mod prefetch;
mod run;
mod score;

// Glob re-exports keep every item reachable at `crate::commands::audit::*`
// (the pre-split path) — crucially including the hidden `__cmd__<name>` items
// that `#[tauri::command]` generates, which `generate_handler!` resolves at
// `commands::audit::<fn>` alongside the function itself.
pub use cache::*;
pub use export::*;
pub use run::*;

// `prefetch` and `score` expose no `pub` items (internal helpers), so they
// are not re-exported — callers in this subtree import them by path.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use azapptoolkit_core::audit::{
    CredentialActivity, MailPermissionScope, ResourcePermission, enforced_secret_max_days,
};
use azapptoolkit_core::cache::Cache;
use azapptoolkit_core::models::{
    AppManagementPolicy, ConditionalAccessPolicy, RiskyServicePrincipal, ServicePrincipal,
    TenantAppManagementPolicy,
};
use azapptoolkit_exchange::ExchangeClient;
use azapptoolkit_graph::GraphClient;
use jiff::Timestamp;
use tokio::sync::Mutex;

use crate::dto::UiError;

// ---------------- Shared plumbing ----------------

/// What the audit's per-app collector should do with one failed scoring task.
///
/// Extracted from the `dispatch_capped` collector so the rule "a dead session
/// stops the run" is unit-testable — the collector itself closes over `State`,
/// a Graph client and a tenant, and so is only reachable from a live session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditFailure {
    /// The user cancelled; the run already accounts for this separately.
    Cancelled,
    /// The session is dead — every remaining app would fail identically, so the
    /// run must stop and must not cache what it managed to score.
    SessionDead,
    /// This one app failed. Warn, keep the rest of the run.
    Transient,
}

pub(crate) fn classify_audit_failure(err: &UiError) -> AuditFailure {
    if err.code == "cancelled" {
        AuditFailure::Cancelled
    } else if err.is_reauth_fatal() {
        AuditFailure::SessionDead
    } else {
        AuditFailure::Transient
    }
}

/// Shared, read-only scoring inputs, resolved tenant-wide before the fan-out and
/// cloned once (as an `Arc`) into every phase-1 scoring task — replacing the
/// ~dozen individual clones the dispatch closure used to make. Only the per-app
/// [`Application`] and its `last_sign_in` vary per task.
pub(crate) struct ScoreCtx {
    pub(crate) client: Arc<GraphClient>,
    pub(crate) cache: Arc<Cache>,
    pub(crate) tenant_id: String,
    pub(crate) resolver: Arc<ResourceResolver>,
    /// The SP index this run read at its start, by `appId`. `score_one`
    /// answers from it before the lean read-through.
    pub(crate) run_sps: RunSps,
    /// Best-effort Exchange client for mailbox-scope resolution; `None` degrades
    /// every mail permission to full org-wide weight.
    pub(crate) exo: Option<Arc<ExchangeClient>>,
    pub(crate) admin_consent_clients: Arc<HashSet<String>>,
    /// `spObjectId -> AllPrincipals delegated scope values`, the same map the
    /// SP-only phase scores from. Phase 1 copies an app's entry into
    /// `AppPermissions::admin_consented_scopes` so Rule 13 reports a broad
    /// delegated scope only when an admin consented to it for every user.
    /// `None` = the tenant-wide grants read failed: consent is unknown, and
    /// Rule 13 falls back to the declared scopes rather than hiding them.
    pub(crate) admin_consented_scopes_by_client: Option<Arc<HashMap<String, Vec<String>>>>,
    pub(crate) orgwide_mail_by_sp: Arc<HashMap<String, HashSet<String>>>,
    /// `spObjectId -> every app role granted to it`, each with its resource
    /// (Microsoft Graph + Office 365 Exchange Online + SharePoint Online), from
    /// the run's tenant-wide matrices (`score::combine_granted_roles`). The
    /// SP-only phase scores from it; `score_one` merges an app's undeclared
    /// grants out of it so an app is scored on what it holds.
    pub(crate) granted_roles_by_sp: Arc<HashMap<String, Vec<ResourcePermission>>>,
    /// `appId -> Scoped { LegacyApplicationAccessPolicy }` for every app a
    /// `RestrictAccess` Application Access Policy confines, from the run's one
    /// tenant-wide policy read. Empty when Exchange is unavailable — every mail
    /// permission then scores at its full org-wide weight, exactly as before.
    pub(crate) legacy_policies: Arc<HashMap<String, MailPermissionScope>>,
    /// Exchange circuit breaker — flipped once an auth failure recurs, skipping
    /// the doomed cmdlet probes for the rest of the run.
    pub(crate) exo_tripped: Arc<AtomicBool>,
    /// Set when an app declaring a scopable mail permission was scored without
    /// a mailbox-scope answer (no Exchange client, an open breaker, or a failed
    /// probe) — it then scored at org-wide weight. Feeds
    /// `AuditRunResult::mailbox_scoping_resolved`.
    pub(crate) mail_scoping_unresolved: AtomicBool,
    pub(crate) sign_in_available: bool,
    pub(crate) sign_in_map: Arc<HashMap<String, Option<Timestamp>>>,
    /// Whether the Identity Protection risky-service-principal report was
    /// readable for this run (consented scope + Workload Identities premium).
    /// `false` skips Rule 22 entirely — the run either says "report not
    /// available here" (unlicensed/un-consented, no gap) or carries the
    /// `RiskyServicePrincipals` coverage gap (failed read); it never silently
    /// pretends the check ran.
    pub(crate) risky_available: bool,
    /// The principals flagged `confirmedCompromised`/`atRisk`, joined onto
    /// audit rows through [`ScoreCtx::risk_for`].
    pub(crate) risky: Arc<RiskyPrincipals>,
    /// Whether the beta `appCredentialSignInActivities` report was readable
    /// for this run (`AuditLog.Read.All` + the **global** cloud only). `false`
    /// skips the unused-credential advisory entirely — and even when `true`,
    /// a credential without a report row stays `Unknown`, never flagged.
    pub(crate) credential_usage_available: bool,
    /// `"appId|keyId" -> the credential's tracked activity`, with per-origin
    /// duplicate rows already folded to the newest date. Joined per credential
    /// in `score_one`'s post-pass via [`ScoreCtx::credential_activity_for`].
    pub(crate) credential_activity_map: Arc<HashMap<String, CredentialActivity>>,
    /// Whether the tenant's app-management policies were readable this run
    /// (`Policy.Read.All`; two tiny v1.0 reads, one tenant-wide pair). `false`
    /// skips credential-lifetime comparisons entirely — a policy that could not
    /// be read is unknown, never "no cap".
    pub(crate) app_policy_available: bool,
    /// The tenant default policy plus every per-target override, from the run's
    /// one tenant-wide policy pair read. Empty when unavailable.
    pub(crate) app_policy: Arc<AppPolicyData>,
    /// Whether the tenant's Conditional Access policies were readable this
    /// run. `false` leaves every Rule 24 network lock `Unknown` — never "no
    /// lock" — whether unavailable (no gap) or a failed read (the
    /// `ConditionalAccess` gap).
    pub(crate) ca_available: bool,
    /// Every Conditional Access policy, from the run's one tenant-wide read.
    /// Empty when unavailable.
    pub(crate) ca_policies: Arc<Vec<ConditionalAccessPolicy>>,
    /// Each principal's direct, active directory roles by SP object id
    /// (Rules 26, 27 and 29), from the run's one tenant-wide read. `None` =
    /// unreadable: no admin-unit limit is inferred, and the org-wide finding
    /// still shows.
    pub(crate) directory_roles:
        Option<Arc<HashMap<String, Vec<azapptoolkit_core::audit::HeldDirectoryRole>>>>,
    /// Active credentials added directly to each service principal, by object
    /// id (Rule 28). Holders only; a failed read leaves it empty and the run
    /// degraded.
    pub(crate) direct_sp_credentials:
        Arc<HashMap<String, Vec<azapptoolkit_core::audit::DirectSpCredential>>>,
}

/// The service principals the run's tenant-wide SP index read
/// (`prefetch_sp_index`) returned, by `appId`.
///
/// The index projection carries the `id` and `accountEnabled` `score_one`
/// reads, so it answers every app with an SP in the index at no Graph cost.
/// It stays in the run: nothing from it is written to the shared
/// `ServicePrincipal` cache. The run used to seed the `|lean` read-through
/// keys from it with a plain `put`, after the slowest of the run's tenant-wide
/// reads had landed, which undid any SP sweep in between (an `accountEnabled`
/// change, an SP or app delete, a restore) for the 60-minute TTL: the next run
/// and the Conditional Access tab then read the old principal. An app with no
/// row here (no SP, an SP past the index cap, or an unreadable index) takes the
/// lean read-through instead.
#[derive(Default)]
pub(crate) struct RunSps {
    index: Arc<Vec<ServicePrincipal>>,
    by_app_id: HashMap<String, usize>,
}

impl RunSps {
    pub(crate) fn new(index: Arc<Vec<ServicePrincipal>>) -> Self {
        // A principal without an `appId` (Graph omits it for some kinds) is
        // no app registration's: every registration has one.
        let by_app_id = index
            .iter()
            .enumerate()
            .filter(|(_, sp)| !sp.app_id.is_empty())
            .map(|(at, sp)| (sp.app_id.clone(), at))
            .collect();
        Self { index, by_app_id }
    }

    /// The run's service principal for `app_id`, if the index has one.
    pub(crate) fn get(&self, app_id: &str) -> Option<&ServicePrincipal> {
        self.by_app_id.get(app_id).map(|&at| &self.index[at])
    }
}

/// The principals the risky-service-principal report flags, matched to a
/// principal by the row's `id` (its object id) OR its `appId`, ignoring case.
///
/// Two keys because Microsoft never says the row's `id` is the directory object
/// id, and because an app registration's `appId` is known even when the SP
/// index failed or stopped at its cap.
#[derive(Debug, Default)]
pub(crate) struct RiskyPrincipals {
    /// Worst first, so of the rows that reach one principal the lowest index is
    /// the one to report.
    rows: Vec<RiskyPrincipal>,
    by_id: HashMap<String, usize>,
    by_app_id: HashMap<String, usize>,
    /// Rows whose `riskState` this version doesn't know. Not flagged, and not
    /// proof of safety: they count as unmatched.
    pub(crate) unknown_state: usize,
}

/// One flagged row. Ids are lower-cased, empty when the report omits them.
#[derive(Debug)]
struct RiskyPrincipal {
    id: String,
    app_id: String,
    state: String,
    level: String,
}

impl RiskyPrincipal {
    /// A confirmed compromise outranks "at risk"; within a state the higher
    /// level wins, and a level Microsoft hides or omits ranks last.
    fn severity(&self) -> (bool, u8) {
        let level = match self.level.as_str() {
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        (self.state == "confirmedCompromised", level)
    }
}

impl RiskyPrincipals {
    /// Keeps the two risky states. `none`, `confirmedSafe`, `remediated` and
    /// `dismissed` are not findings; any other state is only counted.
    pub(crate) fn new(report: Vec<RiskyServicePrincipal>) -> Self {
        let key = |id: Option<String>| id.unwrap_or_default().to_ascii_lowercase();
        let mut unknown_state = 0;
        let mut rows: Vec<RiskyPrincipal> = report
            .into_iter()
            .filter_map(|r| {
                let state = r.risk_state.unwrap_or_default();
                match state.as_str() {
                    "confirmedCompromised" | "atRisk" => Some(RiskyPrincipal {
                        id: key(r.id),
                        app_id: key(r.app_id),
                        state,
                        level: r.risk_level.unwrap_or_else(|| "unknown".to_string()),
                    }),
                    "none" | "confirmedSafe" | "remediated" | "dismissed" => None,
                    _ => {
                        unknown_state += 1;
                        None
                    }
                }
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.severity()));
        // An empty id is no key: it would match a principal without an `appId`.
        let index = |id_of: fn(&RiskyPrincipal) -> &str| {
            let mut by: HashMap<String, usize> = HashMap::new();
            for (at, r) in rows.iter().enumerate() {
                if !id_of(r).is_empty() {
                    by.entry(id_of(r).to_string()).or_insert(at);
                }
            }
            by
        };
        let (by_id, by_app_id) = (index(|r| &r.id), index(|r| &r.app_id));
        Self {
            rows,
            by_id,
            by_app_id,
            unknown_state,
        }
    }

    /// `(riskState, riskLevel)` of the worst row for this principal.
    /// `sp_object_id` is `None` for an app whose service principal the run has
    /// not got; its `appId` still matches.
    pub(crate) fn flag_for(
        &self,
        sp_object_id: Option<&str>,
        app_id: &str,
    ) -> Option<(&str, &str)> {
        if self.rows.is_empty() {
            return None;
        }
        let by_id = sp_object_id.and_then(|id| self.by_id.get(&id.to_ascii_lowercase()));
        let by_app_id = self.by_app_id.get(&app_id.to_ascii_lowercase());
        let row = &self.rows[*by_id.into_iter().chain(by_app_id).min()?];
        Some((&row.state, &row.level))
    }

    /// How many reported principals no audit row can show: the flagged ones
    /// that match none of the run's service principals or app registrations,
    /// and those in a state this version doesn't know.
    pub(crate) fn unmatched<'a>(
        &self,
        sps: &'a [ServicePrincipal],
        app_ids: impl Iterator<Item = &'a str>,
    ) -> usize {
        if self.rows.is_empty() {
            return self.unknown_state;
        }
        let ids: HashSet<String> = sps.iter().map(|sp| sp.id.to_ascii_lowercase()).collect();
        let app_ids: HashSet<String> = sps
            .iter()
            .map(|sp| sp.app_id.as_str())
            .chain(app_ids)
            .filter(|id| !id.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        let no_row = self
            .rows
            .iter()
            .filter(|r| !ids.contains(&r.id) && !app_ids.contains(&r.app_id))
            .count();
        no_row + self.unknown_state
    }
}

/// The run's app-management policy state. Overrides are indexed by the
/// `appliesTo` object id — application OR service principal, since a policy
/// can be assigned to either and credential mirrors ride both.
#[derive(Default)]
pub(crate) struct AppPolicyData {
    pub(crate) default: Option<TenantAppManagementPolicy>,
    pub(crate) by_target: HashMap<String, Vec<AppManagementPolicy>>,
}

impl ScoreCtx {
    /// The principal's recorded last sign-in for the unused-app advisory. Outer
    /// `None` = report unavailable (skip). Otherwise the recorded time; absent
    /// from the report ⇒ `Some(None)` = no sign-in observed.
    pub(crate) fn last_sign_in_for(&self, app_id: &str) -> Option<Option<Timestamp>> {
        if self.sign_in_available {
            Some(self.sign_in_map.get(app_id).copied().flatten())
        } else {
            None
        }
    }

    /// The Identity Protection risk flag for one principal
    /// ([`RiskyPrincipals::flag_for`]). `None` when the report was unavailable
    /// (Rule 22 must not fire on an unchecked assumption) or the principal is
    /// absent/unflagged.
    pub(crate) fn risk_for(
        &self,
        sp_object_id: Option<&str>,
        app_id: &str,
    ) -> Option<(&str, &str)> {
        if !self.risky_available {
            return None;
        }
        self.risky.flag_for(sp_object_id, app_id)
    }

    /// The active credentials added directly to this service principal
    /// (Rule 28); none when it has none.
    pub(crate) fn direct_credentials_for(
        &self,
        sp_object_id: &str,
    ) -> &[azapptoolkit_core::audit::DirectSpCredential] {
        self.direct_sp_credentials
            .get(sp_object_id)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// Per-credential last-used activity for one of an app's credentials.
    /// Report unavailable, or no row for this credential ⇒ [`CredentialActivity::Unknown`]
    /// — absence is never evidence of non-use (the report is preview data whose
    /// coverage of never-used credentials is not contractual).
    pub(crate) fn credential_activity_for(&self, app_id: &str, key_id: &str) -> CredentialActivity {
        if !self.credential_usage_available {
            return CredentialActivity::Unknown;
        }
        self.credential_activity_map
            .get(&format!("{app_id}|{key_id}"))
            .copied()
            .unwrap_or(CredentialActivity::Unknown)
    }

    /// The policy-enforced secret-lifetime cap (days) for one application, or
    /// `None` when none is knowable — policy unreadable, no cap enforced, the
    /// app predates a date-gated restriction, or its coverage is unknown.
    /// Call sites must treat `None` as "no verdict", never as compliant
    /// (`enforced_secret_max_days` carries the rule; the never-flag-on-unknown
    /// contract is the credential-activity precedent).
    ///
    /// An assigned per-app override REPLACES the tenant default, so when one
    /// exists the default is not consulted. More than one override on a single
    /// principal is not a shape Graph documents ("only one policy is typically
    /// assigned") — the combination is unknowable, so it reads as no verdict.
    pub(crate) fn secret_cap_for(
        &self,
        app_object_id: &str,
        sp_object_id: Option<&str>,
        created: Option<Timestamp>,
    ) -> Option<i64> {
        if !self.app_policy_available {
            return None;
        }
        let mut assigned: Vec<&AppManagementPolicy> = Vec::new();
        for id in [Some(app_object_id), sp_object_id].into_iter().flatten() {
            if let Some(policies) = self.app_policy.by_target.get(id) {
                assigned.extend(policies.iter());
            }
        }
        match assigned.len() {
            0 => enforced_secret_max_days(None, self.app_policy.default.as_ref(), created),
            1 => enforced_secret_max_days(
                Some(assigned[0]),
                self.app_policy.default.as_ref(),
                created,
            ),
            _ => None,
        }
    }
}

pub(crate) struct ResourceResolver {
    pub(crate) client: Arc<GraphClient>,
    /// Per-run memo. The value is a `OnceCell` rather than the index itself so
    /// N scoring tasks that all want the same resource share ONE round trip: on
    /// a cold cache every task raced to `resolve_resource_sp` for the same
    /// ~1500-permission Microsoft Graph index, because the map was only
    /// consulted before the fetch and written after it.
    pub(crate) cache: Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Arc<ResourceIndex>>>>>,
    /// Set when a resource's permission index could not be resolved.
    ///
    /// A failed resolve yields an EMPTY index, and `resolve_permissions` skips
    /// every permission it cannot map — so the affected apps score as though
    /// they declared nothing at all. Without this flag the run finished with
    /// `degraded` empty and was cached as an authoritative clean scan, which is
    /// the one thing AGENTS.md says a degraded run must never be. The empty
    /// index is still memoized (a persistently unresolvable resource must not
    /// cost one failed round trip per app); the flag is what stops the result
    /// being mistaken for a complete one.
    unresolved: AtomicBool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ResourceIndex {
    /// id → value for both roles and scopes, since ids are globally unique.
    pub(crate) by_id: HashMap<String, String>,
}

impl ResourceResolver {
    pub(crate) fn new(client: Arc<GraphClient>) -> Self {
        Self {
            client,
            cache: Mutex::new(HashMap::new()),
            unresolved: AtomicBool::new(false),
        }
    }

    /// True when at least one resource's permission index could not be
    /// resolved, so some declared permissions were skipped and the apps holding
    /// them scored below the truth.
    pub(crate) fn had_unresolved(&self) -> bool {
        self.unresolved.load(Ordering::Relaxed)
    }

    /// Returns a SHARED handle, not a copy. The Microsoft Graph resource index
    /// is ~1500 `(String, String)` pairs, and this is called once per distinct
    /// resource per app: handing out clones meant a 10 000-app run allocated
    /// tens of millions of strings for a read-only lookup table, inside the
    /// spawned scoring tasks (so it saturated every worker, not one).
    pub(crate) async fn index(&self, resource_app_id: &str) -> Arc<ResourceIndex> {
        // Take (or create) this resource's cell under the lock, then release it
        // before awaiting: holding it across the fetch would serialize resources
        // that are independent, and not holding a per-key cell at all let every
        // concurrent task issue the same request.
        let cell = {
            let mut cache = self.cache.lock().await;
            Arc::clone(
                cache
                    .entry(resource_app_id.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new())),
            )
        };

        // Permission definitions are resolved live from Graph (cached under
        // `CacheKind::Permissions`, and again per-run in `self.cache`); the
        // bundled catalog is only a resource directory and carries no
        // per-permission data.
        Arc::clone(
            cell.get_or_init(|| async {
                let mut index = ResourceIndex::default();
                match self.client.resolve_resource_sp(resource_app_id).await {
                    Ok(Some(sp)) => {
                        for r in &sp.app_roles {
                            index.by_id.insert(r.id.clone(), r.value.clone());
                        }
                        for s in &sp.oauth2_permission_scopes {
                            index.by_id.insert(s.id.clone(), s.value.clone());
                        }
                    }
                    // BOTH arms are a coverage gap, not an empty resource. An
                    // `Err` is a failed read; `Ok(None)` is a resource whose
                    // service principal does not exist in this tenant, and in
                    // either case every permission declared against it is
                    // dropped by `resolve_permissions` and the app scores as
                    // though it held nothing. Recorded rather than swallowed:
                    // the run must not be cached or shown as an all-clear.
                    other => {
                        if let Err(err) = &other {
                            tracing::warn!(
                                ?err,
                                resource_app_id,
                                "audit could not resolve a resource's permission index"
                            );
                        } else {
                            tracing::warn!(
                                resource_app_id,
                                "audit found no service principal for a declared resource"
                            );
                        }
                        self.unresolved.store(true, Ordering::Relaxed);
                    }
                }
                Arc::new(index)
            })
            .await,
        )
    }
}

#[cfg(test)]
mod tests;
