//! Grant expiries (B3): set one on a grant, and revoke the grants whose
//! expiry has passed.
//!
//! An expiry is a tag on the holding service principal
//! (`audit::grant_expiry`). Every SP tag write — these and the HideApp toggle —
//! runs under one per-SP gate ([`sp_tags_gate_key`]) and re-reads the live set
//! first, so concurrent writers can't drop each other's tags.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::Date;
use tauri::State;

use azapptoolkit_core::audit::{
    AuditPrincipalKind, GrantExpiry, expiries_in, expiry_has_passed, with_expiry,
};
use azapptoolkit_core::guid::is_guid;
use azapptoolkit_core::models::{AppRoleAssignment, RequiredResourceAccess};
use azapptoolkit_core::scoping::{MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID};
use azapptoolkit_exchange::ExchangeClient;
use azapptoolkit_exchange::targets::ScopableMailPermission;
use azapptoolkit_graph::{GraphClient, GraphError};

use crate::commands::applications::{invalidate_app_detail_state, record_sp_tags};
use crate::commands::exchange::{exchange_client, resolve_mail_scopes};
use crate::commands::permissions::{RoleSwap, remove_declared_access, update_declared_access};
use crate::commands::session::prove_tenant_session;
use crate::dto::UiError;
use crate::dto::permissions::{GrantRef, RevokeExpiredResult};
use crate::state::AppState;

/// The per-SP gate every service-principal tag writer takes.
pub(crate) fn sp_tags_gate_key(tenant_id: &str, sp_object_id: &str) -> String {
    format!("{tenant_id}|sp_tags|{sp_object_id}")
}

fn invalid_id() -> UiError {
    UiError::validation(
        "invalid_id",
        "The permission or resource id isn't a valid id.",
    )
}

/// Validates a set-expiry date: `YYYY-MM-DD` that hasn't passed (today is
/// allowed — it expires at the end of the day, UTC). `None` clears.
pub(crate) fn parse_expiry_date(
    expires_on: Option<&str>,
    now: Timestamp,
) -> Result<Option<Date>, UiError> {
    let Some(raw) = expires_on else {
        return Ok(None);
    };
    let date: Date = raw
        .trim()
        .parse()
        .map_err(|_| UiError::validation("invalid_date", "Use a date like 2026-12-31."))?;
    if expiry_has_passed(date, now) {
        return Err(UiError::validation(
            "invalid_date",
            "That date has already passed.",
        ));
    }
    Ok(Some(date))
}

/// What the Fix does with each passed expiry.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct RevocationPlan {
    /// `(assignment id, expiry)`: held, and granted before its date passed.
    pub revoke: Vec<(String, GrantExpiry)>,
    /// Nothing held for it: revoked by hand, or no assignment carries its
    /// role on any resource.
    pub gone: Vec<GrantExpiry>,
    /// The resource didn't resolve, but some assignment still carries the
    /// role: never called gone (that would clear the tag of a held grant).
    pub unresolved: Vec<GrantExpiry>,
    /// Held, but every holding assignment was created after the date had
    /// passed: a later grant, not the one the date was set for.
    pub regranted: Vec<GrantExpiry>,
}

/// Which assignments to revoke for the passed `expiries`: those on the
/// expiry's resource (by its service-principal id) with its role, created
/// before the date passed.
pub(crate) fn plan_revocations(
    expiries: &[GrantExpiry],
    assignments: &[AppRoleAssignment],
    resource_sp_ids: &HashMap<String, String>,
) -> RevocationPlan {
    let mut plan = RevocationPlan::default();
    for e in expiries {
        let holds_role =
            |a: &&AppRoleAssignment| a.app_role_id.eq_ignore_ascii_case(&e.app_role_id);
        let Some(res) = resource_sp_ids.get(&e.resource_app_id) else {
            // Fail closed: a role id still held may be this grant on a
            // resource a cached "not found" hides.
            if assignments.iter().any(|a| holds_role(&a)) {
                plan.unresolved.push(e.clone());
            } else {
                plan.gone.push(e.clone());
            }
            continue;
        };
        let held: Vec<&AppRoleAssignment> = assignments
            .iter()
            .filter(|a| a.resource_id.eq_ignore_ascii_case(res) && holds_role(a))
            .collect();
        // An assignment with no creation time is treated as the dated one:
        // revoking is what the operator asked for.
        let dated: Vec<&AppRoleAssignment> = held
            .iter()
            .copied()
            .filter(|a| {
                a.created_date_time
                    .is_none_or(|c| !expiry_has_passed(e.expires_on, c))
            })
            .collect();
        if held.is_empty() {
            plan.gone.push(e.clone());
        } else if dated.is_empty() {
            plan.regranted.push(e.clone());
        } else {
            plan.revoke
                .extend(dated.into_iter().map(|a| (a.id.clone(), e.clone())));
        }
    }
    plan
}

/// Most grants one expiry write may name: a wizard cart, never a tenant.
const MAX_GRANTS_PER_WRITE: usize = 50;

fn invalid_sp_id() -> UiError {
    UiError::validation("invalid_id", "The service principal id isn't a valid id.")
}

/// Shape-checks the grants a write names: GUID pairs, at least one, a bounded
/// number.
pub(crate) fn check_grants(grants: &[GrantRef]) -> Result<(), UiError> {
    if grants.is_empty() || grants.len() > MAX_GRANTS_PER_WRITE {
        return Err(UiError::validation(
            "invalid_grants",
            format!("Name between 1 and {MAX_GRANTS_PER_WRITE} grants."),
        ));
    }
    if grants
        .iter()
        .any(|g| !is_guid(&g.resource_app_id) || !is_guid(&g.app_role_id))
    {
        return Err(invalid_id());
    }
    Ok(())
}

/// Writes `date` on every grant in `grants` held by `sp_object_id` (`None`
/// clears), re-reading the live tags under the per-SP gate.
pub(crate) async fn write_expiries(
    state: &AppState,
    tenant_id: &str,
    sp_object_id: &str,
    grants: &[GrantRef],
    date: Option<Date>,
) -> Result<(), UiError> {
    let client = state.graph_for(tenant_id);
    let gate = state.single_flight(&sp_tags_gate_key(tenant_id, sp_object_id));
    let _held = gate.lock().await;
    // One read-modify-write for every grant: back-to-back writes would each
    // re-read a directory that may not show the previous write yet.
    let tags = client.get_service_principal_tags(sp_object_id).await?;
    let mut next = tags.clone();
    for g in grants {
        next =
            with_expiry(&next, &g.resource_app_id, &g.app_role_id, date).ok_or_else(invalid_id)?;
    }
    if next != tags {
        client
            .set_service_principal_tags(sp_object_id, &next)
            .await?;
        record_sp_tags(&state.cache, tenant_id, sp_object_id, &next);
        // The audit run reads expiries (Rule 25).
        invalidate_app_detail_state(&state.cache, tenant_id);
    }
    Ok(())
}

/// Best-effort, after a revoke landed: drops the expiry tags on
/// `sp_object_id` whose app role it no longer holds, so a later grant of the
/// same permission doesn't inherit a date set for the revoked one.
///
/// One stays: an expiry past its date whose permission the app registration
/// still declares. It is what has the audit list the permission and the Fix
/// take it out of the manifest; without it "Grant admin consent" would bring
/// the grant back with no date.
pub(crate) async fn prune_unheld_expiries(state: &AppState, tenant_id: &str, sp_object_id: &str) {
    prune_unheld_expiries_at(state, tenant_id, sp_object_id, Timestamp::now()).await;
}

/// The permissions the app registration behind `sp_object_id` declares; none
/// when it has no registration here (a vendor app, a managed identity).
async fn declared_by_sp(
    client: &GraphClient,
    sp_object_id: &str,
) -> Result<Vec<RequiredResourceAccess>, GraphError> {
    let Some(sp) = client
        .get_service_principal_by_object_id(sp_object_id)
        .await?
    else {
        return Ok(Vec::new());
    };
    let Some(app) = client.find_application_by_app_id(&sp.app_id).await? else {
        return Ok(Vec::new());
    };
    // Read again by id: only that read asks Graph for the manifest by name.
    Ok(client
        .get_application(&app.id)
        .await?
        .required_resource_access)
}

/// [`prune_unheld_expiries`]'s core, at `now`.
async fn prune_unheld_expiries_at(
    state: &AppState,
    tenant_id: &str,
    sp_object_id: &str,
    now: Timestamp,
) {
    let client = state.graph_for(tenant_id);
    let gate = state.single_flight(&sp_tags_gate_key(tenant_id, sp_object_id));
    let _held = gate.lock().await;
    let tags = match client.get_service_principal_tags(sp_object_id).await {
        Ok(tags) => tags,
        Err(err) => {
            tracing::warn!(code = err.ui_code(), "expiry prune: tags unreadable");
            return;
        }
    };
    let expiries = expiries_in(&tags);
    if expiries.is_empty() {
        return;
    }
    let held: HashSet<String> = match client.list_app_role_assignments(sp_object_id).await {
        Ok(held) => held
            .iter()
            .map(|a| a.app_role_id.to_ascii_lowercase())
            .collect(),
        Err(err) => {
            tracing::warn!(code = err.ui_code(), "expiry prune: grants unreadable");
            return;
        }
    };
    // Role ids are GUIDs, so matching on the role alone is exact in practice
    // (assignments name the resource by its SP object id, tags by its appId).
    let mut unheld: Vec<GrantExpiry> = expiries;
    unheld.retain(|e| !held.contains(&e.app_role_id));
    let passed = |e: &GrantExpiry| expiry_has_passed(e.expires_on, now);
    if unheld.iter().any(passed) {
        match declared_by_sp(&client, sp_object_id).await {
            Ok(declared) => unheld.retain(|e| !(passed(e) && declares(&declared, e))),
            Err(err) => {
                // Not known to be undeclared, so every passed one stays.
                tracing::warn!(code = err.ui_code(), "expiry prune: app unreadable");
                unheld.retain(|e| !passed(e));
            }
        }
    }
    let mut next = tags.clone();
    for e in &unheld {
        if let Some(n) = with_expiry(&next, &e.resource_app_id, &e.app_role_id, None) {
            next = n;
        }
    }
    if next != tags {
        match client.set_service_principal_tags(sp_object_id, &next).await {
            Ok(()) => {
                record_sp_tags(&state.cache, tenant_id, sp_object_id, &next);
                invalidate_app_detail_state(&state.cache, tenant_id);
            }
            Err(err) => tracing::warn!(code = err.ui_code(), "expiry prune: write failed"),
        }
    }
}

/// Best-effort, after a scoping took the grants in `ended` away: clears their
/// expiry tags whatever the date says, and returns the expiries that were
/// really set, read live, so the result can name each date. A failed write is
/// logged and leaves the tags: the scoping has landed either way.
///
/// Not [`prune_unheld_expiries`]: that keeps an expiry past its date while the
/// permission is still declared, and a scoping leaves it declared on purpose.
/// Every tag but these is left as it is.
pub(crate) async fn end_expiries(
    state: &AppState,
    tenant_id: &str,
    sp_object_id: &str,
    ended: &[GrantRef],
) -> Vec<GrantExpiry> {
    if ended.is_empty() {
        return Vec::new();
    }
    let client = state.graph_for(tenant_id);
    let gate = state.single_flight(&sp_tags_gate_key(tenant_id, sp_object_id));
    let _held = gate.lock().await;
    let tags = match client.get_service_principal_tags(sp_object_id).await {
        Ok(tags) => tags,
        Err(err) => {
            tracing::warn!(code = err.ui_code(), "expiry end: tags unreadable");
            return Vec::new();
        }
    };
    let set: Vec<GrantExpiry> = expiries_in(&tags)
        .into_iter()
        .filter(|e| {
            ended
                .iter()
                .any(|g| e.is_for(&g.resource_app_id, &g.app_role_id))
        })
        .collect();
    let mut next = tags.clone();
    for e in &set {
        if let Some(n) = with_expiry(&next, &e.resource_app_id, &e.app_role_id, None) {
            next = n;
        }
    }
    if next != tags {
        match client.set_service_principal_tags(sp_object_id, &next).await {
            Ok(()) => {
                record_sp_tags(&state.cache, tenant_id, sp_object_id, &next);
                invalidate_app_detail_state(&state.cache, tenant_id);
            }
            Err(err) => tracing::warn!(code = err.ui_code(), "expiry end: write failed"),
        }
    }
    set
}

/// Best-effort, after a downgrade on `resource_app_id`: the expiry set on the
/// broad grant ends with it, and dates the narrower grant only when the
/// downgrade made that grant. A narrower grant the principal already held
/// keeps its own date, or none: dating it would have the Fix revoke access
/// nobody set to expire.
pub(crate) async fn carry_expiry(
    state: &AppState,
    tenant_id: &str,
    resource_app_id: &str,
    swap: &RoleSwap,
) {
    let sp_object_id = swap.sp_object_id.as_str();
    let client = state.graph_for(tenant_id);
    let gate = state.single_flight(&sp_tags_gate_key(tenant_id, sp_object_id));
    let _held = gate.lock().await;
    let tags = match client.get_service_principal_tags(sp_object_id).await {
        Ok(tags) => tags,
        Err(err) => {
            tracing::warn!(code = err.ui_code(), "expiry carry: tags unreadable");
            return;
        }
    };
    let Some(date) = expiries_in(&tags)
        .into_iter()
        .find(|e| {
            e.resource_app_id.eq_ignore_ascii_case(resource_app_id)
                && e.app_role_id.eq_ignore_ascii_case(&swap.from_role)
        })
        .map(|e| e.expires_on)
    else {
        return;
    };
    let mut next = tags.clone();
    if swap.broad_ended
        && let Some(n) = with_expiry(&next, resource_app_id, &swap.from_role, None)
    {
        next = n;
    }
    if swap.narrow_granted
        && let Some(n) = with_expiry(&next, resource_app_id, &swap.to_role, Some(date))
    {
        next = n;
    }
    if next != tags {
        match client.set_service_principal_tags(sp_object_id, &next).await {
            Ok(()) => {
                record_sp_tags(&state.cache, tenant_id, sp_object_id, &next);
                invalidate_app_detail_state(&state.cache, tenant_id);
            }
            Err(err) => tracing::warn!(code = err.ui_code(), "expiry carry: write failed"),
        }
    }
}

/// Sets (or, with `expires_on: None`, clears) the expiry of each application
/// grant in `grants` held by `sp_object_id`, in one tag write.
#[tauri::command]
pub async fn set_grant_expiry(
    state: State<'_, AppState>,
    tenant_id: String,
    sp_object_id: String,
    grants: Vec<GrantRef>,
    expires_on: Option<String>,
) -> Result<(), UiError> {
    prove_tenant_session(&state, &tenant_id)?;
    if !is_guid(&sp_object_id) {
        return Err(invalid_sp_id());
    }
    check_grants(&grants)?;
    let date = parse_expiry_date(expires_on.as_deref(), Timestamp::now())?;
    write_expiries(&state, &tenant_id, &sp_object_id, &grants, date).await
}

/// The expiries set on `sp_object_id`'s grants, read live (the held-permission
/// panels show and prefill them).
#[tauri::command]
pub async fn get_grant_expiries(
    state: State<'_, AppState>,
    tenant_id: String,
    sp_object_id: String,
) -> Result<Vec<GrantExpiry>, UiError> {
    prove_tenant_session(&state, &tenant_id)?;
    if !is_guid(&sp_object_id) {
        return Err(invalid_sp_id());
    }
    let tags = state
        .graph_for(&tenant_id)
        .get_service_principal_tags(&sp_object_id)
        .await?;
    Ok(expiries_in(&tags))
}

/// The audit's Fix for Rule 25: revokes every still-held grant whose expiry
/// has passed (re-read live), removes the ended ones' declarations from an app
/// registration's manifest (so the portal's "Grant admin consent" can't
/// restore them without an expiry), and clears the processed expiries.
#[tauri::command]
pub async fn remediate_revoke_expired_grants(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
    principal_kind: AuditPrincipalKind,
    grants: Vec<GrantRef>,
) -> Result<RevokeExpiredResult, UiError> {
    prove_tenant_session(&state, &tenant_id)?;
    if !is_guid(&object_id) {
        return Err(invalid_id());
    }
    check_grants(&grants)?;
    revoke_expired(
        &state,
        &tenant_id,
        &object_id,
        principal_kind,
        &grants,
        Timestamp::now(),
        exchange_client(&state, &tenant_id),
    )
    .await
}

/// Whether `required` declares `e`'s permission as an application permission.
fn declares(required: &[RequiredResourceAccess], e: &GrantExpiry) -> bool {
    remove_declared_access(
        &mut required.to_vec(),
        &e.resource_app_id,
        &e.app_role_id,
        Some("Role"),
    )
}

/// The warning for mailbox permissions left declared, with their expiry,
/// because Exchange couldn't say whether it still gives them.
fn exchange_unreadable_warning(names: &str, err: &UiError) -> String {
    let left = format!("Left in the app's API permissions, with the expiry date: {names}.");
    if err.is_consent_required() {
        // The Exchange consent, which this Fix's own error toast can't offer.
        return format!(
            "{left} Checking whether Exchange still gives the app this access needs a consent: \
             grant it from the banner on the app's Permissions tab, then try again."
        );
    }
    format!(
        "{left} Couldn't check whether Exchange still gives the app this access. Try again, or \
         remove what the app no longer uses on the Permissions tab. Reason: {}",
        err.message
    )
}

/// The mailbox permissions among `permissions` that Exchange still gives
/// `app_id` through a role assignment, scoped or not. Limiting mailbox access
/// strips the org-wide grant and keeps the permission declared on purpose: the
/// Permissions tab and the audit show the app's mailbox access from that
/// declaration.
async fn held_in_exchange(
    exo: &ExchangeClient,
    app_id: &str,
    permissions: &[ScopableMailPermission],
) -> Result<HashSet<String>, UiError> {
    match resolve_mail_scopes(exo, app_id, permissions, &HashSet::new(), false).await {
        // The lean probe leaves out a permission with no role assignment.
        Ok(scopes) => Ok(scopes.into_keys().collect()),
        Err(err) if err.is_missing_object() => Ok(HashSet::new()),
        Err(err) => Err(err.into()),
    }
}

/// [`remediate_revoke_expired_grants`]'s core, at `now`: acts only on the
/// `confirmed` grants that are still tagged and still past their date.
///
/// `exo` answers one question, asked only for a mailbox permission no longer
/// granted (revoked now or gone already) and still declared: whether Exchange
/// still gives it ([`held_in_exchange`]).
pub(crate) async fn revoke_expired(
    state: &AppState,
    tenant_id: &str,
    object_id: &str,
    principal_kind: AuditPrincipalKind,
    confirmed: &[GrantRef],
    now: Timestamp,
    exo: Result<Arc<ExchangeClient>, UiError>,
) -> Result<RevokeExpiredResult, UiError> {
    let client = state.graph_for(tenant_id);
    // An app row's `object_id` is the application; an SP-only row's is the SP.
    let (sp_id, app) = match principal_kind {
        AuditPrincipalKind::Application => {
            let app = client.get_application(object_id).await?;
            let sp = client
                .get_service_principal_by_app_id(&app.app_id)
                .await?
                .ok_or_else(|| {
                    UiError::not_found("service_principal", "This app has no service principal")
                })?;
            (sp.id, Some(app))
        }
        AuditPrincipalKind::ServicePrincipal | AuditPrincipalKind::ManagedIdentity => {
            (object_id.to_string(), None)
        }
    };
    let gate = state.single_flight(&sp_tags_gate_key(tenant_id, &sp_id));
    let _held = gate.lock().await;
    let tags = client.get_service_principal_tags(&sp_id).await?;
    let is_pair = |e: &GrantExpiry, g: &GrantRef| {
        e.resource_app_id.eq_ignore_ascii_case(&g.resource_app_id)
            && e.app_role_id.eq_ignore_ascii_case(&g.app_role_id)
    };
    let live = expiries_in(&tags);
    let mut expired: Vec<GrantExpiry> = Vec::new();
    let mut unchanged: Vec<&GrantRef> = Vec::new();
    for g in confirmed {
        if expired.iter().any(|x| is_pair(x, g)) {
            continue;
        }
        match live
            .iter()
            .find(|e| is_pair(e, g) && expiry_has_passed(e.expires_on, now))
        {
            Some(e) => expired.push(e.clone()),
            None => unchanged.push(g),
        }
    }

    // Resolve each named resource once: its SP id and role names. A resource
    // that can't be read keeps its expiries (reported failed), never guessed.
    let mut resource_sp_ids: HashMap<String, String> = HashMap::new();
    let mut role_names: HashMap<(String, String), String> = HashMap::new();
    // Display names of resources other than Graph, so a name says which.
    let mut resource_names: HashMap<String, String> = HashMap::new();
    let mut unreadable: HashSet<String> = HashSet::new();
    let mut result = RevokeExpiredResult::default();
    let resources: HashSet<String> = expired
        .iter()
        .map(|e| e.resource_app_id.clone())
        .chain(
            unchanged
                .iter()
                .map(|g| g.resource_app_id.to_ascii_lowercase()),
        )
        .collect();
    for resource in resources {
        match client.resolve_resource_sp(&resource).await {
            Ok(Some(sp)) => {
                if !resource.eq_ignore_ascii_case(MICROSOFT_GRAPH_APP_ID)
                    && !sp.display_name.is_empty()
                {
                    resource_names.insert(resource.clone(), sp.display_name.clone());
                }
                for role in &sp.app_roles {
                    role_names.insert(
                        (resource.clone(), role.id.to_ascii_lowercase()),
                        role.value.clone(),
                    );
                }
                resource_sp_ids.insert(resource, sp.id);
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(code = err.ui_code(), "expired grants: resource unreadable");
                if result.error.is_none() {
                    result.error = Some(UiError::from(err));
                }
                unreadable.insert(resource);
            }
        }
    }
    let name_of = |resource: &str, role: &str| {
        let value = role_names
            .get(&(resource.to_ascii_lowercase(), role.to_ascii_lowercase()))
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| role.to_string());
        match resource_names.get(&resource.to_ascii_lowercase()) {
            Some(r) => format!("{value} on {r}"),
            None => value,
        }
    };
    let name = |e: &GrantExpiry| name_of(&e.resource_app_id, &e.app_role_id);
    result.unchanged = unchanged
        .iter()
        .map(|g| name_of(&g.resource_app_id, &g.app_role_id))
        .collect();
    if expired.is_empty() {
        return Ok(result);
    }
    let readable: Vec<GrantExpiry> = expired
        .iter()
        .filter(|e| !unreadable.contains(&e.resource_app_id))
        .cloned()
        .collect();
    result.failed.extend(
        expired
            .iter()
            .filter(|e| unreadable.contains(&e.resource_app_id))
            .map(name),
    );
    let assignments = client.list_app_role_assignments(&sp_id).await?;
    let plan = plan_revocations(&readable, &assignments, &resource_sp_ids);

    // `ended`: no longer held, whether revoked now or gone already (an earlier
    // run's revoke whose manifest write failed, or a revoke made elsewhere).
    // Each leaves an app registration's manifest before its expiry clears.
    let mut ended: Vec<GrantExpiry> = Vec::new();
    // Gone, but the declaration stays: Exchange still gives the permission
    // (its expiry clears), or couldn't say (its expiry stays).
    let mut kept_declared: Vec<GrantExpiry> = Vec::new();
    let mut expiry_stays: Vec<GrantExpiry> = Vec::new();
    let is_declared = |e: &GrantExpiry| {
        app.as_ref()
            .is_some_and(|app| declares(&app.required_resource_access, e))
    };
    let names_of = |es: &[GrantExpiry]| es.iter().map(name).collect::<Vec<_>>().join(", ");
    // Unresolved but possibly still held: kept, and reported failed with why.
    result.failed.extend(plan.unresolved.iter().map(name));
    if !plan.unresolved.is_empty() {
        let names: Vec<String> = plan.unresolved.iter().map(name).collect();
        result.warnings.push(format!(
            "Couldn't confirm {}: its resource didn't resolve, so the expiry is kept. Try again later.",
            names.join(", ")
        ));
    }
    result.regranted.extend(plan.regranted.iter().map(name));
    let mut gone = plan.gone;
    let mut revoked: Vec<GrantExpiry> = Vec::new();
    let mut stopped = false;
    for (assignment_id, e) in plan.revoke {
        if stopped {
            result.failed.push(name(&e));
            continue;
        }
        match client
            .remove_app_role_assignment(&sp_id, &assignment_id)
            .await
        {
            Ok(()) => {
                if !result.revoked.contains(&name(&e)) {
                    result.revoked.push(name(&e));
                }
                revoked.push(e);
            }
            // Listed as held just now, so most likely this revoke landing and
            // its replay answering 404: gone like any other.
            Err(GraphError::NotFound(_)) => gone.push(e),
            // Refused, or an outcome Graph never reported: the expiry and the
            // declaration stay, and the next run sees whether it landed.
            Err(err) => {
                tracing::warn!(code = err.ui_code(), "expired grants: revoke failed");
                let ui = UiError::from(err);
                // A dead session fails every later call too: stop here.
                stopped = ui.is_reauth_fatal();
                if result.error.is_none() {
                    result.error = Some(ui);
                }
                result.failed.push(name(&e));
            }
        }
    }

    // Asked for a grant revoked just now too: the app may hold a limited role
    // in Exchange beside it, which only the declaration shows.
    let mut mailbox: Vec<(GrantExpiry, ScopableMailPermission)> = Vec::new();
    for e in gone.iter().chain(&revoked).filter(|e| is_declared(e)) {
        let value = role_names
            .get(&(e.resource_app_id.clone(), e.app_role_id.clone()))
            .filter(|v| !v.is_empty());
        match value {
            Some(value) => mailbox.extend(
                ScopableMailPermission::on_resource(&e.resource_app_id, value)
                    .map(|p| (e.clone(), p)),
            ),
            // With no name there is nothing to ask Exchange about, and it may
            // be a permission Exchange still gives.
            None if [MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID]
                .contains(&e.resource_app_id.as_str()) =>
            {
                expiry_stays.push(e.clone());
            }
            None => {}
        }
    }
    if !expiry_stays.is_empty() {
        result.warnings.push(format!(
            "Left in the app's API permissions, with the expiry date: {}. Its name couldn't be \
             read, so Exchange couldn't be asked whether it still gives the app this access. Try \
             again later, or remove it on the Permissions tab.",
            names_of(&expiry_stays)
        ));
    }
    // Reported last, and only for a dead session: Exchange's other failures
    // are not the revoke's, and their levers (its consent) are not this Fix's.
    let mut exchange_session_dead: Option<UiError> = None;
    if let Some(app) = &app
        && !mailbox.is_empty()
    {
        let permissions: Vec<ScopableMailPermission> =
            mailbox.iter().map(|(_, p)| p.clone()).collect();
        let held = match exo {
            Ok(exo) => held_in_exchange(&exo, &app.app_id, &permissions).await,
            Err(err) => Err(err),
        };
        match held {
            Ok(held) => kept_declared.extend(
                mailbox
                    .into_iter()
                    .filter(|(_, p)| held.contains(&p.value))
                    .map(|(e, _)| e),
            ),
            Err(err) => {
                tracing::warn!(code = %err.code, "expired grants: Exchange unreadable");
                let left: Vec<GrantExpiry> = mailbox.into_iter().map(|(e, _)| e).collect();
                result
                    .warnings
                    .push(exchange_unreadable_warning(&names_of(&left), &err));
                expiry_stays.extend(left);
                exchange_session_dead = Some(err).filter(UiError::is_reauth_fatal);
            }
        }
    }
    for e in &gone {
        if kept_declared.contains(e) {
            result.kept_in_exchange.push(name(e));
        } else {
            result.already_gone.push(name(e));
            if !expiry_stays.contains(e) {
                ended.push(e.clone());
            }
        }
    }
    // Already reported as revoked; a kept declaration is said besides.
    for e in revoked {
        if kept_declared.contains(&e) {
            if !result.kept_in_exchange.contains(&name(&e)) {
                result.kept_in_exchange.push(name(&e));
            }
        } else if !expiry_stays.contains(&e) {
            ended.push(e);
        }
    }

    // One manifest PATCH for every ended grant still declared. If it fails,
    // their expiries stay, so the next run (and the next audit) sees them.
    let mut undeclared: Vec<GrantExpiry> =
        ended.iter().filter(|e| is_declared(e)).cloned().collect();
    if !undeclared.is_empty() {
        let written = update_declared_access(&client, object_id, |next| {
            undeclared.retain(|e| {
                remove_declared_access(next, &e.resource_app_id, &e.app_role_id, Some("Role"))
            });
            !undeclared.is_empty()
        })
        .await;
        if let Err(err) = written {
            tracing::warn!(
                code = err.ui_code(),
                "expired grants: manifest update failed"
            );
            if result.error.is_none() {
                result.error = Some(UiError::from(err));
            }
            result.warnings.push(format!(
                "Removing {} from the app's API permissions failed, so the expiry dates stay \
                 and the next audit lists them again. Try again, or remove them on the \
                 Permissions tab: until then \"Grant admin consent\" can restore them.",
                names_of(&undeclared)
            ));
            expiry_stays.extend(undeclared);
        }
    }
    if result.error.is_none() {
        result.error = exchange_session_dead;
    }

    // Clear the expiries that are done with: re-granted, still given by
    // Exchange, and ended unless the manifest still declares them.
    let cleared = plan
        .regranted
        .iter()
        .chain(&kept_declared)
        .chain(ended.iter().filter(|e| !expiry_stays.contains(e)));
    let mut next_tags = tags.clone();
    for e in cleared {
        if let Some(n) = with_expiry(&next_tags, &e.resource_app_id, &e.app_role_id, None) {
            next_tags = n;
        }
    }
    let mut tags_written = false;
    if next_tags != tags {
        match client.set_service_principal_tags(&sp_id, &next_tags).await {
            Ok(()) => {
                record_sp_tags(&state.cache, tenant_id, &sp_id, &next_tags);
                tags_written = true;
            }
            Err(err) => {
                tracing::warn!(code = err.ui_code(), "expired grants: tag cleanup failed");
                result.warnings.push(
                    "The expiry dates could not be cleared; the next audit will list these again."
                        .to_string(),
                );
            }
        }
    }
    if !result.revoked.is_empty() || tags_written || !gone.is_empty() {
        invalidate_app_detail_state(&state.cache, tenant_id);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use azapptoolkit_core::cache::{Cache, CacheKind};
    use azapptoolkit_core::models::{AppRoleAssignment, ServicePrincipal};

    const RES: &str = "00000003-0000-0000-c000-000000000000";
    const ROLE: &str = "45bbb07e-7321-4fd7-a8f6-3ff27e6a81c8";
    const OTHER_ROLE: &str = "7ab1d382-f21e-4acd-a863-ba3e13f7da61";
    const UNHELD_ROLE: &str = "0e263e50-5827-48a4-b97c-d940288653c7";

    fn expiry(role: &str) -> GrantExpiry {
        GrantExpiry {
            resource_app_id: RES.into(),
            app_role_id: role.into(),
            expires_on: "2026-11-01".parse().unwrap(),
        }
    }

    fn assignment(id: &str, resource: &str, role: &str) -> AppRoleAssignment {
        AppRoleAssignment {
            id: id.into(),
            principal_id: "sp-1".into(),
            resource_id: resource.into(),
            app_role_id: role.into(),
            ..Default::default()
        }
    }

    #[test]
    fn plan_revocations_matches_resource_and_role() {
        let resources = HashMap::from([(RES.to_string(), "graph-sp".to_string())]);
        let assignments = vec![
            assignment("a-1", "GRAPH-SP", &ROLE.to_uppercase()),
            assignment("a-2", "other-sp", OTHER_ROLE),
        ];
        let plan = plan_revocations(
            &[expiry(ROLE), expiry(OTHER_ROLE)],
            &assignments,
            &resources,
        );
        assert_eq!(plan.revoke, vec![("a-1".to_string(), expiry(ROLE))]);
        assert_eq!(
            plan.gone,
            vec![expiry(OTHER_ROLE)],
            "the other role is held on another resource"
        );
        // An unresolved resource (a cached "not found") with the role still
        // held is never called gone: its tag stays (B3b). Nothing revokes on
        // a role-only match.
        let plan = plan_revocations(&[expiry(ROLE)], &assignments, &HashMap::new());
        assert!(plan.revoke.is_empty());
        assert!(plan.gone.is_empty(), "{:?}", plan.gone);
        assert_eq!(plan.unresolved, vec![expiry(ROLE)]);
        // A role nobody holds is gone, resolved or not.
        let plan = plan_revocations(&[expiry(UNHELD_ROLE)], &assignments, &HashMap::new());
        assert_eq!(plan.gone, vec![expiry(UNHELD_ROLE)]);
        assert!(plan.unresolved.is_empty());
        // A grant created after its expiry date passed is a later grant.
        let mut late = assignment("a-3", "graph-sp", ROLE);
        late.created_date_time = Some("2026-11-02T00:00:00Z".parse().unwrap());
        let mut on_the_day = assignment("a-4", "graph-sp", ROLE);
        on_the_day.created_date_time = Some("2026-11-01T23:00:00Z".parse().unwrap());
        let plan = plan_revocations(&[expiry(ROLE)], &[late.clone()], &resources);
        assert_eq!(plan.regranted, vec![expiry(ROLE)]);
        let plan = plan_revocations(&[expiry(ROLE)], &[late, on_the_day], &resources);
        assert_eq!(
            plan.revoke,
            vec![("a-4".to_string(), expiry(ROLE))],
            "made on its last day, so it is the dated grant"
        );
    }

    #[test]
    fn expiry_input_validation() {
        let now: jiff::Timestamp = "2026-11-25T12:00:00Z".parse().unwrap();
        let code = |d: Option<&str>| parse_expiry_date(d, now).err().map(|e| e.code);
        assert_eq!(code(Some("2026-11-24")), Some("invalid_date".into()));
        assert_eq!(code(Some("24/11/2026")), Some("invalid_date".into()));
        assert_eq!(code(None), None, "clearing needs no date");
        assert_eq!(
            parse_expiry_date(Some("2026-11-25"), now).unwrap(),
            Some("2026-11-25".parse().unwrap()),
            "today is allowed: it expires at the end of the day"
        );
        let pair = |r: &str, role: &str| GrantRef {
            resource_app_id: r.into(),
            app_role_id: role.into(),
        };
        let grants_code = |g: &[GrantRef]| check_grants(g).err().map(|e| e.code);
        assert_eq!(grants_code(&[pair(RES, ROLE)]), None);
        assert_eq!(
            grants_code(&[pair("nope", ROLE)]),
            Some("invalid_id".into())
        );
        assert_eq!(grants_code(&[]), Some("invalid_grants".into()));
        assert_eq!(
            grants_code(&vec![pair(RES, ROLE); 51]),
            Some("invalid_grants".into())
        );
    }

    #[test]
    fn record_sp_tags_patches_the_index_row_and_keeps_others() {
        use crate::commands::applications::{record_sp_tags, sp_index_key};
        const T: &str = "tenant-1";
        let cache = Cache::new();
        let sp = |id: &str, tags: &[&str]| ServicePrincipal {
            id: id.into(),
            app_id: format!("app-{id}"),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        };
        cache.put_typed_index(
            CacheKind::Lists,
            sp_index_key(T),
            std::sync::Arc::new(vec![sp("sp-1", &["HideApp"]), sp("sp-2", &[])]),
        );
        let tags = vec![
            "HideApp".to_string(),
            "azapptoolkit:grantExpiry:v1|x".to_string(),
        ];
        record_sp_tags(&cache, T, "sp-1", &tags);
        let index = cache
            .get_typed::<Vec<ServicePrincipal>>(CacheKind::Lists, &sp_index_key(T))
            .expect("the index is patched, not dropped");
        assert_eq!(index[0].tags, tags);
        assert!(index[1].tags.is_empty());
        // An SP the index doesn't hold leaves it alone.
        record_sp_tags(&cache, T, "sp-9", &tags);
        assert!(
            cache
                .get_typed::<Vec<ServicePrincipal>>(CacheKind::Lists, &sp_index_key(T))
                .is_some()
        );
    }

    // ---- the Fix and the writers against a mock Graph ---------------------

    mod graph {
        use super::*;
        use wiremock::matchers::{
            body_json, body_string_contains, method, path, query_param, query_param_contains,
        };
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const T: &str = "tenant-1";
        const SP: &str = "5f8b2c1a-0d3e-4b6f-9a7c-1e2d3f4a5b6c";
        const OBJ: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
        const APP: &str = "11111111-2222-4333-8444-555555555555";
        const RES_SP: &str = "99999999-8888-4777-8666-555555555555";
        const NOW: &str = "2026-11-25T12:00:00Z";

        fn now() -> Timestamp {
            NOW.parse().unwrap()
        }

        /// The core with no Exchange client: only a mailbox permission whose
        /// grant is gone asks for one.
        async fn revoke_expired(
            state: &AppState,
            tenant_id: &str,
            object_id: &str,
            principal_kind: AuditPrincipalKind,
            confirmed: &[GrantRef],
            now: Timestamp,
        ) -> Result<RevokeExpiredResult, UiError> {
            super::super::revoke_expired(
                state,
                tenant_id,
                object_id,
                principal_kind,
                confirmed,
                now,
                no_exchange(),
            )
            .await
        }

        fn no_exchange() -> Result<Arc<ExchangeClient>, UiError> {
            Err(UiError::validation("no_exchange", "Exchange not available"))
        }

        /// [`revoke_expired`] on the app registration, for [`ROLE`] alone.
        async fn fix_the_app(state: &AppState) -> RevokeExpiredResult {
            revoke_expired(
                state,
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap()
        }

        fn tag(role: &str, date: &str) -> String {
            azapptoolkit_core::audit::encode_expiry_tag(&GrantExpiry {
                resource_app_id: RES.into(),
                app_role_id: role.into(),
                expires_on: date.parse().unwrap(),
            })
            .unwrap()
        }

        fn grant(role: &str) -> GrantRef {
            GrantRef {
                resource_app_id: RES.into(),
                app_role_id: role.into(),
            }
        }

        async fn mount_sp_tags(server: &MockServer, tags: &[String]) {
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/servicePrincipals/{SP}")))
                .and(query_param("$select", "id,tags"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "id": SP, "tags": tags })),
                )
                .mount(server)
                .await;
        }

        /// The tag write, expected `times` times with exactly `tags`.
        async fn expect_sp_tags(server: &MockServer, tags: &[String], times: u64) {
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/servicePrincipals/{SP}")))
                .and(body_json(serde_json::json!({ "tags": tags })))
                .respond_with(ResponseTemplate::new(204))
                .expect(times)
                .mount(server)
                .await;
        }

        async fn no_sp_tag_write(server: &MockServer) {
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/servicePrincipals/{SP}")))
                .respond_with(ResponseTemplate::new(204))
                .expect(0)
                .mount(server)
                .await;
        }

        /// Microsoft Graph's service principal, defining both roles.
        async fn mount_resource(server: &MockServer) {
            mount_resource_naming(server, "Chat.Read.All").await;
        }

        /// [`mount_resource`] with [`ROLE`] named `value`.
        async fn mount_resource_naming(server: &MockServer, value: &str) {
            Mock::given(method("GET"))
                .and(path("/v1.0/servicePrincipals"))
                .and(query_param("$filter", format!("appId eq '{RES}'")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{
                        "id": RES_SP, "appId": RES, "displayName": "Microsoft Graph",
                        "appRoles": [
                            { "id": ROLE, "value": value, "allowedMemberTypes": ["Application"] },
                            { "id": OTHER_ROLE, "value": "CallRecords.Read.All", "allowedMemberTypes": ["Application"] }
                        ]
                    }]
                })))
                .mount(server)
                .await;
        }

        /// The SP's held assignments: `(assignment id, role, created)`.
        async fn mount_assignments(server: &MockServer, held: &[(&str, &str, &str)]) {
            let value: Vec<serde_json::Value> = held
                .iter()
                .map(|(id, role, created)| {
                    serde_json::json!({
                        "id": id, "principalId": SP, "resourceId": RES_SP,
                        "appRoleId": role, "createdDateTime": created
                    })
                })
                .collect();
            Mock::given(method("GET"))
                .and(path(format!(
                    "/v1.0/servicePrincipals/{SP}/appRoleAssignments"
                )))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": value })),
                )
                .mount(server)
                .await;
        }

        async fn expect_delete(server: &MockServer, assignment: &str, status: u16, times: u64) {
            Mock::given(method("DELETE"))
                .and(path(format!(
                    "/v1.0/servicePrincipals/{SP}/appRoleAssignments/{assignment}"
                )))
                .respond_with(ResponseTemplate::new(status).set_body_json(serde_json::json!({
                    "error": { "code": "Authorization_RequestDenied", "message": "Insufficient privileges" }
                })))
                .expect(times)
                .mount(server)
                .await;
        }

        /// App registration [`OBJ`] (app [`APP`], paired with [`SP`]),
        /// declaring both roles.
        async fn mount_app(server: &MockServer) {
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": OBJ, "appId": APP, "displayName": "Call Analytics",
                    "requiredResourceAccess": [{
                        "resourceAppId": RES,
                        "resourceAccess": [
                            { "id": ROLE, "type": "Role" },
                            { "id": OTHER_ROLE, "type": "Role" }
                        ]
                    }]
                })))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1.0/servicePrincipals"))
                .and(query_param("$filter", format!("appId eq '{APP}'")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{ "id": SP, "appId": APP, "displayName": "Call Analytics" }]
                })))
                .mount(server)
                .await;
        }

        /// The manifest write, expected once, declaring only `OTHER_ROLE`.
        async fn expect_manifest_without_role(server: &MockServer, status: u16) {
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .and(body_json(serde_json::json!({
                    "requiredResourceAccess": [{
                        "resourceAppId": RES,
                        "resourceAccess": [{ "id": OTHER_ROLE, "type": "Role" }]
                    }]
                })))
                .respond_with(
                    ResponseTemplate::new(status).set_body_json(serde_json::json!({
                        "error": { "code": "Request_BadRequest", "message": "bad" }
                    })),
                )
                .expect(1)
                .mount(server)
                .await;
        }

        async fn no_manifest_write(server: &MockServer) {
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(204))
                .expect(0)
                .mount(server)
                .await;
        }

        /// I3: the Fix revokes exactly the grants the confirm named, never one
        /// that passed its date after the audit ran.
        #[tokio::test]
        async fn the_fix_revokes_only_the_confirmed_grants() {
            let server = MockServer::start().await;
            let (a, b) = (tag(ROLE, "2026-11-01"), tag(OTHER_ROLE, "2026-11-20"));
            mount_sp_tags(&server, &["HideApp".into(), a, b.clone()]).await;
            mount_resource(&server).await;
            mount_assignments(
                &server,
                &[
                    ("a-1", ROLE, "2026-01-01T00:00:00Z"),
                    ("a-2", OTHER_ROLE, "2026-01-01T00:00:00Z"),
                ],
            )
            .await;
            expect_delete(&server, "a-1", 204, 1).await;
            expect_delete(&server, "a-2", 204, 0).await;
            expect_sp_tags(&server, &["HideApp".into(), b], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                SP,
                AuditPrincipalKind::ServicePrincipal,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(r.revoked, vec!["Chat.Read.All".to_string()]);
            assert!(r.failed.is_empty() && r.warnings.is_empty(), "{r:?}");
        }

        /// I4: a revoke whose manifest declaration can't be removed keeps its
        /// expiry (the next audit flags it again) and says so.
        #[tokio::test]
        async fn a_failed_manifest_write_keeps_the_expiry_and_warns() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_delete(&server, "a-1", 204, 1).await;
            expect_manifest_without_role(&server, 400).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(r.revoked, vec!["Chat.Read.All".to_string()]);
            assert_eq!(r.warnings.len(), 1, "{r:?}");
        }

        /// X47: a grant that is already gone (an earlier run revoked it and
        /// its manifest write failed) leaves the manifest too, or "Grant admin
        /// consent" would bring it back with no date. Only then does its
        /// expiry clear.
        #[tokio::test]
        async fn an_already_gone_grant_leaves_the_manifest_and_its_expiry_clears() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[]).await;
            expect_manifest_without_role(&server, 204).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert_eq!(r.already_gone, vec!["Chat.Read.All".to_string()]);
            assert!(r.revoked.is_empty() && r.warnings.is_empty(), "{r:?}");
        }

        /// X47: while the manifest still declares it, a gone grant keeps its
        /// expiry, and the warning names it.
        #[tokio::test]
        async fn an_already_gone_grant_still_declared_keeps_its_expiry() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[]).await;
            expect_manifest_without_role(&server, 400).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert_eq!(r.already_gone, vec!["Chat.Read.All".to_string()]);
            assert_eq!(r.warnings.len(), 1, "{r:?}");
            assert!(r.warnings[0].contains("Chat.Read.All"), "{r:?}");
            assert!(r.error.is_some(), "{r:?}");
        }

        /// X47: gone and revoked-now grants leave in ONE manifest write (two
        /// would each write back the collection the first one read).
        #[tokio::test]
        async fn gone_and_revoked_grants_leave_in_one_manifest_write() {
            let server = MockServer::start().await;
            mount_sp_tags(
                &server,
                &[tag(ROLE, "2026-11-01"), tag(OTHER_ROLE, "2026-11-01")],
            )
            .await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-2", OTHER_ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_delete(&server, "a-2", 204, 1).await;
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .and(body_json(
                    serde_json::json!({ "requiredResourceAccess": [] }),
                ))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(&server)
                .await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[grant(ROLE), grant(OTHER_ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(r.already_gone, vec!["Chat.Read.All".to_string()]);
            assert_eq!(r.revoked, vec!["CallRecords.Read.All".to_string()]);
            assert!(r.warnings.is_empty(), "{r:?}");
        }

        /// The revoke's DELETE answered 502 (its reply lost), `times` times.
        async fn mount_lost_delete(server: &MockServer, times: Option<u64>) {
            let m = Mock::given(method("DELETE"))
                .and(path(format!(
                    "/v1.0/servicePrincipals/{SP}/appRoleAssignments/a-1"
                )))
                .respond_with(ResponseTemplate::new(502).insert_header("Retry-After", "0"));
            match times {
                Some(n) => m.up_to_n_times(n).mount(server).await,
                None => m.mount(server).await,
            }
        }

        /// X48: a revoke that landed but whose reply was lost is replayed and
        /// answers 404. It ended here, so its declaration goes too.
        #[tokio::test]
        async fn a_replayed_revoke_leaves_the_manifest() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
            mount_lost_delete(&server, Some(1)).await;
            expect_delete(&server, "a-1", 404, 1).await;
            expect_manifest_without_role(&server, 204).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert!(r.failed.is_empty() && r.warnings.is_empty(), "{r:?}");
        }

        /// X48: a revoke whose outcome Graph never reported may not have
        /// landed: its expiry and its declaration both stay.
        #[tokio::test]
        async fn a_revoke_with_no_answer_keeps_its_expiry_and_declaration() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
            mount_lost_delete(&server, None).await;
            no_manifest_write(&server).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert_eq!(r.failed, vec!["Chat.Read.All".to_string()]);
            assert!(r.already_gone.is_empty(), "{r:?}");
        }

        /// An app whose dated `Mail.Read` is declared but no longer granted.
        async fn app_with_a_gone_mail_grant(server: &MockServer) {
            mount_sp_tags(server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(server).await;
            mount_resource_naming(server, "Mail.Read").await;
            mount_assignments(server, &[]).await;
        }

        /// The Fix with an Exchange that answers its authorization probe with
        /// `rows`.
        async fn fix_the_app_with_exchange(
            server: &MockServer,
            rows: serde_json::Value,
        ) -> RevokeExpiredResult {
            Mock::given(method("POST"))
                .and(body_string_contains("Test-ServicePrincipalAuthorization"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": rows })),
                )
                .expect(1)
                .mount(server)
                .await;
            let exo = ExchangeClient::with_base_url(
                azapptoolkit_core::token::StaticTokenProvider::new("t"),
                T,
                "admin@contoso.com",
                server.uri(),
            );
            super::super::revoke_expired(
                &AppState::for_test(T, &server.uri()),
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[grant(ROLE)],
                now(),
                Ok(Arc::new(exo)),
            )
            .await
            .unwrap()
        }

        /// Limiting mailbox access strips the org-wide grant and keeps the
        /// permission declared on purpose: dropping it would hide the scoped
        /// access from the Permissions tab and the audit.
        #[tokio::test]
        async fn a_mail_permission_exchange_still_gives_stays_declared() {
            let server = MockServer::start().await;
            app_with_a_gone_mail_grant(&server).await;
            no_manifest_write(&server).await;
            expect_sp_tags(&server, &[], 1).await;

            let r = fix_the_app_with_exchange(
                &server,
                serde_json::json!([{
                    "RoleName": "Application Mail.Read",
                    "GrantedPermissions": "Mail.Read",
                    "AllowedResourceScope": "app_scope",
                    "ScopeType": "CustomRecipientScope",
                    "InScope": "Not Run"
                }]),
            )
            .await;
            assert_eq!(r.kept_in_exchange, vec!["Mail.Read".to_string()]);
            assert!(r.already_gone.is_empty() && r.warnings.is_empty(), "{r:?}");
        }

        /// X47 for a mailbox permission: with no Exchange role behind it, it
        /// leaves the manifest like any other.
        #[tokio::test]
        async fn a_mail_permission_exchange_does_not_give_leaves_the_manifest() {
            let server = MockServer::start().await;
            app_with_a_gone_mail_grant(&server).await;
            expect_manifest_without_role(&server, 204).await;
            expect_sp_tags(&server, &[], 1).await;

            let r = fix_the_app_with_exchange(&server, serde_json::json!([])).await;
            assert_eq!(r.already_gone, vec!["Mail.Read".to_string()]);
            assert!(r.warnings.is_empty(), "{r:?}");
        }

        /// An Exchange that can't be read decides nothing: the declaration and
        /// the expiry both stay, and the warning says so.
        #[tokio::test]
        async fn a_mail_permission_exchange_cannot_confirm_is_left_as_it_is() {
            let server = MockServer::start().await;
            app_with_a_gone_mail_grant(&server).await;
            no_manifest_write(&server).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert_eq!(r.already_gone, vec!["Mail.Read".to_string()]);
            assert_eq!(r.warnings.len(), 1, "{r:?}");
            assert!(r.warnings[0].contains("Exchange not available"), "{r:?}");
            assert!(r.error.is_none(), "not a failure of the revoke: {r:?}");
        }

        /// The same three answers for a `Mail.Read` this run revokes itself: an
        /// app can hold a limited Exchange role beside the org-wide grant, and
        /// only the declaration shows it.
        #[tokio::test]
        async fn a_mail_permission_revoked_now_is_looked_up_in_exchange_too() {
            async fn app_with_a_held_mail_grant(server: &MockServer, revoke: u16) {
                mount_sp_tags(server, &[tag(ROLE, "2026-11-01")]).await;
                mount_app(server).await;
                mount_resource_naming(server, "Mail.Read").await;
                mount_assignments(server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
                expect_delete(server, "a-1", revoke, 1).await;
            }
            let mail = vec!["Mail.Read".to_string()];

            // Still given: declared, undated, also when the revoke answers 404
            // (a replayed delete that had landed).
            for (status, revoked, kept) in [(204, &mail[..], &mail), (404, &[][..], &mail)] {
                let server = MockServer::start().await;
                app_with_a_held_mail_grant(&server, status).await;
                no_manifest_write(&server).await;
                expect_sp_tags(&server, &[], 1).await;
                let r = fix_the_app_with_exchange(
                    &server,
                    serde_json::json!([{
                        "RoleName": "Application Mail.Read",
                        "GrantedPermissions": "Mail.Read",
                        "AllowedResourceScope": "app_scope",
                        "ScopeType": "CustomRecipientScope",
                        "InScope": "Not Run"
                    }]),
                )
                .await;
                assert_eq!((&r.revoked[..], &r.kept_in_exchange), (revoked, kept));
                assert!(r.already_gone.is_empty() && r.warnings.is_empty(), "{r:?}");
            }

            // Not given: out of the manifest.
            let server = MockServer::start().await;
            app_with_a_held_mail_grant(&server, 204).await;
            expect_manifest_without_role(&server, 204).await;
            expect_sp_tags(&server, &[], 1).await;
            let r = fix_the_app_with_exchange(&server, serde_json::json!([])).await;
            assert_eq!(r.revoked, mail);
            assert!(r.kept_in_exchange.is_empty() && r.warnings.is_empty());

            // Unreadable: revoked all the same, the rest left with a warning.
            let server = MockServer::start().await;
            app_with_a_held_mail_grant(&server, 204).await;
            no_manifest_write(&server).await;
            no_sp_tag_write(&server).await;
            let r = fix_the_app(&AppState::for_test(T, &server.uri())).await;
            assert_eq!(r.revoked, mail);
            assert_eq!(r.warnings.len(), 1, "{r:?}");
            assert!(r.warnings[0].contains("Mail.Read"), "{r:?}");
        }

        /// The Fix for a gone `Mail.Read` ([`ROLE`]) and a held
        /// `CallRecords.Read.All` ([`OTHER_ROLE`]), with Exchange answering
        /// `exo` and the revoke answering `revoke`.
        async fn fix_a_gone_mail_grant_beside_a_held_one(
            server: &MockServer,
            exo: UiError,
            revoke: u16,
        ) -> RevokeExpiredResult {
            mount_sp_tags(
                server,
                &[tag(ROLE, "2026-11-01"), tag(OTHER_ROLE, "2026-11-01")],
            )
            .await;
            mount_app(server).await;
            mount_resource_naming(server, "Mail.Read").await;
            mount_assignments(server, &[("a-2", OTHER_ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_delete(server, "a-2", revoke, 1).await;
            super::super::revoke_expired(
                &AppState::for_test(T, &server.uri()),
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[grant(ROLE), grant(OTHER_ROLE)],
                now(),
                Err(exo),
            )
            .await
            .unwrap()
        }

        /// An unreadable Exchange leaves only its own permission as it was:
        /// the warning names that one, not the one this run did remove.
        #[tokio::test]
        async fn an_unreadable_exchange_names_only_what_it_left() {
            let server = MockServer::start().await;
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .and(body_json(serde_json::json!({
                    "requiredResourceAccess": [{
                        "resourceAppId": RES,
                        "resourceAccess": [{ "id": ROLE, "type": "Role" }]
                    }]
                })))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(&server)
                .await;
            expect_sp_tags(&server, &[tag(ROLE, "2026-11-01")], 1).await;

            let r = fix_a_gone_mail_grant_beside_a_held_one(
                &server,
                UiError::validation("consent_required", "AADSTS65001"),
                204,
            )
            .await;
            assert_eq!(r.revoked, vec!["CallRecords.Read.All".to_string()]);
            assert_eq!(r.warnings.len(), 1, "{r:?}");
            let w = &r.warnings[0];
            assert!(w.contains("Mail.Read") && !w.contains("CallRecords"), "{w}");
            assert!(
                w.contains("banner on the app's Permissions tab"),
                "the consent this needs is offered there: {w}"
            );
            assert!(
                r.error.is_none(),
                "a consent error here would offer the Graph write consent: {r:?}"
            );
        }

        /// Only a dead session is worth reporting from Exchange, and never
        /// over the Graph failure that is the Fix's own.
        #[tokio::test]
        async fn a_dead_exchange_session_never_hides_a_graph_failure() {
            let dead = || UiError::validation("refresh_missing", "gone");
            for (revoke, code) in [(403, "forbidden"), (204, "refresh_missing")] {
                let server = MockServer::start().await;
                Mock::given(method("PATCH"))
                    .respond_with(ResponseTemplate::new(204))
                    .mount(&server)
                    .await;
                let r = fix_a_gone_mail_grant_beside_a_held_one(&server, dead(), revoke).await;
                assert_eq!(r.error.map(|e| e.code).as_deref(), Some(code));
            }
        }

        /// A mailbox resource whose permission has no readable name can't be
        /// asked about in Exchange: the declaration and the expiry both stay.
        #[tokio::test]
        async fn a_nameless_permission_on_a_mailbox_resource_is_left_as_it_is() {
            let unresolved = serde_json::json!([]);
            let nameless = serde_json::json!([{
                "id": RES_SP, "appId": RES, "displayName": "Microsoft Graph", "appRoles": []
            }]);
            for sps in [unresolved, nameless] {
                let server = MockServer::start().await;
                mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
                mount_app(&server).await;
                Mock::given(method("GET"))
                    .and(path("/v1.0/servicePrincipals"))
                    .and(query_param("$filter", format!("appId eq '{RES}'")))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_json(serde_json::json!({ "value": sps })),
                    )
                    .mount(&server)
                    .await;
                mount_assignments(&server, &[]).await;
                no_manifest_write(&server).await;
                no_sp_tag_write(&server).await;
                let state = AppState::for_test(T, &server.uri());

                let r = fix_the_app(&state).await;
                assert_eq!(r.warnings.len(), 1, "{r:?}");
                assert!(r.warnings[0].contains(ROLE), "{r:?}");
            }
        }

        /// The manifest PATCH writes the whole collection back, so it starts
        /// from a fresh read: a permission declared while the Fix ran stays.
        #[tokio::test]
        async fn a_permission_declared_while_the_fix_ran_survives() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            let app = |roles: &[&str]| {
                let access: Vec<serde_json::Value> = roles
                    .iter()
                    .map(|r| serde_json::json!({ "id": r, "type": "Role" }))
                    .collect();
                serde_json::json!({
                    "id": OBJ, "appId": APP, "displayName": "Call Analytics",
                    "requiredResourceAccess": [{ "resourceAppId": RES, "resourceAccess": access }]
                })
            };
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(app(&[ROLE])))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(app(&[ROLE, OTHER_ROLE])))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            // Only its service principal lookup is still unanswered.
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_delete(&server, "a-1", 204, 1).await;
            expect_manifest_without_role(&server, 204).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert!(r.warnings.is_empty(), "{r:?}");
        }

        /// An app that can't be re-read is not written from the old copy: the
        /// expiry stays, as for a failed write.
        #[tokio::test]
        async fn an_unreadable_manifest_keeps_the_expiry_and_warns() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": OBJ, "appId": APP, "displayName": "Call Analytics",
                    "requiredResourceAccess": [{
                        "resourceAppId": RES,
                        "resourceAccess": [{ "id": ROLE, "type": "Role" }]
                    }]
                })))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(403))
                .expect(1)
                .up_to_n_times(1)
                .mount(&server)
                .await;
            mount_app(&server).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_delete(&server, "a-1", 204, 1).await;
            no_manifest_write(&server).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = fix_the_app(&state).await;
            assert_eq!(r.revoked, vec!["Chat.Read.All".to_string()]);
            assert_eq!(r.warnings.len(), 1, "{r:?}");
            assert_eq!(r.error.map(|e| e.code).as_deref(), Some("forbidden"));
        }

        /// A resource that doesn't resolve (a cached "not found") while its
        /// role is still held keeps the expiry, never "already gone", and
        /// says why (B3b).
        #[tokio::test]
        async fn an_unresolved_resource_keeps_a_held_grants_expiry() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_app(&server).await;
            Mock::given(method("GET"))
                .and(path("/v1.0/servicePrincipals"))
                .and(query_param("$filter", format!("appId eq '{RES}'")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })),
                )
                .mount(&server)
                .await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-10-01T00:00:00Z")]).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert!(r.already_gone.is_empty() && r.revoked.is_empty(), "{r:?}");
            assert_eq!(r.failed, vec![ROLE.to_string()]);
            assert!(
                r.warnings.iter().any(|w| w.contains("didn't resolve")),
                "{r:?}"
            );
        }

        /// A grant on a resource other than Graph says which resource: both
        /// define `Mail.Read` (B3c).
        #[tokio::test]
        async fn a_non_graph_grant_is_named_with_its_resource() {
            const EXO: &str = "00000002-0000-0ff1-ce00-000000000000";
            let server = MockServer::start().await;
            let exo_tag = azapptoolkit_core::audit::encode_expiry_tag(&GrantExpiry {
                resource_app_id: EXO.into(),
                app_role_id: ROLE.into(),
                expires_on: "2026-11-01".parse().unwrap(),
            })
            .unwrap();
            mount_sp_tags(&server, &[exo_tag]).await;
            mount_app(&server).await;
            Mock::given(method("GET"))
                .and(path("/v1.0/servicePrincipals"))
                .and(query_param("$filter", format!("appId eq '{EXO}'")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{
                        "id": RES_SP, "appId": EXO, "displayName": "Office 365 Exchange Online",
                        "appRoles": [
                            { "id": ROLE, "value": "Mail.Read", "allowedMemberTypes": ["Application"] }
                        ]
                    }]
                })))
                .mount(&server)
                .await;
            mount_assignments(&server, &[]).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                OBJ,
                AuditPrincipalKind::Application,
                &[GrantRef {
                    resource_app_id: EXO.into(),
                    app_role_id: ROLE.into(),
                }],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(
                r.already_gone,
                vec!["Mail.Read on Office 365 Exchange Online".to_string()]
            );
        }

        const BROAD_DATE: &str = "2026-12-25";
        const NARROW_DATE: &str = "2027-06-30";

        /// A `Mail.ReadWrite` ([`ROLE`]) to `Mail.Read` ([`OTHER_ROLE`])
        /// downgrade of [`OBJ`], and what Graph answers it.
        struct Downgrade {
            broad_held: bool,
            narrow_held: bool,
            /// The grant POST's status, `None` when none may be sent.
            grant: Option<u16>,
            /// Whether the narrower grant is there after the POST.
            grant_landed: bool,
            /// The revoke's replies in order; empty when none may be sent.
            revoke: &'static [u16],
            /// The list read again after a 404: whether the broad grant is
            /// still in it, or the status it fails with.
            after_revoke: Result<bool, u16>,
            /// Someone takes a third permission out of the manifest between
            /// the first read of the app and the write.
            edited_meanwhile: bool,
            /// The manifest write's status, `None` when none may be sent.
            manifest: Option<u16>,
        }

        /// Every step answers, and the app holds only the broad grant.
        const CLEAN: Downgrade = Downgrade {
            broad_held: true,
            narrow_held: false,
            grant: Some(201),
            grant_landed: true,
            revoke: &[204],
            after_revoke: Ok(false),
            edited_meanwhile: false,
            manifest: Some(204),
        };

        /// Runs `case`, then carries the expiry as the command does. The tags
        /// start as `before` and must end as `after`.
        async fn downgrade_with(
            case: Downgrade,
            before: &[String],
            after: &[String],
        ) -> Result<(crate::dto::permissions::DowngradeOutcome, Option<UiError>), UiError> {
            let server = MockServer::start().await;
            if case.edited_meanwhile {
                Mock::given(method("GET"))
                    .and(path(format!("/v1.0/applications/{OBJ}")))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "id": OBJ, "appId": APP, "displayName": "Call Analytics",
                        "requiredResourceAccess": [{
                            "resourceAppId": RES,
                            "resourceAccess": [
                                { "id": ROLE, "type": "Role" },
                                { "id": OTHER_ROLE, "type": "Role" },
                                { "id": "e1fe6dd8-ba31-4d61-89e7-88639da4683d", "type": "Scope" }
                            ]
                        }]
                    })))
                    .up_to_n_times(1)
                    .mount(&server)
                    .await;
            }
            mount_app(&server).await;
            Mock::given(method("GET"))
                .and(path("/v1.0/servicePrincipals"))
                .and(query_param("$filter", format!("appId eq '{RES}'")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{
                        "id": RES_SP, "appId": RES, "displayName": "Microsoft Graph",
                        "appRoles": [
                            { "id": ROLE, "value": "Mail.ReadWrite", "allowedMemberTypes": ["Application"] },
                            { "id": OTHER_ROLE, "value": "Mail.Read", "allowedMemberTypes": ["Application"] }
                        ]
                    }]
                })))
                .mount(&server)
                .await;
            // The first read, the one after a grant that lost its reply, and
            // the one after a revoke that answered 404.
            let narrow_after = case.narrow_held || case.grant_landed;
            let mut reads = vec![Ok((case.broad_held, case.narrow_held))];
            if case.grant.is_some_and(|status| status >= 500) {
                reads.push(Ok((case.broad_held, narrow_after)));
            }
            reads.push(case.after_revoke.map(|broad| (broad, narrow_after)));
            for read in reads {
                let reply = match read {
                    Err(status) => ResponseTemplate::new(status),
                    Ok(there) => {
                        let held: Vec<serde_json::Value> = [
                            (there.0, "a-broad", ROLE),
                            (there.1, "a-narrow", OTHER_ROLE),
                        ]
                        .into_iter()
                        .filter(|(there, ..)| *there)
                        .map(|(_, id, role)| {
                            serde_json::json!({
                                "id": id, "principalId": SP, "resourceId": RES_SP,
                                "appRoleId": role, "createdDateTime": "2026-01-01T00:00:00Z"
                            })
                        })
                        .collect();
                        ResponseTemplate::new(200)
                            .set_body_json(serde_json::json!({ "value": held }))
                    }
                };
                Mock::given(method("GET"))
                    .and(path(format!(
                        "/v1.0/servicePrincipals/{SP}/appRoleAssignments"
                    )))
                    .respond_with(reply)
                    .up_to_n_times(1)
                    .mount(&server)
                    .await;
            }
            Mock::given(method("POST"))
                .and(path(format!(
                    "/v1.0/servicePrincipals/{SP}/appRoleAssignments"
                )))
                .respond_with(
                    ResponseTemplate::new(case.grant.unwrap_or(201)).set_body_json(
                        serde_json::json!({
                            "id": "a-narrow", "principalId": SP, "resourceId": RES_SP,
                            "appRoleId": OTHER_ROLE
                        }),
                    ),
                )
                .expect(u64::from(case.grant.is_some()))
                .mount(&server)
                .await;
            for status in case.revoke {
                Mock::given(method("DELETE"))
                    .and(path(format!(
                        "/v1.0/servicePrincipals/{SP}/appRoleAssignments/a-broad"
                    )))
                    .respond_with(ResponseTemplate::new(*status).insert_header("Retry-After", "0"))
                    .up_to_n_times(1)
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            if case.revoke.is_empty() {
                expect_delete(&server, "a-broad", 204, 0).await;
            }
            match case.manifest {
                Some(status) => expect_manifest_without_role(&server, status).await,
                None => no_manifest_write(&server).await,
            }
            mount_sp_tags(&server, before).await;
            if before == after {
                no_sp_tag_write(&server).await;
            } else {
                expect_sp_tags(&server, after, 1).await;
            }
            let state = AppState::for_test(T, &server.uri());

            let (outcome, error, swap) =
                crate::commands::permissions::downgrade_application_permission_core(
                    &state.graph_for(T),
                    OBJ,
                    RES,
                    "Mail.ReadWrite",
                    "Mail.Read",
                )
                .await?;
            if let Some(swap) = &swap {
                carry_expiry(&state, T, RES, swap).await;
            }
            Ok((outcome, error))
        }

        /// A downgrade moves the broad grant's expiry onto the narrower grant
        /// it made, so the safeguard survives the swap.
        #[tokio::test]
        async fn a_downgrade_carries_the_expiry_to_the_narrower_grant() {
            let (_, error) = downgrade_with(
                CLEAN,
                &["HideApp".into(), tag(ROLE, BROAD_DATE)],
                &["HideApp".into(), tag(OTHER_ROLE, BROAD_DATE)],
            )
            .await
            .unwrap();
            assert!(error.is_none(), "{error:?}");
        }

        /// X46: a narrower grant the app already held keeps its own state. The
        /// broad grant's date on it would have the Fix revoke a permanent
        /// grant, or one dated later.
        #[tokio::test]
        async fn a_downgrade_leaves_an_already_held_narrower_grants_expiry_alone() {
            let held = || Downgrade {
                narrow_held: true,
                grant: None,
                ..CLEAN
            };
            downgrade_with(
                held(),
                &["HideApp".into(), tag(ROLE, BROAD_DATE)],
                &["HideApp".into()],
            )
            .await
            .unwrap();
            downgrade_with(
                held(),
                &[tag(ROLE, BROAD_DATE), tag(OTHER_ROLE, NARROW_DATE)],
                &[tag(OTHER_ROLE, NARROW_DATE)],
            )
            .await
            .unwrap();
        }

        /// X46: a downgrade that granted the narrower permission and then
        /// couldn't revoke the broad one dates both. The retry finds the
        /// narrower grant already held, so it would leave it permanent.
        #[tokio::test]
        async fn a_downgrade_that_kept_the_broad_grant_dates_both() {
            let (_, error) = downgrade_with(
                Downgrade {
                    revoke: &[403],
                    manifest: None,
                    ..CLEAN
                },
                &[tag(ROLE, BROAD_DATE)],
                &[tag(ROLE, BROAD_DATE), tag(OTHER_ROLE, BROAD_DATE)],
            )
            .await
            .unwrap();
            assert_eq!(error.map(|e| e.code).as_deref(), Some("forbidden"));
        }

        /// A revoke whose reply was lost is replayed and answers 404: revoked,
        /// so the broad permission leaves the manifest with its expiry.
        #[tokio::test]
        async fn a_downgrade_whose_revoke_was_replayed_swaps_the_declaration() {
            let (outcome, error) = downgrade_with(
                Downgrade {
                    revoke: &[502, 404],
                    ..CLEAN
                },
                &[tag(ROLE, BROAD_DATE)],
                &[tag(OTHER_ROLE, BROAD_DATE)],
            )
            .await
            .unwrap();
            assert!(error.is_none(), "{error:?}");
            assert!(outcome.broad_revoked && outcome.declaration_swapped);
        }

        /// A 404 alone doesn't prove the broad grant gone: a replica may not
        /// know a grant made moments ago. Still listed, or the list
        /// unreadable, it stays declared with its expiry, and the narrower
        /// grant made above is dated too.
        #[tokio::test]
        async fn a_downgrade_whose_revoke_answers_404_checks_the_grant_is_gone() {
            for (after_revoke, code) in [(Ok(true), "not_found"), (Err(403), "forbidden")] {
                let (outcome, error) = downgrade_with(
                    Downgrade {
                        revoke: &[404],
                        after_revoke,
                        manifest: None,
                        ..CLEAN
                    },
                    &[tag(ROLE, BROAD_DATE)],
                    &[tag(ROLE, BROAD_DATE), tag(OTHER_ROLE, BROAD_DATE)],
                )
                .await
                .unwrap();
                assert_eq!(error.map(|e| e.code).as_deref(), Some(code));
                assert!(!outcome.broad_revoked && !outcome.declaration_swapped);
            }
        }

        /// The manifest PATCH writes the whole collection back, so it starts
        /// from a fresh read: a permission taken out meanwhile stays out.
        #[tokio::test]
        async fn a_downgrade_keeps_a_manifest_edit_made_while_it_ran() {
            let (outcome, error) = downgrade_with(
                Downgrade {
                    edited_meanwhile: true,
                    ..CLEAN
                },
                &[tag(ROLE, BROAD_DATE)],
                &[tag(OTHER_ROLE, BROAD_DATE)],
            )
            .await
            .unwrap();
            assert!(error.is_none(), "{error:?}");
            assert!(outcome.declaration_swapped);
        }

        /// While the manifest still declares the broad permission, "Grant
        /// admin consent" can bring it back: its expiry stays until a retry
        /// gets the declaration out.
        #[tokio::test]
        async fn a_downgrade_keeps_the_broad_expiry_until_its_declaration_is_gone() {
            let both = [tag(ROLE, BROAD_DATE), tag(OTHER_ROLE, BROAD_DATE)];
            let (outcome, error) = downgrade_with(
                Downgrade {
                    manifest: Some(400),
                    ..CLEAN
                },
                &[tag(ROLE, BROAD_DATE)],
                &both,
            )
            .await
            .unwrap();
            assert!(outcome.broad_revoked && error.is_some());

            let (outcome, error) = downgrade_with(
                Downgrade {
                    broad_held: false,
                    narrow_held: true,
                    grant: None,
                    revoke: &[],
                    ..CLEAN
                },
                &both,
                &[tag(OTHER_ROLE, BROAD_DATE)],
            )
            .await
            .unwrap();
            assert!(outcome.declaration_swapped && error.is_none());
        }

        /// A grant that landed but lost its reply is seen on the re-read, so
        /// the downgrade goes on and dates it. Stopping would have the retry
        /// find it already held, and leave it permanent.
        #[tokio::test]
        async fn a_downgrade_whose_grant_lost_its_reply_still_dates_it() {
            let (outcome, error) = downgrade_with(
                Downgrade {
                    grant: Some(502),
                    ..CLEAN
                },
                &[tag(ROLE, BROAD_DATE)],
                &[tag(OTHER_ROLE, BROAD_DATE)],
            )
            .await
            .unwrap();
            assert!(error.is_none(), "{error:?}");
            assert!(outcome.narrow_granted && outcome.broad_revoked);
        }

        /// A grant that isn't there on the re-read never landed: the broad
        /// grant stays, or the app would be left with neither.
        #[tokio::test]
        async fn a_downgrade_whose_grant_never_landed_changes_nothing() {
            let before = [tag(ROLE, BROAD_DATE)];
            let err = downgrade_with(
                Downgrade {
                    grant: Some(502),
                    grant_landed: false,
                    revoke: &[],
                    manifest: None,
                    ..CLEAN
                },
                &before,
                &before,
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, "server_error");
        }

        /// I1: a grant created after its expiry date isn't the grant the date
        /// was set for (it was revoked and granted again): kept, tag cleared.
        #[tokio::test]
        async fn a_grant_made_after_its_expiry_date_is_kept() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-11-10T09:00:00Z")]).await;
            expect_delete(&server, "a-1", 204, 0).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                SP,
                AuditPrincipalKind::ServicePrincipal,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(r.regranted, vec!["Chat.Read.All".to_string()]);
            assert!(r.revoked.is_empty(), "{r:?}");
        }

        /// I5: a refused revoke keeps its expiry and carries its error code,
        /// so the row raises the right lever.
        #[tokio::test]
        async fn a_refused_revoke_keeps_its_expiry_and_carries_its_error() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_resource(&server).await;
            mount_assignments(&server, &[("a-1", ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_delete(&server, "a-1", 403, 1).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                SP,
                AuditPrincipalKind::ServicePrincipal,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(r.failed, vec!["Chat.Read.All".to_string()]);
            assert_eq!(r.error.map(|e| e.code).as_deref(), Some("forbidden"));
        }

        /// A confirmed grant whose date was changed since the audit is left
        /// alone and reported as such — never "already gone".
        #[tokio::test]
        async fn a_confirmed_grant_no_longer_past_its_date_is_left_alone() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2027-01-31")]).await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            let r = revoke_expired(
                &state,
                T,
                SP,
                AuditPrincipalKind::ServicePrincipal,
                &[grant(ROLE)],
                now(),
            )
            .await
            .unwrap();
            assert_eq!(r.unchanged.len(), 1, "{r:?}");
            assert!(r.already_gone.is_empty(), "{r:?}");
        }

        /// I2: every grant in one write lands in one tag write.
        #[tokio::test]
        async fn one_write_sets_every_grant_in_a_single_tag_write() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &["HideApp".into()]).await;
            expect_sp_tags(
                &server,
                &[
                    "HideApp".into(),
                    tag(ROLE, "2026-12-25"),
                    tag(OTHER_ROLE, "2026-12-25"),
                ],
                1,
            )
            .await;
            let state = AppState::for_test(T, &server.uri());

            write_expiries(
                &state,
                T,
                SP,
                &[grant(ROLE), grant(OTHER_ROLE)],
                Some("2026-12-25".parse().unwrap()),
            )
            .await
            .unwrap();
        }

        /// I1: after a revoke, an expiry whose role is no longer held is
        /// pruned, so a later grant doesn't inherit it.
        #[tokio::test]
        async fn a_revoke_prunes_the_expiries_of_grants_no_longer_held() {
            let server = MockServer::start().await;
            let kept = tag(OTHER_ROLE, "2026-12-25");
            mount_sp_tags(
                &server,
                &["HideApp".into(), tag(ROLE, "2026-12-25"), kept.clone()],
            )
            .await;
            mount_assignments(&server, &[("a-2", OTHER_ROLE, "2026-01-01T00:00:00Z")]).await;
            expect_sp_tags(&server, &["HideApp".into(), kept], 1).await;
            let state = AppState::for_test(T, &server.uri());

            prune_unheld_expiries_at(&state, T, SP, now()).await;
        }

        /// [`SP`] read by id, and the app registration behind it found by
        /// `appId`: [`mount_app`]'s when `registered`, else none.
        async fn mount_sp_and_its_app(server: &MockServer, registered: bool) {
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/servicePrincipals/{SP}")))
                .and(query_param_contains("$select", "appId"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": SP, "appId": APP, "displayName": "Call Analytics"
                })))
                .mount(server)
                .await;
            let found = if registered {
                serde_json::json!([{ "id": OBJ, "appId": APP, "displayName": "Call Analytics" }])
            } else {
                serde_json::json!([])
            };
            Mock::given(method("GET"))
                .and(path("/v1.0/applications"))
                .and(query_param("$filter", format!("appId eq '{APP}'")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": found })),
                )
                .mount(server)
                .await;
        }

        /// X47: any other revoke on the principal prunes, and must not take
        /// the expiry the Fix kept because its manifest write failed.
        #[tokio::test]
        async fn a_prune_keeps_a_passed_expiry_still_declared() {
            let server = MockServer::start().await;
            let passed = tag(ROLE, "2026-11-01");
            mount_sp_tags(&server, &[passed.clone(), tag(OTHER_ROLE, "2026-12-25")]).await;
            mount_assignments(&server, &[]).await;
            mount_app(&server).await;
            mount_sp_and_its_app(&server, true).await;
            // The other one is declared too, but not past its date.
            expect_sp_tags(&server, &[passed], 1).await;
            let state = AppState::for_test(T, &server.uri());

            prune_unheld_expiries_at(&state, T, SP, now()).await;
        }

        /// A grant revoked by hand and declared nowhere makes no noise.
        #[tokio::test]
        async fn a_prune_drops_a_passed_expiry_declared_nowhere() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_assignments(&server, &[]).await;
            mount_sp_and_its_app(&server, false).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            prune_unheld_expiries_at(&state, T, SP, now()).await;
        }

        /// An app that can't be read may still declare it: the expiry stays.
        #[tokio::test]
        async fn a_prune_that_cannot_read_the_app_keeps_a_passed_expiry() {
            let server = MockServer::start().await;
            mount_sp_tags(&server, &[tag(ROLE, "2026-11-01")]).await;
            mount_assignments(&server, &[]).await;
            mount_sp_and_its_app(&server, true).await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(403))
                .expect(1)
                .mount(&server)
                .await;
            no_sp_tag_write(&server).await;
            let state = AppState::for_test(T, &server.uri());

            prune_unheld_expiries_at(&state, T, SP, now()).await;
        }

        /// Only a passed, unheld expiry is worth reading the app for.
        #[tokio::test]
        async fn a_prune_reads_the_app_only_for_a_passed_expiry() {
            let server = MockServer::start().await;
            mount_sp_tags(
                &server,
                &[tag(ROLE, "2026-12-25"), tag(OTHER_ROLE, "2026-11-01")],
            )
            .await;
            mount_assignments(&server, &[("a-2", OTHER_ROLE, "2026-01-01T00:00:00Z")]).await;
            // Would answer, so a needless read gets as far as the app.
            mount_sp_and_its_app(&server, true).await;
            mount_app(&server).await;
            expect_sp_tags(&server, &[tag(OTHER_ROLE, "2026-11-01")], 1).await;
            let state = AppState::for_test(T, &server.uri());

            prune_unheld_expiries_at(&state, T, SP, now()).await;
            let read = server.received_requests().await.unwrap();
            assert!(
                read.iter().all(|r| !r.url.path().contains("applications")),
                "{read:?}"
            );
        }

        /// Taking the declaration out by hand ends the expiry kept for it.
        #[tokio::test]
        async fn removing_the_declaration_ends_its_passed_expiry() {
            let server = MockServer::start().await;
            // Long past, because the command prunes at the real clock.
            mount_sp_tags(&server, &[tag(ROLE, "2020-01-01")]).await;
            mount_assignments(&server, &[]).await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": OBJ, "appId": APP, "displayName": "Call Analytics",
                    "requiredResourceAccess": [{
                        "resourceAppId": RES,
                        "resourceAccess": [
                            { "id": ROLE, "type": "Role" },
                            { "id": OTHER_ROLE, "type": "Role" }
                        ]
                    }]
                })))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": OBJ, "appId": APP, "displayName": "Call Analytics",
                    "requiredResourceAccess": [{
                        "resourceAppId": RES,
                        "resourceAccess": [{ "id": OTHER_ROLE, "type": "Role" }]
                    }]
                })))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            mount_app(&server).await;
            mount_sp_and_its_app(&server, true).await;
            expect_manifest_without_role(&server, 204).await;
            expect_sp_tags(&server, &[], 1).await;
            let state = AppState::for_test(T, &server.uri());

            crate::commands::permissions::remove_declared_permission_core(
                &state,
                T,
                OBJ,
                RES,
                ROLE,
                crate::dto::permissions::PermissionKind::Application,
            )
            .await
            .unwrap();
        }

        /// Minor 6 (re-graded): a tag write patches the SP index row but keeps
        /// the cached audit run — a HideApp toggle can't change any finding.
        #[test]
        fn record_sp_tags_keeps_the_cached_audit_run() {
            use crate::commands::applications::record_sp_tags;
            use crate::commands::audit::audit_cache_key;
            let cache = Cache::new();
            cache.put(CacheKind::Audit, audit_cache_key(T), &"audit".to_string());
            record_sp_tags(&cache, T, SP, &["HideApp".to_string()]);
            assert!(
                cache
                    .get::<String>(CacheKind::Audit, &audit_cache_key(T))
                    .is_some()
            );
        }
    }
}
