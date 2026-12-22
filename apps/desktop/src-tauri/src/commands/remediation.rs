//! Audit remediation commands — one-click fixes for findings whose remedy maps
//! to a safe, existing mutation. Each re-resolves the live state before acting,
//! so a stale audit snapshot can never drive a destructive change against the
//! wrong (e.g. since-rotated) credential.

use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use tauri::State;

use azapptoolkit_core::audit::{
    MailPermissionScope, expired_password_key_ids, is_expired, subsuming_app_permissions,
};
use azapptoolkit_core::models::{Application, RequiredResourceAccess};
use azapptoolkit_core::scoping::is_scopable_exchange_resource_permission;
use azapptoolkit_exchange::targets::ScopableMailPermission;
use azapptoolkit_graph::GraphError;

use crate::commands::applications::{invalidate_app_credentials, invalidate_app_lists};
use crate::commands::exchange::{
    exchange_client, grant_exchange_mailbox_access, resolve_mail_scopes,
};
use crate::commands::permissions::{remove_declared_access, update_declared_access};
use crate::commands::sharepoint::convert_site_access_to_selected;
use crate::dto::UiError;
use crate::dto::exchange::ExchangeAccessResult;
use crate::dto::remediation::{RedundantPermissionsOutcome, RemediationOutcome};
use crate::dto::sharepoint::SiteScopeResult;
use crate::state::AppState;

/// Distinct keyIds of the app's expired certificates. A certificate can appear
/// as paired Sign/Verify entries sharing one keyId; `remove_key_credential`
/// drops every entry with that keyId, so we dedup to avoid a redundant second
/// PATCH (and an inflated removal count).
fn expired_cert_key_ids(app: &Application, now: Timestamp) -> Vec<String> {
    let mut ids: Vec<String> = app
        .key_credentials
        .iter()
        .filter(|c| is_expired(c.end_date_time, now))
        .map(|c| c.key_id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Removes every *currently-expired* secret and certificate from an app
/// registration. The expired set is recomputed from a fresh fetch (end date in
/// the past) — never the audit snapshot — so a credential rotated since the
/// audit ran is left untouched. Safe by construction: an expired credential
/// can't authenticate, so removing it can't break a working sign-in.
#[tauri::command]
pub async fn remediate_remove_expired_credentials(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
) -> Result<RemediationOutcome, UiError> {
    remediate_remove_expired_credentials_core(&state, &tenant_id, &object_id).await
}

/// The body of [`remediate_remove_expired_credentials`], over `&AppState` so the
/// handler tests drive the same code.
///
/// A credential that is already gone by the time its removal runs (another
/// admin, a concurrent run) answers `NotFound`. That is the end state this Fix
/// wants, so it is skipped — neither counted as removed nor allowed to stop the
/// loop. Any other failure still stops it.
pub(crate) async fn remediate_remove_expired_credentials_core(
    state: &AppState,
    tenant_id: &str,
    object_id: &str,
) -> Result<RemediationOutcome, UiError> {
    let client = state.graph_for(tenant_id);
    // Fail before any mutation if we can't read the live app — nothing changed,
    // so no cache bust is needed on this path.
    let app = client.get_application(object_id).await?;
    let now = Timestamp::now();

    let expired_secrets = expired_password_key_ids(&app, now);
    let expired_certs = expired_cert_key_ids(&app, now);

    let mut outcome = RemediationOutcome::default();
    let mut error: Option<UiError> = None;

    for key_id in &expired_secrets {
        match client.remove_password(object_id, key_id).await {
            Ok(()) => outcome.removed_secrets += 1,
            // Removed since the live read (another admin, a concurrent run):
            // already the end state this Fix wants, so skip it without counting
            // it or stopping the loop.
            Err(GraphError::NotFound(_)) => {}
            Err(e) => {
                error = Some(e.into());
                break;
            }
        }
    }
    if error.is_none() {
        for key_id in &expired_certs {
            match client.remove_key_credential(object_id, key_id).await {
                Ok(()) => outcome.removed_certificates += 1,
                // As above: already gone, and `remove_key_credential` sent no
                // PATCH for it.
                Err(GraphError::NotFound(_)) => {}
                Err(e) => {
                    error = Some(e.into());
                    break;
                }
            }
        }
    }

    // Any successful removal mutated this app's credentials, so its detail, the
    // apps list row, and the audit are stale and must refetch — but a credential
    // change can't touch the SP/name indexes, so use the tiered invalidation
    // (keeps them, avoiding a full-tenant re-scan). Deliberate exception to
    // "invalidate only on Ok": a *partial* success here is still a real write,
    // so we bust caches even when a later removal failed (but never when nothing
    // was removed).
    if outcome.total() > 0 {
        invalidate_app_credentials(&state.cache, tenant_id, object_id);
    }
    if let Some(e) = error {
        return Err(e);
    }
    Ok(outcome)
}

/// Confines an app's org-wide mailbox permissions (audit Rule 11) to specific
/// groups via Exchange RBAC for Applications. Delegates to the shared scoping
/// core (`grant_exchange_mailbox_access`), which re-resolves the live manifest,
/// assigns the scoped Exchange roles, and strips the org-wide Entra grants
/// **only for permissions whose scoped replacement landed** (grant-before-strip,
/// so the app is never left with no mailbox access) — and busts caches on Ok.
/// `permissions` is the specific mail values to scope (the audit's finding set,
/// which no one picked, so any other left org-wide is reported);
/// `groups` are the admin-chosen mailbox groups. Degrades to a `UiError` (e.g.
/// not an Exchange admin) which the modal surfaces.
#[tauri::command]
pub async fn remediate_scope_mailbox_access(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
    permissions: Vec<String>,
    groups: Vec<String>,
) -> Result<ExchangeAccessResult, UiError> {
    grant_exchange_mailbox_access(
        state,
        tenant_id,
        object_id,
        Some(permissions),
        groups,
        true,
        None,
    )
    .await
}

/// Converts an app's org-wide `Sites.*` access (audit Rule 12) to the
/// `Sites.Selected` model on admin-supplied site URLs. Resolves the service
/// principal from the live app, then delegates to the shared
/// `convert_site_access_to_selected` core, which grants per-site access before
/// stripping the broad grant (only if ≥1 site landed) and pre-acquires the
/// SharePoint token so a missing-consent rejection surfaces as `consent_required`
/// for the "Grant consent & retry" affordance.
#[tauri::command]
pub async fn remediate_scope_sharepoint_access(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
    site_urls: Vec<String>,
    role: String,
) -> Result<SiteScopeResult, UiError> {
    // The SP lookup below can answer from the client's cache; the proof keeps
    // that true however the reads ahead of it change.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    let graph = state.graph_for(&tenant_id);
    let app = graph.get_application(&object_id).await?;
    let sp = graph
        .get_service_principal_by_app_id(&app.app_id)
        .await?
        .ok_or_else(|| {
            UiError::not_found("sp", "no service principal exists for this application")
        })?;
    convert_site_access_to_selected(
        state,
        tenant_id,
        sp.id,
        // Rule 12's Fix always runs against a local app registration, so the
        // Sites.Selected it grants is declared there too.
        Some(object_id),
        app.app_id,
        app.display_name,
        site_urls,
        role,
        true,
    )
    .await
}

/// Disables sign-in for an *unused* app (audit DisableSignIn remediation) by
/// setting `accountEnabled: false` on its service principal — reversible any
/// time from the enterprise app's Overview toggle. Re-resolves the SP from the
/// live application (never the audit snapshot); an app with no SP has nothing
/// to disable and surfaces `not_found`. Busts the list caches on Ok (the flag
/// is on the enterprise list DTO and the shared SP index), mirroring
/// `set_enterprise_app_account_enabled`.
#[tauri::command]
pub async fn remediate_disable_sign_in(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
) -> Result<(), UiError> {
    // The SP lookup below can answer from the client's cache; the proof keeps
    // that true however the reads ahead of it change.
    crate::commands::session::prove_tenant_session(&state, &tenant_id)?;
    let client = state.graph_for(&tenant_id);
    let app = client.get_application(&object_id).await?;
    let sp = client
        .get_service_principal_by_app_id(&app.app_id)
        .await?
        .ok_or_else(|| {
            UiError::not_found("sp", "no service principal exists for this application")
        })?;
    let body = serde_json::json!({ "accountEnabled": false });
    client.patch_service_principal(&sp.id, &body).await?;
    invalidate_app_lists(&state.cache, &tenant_id);
    Ok(())
}

/// One planned removal for the redundant-permissions fix: a narrower declared
/// permission whose coverage by a broader sibling on the *same resource* was
/// re-verified against live state. `assignment_id` is the narrower permission's
/// live appRoleAssignment, when granted.
struct RedundantRemoval {
    resource_app_id: String,
    value: String,
    permission_id: String,
    assignment_id: Option<String>,
}

/// Plans which declared permissions the redundant-permissions fix may remove.
/// Pure so the safety rules are unit-testable without a Graph client.
///
/// Inputs are keyed by the manifest's `resource_app_id`: `role_indexes` maps
/// each resolvable resource's appRole id → permission value, `granted` maps the
/// app SP's live appRoleAssignments on that resource (appRole id → assignment
/// id). A resource missing from `role_indexes` is skipped — its values can't be
/// classified.
///
/// Safety rules (stricter than audit Rule 18, which flattens across resources):
/// - The broader covering permission must be declared on the **same** resource
///   (`Mail.Read` on Exchange Online is not covered by Graph's `Mail.ReadWrite`).
/// - A **granted** narrower permission is removable only while a covering
///   broader permission is also granted — a declared-but-ungranted broader
///   doesn't authorize anything, so removing the narrower grant would break the
///   app. Such values land in `skipped` (second return).
/// - An **ungranted** narrower declaration is removable whenever the broader is
///   declared: declarations authorize nothing, so nothing live can break.
/// - A broader permission that is itself **confined** (Exchange RBAC / a legacy
///   Application Access Policy) covers nothing org-wide, so it cannot justify
///   removing the narrower one. `broader_is_confined` is the same veto the
///   scorer applies in `redundant_app_permissions`. A value whose every
///   covering permission is vetoed lands in `skipped` too — granted or not,
///   since a confined broader does not cover it.
///
/// That last rule is why the veto is a parameter rather than the scorer's
/// business alone. The scorer refuses to flag `Mail.Read` when the covering
/// `Mail.ReadWrite` is confined to a handful of mailboxes — correctly, since the
/// confined grant does not cover an org-wide read. The handler re-plans from
/// live state by design (a grant scoped since the audit ran must be honoured),
/// but re-planning without the veto meant the Fix would remove a permission the
/// finding never offered to remove: an operator clicking "Remove 1 redundant
/// permission" on some *other* row's finding could revoke live, uncovered
/// mailbox access. Re-planning has to reproduce the scorer's whole decision, not
/// the convenient half of it.
fn plan_redundant_removals(
    required: &[RequiredResourceAccess],
    role_indexes: &HashMap<String, HashMap<String, String>>,
    granted: &HashMap<String, HashMap<String, String>>,
    broader_is_confined: impl Fn(&str, &str) -> bool,
) -> (Vec<RedundantRemoval>, Vec<String>) {
    let empty = HashMap::new();
    let mut removals = Vec::new();
    let mut skipped = Vec::new();
    for resource in required {
        let Some(index) = role_indexes.get(&resource.resource_app_id) else {
            continue;
        };
        let grants = granted.get(&resource.resource_app_id).unwrap_or(&empty);
        let declared: Vec<(&str, &str)> = resource
            .resource_access
            .iter()
            .filter(|a| a.r#type == "Role")
            .filter_map(|a| index.get(&a.id).map(|v| (a.id.as_str(), v.as_str())))
            .collect();
        let value_to_id: HashMap<&str, &str> = declared.iter().map(|(id, v)| (*v, *id)).collect();
        for (id, value) in &declared {
            let covering: Vec<&str> = subsuming_app_permissions(value)
                .iter()
                .copied()
                .filter(|b| value_to_id.contains_key(*b))
                .collect();
            if covering.is_empty() {
                // Not redundant at all — nothing to remove, nothing to report.
                continue;
            }
            let broaders: Vec<&str> = covering
                .into_iter()
                .filter(|b| !broader_is_confined(&resource.resource_app_id, b))
                .collect();
            if broaders.is_empty() {
                // Every covering permission is confined, or its verdict is
                // unknown (fail closed): the value is kept, and reported so —
                // a silent drop reads as "nothing to remove" while the finding
                // and the permission both remain.
                skipped.push((*value).to_string());
                continue;
            }
            let assignment_id = grants.get(*id).cloned();
            if assignment_id.is_some()
                && !broaders.iter().any(|b| grants.contains_key(value_to_id[b]))
            {
                skipped.push((*value).to_string());
                continue;
            }
            removals.push(RedundantRemoval {
                resource_app_id: resource.resource_app_id.clone(),
                value: (*value).to_string(),
                permission_id: (*id).to_string(),
                assignment_id,
            });
        }
    }
    (removals, skipped)
}

/// Removes an app's *redundant* application permissions (audit Rule 18) —
/// narrower permissions whose access a broader permission on the same resource
/// already fully covers (e.g. `Mail.Read` alongside `Mail.ReadWrite`). The
/// removable set is re-planned from a fresh manifest + live appRoleAssignments
/// (see [`plan_redundant_removals`]) — never the audit snapshot — so a grant
/// revoked or scoped since the audit ran flips the affected value to `skipped`
/// instead of being removed. Safe by construction: a narrower grant is revoked
/// only while a covering broader grant is live, and Graph authorizes app-only
/// calls by the union of granted roles, so every call the narrower permission
/// authorized still succeeds.
///
/// Per narrower permission: revoke the appRoleAssignment (when granted), then
/// drop the declaration from `requiredResourceAccess` in one trailing patch.
/// Grant-revocation errors stop further revocations, but declarations whose
/// grants were already revoked are still patched out — a revoked grant with a
/// lingering declaration is the inconsistent state to avoid. Idempotent: a
/// re-run finds nothing left to remove.
#[tauri::command]
pub async fn remediate_remove_redundant_permissions(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
) -> Result<RedundantPermissionsOutcome, UiError> {
    remediate_remove_redundant_permissions_core(&state, &tenant_id, &object_id).await
}

/// The body of [`remediate_remove_redundant_permissions`], over `&AppState` so
/// the bulk path and the handler tests drive the same code.
pub(crate) async fn remediate_remove_redundant_permissions_core(
    state: &AppState,
    tenant_id: &str,
    object_id: &str,
) -> Result<RedundantPermissionsOutcome, UiError> {
    let client = state.graph_for(tenant_id);
    // Fail before any mutation if the live app can't be read.
    let app = client.get_application(object_id).await?;

    // Resolve each declared resource's appRole id → value index (+ the resource
    // SP object id, which is what appRoleAssignments key their resource by). A
    // resource that can't be resolved is skipped by the planner.
    let mut role_indexes: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut resource_sp_ids: HashMap<String, String> = HashMap::new();
    // Batch-prewarm the resource SPs (one $batch POST per 20) so the resolve
    // loop below hits the Permissions cache instead of one sequential GET per
    // declared resource — the same optimization the admin-consent grant path
    // already applies before its identical loop. Best-effort: a batch failure
    // degrades to the per-resource lookups, and their failure handling is
    // unchanged.
    let resource_app_ids: Vec<String> = app
        .required_resource_access
        .iter()
        .map(|r| r.resource_app_id.clone())
        .collect();
    client.prewarm_resource_sps(&resource_app_ids).await;
    for resource in &app.required_resource_access {
        if role_indexes.contains_key(&resource.resource_app_id) {
            continue;
        }
        if let Ok(Some(sp)) = client.resolve_resource_sp(&resource.resource_app_id).await {
            role_indexes.insert(
                resource.resource_app_id.clone(),
                sp.app_roles
                    .iter()
                    .map(|r| (r.id.clone(), r.value.clone()))
                    .collect(),
            );
            resource_sp_ids.insert(resource.resource_app_id.clone(), sp.id);
        }
    }

    // The app SP's live grants. Must not be swallowed: with the granted set
    // unknown, the planner would misread a granted narrower permission as a
    // declaration-only one. No SP at all ⇒ genuinely nothing granted.
    let sp = client.get_service_principal_by_app_id(&app.app_id).await?;
    let mut granted: HashMap<String, HashMap<String, String>> = HashMap::new();
    let sp_id = match sp {
        Some(sp) => {
            let assignments = client.list_app_role_assignments(&sp.id).await?;
            for (resource_app_id, resource_sp_id) in &resource_sp_ids {
                granted.insert(
                    resource_app_id.clone(),
                    assignments
                        .iter()
                        .filter(|a| a.resource_id == *resource_sp_id)
                        .map(|a| (a.app_role_id.clone(), a.id.clone()))
                        .collect(),
                );
            }
            Some(sp.id)
        }
        None => None,
    };

    // The scorer's `broader_is_confined` veto, reproduced against live state.
    //
    // Only Exchange-scopable Graph mail permissions can be confined, and only
    // `mail_scopes` knows whether they are — exactly the gate
    // `AppPermissions::scope_mechanism` applies. Anything else is unconfinable,
    // so it can never veto.
    //
    // FAIL CLOSED on `Unknown` and on Exchange being unreachable: "we could not
    // determine whether the covering permission is confined" must skip the
    // removal, not permit it. Permitting it is how a Fix removes live,
    // uncovered mailbox access; skipping it costs the operator a re-run once
    // Exchange answers, and the value shows up in `skipped` saying so.
    let mail_scopes: HashMap<String, MailPermissionScope> = match exchange_client(state, tenant_id)
    {
        Ok(exo) => {
            // Every declared application permission its OWN resource maps
            // to an Exchange role — Graph's mail family and the EWS scope on
            // Office 365 Exchange Online — as the `(value, role)` pairs the
            // resolver takes. The same resource-aware gate
            // `broader_is_confined` applies below, so the two agree on what
            // a verdict can exist for.
            let scopable: Vec<ScopableMailPermission> = app
                .required_resource_access
                .iter()
                .flat_map(|r| {
                    role_indexes
                        .get(&r.resource_app_id)
                        .into_iter()
                        .flat_map(move |ix| {
                            r.resource_access
                                .iter()
                                .filter(|a| a.r#type == "Role")
                                .filter_map(move |a| ix.get(&a.id))
                                .filter_map(move |value| {
                                    ScopableMailPermission::on_resource(&r.resource_app_id, value)
                                })
                        })
                })
                .collect();
            resolve_mail_scopes(&exo, &app.app_id, &scopable, &HashSet::new(), false)
                .await
                .unwrap_or_default()
        }
        Err(_) => HashMap::new(),
    };
    let broader_is_confined = |resource_app_id: &str, broader: &str| {
        if !is_scopable_exchange_resource_permission(Some(resource_app_id), broader) {
            return false;
        }
        !matches!(mail_scopes.get(broader), Some(MailPermissionScope::OrgWide))
    };

    let (plan, skipped) = plan_redundant_removals(
        &app.required_resource_access,
        &role_indexes,
        &granted,
        broader_is_confined,
    );

    let mut outcome = RedundantPermissionsOutcome {
        removed: Vec::new(),
        skipped,
    };
    let mut error: Option<UiError> = None;
    let mut declarations_to_drop: Vec<&RedundantRemoval> = Vec::new();
    let mut grants_revoked = false;

    for removal in &plan {
        match (&removal.assignment_id, &sp_id) {
            (Some(assignment_id), Some(sp_id)) => {
                match client
                    .remove_app_role_assignment(sp_id, assignment_id)
                    .await
                {
                    Ok(()) => {
                        grants_revoked = true;
                        declarations_to_drop.push(removal);
                    }
                    Err(e) => {
                        error = Some(e.into());
                        break;
                    }
                }
            }
            _ => declarations_to_drop.push(removal),
        }
    }

    // One trailing manifest patch for every narrower permission whose grant is
    // gone (just revoked, or never granted).
    let mut undeclared = false;
    if !declarations_to_drop.is_empty() {
        let written = update_declared_access(&client, object_id, |next| {
            let mut changed = false;
            for removal in &declarations_to_drop {
                changed |= remove_declared_access(
                    next,
                    &removal.resource_app_id,
                    &removal.permission_id,
                    Some("Role"),
                );
            }
            changed
        })
        .await;
        match written {
            // Also when someone else had just taken them out.
            Ok(_) => {
                undeclared = true;
                outcome.removed = declarations_to_drop
                    .iter()
                    .map(|r| r.value.clone())
                    .collect();
            }
            Err(e) => {
                if error.is_none() {
                    error = Some(e.into());
                }
            }
        }
    }

    // The expiry of a permission no longer held must not pass to a later grant
    // of it, whether this run revoked it or it was gone already. After the
    // manifest write: the prune keeps a passed expiry while it is declared.
    if (grants_revoked || undeclared)
        && let Some(sp_id) = &sp_id
    {
        crate::commands::grant_expiry::prune_unheld_expiries(state, tenant_id, sp_id).await;
    }

    // Same deliberate exception as remove-expired-credentials: a partial success
    // still mutated live state, so bust caches even on the error path (but never
    // when nothing changed).
    if grants_revoked || undeclared {
        super::applications::invalidate_app_detail_state(&state.cache, tenant_id);
    }
    if let Some(e) = error {
        return Err(e);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use azapptoolkit_core::models::KeyCredential;
    use jiff::{SignedDuration, Timestamp};

    fn now() -> Timestamp {
        str::parse::<Timestamp>("2026-01-01T00:00:00Z").unwrap()
    }

    fn cert(key_id: &str, end: Option<Timestamp>) -> KeyCredential {
        KeyCredential {
            key_id: key_id.into(),
            end_date_time: end,
            ..Default::default()
        }
    }

    #[test]
    fn dedups_paired_certificate_entries() {
        // A cert with Sign + Verify entries shares one keyId; expired once → one id.
        let app = Application {
            key_credentials: vec![
                cert("cert-a", Some(now() - SignedDuration::from_hours(5 * 24))),
                cert("cert-a", Some(now() - SignedDuration::from_hours(5 * 24))),
                cert("cert-b", Some(now() + SignedDuration::from_hours(5 * 24))), // still valid
            ],
            ..Default::default()
        };
        assert_eq!(expired_cert_key_ids(&app, now()), vec!["cert-a"]);
    }

    // ---------------- redundant-permissions planner ----------------

    use azapptoolkit_core::models::ResourceAccess;

    const GRAPH: &str = "00000003-0000-0000-c000-000000000000";

    /// Manifest with Role entries on one resource; ids derive from values.
    fn declared(resource: &str, values: &[&str]) -> RequiredResourceAccess {
        RequiredResourceAccess {
            resource_app_id: resource.into(),
            resource_access: values
                .iter()
                .map(|v| ResourceAccess {
                    id: format!("id-{v}"),
                    r#type: "Role".into(),
                })
                .collect(),
        }
    }

    /// Role index for `resource` matching `declared`'s id scheme.
    fn index(resource: &str, values: &[&str]) -> HashMap<String, HashMap<String, String>> {
        let mut m = HashMap::new();
        m.insert(
            resource.to_string(),
            values
                .iter()
                .map(|v| (format!("id-{v}"), v.to_string()))
                .collect(),
        );
        m
    }

    /// Live grants on `resource` for the given values (assignment id = `a-{value}`).
    fn grants(resource: &str, values: &[&str]) -> HashMap<String, HashMap<String, String>> {
        let mut m = HashMap::new();
        m.insert(
            resource.to_string(),
            values
                .iter()
                .map(|v| (format!("id-{v}"), format!("a-{v}")))
                .collect(),
        );
        m
    }

    #[test]
    fn plan_removes_granted_narrower_when_broader_grant_is_live() {
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let idx = index(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let granted = grants(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let (plan, skipped) = plan_redundant_removals(&required, &idx, &granted, |_, _| false);
        assert!(skipped.is_empty());
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].value, "Mail.Read");
        assert_eq!(plan[0].permission_id, "id-Mail.Read");
        assert_eq!(plan[0].assignment_id.as_deref(), Some("a-Mail.Read"));
    }

    #[test]
    fn plan_skips_granted_narrower_when_broader_is_declared_only() {
        // The broader permission lost its grant (e.g. scoped via Exchange RBAC,
        // which strips the org-wide Entra grant): the narrower grant is now
        // load-bearing and must be kept.
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let idx = index(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let granted = grants(GRAPH, &["Mail.Read"]);
        let (plan, skipped) = plan_redundant_removals(&required, &idx, &granted, |_, _| false);
        assert!(plan.is_empty());
        assert_eq!(skipped, vec!["Mail.Read".to_string()]);
    }

    #[test]
    fn plan_removes_ungranted_narrower_declaration() {
        // Neither permission granted: a declaration authorizes nothing, so the
        // redundant narrower one is removable with no assignment to revoke.
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let idx = index(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let (plan, skipped) =
            plan_redundant_removals(&required, &idx, &HashMap::new(), |_, _| false);
        assert!(skipped.is_empty());
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].value, "Mail.Read");
        assert!(plan[0].assignment_id.is_none());
    }

    #[test]
    fn plan_requires_broader_on_the_same_resource() {
        // Graph's Mail.ReadWrite does not cover Exchange Online's Mail.Read —
        // subsumption never pairs across resources.
        let exo = "00000002-0000-0ff1-ce00-000000000000";
        let required = vec![
            declared(GRAPH, &["Mail.ReadWrite"]),
            declared(exo, &["Mail.Read"]),
        ];
        let mut idx = index(GRAPH, &["Mail.ReadWrite"]);
        idx.extend(index(exo, &["Mail.Read"]));
        let (plan, skipped) =
            plan_redundant_removals(&required, &idx, &HashMap::new(), |_, _| false);
        assert!(
            plan.is_empty(),
            "cross-resource pair must not plan a removal"
        );
        assert!(skipped.is_empty());
    }

    #[test]
    fn plan_skips_unresolvable_resources_and_non_subsumed_values() {
        // No role index for the resource → values can't be classified → skip.
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let (plan, skipped) =
            plan_redundant_removals(&required, &HashMap::new(), &HashMap::new(), |_, _| false);
        assert!(plan.is_empty());
        assert!(skipped.is_empty());

        // Sites.Selected is never planned for removal, even under FullControl.
        let required = vec![declared(
            GRAPH,
            &["Sites.FullControl.All", "Sites.Selected"],
        )];
        let idx = index(GRAPH, &["Sites.FullControl.All", "Sites.Selected"]);
        let granted = grants(GRAPH, &["Sites.FullControl.All", "Sites.Selected"]);
        let (plan, _) = plan_redundant_removals(&required, &idx, &granted, |_, _| false);
        assert!(plan.is_empty());
    }

    #[test]
    fn plan_reports_a_narrower_whose_only_cover_is_vetoed_as_skipped() {
        // Mail.ReadWrite is confined (Exchange RBAC, or its verdict unknown):
        // it covers no org-wide read, so Mail.Read stays — and says so.
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let idx = index(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let granted = grants(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let (plan, skipped) =
            plan_redundant_removals(&required, &idx, &granted, |_, b| b == "Mail.ReadWrite");
        assert!(plan.is_empty());
        assert_eq!(skipped, vec!["Mail.Read".to_string()]);
    }

    #[test]
    fn a_veto_never_plans_a_removal() {
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let idx = index(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);

        // Granted: the narrower grant is load-bearing once its cover is vetoed.
        let granted = grants(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let (plan, skipped) = plan_redundant_removals(&required, &idx, &granted, |_, _| true);
        assert!(plan.is_empty());
        assert_eq!(skipped, vec!["Mail.Read".to_string()]);

        // Declaration-only: a confined broader covers nothing either, so the
        // narrower declaration is not redundant and stays (fail closed).
        let (plan, skipped) =
            plan_redundant_removals(&required, &idx, &HashMap::new(), |_, _| true);
        assert!(plan.is_empty());
        assert_eq!(skipped, vec!["Mail.Read".to_string()]);
    }

    #[test]
    fn the_veto_is_asked_about_the_resource_and_the_broader() {
        let required = vec![declared(GRAPH, &["Mail.ReadWrite", "Mail.Read"])];
        let idx = index(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let granted = grants(GRAPH, &["Mail.ReadWrite", "Mail.Read"]);
        let asked = std::cell::RefCell::new(Vec::<(String, String)>::new());
        let _ = plan_redundant_removals(&required, &idx, &granted, |r, b| {
            asked.borrow_mut().push((r.to_string(), b.to_string()));
            false
        });
        assert_eq!(
            asked.into_inner(),
            vec![(GRAPH.to_string(), "Mail.ReadWrite".to_string())]
        );
    }

    // ---------------- redundant-permissions handler ----------------

    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TENANT: &str = "tenant-1";
    const OBJECT: &str = "obj-1";

    async fn mock_get(
        server: &MockServer,
        at: &str,
        filter: Option<&str>,
        body: serde_json::Value,
    ) {
        let mut mock = Mock::given(method("GET")).and(path(at));
        if let Some(f) = filter {
            mock = mock.and(query_param("$filter", f));
        }
        mock.respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_non_exchange_admin_gets_the_vetoed_value_back_as_skipped() {
        let server = MockServer::start().await;
        mock_get(
            &server,
            &format!("/v1.0/applications/{OBJECT}"),
            None,
            serde_json::json!({
                "id": OBJECT,
                "appId": "app-1",
                "displayName": "App One",
                "requiredResourceAccess": [{
                    "resourceAppId": GRAPH,
                    "resourceAccess": [
                        {"id": "id-Mail.ReadWrite", "type": "Role"},
                        {"id": "id-Mail.Read", "type": "Role"}
                    ]
                }]
            }),
        )
        .await;
        mock_get(
            &server,
            "/v1.0/servicePrincipals",
            Some(&format!("appId eq '{GRAPH}'")),
            serde_json::json!({"value": [{
                "id": "sp-graph",
                "appId": GRAPH,
                "displayName": "Microsoft Graph",
                "appRoles": [
                    {"id": "id-Mail.ReadWrite", "allowedMemberTypes": ["Application"],
                     "displayName": "Read and write mail", "value": "Mail.ReadWrite"},
                    {"id": "id-Mail.Read", "allowedMemberTypes": ["Application"],
                     "displayName": "Read mail", "value": "Mail.Read"}
                ]
            }]}),
        )
        .await;
        mock_get(
            &server,
            "/v1.0/servicePrincipals",
            Some("appId eq 'app-1'"),
            serde_json::json!({"value": [{"id": "sp-app", "appId": "app-1"}]}),
        )
        .await;
        mock_get(
            &server,
            "/v1.0/servicePrincipals/sp-app/appRoleAssignments",
            None,
            serde_json::json!({"value": [
                {"id": "a-rw", "principalId": "sp-app", "resourceId": "sp-graph",
                 "appRoleId": "id-Mail.ReadWrite"},
                {"id": "a-r", "principalId": "sp-app", "resourceId": "sp-graph",
                 "appRoleId": "id-Mail.Read"}
            ]}),
        )
        .await;
        // POST $batch (the resource-SP prewarm) is left unmocked: it is
        // best-effort and degrades to the per-resource GET above.

        // `for_test` has no signed-in tenant context, so `exchange_client`
        // fails — exactly an operator Exchange can't answer for. Every Graph
        // mail verdict is then unknown, and unknown vetoes (fail closed).
        let state = AppState::for_test(TENANT, &server.uri());
        let outcome = remediate_remove_redundant_permissions_core(&state, TENANT, OBJECT)
            .await
            .expect("the reads are mocked");

        assert!(outcome.removed.is_empty());
        assert_eq!(
            outcome.skipped,
            vec!["Mail.Read".to_string()],
            "a vetoed value must come back as skipped, not vanish"
        );
        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            requests
                .iter()
                .all(|r| r.method.as_str() != "DELETE" && r.method.as_str() != "PATCH"),
            "a vetoed plan must mutate nothing"
        );
    }

    const BROAD: &str = "7ab1d382-f21e-4acd-a863-ba3e13f7da61";
    const NARROW: &str = "df021288-bdef-4463-88db-98f22de89214";

    /// Runs the Fix on an app declaring `Directory.Read.All` ([`BROAD`], held)
    /// and `User.Read.All` ([`NARROW`], held when `narrow_held`), the latter
    /// tagged to expire on `expiry`. `declared_meanwhile` joins the manifest
    /// after the Fix's first read of the app. The manifest and the tag must
    /// each be written once, the manifest without [`NARROW`].
    async fn fix_a_redundant_permission(
        narrow_held: bool,
        expiry: &str,
        declared_meanwhile: Option<&str>,
    ) -> Vec<wiremock::Request> {
        let server = MockServer::start().await;
        let access = |ids: &[&str]| {
            let access: Vec<serde_json::Value> = ids
                .iter()
                .map(|id| serde_json::json!({"id": id, "type": "Role"}))
                .collect();
            serde_json::json!([{"resourceAppId": GRAPH, "resourceAccess": access}])
        };
        let app = |ids: &[&str]| {
            serde_json::json!({
                "id": OBJECT, "appId": "app-1", "displayName": "App One",
                "requiredResourceAccess": access(ids)
            })
        };
        let mut before_write = vec![BROAD, NARROW];
        before_write.extend(declared_meanwhile);
        let mut written = vec![BROAD];
        written.extend(declared_meanwhile);
        let get_app = format!("/v1.0/applications/{OBJECT}");
        for ids in [&[BROAD, NARROW][..], &before_write] {
            Mock::given(method("GET"))
                .and(path(get_app.as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(app(ids)))
                .up_to_n_times(1)
                .mount(&server)
                .await;
        }
        mock_get(&server, &get_app, None, app(&written)).await;
        mock_get(
            &server,
            "/v1.0/servicePrincipals",
            Some(&format!("appId eq '{GRAPH}'")),
            serde_json::json!({"value": [{
                "id": "sp-graph", "appId": GRAPH, "displayName": "Microsoft Graph",
                "appRoles": [
                    {"id": BROAD, "allowedMemberTypes": ["Application"],
                     "displayName": "Read directory data", "value": "Directory.Read.All"},
                    {"id": NARROW, "allowedMemberTypes": ["Application"],
                     "displayName": "Read all users", "value": "User.Read.All"}
                ]
            }]}),
        )
        .await;
        mock_get(
            &server,
            "/v1.0/servicePrincipals",
            Some("appId eq 'app-1'"),
            serde_json::json!({"value": [{"id": "sp-app", "appId": "app-1"}]}),
        )
        .await;
        let row = |id: &str, role: &str| {
            serde_json::json!({"id": id, "principalId": "sp-app", "resourceId": "sp-graph",
                               "appRoleId": role})
        };
        let grants = "/v1.0/servicePrincipals/sp-app/appRoleAssignments";
        if narrow_held {
            Mock::given(method("GET"))
                .and(path(grants))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"value": [row("a-broad", BROAD), row("a-narrow", NARROW)]}),
                ))
                .up_to_n_times(1)
                .mount(&server)
                .await;
        }
        mock_get(
            &server,
            grants,
            None,
            serde_json::json!({"value": [row("a-broad", BROAD)]}),
        )
        .await;
        mock_get(
            &server,
            "/v1.0/applications",
            Some("appId eq 'app-1'"),
            serde_json::json!({"value": [{"id": OBJECT, "appId": "app-1"}]}),
        )
        .await;
        let tag = format!("azapptoolkit:grantExpiry:v1|{GRAPH}|{NARROW}|{expiry}");
        mock_get(
            &server,
            "/v1.0/servicePrincipals/sp-app",
            None,
            serde_json::json!({"id": "sp-app", "appId": "app-1", "tags": [tag]}),
        )
        .await;
        Mock::given(method("DELETE"))
            .and(path(format!("{grants}/a-narrow")))
            .respond_with(ResponseTemplate::new(204))
            .expect(u64::from(narrow_held))
            .mount(&server)
            .await;
        for (at, body) in [
            (
                get_app.as_str(),
                serde_json::json!({"requiredResourceAccess": access(&written)}),
            ),
            (
                "/v1.0/servicePrincipals/sp-app",
                serde_json::json!({"tags": []}),
            ),
        ] {
            Mock::given(method("PATCH"))
                .and(path(at))
                .and(wiremock::matchers::body_json(body))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(&server)
                .await;
        }

        let state = AppState::for_test(TENANT, &server.uri());
        let outcome = remediate_remove_redundant_permissions_core(&state, TENANT, OBJECT)
            .await
            .expect("every step is mocked");
        assert_eq!(outcome.removed, vec!["User.Read.All".to_string()]);
        server.received_requests().await.unwrap_or_default()
    }

    /// The prune keeps a passed expiry while its permission is declared, so
    /// this Fix, which undeclares it, prunes only after the manifest write.
    #[tokio::test]
    async fn the_redundant_fix_prunes_expiries_after_its_manifest_write() {
        // Long past, because the Fix prunes at the real clock.
        let requests = fix_a_redundant_permission(true, "2020-01-01", None).await;
        let at = |verb: &str, path: &str| {
            requests
                .iter()
                .position(|r| r.method.as_str() == verb && r.url.path() == path)
                .unwrap_or_else(|| panic!("no {verb} {path}"))
        };
        let manifest = at("PATCH", &format!("/v1.0/applications/{OBJECT}"));
        assert!(manifest < at("GET", "/v1.0/applications"));
        assert!(manifest < at("PATCH", "/v1.0/servicePrincipals/sp-app"));
    }

    /// A grant already gone before the Fix ran leaves its expiry behind. Once
    /// undeclared too, that must go, or a later permanent grant inherits it.
    #[tokio::test]
    async fn the_redundant_fix_prunes_the_expiry_of_a_grant_already_gone() {
        fix_a_redundant_permission(false, "2999-01-01", None).await;
    }

    /// The manifest PATCH writes the whole collection back, so it starts from
    /// a fresh read: a permission declared while the Fix ran stays.
    #[tokio::test]
    async fn the_redundant_fix_keeps_a_permission_declared_while_it_ran() {
        let meanwhile = "e1fe6dd8-ba31-4d61-89e7-88639da4683d";
        fix_a_redundant_permission(true, "2020-01-01", Some(meanwhile)).await;
    }

    // ---------------- expired-credentials handler ----------------
    //
    // An expired `endDateTime` must be past "now" by more than a whole day
    // (`audit::is_expired`), so the fixtures use dates years from the wall clock.

    use crate::commands::test_support::{
        detail_cached, indexes_intact, mock_state, sample_app_json, seed_indexes_and_detail,
    };
    use wiremock::matchers::body_partial_json;

    const EXPIRED: &str = "2020-01-01T00:00:00Z";

    /// `sample_app_json()` carrying the given expired secrets and certificates.
    fn app_with_expired(secrets: &[&str], certs: &[&str]) -> serde_json::Value {
        let mut app = sample_app_json();
        app["passwordCredentials"] = secrets
            .iter()
            .map(|k| serde_json::json!({"keyId": k, "endDateTime": EXPIRED}))
            .collect();
        app["keyCredentials"] = certs
            .iter()
            .map(|k| serde_json::json!({"keyId": k, "endDateTime": EXPIRED}))
            .collect();
        app
    }

    async fn mount_app(server: &MockServer, app: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJECT}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(app))
            .mount(server)
            .await;
    }

    async fn mount_remove_password(server: &MockServer, key_id: &str, status: u16) {
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/applications/{OBJECT}/removePassword")))
            .and(body_partial_json(serde_json::json!({ "keyId": key_id })))
            .respond_with(ResponseTemplate::new(status))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn an_already_removed_certificate_is_skipped_and_not_counted() {
        let (server, state) = mock_state(TENANT).await;
        mount_app(&server, app_with_expired(&[], &["c1"])).await;
        // `remove_key_credential`'s live re-read (`$select=keyCredentials`,
        // which `get_application`'s longer `$select` does not match): another
        // admin removed the certificate since the Fix read the app.
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJECT}")))
            .and(query_param("$select", "keyCredentials"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"keyCredentials": []})),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJECT}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        seed_indexes_and_detail(&state, TENANT, OBJECT);

        let out = remediate_remove_expired_credentials_core(&state, TENANT, OBJECT)
            .await
            .expect("an already-gone certificate is the end state, not a failure");
        assert_eq!(out.removed_certificates, 0, "nothing was removed");
        assert_eq!(out.total(), 0);
        assert!(
            detail_cached(&state, TENANT, OBJECT),
            "nothing was written, so nothing is busted"
        );
        assert!(indexes_intact(&state, TENANT));
    }

    #[tokio::test]
    async fn a_vanished_secret_is_skipped_and_the_rest_are_removed() {
        let (server, state) = mock_state(TENANT).await;
        mount_app(&server, app_with_expired(&["s1", "s2"], &[])).await;
        mount_remove_password(&server, "s1", 404).await;
        mount_remove_password(&server, "s2", 204).await;
        seed_indexes_and_detail(&state, TENANT, OBJECT);

        let out = remediate_remove_expired_credentials_core(&state, TENANT, OBJECT)
            .await
            .expect("a vanished secret must not stop the Fix");
        assert_eq!(out.removed_secrets, 1, "only s2 was actually removed");
        assert!(
            !detail_cached(&state, TENANT, OBJECT),
            "s2 WAS removed, so the credential list changed"
        );
        assert!(
            indexes_intact(&state, TENANT),
            "a credential-only removal must keep both tenant-wide indexes"
        );
    }

    #[tokio::test]
    async fn a_non_404_failure_still_stops_the_fix() {
        let (server, state) = mock_state(TENANT).await;
        mount_app(&server, app_with_expired(&["s1"], &["c1"])).await;
        mount_remove_password(&server, "s1", 403).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJECT}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        seed_indexes_and_detail(&state, TENANT, OBJECT);

        let err = remediate_remove_expired_credentials_core(&state, TENANT, OBJECT)
            .await
            .expect_err("a 403 is a real failure");
        assert_eq!(err.code, "forbidden");
        assert!(
            detail_cached(&state, TENANT, OBJECT),
            "nothing was removed, so nothing is busted"
        );
        assert!(indexes_intact(&state, TENANT));
    }
}
