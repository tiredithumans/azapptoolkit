use tauri::State;

use azapptoolkit_core::models::AppRoleAssignment;
use azapptoolkit_graph::GraphError;

use crate::commands::applications::invalidate_app_detail_state;
use crate::dto::UiError;
use crate::dto::permissions::DowngradeOutcome;
use crate::state::AppState;

use super::manifest::{swap_declared_role, update_declared_access};

/// Replaces a broad application permission with a documented narrower
/// alternative (the least-privilege "Downgrade…" action; pairs come from
/// `azapptoolkit_core::audit::downgrade_alternatives` and the request is
/// re-validated against that table). NOT safe by construction — the narrower
/// permission only suffices if the app never uses the broader capability — so
/// the UI presents it as an admin-judged choice; this command just makes the
/// chosen swap atomic-ish and non-stranding:
///
/// 1. Grant the narrower appRoleAssignment **before** revoking the broad one
///    (grant-before-strip, as the Exchange/SharePoint scoping cores do), so a
///    mid-flight failure leaves the app with extra access, never none.
/// 2. Swap the `requiredResourceAccess` declaration in one trailing patch.
///
/// Idempotent: a broad permission already gone (re-run, stale UI) is a no-op
/// success with every outcome flag `false`.
#[tauri::command]
pub async fn downgrade_application_permission(
    state: State<'_, AppState>,
    tenant_id: String,
    object_id: String,
    resource_app_id: String,
    broad_value: String,
    narrow_value: String,
) -> Result<DowngradeOutcome, UiError> {
    let client = state.graph_for(&tenant_id);
    let (outcome, error, swap) = downgrade_application_permission_core(
        &client,
        &object_id,
        &resource_app_id,
        &broad_value,
        &narrow_value,
    )
    .await?;
    // The broad grant's expiry moves onto the narrower grant made here.
    if let Some(swap) = &swap {
        crate::commands::grant_expiry::carry_expiry(&state, &tenant_id, &resource_app_id, swap)
            .await;
    }

    if outcome.narrow_granted || outcome.broad_revoked || outcome.declaration_swapped {
        invalidate_app_detail_state(&state.cache, &tenant_id);
    }
    if let Some(e) = error {
        return Err(e);
    }
    Ok(outcome)
}

/// True when `narrow_value` is a documented narrower alternative of
/// `broad_value`.
///
/// The request arrives from the UI, so it is re-validated here rather than
/// trusted: the pair table is the only thing that makes this action a
/// *downgrade* rather than an arbitrary permission swap.
fn is_documented_downgrade(broad_value: &str, narrow_value: &str) -> bool {
    azapptoolkit_core::audit::downgrade_alternatives(broad_value).contains(&narrow_value)
}

/// What a downgrade changed on a service principal's grants, and so where the
/// broad grant's expiry goes (`grant_expiry::carry_expiry`).
pub(crate) struct RoleSwap {
    pub sp_object_id: String,
    pub from_role: String,
    pub to_role: String,
    /// `to_role` was granted by this downgrade. `false`: already held, so its
    /// own expiry (or having none) stands.
    pub narrow_granted: bool,
    /// `from_role` is neither held nor declared any more. `false`: its revoke
    /// or the manifest write failed, so it keeps its expiry too, or "Grant
    /// admin consent" could bring it back with no date.
    pub broad_ended: bool,
}

/// Shared core of [`downgrade_application_permission`]: grant-before-strip, then
/// the declaration swap. No `State`, no cache side effects.
///
/// Returns `(outcome, error, swap)` rather than `Result<outcome>` because a failure
/// *after* the first mutation still has real writes to report — the caller must
/// invalidate on the partial success before surfacing the error, which is
/// exactly the ordering the command layer used to inline.
pub(crate) async fn downgrade_application_permission_core(
    client: &azapptoolkit_graph::GraphClient,
    object_id: &str,
    resource_app_id: &str,
    broad_value: &str,
    narrow_value: &str,
) -> Result<(DowngradeOutcome, Option<UiError>, Option<RoleSwap>), UiError> {
    if !is_documented_downgrade(broad_value, narrow_value) {
        return Err(UiError::validation(
            "not_a_downgrade",
            format!("{narrow_value} is not a documented narrower alternative of {broad_value}"),
        ));
    }

    let app = client.get_application(object_id).await?;
    let resource_sp = client
        .resolve_resource_sp(resource_app_id)
        .await?
        .ok_or_else(|| {
            UiError::not_found(
                "resource",
                format!("resource app id {resource_app_id} not found"),
            )
        })?;
    let role_id = |value: &str| {
        resource_sp
            .app_roles
            .iter()
            .find(|r| r.value == value && r.is_enabled != Some(false))
            .map(|r| r.id.clone())
    };
    let Some(broad_id) = role_id(broad_value) else {
        return Err(UiError::validation(
            "unknown_permission",
            format!("{broad_value} is not an app role on this resource"),
        ));
    };
    let Some(narrow_id) = role_id(narrow_value) else {
        return Err(UiError::validation(
            "unknown_permission",
            format!("this resource does not expose {narrow_value}, so it cannot be swapped in"),
        ));
    };

    let mut outcome = DowngradeOutcome::default();
    let mut error: Option<UiError> = None;

    // Live grants first. Failures before the first mutation return early via
    // `?`; once anything has landed, errors are collected so the cache bust
    // below still runs (partial success = real write).
    let sp = client.get_service_principal_by_app_id(&app.app_id).await?;
    let holds = |assignments: &[AppRoleAssignment], role: &str| {
        assignments
            .iter()
            .any(|a| a.resource_id == resource_sp.id && a.app_role_id == role)
    };
    if let Some(sp) = &sp {
        let assignments = client.list_app_role_assignments(&sp.id).await?;
        let broad_assignment = assignments
            .iter()
            .find(|a| a.resource_id == resource_sp.id && a.app_role_id == broad_id);
        if let Some(broad_assignment) = broad_assignment {
            if !holds(&assignments, &narrow_id) {
                if let Err(err) = client
                    .grant_app_role(&sp.id, &resource_sp.id, &narrow_id)
                    .await
                {
                    // The reply was lost, so the grant may be there: go on
                    // only if it is. Stopping here would have a retry find it
                    // already held, and leave it with no expiry.
                    let landed = err.may_have_committed()
                        && client
                            .list_app_role_assignments(&sp.id)
                            .await
                            .is_ok_and(|now| holds(&now, &narrow_id));
                    if !landed {
                        return Err(err.into());
                    }
                }
                outcome.narrow_granted = true;
            }
            match client
                .remove_app_role_assignment(&sp.id, &broad_assignment.id)
                .await
            {
                Ok(()) => outcome.broad_revoked = true,
                // Either the replay of a revoke that landed, or a grant so new
                // that the Graph replica answering didn't know it. Revoked
                // only if it is gone from a new list: going on with it live
                // would leave it undeclared and with no expiry.
                Err(e @ GraphError::NotFound(_)) => {
                    match client.list_app_role_assignments(&sp.id).await {
                        Ok(now) if !holds(&now, &broad_id) => outcome.broad_revoked = true,
                        Ok(_) => error = Some(e.into()),
                        Err(unread) => error = Some(unread.into()),
                    }
                }
                Err(e) => error = Some(e.into()),
            }
        }
    }

    // Declaration swap in one PATCH — skipped when the revoke failed, so the
    // manifest keeps matching the live grants (both still present).
    if error.is_none() {
        match update_declared_access(client, object_id, |next| {
            swap_declared_role(next, resource_app_id, &broad_id, &narrow_id)
        })
        .await
        {
            Ok(swapped) => outcome.declaration_swapped = swapped,
            Err(e) => error = Some(e.into()),
        }
    }

    // Also when something failed: a narrower grant made above must carry the
    // date now, because a retry finds it already held. And also when the broad
    // grant was gone on arrival: that retry is what ends its expiry.
    let swap = sp
        .map(|sp| RoleSwap {
            sp_object_id: sp.id,
            from_role: broad_id,
            to_role: narrow_id,
            narrow_granted: outcome.narrow_granted,
            broad_ended: error.is_none(),
        })
        .filter(|s| s.narrow_granted || s.broad_ended);
    Ok((outcome, error, swap))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_downgrade_is_only_a_downgrade_if_the_table_says_so() {
        // The request comes from the UI, so the pair is re-validated here. Without
        // this the action would swap any permission for any other while still
        // being presented to the operator as "downgrade to least privilege".
        let broad = "Mail.ReadWrite";
        let narrower = azapptoolkit_core::audit::downgrade_alternatives(broad);
        assert!(
            !narrower.is_empty(),
            "fixture assumes {broad} has documented alternatives"
        );
        for n in narrower {
            assert!(is_documented_downgrade(broad, n));
        }
        // Not a documented pair, and not the reverse direction either.
        assert!(!is_documented_downgrade(broad, "Directory.ReadWrite.All"));
        assert!(!is_documented_downgrade(broad, broad));
        for n in azapptoolkit_core::audit::downgrade_alternatives(broad) {
            assert!(
                !is_documented_downgrade(n, broad),
                "{n} -> {broad} widens access and must never validate as a downgrade"
            );
        }
    }
}
