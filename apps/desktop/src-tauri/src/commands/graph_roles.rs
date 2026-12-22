//! Shared Microsoft Graph app-role resolution.
//!
//! Several commands need to translate the appRole GUIDs in an app's
//! declared/granted permissions into permission names (`Mail.Read`,
//! `Sites.Selected`, …) and back. This is the one place that resolves Graph's
//! service principal and builds that index, so the Exchange and SharePoint
//! scoping commands stay in sync.

use std::collections::HashMap;

use tauri::State;

use azapptoolkit_core::models::AppRoleAssignment;
use azapptoolkit_core::scoping::{
    OFFICE365_EXCHANGE_ONLINE_APP_ID, OFFICE365_SHAREPOINT_ONLINE_APP_ID,
};
use azapptoolkit_graph::{GraphClient, GraphError};

use crate::dto::UiError;
use crate::dto::managed_identity::AppRoleGrantDto;
use crate::state::AppState;

/// Lists the application permissions a service principal **holds** — its granted
/// `appRoleAssignments`, with Microsoft Graph role ids resolved to permission
/// values (`Mail.Read`, …) and roles on other resources passed through id-only.
///
/// One command for every service-principal type: an enterprise application's SP
/// and a managed identity are both service principals, so "what permissions does
/// this identity hold?" is the same Graph read for each. (Replaces the
/// byte-identical `list_enterprise_app_permissions` and
/// `list_managed_identity_permissions`.)
#[tauri::command]
pub async fn list_held_app_role_grants(
    state: State<'_, AppState>,
    tenant_id: String,
    service_principal_id: String,
) -> Result<Vec<AppRoleGrantDto>, UiError> {
    let client = state.graph_for(&tenant_id);
    let assignments = client
        .list_app_role_assignments(&service_principal_id)
        .await?;
    Ok(resolve_app_role_grants(&client, assignments).await)
}

/// Microsoft Graph's first-party app id; mail/calendar/contacts and
/// `Sites.*` application permissions are exposed as appRoles on this resource.
/// Re-exported from `azapptoolkit_core::scoping` (which the WASM frontend shares)
/// so the id has one definition.
pub(crate) use azapptoolkit_core::scoping::MICROSOFT_GRAPH_APP_ID;

/// Builds `appRoleId -> permission value` for Microsoft Graph's appRoles, plus
/// the Graph resource service-principal id. Used to translate the GUIDs in an
/// app's declared/granted permissions into permission names like `Mail.Read`,
/// and (via a reverse scan) to find the appRole id for a known value.
pub(crate) async fn graph_role_index(
    client: &GraphClient,
) -> Result<(String, HashMap<String, String>), UiError> {
    let sp = client
        .resolve_resource_sp(MICROSOFT_GRAPH_APP_ID)
        .await?
        .ok_or_else(|| {
            UiError::not_found(
                "resource",
                "Microsoft Graph service principal not found in tenant",
            )
        })?;
    let map = sp
        .app_roles
        .iter()
        .map(|r| (r.id.clone(), r.value.clone()))
        .collect();
    Ok((sp.id, map))
}

/// The Microsoft Graph appRole id for permission `value` — the reverse scan of
/// [`graph_role_index`]'s `id -> value` map. A value Graph does not expose is a
/// typed `role_not_found` naming it, so both SharePoint Selected apply paths
/// refuse identically.
pub(crate) fn graph_role_id(
    role_value_by_id: &HashMap<String, String>,
    value: &str,
) -> Result<String, UiError> {
    role_value_by_id
        .iter()
        .find(|(_, v)| v.as_str() == value)
        .map(|(id, _)| id.clone())
        .ok_or_else(|| {
            UiError::not_found(
                "role",
                format!("{value} application role not found on Microsoft Graph"),
            )
        })
}

/// Removes from service principal `sp_id` every assignment in `assignments`
/// that `select` names, returning the permission values no longer granted and
/// pushing one warning per grant it could not prove gone. `select` returns the value an
/// assignment grants when it should go, `None` to keep it: the caller decides
/// WHICH grants are org-wide (Exchange: its `(resource, appRole)` targets whose
/// scoped role landed; SharePoint: any org-wide `Sites.*` on Graph), and this
/// owns the loop and the failure wording. What a caller strips is not all a
/// principal may hold, so each caller also reports what is still org-wide
/// afterwards (Exchange's `still_held_orgwide`, the SharePoint conversion's
/// residual-reach check).
///
/// The one home of the org-wide strip for both scoping planes, so a fix to how
/// a strip reports (or what it does on failure) lands on both at once. Callers
/// run it only AFTER the scoped replacement landed, so a failure here leaves the
/// principal with its broad grant, never with nothing.
///
/// A delete answered 404 is either the replay of one that landed (its reply was
/// lost, the graph client's `delete_may_have_landed`) or a grant so new that the
/// Graph replica answering didn't know it. One new list, however many deletes
/// answered so, tells them apart: the grant is removed only if no assignment
/// still gives the role, as the downgrade's revoke decides it. Still there, or
/// a list that failed, is a failed removal.
pub(crate) async fn strip_app_role_grants(
    client: &GraphClient,
    sp_id: &str,
    assignments: &[AppRoleAssignment],
    select: impl Fn(&AppRoleAssignment) -> Option<String>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let not_removed =
        |value: &str, err: &GraphError| format!("failed to remove org-wide grant {value}: {err}");
    let mut removed = Vec::new();
    let mut not_found = Vec::new();
    for a in assignments {
        let Some(value) = select(a) else {
            continue;
        };
        match client.remove_app_role_assignment(sp_id, &a.id).await {
            Ok(()) => removed.push(value),
            Err(err @ GraphError::NotFound(_)) => not_found.push((a, value, err)),
            Err(err) => warnings.push(not_removed(&value, &err)),
        }
    }
    if not_found.is_empty() {
        return removed;
    }
    let now = client.list_app_role_assignments(sp_id).await;
    for (a, value, err) in not_found {
        let still_held = |now: &[AppRoleAssignment]| {
            now.iter()
                .any(|n| n.resource_id == a.resource_id && n.app_role_id == a.app_role_id)
        };
        match &now {
            Ok(now) if !still_held(now) => removed.push(value),
            Ok(_) => warnings.push(not_removed(&value, &err)),
            Err(unread) => warnings.push(not_removed(&value, unread)),
        }
    }
    removed
}

// `ResourceRoles` and the two resolvers now live in `azapptoolkit-exchange`
// (crate `targets` module) — they are pure, State-free domain logic and had no
// business only being reachable through a Tauri command. Re-exported here so
// this module stays the one place the command layer asks about resource roles.
pub(crate) use azapptoolkit_exchange::targets::{ResourceRoles, resolve_grant, resolve_value};

/// The appRole indexes for **every resource that carries mailbox permissions**:
/// Microsoft Graph (mail/calendar/contacts) and the legacy Office 365 Exchange
/// Online resource (the EWS `full_access_as_app` scope).
///
/// Exchange scoping used to read Microsoft Graph alone, which made
/// `full_access_as_app` invisible to it — an AAP migration then removed the
/// legacy policy without assigning `Application EWS.AccessAsApp` or revoking the
/// org-wide grant, silently widening the app's reach to every mailbox. Every
/// target-derivation, grant-stripping and org-wide-reconciliation path resolves
/// its resources through here so none of them can regress to Graph-only.
///
/// Microsoft Graph is required (its absence is a broken tenant and a hard error,
/// as before). Office 365 Exchange Online is **best-effort**: a tenant with no
/// EWS-consenting app has no service principal for it, which is normal and must
/// not fail a scoping operation.
pub(crate) async fn mailbox_resource_roles(
    client: &GraphClient,
) -> Result<Vec<ResourceRoles>, UiError> {
    graph_and_resource_roles(client, OFFICE365_EXCHANGE_ONLINE_APP_ID).await
}

/// The SharePoint-bearing resources' appRole indexes: Microsoft Graph and
/// Office 365 SharePoint Online (SharePoint REST/CSOM). An org-wide `Sites.*`
/// grant on either reaches every site, so a reader classifying SharePoint reach
/// must see both. Same contract as [`mailbox_resource_roles`]: Graph is
/// required, SharePoint Online is best-effort (a tenant with no app consenting
/// to it has no service principal for it, which reads as nothing held there).
pub(crate) async fn sharepoint_resource_roles(
    client: &GraphClient,
) -> Result<Vec<ResourceRoles>, UiError> {
    graph_and_resource_roles(client, OFFICE365_SHAREPOINT_ONLINE_APP_ID).await
}

/// Microsoft Graph's appRole index (required) plus `extra_app_id`'s
/// (best-effort) — the shared body of the two per-workload resource readers.
async fn graph_and_resource_roles(
    client: &GraphClient,
    extra_app_id: &'static str,
) -> Result<Vec<ResourceRoles>, UiError> {
    let mut out = vec![graph_resource_roles(client).await?];
    if let Ok(Some(extra)) = resource_roles(client, extra_app_id).await {
        out.push(extra);
    }
    Ok(out)
}

/// [`graph_role_index`] as the [`ResourceRoles`] that [`resolve_grant`] reads.
pub(crate) async fn graph_resource_roles(client: &GraphClient) -> Result<ResourceRoles, UiError> {
    let (sp_object_id, role_value_by_id) = graph_role_index(client).await?;
    Ok(ResourceRoles {
        app_id: MICROSOFT_GRAPH_APP_ID,
        sp_object_id,
        role_value_by_id,
    })
}

/// One resource's appRole index: `Ok(None)` when the tenant has no service
/// principal for it (no grant on it can exist), `Err` when it could not be
/// looked up. The two readers above fold both into "nothing held there"; a
/// caller that has to say what a principal still reaches keeps them apart,
/// because an unreadable index is never the same as an absent one.
pub(crate) async fn resource_roles(
    client: &GraphClient,
    app_id: &'static str,
) -> Result<Option<ResourceRoles>, UiError> {
    Ok(client
        .resolve_resource_sp(app_id)
        .await?
        .map(|sp| ResourceRoles {
            app_id,
            sp_object_id: sp.id,
            role_value_by_id: sp
                .app_roles
                .iter()
                .map(|r| (r.id.clone(), r.value.clone()))
                .collect(),
        }))
}

/// Whether `existing` holds a grant on a resource none of `resources` is, so a
/// residual-reach check cannot classify it. Asked only when a workload's role
/// index (SharePoint Online's, Exchange Online's) is missing: the grant may
/// then be an org-wide one there, and "could not check" must not read as
/// "holds nothing".
pub(crate) fn holds_unidentified_grant(
    resources: &[ResourceRoles],
    existing: &[AppRoleAssignment],
) -> bool {
    existing
        .iter()
        .any(|a| !resources.iter().any(|r| r.sp_object_id == a.resource_id))
}

/// Resolves a service principal's **held** app-role assignments
/// (`appRoleAssignments`) into display DTOs, translating appRole ids to
/// permission values (e.g. `Mail.Read`, `full_access_as_app`) for the resources
/// the toolkit resolves. Roles on any other resource keep the id only
/// (`app_role_value = None`), matching what the UI can render today. Shared by
/// the managed-identity and enterprise-app "held permissions" views — both read
/// the same assignments.
///
/// Office 365 Exchange Online is resolved alongside Microsoft Graph so a
/// principal holding the EWS `full_access_as_app` scope reads as that scope
/// instead of a bare GUID — the scope the audit and the Permission tester now
/// treat as org-wide mailbox reach, which the UI has to be able to name and
/// offer to confine.
///
/// Best effort: if the role indexes can't be built, every row falls back to
/// id-only rather than failing the surrounding view.
pub(crate) async fn resolve_app_role_grants(
    client: &GraphClient,
    assignments: Vec<AppRoleAssignment>,
) -> Vec<AppRoleGrantDto> {
    let resources = mailbox_resource_roles(client).await.unwrap_or_default();
    map_app_role_grants(&resources, assignments)
}

/// Pure mapping of held app-role assignments to DTOs given resolved resource
/// role indexes. Split from [`resolve_app_role_grants`] so the resolution logic
/// is unit-testable without a live Graph client.
fn map_app_role_grants(
    resources: &[ResourceRoles],
    assignments: Vec<AppRoleAssignment>,
) -> Vec<AppRoleGrantDto> {
    assignments
        .into_iter()
        .map(|a| {
            // A grant is resolved against the resource it was actually made on, so
            // an appRole id can never be read off the wrong resource's index.
            let resolved = resolve_grant(resources, &a.resource_id, &a.app_role_id);
            AppRoleGrantDto {
                assignment_id: a.id,
                resource_app_id: resolved.map(|(app_id, _, _)| app_id.to_string()),
                resource_id: a.resource_id,
                resource_display_name: a.resource_display_name,
                app_role_id: a.app_role_id,
                app_role_value: resolved.map(|(_, _, value)| value.to_string()),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resources() -> Vec<ResourceRoles> {
        vec![
            ResourceRoles {
                app_id: MICROSOFT_GRAPH_APP_ID,
                sp_object_id: "graph-sp".to_string(),
                role_value_by_id: [("role-mail-read".to_string(), "Mail.Read".to_string())].into(),
            },
            ResourceRoles {
                app_id: OFFICE365_EXCHANGE_ONLINE_APP_ID,
                sp_object_id: "exo-sp".to_string(),
                role_value_by_id: [("role-ews".to_string(), "full_access_as_app".to_string())]
                    .into(),
            },
        ]
    }

    #[test]
    fn map_app_role_grants_resolves_both_resources_and_passes_others_through() {
        let assignments = vec![
            AppRoleAssignment {
                id: "a1".into(),
                resource_id: "graph-sp".into(),
                app_role_id: "role-mail-read".into(),
                resource_display_name: Some("Microsoft Graph".into()),
                ..Default::default()
            },
            AppRoleAssignment {
                id: "a2".into(),
                resource_id: "exo-sp".into(),
                app_role_id: "role-ews".into(),
                resource_display_name: Some("Office 365 Exchange Online".into()),
                ..Default::default()
            },
            AppRoleAssignment {
                id: "a3".into(),
                resource_id: "other-sp".into(),
                app_role_id: "role-x".into(),
                resource_display_name: Some("Other API".into()),
                ..Default::default()
            },
        ];
        let out = map_app_role_grants(&resources(), assignments);
        assert_eq!(out.len(), 3);
        // Graph role id resolved to its value, with its resource app id…
        assert_eq!(out[0].app_role_value.as_deref(), Some("Mail.Read"));
        assert_eq!(
            out[0].resource_app_id.as_deref(),
            Some(MICROSOFT_GRAPH_APP_ID)
        );
        // …the EWS scope reads as itself rather than a bare GUID, so the UI can
        // name it and offer to confine it…
        assert_eq!(out[1].app_role_value.as_deref(), Some("full_access_as_app"));
        assert_eq!(
            out[1].resource_app_id.as_deref(),
            Some(OFFICE365_EXCHANGE_ONLINE_APP_ID)
        );
        // …and a role on any other resource keeps the id only.
        assert_eq!(out[2].app_role_value, None);
        assert_eq!(out[2].resource_app_id, None);
        assert_eq!(out[2].app_role_id, "role-x");
        assert_eq!(out[2].resource_display_name.as_deref(), Some("Other API"));
    }

    #[test]
    fn map_app_role_grants_never_reads_a_role_off_the_wrong_resource() {
        // Both mailbox resources expose an appRole named `Mail.Read` under
        // different ids. A grant is resolved against the resource it was made on,
        // so Graph's id must not resolve against the Exchange Online index.
        let assignments = vec![AppRoleAssignment {
            id: "a1".into(),
            resource_id: "exo-sp".into(),
            app_role_id: "role-mail-read".into(), // Graph's id, EXO's resource
            ..Default::default()
        }];
        let out = map_app_role_grants(&resources(), assignments);
        assert_eq!(out[0].app_role_value, None);
    }

    #[test]
    fn graph_role_id_finds_the_value_and_names_it_when_missing() {
        let index: HashMap<String, String> = [
            ("role-selected".to_string(), "Sites.Selected".to_string()),
            ("role-read".to_string(), "Sites.Read.All".to_string()),
        ]
        .into();
        assert_eq!(
            graph_role_id(&index, "Sites.Selected").expect("declared on Graph"),
            "role-selected"
        );
        let err = graph_role_id(&index, "Lists.SelectedOperations.Selected")
            .expect_err("Graph does not expose it here");
        assert_eq!(err.code, "role_not_found");
        assert!(
            err.message.contains("Lists.SelectedOperations.Selected"),
            "the refusal names the missing value: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn strip_removes_only_selected_grants_and_warns_per_failure() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/v1.0/servicePrincipals/sp1/appRoleAssignments/a1"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        // A 4xx, not a 5xx: the retry policy would back off on a 5xx.
        Mock::given(method("DELETE"))
            .and(path("/v1.0/servicePrincipals/sp1/appRoleAssignments/a2"))
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1.0/servicePrincipals/sp1/appRoleAssignments/a3"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        // Every delete got an answer that settles it, so nothing is read again.
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals/sp1/appRoleAssignments"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = crate::commands::test_support::mock_graph(&server);
        let assignment = |id: &str, role: &str| AppRoleAssignment {
            id: id.into(),
            resource_id: "graph-sp".into(),
            app_role_id: role.into(),
            ..Default::default()
        };
        let assignments = vec![
            assignment("a1", "role-mail-read"),
            assignment("a2", "role-mail-send"),
            assignment("a3", "role-sites-selected"),
        ];
        let mut warnings = Vec::new();
        let removed = strip_app_role_grants(
            &client,
            "sp1",
            &assignments,
            |a| match a.app_role_id.as_str() {
                "role-mail-read" => Some("Mail.Read".to_string()),
                "role-mail-send" => Some("Mail.Send".to_string()),
                _ => None,
            },
            &mut warnings,
        )
        .await;

        assert_eq!(removed, ["Mail.Read"]);
        assert_eq!(
            warnings.len(),
            1,
            "one warning per failed removal: {warnings:?}"
        );
        assert!(
            warnings[0].starts_with("failed to remove org-wide grant Mail.Send"),
            "the warning names the grant left in place: {}",
            warnings[0]
        );
    }

    /// Two deletes answer 404 and one new list settles both. A grant made
    /// moments earlier can be unknown to the replica that took the delete, so a
    /// 404 alone would call a live org-wide grant removed.
    #[tokio::test]
    async fn a_strip_answered_404_counts_as_removed_only_once_the_grant_is_gone() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let assignment = |id: &str, role: &str| AppRoleAssignment {
            id: id.into(),
            resource_id: "graph-sp".into(),
            app_role_id: role.into(),
            ..Default::default()
        };
        let row = |id: &str, resource: &str, role: &str| {
            serde_json::json!({
                "id": id, "principalId": "sp1", "resourceId": resource, "appRoleId": role
            })
        };
        let listed = |rows: Vec<serde_json::Value>| {
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": rows }))
        };
        for (case, list, removed, left) in [
            (
                "both gone, the same role on another resource kept",
                listed(vec![row("a9", "other-sp", "role-send")]),
                vec!["Mail.Read", "Mail.Send"],
                vec![],
            ),
            (
                "one still there",
                listed(vec![row("a2", "graph-sp", "role-send")]),
                vec!["Mail.Read"],
                vec!["Mail.Send"],
            ),
            (
                "one held again under a new id",
                listed(vec![row("a7", "graph-sp", "role-send")]),
                vec!["Mail.Read"],
                vec!["Mail.Send"],
            ),
            (
                "the list failed",
                ResponseTemplate::new(403),
                vec![],
                vec!["Mail.Read", "Mail.Send"],
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("DELETE"))
                .respond_with(ResponseTemplate::new(404))
                .expect(2)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1.0/servicePrincipals/sp1/appRoleAssignments"))
                .respond_with(list)
                .expect(1)
                .mount(&server)
                .await;

            let mut warnings = Vec::new();
            let out = strip_app_role_grants(
                &crate::commands::test_support::mock_graph(&server),
                "sp1",
                &[assignment("a1", "role-read"), assignment("a2", "role-send")],
                |a| match a.app_role_id.as_str() {
                    "role-read" => Some("Mail.Read".to_string()),
                    _ => Some("Mail.Send".to_string()),
                },
                &mut warnings,
            )
            .await;

            assert_eq!(out, removed, "{case}");
            assert_eq!(warnings.len(), left.len(), "{case}: {warnings:?}");
            for (warning, value) in warnings.iter().zip(left) {
                assert!(
                    warning.starts_with(&format!("failed to remove org-wide grant {value}: ")),
                    "{case}: {warning}"
                );
            }
            server.verify().await;
        }
    }

    #[test]
    fn map_app_role_grants_with_empty_index_yields_id_only() {
        // No resolved resources (lookup failed) must not match any resource id,
        // so every row falls back to id-only rather than mis-resolving.
        let assignments = vec![AppRoleAssignment {
            id: "a1".into(),
            resource_id: "graph-sp".into(),
            app_role_id: "role-mail-read".into(),
            ..Default::default()
        }];
        let out = map_app_role_grants(&[], assignments);
        assert_eq!(out[0].app_role_value, None);
    }
}
