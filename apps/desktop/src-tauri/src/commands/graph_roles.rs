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
use jiff::civil::Date;

use crate::commands::grant_expiry::end_expiries;
use crate::dto::UiError;
use crate::dto::managed_identity::AppRoleGrantDto;
use crate::dto::permissions::GrantRef;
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

/// An org-wide grant [`strip_app_role_grants`] is to remove, as its caller
/// names it.
pub(crate) struct OrgwideGrant {
    /// The permission value, for the result and its warnings.
    pub(crate) value: String,
    /// The appId of the resource it is on: with the role id it names the
    /// grant's expiry tag (a value alone doesn't; `Mail.Read` is on two).
    pub(crate) resource_app_id: String,
}

/// What [`strip_app_role_grants`] did.
pub(crate) struct Stripped {
    /// The permission values no longer granted.
    pub(crate) removed: Vec<String>,
    /// How many of the lines it added to the warnings are a `date_lost` one,
    /// which says nothing against the scoping itself.
    pub(crate) expiries_ended: usize,
}

/// Removes from service principal `sp_id` every assignment in `assignments`
/// that `select` names, returning the permission values no longer granted and
/// pushing one warning per grant it could not prove gone. `select` returns the
/// grant an assignment is when it should go, `None` to keep it: the caller decides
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
///
/// An expiry set on a removed grant ends with it, here so that no scoping can
/// leave one behind: past its date it would have the audit list access the app
/// no longer has. The date doesn't pass to the scoped access, so each one that
/// was set adds the line `date_lost` words for it (permission value, date).
pub(crate) async fn strip_app_role_grants(
    state: &AppState,
    tenant_id: &str,
    sp_id: &str,
    assignments: &[AppRoleAssignment],
    select: impl Fn(&AppRoleAssignment) -> Option<OrgwideGrant>,
    date_lost: impl Fn(&str, Date) -> String,
    warnings: &mut Vec<String>,
) -> Stripped {
    let client = state.graph_for(tenant_id);
    let not_removed =
        |value: &str, err: &GraphError| format!("failed to remove org-wide grant {value}: {err}");
    let same_grant = |a: &AppRoleAssignment, b: &AppRoleAssignment| {
        a.resource_id == b.resource_id && a.app_role_id == b.app_role_id
    };
    let mut removed: Vec<(&AppRoleAssignment, OrgwideGrant)> = Vec::new();
    let mut kept: Vec<&AppRoleAssignment> = Vec::new();
    let mut not_found = Vec::new();
    for a in assignments {
        let Some(grant) = select(a) else {
            continue;
        };
        match client.remove_app_role_assignment(sp_id, &a.id).await {
            Ok(()) => removed.push((a, grant)),
            Err(err @ GraphError::NotFound(_)) => not_found.push((a, grant, err)),
            Err(err) => {
                warnings.push(not_removed(&grant.value, &err));
                kept.push(a);
            }
        }
    }
    if !not_found.is_empty() {
        let now = client.list_app_role_assignments(sp_id).await;
        for (a, grant, err) in not_found {
            let left = match &now {
                Ok(now) if !now.iter().any(|n| same_grant(n, a)) => {
                    removed.push((a, grant));
                    continue;
                }
                Ok(_) => not_removed(&grant.value, &err),
                Err(unread) => not_removed(&grant.value, unread),
            };
            warnings.push(left);
            kept.push(a);
        }
    }

    // A grant listed twice ends only when neither assignment is left.
    let ended: Vec<GrantRef> = removed
        .iter()
        .filter(|(a, _)| !kept.iter().any(|k| same_grant(k, a)))
        .map(|(a, grant)| GrantRef {
            resource_app_id: grant.resource_app_id.clone(),
            app_role_id: a.app_role_id.clone(),
        })
        .collect();
    let expiries = end_expiries(state, tenant_id, sp_id, &ended).await;
    for expiry in &expiries {
        let value = removed
            .iter()
            .find(|(a, grant)| expiry.is_for(&grant.resource_app_id, &a.app_role_id))
            .map_or(expiry.app_role_id.as_str(), |(_, grant)| &grant.value);
        warnings.push(date_lost(value, expiry.expires_on));
    }
    Stripped {
        removed: removed.into_iter().map(|(_, grant)| grant.value).collect(),
        expiries_ended: expiries.len(),
    }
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

    fn on_graph(value: &str) -> OrgwideGrant {
        OrgwideGrant {
            value: value.to_string(),
            resource_app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
        }
    }

    fn date_lost(value: &str, date: Date) -> String {
        format!("{value} had {date}")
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

        let state = AppState::for_test("t1", &server.uri());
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
        let stripped = strip_app_role_grants(
            &state,
            "t1",
            "sp1",
            &assignments,
            |a| match a.app_role_id.as_str() {
                "role-mail-read" => Some(on_graph("Mail.Read")),
                "role-mail-send" => Some(on_graph("Mail.Send")),
                _ => None,
            },
            date_lost,
            &mut warnings,
        )
        .await;

        assert_eq!(stripped.removed, ["Mail.Read"]);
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
                &AppState::for_test("t1", &server.uri()),
                "t1",
                "sp1",
                &[assignment("a1", "role-read"), assignment("a2", "role-send")],
                |a| match a.app_role_id.as_str() {
                    "role-read" => Some(on_graph("Mail.Read")),
                    _ => Some(on_graph("Mail.Send")),
                },
                date_lost,
                &mut warnings,
            )
            .await;

            assert_eq!(out.removed, removed, "{case}");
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

    const SP: &str = "5f8b2c1a-0d3e-4b6f-9a7c-1e2d3f4a5b6c";
    const MAIL_READ: &str = "810c84a8-4a9e-49e6-bf7d-12d183f40d01";
    const MAIL_SEND: &str = "b633e1c5-b582-4048-a93e-9f11b44c7e96";
    const CHAT_READ: &str = "6b7d71aa-70aa-4810-a8d9-5d9fb2830017";

    fn expiry_tag(resource: &str, role: &str, date: &str) -> String {
        format!("azapptoolkit:grantExpiry:v1|{resource}|{role}|{date}")
    }

    /// [`SP`] holding `Mail.Read` and `Mail.Send` on Graph, with `tags`. The
    /// deletes answer `read` and `send`.
    async fn strip_tenant(
        tags: &[String],
        read: u16,
        send: u16,
    ) -> (wiremock::MockServer, AppState) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "id": SP, "tags": tags })),
            )
            .mount(&server)
            .await;
        for (id, status) in [("a-read", read), ("a-send", send)] {
            Mock::given(method("DELETE"))
                .and(path(format!(
                    "/v1.0/servicePrincipals/{SP}/appRoleAssignments/{id}"
                )))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
        }
        let state = AppState::for_test("t1", &server.uri());
        (server, state)
    }

    /// Answers a tag write with `status`.
    async fn answer_tag_write(server: &wiremock::MockServer, status: u16) {
        use wiremock::matchers::{method, path};
        wiremock::Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .respond_with(wiremock::ResponseTemplate::new(status))
            .mount(server)
            .await;
    }

    /// Strips both mail grants; the values removed, and the warnings.
    async fn strip_mail(state: &AppState) -> (Vec<String>, Vec<String>) {
        let held = |id: &str, role: &str| AppRoleAssignment {
            id: id.into(),
            resource_id: "graph-sp".into(),
            app_role_id: role.into(),
            ..Default::default()
        };
        let mut warnings = Vec::new();
        let stripped = strip_app_role_grants(
            state,
            "t1",
            SP,
            &[held("a-read", MAIL_READ), held("a-send", MAIL_SEND)],
            |a| {
                Some(on_graph(if a.app_role_id == MAIL_READ {
                    "Mail.Read"
                } else {
                    "Mail.Send"
                }))
            },
            date_lost,
            &mut warnings,
        )
        .await;
        // The count tells a caller which warnings say nothing against the
        // scoping, so it must be exactly the date lines.
        let dates = warnings.iter().filter(|w| w.contains(" had ")).count();
        assert_eq!(stripped.expiries_ended, dates, "{warnings:?}");
        (stripped.removed, warnings)
    }

    /// The tag sets written, in order.
    async fn tag_writes(server: &wiremock::MockServer) -> Vec<Vec<String>> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "PATCH")
            .map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                serde_json::from_value(body["tags"].clone()).unwrap()
            })
            .collect()
    }

    /// The expiry of a stripped grant ends with it whatever its date, in one
    /// write that keeps every other tag: a passed one for another permission,
    /// and one for the same role on another resource.
    #[tokio::test]
    async fn a_strip_ends_exactly_the_expiries_of_the_grants_it_removed() {
        let kept = [
            "HideApp".to_string(),
            expiry_tag(MICROSOFT_GRAPH_APP_ID, CHAT_READ, "2020-01-01"),
            expiry_tag(OFFICE365_EXCHANGE_ONLINE_APP_ID, MAIL_READ, "2020-01-01"),
        ];
        let mut tags = kept.to_vec();
        tags.push(expiry_tag(MICROSOFT_GRAPH_APP_ID, MAIL_READ, "2020-01-01"));
        tags.push(expiry_tag(MICROSOFT_GRAPH_APP_ID, MAIL_SEND, "2099-01-01"));
        let (server, state) = strip_tenant(&tags, 204, 204).await;
        answer_tag_write(&server, 204).await;

        let (removed, warnings) = strip_mail(&state).await;

        assert_eq!(removed, ["Mail.Read", "Mail.Send"]);
        assert_eq!(tag_writes(&server).await, [kept.to_vec()]);
        assert_eq!(
            warnings,
            ["Mail.Read had 2020-01-01", "Mail.Send had 2099-01-01"]
        );
    }

    /// A grant still held keeps its expiry, and nothing is said about it.
    #[tokio::test]
    async fn a_failed_strip_keeps_its_expiry() {
        let read = expiry_tag(MICROSOFT_GRAPH_APP_ID, MAIL_READ, "2020-01-01");
        let send = expiry_tag(MICROSOFT_GRAPH_APP_ID, MAIL_SEND, "2020-01-01");
        let (server, state) = strip_tenant(&[read, send.clone()], 204, 403).await;
        answer_tag_write(&server, 204).await;

        let (removed, warnings) = strip_mail(&state).await;

        assert_eq!(removed, ["Mail.Read"]);
        assert_eq!(tag_writes(&server).await, [vec![send]]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("failed to remove org-wide grant Mail.Send"));
        assert_eq!(warnings[1], "Mail.Read had 2020-01-01");
    }

    /// A grant listed twice is still held while one assignment is left, so its
    /// expiry stays.
    #[tokio::test]
    async fn a_grant_still_held_by_a_second_assignment_keeps_its_expiry() {
        let tag = expiry_tag(MICROSOFT_GRAPH_APP_ID, MAIL_READ, "2020-01-01");
        let (server, state) = strip_tenant(&[tag], 204, 403).await;
        let held = |id: &str| AppRoleAssignment {
            id: id.into(),
            resource_id: "graph-sp".into(),
            app_role_id: MAIL_READ.into(),
            ..Default::default()
        };

        let mut warnings = Vec::new();
        strip_app_role_grants(
            &state,
            "t1",
            SP,
            &[held("a-read"), held("a-send")],
            |_| Some(on_graph("Mail.Read")),
            date_lost,
            &mut warnings,
        )
        .await;

        assert!(tag_writes(&server).await.is_empty());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("failed to remove org-wide grant Mail.Read"));
    }

    /// A refused tag write never fails the scoping, which has landed, and the
    /// date is still named.
    #[tokio::test]
    async fn a_refused_tag_write_leaves_the_strip_a_success() {
        let tag = expiry_tag(MICROSOFT_GRAPH_APP_ID, MAIL_READ, "2099-01-01");
        let (server, state) = strip_tenant(&[tag], 204, 204).await;
        answer_tag_write(&server, 403).await;

        let (removed, warnings) = strip_mail(&state).await;

        assert_eq!(removed, ["Mail.Read", "Mail.Send"]);
        assert_eq!(tag_writes(&server).await.len(), 1);
        assert_eq!(warnings, ["Mail.Read had 2099-01-01"]);
    }

    /// Nothing stripped, no tag read; nothing dated, no tag write and nothing
    /// said.
    #[tokio::test]
    async fn a_strip_reads_and_writes_tags_only_when_it_has_to() {
        let (server, state) = strip_tenant(&[], 403, 403).await;
        let (removed, _) = strip_mail(&state).await;
        assert!(removed.is_empty());
        let sent = server.received_requests().await.unwrap();
        assert!(
            sent.iter().all(|r| r.method.as_str() == "DELETE"),
            "{sent:?}"
        );

        let other = expiry_tag(MICROSOFT_GRAPH_APP_ID, CHAT_READ, "2020-01-01");
        let (server, state) = strip_tenant(&[other], 204, 204).await;
        let (removed, warnings) = strip_mail(&state).await;
        assert_eq!(removed.len(), 2);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(tag_writes(&server).await.is_empty());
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
