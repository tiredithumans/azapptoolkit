//! Shared rendering of the application permissions a service principal **holds**
//! — its granted `appRoleAssignments`. A managed identity and an enterprise
//! application's service principal are both service principals with the same
//! `AppRoleGrantDto` grants, so the table, the over-privilege banner, the risk
//! badges, and the effective-scope column are identical; only the data fetch and
//! the revoke / scope flows differ, and those are the caller's via callbacks.
//!
//! This is **pure presentation**: the caller resolves the grants and the
//! effective mailbox-scope map and passes them in, so this never re-decides
//! scope resolution (the [`MailPermissionScope`] arrives already resolved). It
//! does **not** own the inline scope panel — in the managed-identity view that
//! panel is shared with the grant flow — so a row's "Scope…" action just emits
//! a [`PickerSelection`] for the permission and the caller opens its own panel.

use azapptoolkit_core::audit::GrantExpiry;

use crate::views::dialogs::grant_expiry_dialog::{current_expiry, expiry_note};
use std::collections::HashMap;

use azapptoolkit_core::audit::{
    MailPermissionScope, ResourcePermission, classify_app_permission_risk,
};
use azapptoolkit_core::scoping::{is_scopable_sharepoint_resource_permission, resource_label};
use azapptoolkit_dto::managed_identity::AppRoleGrantDto;
use azapptoolkit_dto::permissions::PermissionKind;
use leptos::prelude::*;

use crate::components::icon::IconName;
use crate::components::legacy_exchange_grants_callout::{
    AppPermissionRow, LegacyExchangeGrantsCallout,
};
use crate::components::permission_picker::PickerSelection;
use crate::components::scope_badge::{app_permission_risk_badge, permission_scope_cell};
use crate::components::ui::{Callout, DataTable, IconButton};
use crate::util::count_noun;

/// Whether an already-held permission can be restricted in place *per row* (and so
/// should offer a "Scope…" action): an org-wide `Sites.*` **on Microsoft Graph**
/// (excluding `Sites.Selected`, which is already scoped).
///
/// Resource-aware, and Graph-only, because the wizard's site conversion
/// (`convert_site_access_to_selected`) grants `Sites.Selected` and strips the
/// org-wide grant on Graph: the same value held on Office 365 SharePoint Online
/// would be seeded into a wizard that cannot honour it. Mail/calendar/contacts
/// are deliberately excluded — Exchange RBAC scoping is **app-wide** (a single
/// management scope binds the whole principal's mail roles, not one permission),
/// so it's driven by the app-wide "Exchange scoping" section, never a per-row
/// button. Mirrors the SharePoint arm of `permissions_tab::row_scope_kind`.
fn is_held_scopable(resource_app_id: Option<&str>, value: &str) -> bool {
    is_scopable_sharepoint_resource_permission(resource_app_id, value)
        || azapptoolkit_core::scoping::admin_unit::is_scopable_directory_write_resource_permission(
            resource_app_id,
            value,
        )
}

/// The Microsoft Graph application permission values among `grants` (the
/// Directory roles section reads them to tell a real unit limit from one a
/// held tenant-wide permission still voids).
pub(crate) fn graph_values(grants: &[AppRoleGrantDto]) -> Vec<String> {
    grants
        .iter()
        .filter(|g| {
            g.resource_app_id.as_deref().is_some_and(|r| {
                r.eq_ignore_ascii_case(azapptoolkit_core::scoping::MICROSOFT_GRAPH_APP_ID)
            })
        })
        .filter_map(|g| g.app_role_value.clone())
        .collect()
}

#[component]
pub fn HeldPermissionsPanel(
    /// The resolved held grants (the caller awaits its own resource).
    permissions: Vec<AppRoleGrantDto>,
    /// Effective mailbox scope per permission value, resolved by the caller.
    /// Empty when scoping wasn't resolved; only consulted if `show_scope_column`.
    #[prop(optional)]
    scope_map: HashMap<String, MailPermissionScope>,
    /// Show the "Scope" column. Off where the caller hasn't resolved scoping.
    #[prop(optional)]
    show_scope_column: bool,
    /// Revoke a held grant by its `assignment_id`. When set, a revoke action is
    /// rendered per row.
    #[prop(optional, into)]
    on_revoke: Option<Callback<String>>,
    /// Restrict an already-held org-wide permission. When set, a "Scope…" action
    /// is rendered for held-scopable permissions; the caller opens its own scope
    /// panel for the emitted [`PickerSelection`] (a held-scopable permission is
    /// always a Microsoft Graph `Sites.*` application role).
    #[prop(optional, into)]
    on_scope: Option<Callback<PickerSelection>>,
    /// Set or clear a grant's expiry: emits `(resource_app_id, app_role_id,
    /// label)`. Rendered only on rows whose resource resolved.
    #[prop(optional, into)]
    on_expiry: Option<Callback<(String, String, String)>>,
    /// Open the Teams meeting access policy script dialog (C3); rendered on
    /// online-meeting permission rows.
    #[prop(optional, into)]
    on_meeting_policy: Option<Callback<()>>,
    /// The expiries set on these grants, shown under each permission.
    #[prop(optional, into)]
    expiries: Option<Signal<Vec<GrantExpiry>>>,
    /// When true, the per-row revoke/scope actions are disabled — the caller
    /// sets this while a mutation it owns is in flight, so a second click can't
    /// fire a duplicate revoke/scope (and the greyed buttons signal "in
    /// progress" instead of silently no-op'ing). Defaults to a never-busy
    /// signal when the caller renders the panel read-only.
    #[prop(optional, into)]
    busy: Signal<bool>,
    /// Replaces "holds no application permissions" when the list is empty. The
    /// bare-SP tabs pass it for a principal whose mailbox access is Exchange
    /// RBAC only: it holds no Entra grant, but saying it holds nothing is wrong.
    #[prop(optional_no_strip)]
    empty_message: Option<String>,
) -> impl IntoView {
    // Over-privilege banner over the granted permissions. Carries the RESOURCE,
    // not just the value: `Mail.ReadWrite` on Microsoft Graph and on Office 365
    // Exchange Online are different grants with different reach, and only
    // Graph's is confinable — a banner naming one without saying which leaves
    // the operator to guess which of two rows in the table below it means.
    let grants: Vec<ResourcePermission> = permissions
        .iter()
        .filter_map(|p| {
            Some(ResourcePermission {
                resource_app_id: p.resource_app_id.clone(),
                value: p.app_role_value.clone()?,
            })
        })
        .collect();
    let (high, medium) = classify_app_permission_risk(&grants);
    /// `Value (Resource)` per hit, so each names the grant it came from.
    fn label(hits: &[ResourcePermission]) -> String {
        hits.iter()
            .map(|g| match g.resource_app_id.as_deref() {
                Some(r) => format!("{} ({})", g.value, resource_label(r)),
                None => g.value.clone(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
    let banner = (!high.is_empty() || !medium.is_empty()).then(|| {
        let (tone, msg) = if !high.is_empty() {
            (
                "warn",
                format!(
                    "Holds {}: {}",
                    count_noun(
                        high.len(),
                        "high-risk application permission",
                        "high-risk application permissions",
                    ),
                    label(&high),
                ),
            )
        } else {
            (
                "info",
                format!(
                    "Holds {}: {}",
                    count_noun(
                        medium.len(),
                        "medium-risk application permission",
                        "medium-risk application permissions",
                    ),
                    label(&medium),
                ),
            )
        };
        view! { <Callout tone=tone>{msg}</Callout> }
    });

    // Legacy Office 365 Exchange Online mail grants can't be scoped and override
    // the mailbox scope of the identically named Graph permissions, so they need
    // naming here too — everything in this table is a live grant.
    let legacy_rows: Vec<AppPermissionRow> = permissions
        .iter()
        .filter_map(|p| {
            Some(AppPermissionRow {
                resource_app_id: p.resource_app_id.clone(),
                value: p.app_role_value.clone()?,
                granted: true,
            })
        })
        .collect();

    let has_actions = on_revoke.is_some()
        || on_scope.is_some()
        || on_expiry.is_some()
        || on_meeting_policy.is_some();
    let mut headers = vec!["Resource", "Permission"];
    if show_scope_column {
        headers.push("Scope");
    }
    if has_actions {
        headers.push("");
    }

    let row = move |p: AppRoleGrantDto| -> AnyView {
        let res = p
            .resource_display_name
            .unwrap_or_else(|| p.resource_id.clone());
        let app_role_id = p.app_role_id.clone();
        let value = p.app_role_value.clone();
        let perm = value.clone().unwrap_or_else(|| app_role_id.clone());
        let risk = value.as_deref().map(app_permission_risk_badge);
        let scope = value.as_deref().and_then(|v| scope_map.get(v).cloned());
        let scope_value = value.clone();
        let scope_resource = p.resource_app_id.clone();
        let assignment_id = p.assignment_id.clone();
        let row_resource_app_id = scope_resource.clone();
        let scope_btn = on_scope.and_then(|cb| {
            let v = value.clone()?;
            // Seed from the row's OWN resource; an unresolved one is never
            // scopable, so there is nothing to fall back to.
            let resource = row_resource_app_id.clone()?;
            is_held_scopable(Some(&resource), &v).then(|| {
                let sel = PickerSelection {
                    resource_app_id: resource.clone(),
                    kind: PermissionKind::Application,
                    permission_id: app_role_id.clone(),
                    permission_value: v.clone(),
                };
                view! {
                    <IconButton
                        icon=IconName::Filter
                        aria_label="Scope this permission".to_string()
                        title="Scope…".to_string()
                        disabled=busy
                        on_click=Callback::new(move |_| cb.run(sel.clone()))
                    />
                }
            })
        });
        let meeting_btn = on_meeting_policy.and_then(|cb| {
            let v = value.clone()?;
            azapptoolkit_core::teams_meeting_policy::is_meeting_policy_permission(
                row_resource_app_id.as_deref(),
                &v,
            )
            .then(|| {
                view! {
                    <IconButton
                        icon=IconName::UserCheck
                        aria_label=format!("Meeting policy for {v}")
                        title="Meeting policy…".to_string()
                        on_click=Callback::new(move |_| cb.run(()))
                    />
                }
            })
        });
        let expiry_btn = on_expiry.and_then(|cb| {
            let resource = row_resource_app_id.clone()?;
            let role = app_role_id.clone();
            let label = perm.clone();
            Some(view! {
                <IconButton
                    icon=IconName::Clock
                    aria_label=format!("Set expiry for {perm} on {res}")
                    title="Expiry…".to_string()
                    disabled=busy
                    on_click=Callback::new(move |_| {
                        cb.run((resource.clone(), role.clone(), label.clone()))
                    })
                />
            })
        });
        let note_resource = row_resource_app_id.clone();
        let note_role = app_role_id.clone();
        let expiry_note = move || {
            let resource = note_resource.as_deref()?;
            let date = expiries?.with(|v| current_expiry(v, resource, &note_role))?;
            Some(view! { <div class="permissions-cell__secondary">{expiry_note(date)}</div> })
        };
        let revoke_btn = on_revoke.map(|cb| {
            let aid = assignment_id.clone();
            view! {
                <IconButton
                    icon=IconName::Trash
                    aria_label=format!("Revoke permission {perm} on {res}")
                    title="Revoke".to_string()
                    class="button--danger".to_string()
                    disabled=busy
                    on_click=Callback::new(move |_| cb.run(aid.clone()))
                />
            }
        });
        view! {
            <tr>
                <td>{res}</td>
                <td>
                    <span class="row-meta">
                        <span class="mono">{perm}</span>
                        {risk}
                    </span>
                    {expiry_note}
                </td>
                {show_scope_column
                    .then(|| {
                        view! {
                            <td class="cell-mid">
                                // This panel only receives the resolved map, so it can't
                                // distinguish in-flight from failed — no loading state here.
                                {permission_scope_cell(
                                    scope_value.as_deref(),
                                    scope_resource.as_deref(),
                                    scope,
                                    true,
                                    false,
                                )}
                            </td>
                        }
                    })}
                {has_actions
                    .then(|| {
                        view! {
                            <td class="cell-mid">
                                <div class="cell-actions">{scope_btn}{meeting_btn}{expiry_btn}{revoke_btn}</div>
                            </td>
                        }
                    })}
            </tr>
        }
        .into_any()
    };

    view! {
        {banner}
        <LegacyExchangeGrantsCallout rows=legacy_rows />
        <DataTable
            headers=headers
            rows=permissions
            empty_message=empty_message
                .unwrap_or_else(|| "This identity holds no application permissions.".to_string())
            row=row
        />
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use azapptoolkit_core::scoping::{MICROSOFT_GRAPH_APP_ID, OFFICE365_SHAREPOINT_ONLINE_APP_ID};

    #[test]
    fn only_a_graph_org_wide_sites_row_is_held_scopable() {
        assert!(is_held_scopable(
            Some(MICROSOFT_GRAPH_APP_ID),
            "Sites.Read.All"
        ));
        // The site conversion grants and strips on Graph; seeding the wizard
        // with an SPO-resource row would hand it a grant it cannot confine.
        assert!(!is_held_scopable(
            Some(OFFICE365_SHAREPOINT_ONLINE_APP_ID),
            "Sites.Read.All"
        ));
        assert!(!is_held_scopable(None, "Sites.Read.All"));
        // Already scoped, and mail scoping is app-wide, not per row.
        assert!(!is_held_scopable(
            Some(MICROSOFT_GRAPH_APP_ID),
            "Sites.Selected"
        ));
        assert!(!is_held_scopable(Some(MICROSOFT_GRAPH_APP_ID), "Mail.Read"));
    }
}
