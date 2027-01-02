//! The Permissions tab of a bare service principal: an enterprise application's
//! or a managed identity's. Both hold the same kind of grants (live
//! `appRoleAssignments`, plus Exchange role assignments once scoped) and neither
//! has a manifest to read, so the reads, the table, Revoke, the "Grant access"
//! wizard and the scoping sections are one component. What differs is the
//! wording, which follows `is_managed_identity`, and the SharePoint sections,
//! which the caller renders from the held list.
//!
//! Mount it inside the tab body: its resources fetch when they are created, so
//! the Graph and Exchange reads then wait for the first visit to the tab.

use std::collections::HashMap;

use leptos::prelude::*;

use azapptoolkit_core::audit::MailPermissionScope;

use crate::bindings::exchange as exchange_bindings;
use crate::bindings::exchange::PrincipalPermission;
use crate::bindings::graph_roles;
use crate::bindings::managed_identity::AppRoleGrantDto;
use crate::bindings::permissions as permissions_bindings;
use crate::components::directory_roles_section::DirectoryRolesSection;
use crate::components::exchange_rbac_roles::{
    ExchangeRbacRolesPanel, RBAC_ONLY_EMPTY_MESSAGE, use_exchange_role_assignments,
};
use crate::components::exchange_scoping_section::ExchangeScopingSection;
use crate::components::held_permissions_panel::{HeldPermissionsPanel, graph_values};
use crate::components::orgwide_scope_callout::OrgwideScopeCallout;
use crate::components::permission_picker::PickerSelection;
use crate::components::scope_badge::is_exchange_scopable_on;
use crate::components::scope_unavailable_banner::{SCOPE_COLUMN, ScopeUnavailableBanner};
use crate::components::scope_wizard::{ScopeTarget, ScopeWizard};
use crate::components::ui::{Button, ButtonAppearance, DetailLoadError, SkeletonList};
use crate::hooks::use_command::use_command;
use crate::state::use_session;
use crate::views::dialogs::confirm_dialog::ConfirmDialog;
use crate::views::dialogs::grant_expiry_dialog::{GrantExpiryDialog, use_held_expiries};
use crate::views::dialogs::meeting_policy_dialog::MeetingPolicyDialog;

#[component]
pub fn SpPermissions(
    /// The service principal's object id.
    #[prop(into)]
    sp_id: Signal<String>,
    #[prop(into)] app_id: Signal<String>,
    #[prop(into)] display_name: Signal<String>,
    is_managed_identity: bool,
    /// Re-reads everything this tab shows. Bumped here after a grant, a revoke
    /// or a retry; the caller owns it so its own sections can bump it too. Keep
    /// it local to the tab: on a signal that also rebuilds the pane, one bump
    /// would fetch twice.
    reload: RwSignal<u32>,
    /// The SharePoint sections for the held grants. The caller's, because the
    /// two principals gate them differently and offer different actions.
    #[prop(into)]
    sharepoint: Callback<Vec<AppRoleGrantDto>, AnyView>,
    /// Disables the row actions while the pane is about to be rebuilt: a revoke
    /// started then would land on a disposed tab, and report nothing.
    #[prop(optional, into)]
    refreshing: Signal<bool>,
) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;
    let revoke_cmd = use_command();

    let (heading, intro, revoke_body) = if is_managed_identity {
        (
            "Current permissions",
            None,
            "Revokes this managed identity's held app-role assignment. The identity loses that permission until it's granted again; the live grant is re-checked before removal.",
        )
    } else {
        (
            "Granted permissions",
            Some("Application permissions this app has been granted — what it can do as a client."),
            "Revokes this app's held app-role assignment. The app loses that permission until it's granted again; the live grant is re-checked before removal.",
        )
    };

    // What the service principal has been **granted** (the permissions it
    // HOLDS), fetched live.
    let granted = LocalResource::new(move || {
        let tenant = tenant.get();
        let id = sp_id.get();
        let _ = reload.get();
        async move {
            match tenant {
                Some(t) => graph_roles::list_held_app_role_grants(&t.tenant_id, &id).await,
                None => Ok(Vec::new()),
            }
        }
    });

    // Effective Exchange mailbox scoping for this SP's mail permissions, resolved
    // by app id (there is no manifest to read). Awaits `granted` to know which
    // values are mail-scopable, so it reuses that fetch. A genuine 403/consent failure
    // surfaces via the shared banner; otherwise the empty map paints cells
    // accurately. Empty when the SP holds no scopable mail permission.
    let mail_scopes = LocalResource::new(move || {
        let tenant = tenant.get();
        let app = app_id.get();
        let _ = reload.get();
        async move {
            let Some(t) = tenant else {
                return Ok(HashMap::<String, MailPermissionScope>::new());
            };
            // Resource-aware: the EWS `full_access_as_app` scope on Office 365
            // Exchange Online counts, that resource's own `Mail.Read` family
            // (retired Outlook REST, no RBAC role) does not.
            // Carry the resource across IPC: the backend re-derives scopability
            // from (resource, value), so this no longer has to be the only gate.
            let mail_values: Vec<PrincipalPermission> = granted
                .await
                .unwrap_or_default()
                .iter()
                .filter_map(|p| {
                    let value = p.app_role_value.clone()?;
                    let resource_app_id = p.resource_app_id.clone()?;
                    is_exchange_scopable_on(Some(&resource_app_id), &value).then_some(
                        PrincipalPermission {
                            resource_app_id,
                            value,
                        },
                    )
                })
                .collect();
            if mail_values.is_empty() {
                return Ok(HashMap::new());
            }
            exchange_bindings::get_mail_scopes_for_principal(&t.tenant_id, &app, &mail_values)
                .await
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|e| (e.graph_permission, e.scope))
                        .collect()
                })
        }
    });

    // Mailbox access held only as Exchange role assignments: a scoped service
    // principal keeps no Entra grant, so without this read its tab is empty.
    let rbac_roles = use_exchange_role_assignments(app_id, reload);

    // Revoke a held app-role grant, staged behind a confirmation dialog: the
    // panel's revoke icon sets `pending_revoke`, and confirming runs
    // `do_revoke`. On success clear the selection and re-fetch.
    let pending_revoke: RwSignal<Option<String>> = RwSignal::new(None);
    // The revoke icon hands back only an assignment id, so the dialog resolves
    // the row's own permission out of the held list the table is already
    // rendering — same source, same fallback to the raw appRole id, so the
    // subject is character-for-character the cell the operator clicked.
    let pending_revoke_label = Signal::derive(move || {
        pending_revoke
            .with(|p| {
                p.as_ref().map(|aid| {
                    granted
                        .with(|g| {
                            g.as_ref()
                                .and_then(|r| r.as_ref().ok())
                                .and_then(|list| list.iter().find(|row| &row.assignment_id == aid))
                                .map(|row| {
                                    row.app_role_value
                                        .clone()
                                        .unwrap_or_else(|| row.app_role_id.clone())
                                })
                        })
                        .unwrap_or_else(|| aid.clone())
                })
            })
            .unwrap_or_default()
    });
    let do_revoke = move |assignment_id: String| {
        let id = sp_id.get();
        revoke_cmd.run(
            move |()| {
                // Read before the clear below empties it.
                let revoked = pending_revoke_label.get_untracked();
                pending_revoke.set(None);
                reload.update(|n| *n += 1);
                session.toast_success(if revoked.is_empty() {
                    "Permission revoked.".to_string()
                } else {
                    format!("Revoked {revoked}.")
                });
            },
            move |tenant_id| async move {
                permissions_bindings::revoke_app_role_assignment(&tenant_id, &id, &assignment_id)
                    .await
            },
        );
    };
    let on_revoke = Callback::new(move |assignment_id: String| {
        revoke_cmd.error.set(None);
        pending_revoke.set(Some(assignment_id));
    });

    // The unified "Grant access" wizard — always reachable, so a bare SP can be
    // granted/scoped from the start (the Exchange section below only appears once
    // the SP holds a mail permission or an Exchange role). A row's "Scope…" opens it
    // pre-selected to that permission (`wizard_preseed`); the header button opens
    // it blank.
    let wizard_open = RwSignal::new(false);
    let wizard_preseed: RwSignal<Option<PickerSelection>> = RwSignal::new(None);
    let wizard_target = Signal::derive(move || ScopeTarget {
        object_id: None,
        sp_object_id: sp_id.get(),
        app_id: app_id.get(),
        display_name: display_name.get(),
        is_managed_identity,
    });

    let on_scope = Callback::new(move |sel: PickerSelection| {
        wizard_preseed.set(Some(sel));
        wizard_open.set(true);
    });

    // Grant expiries (B3): read live, and again after each save.
    let held_expiries = use_held_expiries(sp_id);
    // The Teams meeting access policy script dialog (C3).
    let meeting_policy_open = RwSignal::new(false);

    view! {
        <section class="detail-stack">
            <header class="row-between">
                <h4>{heading}</h4>
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                    on_click=Box::new(move |_| wizard_open.set(true))
                >
                    "Grant access"
                </Button>
            </header>
            {intro.map(|t| view! { <p class="muted">{t}</p> })}
            <ScopeWizard
                open=wizard_open
                target=wizard_target
                preseed=wizard_preseed
                on_close=Callback::new(move |()| {
                    wizard_open.set(false);
                    wizard_preseed.set(None);
                })
                on_changed=Callback::new(move |()| reload.update(|n| *n += 1))
            />
            <MeetingPolicyDialog
                open=meeting_policy_open
                app_id=app_id
                app_name=display_name
                on_close=Callback::new(move |()| meeting_policy_open.set(false))
            />
            <GrantExpiryDialog
                target=held_expiries.target
                on_close=Callback::new(move |()| held_expiries.target.set(None))
                on_saved=held_expiries.on_saved
            />
            <Suspense fallback=move || {
                view! { <SkeletonList rows=6 /> }
            }>
                {move || Suspend::new(async move {
                    match granted.await {
                        Err(e) => {
                            view! {
                                <DetailLoadError
                                    error=e
                                    on_retry=Callback::new(move |_| reload.update(|n| *n += 1))
                                />
                            }
                                .into_any()
                        }
                        Ok(list) => {
                            // A genuine 403/consent gap resolving scopes drives the
                            // shared banner; the empty map then paints cells "Unknown".
                            let scope_result = mail_scopes.await;
                            let scope_error = scope_result.as_ref().err().cloned();
                            let scope_map = scope_result.unwrap_or_default();
                            // One banner: a failed role-assignment read is the
                            // same Exchange gap, and the scope one is raised first.
                            let (rbac_rows, rbac_error) = match rbac_roles.await {
                                Ok(rows) => (rows, None),
                                Err(e) => (Vec::new(), Some(e)),
                            };
                            let scope_banner = scope_error
                                .map(|e| (e, SCOPE_COLUMN))
                                .or(rbac_error.map(|e| (e, "Exchange RBAC roles")))
                                .map(|(e, subject)| {
                                view! {
                                    <ScopeUnavailableBanner
                                        error=e
                                        subject=subject
                                        on_retry=Callback::new(move |()| reload.update(|n| *n += 1))
                                    />
                                }
                            });
                            // Same Exchange/SharePoint scoping sections the app-reg
                            // Permissions tab hosts, keyed off the *held* grants (an
                            // SP has no manifest) — plus, for Exchange, the role
                            // assignments a scoped SP keeps once its Entra grant
                            // is stripped. The local `reload` bump refetches
                            // the held list + scope verdicts after a coarse grant.
                            let mail_values: Vec<String> = list
                                .iter()
                                .filter(|p| {
                                    p.app_role_value.as_deref().is_some_and(|v| {
                                        is_exchange_scopable_on(p.resource_app_id.as_deref(), v)
                                    })
                                })
                                .filter_map(|p| p.app_role_value.clone())
                                .collect();
                            let has_rbac = !rbac_rows.is_empty();
                            let held_empty_message = (has_rbac && list.is_empty())
                                .then(|| RBAC_ONLY_EMPTY_MESSAGE.to_string());
                            let rbac_panel = has_rbac
                                .then(|| view! { <ExchangeRbacRolesPanel assignments=rbac_rows /> });
                            let exchange_section = (!mail_values.is_empty() || has_rbac).then(|| {
                                view! {
                                    <ExchangeScopingSection
                                        app_id=app_id
                                        target=Signal::derive(move || ScopeTarget {
                                            object_id: None,
                                            sp_object_id: sp_id.get(),
                                            app_id: app_id.get(),
                                            display_name: display_name.get(),
                                            is_managed_identity,
                                        })
                                        mail_permissions=Signal::derive(move || {
                                            mail_values.clone()
                                        })
                                        roles_listed_by_caller=true
                                        on_changed=Callback::new(move |()| {
                                            reload.update(|n| *n += 1)
                                        })
                                    />
                                }
                            });
                            // `try_run`: this is past an await, so the tab may be gone.
                            let sharepoint_sections = sharepoint.try_run(list.clone());
                            // The held Graph values, so the Directory roles
                            // section can tell a real unit limit from one the
                            // tenant-wide permission still voids.
                            let held_graph = graph_values(&list);
                            view! {
                                {scope_banner}
                                // Org-wide discoverability callout: names the held
                                // org-wide values up front and opens the wizard
                                // pre-seeded (the scoping sections only render
                                // further down, and mail has no per-row "Scope…").
                                <OrgwideScopeCallout
                                    permissions=list.clone()
                                    scope_map=scope_map.clone()
                                    on_scope=on_scope
                                />
                                <HeldPermissionsPanel
                                    permissions=list
                                    scope_map=scope_map
                                    show_scope_column=true
                                    on_revoke=on_revoke
                                    on_scope=on_scope
                                    on_expiry=held_expiries.on_expiry
                                    expiries=held_expiries.expiries
                                    on_meeting_policy=Callback::new(move |()| {
                                        meeting_policy_open.set(true)
                                    })
                                    busy=Signal::derive(move || {
                                        revoke_cmd.busy.get() || refreshing.get()
                                    })
                                    empty_message=held_empty_message
                                />
                                {rbac_panel}
                                {exchange_section}
                                {sharepoint_sections}
                                <DirectoryRolesSection
                                    sp_object_id=sp_id
                                    held_values=Signal::derive(move || held_graph.clone())
                                />
                            }
                                .into_any()
                        }
                    }
                })}
            </Suspense>
            <ConfirmDialog
                open=Signal::derive(move || pending_revoke.with(|p| p.is_some()))
                title="Revoke this permission?"
                body=revoke_body
                subject=pending_revoke_label
                confirm_label="Revoke"
                busy=revoke_cmd.busy
                error=revoke_cmd.error
                on_confirm=Callback::new(move |()| {
                    if let Some(aid) = pending_revoke.get() {
                        do_revoke(aid);
                    }
                })
                on_close=Callback::new(move |()| {
                    pending_revoke.set(None);
                    revoke_cmd.error.set(None);
                })
            />
        </section>
    }
    .into_any()
}
