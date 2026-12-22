use super::*;
use crate::bindings::exchange as exchange_bindings;
use crate::bindings::exchange::PrincipalPermission;
use crate::bindings::graph_roles;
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
use crate::components::sharepoint_item_scopes_section::SharePointItemScopesSection;
use crate::components::sharepoint_sites_section::SharePointSitesSection;
use crate::hooks::use_command::use_command;
use crate::views::dialogs::grant_expiry_dialog::{GrantExpiryDialog, use_held_expiries};
use crate::views::dialogs::meeting_policy_dialog::MeetingPolicyDialog;
use azapptoolkit_core::audit::MailPermissionScope;
use azapptoolkit_core::scoping::{
    is_scoped_sharepoint_item_resource_permission, is_sharepoint_site_access_permission,
};
use std::collections::HashMap;

#[component]
pub fn PermissionsContent(signal: Signal<Arc<EnterpriseApplicationDetail>>) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;
    let sp_id = Signal::derive(move || signal.with(|d| d.service_principal.id.clone()));
    let app_id = Signal::derive(move || signal.with(|d| d.service_principal.app_id.clone()));

    // Bumped after a revoke (or a consent/retry on the scope banner) to refresh.
    let reload = RwSignal::new(0_u32);
    let revoke_cmd = use_command();

    // What the service principal has been **granted** (the permissions it
    // HOLDS), fetched live. This is the same held-permission view the app-reg
    // and managed-identity details show — so an enterprise app finally surfaces
    // its own privilege + over-privilege risk, instead of only the roles it
    // EXPOSES (rendered below).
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
    // by app id (no manifest needed — an enterprise app's SP is a service
    // principal like a managed identity). Awaits `granted` to know which values
    // are mail-scopable, so it reuses that fetch. A genuine 403/consent failure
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
    // This tab mounts on first visit, so that is when Exchange is asked.
    let rbac_roles = use_exchange_role_assignments(app_id, reload);

    // Revoke a held app-role grant — the same generic delete the managed-identity
    // view uses (an enterprise app's SP is a service principal too). Staged behind
    // a confirmation dialog (parity with the managed-identity pane, which gates the
    // identical action): the panel's revoke icon sets `pending_revoke`, and
    // confirming runs `do_revoke`. On success clear the selection and re-fetch.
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
                // Read before the clear below empties it. The App Registration
                // tab has always confirmed a revoke; this one closed its dialog
                // and said nothing.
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

    let display_name =
        Signal::derive(move || signal.with(|d| d.service_principal.display_name.clone()));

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
        is_managed_identity: false,
    });

    let on_scope = Callback::new(move |sel: PickerSelection| {
        wizard_preseed.set(Some(sel));
        wizard_open.set(true);
    });

    // Grant expiries (B3): read live, and again after each save.
    let held_expiries = use_held_expiries(sp_id);
    // The Teams meeting access policy script dialog (C3).
    let meeting_policy_open = RwSignal::new(false);

    // App-role *definitions* this app exposes are managed on the dedicated
    // "App roles" tab (add/edit/enable/delete); this tab keeps the held
    // permissions + the delegated scopes the app publishes.
    // (A snapshot for this mount, untracked: the pane rebuilds the tab on a reload.)
    let scopes = signal.with_untracked(|d| d.service_principal.oauth2_permission_scopes.clone());

    let scopes_view = view! {
        <DataTable
            headers=vec!["Scope", "Admin consent name", "Type"]
            rows=scopes
            empty_message="No delegated permission scopes exposed."
            row=move |s: azapptoolkit_core::models::OAuth2PermissionScope| {
                view! {
                    <tr>
                        <td class="mono">{s.value.clone()}</td>
                        <td>
                            {s.admin_consent_display_name.clone().unwrap_or_else(|| "—".into())}
                        </td>
                        <td>{s.r#type.clone().unwrap_or_else(|| "—".into())}</td>
                    </tr>
                }
                    .into_any()
            }
        />
    };

    view! {
        <div class="detail-sections">
        <section class="detail-stack">
            <header class="row-between">
                <h4>"Granted permissions"</h4>
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                    on_click=Box::new(move |_| wizard_open.set(true))
                >
                    "Grant access"
                </Button>
            </header>
            <p class="muted">
                "Application permissions this app has been granted — what it can do as a client."
            </p>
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
                            // Same held-permission table as the managed-identity view
                            // (both are service principals): risk badges, the effective
                            // mailbox-scope column, and per-row revoke. A genuine
                            // 403/consent gap resolving scopes drives the shared banner.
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
                            let has_sites = list.iter().any(|p| {
                                p.app_role_value
                                    .as_deref()
                                    .is_some_and(|v| {
                                        is_sharepoint_site_access_permission(
                                            p.resource_app_id.as_deref(),
                                            v,
                                        )
                                    })
                            });
                            // Item grants are recorded on an app registration,
                            // so the section needs the paired one; a bare SP has
                            // nowhere to keep the record.
                            let item_values: Vec<String> = list
                                .iter()
                                .filter_map(|p| p.app_role_value.clone().filter(|v| {
                                    is_scoped_sharepoint_item_resource_permission(
                                        p.resource_app_id.as_deref(),
                                        v,
                                    )
                                }))
                                .collect();
                            let paired_app = signal
                                .with(|d| d.service_principal.paired_app_registration_id.clone());
                            let item_section = paired_app
                                .filter(|_| !item_values.is_empty())
                                .map(|object_id| {
                                    view! {
                                        <SharePointItemScopesSection
                                            object_id=Signal::derive(move || object_id.clone())
                                            sp_object_id=sp_id
                                            app_id=app_id
                                            app_display_name=display_name
                                            permission_values=Signal::derive(move || {
                                                item_values.clone()
                                            })
                                            on_changed=Callback::new(move |()| {
                                                reload.update(|n| *n += 1)
                                            })
                                        />
                                    }
                                });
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
                                            is_managed_identity: false,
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
                            let sharepoint_section = has_sites.then(|| {
                                view! {
                                    <SharePointSitesSection
                                        app_id=app_id
                                        app_display_name=display_name
                                    />
                                }
                            });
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
                                    busy=Signal::derive(move || revoke_cmd.busy.get())
                                    empty_message=held_empty_message
                                />
                                {rbac_panel}
                                {exchange_section}
                                {sharepoint_section}
                                {item_section}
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
                body="Revokes this app's held app-role assignment. The app loses that permission until it's granted again; the live grant is re-checked before removal."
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
        <section class="detail-stack">
            <h4>"Delegated scopes exposed"</h4>
            <p class="muted">
                "Delegated scopes this app publishes for users and clients to consent to."
            </p>
            {scopes_view}
        </section>
        </div>
    }
    .into_any()
}
