//! Detail pane for a managed identity: header (TypeChip + name + Refresh) +
//! properties + "Current permissions" + "Grant application permissions" +
//! "Azure RBAC roles". A pure presenter — `ManagedIdentityDetailWindow` owns
//! the resources, signals, and mutation callbacks and passes them in; this
//! component only reads those handles and renders.

use std::collections::{HashMap, HashSet};

use leptos::html;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use azapptoolkit_core::audit::MailPermissionScope;
use azapptoolkit_core::scoping::SP_SITES_SELECTED;

use crate::bindings::TenantContext;
use crate::bindings::auth as auth_bindings;
use crate::bindings::managed_identity::{self, AppRoleGrantDto, ManagedIdentityDto};
use crate::components::app_site_access_panel::AppSiteAccessPanel;
use crate::components::collapsible_scoping_section::CollapsibleScopingSection;
use crate::components::detail_header::DetailHeader;
use crate::components::directory_roles_section::DirectoryRolesSection;
use crate::components::exchange_rbac_roles::{
    ExchangeRbacRolesPanel, RBAC_ONLY_EMPTY_MESSAGE, use_exchange_role_assignments,
};
use crate::components::exchange_scoping_section::ExchangeScopingSection;
use crate::components::held_permissions_panel::HeldPermissionsPanel;
use crate::components::open_items_workspace::focus_is_lost;
use crate::components::orgwide_scope_callout::OrgwideScopeCallout;
use crate::components::permission_picker::PickerSelection;
use crate::components::requires_role::RequiresRole;
use crate::components::scope_badge::is_exchange_scopable_on;
use crate::components::scope_unavailable_banner::{SCOPE_COLUMN, ScopeUnavailableBanner};
use crate::components::scope_wizard::{ScopeTarget, ScopeWizard};
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, Callout, DataTable, DetailLoadError, Field,
    FormError, Input, ReadId, Select, SkeletonList, Spinner, TabBar, TabBarItem,
};
use crate::components::verify_identity_button::{VERIFY_IDENTITY_MESSAGE, VerifyIdentityButton};
use crate::state::use_session;
use crate::util::keep_alive;
use crate::views::dialogs::grant_expiry_dialog::{GrantExpiryDialog, use_held_expiries};
use crate::views::dialogs::meeting_policy_dialog::MeetingPolicyDialog;
use crate::views::managed_identities::chip_kind_for;

/// Focuses the first `selector` match inside `root`.
fn focus_first(root: &web_sys::HtmlDivElement, selector: &str) {
    if let Ok(Some(el)) = root.query_selector(selector)
        && let Some(el) = el.dyn_ref::<web_sys::HtmlElement>()
    {
        let _ = el.focus();
    }
}

#[component]
pub fn ManagedIdentityDetailPane(
    /// The selected managed identity (already resolved from the list).
    #[prop(into)]
    mi: ManagedIdentityDto,

    // Shared resources (read only) — awaited inside this component's Suspends.
    #[prop(into)] permissions: LocalResource<
        Result<Vec<AppRoleGrantDto>, azapptoolkit_dto::UiError>,
    >,
    #[prop(into)] mail_scopes: LocalResource<
        Result<HashMap<String, MailPermissionScope>, azapptoolkit_dto::UiError>,
    >,
    #[prop(into)] azure_roles: LocalResource<
        Result<managed_identity::AzureRolesResult, azapptoolkit_dto::UiError>,
    >,

    // Shared state signals (all Copy — pass the same handle, never re-wrap).
    #[prop(into)] busy: RwSignal<bool>,
    #[prop(into)] refreshing: RwSignal<bool>,
    #[prop(into)] consenting: RwSignal<bool>,
    #[prop(into)] consent_error: RwSignal<Option<String>>,
    #[prop(into)] reload: RwSignal<u32>,
    #[prop(into)] arm_reload: RwSignal<u32>,
    #[prop(into)] tenant: RwSignal<Option<TenantContext>>,
    // The identity's service-principal id, for the Azure-role assign form. A
    // `Signal` (not the old `RwSignal<selected_id>`) so each open window passes
    // its own id derived from `mi_id`, independent of any global selection.
    #[prop(into)] principal_id: Signal<Option<String>>,

    // Callbacks (all defined in the parent — this pane only invokes them).
    #[prop(into)] on_revoke: Callback<(String, String)>,
    #[prop(into)] on_refresh: Callback<()>,
) -> impl IntoView {
    let title = mi.display_name.clone();
    let mi_id = mi.id.clone();
    let mi_id_for_table = mi.id.clone();
    let mi_app_id = mi.app_id.clone();
    let mi_app_id_for_scope = mi.app_id.clone();
    let mi_name_for_scope = mi.display_name.clone();
    let mi_enabled = mi
        .account_enabled
        .map(|e| if e { "Enabled" } else { "Disabled" })
        .unwrap_or("Unknown");
    let chip_kind = chip_kind_for(mi.mi_subtype);

    // The unified "Grant access" wizard — always reachable, so the MI can be
    // granted/scoped from the start (the Exchange section only appears once it
    // holds a mail permission or an Exchange role). A row's "Scope…" opens it pre-selected to that
    // permission (`wizard_preseed`); the header button opens it blank.
    let wizard_open = RwSignal::new(false);
    let wizard_preseed: RwSignal<Option<PickerSelection>> = RwSignal::new(None);
    // Disclosure state for the SharePoint sites section, owned here so its body
    // (and the tenant-sweep read behind it) stays unmounted until expanded.
    let sharepoint_open = RwSignal::new(false);
    let wiz_sp = mi.id.clone();
    let wiz_name = mi.display_name.clone();
    let wiz_app = mi.app_id.clone();
    // Grant expiries (B3) on the identity's service principal: read live, and
    // again after each save.
    let expiry_sp = mi.id.clone();
    // The identity's SP for the Directory roles section (a Copy signal, so the
    // tab's render closures can each use it).
    let roles_sp = Signal::derive({
        let id = mi.id.clone();
        move || id.clone()
    });
    let held_expiries = use_held_expiries(Signal::derive(move || expiry_sp.clone()));
    // The Teams meeting access policy script dialog (C3).
    let meeting_policy_open = RwSignal::new(false);
    let meeting_app_id = Signal::derive({
        let id = mi.app_id.clone();
        move || id.clone()
    });
    let meeting_app_name = Signal::derive({
        let name = mi.display_name.clone();
        move || name.clone()
    });
    let wizard_target = Signal::derive(move || ScopeTarget {
        object_id: None,
        sp_object_id: wiz_sp.clone(),
        app_id: wiz_app.clone(),
        display_name: wiz_name.clone(),
        is_managed_identity: true,
    });

    // Tabbed layout (Overview / Permissions / Azure RBAC) to match the app-reg
    // and enterprise panes — the Azure RBAC section was previously buried below
    // a long held-permissions list + grant picker. Restore the last-viewed tab
    // so it survives switching between identities.
    let session = use_session();
    let active_tab = RwSignal::new(session.last_mi_tab.get_untracked());
    Effect::new(move |_| session.last_mi_tab.set(active_tab.get()));

    // Was three hand-rolled `style:display` toggles. Two things wrong with that:
    // every tab mounted eagerly, so opening an identity fired the Azure RBAC
    // read (an ARM round trip) even if the operator never left Overview; and the
    // inline `display: block` overrode `.mi-tab`'s `display: flex`, so the class's
    // `gap`/`flex-direction` had never applied. `keep_alive` toggles an outer
    // wrapper instead, which fixes both and matches the other panes.
    let visited = RwSignal::new(HashSet::from([active_tab.get_untracked()]));
    Effect::new(move |_| {
        let v = active_tab.get();
        visited.update(|set| {
            set.insert(v);
        });
    });

    view! {
        <DetailHeader
            kind=chip_kind
            title=title
            app_id=mi_app_id.clone()
            on_refresh=on_refresh
            refreshing=refreshing
        />
        // (managed identities can't be deleted from here — no on_delete passed)
        <TabBar
            label="Managed identity sections"
            items=vec![
                TabBarItem { value: "overview", label: "Overview" },
                TabBarItem { value: "permissions", label: "Permissions" },
                TabBarItem { value: "azure", label: "Azure RBAC" },
            ]
            selected=active_tab
        />
        {keep_alive(active_tab, visited, "overview", move || view! {
        <div class="mi-tab">
            <dl class="read-grid">
                <ReadId label="Object ID" value=mi_id.clone() />
                <ReadId label="App ID" value=mi_app_id.clone() />
                <div class="read-grid__item">
                    <dt>"Status"</dt>
                    <dd>{mi_enabled}</dd>
                </div>
            </dl>
        </div>
        })}
        {keep_alive(active_tab, visited, "permissions", move || {
        // Clone per render: `keep_alive`'s body must stay `Fn`, and the nested
        // per-row closure below moves these into itself.
        let mi_id_for_table = mi_id_for_table.clone();
        let mi_app_id_for_scope = mi_app_id_for_scope.clone();
        let mi_name_for_scope = mi_name_for_scope.clone();
        // Mailbox access held only as Exchange role assignments (a scoped
        // identity keeps no Entra grant). Created here, in the tab body, so the
        // Exchange read happens on the first visit to this tab, not on Overview.
        let rbac_roles = use_exchange_role_assignments(meeting_app_id, reload);
        view! {
        <div class="mi-tab">
        <div class="detail-stack">
            <header class="row-between">
                <h4>"Current permissions"</h4>
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                    on_click=Box::new(move |_| wizard_open.set(true))
                >
                    "Grant access"
                </Button>
            </header>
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
                app_id=meeting_app_id
                app_name=meeting_app_name
                on_close=Callback::new(move |()| meeting_policy_open.set(false))
            />
            <GrantExpiryDialog
                target=held_expiries.target
                on_close=Callback::new(move |()| held_expiries.target.set(None))
                on_saved=held_expiries.on_saved
            />
            <Suspense fallback=move || view! { <SkeletonList rows=4 /> }>
                {move || {
                    let mi_sp_id = mi_id_for_table.clone();
                    let mi_app_id_row = mi_app_id_for_scope.clone();
                    let mi_app_id_target = mi_app_id_for_scope.clone();
                    let mi_app_id_sites = mi_app_id_for_scope.clone();
                    let mi_name_row = mi_name_for_scope.clone();
                    Suspend::new(async move {
                    match permissions.await {
                        Ok(list) => {
                            // Effective Exchange mailbox scoping for the MI's
                            // mail permissions (resolved in its own resource).
                            // An error (genuine 403/consent) drives the banner
                            // below; the empty map then paints cells "Unknown",
                            // now accurate since scoping couldn't be determined.
                            let scope_result = mail_scopes.await;
                            let scope_error =
                                scope_result.as_ref().err().cloned();
                            let scope_map =
                                scope_result.unwrap_or_default();
                            // Scoping unavailable (a genuine 403/consent gap —
                            // the EXO "Role Management" RBAC role is missing, or
                            // Exchange.ManageAsApp isn't consented): explain +
                            // offer consent/retry, via the shared banner.
                            // The same banner covers a failed role-assignment
                            // read (one banner: both failures are the same
                            // Exchange gap, and the scope one is raised first).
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
                                        on_retry=Callback::new(move |()| {
                                            reload.update(|n| *n += 1)
                                        })
                                    />
                                }
                            });
                            // Revoke a held grant (generic app-role
                            // assignment delete) and open the inline scope
                            // panel for a restrictable permission — the same
                            // panel the grant flow uses. Same `sp`/`app`/`name`
                            // for every row (one identity), so built once here.
                            let on_revoke = Callback::new({
                                let sp = mi_sp_id.clone();
                                move |aid: String| on_revoke.run((aid, sp.clone()))
                            });
                            // A held org-wide Sites.* row's "Scope…" opens the
                            // wizard pre-selected to that permission.
                            let on_scope = Callback::new(move |sel: PickerSelection| {
                                wizard_preseed.set(Some(sel));
                                wizard_open.set(true);
                            });
                            // App-wide Exchange scoping for the MI's held mail
                            // permissions (mirrors the enterprise pane). Mail
                            // scoping is app-wide — a single management scope binds
                            // the whole principal's mail roles — so it lives here,
                            // not on a per-row "Scope…" button. Shown when the MI
                            // holds a scopable mail permission or already has
                            // Exchange role assignments (a scoped identity keeps
                            // the roles and no Entra grant); the `reload` bump
                            // refetches the held list + scope verdicts after a grant.
                            // Resource-aware: the EWS `full_access_as_app` scope on
                            // Office 365 Exchange Online counts, that resource's own
                            // `Mail.Read` family (retired Outlook REST, no RBAC role)
                            // does not.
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
                            let exchange_section = (!mail_values.is_empty() || has_rbac)
                                .then(move || {
                                    view! {
                                        <ExchangeScopingSection
                                            app_id=Signal::derive(move || mi_app_id_row.clone())
                                            target=Signal::derive(move || ScopeTarget {
                                                object_id: None,
                                                sp_object_id: mi_sp_id.clone(),
                                                app_id: mi_app_id_target.clone(),
                                                display_name: mi_name_row.clone(),
                                                is_managed_identity: true,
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
                            // Which SharePoint sites this MI reaches under
                            // Sites.Selected. A managed identity CAN hold that
                            // grant (the Grant-access wizard's SharePoint arm
                            // takes an MI), and it has no app registration to
                            // read them from — so without this the sites it was
                            // scoped to are invisible from its own detail pane.
                            // Read-only: no `on_pick`, since the per-site
                            // grant/revoke flow lives on the app-registration
                            // and enterprise surfaces.
                            let sharepoint_section = list
                                .iter()
                                .any(|p| p.app_role_value.as_deref() == Some(SP_SITES_SELECTED))
                                .then(|| {
                                    view! {
                                        <CollapsibleScopingSection
                                            title="SharePoint site access"
                                            capability_key="sharepoint_sites_selected"
                                            open=sharepoint_open
                                        >
                                            <AppSiteAccessPanel app_id=Signal::derive({
                                                let app_id = mi_app_id_sites.clone();
                                                move || app_id.clone()
                                            }) />
                                        </CollapsibleScopingSection>
                                    }
                                });
                            let held_graph = crate::components::held_permissions_panel::graph_values(&list);
                            view! {
                                {scope_banner}
                                // Org-wide discoverability callout — same shared
                                // component as the enterprise pane (both are bare
                                // SPs; mail has no per-row "Scope…").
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
                                    busy=Signal::derive(move || busy.get())
                                    empty_message=held_empty_message
                                />
                                {rbac_panel}
                                {exchange_section}
                                {sharepoint_section}
                                <DirectoryRolesSection
                                    sp_object_id=roles_sp
                                    held_values=Signal::derive(move || held_graph.clone())
                                />
                            }
                                .into_any()
                        }
                        Err(e) => {
                            view! {
                                <DetailLoadError
                                    error=e
                                    on_retry=Callback::new(move |_| {
                                        reload.update(|n| *n = n.wrapping_add(1))
                                    })
                                    class="app-detail__body".to_string()
                                />
                            }
                                .into_any()
                        }
                    }
                    })
                }}
            </Suspense>
        </div>
        </div>
        }})}
        {keep_alive(active_tab, visited, "azure", move || {
        let assign_open = RwSignal::new(false);
        // The button leaves while the form is open. When it comes back, so does
        // the focus the closing form was holding.
        let assign_button = NodeRef::<html::Div>::new();
        let was_open = StoredValue::new(false);
        Effect::new(move |_| {
            if assign_open.get() {
                was_open.set_value(true);
            }
        });
        Effect::new(move |_| {
            if let Some(el) = assign_button.get()
                && was_open.get_value()
                && focus_is_lost()
            {
                focus_first(&el, "button");
            }
        });
        view! {
        <div class="mi-tab">
        <div class="detail-stack">
            <header class="row-between">
                <h4>"Azure RBAC roles"</h4>
                <Show when=move || !assign_open.get()>
                    <div class="actions-row" node_ref=assign_button>
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| assign_open.set(true))
                            disabled=Signal::derive(move || principal_id.get().is_none())
                        >
                            "+ Assign Azure role"
                        </Button>
                    </div>
                </Show>
            </header>
            <AssignAzureRolePanel
                open=assign_open
                tenant_id=Signal::derive(move || {
                    tenant.get().map(|t| t.tenant_id)
                })
                principal_id=principal_id
                on_assigned=Callback::new(move |()| {
                    arm_reload.update(|n| *n += 1)
                })
            />
            <Suspense fallback=move || view! { <SkeletonList rows=4 /> }>
                {move || Suspend::new(async move {
                    match azure_roles.await {
                        // The signed-in user (or tenant admin) hasn't
                        // consented to ARM yet. Offer to run interactive
                        // incremental consent, then the resource re-runs.
                        Err(e) if e.is_consent_required() => {
                            let on_consent = move |_| {
                                if consenting.get() {
                                    return;
                                }
                                let Some(t) = tenant.get() else {
                                    return;
                                };
                                consenting.set(true);
                                consent_error.set(None);
                                leptos::task::spawn_local(async move {
                                    let res = auth_bindings::request_scope_consent(
                                        &t.tenant_id,
                                        "arm",
                                    )
                                    .await;
                                    // Answered minutes later, perhaps after the
                                    // pane closed or a sign-out: no toast for the
                                    // next sign-in.
                                    if consenting.is_disposed()
                                        || !session.is_active_tenant(&t.tenant_id)
                                    {
                                        return;
                                    }
                                    match res {
                                        Ok(()) => arm_reload.update(|n| *n += 1),
                                        Err(e) => session.fail_inline(&e, "arm", consent_error),
                                    }
                                    consenting.set(false);
                                });
                            };
                            view! {
                                <Callout tone="warn">
                                    <p>
                                        "Azure RBAC needs your consent to read Azure Service Management (management.azure.com). Granting opens your browser once."
                                    </p>
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                        on_click=Box::new(on_consent)
                                        disabled=Signal::derive(move || consenting.get())
                                    >
                                        "Grant consent to Azure"
                                    </Button>
                                    {move || {
                                        consent_error
                                            .get()
                                            .map(|m| view! { <FormError>{m}</FormError> })
                                    }}
                                </Callout>
                            }
                                .into_any()
                        }
                        // A Conditional Access policy wants MFA (or another
                        // interactive step) for Azure management: the session
                        // is fine, so offer the ARM step-up, then re-run.
                        Err(e) if e.is_interaction_required() => {
                            view! {
                                <Callout tone="warn">
                                    <p>{VERIFY_IDENTITY_MESSAGE}</p>
                                    <VerifyIdentityButton
                                        features=&["arm"]
                                        on_verified=Callback::new(move |()| {
                                            arm_reload.update(|n| *n += 1)
                                        })
                                    />
                                </Callout>
                            }
                                .into_any()
                        }
                        Err(e) if e.is_consent_required() => {
                            view! {
                                <Callout tone="warn">
                                    "Azure RBAC is unavailable — it needs consent to Azure Service Management (management.azure.com) and an Azure subscription you can read."
                                </Callout>
                            }
                                .into_any()
                        }
                        // Anything else is not a consent problem — a throttle,
                        // a network blip, a 403 with its own remediation. It
                        // used to be reported as "needs consent" with no way
                        // to try again.
                        Err(e) => {
                            view! {
                                <DetailLoadError
                                    error=e
                                    on_retry=Callback::new(move |()| {
                                        arm_reload.update(|n| *n += 1)
                                    })
                                />
                            }
                                .into_any()
                        }
                        Ok(res) => {
                            // Warn when the scan was partial — an identity
                            // shown with no high-privilege roles could be Owner
                            // on an unscanned/unreadable subscription, so a
                            // partial view must never read as authoritative.
                            let coverage = (res.skipped > 0)
                                .then(|| {
                                    let msg = format!(
                                        "Partial view — {} of {} subscriptions unreadable and skipped. Roles on subscriptions not scanned aren't shown.",
                                        res.skipped,
                                        res.total,
                                    );
                                    view! { <Callout tone="warn">{msg}</Callout> }
                                });
                            view! {
                                {coverage}
                                <DataTable
                                    headers=vec!["Role", "Scope", "Subscription"]
                                    rows=res.roles
                                    empty_message="No Azure role assignments found for this identity."
                                    row=|r: managed_identity::AzureRoleDto| {
                                        let badge = r
                                            .high_privilege
                                            .then(|| {
                                                view! {
                                                    <Badge label="High" tone=BadgeTone::Danger />
                                                }
                                            });
                                        view! {
                                            <tr>
                                                <td title=r.scope.clone()>
                                                    {r.role_name.clone()} {badge}
                                                </td>
                                                <td>{r.scope_level.clone()}</td>
                                                <td>{r.subscription.clone()}</td>
                                            </tr>
                                        }
                                            .into_any()
                                    }
                                />
                            }
                                .into_any()
                        }
                    }
                })}
            </Suspense>
        </div>
        </div>
        }})}
    }
}

/// Common built-in Azure RBAC roles (display name → role-definition GUID). These
/// GUIDs are the same across every subscription; the backend expands them to the
/// subscription-scoped role-definition path for the chosen scope.
const COMMON_AZURE_ROLES: &[(&str, &str)] = &[
    ("Reader", "acdd72a7-3385-48ef-bd42-f606fba81ae7"),
    ("Contributor", "b24988ac-6180-42a0-ab88-20f7382dd24c"),
    ("Owner", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
    (
        "User Access Administrator",
        "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
    ),
    (
        "Storage Blob Data Reader",
        "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
    ),
    (
        "Storage Blob Data Contributor",
        "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    ),
    (
        "Key Vault Secrets User",
        "4633458b-17de-408a-b874-0445c86b69e6",
    ),
    (
        "Key Vault Secrets Officer",
        "b86a8fe4-44ce-4948-aee5-eccb2c155cd6",
    ),
];

/// The `<Select>` value of the "Custom role definition id…" option, which
/// reveals a GUID input for any other built-in or custom role. Not a GUID, so it
/// can never collide with a [`COMMON_AZURE_ROLES`] entry.
const CUSTOM_ROLE_OPTION: &str = "custom";

/// Inline form to create an Azure RBAC role assignment for the selected managed
/// identity (`Microsoft.Authorization/roleAssignments` PUT). Collapsed by
/// default; on success it calls `on_assigned` so the parent re-reads the roles.
#[component]
fn AssignAzureRolePanel(
    /// Opened by the section's "Assign Azure role" button; the form closes it.
    open: RwSignal<bool>,
    #[prop(into)] tenant_id: Signal<Option<String>>,
    #[prop(into)] principal_id: Signal<Option<String>>,
    #[prop(into)] on_assigned: Callback<()>,
) -> impl IntoView {
    let session = use_session();
    let role = RwSignal::new(COMMON_AZURE_ROLES[0].1.to_string());
    let custom_role = RwSignal::new(String::new());
    let scope = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let submit = move |_| {
        if busy.get() {
            return;
        }
        let (Some(tid), Some(pid)) = (tenant_id.get(), principal_id.get()) else {
            return;
        };
        let scope_v = scope.get().trim().to_string();
        if scope_v.is_empty() {
            error.set(Some(
                "Enter a scope, e.g. /subscriptions/<id> or a resource path.".into(),
            ));
            return;
        }
        let role_v = if role.get() == CUSTOM_ROLE_OPTION {
            let custom = custom_role.get().trim().to_string();
            if !azapptoolkit_core::guid::is_guid(&custom) {
                error.set(Some(
                    "Enter the role definition id as a GUID, e.g. 974c5e8b-45b9-4653-ba55-5f855dd0fb88.".into(),
                ));
                return;
            }
            custom
        } else {
            role.get()
        };
        busy.set(true);
        error.set(None);
        leptos::task::spawn_local(async move {
            let outcome =
                managed_identity::assign_managed_identity_azure_role(&tid, &scope_v, &role_v, &pid)
                    .await;
            // Signed out or switched tenant while it ran: land nothing here,
            // and no toast that would surface in the next sign-in.
            if !session.is_active_tenant(&tid) {
                return;
            }
            match outcome {
                Ok(()) => {
                    open.set(false);
                    scope.set(String::new());
                    // The form collapsing was the only sign it had worked.
                    session.toast_success("Azure role assigned.");
                    on_assigned.try_run(());
                }
                Err(e) => {
                    // The shared recovery toast, aimed at ARM: "Grant consent"
                    // or "Verify identity" (an Azure-management MFA policy)
                    // for the audience this write rides — never the Graph
                    // write default. The inline text stays this form's message.
                    session.report_recovery_action(&e, "arm");
                    error.set(Some(e.message));
                }
            }
            busy.set(false);
        });
    };

    // The button that opened the form is gone: start in its first field.
    let form = NodeRef::<html::Div>::new();
    Effect::new(move |_| {
        if let Some(el) = form.get() {
            focus_first(&el, "select");
        }
    });

    view! {
        <div class="assign-azure-role">
            <Show when=move || open.get()>
                {
                    let submit = submit;
                    view! {
                        <div class="form-grid" node_ref=form>
                            <RequiresRole capability_key="azure_role_assign" />
                            <Field label="Role">
                                <Select value=role label="Role">
                                    {COMMON_AZURE_ROLES
                                        .iter()
                                        .map(|(name, guid)| {
                                            view! { <option value=*guid>{*name}</option> }
                                        })
                                        .collect_view()}
                                    <option value=CUSTOM_ROLE_OPTION>
                                        "Custom role definition id…"
                                    </option>
                                </Select>
                            </Field>
                            <Show when=move || role.get() == CUSTOM_ROLE_OPTION>
                                <Field label="Role definition id (GUID)">
                                    <Input value=custom_role />
                                </Field>
                            </Show>
                            <Field label="Scope (/subscriptions/<id>[/resourceGroups/<rg>])">
                                <Input value=scope />
                            </Field>
                            {move || {
                                error.get().map(|m| view! { <FormError>{m}</FormError> })
                            }}
                            <div class="actions-row">
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                                    on_click=Box::new(submit)
                                    disabled=Signal::derive(move || busy.get())
                                >
                                    {move || {
                                        if busy.get() {
                                            view! {
                                                <Spinner />
                                            }
                                                .into_any()
                                        } else {
                                            view! { "Assign" }.into_any()
                                        }
                                    }}
                                </Button>
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                    on_click=Box::new(move |_| open.set(false))
                                    disabled=Signal::derive(move || busy.get())
                                >
                                    "Cancel"
                                </Button>
                            </div>
                        </div>
                    }
                }
            </Show>
        </div>
    }
}
