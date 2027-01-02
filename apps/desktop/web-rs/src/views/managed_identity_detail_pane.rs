//! Detail pane for a managed identity: header (TypeChip + name + Refresh) and
//! the Overview, Permissions and Azure RBAC tabs. `ManagedIdentityDetailWindow`
//! resolves the identity and owns Refresh; each tab owns its reads and its own
//! reload, created in the tab body, so nothing is read from Azure or Exchange
//! until its tab is first opened.

use std::collections::HashSet;

use leptos::html;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use azapptoolkit_core::scoping::SP_SITES_SELECTED;

use crate::bindings::auth as auth_bindings;
use crate::bindings::managed_identity::{self, AppRoleGrantDto, ManagedIdentityDto};
use crate::components::app_site_access_panel::AppSiteAccessPanel;
use crate::components::collapsible_scoping_section::CollapsibleScopingSection;
use crate::components::detail_header::DetailHeader;
use crate::components::open_items_workspace::focus_is_lost;
use crate::components::requires_role::RequiresRole;
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, Callout, DataTable, DetailLoadError, Field,
    FormError, Input, ReadId, Select, SkeletonList, Spinner, TabBar, TabBarItem,
};
use crate::components::verify_identity_button::{VERIFY_IDENTITY_MESSAGE, VerifyIdentityButton};
use crate::state::use_session;
use crate::util::keep_alive;
use crate::views::managed_identities::chip_kind_for;
use crate::views::sp_permissions::SpPermissions;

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

    /// True while the window's Refresh is busting the list cache.
    #[prop(into)]
    refreshing: Signal<bool>,
    #[prop(into)] on_refresh: Callback<()>,
) -> impl IntoView {
    let title = mi.display_name.clone();
    let mi_id = mi.id.clone();
    let mi_app_id = mi.app_id.clone();
    let mi_enabled = mi
        .account_enabled
        .map(|e| if e { "Enabled" } else { "Disabled" })
        .unwrap_or("Unknown");
    let chip_kind = chip_kind_for(mi.mi_subtype);

    let sp_id = Signal::stored(mi.id.clone());
    let app_id = Signal::stored(mi.app_id.clone());
    let display_name = Signal::stored(mi.display_name.clone());

    // Tabbed layout (Overview / Permissions / Azure RBAC) to match the app-reg
    // and enterprise panes — the Azure RBAC section was previously buried below
    // a long held-permissions list + grant picker. Restore the last-viewed tab
    // so it survives switching between identities.
    let session = use_session();
    let tenant = session.active_tenant;
    let active_tab = RwSignal::new(session.last_mi_tab.get_untracked());
    Effect::new(move |_| session.last_mi_tab.set(active_tab.get()));

    // Each tab body mounts on its first visit (`keep_alive`) and creates its own
    // resources there. A header Refresh rebuilds this pane, which re-reads the
    // open tab, so a tab's resources must not also track the window's reload.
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
        let reload = RwSignal::new(0_u32);
        // Owned outside the list's `Suspense`, so a re-read keeps the section open.
        let sharepoint_open = RwSignal::new(false);
        // Which SharePoint sites this MI reaches under Sites.Selected. A managed
        // identity CAN hold that grant (the Grant-access wizard's SharePoint arm
        // takes an MI), and it has no app registration to read them from — so
        // without this the sites it was scoped to are invisible from its own
        // detail pane. Read-only: no `on_pick`, since the per-site grant/revoke
        // flow lives on the app-registration and enterprise surfaces.
        let sharepoint = Callback::new(move |list: Vec<AppRoleGrantDto>| {
            list.iter()
                .any(|p| p.app_role_value.as_deref() == Some(SP_SITES_SELECTED))
                .then(|| {
                    view! {
                        <CollapsibleScopingSection
                            title="SharePoint site access"
                            capability_key="sharepoint_sites_selected"
                            open=sharepoint_open
                        >
                            <AppSiteAccessPanel app_id=app_id />
                        </CollapsibleScopingSection>
                    }
                })
                .into_any()
        });
        view! {
        <div class="mi-tab">
            <SpPermissions
                sp_id=sp_id
                app_id=app_id
                display_name=display_name
                is_managed_identity=true
                reload=reload
                sharepoint=sharepoint
                refreshing=refreshing
            />
        </div>
        }})}
        {keep_alive(active_tab, visited, "azure", move || {
        // Azure role assignments (an ARM call per subscription). Grants don't
        // change them, so they re-read only on this tab's own reload.
        let reload = RwSignal::new(0_u32);
        let azure_roles = LocalResource::new(move || {
            let tenant = tenant.get();
            let id = sp_id.get();
            let _ = reload.get();
            async move {
                let Some(t) = tenant else {
                    return Ok(managed_identity::AzureRolesResult::default());
                };
                managed_identity::list_managed_identity_azure_roles(&t.tenant_id, &id).await
            }
        });
        let consenting = RwSignal::new(false);
        let consent_error: RwSignal<Option<String>> = RwSignal::new(None);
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
                principal_id=sp_id
                on_assigned=Callback::new(move |()| {
                    reload.update(|n| *n += 1)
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
                                        Ok(()) => reload.update(|n| *n += 1),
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
                                            reload.update(|n| *n += 1)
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
                                        reload.update(|n| *n += 1)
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
    #[prop(into)] principal_id: Signal<String>,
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
        let Some(tid) = tenant_id.get() else {
            return;
        };
        let pid = principal_id.get();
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
