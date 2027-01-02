use super::*;
use crate::bindings::managed_identity::AppRoleGrantDto;
use crate::components::sharepoint_item_scopes_section::SharePointItemScopesSection;
use crate::components::sharepoint_sites_section::SharePointSitesSection;
use crate::views::sp_permissions::SpPermissions;
use azapptoolkit_core::scoping::{
    is_scoped_sharepoint_item_resource_permission, is_sharepoint_site_access_permission,
};

/// What the app's service principal **holds** ([`SpPermissions`]), then the
/// delegated scopes it publishes. The app roles it exposes are managed on the
/// "App roles" tab.
#[component]
pub fn PermissionsContent(signal: Signal<Arc<EnterpriseApplicationDetail>>) -> impl IntoView {
    let sp_id = Signal::derive(move || signal.with(|d| d.service_principal.id.clone()));
    let app_id = Signal::derive(move || signal.with(|d| d.service_principal.app_id.clone()));
    let display_name =
        Signal::derive(move || signal.with(|d| d.service_principal.display_name.clone()));
    let reload = RwSignal::new(0_u32);

    let sharepoint = Callback::new(move |list: Vec<AppRoleGrantDto>| {
        let has_sites = list.iter().any(|p| {
            p.app_role_value.as_deref().is_some_and(|v| {
                is_sharepoint_site_access_permission(p.resource_app_id.as_deref(), v)
            })
        });
        // Item grants are recorded on an app registration, so the section needs
        // the paired one; a bare SP has nowhere to keep the record.
        let item_values: Vec<String> = list
            .iter()
            .filter_map(|p| {
                p.app_role_value.clone().filter(|v| {
                    is_scoped_sharepoint_item_resource_permission(p.resource_app_id.as_deref(), v)
                })
            })
            .collect();
        let paired_app = signal.with(|d| d.service_principal.paired_app_registration_id.clone());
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
        let sharepoint_section = has_sites.then(|| {
            view! {
                <SharePointSitesSection
                    app_id=app_id
                    app_display_name=display_name
                />
            }
        });
        view! {
            {sharepoint_section}
            {item_section}
        }
        .into_any()
    });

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
        <SpPermissions
            sp_id=sp_id
            app_id=app_id
            display_name=display_name
            is_managed_identity=false
            reload=reload
            sharepoint=sharepoint
        />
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
