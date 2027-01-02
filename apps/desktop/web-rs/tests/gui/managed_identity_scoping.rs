//! GUI test for the Managed Identity grant path through the unified "Grant
//! access" wizard. The retired inline "Add permission" picker/Grant button is
//! gone: granting an application permission to a managed identity (a bare service
//! principal) now goes through the wizard's org-wide path
//! (`grant_managed_identity_permission`), and scoping is reachable from the same
//! wizard (its mechanism coverage lives in `scope_wizard.rs`).
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_dto::exchange::MailScopeEntry;
use azapptoolkit_dto::managed_identity::{
    AppRoleGrantDto, AzureRolesResult, GrantManagedIdentityResult,
};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::managed_identities::ManagedIdentityDetailWindow;

const REVOKE: &str = "[aria-label='Revoke permission User.Read.All on Microsoft Graph']";

fn mi_grant_result() -> GrantManagedIdentityResult {
    GrantManagedIdentityResult {
        managed_identity_id: "mi-0".to_string(),
        granted: vec!["Mail.Read".to_string()],
        skipped: Vec::new(),
        failures: Vec::new(),
    }
}

/// Mock the MI resolution + detail resources + catalog, mount the self-contained
/// detail window for the identity, and land on its Permissions tab. The window
/// resolves the identity (id `mi-0`) from the mocked `list_managed_identities`.
async fn mount_mi_permissions() -> ts::Mounted {
    mount_mi_permissions_with(Vec::new(), Vec::new()).await
}

/// [`mount_mi_permissions`] holding `grants`, with `expiries` set on them.
async fn mount_mi_permissions_with(
    grants: Vec<AppRoleGrantDto>,
    expiries: Vec<azapptoolkit_core::audit::GrantExpiry>,
) -> ts::Mounted {
    mock_mi(grants, expiries);
    let m = mount_window();
    // Land the pane on its Permissions tab (consumed once on mount, before the
    // window's resource resolves and mounts the pane).
    m.session.last_mi_tab.set("permissions".to_string());
    ts::wait_for(|| ts::body_contains("Current permissions")).await;
    m
}

/// Mount the detail window for `mi-0`. The pane opens on Overview.
fn mount_window() -> ts::Mounted {
    ts::mount_view(|| {
        view! { <ManagedIdentityDetailWindow mi_id=Signal::derive(|| "mi-0".to_string()) /> }
    })
}

/// Reset, then mock everything the window and its tabs read.
fn mock_mi(grants: Vec<AppRoleGrantDto>, expiries: Vec<azapptoolkit_core::audit::GrantExpiry>) {
    ts::reset();
    ts::mock_ok(
        "list_managed_identities",
        &fixtures::managed_identities(&["mi-prod-api"]),
    );
    ts::mock_ok("list_held_app_role_grants", &grants);
    ts::mock_ok("get_grant_expiries", &expiries);
    ts::mock_ok(
        "get_mail_scopes_for_principal",
        &Vec::<MailScopeEntry>::new(),
    );
    ts::mock_ok(
        "list_exchange_role_assignments",
        &Vec::<azapptoolkit_dto::exchange::ExchangeRoleAssignmentDto>::new(),
    );
    ts::mock_ok(
        "list_managed_identity_azure_roles",
        &AzureRolesResult::default(),
    );
    ts::mock_ok(
        "list_catalog_resources",
        &vec![fixtures::graph_resource_summary()],
    );
    ts::mock_ok(
        "list_resource_permission_counts",
        &vec![fixtures::graph_resource_summary()],
    );
    ts::mock_ok(
        "list_resource_permissions",
        &fixtures::graph_resource_permissions(&["Mail.Read", "User.Read.All"]),
    );
}

/// What the Permissions and Azure tabs read when they mount.
const TAB_READS: [&str; 4] = [
    "list_held_app_role_grants",
    "get_grant_expiries",
    "list_exchange_role_assignments",
    "list_managed_identity_azure_roles",
];

fn tab_reads() -> [usize; 4] {
    TAB_READS.map(ts::call_count)
}

/// Opening an identity lands on Overview, which shows the identity alone. The
/// Azure scan costs a call per subscription, so it waits for its tab.
#[wasm_bindgen_test]
async fn opening_an_identity_reads_only_its_overview() {
    mock_mi(Vec::new(), Vec::new());
    let _m = mount_window();
    ts::wait_for(|| ts::body_contains("Object ID")).await;
    ts::tick().await;
    assert_eq!(tab_reads(), [0, 0, 0, 0]);

    ts::click_button_labelled("Azure RBAC");
    ts::wait_for(|| ts::body_contains("No Azure role assignments found")).await;
    assert_eq!(tab_reads(), [0, 0, 0, 1]);

    ts::click_button_labelled("Permissions");
    ts::wait_for(|| ts::body_contains("This identity holds no application permissions.")).await;
    assert_eq!(tab_reads(), [1, 1, 1, 1]);
}

/// A Refresh rebuilds the pane, and the open tab re-reads by mounting again: a
/// tab resource that also tracked the window's reload would read twice.
#[wasm_bindgen_test]
async fn a_refresh_reads_the_open_tab_once() {
    mock_mi(Vec::new(), Vec::new());
    ts::mock_ok("invalidate_list_cache", &());
    let _m = mount_window();
    ts::wait_for(|| ts::body_contains("Object ID")).await;
    ts::click_button_labelled("Azure RBAC");
    ts::wait_for(|| ts::body_contains("No Azure role assignments found")).await;

    ts::click("[aria-label='Refresh this application']");
    ts::wait_for(|| ts::call_count("list_managed_identities") == 2).await;
    ts::wait_for(|| ts::body_contains("No Azure role assignments found")).await;
    for _ in 0..5 {
        ts::tick().await;
    }
    assert_eq!(tab_reads(), [0, 0, 0, 2]);

    ts::click_button_labelled("Permissions");
    ts::wait_for(|| ts::body_contains("This identity holds no application permissions.")).await;
    ts::click("[aria-label='Refresh this application']");
    ts::wait_for(|| ts::call_count("list_managed_identities") == 3).await;
    ts::wait_for(|| ts::body_contains("This identity holds no application permissions.")).await;
    for _ in 0..5 {
        ts::tick().await;
    }
    assert_eq!(tab_reads(), [2, 2, 2, 2]);
}

/// A revoke started while a Refresh is about to rebuild the pane would land on
/// a disposed tab: no toast, and a list that may still show the grant.
#[wasm_bindgen_test]
async fn a_refresh_in_flight_holds_the_revoke_button() {
    use wasm_bindgen::JsCast;
    let revoke_disabled =
        || ts::query(REVOKE).map(|b| b.unchecked_into::<web_sys::HtmlButtonElement>().disabled());
    let _m =
        mount_mi_permissions_with(vec![fixtures::held_grant("User.Read.All")], Vec::new()).await;
    ts::wait_for(|| revoke_disabled() == Some(false)).await;
    ts::mock_pending("invalidate_list_cache");
    ts::click("[aria-label='Refresh this application']");
    ts::wait_for(|| revoke_disabled() == Some(true)).await;
    ts::resolve_pending("invalidate_list_cache", &());
    ts::wait_for(|| revoke_disabled() == Some(false)).await;
}

/// The SharePoint section shows `Sites.Selected` reach only: an org-wide
/// `Sites.*` grant has no per-site list, unlike on the enterprise tab.
#[wasm_bindgen_test]
async fn only_sites_selected_offers_the_sharepoint_section() {
    let _m =
        mount_mi_permissions_with(vec![fixtures::held_grant("Sites.Read.All")], Vec::new()).await;
    ts::wait_for(|| ts::body_contains("Sites.Read.All")).await;
    assert!(!ts::body_contains("SharePoint site access"));
    let _m =
        mount_mi_permissions_with(vec![fixtures::held_grant("Sites.Selected")], Vec::new()).await;
    ts::wait_for(|| ts::body_contains("SharePoint site access")).await;
}

/// The button and the form replace each other, so whichever leaves takes the
/// keyboard focus with it unless the other picks it up.
#[wasm_bindgen_test]
async fn the_assign_azure_role_form_keeps_the_keyboard_focus() {
    let m = mount_mi_permissions().await;
    m.session.last_mi_tab.set("azure".to_string());
    ts::click_button_labelled("Azure RBAC");
    ts::wait_for(|| ts::button_labelled_enabled("+ Assign Azure role")).await;

    ts::focus("header.row-between .actions-row button");
    ts::click_button_labelled("+ Assign Azure role");
    ts::wait_for(|| ts::focused_matches(".assign-azure-role select")).await;

    ts::focus(".assign-azure-role .actions-row button:last-child");
    ts::click_button_labelled_in(".assign-azure-role", "Cancel");
    ts::wait_for(|| ts::focused_matches("header.row-between .actions-row button")).await;
}

#[wasm_bindgen_test]
async fn granting_a_permission_orgwide_through_the_wizard() {
    let _m = mount_mi_permissions().await;
    ts::mock_ok("grant_managed_identity_permission", &mi_grant_result());

    // Open the unified wizard from the pane's "Grant access" button.
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| !ts::query_all(".permission-picker__row").is_empty()).await;

    // Step 1 — pick a non-scopable permission, so the wizard offers org-wide only
    // (the bare-SP grant goes through `grant_managed_identity_permission`).
    ts::select_picker_permission("User.Read.All");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    // Wizard buttons are scoped to the modal, disambiguated from the pane's own
    // "Grant access" entry button.
    ts::click_button_labelled_in(".modal", "Next");

    // Step 2 — not scopable: the note explains why, and org-wide is forced.
    ts::wait_for(|| ts::body_contains("This permission can't be scoped here")).await;
    ts::click_button_labelled_in(".modal", "Next");

    // Step 3 — review, then grant.
    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    ts::click_button_labelled_in(".modal", "Grant access");
    ts::wait_for(|| ts::call_count("grant_managed_identity_permission") == 1).await;

    let call = ts::last_call("grant_managed_identity_permission").unwrap();
    assert!(
        call.args
            .get("roles")
            .and_then(|r| r.as_array())
            .map(|a| a.iter().any(|v| v.as_str() == Some("User.Read.All")))
            .unwrap_or(false),
        "the picked permission is granted org-wide by value"
    );
}

#[wasm_bindgen_test]
async fn detail_pane_offers_the_grant_wizard() {
    let _m = mount_mi_permissions().await;
    // The single unified entry point opens the wizard (full catalog).
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::body_contains("Step 1 of 3 — Select permissions")).await;
}

/// The held-permissions panel offers Meeting policy… on an online-meeting
/// grant and not on others (C3i).
#[wasm_bindgen_test]
async fn a_managed_identitys_meeting_grant_offers_the_meeting_policy() {
    use wasm_bindgen::JsCast;
    let _m = mount_mi_permissions_with(
        vec![
            fixtures::held_grant("OnlineMeetings.Read.All"),
            fixtures::held_grant("User.Read.All"),
        ],
        Vec::new(),
    )
    .await;
    ts::wait_for(|| {
        ts::query("[aria-label='Meeting policy for OnlineMeetings.Read.All']").is_some()
    })
    .await;
    // Both rows have rendered (the other grant's Expiry button is there), so
    // the absence below is real.
    assert!(ts::query("[aria-label='Set expiry for User.Read.All on Microsoft Graph']").is_some());
    assert!(ts::query("[aria-label='Meeting policy for User.Read.All']").is_none());
    let button: web_sys::HtmlElement =
        ts::query("[aria-label='Meeting policy for OnlineMeetings.Read.All']")
            .expect("the meeting grant's button")
            .unchecked_into();
    button.click();
    ts::wait_for(|| ts::body_contains("Meeting access policy")).await;
}

/// A managed identity's held grants show their expiry dates and offer the
/// Expiry button: the only way to extend or clear a date it was given.
#[wasm_bindgen_test]
async fn a_managed_identitys_held_grant_shows_and_edits_its_expiry() {
    use wasm_bindgen::JsCast;
    let grant = fixtures::held_grant("User.Read.All");
    let expiry = azapptoolkit_core::audit::GrantExpiry {
        resource_app_id: fixtures::MICROSOFT_GRAPH_APP_ID.to_string(),
        app_role_id: grant.app_role_id.clone(),
        expires_on: "2099-12-24".parse().unwrap(),
    };
    let _m = mount_mi_permissions_with(vec![grant], vec![expiry]).await;
    ts::wait_for(|| ts::body_contains("Expires 2099-12-24")).await;
    let button: web_sys::HtmlElement =
        ts::query("[aria-label='Set expiry for User.Read.All on Microsoft Graph']")
            .expect("the held grant's Expiry button")
            .unchecked_into();
    button.click();
    ts::wait_for(|| ts::body_contains("Expiry for User.Read.All")).await;
}

/// Revoking a held grant names it, deletes that assignment, and re-reads the
/// held list once.
#[wasm_bindgen_test]
async fn revoking_a_managed_identitys_grant_confirms_it_and_rereads_the_list() {
    let grant = fixtures::held_grant("User.Read.All");
    let m = mount_mi_permissions_with(vec![grant.clone()], Vec::new()).await;
    ts::wait_for(|| ts::query(REVOKE).is_some()).await;
    ts::mock_ok("revoke_app_role_assignment", &());

    ts::click(REVOKE);
    ts::wait_for(|| ts::body_contains("Revokes this managed identity's held app-role assignment"))
        .await;
    assert_eq!(ts::text(".confirm-dialog__subject"), "User.Read.All");
    assert_eq!(ts::call_count("revoke_app_role_assignment"), 0);

    ts::mock_ok("list_held_app_role_grants", &Vec::<AppRoleGrantDto>::new());
    ts::click_button_labelled_in(".modal", "Revoke");
    ts::wait_for(|| ts::body_contains("This identity holds no application permissions.")).await;

    let call = ts::last_call("revoke_app_role_assignment").unwrap();
    assert_eq!(call.arg_str("servicePrincipalId").as_deref(), Some("mi-0"));
    assert_eq!(
        call.arg_str("assignmentId").as_deref(),
        Some(grant.assignment_id.as_str())
    );
    assert!(ts::query(".modal").is_none(), "the dialog closed");
    assert!(
        m.session
            .toasts
            .with_untracked(|t| t.iter().any(|t| t.message == "Revoked User.Read.All."))
    );
    assert_eq!(ts::call_count("list_held_app_role_grants"), 2);
}
