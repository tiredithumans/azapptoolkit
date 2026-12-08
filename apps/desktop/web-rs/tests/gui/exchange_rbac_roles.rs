//! GUI tests for mailbox access a bare service principal holds ONLY through
//! Exchange RBAC for Applications.
//!
//! Scoping a managed identity assigns Exchange roles over a management scope
//! and removes the org-wide Microsoft Entra grant, and a bare service principal
//! has no manifest to declare anything in. Its Permissions tab listed Entra
//! grants only, so a correctly scoped identity read "holds no application
//! permissions" while the Permission tester showed its mailbox access. The tab
//! now asks Exchange for the principal's role assignments and lists them.
//!
//! Mounted through the managed-identity detail window; the enterprise pane's
//! twin lives in `enterprise_rbac_roles.rs` (its own shard).
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_dto::exchange::{
    ExchangeAccessRemovalResult, ExchangeRoleAssignmentDto, ExchangeScopeGroupDto, MailScopeEntry,
};
use azapptoolkit_dto::managed_identity::{AppRoleGrantDto, AzureRolesResult};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::managed_identities::ManagedIdentityDetailWindow;

const HEADING: &str = "Exchange RBAC roles";
const EMPTY: &str = "This identity holds no application permissions.";
const SCOPE: &str = "app_scope_mi-0-appid";

fn scoped_roles() -> Vec<ExchangeRoleAssignmentDto> {
    vec![
        fixtures::exchange_role_assignment("Application Mail.Read", SCOPE),
        fixtures::exchange_role_assignment("Application Mail.Send", SCOPE),
    ]
}

/// Mock everything the window reads except the role assignments (each test
/// decides those), mount it for identity `mi-0`, and land on Permissions.
async fn mount(grants: Vec<AppRoleGrantDto>) -> ts::Mounted {
    ts::mock_ok(
        "list_managed_identities",
        &fixtures::managed_identities(&["mi-prod-api"]),
    );
    ts::mock_ok("list_held_app_role_grants", &grants);
    ts::mock_ok(
        "get_grant_expiries",
        &Vec::<azapptoolkit_core::audit::GrantExpiry>::new(),
    );
    ts::mock_ok(
        "get_mail_scopes_for_principal",
        &Vec::<MailScopeEntry>::new(),
    );
    ts::mock_ok(
        "list_managed_identity_azure_roles",
        &AzureRolesResult::default(),
    );
    // Read once the Exchange scoping section is expanded. `get_tenant_defaults`
    // is an infallible invoke: unmocked, it panics the whole test binary.
    ts::mock_ok("get_tenant_defaults", &fixtures::tenant_defaults());
    ts::mock_ok(
        "list_exchange_scope_group",
        &ExchangeScopeGroupDto {
            group_name: "app_scope_group_mi-0-appid".to_string(),
            exists: true,
            primary_smtp_address: Some("app_scope_group_mi-0-appid@contoso.com".to_string()),
            distinguished_name: Some("CN=app_scope_group_mi-0-appid,OU=contoso".to_string()),
            members: Vec::new(),
        },
    );
    let m = ts::mount_view(|| {
        view! { <ManagedIdentityDetailWindow mi_id=Signal::derive(|| "mi-0".to_string()) /> }
    });
    m.session.last_mi_tab.set("permissions".to_string());
    ts::wait_for(|| ts::body_contains("Current permissions")).await;
    m
}

#[wasm_bindgen_test]
async fn rbac_only_access_is_listed_on_the_permissions_tab() {
    ts::reset();
    ts::mock_ok("list_exchange_role_assignments", &scoped_roles());
    let _m = mount(Vec::new()).await;

    ts::wait_for(|| ts::body_contains(HEADING)).await;
    assert!(ts::body_contains("Application Mail.Read"));
    assert!(ts::body_contains("Application Mail.Send"));
    assert!(ts::body_contains(SCOPE), "the mailbox scope is named");
    assert!(
        !ts::body_contains(EMPTY),
        "an identity with mailbox access must not read as holding nothing"
    );
    assert!(
        ts::body_contains("Exchange scoping"),
        "the scoping section is offered so the scope can be changed or removed"
    );
    let call = ts::last_call("list_exchange_role_assignments").unwrap();
    assert_eq!(
        call.args.get("appId").and_then(|v| v.as_str()),
        Some("mi-0-appid"),
        "Exchange is asked by the identity's appId"
    );
}

#[wasm_bindgen_test]
async fn the_section_offers_no_grant_when_there_is_nothing_to_scope() {
    ts::reset();
    ts::mock_ok("list_exchange_role_assignments", &scoped_roles());
    let _m = mount(Vec::new()).await;
    ts::wait_for(|| ts::body_contains(HEADING)).await;

    ts::click_button_labelled_in(".detail-section", "Show");
    ts::wait_for(|| ts::has_button_labelled("Remove all…")).await;
    // With no mail permission held there is nothing for a grant to derive roles
    // from: the backend refuses it (`no_scopable_permission`).
    assert!(!ts::has_button_labelled(
        "Grant scoped access (recommended)"
    ));
    assert!(!ts::has_button_labelled("Grant scoped (remove org-wide)"));
    assert_eq!(
        ts::body_text().matches("Application Mail.Send").count(),
        1,
        "the roles are listed once, in the table above the section"
    );
}

#[wasm_bindgen_test]
async fn a_never_scoped_identity_shows_nothing_extra() {
    ts::reset();
    ts::mock_ok(
        "list_exchange_role_assignments",
        &Vec::<ExchangeRoleAssignmentDto>::new(),
    );
    let _m = mount(Vec::new()).await;

    ts::wait_for(|| ts::body_contains(EMPTY)).await;
    assert!(!ts::body_contains(HEADING));
    assert!(!ts::body_contains("Exchange scoping"));
    assert_eq!(ts::call_count("list_exchange_role_assignments"), 1);
}

#[wasm_bindgen_test]
async fn an_unreadable_exchange_keeps_the_entra_grants_and_offers_consent() {
    ts::reset();
    ts::mock_err(
        "list_exchange_role_assignments",
        &fixtures::ui_error("consent_required", "Exchange consent is required."),
    );
    let _m = mount(vec![fixtures::held_grant("User.Read.All")]).await;

    ts::wait_for(|| ts::body_contains("Exchange RBAC roles unavailable")).await;
    assert!(ts::has_button_labelled("Grant consent & retry"));
    assert!(
        ts::body_contains("User.Read.All"),
        "the Entra grants still render when Exchange can't be read"
    );

    ts::mock_ok("list_exchange_role_assignments", &scoped_roles());
    ts::click_button_labelled("Retry");
    ts::wait_for(|| ts::body_contains("Application Mail.Read")).await;
    assert!(!ts::body_contains("Exchange RBAC roles unavailable"));
}

#[wasm_bindgen_test]
async fn removing_the_assignments_clears_the_table_and_the_section() {
    ts::reset();
    ts::mock_ok("list_exchange_role_assignments", &scoped_roles());
    let _m = mount(Vec::new()).await;
    ts::wait_for(|| ts::body_contains(HEADING)).await;

    ts::click_button_labelled_in(".detail-section", "Show");
    ts::wait_for(|| ts::has_button_labelled("Remove all…")).await;
    ts::click_button_labelled("Remove all…");
    ts::wait_for(|| ts::has_button_labelled("Remove assignments")).await;
    assert!(
        ts::body_contains("loses its mailbox access"),
        "with no Entra grant behind it, removal revokes rather than widens"
    );

    ts::mock_ok(
        "remove_exchange_mailbox_access",
        &ExchangeAccessRemovalResult {
            app_id: "mi-0-appid".to_string(),
            removed_assignments: vec![
                "Application Mail.Read".to_string(),
                "Application Mail.Send".to_string(),
            ],
            failed: Vec::new(),
            warnings: Vec::new(),
        },
    );
    ts::mock_ok(
        "list_exchange_role_assignments",
        &Vec::<ExchangeRoleAssignmentDto>::new(),
    );
    ts::click_button_labelled("Remove assignments");

    ts::wait_for(|| ts::body_contains(EMPTY)).await;
    assert!(!ts::body_contains(HEADING));
    assert!(!ts::body_contains("Exchange scoping"));
}
