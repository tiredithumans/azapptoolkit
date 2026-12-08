//! The enterprise app's Permissions tab lists mailbox access held ONLY through
//! Exchange RBAC for Applications — the twin of `exchange_rbac_roles.rs`, which
//! covers the managed-identity window. Both are bare service principals: a
//! scoped one keeps no Microsoft Entra grant, so without the Exchange read its
//! Permissions tab showed nothing.
//!
//! Mounts `PermissionsContent` directly, like `enterprise_access_tab` mounts
//! its tab (same shard, same linked pane).
#![cfg(target_arch = "wasm32")]

use std::sync::Arc;

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_dto::exchange::{ExchangeRoleAssignmentDto, MailScopeEntry};
use azapptoolkit_dto::managed_identity::AppRoleGrantDto;
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::enterprise_application_detail_pane::permissions::PermissionsContent;

const HEADING: &str = "Exchange RBAC roles";

fn mount(grants: Vec<AppRoleGrantDto>) -> ts::Mounted {
    ts::mock_ok("list_held_app_role_grants", &grants);
    ts::mock_ok(
        "get_grant_expiries",
        &Vec::<azapptoolkit_core::audit::GrantExpiry>::new(),
    );
    ts::mock_ok(
        "get_mail_scopes_for_principal",
        &Vec::<MailScopeEntry>::new(),
    );
    let detail = Arc::new(fixtures::enterprise_application_detail(
        "sp-demo",
        "Contoso Mail Sync",
    ));
    ts::mount_view(move || {
        let d = detail.clone();
        view! { <PermissionsContent signal=Signal::derive(move || d.clone()) /> }
    })
}

#[wasm_bindgen_test]
async fn rbac_only_access_is_listed_on_the_enterprise_permissions_tab() {
    ts::reset();
    ts::mock_ok(
        "list_exchange_role_assignments",
        &vec![fixtures::exchange_role_assignment(
            "Application Mail.Read",
            "app_scope_contoso",
        )],
    );
    let _m = mount(Vec::new());

    ts::wait_for(|| ts::body_contains(HEADING)).await;
    assert!(ts::body_contains("Application Mail.Read"));
    assert!(ts::body_contains("app_scope_contoso"));
    assert!(!ts::body_contains(
        "This identity holds no application permissions."
    ));
    assert!(ts::body_contains("Exchange scoping"));
}

#[wasm_bindgen_test]
async fn an_unreadable_exchange_keeps_the_enterprise_grants() {
    ts::reset();
    ts::mock_err(
        "list_exchange_role_assignments",
        &fixtures::ui_error("consent_required", "Exchange consent is required."),
    );
    let _m = mount(vec![fixtures::held_grant("User.Read.All")]);

    ts::wait_for(|| ts::body_contains("Exchange RBAC roles unavailable")).await;
    assert!(ts::has_button_labelled("Grant consent & retry"));
    assert!(ts::body_contains("User.Read.All"));

    ts::mock_ok(
        "list_exchange_role_assignments",
        &Vec::<ExchangeRoleAssignmentDto>::new(),
    );
    ts::click_button_labelled("Retry");
    ts::wait_for(|| !ts::body_contains("Exchange RBAC roles unavailable")).await;
    assert!(!ts::body_contains(HEADING));
}
