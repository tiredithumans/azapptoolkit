//! GUI tests for the Exchange scoping section's own grant ("Grant scoped
//! access"), where nobody picks permissions. An app registration's roles come
//! from what it declares, so a mail permission it only holds stays
//! organization-wide: the confirmation says so, the request names no
//! permissions (which is what makes the backend report it), and the warning is
//! shown instead of a success toast. A bare service principal has no
//! declaration and scopes everything it holds.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_dto::exchange::{ExchangeRoleAssignmentDto, ExchangeScopeGroupDto};
use azapptoolkit_web_rs::components::exchange_scoping_section::ExchangeScopingSection;
use azapptoolkit_web_rs::components::scope_wizard::ScopeTarget;
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};

const GRANT: &str = "Grant scoped access (recommended)";
const UNDECLARED: &str =
    "A mail permission the app holds but doesn't declare stays organization-wide";
const ONLY_THE_GROUP: &str = "this principal can reach only the mailboxes in the managed group";

/// Mount the expanded section for an app registration (`object_id`) or a bare
/// service principal (`None`), with an existing managed group. Returns the
/// count of caller reloads beside the mount.
async fn mount(object_id: Option<&'static str>) -> (ts::Mounted, RwSignal<u32>) {
    ts::reset();
    ts::mock_ok("get_tenant_defaults", &fixtures::tenant_defaults());
    ts::mock_ok(
        "list_exchange_role_assignments",
        &Vec::<ExchangeRoleAssignmentDto>::new(),
    );
    ts::mock_ok(
        "list_exchange_scope_group",
        &ExchangeScopeGroupDto {
            group_name: "app_scope_group_app-0".to_string(),
            exists: true,
            primary_smtp_address: Some("app_scope_group_app-0@contoso.com".to_string()),
            distinguished_name: Some("CN=app_scope_group_app-0,OU=contoso".to_string()),
            members: Vec::new(),
        },
    );
    let reloads = RwSignal::new(0_u32);
    let m = ts::mount_view(move || {
        view! {
            <ExchangeScopingSection
                app_id=Signal::derive(|| "app-0".to_string())
                target=Signal::derive(move || ScopeTarget {
                    object_id: object_id.map(str::to_string),
                    sp_object_id: "sp-app".to_string(),
                    app_id: "app-0".to_string(),
                    display_name: "Payroll".to_string(),
                    is_managed_identity: false,
                })
                mail_permissions=Signal::derive(|| vec!["Mail.Read".to_string()])
                on_changed=Callback::new(move |()| reloads.update(|n| *n += 1))
            />
        }
    });
    ts::click_button_labelled("Show");
    ts::wait_for(|| ts::body_contains("managed group “app_scope_group_app-0”")).await;
    (m, reloads)
}

#[wasm_bindgen_test]
async fn scoping_all_of_an_apps_access_says_what_stays_organization_wide() {
    let (_m, reloads) = mount(Some("obj-app")).await;
    let left = "Mail.ReadWrite still granted organization-wide in Microsoft Entra ID";
    let mut result = fixtures::exchange_access_result();
    result.warnings = vec![left.to_string()];
    ts::mock_ok("grant_exchange_mailbox_access", &result);

    assert!(ts::body_contains(
        "one it holds but doesn't declare isn't scoped"
    ));
    ts::click_button_labelled(GRANT);
    ts::wait_for(|| ts::has_button_labelled("Grant scoped access")).await;
    assert!(ts::body_contains(UNDECLARED));
    assert!(
        !ts::body_contains(ONLY_THE_GROUP),
        "an undeclared permission may still reach every mailbox"
    );

    ts::click_button_labelled("Grant scoped access");
    ts::wait_for(|| ts::body_contains(left)).await;
    let call = ts::last_call("grant_exchange_mailbox_access").unwrap();
    assert!(
        call.args["permissions"].is_null(),
        "nobody picked the permissions, so the request must not name any: {}",
        call.args
    );
    assert_eq!(call.args["removeUnscopedEntraGrants"], true);
    assert_eq!(
        reloads.get_untracked(),
        0,
        "the caller's reload would rebuild the section and drop the warning"
    );
}

#[wasm_bindgen_test]
async fn a_bare_service_principals_confirmation_promises_only_the_group() {
    let (_m, _) = mount(None).await;

    ts::click_button_labelled(GRANT);
    ts::wait_for(|| ts::has_button_labelled("Grant scoped access")).await;
    assert!(ts::body_contains(ONLY_THE_GROUP));
    assert!(!ts::body_contains(UNDECLARED));
}
