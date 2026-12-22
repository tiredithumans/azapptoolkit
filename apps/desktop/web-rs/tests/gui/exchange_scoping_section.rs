//! GUI tests for the Exchange scoping section's own grant ("Grant scoped
//! access"), where nobody picks permissions: an app registration's come from
//! what it declares, a bare service principal's from what its tab last read.
//! Either may hold another mail permission that stays organization-wide, so the
//! confirmation promises only the scoped ones, the request never claims a
//! person picked them (which is what makes the backend report the rest), and
//! the warning is shown instead of a success toast.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_dto::exchange::{ExchangeRoleAssignmentDto, ExchangeScopeGroupDto};
use azapptoolkit_web_rs::components::exchange_scoping_section::ExchangeScopingSection;
use azapptoolkit_web_rs::components::scope_wizard::ScopeTarget;
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};

const GRANT: &str = "Grant scoped access (recommended)";
const LEFT_OVER: &str = "If it holds another mail permission that Exchange can scope, that one \
                         stays organization-wide and the result names it.";
const ONLY_THE_GROUP: &str = "this principal can reach only the mailboxes in the managed group";
const WARNING: &str = "Mail.ReadWrite still granted organization-wide in Microsoft Entra ID";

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

/// Confirm the recommended grant, answer it with a warning, and return the
/// arguments `command` was sent.
async fn grant_with_a_warning(command: &str, reloads: RwSignal<u32>) -> serde_json::Value {
    let mut result = fixtures::exchange_access_result();
    result.warnings = vec![WARNING.to_string()];
    ts::mock_ok(command, &result);

    ts::click_button_labelled(GRANT);
    ts::wait_for(|| ts::has_button_labelled("Grant scoped access")).await;
    assert!(ts::body_contains(LEFT_OVER));
    assert!(
        !ts::body_contains(ONLY_THE_GROUP),
        "another permission may still reach every mailbox"
    );

    ts::click_button_labelled("Grant scoped access");
    ts::wait_for(|| ts::body_contains(WARNING)).await;
    assert_eq!(
        reloads.get_untracked(),
        0,
        "the caller's reload would rebuild the section and drop the warning"
    );
    let args = ts::last_call(command).unwrap().args;
    assert_eq!(args["removeUnscopedEntraGrants"], true);
    assert_eq!(args["permissionsPicked"], false, "nobody picked: {args}");
    args
}

#[wasm_bindgen_test]
async fn scoping_all_of_an_apps_access_says_what_stays_organization_wide() {
    let (_m, reloads) = mount(Some("obj-app")).await;
    assert!(ts::body_contains(
        "one it holds but doesn't declare isn't scoped"
    ));
    let args = grant_with_a_warning("grant_exchange_mailbox_access", reloads).await;
    assert!(args["permissions"].is_null(), "all it declares: {args}");
}

#[wasm_bindgen_test]
async fn scoping_a_bare_service_principal_says_what_stays_organization_wide() {
    let (_m, reloads) = mount(None).await;
    let args = grant_with_a_warning("grant_managed_identity_scoped_exchange_access", reloads).await;
    assert_eq!(args["mailPermissions"], serde_json::json!(["Mail.Read"]));
}
