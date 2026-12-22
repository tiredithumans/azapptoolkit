//! GUI test for the unified, mechanism-dispatched "Grant access" wizard
//! (`ScopeWizard`). Step 1 is now the full live permission catalog
//! (`PermissionPicker`) as a multi-select cart; the wizard infers the scoping
//! mechanism from the whole cart and dispatches the apply per mechanism for an
//! app registration:
//!
//! - **Exchange (default):** picking mail permissions + the managed-group
//!   mailboxes DECLAREs each permission (no org-wide grant) and assigns the
//!   scoped Exchange RBAC roles with `removeUnscopedEntraGrants = true`.
//! - **Org-wide (rare):** the org-wide option grants via `grant_single_permission`.
//! - **SharePoint:** picking `Sites.Read.All` + a site URL routes to
//!   `convert_site_access_to_selected` with `removeOrgwide = true` and never
//!   touches Exchange RBAC.
//! - **SharePoint item:** picking `Files.SelectedOperations.Selected` + a folder
//!   URL routes to `grant_selected_item_access`, resolving each URL first so the
//!   operator sees what it is about to touch.
//! - **Mixed (not homogeneously scopable):** selecting permissions from two
//!   mechanisms — or two *levels* of the Selected family — hides scoping
//!   entirely and grants org-wide.
//! - **Pre-seed:** opening with a permission pre-selected jumps to the
//!   choose-access step; a preseed the wizard cannot scope (e.g. `Sites.*` on
//!   Office 365 SharePoint Online) is described and granted org-wide.
//! - **Reversible:** every mechanism offers a scoped radio above its target
//!   panel, so picking "Org-wide" on a SharePoint or item cart can be undone on
//!   the same step.
//! - **Review:** step 3 names the principal, the resolved targets and the
//!   org-wide grants the apply will strip — before it runs.
//! - **Warned result:** an apply that comes back with warnings stays on step 3
//!   and lists them, with Done in place of Grant access, instead of closing on
//!   a toast that only counted them; the host's reload (which rebuilds the
//!   wizard's subtree) waits until the wizard closes.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

use azapptoolkit_dto::exchange::{ExchangeGroupMemberDto, ExchangeScopeGroupDto};
use azapptoolkit_dto::permissions::PermissionKind;
use azapptoolkit_dto::sharepoint::SiteScopeResult;
use azapptoolkit_web_rs::components::permission_picker::PickerSelection;
use azapptoolkit_web_rs::components::scope_wizard::{ScopeTarget, ScopeWizard};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};

/// The catalog the mounted picker exposes — covers both scopable mechanisms
/// (Exchange mail, SharePoint sites) plus a non-scopable permission, so a single
/// fixture drives every path including the mixed/org-wide case.
const CATALOG: &[&str] = &[
    "Mail.Read",
    "Mail.ReadWrite",
    "Mail.Send",
    "Sites.Read.All",
    "Files.SelectedOperations.Selected",
    "Lists.SelectedOperations.Selected",
    "User.Read.All",
];

fn populated_scope_group() -> ExchangeScopeGroupDto {
    ExchangeScopeGroupDto {
        group_name: "azapptoolkit_app-0".to_string(),
        exists: true,
        primary_smtp_address: Some("azapptoolkit_app-0@contoso.com".to_string()),
        distinguished_name: Some("CN=azapptoolkit_app-0,OU=contoso".to_string()),
        members: vec![ExchangeGroupMemberDto {
            display_name: Some("Alice".to_string()),
            primary_smtp_address: Some("alice@contoso.com".to_string()),
            recipient_type: Some("UserMailbox".to_string()),
        }],
    }
}

/// A scope group that does NOT exist yet — the panel must announce it will be
/// created rather than implying it already exists.
fn missing_scope_group() -> ExchangeScopeGroupDto {
    ExchangeScopeGroupDto {
        group_name: "app_scope_group_app-0".to_string(),
        exists: false,
        primary_smtp_address: None,
        distinguished_name: None,
        members: Vec::new(),
    }
}

fn site_scope_result() -> SiteScopeResult {
    SiteScopeResult {
        granted_role_added: true,
        declared_permission: true,
        sites_granted: Vec::new(),
        removed_orgwide_grants: vec!["Sites.Read.All".to_string()],
        warnings: Vec::new(),
        expiries_ended: 0,
    }
}

fn selected_item_scope_result() -> azapptoolkit_dto::sharepoint::SelectedItemScopeResult {
    azapptoolkit_dto::sharepoint::SelectedItemScopeResult {
        granted_role_added: true,
        declared_permission: true,
        granted: Vec::new(),
        warnings: Vec::new(),
        recorded_on_app: true,
    }
}

/// A resolved target at `level`, as `resolve_sharepoint_resource` would return.
fn resource_ref(
    level: azapptoolkit_core::scoping::SelectedScopeLevel,
    display_path: &str,
) -> azapptoolkit_dto::sharepoint::SharePointResourceRef {
    use azapptoolkit_core::scoping::SelectedScopeLevel;
    azapptoolkit_dto::sharepoint::SharePointResourceRef {
        level,
        site_id: "contoso.sharepoint.com,site-1".to_string(),
        site_url: Some("https://contoso.sharepoint.com/sites/Finance".to_string()),
        site_name: Some("Finance".to_string()),
        list_id: (level != SelectedScopeLevel::Site).then(|| "list-1".to_string()),
        list_name: Some("Documents".to_string()),
        item_id: (level == SelectedScopeLevel::File).then(|| "item-1".to_string()),
        drive_id: Some("drive-1".to_string()),
        is_folder: level == SelectedScopeLevel::File,
        display_path: display_path.to_string(),
        input_url: "https://contoso.sharepoint.com/sites/Finance/Shared Documents/Invoices"
            .to_string(),
    }
}

/// A pre-seed selection for a Microsoft Graph application permission (the per-row
/// "Scope…" entry hands the wizard a full selection).
fn graph_app_selection(value: &str) -> PickerSelection {
    PickerSelection {
        resource_app_id: fixtures::MICROSOFT_GRAPH_APP_ID.to_string(),
        kind: PermissionKind::Application,
        permission_id: format!("{value}-role-id"),
        permission_value: value.to_string(),
    }
}

/// Mount the wizard (open) for an app-registration target, with `preseed`.
fn mount_wizard(preseed: Option<PickerSelection>) -> ts::Mounted {
    ts::reset();
    ts::mock_ok(
        "list_resource_permissions",
        &fixtures::graph_resource_permissions(CATALOG),
    );
    ts::mount_view(move || {
        let open = RwSignal::new(true);
        let target = Signal::derive(|| ScopeTarget {
            object_id: Some("obj-app".to_string()),
            sp_object_id: "sp-app".to_string(),
            app_id: "app-0".to_string(),
            display_name: "App".to_string(),
            is_managed_identity: false,
        });
        let preseed = Signal::derive(move || preseed.clone());
        view! {
            <ScopeWizard
                open=open
                target=target
                preseed=preseed
                on_close=Callback::new(|()| {})
                on_changed=Callback::new(|()| {})
            />
        }
    })
}

#[wasm_bindgen_test]
async fn step1_hint_explains_disabled_next_until_a_permission_is_picked() {
    let _m = mount_wizard(None);
    ts::wait_for(|| ts::body_contains("Mail.Read")).await;
    // Empty cart: Next is disabled and a hint says why (the apply-time validation
    // message is unreachable from step 1, so without this the button is mute).
    assert!(!ts::button_labelled_enabled("Next"));
    assert!(ts::body_contains(
        "Select at least one permission to continue."
    ));
    // Picking one clears the hint and enables Next.
    ts::select_picker_permission("Mail.Read");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    assert!(!ts::body_contains(
        "Select at least one permission to continue."
    ));
}

#[wasm_bindgen_test]
async fn exchange_scoped_path_declares_then_scopes_without_orgwide() {
    let _m = mount_wizard(None);
    ts::mock_ok("list_exchange_scope_group", &populated_scope_group());
    ts::mock_ok("declare_app_permission", &());
    ts::mock_ok(
        "grant_exchange_mailbox_access",
        &fixtures::exchange_access_result(),
    );

    // Step 1 — pick the three mail permissions from the catalog.
    ts::wait_for(|| ts::body_contains("Mail.Send")).await;
    ts::select_picker_permission("Mail.Read");
    ts::select_picker_permission("Mail.ReadWrite");
    ts::select_picker_permission("Mail.Send");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    // Step 2 — managed mailboxes (default); wait for the group to resolve.
    ts::wait_for(|| ts::body_contains("alice@contoso.com")).await;
    ts::click_button_labelled("Next");

    // Step 3 — review, then grant.
    ts::wait_for(|| ts::body_contains("Any other org-wide mail permission this app holds stays"))
        .await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("grant_exchange_mailbox_access") == 1).await;

    assert_eq!(ts::call_count("declare_app_permission"), 3);
    assert_eq!(ts::call_count("grant_single_permission"), 0);
    let call = ts::last_call("grant_exchange_mailbox_access").unwrap();
    assert_eq!(
        call.args
            .get("permissions")
            .and_then(|p| p.as_array())
            .map(|a| a.len()),
        Some(3)
    );
    assert_eq!(
        call.args
            .get("removeUnscopedEntraGrants")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        call.args["permissionsPicked"], true,
        "the operator chose these, so another left org-wide is their choice"
    );
}

#[wasm_bindgen_test]
async fn managed_group_panel_flags_a_not_yet_created_group() {
    // Step 2's managed-mailbox panel must clearly distinguish a group that will be
    // created on first add from one that already exists.
    let _m = mount_wizard(None);
    ts::mock_ok("list_exchange_scope_group", &missing_scope_group());

    ts::wait_for(|| ts::body_contains("Mail.Read")).await;
    ts::select_picker_permission("Mail.Read");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    // The panel resolves the (missing) group and announces it will be created.
    ts::wait_for(|| ts::body_contains("Will be created")).await;
    assert!(ts::body_contains("doesn't exist yet"));
}

#[wasm_bindgen_test]
async fn managed_group_panel_marks_an_existing_group_and_lists_members() {
    // An existing group is badged "Exists" and its members are listed so it's
    // clear which mailboxes the scoping applies to.
    let _m = mount_wizard(None);
    ts::mock_ok("list_exchange_scope_group", &populated_scope_group());

    ts::wait_for(|| ts::body_contains("Mail.Read")).await;
    ts::select_picker_permission("Mail.Read");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("alice@contoso.com")).await;
    assert!(ts::body_contains("Exists"));
    assert!(ts::body_contains("1 mailbox in scope"));
}

#[wasm_bindgen_test]
async fn orgwide_option_grants_without_scoping() {
    let _m = mount_wizard(None);
    ts::mock_ok("grant_single_permission", &fixtures::grant_result());
    ts::mock_ok("set_grant_expiry", &());
    ts::mock_ok("list_exchange_scope_group", &populated_scope_group());

    ts::wait_for(|| ts::body_contains("Mail.Read")).await;
    ts::select_picker_permission("Mail.Read");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    // Step 2 — the org-wide radio is the last of the three Exchange mode options.
    ts::wait_for(|| ts::query_all(".radio-row input").len() == 3).await;
    let radios = ts::query_all(".radio-row input");
    let orgwide: web_sys::HtmlElement = radios[radios.len() - 1].clone().unchecked_into();
    orgwide.click();
    ts::tick().await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("grant_single_permission") == 1).await;

    assert_eq!(ts::call_count("grant_exchange_mailbox_access"), 0);
    assert_eq!(ts::call_count("declare_app_permission"), 0);
    // "Never" (the default) still writes: it clears an expiry an earlier grant
    // of the same permission left behind.
    ts::wait_for(|| ts::call_count("set_grant_expiry") == 1).await;
    let args = ts::last_call("set_grant_expiry").unwrap().args;
    assert!(args["expiresOn"].is_null(), "{args}");
}

#[wasm_bindgen_test]
async fn sharepoint_path_converts_to_sites_selected() {
    let m = mount_wizard(None);
    ts::mock_ok("convert_site_access_to_selected", &site_scope_result());

    // Step 1 — pick Sites.Read.All from the catalog.
    ts::wait_for(|| ts::body_contains("Sites.Read.All")).await;
    ts::select_picker_permission("Sites.Read.All");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    // Step 2 — SharePoint site selection.
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Marketing",
    );
    ts::click_button_labelled("Next");

    // Step 3 — review, then grant.
    ts::wait_for(|| ts::body_contains("not have org-wide site access")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("convert_site_access_to_selected") == 1).await;

    // SharePoint scoping only — never the Exchange RBAC path.
    assert_eq!(ts::call_count("grant_exchange_mailbox_access"), 0);
    assert_eq!(ts::call_count("declare_app_permission"), 0);
    let call = ts::last_call("convert_site_access_to_selected").unwrap();
    // Same contract on the site path: declare Sites.Selected, don't just assign it.
    assert_eq!(
        call.args.get("objectId").and_then(|v| v.as_str()),
        Some("obj-app")
    );
    assert_eq!(
        call.args
            .get("siteUrls")
            .and_then(|u| u.as_array())
            .map(|a| a.len()),
        Some(1)
    );
    assert_eq!(
        call.args.get("removeOrgwide").and_then(|v| v.as_bool()),
        Some(true)
    );
    // A clean conversion closes on its success toast.
    ts::wait_for(|| {
        m.session.toasts.with_untracked(|t| {
            t.iter()
                .any(|toast| toast.message.starts_with("Scoped to 0 sites"))
        })
    })
    .await;
}

/// A conversion that left the app reaching every file — through a Graph
/// `Files.ReadWrite.All` the strip never touches — used to close the wizard on
/// a toast ending "1 warning." The warning IS the result, so the wizard stays
/// on the review step and lists it, with Done in place of Grant access.
#[wasm_bindgen_test]
async fn a_warned_site_conversion_stays_open_and_lists_its_warnings() {
    let m = mount_wizard(None);
    ts::mock_ok(
        "convert_site_access_to_selected",
        &SiteScopeResult {
            warnings: vec![
                "Scoping is NOT effective for SharePoint: Files.ReadWrite.All (Microsoft Graph) \
                 is still granted organization-wide in Microsoft Entra ID, so the app still \
                 reaches every file through it, not only the sites granted here."
                    .to_string(),
            ],
            ..site_scope_result()
        },
    );

    ts::wait_for(|| ts::body_contains("Sites.Read.All")).await;
    ts::select_picker_permission("Sites.Read.All");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Marketing",
    );
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("not have org-wide site access")).await;
    ts::click_button_labelled("Grant access");

    ts::wait_for(|| ts::body_contains("Scoping is NOT effective for SharePoint")).await;
    assert!(
        ts::body_contains("what did not happen, or what the app can still reach"),
        "the warning is explained, not counted"
    );
    assert!(ts::has_button_labelled("Done"));
    assert!(
        !ts::has_button_labelled("Grant access"),
        "a landed apply is not offered again"
    );
    assert!(
        m.session.toasts.with_untracked(|t| t.is_empty()),
        "no success toast for a conversion that left the app org-wide"
    );

    // Done closes the wizard (this host's `on_close` is a no-op, so what is
    // visible is the reset back to step 1).
    ts::click_button_labelled("Done");
    ts::wait_for(|| ts::body_contains("Step 1 of 3")).await;
    assert!(!ts::body_contains("Scoping is NOT effective"));
}

/// Hosts keep the wizard mounted, and Escape closes it through the host's
/// `on_close`, not the wizard's own reset. A warned result must not survive
/// that into the next run: reopened from another "Scope…", the review step
/// offers Grant access again, without the previous run's notes.
#[wasm_bindgen_test]
async fn a_warned_result_does_not_carry_into_the_next_run() {
    ts::reset();
    ts::mock_ok(
        "list_resource_permissions",
        &fixtures::graph_resource_permissions(CATALOG),
    );
    ts::mock_ok(
        "convert_site_access_to_selected",
        &SiteScopeResult {
            warnings: vec!["Scoping is NOT effective for SharePoint: an old note".to_string()],
            ..site_scope_result()
        },
    );
    let open = RwSignal::new(true);
    let preseed = RwSignal::new(Some(graph_app_selection("Sites.Read.All")));
    let _m = ts::mount_view(move || {
        let target = Signal::derive(|| ScopeTarget {
            object_id: Some("obj-app".to_string()),
            sp_object_id: "sp-app".to_string(),
            app_id: "app-0".to_string(),
            display_name: "App".to_string(),
            is_managed_identity: false,
        });
        view! {
            <ScopeWizard
                open=open
                target=target
                preseed=preseed
                on_close=Callback::new(move |()| open.set(false))
                on_changed=Callback::new(|()| {})
            />
        }
    });
    let to_review = || async {
        ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
        ts::set_textarea_value(
            ".modal textarea",
            "https://contoso.sharepoint.com/sites/Marketing",
        );
        ts::click_button_labelled("Next");
        ts::wait_for(|| ts::body_contains("not have org-wide site access")).await;
    };

    to_review().await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::has_button_labelled("Done")).await;
    ts::press_key("body", "Escape");
    ts::wait_for(|| ts::query(".modal").is_none()).await;

    open.set(true);
    to_review().await;
    assert!(
        ts::has_button_labelled("Grant access"),
        "the new run can grant"
    );
    assert!(!ts::has_button_labelled("Done"));
    assert!(
        !ts::body_contains("an old note"),
        "the previous run's notes are gone"
    );
}

/// The real hosts rebuild the subtree holding the wizard when `on_changed`
/// runs (the app registration's Permissions tab, the managed identity window),
/// so a reload fired on a warned apply took the warnings off the screen with
/// it. This host does the same. The reload must wait until the wizard closes —
/// by Done, or by Escape through the host — and run exactly once per close,
/// a clean apply included.
#[wasm_bindgen_test]
async fn a_landed_apply_holds_the_hosts_reload_until_the_wizard_closes() {
    ts::reset();
    ts::mock_ok(
        "list_resource_permissions",
        &fixtures::graph_resource_permissions(CATALOG),
    );
    let warned = SiteScopeResult {
        warnings: vec!["Scoping is NOT effective for SharePoint: a held note".to_string()],
        ..site_scope_result()
    };
    ts::mock_ok("convert_site_access_to_selected", &warned);
    let reload = RwSignal::new(0_u32);
    let open = RwSignal::new(true);
    let preseed = RwSignal::new(Some(graph_app_selection("Sites.Read.All")));
    let _m = ts::mount_view(move || {
        view! {
            // Rebuilt on every reload, as the real hosts' subtrees are.
            {move || {
                let _ = reload.get();
                let target = Signal::derive(|| ScopeTarget {
                    object_id: Some("obj-app".to_string()),
                    sp_object_id: "sp-app".to_string(),
                    app_id: "app-0".to_string(),
                    display_name: "App".to_string(),
                    is_managed_identity: false,
                });
                view! {
                    <ScopeWizard
                        open=open
                        target=target
                        preseed=preseed
                        on_close=Callback::new(move |()| open.set(false))
                        on_changed=Callback::new(move |()| reload.update(|n| *n += 1))
                    />
                }
            }}
        }
    });
    let apply = || async {
        ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
        ts::set_textarea_value(
            ".modal textarea",
            "https://contoso.sharepoint.com/sites/Marketing",
        );
        ts::click_button_labelled("Next");
        ts::wait_for(|| ts::body_contains("not have org-wide site access")).await;
        ts::click_button_labelled("Grant access");
    };

    // A warned apply: the notes stay up, and nothing reloads under them.
    apply().await;
    ts::wait_for(|| ts::body_contains("a held note")).await;
    ts::tick().await;
    ts::tick().await;
    assert_eq!(reload.get_untracked(), 0, "no reload while the notes show");
    assert!(ts::body_contains("a held note"), "the notes survive");
    // Done closes, then reloads once.
    ts::click_button_labelled("Done");
    ts::wait_for(|| reload.get_untracked() == 1).await;
    ts::wait_for(|| ts::query(".modal").is_none()).await;

    // Escape closes through the host's `on_close`; the held reload still runs.
    open.set(true);
    apply().await;
    ts::wait_for(|| ts::has_button_labelled("Done")).await;
    assert_eq!(reload.get_untracked(), 1);
    ts::press_key("body", "Escape");
    ts::wait_for(|| reload.get_untracked() == 2).await;

    // A clean apply closes and reloads exactly once.
    ts::mock_ok("convert_site_access_to_selected", &site_scope_result());
    open.set(true);
    apply().await;
    ts::wait_for(|| reload.get_untracked() == 3).await;
    ts::wait_for(|| ts::query(".modal").is_none()).await;
    ts::tick().await;
    ts::tick().await;
    assert_eq!(reload.get_untracked(), 3, "one reload per close");
}

#[wasm_bindgen_test]
async fn mixed_selection_grants_org_wide_only() {
    // A cart spanning two mechanisms (mail + SharePoint) can't be scoped in one
    // run, so the wizard hides scoping and grants org-wide.
    let _m = mount_wizard(None);
    ts::mock_ok("grant_single_permission", &fixtures::grant_result());

    ts::wait_for(|| ts::body_contains("Sites.Read.All")).await;
    ts::select_picker_permission("Mail.Read");
    ts::select_picker_permission("Sites.Read.All");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    // Step 2 — no scoped targets; the note explains why, and org-wide is forced.
    ts::wait_for(|| ts::body_contains("can't be scoped together")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("grant_single_permission") == 2).await;

    assert_eq!(ts::call_count("grant_exchange_mailbox_access"), 0);
    assert_eq!(ts::call_count("declare_app_permission"), 0);
}

#[wasm_bindgen_test]
async fn preseed_jumps_to_the_choose_access_step() {
    // Opening with a permission pre-selected (the per-row "Scope…" entry) skips
    // the select step and lands on that permission's choose-access step.
    let _m = mount_wizard(Some(graph_app_selection("Sites.Read.All")));
    ts::wait_for(|| ts::body_contains("Site URLs")).await;
    assert!(
        ts::body_contains("Step 2 of 3"),
        "preseed should jump straight to the choose-access step"
    );
}

#[wasm_bindgen_test]
async fn selected_item_path_grants_against_the_resolved_folder() {
    // The reported gap: `Files.SelectedOperations.Selected` produced no scoping
    // affordance at all and fell through to an org-wide grant.
    use azapptoolkit_core::scoping::SelectedScopeLevel;
    let _m = mount_wizard(None);
    ts::mock_ok(
        "resolve_sharepoint_resource",
        &resource_ref(SelectedScopeLevel::File, "Finance / Documents / Invoices"),
    );
    ts::mock_ok("grant_selected_item_access", &selected_item_scope_result());

    ts::wait_for(|| ts::body_contains("Files.SelectedOperations.Selected")).await;
    ts::select_picker_permission("Files.SelectedOperations.Selected");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    // Step 2 offers the item panel, NOT the "can't be scoped" fallback.
    ts::wait_for(|| ts::body_contains("Library, folder or file URLs")).await;
    assert!(
        !ts::body_contains("can't be scoped together"),
        "a homogeneous Selected cart is scopable and must not fall through to org-wide"
    );
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Finance/Shared Documents/Invoices",
    );

    // The panel resolves the URL and shows what it found, before any grant runs
    // — which also requires the row to re-render as its probe completes.
    ts::wait_for(|| ts::body_contains("Finance / Documents / Invoices")).await;
    assert!(
        ts::body_contains("Folder"),
        "a folder reads as a folder, not a file"
    );

    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("permission inheritance is broken")).await;
    assert!(
        ts::body_contains("any wider SharePoint access this app already holds stays"),
        "an item grant strips nothing, so the review can't say the app reaches only these"
    );
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("grant_selected_item_access") == 1).await;

    // The item path only — never the site conversion or the org-wide grant.
    assert_eq!(ts::call_count("convert_site_access_to_selected"), 0);
    assert_eq!(ts::call_count("grant_single_permission"), 0);
    let call = ts::last_call("grant_selected_item_access").unwrap();
    assert_eq!(
        call.args.get("permissionValue").and_then(|v| v.as_str()),
        Some("Files.SelectedOperations.Selected")
    );
    // The app-registration object id rides along so the backend can DECLARE the
    // permission, not just assign it. Without it the grant was real but
    // invisible: the Permissions tab renders `requiredResourceAccess` and joins
    // runtime assignments onto declared rows, so an undeclared assignment shows
    // nowhere — and this picker is the full catalog, so undeclared is the norm.
    assert_eq!(
        call.args.get("objectId").and_then(|v| v.as_str()),
        Some("obj-app")
    );
    assert_eq!(
        call.args
            .get("targetUrls")
            .and_then(|u| u.as_array())
            .map(|a| a.len()),
        Some(1)
    );
}

#[wasm_bindgen_test]
async fn a_target_the_permission_cannot_reach_is_flagged_before_granting() {
    // Pointing a file-level scope at a site URL is the mistake the resolve step
    // exists to catch. The backend fails closed on it either way; the panel has
    // to say so while it is still a correctable typo.
    use azapptoolkit_core::scoping::SelectedScopeLevel;
    let _m = mount_wizard(None);
    ts::mock_ok(
        "resolve_sharepoint_resource",
        &resource_ref(SelectedScopeLevel::Site, "Finance"),
    );

    ts::wait_for(|| ts::body_contains("Files.SelectedOperations.Selected")).await;
    ts::select_picker_permission("Files.SelectedOperations.Selected");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("Library, folder or file URLs")).await;
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Finance",
    );

    ts::wait_for(|| ts::body_contains("level this permission can't grant against")).await;
    // The row itself must say what the URL actually resolved to, and why that
    // level is out of reach — the Callout alone doesn't tell you which line to
    // correct. This also pins the row re-rendering as its probe resolves: keyed
    // rendering left them stuck on the spinner while the Callout updated.
    assert!(
        ts::body_contains("Site"),
        "the row names the resolved level"
    );
    assert!(ts::body_contains("cannot reach it"));
}

#[wasm_bindgen_test]
async fn two_selected_levels_in_one_cart_fall_back_to_org_wide() {
    // `Lists.*` grants against a library and `Files.*` against an item inside
    // one — two securables, two endpoints. There is no single target panel that
    // honours both, so the cart is not scopable even though both items share a
    // mechanism.
    let _m = mount_wizard(None);
    ts::mock_ok("grant_single_permission", &fixtures::grant_result());

    ts::wait_for(|| ts::body_contains("Lists.SelectedOperations.Selected")).await;
    ts::select_picker_permission("Files.SelectedOperations.Selected");
    ts::select_picker_permission("Lists.SelectedOperations.Selected");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("can't be scoped together")).await;
    assert!(
        !ts::body_contains("Library, folder or file URLs"),
        "a mixed-level cart must not offer a target panel it cannot apply"
    );
    assert_eq!(ts::call_count("grant_selected_item_access"), 0);
}

#[wasm_bindgen_test]
async fn the_review_step_names_the_principal_the_targets_and_what_gets_removed() {
    // Step 3 used to be one sentence about the permission values and the mode.
    // It named neither the app, nor the site URLs typed two steps back, nor the
    // fact that the apply passes `removeOrgwide = true` — the irreversible half
    // of the operation, previously visible only in the result toast, i.e. after
    // it had already happened.
    let _m = mount_wizard(None);
    ts::mock_ok("convert_site_access_to_selected", &site_scope_result());

    ts::wait_for(|| ts::body_contains("Sites.Read.All")).await;
    ts::select_picker_permission("Sites.Read.All");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Marketing",
    );
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("not have org-wide site access")).await;
    // The principal, by appId — two apps can share a display name, and this is
    // the point of no return.
    assert!(ts::body_contains("app-0"), "the review names the appId");
    assert!(ts::body_contains("Sites.Read.All"));
    // The resolved targets: the same strings `run_apply` sends, read from the
    // same signal. Step 2's panel is unmounted here, so this is the review's.
    assert!(ts::body_contains(
        "https://contoso.sharepoint.com/sites/Marketing"
    ));
    // The strip, stated before the grant rather than reported after it.
    assert!(ts::body_contains("REMOVES any org-wide"));
}

/// The step-2 access-mode radios only — the site and item panels carry their own
/// read/write `.radio-row` radios, so counting rows would mix the two.
fn scope_mode_radios() -> Vec<web_sys::HtmlElement> {
    ts::query_all("input[name='scope-mode']")
        .into_iter()
        .map(|el| el.unchecked_into())
        .collect()
}

#[wasm_bindgen_test]
async fn orgwide_is_reversible_on_a_sharepoint_cart() {
    // The org-wide radio used to be the only one on a SharePoint cart: once
    // clicked, the site panel vanished and nothing on the step brought it back.
    let _m = mount_wizard(None);

    ts::wait_for(|| ts::body_contains("Sites.Read.All")).await;
    ts::select_picker_permission("Sites.Read.All");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("Site URLs")).await;
    assert_eq!(scope_mode_radios().len(), 2);
    assert!(ts::body_contains("Specific sites"));

    scope_mode_radios().last().unwrap().click();
    ts::tick().await;
    assert!(!ts::body_contains("Site URLs"));
    assert!(ts::body_contains("reach every resource"));

    scope_mode_radios()[0].click();
    ts::wait_for(|| ts::body_contains("Site URLs")).await;
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Marketing",
    );
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("not have org-wide site access")).await;
}

#[wasm_bindgen_test]
async fn orgwide_is_reversible_on_an_item_cart() {
    let _m = mount_wizard(None);

    ts::wait_for(|| ts::body_contains("Files.SelectedOperations.Selected")).await;
    ts::select_picker_permission("Files.SelectedOperations.Selected");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("Library, folder or file URLs")).await;
    assert_eq!(scope_mode_radios().len(), 2);
    assert!(ts::body_contains("Specific libraries, folders & files"));

    scope_mode_radios().last().unwrap().click();
    ts::tick().await;
    assert!(!ts::body_contains("Library, folder or file URLs"));
    assert!(ts::body_contains("reach every resource"));

    scope_mode_radios()[0].click();
    ts::wait_for(|| ts::body_contains("Library, folder or file URLs")).await;
}

#[wasm_bindgen_test]
async fn a_preseed_the_wizard_cannot_scope_is_granted_org_wide() {
    // A `Sites.Read.All` held on Office 365 SharePoint Online is not something
    // the site conversion can confine. Seeded anyway, it used to keep the scoped
    // default: the review described a scoped grant and "Grant access" silently
    // did nothing. It must read — and grant — as org-wide.
    let _m = mount_wizard(Some(PickerSelection {
        resource_app_id: azapptoolkit_core::scoping::OFFICE365_SHAREPOINT_ONLINE_APP_ID.to_string(),
        kind: PermissionKind::Application,
        permission_id: "spo-sites-read-all".to_string(),
        permission_value: "Sites.Read.All".to_string(),
    }));
    ts::mock_ok("grant_single_permission", &fixtures::grant_result());

    ts::wait_for(|| ts::body_contains("Step 2 of 3")).await;
    assert!(ts::body_contains("can't be scoped together"));
    assert!(!ts::body_contains("Site URLs"));
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    assert!(
        !ts::body_contains("REMOVES any org-wide"),
        "an org-wide grant strips nothing, so the review must not say it does"
    );
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("grant_single_permission") == 1).await;
    assert_eq!(ts::call_count("convert_site_access_to_selected"), 0);
}

/// The consent round trip is a browser prompt the user can leave open while
/// switching tenant. The retried apply used to re-resolve the ACTIVE tenant,
/// so the grant would land on the one switched to meanwhile (here the wizard
/// outlives the switch; in the app the switch disposes its pane, and the old
/// code panicked instead); the task now lands nothing for a tenant that is no
/// longer active.
#[wasm_bindgen_test]
async fn a_consent_retry_does_not_apply_to_a_tenant_switched_to_meanwhile() {
    let m = mount_wizard(None);
    ts::mock_err(
        "grant_single_permission",
        &fixtures::ui_error("consent_required", "consent required (AADSTS65001)"),
    );
    ts::mock_ok("request_scope_consent", &());
    ts::mock_ok("list_exchange_scope_group", &populated_scope_group());

    ts::wait_for(|| ts::body_contains("Mail.Read")).await;
    ts::select_picker_permission("Mail.Read");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| scope_mode_radios().len() == 3).await;
    let radios = scope_mode_radios();
    radios[radios.len() - 1].click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::has_button_labelled("Grant consent & retry")).await;

    // A retry would now succeed — so a leaked one is visible as a second call.
    ts::mock_ok("grant_single_permission", &fixtures::grant_result());
    ts::click_button_labelled("Grant consent & retry");
    // Synchronously after the click: the consent task is queued but has not
    // resumed, so the switch lands while the "prompt" is open.
    let mut other = ts::test_tenant();
    other.tenant_id = "other-tenant".into();
    m.session.set_active_tenant(Some(other));
    ts::wait_for(|| ts::call_count("request_scope_consent") == 1).await;
    ts::tick().await;

    // The consent went out for the tenant that started it: the switch landed
    // after the click handler captured it, so the ordering is what this test
    // assumes.
    let consent = ts::last_call("request_scope_consent").unwrap();
    assert_eq!(consent.arg_str("tenantId").as_deref(), Some("test-tenant"));
    assert_eq!(
        ts::call_count("grant_single_permission"),
        1,
        "the retried apply must not run against the tenant switched to meanwhile"
    );
    assert!(
        m.session.toasts.with_untracked(|t| t.is_empty()),
        "nothing lands on the new tenant"
    );
    assert!(
        ts::button_labelled_enabled("Grant consent & retry"),
        "the gate releases `busy` when it bails"
    );
}

/// A permission Microsoft offers no way to narrow is granted org-wide by
/// definition; the review step says so before the grant runs.
#[wasm_bindgen_test]
async fn the_review_step_warns_about_a_permission_with_no_built_in_scoping() {
    let _m = mount_wizard(Some(graph_app_selection("CallRecords.Read.All")));
    ts::wait_for(|| ts::body_contains("Step 2 of 3")).await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    assert!(
        ts::body_contains(
            "CallRecords.Read.All: Microsoft offers no way to narrow these, so the app will reach the whole tenant with each."
        ),
        "the review step names the unnarrowable permission"
    );
}

/// An org-wide grant can carry an expiry: once granted, the wizard writes it on
/// the client service principal the grant returned.
#[wasm_bindgen_test]
async fn orgwide_with_expiry_sets_it_after_granting() {
    let _m = mount_wizard(Some(graph_app_selection("User.Read.All")));
    ts::mock_ok("grant_single_permission", &fixtures::grant_result());
    ts::mock_ok("set_grant_expiry", &());

    ts::wait_for(|| ts::query(".scope-wizard__expiry select").is_some()).await;
    let select: web_sys::HtmlSelectElement = ts::query(".scope-wizard__expiry select")
        .unwrap()
        .unchecked_into();
    select.set_value("30");
    select
        .dispatch_event(&web_sys::Event::new("change").unwrap())
        .unwrap();
    ts::tick().await;
    ts::click_button_labelled("Next");

    ts::wait_for(|| ts::body_contains("EVERY resource")).await;
    let expected = jiff::tz::Offset::UTC
        .to_datetime(jiff::Timestamp::now())
        .date()
        .checked_add(jiff::Span::new().days(30))
        .unwrap()
        .to_string();
    assert!(
        ts::body_contains(&format!("Expires {expected}")),
        "the review names the date"
    );
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("set_grant_expiry") == 1).await;
    let args = ts::last_call("set_grant_expiry").unwrap().args;
    assert_eq!(args["spObjectId"], "client-sp");
    assert_eq!(
        args["grants"],
        serde_json::json!([{
            "resourceAppId": fixtures::MICROSOFT_GRAPH_APP_ID,
            "appRoleId": "User.Read.All-role-id"
        }])
    );
    assert_eq!(args["expiresOn"], expected.as_str());
}

/// A grant that fails partway through a cart doesn't strand the ones that
/// already landed without their expiry: the wizard stops, says where, and
/// still dates what it granted (B3e).
#[wasm_bindgen_test]
async fn an_error_mid_cart_still_dates_the_grants_that_landed() {
    let _m = mount_wizard(Some(graph_app_selection("User.Read.All")));
    azapptoolkit_web_rs::ipc_mock::mock_result_each("grant_single_permission", |args| {
        if args["permissionId"] == "User.Read.All-role-id" {
            Ok(fixtures::grant_result())
        } else {
            Err(fixtures::ui_error("forbidden", "Insufficient privileges"))
        }
    });
    ts::mock_ok("set_grant_expiry", &());
    // A preseed opens on step 2; back to the picker for a second permission.
    ts::wait_for(|| ts::has_button_labelled("Back")).await;
    ts::click_button_labelled("Back");
    ts::wait_for(|| ts::query("[aria-label='Select Mail.Send']").is_some()).await;
    let check: web_sys::HtmlElement = ts::query("[aria-label='Select Mail.Send']")
        .unwrap()
        .unchecked_into();
    check.click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::query(".scope-wizard__expiry select").is_some()).await;
    let select: web_sys::HtmlSelectElement = ts::query(".scope-wizard__expiry select")
        .unwrap()
        .unchecked_into();
    select.set_value("30");
    select
        .dispatch_event(&web_sys::Event::new("change").unwrap())
        .unwrap();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::has_button_labelled("Grant access")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("set_grant_expiry") == 1).await;
    let args = ts::last_call("set_grant_expiry").unwrap().args;
    assert_eq!(
        args["grants"],
        serde_json::json!([{
            "resourceAppId": fixtures::MICROSOFT_GRAPH_APP_ID,
            "appRoleId": "User.Read.All-role-id"
        }]),
        "only the grant that landed is dated"
    );
    ts::wait_until("the stop warning", || {
        ts::body_contains("Stopped at Mail.Send") && ts::body_contains("Insufficient privileges")
    })
    .await;
    assert!(ts::body_contains("Granted 1 permission org-wide."));
    // An earlier call can answer Ok with only per-item failures, so the
    // warning claims nothing about what came before.
    assert!(!ts::body_contains("before it were granted"));
}

/// The picker notes a permission Microsoft offers no way to narrow, on its
/// row, before it is picked (A4).
#[wasm_bindgen_test]
async fn the_picker_notes_an_unnarrowable_permission() {
    ts::reset();
    ts::mock_ok(
        "list_resource_permissions",
        &fixtures::graph_resource_permissions(&["CallRecords.Read.All", "User.Read.All"]),
    );
    let _m = ts::mount_view(move || {
        let open = RwSignal::new(true);
        let target = Signal::derive(|| ScopeTarget {
            object_id: Some("obj-app".to_string()),
            sp_object_id: "sp-app".to_string(),
            app_id: "app-0".to_string(),
            display_name: "App".to_string(),
            is_managed_identity: false,
        });
        view! {
            <ScopeWizard
                open=open
                target=target
                preseed=Signal::derive(|| None)
                on_close=Callback::new(|()| {})
                on_changed=Callback::new(|()| {})
            />
        }
    });
    ts::wait_for(|| ts::body_contains("CallRecords.Read.All")).await;
    let note = "Tenant-wide — Microsoft offers no way to narrow this permission.";
    ts::wait_for(|| ts::body_contains(note)).await;
    // Once, on CallRecords.Read.All's row: User.Read.All is a directory read.
    assert_eq!(ts::body_text().matches(note).count(), 1);
    let row = ts::query_all(".permission-picker li")
        .into_iter()
        .find(|li| li.text_content().unwrap_or_default().contains(note))
        .expect("the note's row");
    assert!(
        row.text_content()
            .unwrap_or_default()
            .contains("CallRecords.Read.All")
    );
}

// ---- Admin-unit scoping (C1) ----------------------------------------------

const FINANCE_AU: &str = "6c3e1f0a-1b2c-4d3e-8f4a-5b6c7d8e9f01";
const SALES_AU: &str = "7d4f2a1b-2c3d-4e5f-9a0b-6c7d8e9f0a12";

fn admin_units() -> Vec<azapptoolkit_dto::admin_units::AdminUnitDto> {
    vec![
        azapptoolkit_dto::admin_units::AdminUnitDto {
            id: FINANCE_AU.into(),
            display_name: "Finance".into(),
            dynamic: true,
            membership_rule: Some("(user.department -eq \"Finance\")".into()),
            rule_processing_on: true,
            restricted: false,
        },
        azapptoolkit_dto::admin_units::AdminUnitDto {
            id: SALES_AU.into(),
            display_name: "Sales".into(),
            dynamic: false,
            membership_rule: None,
            rule_processing_on: true,
            restricted: false,
        },
    ]
}

/// The admin-unit radio whose row names `unit`.
fn admin_unit_radio(unit: &str) -> web_sys::HtmlInputElement {
    ts::query_all(".admin-unit-panel label")
        .into_iter()
        .find(|l| l.text_content().unwrap_or_default().contains(unit))
        .and_then(|l| l.query_selector("input").ok().flatten())
        .unwrap_or_else(|| panic!("no admin-unit row for {unit}"))
        .unchecked_into()
}

#[wasm_bindgen_test]
async fn admin_unit_path_assigns_then_reports_kept_or_removed() {
    let _m = mount_wizard(Some(graph_app_selection("User.ReadWrite.All")));
    ts::mock_ok("list_admin_units", &admin_units());
    ts::mock_ok(
        "scope_directory_write",
        &azapptoolkit_dto::admin_units::DirectoryWriteScopeResult {
            role_assigned: true,
            read_granted: true,
            orgwide_removed: true,
            ..Default::default()
        },
    );
    ts::wait_for(|| ts::query(".admin-unit-panel label").is_some()).await;
    admin_unit_radio("Sales").click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("User Administrator")).await;
    assert!(
        ts::body_contains("Reset the passwords of users in the unit"),
        "the review says what else the role allows"
    );
    assert!(
        ts::body_contains("Change users outside the unit"),
        "and what the app can no longer do"
    );
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("scope_directory_write") == 1).await;
    let args = ts::last_call("scope_directory_write").unwrap().args;
    assert_eq!(args["adminUnitId"], SALES_AU);
    assert_eq!(args["permissionValue"], "User.ReadWrite.All");
    assert_eq!(args["createdNow"], false);
    assert_eq!(
        args["requireHeld"], false,
        "the wizard may grant limited from scratch"
    );
    assert_eq!(args["spObjectId"], "sp-app");
    assert_eq!(args["objectId"], "obj-app");
    assert_eq!(args["appId"], "app-0");
}

/// A limit the app can lift itself is not reported as done: the review leaves
/// room for it, and the result stays on screen naming what has to go.
#[wasm_bindgen_test]
async fn a_limit_the_app_can_lift_stays_on_screen_as_a_warning() {
    let _m = mount_wizard(Some(graph_app_selection("User.ReadWrite.All")));
    ts::mock_ok("list_admin_units", &admin_units());
    ts::mock_ok(
        "scope_directory_write",
        &azapptoolkit_dto::admin_units::DirectoryWriteScopeResult {
            role_assigned: true,
            orgwide_removed: true,
            covering: vec![
                "RoleManagement.ReadWrite.Directory".into(),
                "AppRoleAssignment.ReadWrite.All".into(),
            ],
            ..Default::default()
        },
    );
    ts::wait_for(|| ts::query(".admin-unit-panel label").is_some()).await;
    admin_unit_radio("Sales").click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("unless something else it holds")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| {
        ts::body_contains(
            "The app also holds RoleManagement.ReadWrite.Directory, \
             AppRoleAssignment.ReadWrite.All tenant-wide, so it can give itself tenant-wide write \
             access again. Remove them to make the limit real.",
        )
    })
    .await;
}

#[wasm_bindgen_test]
async fn create_by_rule_builds_the_rule_and_keeps_tenant_wide() {
    let _m = mount_wizard(Some(graph_app_selection("User.ReadWrite.All")));
    ts::mock_ok(
        "list_admin_units",
        &Vec::<azapptoolkit_dto::admin_units::AdminUnitDto>::new(),
    );
    ts::mock_ok(
        "create_admin_unit_by_rule",
        &azapptoolkit_dto::admin_units::AdminUnitDto {
            id: FINANCE_AU.into(),
            display_name: "Finance".into(),
            dynamic: true,
            membership_rule: Some("(user.department -eq \"Finance\")".into()),
            rule_processing_on: true,
            restricted: false,
        },
    );
    ts::mock_ok(
        "scope_directory_write",
        &azapptoolkit_dto::admin_units::DirectoryWriteScopeResult {
            role_assigned: true,
            read_already_held: true,
            kept_reason: Some("The admin unit was just created".into()),
            ..Default::default()
        },
    );
    ts::wait_for(|| ts::query(".admin-unit-panel__name input").is_some()).await;
    ts::set_input_value(".admin-unit-panel__name input", "Finance");
    ts::set_input_value(".admin-unit-panel__value input", "Finance");
    ts::tick().await;
    ts::click_button_labelled("Create admin unit");
    ts::wait_for(|| ts::call_count("create_admin_unit_by_rule") == 1).await;
    let args = ts::last_call("create_admin_unit_by_rule").unwrap().args;
    assert_eq!(args["displayName"], "Finance");
    assert_eq!(args["membershipRule"], "(user.department -eq \"Finance\")");
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::has_button_labelled("Grant access")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("scope_directory_write") == 1).await;
    let args = ts::last_call("scope_directory_write").unwrap().args;
    assert_eq!(args["adminUnitId"], FINANCE_AU);
    assert_eq!(args["createdNow"], true);
    ts::wait_for(|| ts::body_contains("just created")).await;
}

/// Picking away from a unit just created and back keeps it "just created",
/// so its members still being calculated keep the tenant-wide write (C1e).
#[wasm_bindgen_test]
async fn re_picking_a_just_created_unit_keeps_it_just_created() {
    const NEW_AU: &str = "8e5f3b2c-3d4e-4f60-8b1c-7d8e9f0a1b23";
    let new_unit = azapptoolkit_dto::admin_units::AdminUnitDto {
        id: NEW_AU.into(),
        display_name: "New EU".into(),
        dynamic: true,
        membership_rule: Some("(user.country -eq \"EU\")".into()),
        rule_processing_on: true,
        restricted: false,
    };
    let _m = mount_wizard(Some(graph_app_selection("User.ReadWrite.All")));
    ts::mock_ok("list_admin_units", &admin_units());
    ts::mock_ok("create_admin_unit_by_rule", &new_unit);
    ts::mock_ok(
        "scope_directory_write",
        &azapptoolkit_dto::admin_units::DirectoryWriteScopeResult {
            role_assigned: true,
            read_already_held: true,
            kept_reason: Some("The admin unit was just created".into()),
            ..Default::default()
        },
    );
    ts::wait_for(|| ts::query(".admin-unit-panel__name input").is_some()).await;
    ts::set_input_value(".admin-unit-panel__name input", "New EU");
    ts::set_input_value(".admin-unit-panel__value input", "EU");
    ts::tick().await;
    let mut listed = admin_units();
    listed.push(new_unit.clone());
    ts::mock_ok("list_admin_units", &listed);
    ts::click_button_labelled("Create admin unit");
    ts::wait_for(|| ts::call_count("create_admin_unit_by_rule") == 1).await;
    // A step away and back remounts the panel: it still knows (review M1).
    ts::wait_for(|| ts::button_labelled_enabled("Next")).await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::has_button_labelled("Back")).await;
    ts::click_button_labelled("Back");
    ts::wait_until("the new unit in the list", || {
        ts::query_all(".admin-unit-panel label")
            .iter()
            .any(|l| l.text_content().unwrap_or_default().contains("New EU"))
    })
    .await;
    admin_unit_radio("Sales").click();
    ts::tick().await;
    admin_unit_radio("New EU").click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::has_button_labelled("Grant access")).await;
    ts::click_button_labelled("Grant access");
    ts::wait_for(|| ts::call_count("scope_directory_write") == 1).await;
    let args = ts::last_call("scope_directory_write").unwrap().args;
    assert_eq!(args["adminUnitId"], NEW_AU);
    assert_eq!(args["createdNow"], true);
}

/// A unit whose rule is paused keeps the tenant-wide write (the backend
/// won't strip it), so the review doesn't promise a removal (C1f).
#[wasm_bindgen_test]
async fn a_paused_unit_review_says_the_write_stays() {
    let _m = mount_wizard(Some(graph_app_selection("User.ReadWrite.All")));
    let mut units = admin_units();
    units.push(azapptoolkit_dto::admin_units::AdminUnitDto {
        id: "9f6a4c3d-4e5f-4061-9c2d-8e9f0a1b2c34".into(),
        display_name: "Paused EU".into(),
        dynamic: true,
        membership_rule: Some("(user.country -eq \"EU\")".into()),
        rule_processing_on: false,
        restricted: false,
    });
    ts::mock_ok("list_admin_units", &units);
    ts::wait_for(|| ts::query(".admin-unit-panel label").is_some()).await;
    admin_unit_radio("Paused EU").click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::has_button_labelled("Grant access")).await;
    assert!(ts::body_contains("paused"), "{}", ts::body_text());
    assert!(
        !ts::body_contains("REMOVES any org-wide"),
        "{}",
        ts::body_text()
    );
}

/// A unit that will lose the write also says the declaration goes (C1f).
#[wasm_bindgen_test]
async fn the_strip_warning_says_the_declaration_goes_too() {
    let _m = mount_wizard(Some(graph_app_selection("User.ReadWrite.All")));
    ts::mock_ok("list_admin_units", &admin_units());
    ts::wait_for(|| ts::query(".admin-unit-panel label").is_some()).await;
    admin_unit_radio("Sales").click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("REMOVES any org-wide")).await;
    assert!(ts::body_contains("API permissions"), "{}", ts::body_text());
    // What it can no longer do is what follows the strip, not a fact today.
    assert!(ts::body_contains(
        "Once the tenant-wide permission is gone, the app can no longer"
    ));
}

/// An enterprise app or managed identity has no manifest here: its strip
/// warning doesn't promise the declaration goes (review M2).
#[wasm_bindgen_test]
async fn a_service_principal_strip_warning_leaves_out_the_declaration() {
    ts::reset();
    ts::mock_ok(
        "list_resource_permissions",
        &fixtures::graph_resource_permissions(CATALOG),
    );
    ts::mock_ok("list_admin_units", &admin_units());
    let _m = ts::mount_view(move || {
        let open = RwSignal::new(true);
        let target = Signal::derive(|| ScopeTarget {
            object_id: None,
            sp_object_id: "sp-app".to_string(),
            app_id: "app-0".to_string(),
            display_name: "Vendor".to_string(),
            is_managed_identity: false,
        });
        let preseed = Signal::derive(|| Some(graph_app_selection("User.ReadWrite.All")));
        view! {
            <ScopeWizard
                open=open
                target=target
                preseed=preseed
                on_close=Callback::new(|()| {})
                on_changed=Callback::new(|()| {})
            />
        }
    });
    ts::wait_for(|| ts::query(".admin-unit-panel label").is_some()).await;
    admin_unit_radio("Sales").click();
    ts::tick().await;
    ts::click_button_labelled("Next");
    ts::wait_for(|| ts::body_contains("REMOVES any org-wide")).await;
    assert!(!ts::body_contains("API permissions"), "{}", ts::body_text());
}

#[wasm_bindgen_test]
async fn a_group_permission_disables_dynamic_units() {
    let _m = mount_wizard(Some(graph_app_selection("Group.ReadWrite.All")));
    ts::mock_ok("list_admin_units", &admin_units());
    ts::wait_for(|| ts::query(".admin-unit-panel label").is_some()).await;
    assert!(
        admin_unit_radio("Finance").disabled(),
        "a dynamic unit can't hold groups"
    );
    assert!(!admin_unit_radio("Sales").disabled());
    assert!(ts::body_contains("Dynamic rules can't add groups"));
    assert!(
        ts::query(".admin-unit-panel__name input").is_none(),
        "no create-by-rule for groups"
    );
}
