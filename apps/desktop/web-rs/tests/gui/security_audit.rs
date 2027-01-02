//! GUI tests for the Security workbench's SP-only rows — principals scored
//! without a local application object (foreign enterprise apps, managed
//! identities, orphaned SPs). Pins the three behaviors that keep them safe and
//! useful: they never enter the bulk selection (the bulk commands loop
//! app-registration cores), the "No local app registration" group collects
//! them, and their scope Fix routes to the SP-only command instead of the
//! app-registration remediation wrapper. A scope Fix whose result carries
//! warnings (mailbox or SharePoint) stays open with them and keeps the row's
//! Fix, rather than toasting success on something that did not fully apply.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

use azapptoolkit_core::audit::{
    AuditPrincipalKind, RemediationAction, RemediationKind, RiskLevel, issue,
};
use azapptoolkit_dto::audit::{AuditCoverageGap, AuditProgress, AuditRunResult};
use azapptoolkit_dto::events as names;
use azapptoolkit_dto::exchange::ExchangeAccessResult;
use azapptoolkit_dto::sharepoint::{SiteGrantDto, SitePermissionDto, SiteScopeResult};
use azapptoolkit_web_rs::state::{SecurityTab, use_session};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::security_view::SecurityView;

/// One app-registration row + one SP-only row (a foreign enterprise app
/// holding an org-wide mail grant, with the scope-mailbox Fix attached).
fn cached_run() -> AuditRunResult {
    let app = fixtures::audit_item(
        "Local App",
        RiskLevel::Medium,
        &[format!("{} Mail.Read", issue::ORG_WIDE_MAILBOX)],
    );
    let mut sp = fixtures::audit_item(
        "Foreign App",
        RiskLevel::High,
        &[format!("{} Mail.ReadWrite", issue::ORG_WIDE_MAILBOX)],
    );
    sp.principal_kind = AuditPrincipalKind::ServicePrincipal;
    sp.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeMailboxAccess,
        label: "Scope 1 mailbox permission".to_string(),
        detail: "Confines via Exchange RBAC: Mail.ReadWrite".to_string(),
        targets: vec!["Mail.ReadWrite".to_string()],
    }];
    AuditRunResult {
        tenant_id: "tenant-1".to_string(),
        total_apps: 2,
        items: vec![sp, app],
        cancelled: false,
        sign_in_report_available: false,
        sign_in_consent_required: false,
        credential_policy_available: false,
        credential_policy_max_days: None,
        truncated: false,
        degraded: Vec::new(),
        completed_at: None,
        mailbox_scoping_resolved: true,
        unmatched_risky_principals: 0,
        directory_roles_unavailable: false,
    }
}

async fn mount_security() -> ts::Mounted {
    ts::reset();
    ts::mock_ok("get_cached_audit", &cached_run());
    let m = ts::mount_view(|| view! { <SecurityView /> });
    // The Findings pane (default tab) renders group headers once hydrated.
    ts::wait_for(|| ts::body_contains("Org-wide mailbox access")).await;
    m
}

/// Mounts the view on one tab, so no other pane is in the document.
fn mount_tab(tab: SecurityTab) -> ts::Mounted {
    ts::mount_view(move || {
        use_session().security_tab.set(tab.value().to_string());
        view! { <SecurityView /> }
    })
}

#[wasm_bindgen_test]
async fn sp_rows_are_excluded_from_selection_on_the_apps_pane() {
    let m = mount_security().await;
    m.session
        .security_tab
        .set(SecurityTab::Apps.value().to_string());
    ts::wait_for(|| !ts::query_all("tbody tr").is_empty()).await;
    // Only the app-registration row renders a checkbox; the SP row shows the
    // explanatory dash instead.
    assert_eq!(
        ts::query_all("tbody input[type=checkbox]").len(),
        1,
        "exactly the app-registration row is selectable"
    );
    // "Select all visible" covers the filtered set MINUS the SP rows.
    let select_all: web_sys::HtmlElement = ts::query(".app-list__selectall input")
        .expect("select-all bar renders")
        .unchecked_into();
    select_all.click();
    ts::wait_for(|| {
        !m.session
            .tenant_ui
            .selected_audit_ids
            .get_untracked()
            .is_empty()
    })
    .await;
    let selected = m.session.tenant_ui.selected_audit_ids.get_untracked();
    assert!(selected.contains("obj-Local App"));
    assert!(
        !selected.contains("obj-Foreign App"),
        "SP row must never enter the bulk selection"
    );
    assert_eq!(selected.len(), 1);
}

#[wasm_bindgen_test]
async fn no_local_app_group_collects_sp_rows_without_checkboxes() {
    let m = mount_security().await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("no_local_app".to_string()));
    ts::wait_for(|| !ts::query_all("tbody tr").is_empty()).await;
    let rows = ts::query_all("tbody tr");
    assert_eq!(rows.len(), 1, "only the SP-only principal is in this group");
    assert!(
        rows[0]
            .text_content()
            .unwrap_or_default()
            .contains("Foreign App"),
        "the SP-only row lands in the no_local_app group"
    );
    assert!(
        ts::query_all("tbody input[type=checkbox]").is_empty(),
        "SP rows render no checkbox even in an actionable group"
    );
}

/// A foreign app Identity Protection flags carries the Disable sign-in Fix, and
/// has no app registration here: the app-registration remediation looks one up
/// by the row's id and would only fail.
#[wasm_bindgen_test]
async fn a_risky_sp_row_disables_its_own_service_principal() {
    ts::reset();
    let mut run = cached_run();
    let sp = &mut run.items[0];
    sp.service_principal_enabled = Some(true);
    sp.remediations.clear();
    sp.sp_risk_state = Some("atRisk".to_string());
    sp.sp_risk_level = Some("high".to_string());
    azapptoolkit_core::audit::apply_service_principal_risk(sp);
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok("set_enterprise_app_account_enabled", &());
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Risky service principal")).await;
    m.session
        .security_tab
        .set(SecurityTab::Apps.value().to_string());
    ts::wait_for(|| ts::has_button_labelled("Disable sign-in")).await;
    ts::click_button_labelled("Disable sign-in");
    ts::wait_for(|| ts::body_contains("Disable sign-in?")).await;
    assert!(!ts::body_contains("unused app"), "risky is not unused");
    ts::click_button_labelled_in(".modal", "Disable sign-in");
    ts::wait_until("the principal's own disable command", || {
        ts::call_count("set_enterprise_app_account_enabled") == 1
    })
    .await;
    let call = ts::last_call("set_enterprise_app_account_enabled").unwrap();
    assert_eq!(
        call.arg_str("servicePrincipalId").as_deref(),
        Some("obj-Foreign App")
    );
    assert_eq!(call.args["enabled"], false);
    assert_eq!(ts::call_count("remediate_disable_sign_in"), 0);
    ts::wait_for(|| !ts::has_button_labelled("Disable sign-in")).await;
}

#[wasm_bindgen_test]
async fn sp_mailbox_fix_routes_to_the_sp_only_command() {
    let m = mount_security().await;
    ts::mock_ok(
        "grant_managed_identity_scoped_exchange_access",
        &fixtures::exchange_access_result(),
    );
    // Expand the org-wide mailbox group; the SP row's Fix lives there (the app
    // row carries no remediation in this fixture).
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::body_contains("Scope 1 mailbox permission")).await;

    ts::click_button_labelled("Scope 1 mailbox permission");
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(".modal textarea", "Sales Team");
    ts::click_button_labelled("Scope access");
    ts::wait_for(|| ts::call_count("grant_managed_identity_scoped_exchange_access") == 1).await;

    // Never the app-registration wrapper — it would 404 resolving the
    // (nonexistent) local application.
    assert_eq!(ts::call_count("remediate_scope_mailbox_access"), 0);
    let call = ts::last_call("grant_managed_identity_scoped_exchange_access").unwrap();
    assert_eq!(
        call.args.get("managedIdentityId").and_then(|v| v.as_str()),
        Some("obj-Foreign App"),
        "the SP object id is the target"
    );
    assert_eq!(
        call.args.get("appId").and_then(|v| v.as_str()),
        Some("Foreign App-appid")
    );
    assert_eq!(
        call.args
            .get("mailPermissions")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(1)
    );
    assert_eq!(
        call.args
            .get("removeUnscopedEntraGrants")
            .and_then(|v| v.as_bool()),
        Some(true),
        "the org-wide grant is stripped so RBAC scoping is effective"
    );
    assert_eq!(
        call.args["permissionsPicked"], false,
        "the audit's list, so one granted since must be reported"
    );
}

/// A missing Exchange admin-API consent used to leave the mailbox Fix with a
/// raw message and no way forward, while its SharePoint twin offered consent.
/// It now swaps the primary action for "Grant consent" on the `exchange`
/// feature, and the modal stays open for the retry.
#[wasm_bindgen_test]
async fn sp_mailbox_fix_offers_exchange_consent_on_consent_required() {
    let m = mount_security().await;
    ts::mock_err(
        "grant_managed_identity_scoped_exchange_access",
        &fixtures::ui_error("consent_required", "consent required (AADSTS65001)"),
    );
    ts::mock_ok("request_scope_consent", &());
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::body_contains("Scope 1 mailbox permission")).await;

    ts::click_button_labelled("Scope 1 mailbox permission");
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(".modal textarea", "Sales Team");
    ts::click_button_labelled("Scope access");
    ts::wait_for(|| ts::body_contains("Exchange.Manage")).await;

    ts::click_button_labelled("Grant consent");
    ts::wait_for(|| ts::call_count("request_scope_consent") == 1).await;
    let call = ts::last_call("request_scope_consent").unwrap();
    assert_eq!(call.arg_str("feature").as_deref(), Some("exchange"));
    assert_eq!(call.arg_str("tenantId").as_deref(), Some("test-tenant"));
    assert!(
        ts::query(".modal").is_some(),
        "the modal stays open so the operator can retry the scoping"
    );
}

/// A grant Exchange answered with a warning did not necessarily do what was
/// asked (the common one: an existing scope with a different group set, so the
/// requested groups were NOT applied). The modal stays open with the notes and
/// the row keeps its Fix, rather than a success toast reading a no-op as done.
#[wasm_bindgen_test]
async fn sp_mailbox_fix_keeps_a_warned_grant_open() {
    let m = mount_security().await;
    ts::mock_ok(
        "grant_managed_identity_scoped_exchange_access",
        &ExchangeAccessResult {
            warnings: vec![
                "A management scope already exists for this app with a different group set".into(),
            ],
            ..fixtures::exchange_access_result()
        },
    );
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::body_contains("Scope 1 mailbox permission")).await;

    ts::click_button_labelled("Scope 1 mailbox permission");
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(".modal textarea", "Sales Team");
    ts::click_button_labelled("Scope access");
    ts::wait_for(|| ts::body_contains("with a different group set")).await;

    assert!(
        ts::query(".modal").is_some(),
        "a warned grant keeps the modal open"
    );
    assert!(
        ts::body_contains("may not have been applied"),
        "the warning is explained, not counted"
    );
    assert!(
        ts::body_contains("Scope 1 mailbox permission"),
        "the row keeps its Fix"
    );
}

/// A grant that only ended an expiry date did everything asked, so the modal
/// stays for the date and doesn't doubt the scoping.
#[wasm_bindgen_test]
async fn sp_mailbox_fix_shows_an_ended_expiry_date_without_doubting_the_grant() {
    let m = mount_security().await;
    ts::mock_ok(
        "grant_managed_identity_scoped_exchange_access",
        &ExchangeAccessResult {
            warnings: vec!["Mail.Read was set to expire on 2099-01-01.".into()],
            expiries_ended: 1,
            ..fixtures::exchange_access_result()
        },
    );
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::body_contains("Scope 1 mailbox permission")).await;

    ts::click_button_labelled("Scope 1 mailbox permission");
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(".modal textarea", "Sales Team");
    ts::click_button_labelled("Scope access");
    ts::wait_for(|| ts::body_contains("was set to expire on 2099-01-01")).await;

    assert!(ts::query(".modal").is_some(), "the date stays to be read");
    assert!(ts::body_contains("Access is limited as you asked"));
    assert!(!ts::body_contains("may not have been applied"));
}

const SHAREPOINT_FIX: &str = "Restrict 1 SharePoint permission";

/// One SP-only row holding Microsoft Graph's org-wide `Sites.Read.All`, with
/// the Restrict-SharePoint Fix attached.
fn sharepoint_run() -> AuditRunResult {
    let mut sp = fixtures::audit_item(
        "Foreign Sites App",
        RiskLevel::High,
        &[format!("{} Sites.Read.All", issue::ORG_WIDE_SHAREPOINT)],
    );
    sp.principal_kind = AuditPrincipalKind::ServicePrincipal;
    sp.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeSharePointAccess,
        label: SHAREPOINT_FIX.to_string(),
        detail: "Converts to Sites.Selected: Sites.Read.All".to_string(),
        targets: vec!["Sites.Read.All".to_string()],
    }];
    AuditRunResult {
        total_apps: 1,
        items: vec![sp],
        ..cached_run()
    }
}

/// A conversion that granted Finance and removed Graph's `Sites.Read.All`.
fn site_scope(warnings: Vec<String>) -> SiteScopeResult {
    SiteScopeResult {
        granted_role_added: true,
        declared_permission: false,
        sites_granted: vec![SiteGrantDto {
            site_id: "contoso.sharepoint.com,fin-site,fin-web".to_string(),
            site_display_name: Some("Finance".to_string()),
            permission: SitePermissionDto {
                id: "perm-1".to_string(),
                roles: vec!["read".to_string()],
                app_id: Some("Foreign Sites App-appid".to_string()),
                app_display_name: Some("Foreign Sites App".to_string()),
            },
        }],
        removed_orgwide_grants: vec!["Sites.Read.All".to_string()],
        warnings,
        expiries_ended: 0,
    }
}

/// Mounts the Security view over [`sharepoint_run`], and runs the row's Fix on
/// Finance with "Grant read access", after `answer` has mocked the conversion.
async fn run_sharepoint_fix(answer: impl FnOnce()) -> ts::Mounted {
    ts::reset();
    ts::mock_ok("get_cached_audit", &sharepoint_run());
    answer();
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Org-wide SharePoint access")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_sharepoint".to_string()));
    ts::wait_for(|| ts::has_button_labelled(SHAREPOINT_FIX)).await;

    ts::click_button_labelled(SHAREPOINT_FIX);
    ts::wait_for(|| ts::query(".modal textarea").is_some()).await;
    ts::set_textarea_value(
        ".modal textarea",
        "https://contoso.sharepoint.com/sites/Finance",
    );
    ts::click_button_labelled("Grant read access");
    ts::wait_for(|| ts::call_count("convert_site_access_to_selected") == 1).await;
    m
}

/// The conversion strips Microsoft Graph's `Sites.*` only, so an app that also
/// holds Graph's `Files.ReadWrite.All` (or a SharePoint Online `Sites.*`) still
/// reaches every file. The Fix used to toast "Restricted SharePoint access to
/// 1 site" and retire itself; the warning now stays in the modal, and the row
/// keeps its Fix, as a warned mailbox grant does.
#[wasm_bindgen_test]
async fn sp_sharepoint_fix_keeps_a_conversion_that_left_org_wide_reach_open() {
    let m = run_sharepoint_fix(|| {
        ts::mock_ok(
            "convert_site_access_to_selected",
            &site_scope(vec![
                "Scoping is NOT effective for SharePoint: Files.ReadWrite.All (Microsoft Graph) \
                 is still granted organization-wide in Microsoft Entra ID, so the app still \
                 reaches every file through it, not only the sites granted here."
                    .to_string(),
            ]),
        )
    })
    .await;
    ts::wait_for(|| ts::body_contains("Scoping is NOT effective for SharePoint")).await;

    assert!(
        ts::query(".modal").is_some(),
        "a warned conversion keeps the modal open"
    );
    assert!(
        ts::body_contains("what did not happen, or what the app can still reach"),
        "the warning is explained, not counted"
    );
    assert!(
        ts::has_button_labelled(SHAREPOINT_FIX),
        "the row keeps its Fix"
    );
    assert!(
        m.session.toasts.with_untracked(|t| t.is_empty()),
        "no success toast for a conversion that left the app org-wide"
    );
    // The SP-only row still routes to the SP-only core, stripping org-wide.
    let call = ts::last_call("convert_site_access_to_selected").unwrap();
    assert_eq!(
        call.arg_str("spObjectId").as_deref(),
        Some("obj-Foreign Sites App")
    );
    assert_eq!(
        call.args.get("removeOrgwide").and_then(|v| v.as_bool()),
        Some(true)
    );
}

/// A clean conversion still closes with its success toast and retires the Fix.
#[wasm_bindgen_test]
async fn sp_sharepoint_fix_retires_after_a_clean_conversion() {
    let m = run_sharepoint_fix(|| {
        ts::mock_ok("convert_site_access_to_selected", &site_scope(Vec::new()))
    })
    .await;
    ts::wait_for(|| ts::query(".modal").is_none()).await;

    assert!(m.session.toasts.with_untracked(|t| {
        t.iter().any(|toast| {
            toast
                .message
                .contains("Restricted SharePoint access to 1 site")
        })
    }));
    ts::wait_for(|| !ts::has_button_labelled(SHAREPOINT_FIX)).await;
}

/// `consent_required` reaches this Fix from the SharePoint pre-acquire AND from
/// the Graph write scope the Sites.Selected grant rides, and the code does not
/// say which. Answering both with "needs the SharePoint admin scope" sent an
/// operator who lacked the WRITE consent to grant SharePoint, retry, and fail
/// again; the modal now shows the error's own message.
#[wasm_bindgen_test]
async fn sp_sharepoint_fix_shows_a_consent_errors_own_message() {
    let _m = run_sharepoint_fix(|| {
        ts::mock_err(
            "convert_site_access_to_selected",
            &fixtures::ui_error(
                "consent_required",
                "failed to grant Sites.Selected: token: consent required for the requested \
                 permissions (AADSTS65001)",
            ),
        )
    })
    .await;
    ts::wait_for(|| ts::body_contains("failed to grant Sites.Selected")).await;

    assert!(ts::query(".modal").is_some(), "the modal stays open");
    assert!(
        !ts::body_contains("needs the SharePoint admin scope"),
        "a missing consent is not claimed to be the SharePoint scope"
    );
}

fn audit_progress(done: usize, total: usize, current: &str, cap: usize) -> AuditProgress {
    AuditProgress {
        done,
        total,
        current_app: Some(current.to_string()),
        in_flight_cap: cap,
        cancelled: false,
    }
}

/// The tenant-wide prefetch is the longest phase of a large run and knows no
/// app count yet: it reads as a phase label, never as "0 / 0 apps". Once the
/// count lands the fraction takes over, and the rate-limit notice still keys
/// off the live cap dropping below its peak.
#[wasm_bindgen_test]
async fn audit_progress_reads_as_a_phase_until_the_app_count_is_known() {
    let _m = mount_security().await;
    // Let `use_progress_stream` register its listener before we emit.
    ts::tick().await;
    ts::tick().await;

    ts::emit_event(
        names::AUDIT_PROGRESS,
        &audit_progress(0, 0, "Reading tenant-wide directory data…", 8),
    );
    ts::wait_for(|| ts::body_contains("Reading tenant-wide directory data")).await;
    assert!(
        !ts::body_contains("0 / 0 apps"),
        "the preparation phase must not read as a stalled 0 / 0 fraction"
    );

    ts::emit_event(names::AUDIT_PROGRESS, &audit_progress(3, 10, "App X", 8));
    ts::wait_for(|| ts::body_contains("3 / 10 apps")).await;
    assert!(ts::body_contains("App X"));
    assert!(
        !ts::body_contains("Reading tenant-wide directory data"),
        "the phase label gives way to the fraction"
    );
    assert!(
        ts::query(".audit-progress__notice").is_none(),
        "no back-off notice while the cap is at its peak"
    );

    ts::emit_event(names::AUDIT_PROGRESS, &audit_progress(4, 10, "App Y", 4));
    ts::wait_for(|| ts::query(".audit-progress__notice").is_some()).await;
}

/// A degraded run is never cached backend-side, so exporting it "by reference"
/// either failed with `no_cached_audit` or wrote an EARLIER complete run in its
/// place. It must hand the exporter its own items.
#[wasm_bindgen_test]
async fn a_degraded_run_exports_its_own_items() {
    ts::reset();
    let mut run = cached_run();
    run.degraded = vec![AuditCoverageGap::PerPrincipalScoring];
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok("save_audit_to_file", &Option::<String>::None);
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Org-wide mailbox access")).await;

    ts::click_button_labelled("Export");
    ts::wait_for(|| !ts::query_all("[role=\"menuitem\"]").is_empty()).await;
    ts::click_button_labelled("Export as CSV…");
    ts::wait_for(|| ts::call_count("save_audit_to_file") == 1).await;

    let call = ts::last_call("save_audit_to_file").unwrap();
    assert_eq!(
        call.args
            .get("items")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(2),
        "an uncached run ships its own items instead of exporting by reference"
    );
}

/// "Expired" means what it means in the app list: none left. An app with a live
/// credential beside the lapsed one says how many lapsed.
#[wasm_bindgen_test]
async fn the_apps_pane_counts_expired_credentials_beside_a_live_one() {
    use azapptoolkit_core::audit::{CredentialKind, CredentialStatus, CredentialSummary};

    let secret = |status| CredentialSummary {
        name: "s".to_string(),
        kind: CredentialKind::Secret,
        start_date_time: None,
        end_date_time: None,
        days_to_expiry: None,
        status,
    };
    let mut run = cached_run();
    let mut mixed = fixtures::audit_item("Mixed App", RiskLevel::Medium, &[]);
    mixed.credential_status = CredentialStatus::Expired;
    mixed.secrets = vec![
        secret(CredentialStatus::Expired),
        secret(CredentialStatus::Active),
    ];
    let mut lapsed = fixtures::audit_item("Lapsed App", RiskLevel::Medium, &[]);
    lapsed.credential_status = CredentialStatus::Expired;
    lapsed.secrets = vec![secret(CredentialStatus::Expired)];
    run.items.extend([mixed, lapsed]);
    ts::reset();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    m.session
        .security_tab
        .set(SecurityTab::Apps.value().to_string());

    let status = |app: &str| {
        ts::query_all(".audit-apps-pane tbody tr")
            .iter()
            .find(|row| row.text_content().unwrap_or_default().contains(app))
            .and_then(|row| row.query_selector("td:nth-child(5)").ok().flatten())
            .and_then(|cell| cell.text_content())
    };
    ts::wait_for(|| status("Mixed App").is_some()).await;
    assert_eq!(status("Mixed App").as_deref(), Some("1 of 2 expired"));
    assert_eq!(status("Lapsed App").as_deref(), Some("Expired"));
}

/// Every Fix dialog covers the row it was opened from, so it names the app it
/// will change.
#[wasm_bindgen_test]
async fn every_fix_dialog_names_its_app() {
    use RemediationKind::*;
    ts::reset();
    let kinds = [
        RemoveExpiredCredentials,
        RemoveRedundantPermissions,
        ScopeMailboxAccess,
        MigrateApplicationAccessPolicy,
        ScopeSharePointAccess,
        AddOwner,
        DisableSignIn,
        ScopeDirectoryWrite,
        RevokeExpiredGrants,
    ];
    let label = |kind: RemediationKind| format!("Fix {kind:?}");
    let mut run = cached_run();
    let mut app = fixtures::audit_item("Vendor Sync", RiskLevel::High, &[]);
    app.remediations = kinds
        .map(|kind| RemediationAction {
            kind,
            label: label(kind),
            detail: "what it changes".to_string(),
            targets: vec!["Group.ReadWrite.All".to_string()],
        })
        .to_vec();
    run.items = vec![app];
    ts::mock_ok("get_cached_audit", &run);
    let _m = mount_tab(SecurityTab::Apps);
    ts::wait_for(|| ts::has_button_labelled(&label(AddOwner))).await;
    let dialog = "[role='dialog']";
    let mut unnamed = Vec::new();
    for kind in kinds {
        ts::click_button_labelled(&label(kind));
        ts::wait_until(&label(kind), || ts::query(dialog).is_some()).await;
        if !ts::text(dialog).contains("Vendor Sync") {
            unnamed.push(kind);
        }
        // A dialog that is still working stays open; the migration plans first.
        ts::wait_until("the dialog to close", || {
            ts::press_key(dialog, "Escape");
            ts::query(dialog).is_none()
        })
        .await;
    }
    assert!(unnamed.is_empty(), "these never name the app: {unnamed:?}");
}

/// The first button in these rows is often the one that copies the app id.
#[wasm_bindgen_test]
async fn enter_on_a_row_opens_its_app_in_every_table() {
    for tab in [
        SecurityTab::Apps,
        SecurityTab::Credentials,
        SecurityTab::SsoCertificates,
        SecurityTab::Grants,
        SecurityTab::AppPermissions,
    ] {
        ts::reset();
        ts::mock_ok("get_cached_audit", &cached_run());
        ts::mock_ok(
            "list_credential_expirations",
            &fixtures::credential_expirations(),
        );
        ts::mock_ok(
            "list_sso_certificate_expirations",
            &fixtures::sso_certificate_rows(),
        );
        ts::mock_ok("list_oauth2_grants_audit", &fixtures::oauth2_grants());
        ts::mock_ok(
            "list_app_permission_grants",
            &fixtures::app_permission_grants(),
        );
        let m = mount_tab(tab);
        let row = "tbody tr[tabindex='0']";
        ts::wait_until(tab.label(), || ts::query(row).is_some()).await;
        ts::focus(row);
        ts::press_key(row, "Enter");
        ts::tick().await;
        assert_eq!(
            m.session.open_items.with_untracked(Vec::len),
            1,
            "{}: Enter did not open the row's app",
            tab.label()
        );
    }
}
