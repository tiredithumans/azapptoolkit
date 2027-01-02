//! GUI tests for the findings-first Security workbench: the worst-severity
//! ranking, the per-finding row Detail column, the Fix-all eligibility rule,
//! the group↔bulk-action pairing (the retired over-privileged→remove-redundant
//! mismatch), the per-row fix↔section pairing (a section offers its own rule's
//! Fix only, deep-links "Open" to its own tab, and applying one fix leaves the
//! others standing), the add-owner / disable-sign-in bulk flows, the
//! keyword-gated bulk delete, and the
//! Home-drill routing (severity → All apps pane, finding → expanded group).
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

use azapptoolkit_core::audit::{
    AuditPrincipalKind, CredentialStatus, RemediationAction, RemediationKind, RiskLevel, issue,
};
use azapptoolkit_core::models::DirectoryObject;
use azapptoolkit_dto::audit::{AuditCoverageGap, AuditRunResult, DIRECTORY_ROLES_UNREAD};
use azapptoolkit_dto::bulk::{
    BulkAddOwnerResult, BulkDeleteFailure, BulkDeleteResult, BulkDisableOutcome,
    BulkDisableSignInResult, BulkError, BulkOwnerOutcome, BulkScopeOutcome, BulkScopeResult,
    SCOPED_EXPIRY_ENDED, SCOPED_WITH_WARNINGS,
};
use azapptoolkit_dto::exchange::{AapItemStatus, AapMigrationItem, AapMigrationReport};
use azapptoolkit_dto::remediation::RemediationOutcome;
use azapptoolkit_web_rs::components::bulk_action_bar::{BulkAction, BulkActionBar};
use azapptoolkit_web_rs::state::{SecurityTab, use_session};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::security_view::SecurityView;

/// A run exercising every behavior under test: ownership (impact 35, must
/// outrank expired's 8), one expired app, one unused app, an org-wide-mailbox
/// group holding an app row AND an SP-only row (Fix-all eligibility), one
/// redundant-permissions app, and one over-privileged (advisory) app.
fn cached_run() -> AuditRunResult {
    let mut owner_a = fixtures::audit_item(
        "No Owner App",
        RiskLevel::Critical,
        &[format!("{} x", issue::NO_OWNERS)],
    );
    owner_a.risk_score = 30;
    let mut owner_b = fixtures::audit_item(
        "Solo Owner App",
        RiskLevel::Low,
        &[format!("{} x", issue::SINGLE_OWNER)],
    );
    owner_b.risk_score = 5;

    let mut expired = fixtures::audit_item("Expired App", RiskLevel::Medium, &[]);
    expired.credential_status = CredentialStatus::Expired;
    expired.risk_score = 8;

    let mut unused = fixtures::audit_item("Idle App", RiskLevel::Low, &[]);
    unused.unused = true;
    unused.risk_score = 2;

    let mail_app = fixtures::audit_item(
        "Mail App",
        RiskLevel::Low,
        &[format!("{} Mail.Read", issue::ORG_WIDE_MAILBOX)],
    );
    let mut foreign_sp = fixtures::audit_item(
        "Foreign App",
        RiskLevel::Low,
        &[format!("{} Mail.ReadWrite", issue::ORG_WIDE_MAILBOX)],
    );
    foreign_sp.principal_kind = AuditPrincipalKind::ServicePrincipal;

    let redundant = fixtures::audit_item(
        "Redundant App",
        RiskLevel::Low,
        &[format!(
            "{} Mail.Read (covered by Mail.ReadWrite)",
            issue::REDUNDANT_APP_PERMS
        )],
    );
    let over = fixtures::audit_item(
        "Over App",
        RiskLevel::Low,
        &[format!("{} Mail.ReadWrite", issue::HIGH_RISK_APP_PERMS)],
    );
    // Confined by the deprecated policy: its own group, with the plan-first
    // migration Fix attached. It ALSO holds an expired credential, so it is
    // listed under two groups carrying two unrelated fixes — the cross-section
    // leakage `section_rows_offer_only_their_own_rules_fix` pins.
    let mut legacy = fixtures::audit_item(
        "Legacy Policy App",
        RiskLevel::Low,
        &[format!("{}: Mail.Read", issue::LEGACY_MAILBOX_POLICY)],
    );
    legacy.credential_status = CredentialStatus::Expired;
    legacy.remediations = vec![
        RemediationAction {
            kind: RemediationKind::MigrateApplicationAccessPolicy,
            label: "Migrate to RBAC for Applications".to_string(),
            detail: "Replaces the legacy policy confining 1 permission: Mail.Read".to_string(),
            targets: vec!["Mail.Read".to_string()],
        },
        RemediationAction {
            kind: RemediationKind::RemoveExpiredCredentials,
            label: "Remove 1 expired credential".to_string(),
            detail: "old-secret (expired 2024-01-01)".to_string(),
            targets: Vec::new(),
        },
    ];

    AuditRunResult {
        tenant_id: "tenant-1".to_string(),
        total_apps: 9,
        items: vec![
            owner_a, owner_b, expired, unused, mail_app, foreign_sp, redundant, over, legacy,
        ],
        cancelled: false,
        sign_in_report_available: true,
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
    ts::wait_for(|| ts::body_contains("Missing or single owner")).await;
    m
}

/// Clicks the "Open" deep-link inside the row for `app_name`. Every row carries
/// one, so the label alone is ambiguous — scope the search to the row.
fn click_row_open(app_name: &str) {
    for row in ts::query_all("tbody tr") {
        if !row.text_content().unwrap_or_default().contains(app_name) {
            continue;
        }
        let buttons = row.query_selector_all("button").unwrap();
        for i in 0..buttons.length() {
            let el: web_sys::HtmlElement = buttons.item(i).unwrap().unchecked_into();
            if el.text_content().unwrap_or_default().trim() == "Open" {
                el.click();
                return;
            }
        }
    }
    panic!("no Open button in a row for `{app_name}`");
}

/// Groups rank by their OWN worst severity, then by how many principals they
/// affect, then by catalog order — never by Σ `risk_score` over their members,
/// which is every rule's score, not this one's. Ownership contributes no points
/// at all yet used to lead the workbench because unowned apps also hold risky
/// permissions and the rule matches a large slice of any tenant.
#[wasm_bindgen_test]
async fn groups_rank_by_worst_severity_then_count() {
    let _m = mount_security().await;
    // A complete run carries none of the coverage caveats — they are real-
    // failure surfaces, and showing one here would call a full scan partial.
    assert!(!ts::body_contains("cancelled early"));
    assert!(!ts::body_contains("arbitrary prefix"));
    assert!(!ts::body_contains("could not run"));
    let titles: Vec<String> = ts::query_all(".finding-group__title")
        .iter()
        .map(|el| el.text_content().unwrap_or_default())
        .collect();
    let pos = |t: &str| {
        titles
            .iter()
            .position(|x| x == t)
            .unwrap_or_else(|| panic!("group {t:?} not rendered: {titles:?}"))
    };
    // Ownership's worst is Critical, so it leads — as it did before, but now
    // for the right reason.
    assert!(pos("Missing or single owner") < pos("Expired credentials"));
    // The pin that flips: expired's worst is Medium against org-wide mailbox's
    // Low, even though the mailbox group's two members outscore expired's.
    assert!(
        pos("Expired credentials") < pos("Org-wide mailbox access"),
        "worst severity outranks the members' score sum: {titles:?}"
    );
    // Equal (Low) severity → the broader group first: 2 principals beats 1.
    assert!(pos("Org-wide mailbox access") < pos("Unused applications"));
    // Equal severity AND count → catalog order, which puts unused ahead of the
    // advisory over-privileged group despite unused scoring lower.
    assert!(
        pos("Unused applications") < pos("High-risk application permissions"),
        "catalog order is the final tie-break: {titles:?}"
    );
    assert!(ts::body_contains("2 principals"), "ownership count renders");
    // The severity tier is text, not colour alone — Critical and High resolve
    // to the same red dot.
    assert!(
        ts::query("[aria-label='Worst: Critical']").is_some(),
        "the worst-severity dot carries its tier as an accessible name"
    );
    // Every header is a disclosure with a real `"true"`/`"false"` state, and
    // its chevron is hidden from the accessible name.
    let headers = ts::query_all(".finding-group__header");
    assert!(!headers.is_empty());
    for h in &headers {
        assert_eq!(
            h.get_attribute("aria-expanded").as_deref(),
            Some("false"),
            "collapsed header {:?}",
            h.text_content()
        );
    }
    for c in ts::query_all(".finding-group__chevron") {
        assert_eq!(c.get_attribute("aria-hidden").as_deref(), Some("true"));
    }
    // The healthy section trails as a collapsed disclosure; expanding it
    // reveals the positive groups even at zero count.
    assert!(!ts::body_contains("Mailbox access scoped"));
    let section = || ts::query(".finding-group__header--section").expect("the healthy header");
    assert_eq!(section().get_attribute("aria-controls"), None);
    ts::click(".finding-group__header--section");
    ts::wait_for(|| ts::body_contains("Mailbox access scoped")).await;
    assert_eq!(
        section().get_attribute("aria-expanded").as_deref(),
        Some("true")
    );
    // Open, it names the container it revealed — and that container holds the
    // positive groups.
    let controls = section()
        .get_attribute("aria-controls")
        .expect("an open healthy section points at its body");
    let body = ts::query(&format!("#{controls}")).expect("aria-controls resolves");
    assert!(
        body.text_content()
            .unwrap_or_default()
            .contains("Mailbox access scoped")
    );
}

/// An open group's header says so and points `aria-controls` at the body it
/// revealed; a collapsed one carries no `aria-controls` (its body is not in
/// the DOM, so the reference would dangle).
#[wasm_bindgen_test]
async fn an_open_group_header_is_expanded_and_controls_its_body() {
    let m = mount_security().await;
    let unused_header = || {
        ts::query_all(".finding-group__header")
            .into_iter()
            .find(|h| {
                h.query_selector(".finding-group__title")
                    .ok()
                    .flatten()
                    .and_then(|t| t.text_content())
                    .is_some_and(|t| t == "Unused applications")
            })
            .expect("Unused applications header")
    };
    assert_eq!(unused_header().get_attribute("aria-controls"), None);

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unused".to_string()));
    ts::wait_for(|| ts::query(".finding-group__body").is_some()).await;

    let header = unused_header();
    assert_eq!(
        header.get_attribute("aria-expanded").as_deref(),
        Some("true")
    );
    let body_id = ts::query(".finding-group__body")
        .and_then(|b| b.get_attribute("id"))
        .expect("the open body carries an id");
    assert_eq!(body_id, "finding-group-body-unused");
    assert_eq!(
        header.get_attribute("aria-controls").as_deref(),
        Some(body_id.as_str())
    );
}

/// Trimmed text of the posture strip — the coverage caveats' one home, above
/// both audit panes. Scoped to it because `body_contains` also sees the
/// keep-alive-hidden panes.
fn strip_text() -> String {
    ts::query(".posture-strip")
        .and_then(|el| el.text_content())
        .unwrap_or_default()
}

/// A partial run must say so above everything it computed, whichever pane is
/// showing — including when it DID find problems, which is exactly when the
/// counts and every "Fix all N" look like a full scan. Cancelled, truncated and
/// degraded are independent, so all three render together.
#[wasm_bindgen_test]
async fn partial_runs_are_marked_on_the_strip_above_both_panes() {
    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            cancelled: true,
            truncated: true,
            total_apps: 20,
            degraded: vec![AuditCoverageGap::PerPrincipalScoring],
            ..cached_run()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    // Findings still render — the caveats qualify them, never replace them.
    ts::wait_for(|| ts::body_contains("Missing or single owner")).await;
    let strip = strip_text();
    assert!(
        strip.contains("This scan was cancelled early — 9 of 20 principals were scored"),
        "{strip}"
    );
    assert!(strip.contains("covered an arbitrary prefix"), "{strip}");
    assert!(strip.contains("Part of this scan could not run"), "{strip}");
    assert!(
        strip.contains(AuditCoverageGap::PerPrincipalScoring.description()),
        "each gap is listed under the lede: {strip}"
    );

    // The strip sits above the tab bar, so the All-apps pane carries the same
    // caveats (it rendered none of them before).
    m.session.open_security(SecurityTab::Apps);
    ts::wait_for(|| ts::query(".audit-apps-pane").is_some()).await;
    let strip = strip_text();
    assert!(strip.contains("arbitrary prefix"), "{strip}");
    assert!(strip.contains("could not run"), "{strip}");
}

/// A truncated scan that found nothing scored only a prefix of the tenant, so
/// the empty Findings pane must qualify itself instead of declaring all-clear.
#[wasm_bindgen_test]
async fn truncated_run_without_findings_is_not_an_all_clear() {
    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            truncated: true,
            items: vec![fixtures::audit_item("Clean App", RiskLevel::Low, &[])],
            total_apps: 1,
            ..cached_run()
        },
    );
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| {
        ts::body_contains("No actionable findings among the applications this scan reached")
    })
    .await;
    assert!(!ts::body_contains("nothing to fix right now"));
    assert!(strip_text().contains("arbitrary prefix"));
}

/// A degraded scan — a tenant-wide read failed, so whole categories of finding
/// may be missing — has not earned an all-clear either. The pane used to check
/// only cancelled and truncated and showed the green "nothing to fix" beside
/// the strip's own warning.
#[wasm_bindgen_test]
async fn degraded_run_without_findings_is_not_an_all_clear() {
    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            degraded: vec![AuditCoverageGap::PerPrincipalScoring],
            items: vec![fixtures::audit_item("Clean App", RiskLevel::Low, &[])],
            total_apps: 1,
            ..cached_run()
        },
    );
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("No actionable findings among the checks that ran")).await;
    assert!(!ts::body_contains("nothing to fix right now"));
    assert!(strip_text().contains("could not run"));
}

/// A refused role read is not a gap (this account can't read them), but the
/// scan then checked nobody for an admin role, so neither the strip nor the
/// empty pane may read as an all-clear. The run is still in the backend's
/// cache, so an export refers to it instead of sending the items back.
#[wasm_bindgen_test]
async fn a_run_that_could_not_read_admin_roles_is_not_an_all_clear() {
    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            directory_roles_unavailable: true,
            items: vec![fixtures::audit_item("Clean App", RiskLevel::Low, &[])],
            total_apps: 1,
            ..cached_run()
        },
    );
    ts::mock_ok("save_audit_to_file", &None::<String>);
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("No actionable findings among the checks that ran")).await;
    assert!(!ts::body_contains("nothing to fix right now"));
    let strip = strip_text();
    assert!(strip.contains(DIRECTORY_ROLES_UNREAD), "{strip}");
    assert!(
        !strip.contains("Part of this scan could not run"),
        "{strip}"
    );
    ts::click(".export-menu > button");
    ts::wait_for(|| ts::has_button_labelled("Export as CSV…")).await;
    ts::click_button_labelled("Export as CSV…");
    ts::wait_for(|| ts::call_count("save_audit_to_file") == 1).await;
    let sent = ts::last_call("save_audit_to_file").unwrap().args;
    assert!(sent["items"].is_null(), "{sent}");
    assert_eq!(sent["coverage"]["directory_roles_unavailable"], true);
}

/// Rule 27: an app that is a Global Administrator leads the pane, as advice
/// with no Fix, and its Open lands on the tab that lists the roles.
#[wasm_bindgen_test]
async fn a_tenant_wide_admin_role_is_an_advisory_finding() {
    ts::reset();
    let mut run = cached_run();
    let mut admin = fixtures::audit_item(
        "Shadow Admin",
        RiskLevel::Critical,
        &[format!(
            "{} Global Administrator (tier-0)",
            issue::PRIVILEGED_DIRECTORY_ROLES
        )],
    );
    admin.principal_kind = AuditPrincipalKind::ServicePrincipal;
    run.items.push(admin);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Tenant-wide admin roles")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("privileged_directory_roles".to_string()));
    ts::wait_for(|| ts::body_contains("Global Administrator (tier-0)")).await;
    let group = ts::query(".finding-group__body")
        .and_then(|el| el.text_content())
        .unwrap_or_default();
    assert!(group.contains("Shadow Admin"), "{group}");
    assert!(!group.contains("Fix"), "advice only: {group}");
    // What the read can't return, so a missing app isn't taken for a clean one.
    assert!(
        ts::body_contains(
            "Not checked: roles an app gets through a group, and roles it can activate only when \
             needed."
        ),
        "{}",
        ts::body_text()
    );
    click_row_open("Shadow Admin");
    assert_eq!(
        m.session
            .tenant_ui
            .pending_enterprise_tab
            .get_untracked()
            .as_deref(),
        Some("permissions")
    );
}

/// Rule 29: an admin role held over an admin unit is an actionable finding, as
/// advice with no Fix, and its text never calls the app safe.
#[wasm_bindgen_test]
async fn an_admin_role_over_a_unit_is_an_advisory_finding() {
    ts::reset();
    let mut run = cached_run();
    let mut helpdesk = fixtures::audit_item(
        "Unit Helpdesk Bot",
        RiskLevel::Low,
        &[format!(
            "{} Helpdesk Administrator (Finance)",
            issue::UNIT_LIMITED_ADMIN_ROLES
        )],
    );
    helpdesk.principal_kind = AuditPrincipalKind::ServicePrincipal;
    run.items = vec![helpdesk];
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Admin roles limited to an admin unit")).await;
    // A finding to act on, so the pane can't say there is none.
    assert!(!ts::body_contains("nothing to fix right now"));
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unit_limited_admin_roles".to_string()));
    ts::wait_for(|| ts::body_contains("Helpdesk Administrator (Finance)")).await;
    let group = ts::query(".finding-group__body")
        .and_then(|el| el.text_content())
        .unwrap_or_default();
    assert!(group.contains("Unit Helpdesk Bot"), "{group}");
    assert!(!group.contains("Fix"), "advice only: {group}");
    for text in [
        "the audit doesn't check who they are",
        "Not checked: roles an app gets through a group, and roles it can activate only when \
         needed.",
    ] {
        assert!(group.contains(text), "{text}: {group}");
    }
    let lower = group.to_lowercase();
    for word in ["safe", "confined", "scoped"] {
        assert!(!lower.contains(word), "{word}: {group}");
    }
    click_row_open("Unit Helpdesk Bot");
    assert_eq!(
        m.session
            .tenant_ui
            .pending_enterprise_tab
            .get_untracked()
            .as_deref(),
        Some("permissions")
    );
}

/// Rule 28: a credential on the service principal is named on its row, with
/// advice and no Fix, for an app registered here and for a vendor's.
#[wasm_bindgen_test]
async fn a_credential_on_the_service_principal_is_an_advisory_finding() {
    ts::reset();
    let mut run = cached_run();
    let line = format!(
        "{} secret \"backdoor\" with key ID 7c1f5f0e-3b52-4a0e-9d52-2f1b8f0c6a41 (expires 2027-01-01)",
        issue::DIRECT_SP_CREDENTIALS
    );
    let paired = fixtures::audit_item("Paired App", RiskLevel::Medium, std::slice::from_ref(&line));
    let mut vendor = fixtures::audit_item("Vendor App", RiskLevel::Medium, &[line]);
    vendor.principal_kind = AuditPrincipalKind::ServicePrincipal;
    run.items.extend([paired, vendor]);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Credentials on the service principal")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("direct_sp_credentials".to_string()));
    ts::wait_for(|| ts::body_contains("secret \"backdoor\"")).await;
    let group = ts::query(".finding-group__body")
        .and_then(|el| el.text_content())
        .unwrap_or_default();
    for app in ["Paired App", "Vendor App"] {
        assert!(group.contains(app), "{group}");
    }
    assert!(!group.contains("Remove 1"), "advice only: {group}");
    // The pane shows no recommendations, so the group's text carries the
    // warning and names the exports that have the rest.
    for text in [
        "check single sign-on before removing anything",
        "in the CSV and JSON exports",
    ] {
        assert!(ts::body_contains(text), "{text}: {}", ts::body_text());
    }
}

/// A sign-in report that failed transiently is a coverage gap, not a consent
/// gap: the strip lists it and the unused-detection note says to re-run —
/// never to grant a consent that is already in place. A missing consent keeps
/// its "grant consent" note.
#[wasm_bindgen_test]
async fn a_transient_sign_in_failure_says_re_run_not_grant_consent() {
    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            sign_in_report_available: false,
            degraded: vec![AuditCoverageGap::SignInActivity],
            ..cached_run()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Missing or single owner")).await;
    assert!(strip_text().contains(AuditCoverageGap::SignInActivity.description()));
    ts::wait_for(|| ts::body_contains("couldn't be read just now. Re-run to include it.")).await;
    assert!(
        !ts::body_contains("Grant consent above"),
        "{}",
        ts::body_text()
    );
    drop(m);

    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            sign_in_report_available: false,
            sign_in_consent_required: true,
            ..cached_run()
        },
    );
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Grant consent above and re-run to enable it.")).await;
    assert!(!ts::body_contains("couldn't be read just now"));
}

/// Org-wide reach the toolkit can't confine is scored, so it must be visible
/// on the findings-first pane: two advisory groups (the legacy-resource advice
/// differs from the rest), no bulk Fix, and never folded into the fixable
/// org-wide mailbox group whose Fix could not apply to them.
#[wasm_bindgen_test]
async fn unconfinable_reach_lands_in_advisory_groups() {
    ts::reset();
    let mut run = cached_run();
    run.items.extend([
        fixtures::audit_item(
            "Legacy EXO App",
            RiskLevel::Medium,
            &[format!("{}: Mail.Read", issue::UNSCOPABLE_LEGACY_MAILBOX)],
        ),
        fixtures::audit_item(
            "Unmapped Mail App",
            RiskLevel::Medium,
            &[format!(
                "{}: Mail.ReadWrite.Shared",
                issue::UNCONFINABLE_MAILBOX
            )],
        ),
        fixtures::audit_item(
            "SPO Legacy App",
            RiskLevel::High,
            &[format!(
                "{}: Sites.Read.All",
                issue::UNCONFINABLE_SHAREPOINT
            )],
        ),
    ]);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Legacy Exchange Online mailbox grants")).await;
    let titles: Vec<String> = ts::query_all(".finding-group__title")
        .iter()
        .map(|el| el.text_content().unwrap_or_default())
        .collect();
    assert!(
        titles.contains(&"Org-wide access that can't be confined here".to_string()),
        "{titles:?}"
    );
    // The fixable group keeps exactly its own two members.
    let mailbox_header = ts::query_all(".finding-group__header")
        .iter()
        .map(|el| el.text_content().unwrap_or_default())
        .find(|t| t.starts_with("Org-wide mailbox access"))
        .expect("org-wide mailbox group renders");
    assert!(mailbox_header.contains("2 principals"), "{mailbox_header}");

    let details = || -> Vec<String> {
        ts::query_all(".finding-group__detail")
            .iter()
            .map(|el| el.text_content().unwrap_or_default())
            .collect()
    };
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unconfinable_orgwide".to_string()));
    ts::wait_for(|| ts::query(".finding-group__detail").is_some()).await;
    let d = details();
    assert!(
        d.iter().any(|x| x.contains("Mail.ReadWrite.Shared")),
        "{d:?}"
    );
    assert!(d.iter().any(|x| x.contains("Sites.Read.All")), "{d:?}");
    assert!(
        ts::query(".finding-fix-all").is_none(),
        "an advisory group offers no bulk Fix"
    );

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unscopable_legacy_mailbox".to_string()));
    ts::wait_for(|| {
        details()
            .iter()
            .any(|x| x.contains("Unscopable legacy Exchange"))
    })
    .await;
    let d = details();
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("Mail.Read"), "{d:?}");
}

/// A pane grouped BY finding has to say what the finding is: the row quotes the
/// issue line(s) that put it in this group, and only those. Before this the
/// grouped, remediation-focused pane showed strictly less finding detail than
/// the ungrouped All-apps table beside it.
#[wasm_bindgen_test]
async fn group_rows_quote_their_own_findings_issue_line() {
    let m = mount_security().await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::query(".finding-group__detail").is_some()).await;
    let details: Vec<String> = ts::query_all(".finding-group__detail")
        .iter()
        .map(|el| el.text_content().unwrap_or_default())
        .collect();
    assert!(
        details.iter().any(|d| d.contains("Mail.Read")),
        "the org-wide mailbox row names the permission that is org-wide: {details:?}"
    );
    assert!(
        details.iter().any(|d| d.contains("Mail.ReadWrite")),
        "…for the SP-only row too: {details:?}"
    );

    // A row listed under several groups quotes the line for the group it is
    // being shown in: the Legacy Policy App is in this section AND in Expired
    // credentials, and the cell must speak for this one.
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("legacy_mailbox_scope".to_string()));
    ts::wait_for(|| {
        ts::query(".finding-group__detail")
            .and_then(|el| el.text_content())
            .is_some_and(|t| t.contains("legacy Application Access Policy"))
    })
    .await;

    // Last sign-in is the unused rule's evidence and dead weight everywhere
    // else, so only that group spends a column on it. Scope the header query to
    // this pane — the All-apps pane stays keep-alive-mounted (display:none) with
    // its own "Last sign-in" column still in the DOM.
    assert!(
        !findings_headers().contains(&"Last sign-in".to_string()),
        "the legacy-scoping group drops the sign-in column: {:?}",
        findings_headers()
    );
    assert!(findings_headers().contains(&"Detail".to_string()));
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unused".to_string()));
    ts::wait_for(|| findings_headers().contains(&"Last sign-in".to_string())).await;
}

/// The column headers of the one expanded Findings group.
fn findings_headers() -> Vec<String> {
    ts::query_all(".findings-pane th")
        .iter()
        .map(|el| el.text_content().unwrap_or_default())
        .collect()
}

// A run that couldn't check mail permissions against Exchange scored them all
// org-wide: the group has to say its findings may already be confined, with
// the same sentence the export carries.
#[wasm_bindgen_test]
async fn org_wide_mailbox_group_says_when_scoping_was_unresolved() {
    ts::reset();
    let run = AuditRunResult {
        mailbox_scoping_resolved: false,
        ..cached_run()
    };
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Missing or single owner")).await;
    // Collapsed, the caveat stays with the group it qualifies.
    assert!(!ts::body_contains("Mailbox scoping could not be resolved"));
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::body_contains("Mailbox scoping could not be resolved")).await;
    assert!(ts::body_contains(
        azapptoolkit_dto::audit::MAILBOX_SCOPING_UNRESOLVED
    ));
}

/// A principal Identity Protection flags that matches no row leaves nothing in
/// the list, so the strip has to name it and the pane must not turn green. The
/// run is complete, so none of the partial-run texts apply either.
#[wasm_bindgen_test]
async fn an_unmatched_risky_principal_is_said_and_never_an_all_clear() {
    ts::reset();
    let quiet = AuditRunResult {
        items: vec![fixtures::audit_item("Clean App", RiskLevel::Low, &[])],
        total_apps: 1,
        ..cached_run()
    };
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            unmatched_risky_principals: 2,
            ..quiet.clone()
        },
    );
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| {
        ts::body_contains("No actionable findings among the principals this scan matched")
    })
    .await;
    let strip = strip_text();
    assert!(
        strip.contains(
            "Identity Protection flags 2 principals this audit couldn't match. Check them in the \
             Entra admin center."
        ),
        "{strip}"
    );
    assert!(
        !strip.contains("Part of this scan could not run"),
        "{strip}"
    );
    assert!(!ts::body_contains("nothing to fix right now"));

    // The control: the same run with none unmatched is the plain all-clear.
    ts::reset();
    ts::mock_ok("get_cached_audit", &quiet);
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("nothing to fix right now")).await;
    assert!(!strip_text().contains("Identity Protection flags"));
}

/// A managed identity can't be disabled like an app, and the scorer's advice
/// for one never reaches the screen: the group's own text has to carry it.
#[wasm_bindgen_test]
async fn the_risky_group_says_what_works_on_a_managed_identity() {
    ts::reset();
    let mut identity = fixtures::audit_item(
        "mi-build",
        RiskLevel::High,
        &[format!("{} x", issue::RISKY_SERVICE_PRINCIPAL)],
    );
    identity.principal_kind = AuditPrincipalKind::ManagedIdentity;
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            items: vec![identity],
            total_apps: 1,
            ..cached_run()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Risky service principal (Identity Protection)")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("risky_service_principal".to_string()));
    ts::wait_for(|| ts::query(".finding-group__blurb").is_some()).await;
    let blurb = ts::query(".finding-group__blurb")
        .and_then(|el| el.text_content())
        .unwrap_or_default();
    for fact in [
        "A managed identity can't be disabled like an app: remove its Azure role assignments",
        "A user-assigned identity can also be detached",
        "up to 24 hours",
    ] {
        assert!(blurb.contains(fact), "{fact}: {blurb}");
    }
}

/// The line does not depend on an empty list: a run full of findings is where
/// a missing principal is easiest to overlook.
#[wasm_bindgen_test]
async fn an_unmatched_risky_principal_is_said_beside_other_findings() {
    ts::reset();
    ts::mock_ok(
        "get_cached_audit",
        &AuditRunResult {
            unmatched_risky_principals: 1,
            ..cached_run()
        },
    );
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Missing or single owner")).await;
    let strip = strip_text();
    assert!(
        strip.contains("Identity Protection flags 1 principal this audit couldn't match. Check it"),
        "{strip}"
    );
}

#[wasm_bindgen_test]
async fn fix_all_selects_only_application_rows() {
    let m = mount_security().await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_mailbox".to_string()));
    ts::wait_for(|| ts::body_contains("Fix 1 of 2")).await;
    // A run that resolved mailbox scoping carries no scoping caveat.
    assert!(!ts::body_contains("Mailbox scoping could not be resolved"));
    // The group holds 2 principals (app + SP) but only the app registration is
    // bulk-eligible — Fix all must seed exactly it.
    ts::click_button_labelled("Fix 1 of 2");
    ts::wait_for(|| {
        !m.session
            .tenant_ui
            .selected_audit_ids
            .get_untracked()
            .is_empty()
    })
    .await;
    let selected = m.session.tenant_ui.selected_audit_ids.get_untracked();
    assert!(selected.contains("obj-Mail App"));
    assert!(
        !selected.contains("obj-Foreign App"),
        "SP rows must never enter the selection via Fix all"
    );
    assert_eq!(selected.len(), 1);
}

#[wasm_bindgen_test]
async fn group_bar_pairs_each_fix_with_its_own_rule() {
    let m = mount_security().await;
    // The redundant-permissions group offers RemoveRedundant…
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("redundant_perms".to_string()));
    ts::wait_for(|| ts::body_contains("Fix 1")).await;
    ts::click_button_labelled("Fix 1");
    ts::wait_for(|| ts::body_contains("Remove redundant permissions")).await;

    // …but the over-privileged (advisory) group must NOT — the old
    // audit_bulk_actions mapped a different rule's fix here.
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("high_risk_perms".to_string()));
    ts::wait_for(|| !ts::body_contains("Remove redundant permissions")).await;
    assert!(
        m.session
            .tenant_ui
            .selected_audit_ids
            .get_untracked()
            .is_empty(),
        "switching groups clears the shared selection"
    );
    // Selecting its row offers no bulk bar actions (advisory group).
    let checkbox: web_sys::HtmlElement = ts::query_all("tbody input[type=checkbox]")
        .into_iter()
        .next()
        .expect("advisory group rows are still visible with checkboxes")
        .unchecked_into();
    checkbox.click();
    ts::wait_for(|| {
        !m.session
            .tenant_ui
            .selected_audit_ids
            .get_untracked()
            .is_empty()
    })
    .await;
    assert!(
        !ts::body_contains("Remove redundant permissions"),
        "no cross-rule fix is offered on the advisory group"
    );
}

#[wasm_bindgen_test]
async fn bulk_add_owner_flow_sends_the_picked_principal() {
    let m = mount_security().await;
    ts::mock_ok(
        "search_users",
        &vec![DirectoryObject {
            id: "user-1".to_string(),
            display_name: Some("Dana Admin".to_string()),
            user_principal_name: Some("dana@contoso.com".to_string()),
            mail: None,
            odata_type: Some("#microsoft.graph.user".to_string()),
        }],
    );
    ts::mock_ok(
        "bulk_add_owner",
        &BulkAddOwnerResult {
            outcomes: vec![
                BulkOwnerOutcome {
                    object_id: "obj-No Owner App".to_string(),
                    added: true,
                    skipped: false,
                    error: None,
                },
                BulkOwnerOutcome {
                    object_id: "obj-Solo Owner App".to_string(),
                    added: true,
                    skipped: false,
                    error: None,
                },
            ],
            cancelled: false,
        },
    );

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("ownership".to_string()));
    ts::wait_for(|| ts::body_contains("Fix all 2")).await;
    ts::click_button_labelled("Fix all 2");
    // A button wait, not a body-text one: group blurbs can mention an action's
    // name before the bulk bar's button renders.
    ts::wait_for(|| ts::has_button_labelled("Add owner")).await;
    ts::click_button_labelled("Add owner");
    ts::wait_for(|| ts::query(".bulk-action-bar__confirm input").is_some()).await;
    ts::set_input_value(".bulk-action-bar__confirm input", "dana");
    ts::wait_for(|| ts::query(".add-owner-candidates button").is_some()).await;
    ts::click(".add-owner-candidates button");
    ts::wait_for(|| ts::body_contains("Adding:")).await;
    // Scoped to the armed panel: its confirm shares its label with the bar's
    // action button.
    ts::click_button_labelled_in(".bulk-action-bar__confirm", "Add owner");
    ts::wait_for(|| ts::call_count("bulk_add_owner") == 1).await;

    let call = ts::last_call("bulk_add_owner").unwrap();
    assert_eq!(
        call.args.get("principalId").and_then(|v| v.as_str()),
        Some("user-1")
    );
    assert_eq!(
        call.args
            .get("objectIds")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(2)
    );
}

#[wasm_bindgen_test]
async fn bulk_disable_sign_in_flow_runs_on_the_unused_group() {
    let m = mount_security().await;
    ts::mock_ok(
        "bulk_disable_sign_in",
        &BulkDisableSignInResult {
            outcomes: vec![BulkDisableOutcome {
                object_id: "obj-Idle App".to_string(),
                error: None,
            }],
            cancelled: false,
        },
    );

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unused".to_string()));
    ts::wait_for(|| ts::body_contains("Fix 1")).await;
    ts::click_button_labelled("Fix 1");
    ts::wait_for(|| ts::has_button_labelled("Disable sign-in")).await;
    ts::click_button_labelled("Disable sign-in");
    // Reversible ⇒ plain confirm panel (no typed keyword).
    ts::wait_for(|| ts::query(".bulk-action-bar__confirm").is_some()).await;
    ts::click_button_labelled_in(".bulk-action-bar__confirm", "Disable sign-in");
    ts::wait_for(|| ts::call_count("bulk_disable_sign_in") == 1).await;

    let call = ts::last_call("bulk_disable_sign_in").unwrap();
    assert_eq!(
        call.args
            .get("objectIds")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str()),
        Some("obj-Idle App")
    );
}

/// The typed DELETE gate is wired to the button, not just the spec: the unit
/// tests pin that Delete is `Confirm::Keyword("DELETE")`; this proves the
/// command cannot fire until the exact word is typed, and that a failed row is
/// reported.
#[wasm_bindgen_test]
async fn bulk_delete_fires_only_after_the_exact_keyword() {
    let m = mount_security().await;
    ts::mock_ok(
        "bulk_delete_applications",
        &BulkDeleteResult {
            deleted: vec![],
            failed: vec![BulkDeleteFailure {
                object_id: "obj-Idle App".to_string(),
                message: "Insufficient privileges to complete the operation.".to_string(),
                code: Some("forbidden".to_string()),
            }],
            cancelled: false,
        },
    );

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unused".to_string()));
    ts::wait_for(|| ts::body_contains("Fix 1")).await;
    ts::click_button_labelled("Fix 1");
    // Scoped: the armed panel's confirm button shares the label.
    ts::wait_for(|| ts::button_labelled_in(".bulk-action-bar__actions", "Delete").is_some()).await;
    ts::click_button_labelled_in(".bulk-action-bar__actions", "Delete");
    let gate = ".bulk-action-bar__confirm .confirm-gate input";
    ts::wait_for(|| ts::query(gate).is_some()).await;
    let confirm = || {
        ts::button_labelled_in(".bulk-action-bar__confirm", "Delete").expect("armed panel's Delete")
    };
    assert!(
        confirm().has_attribute("disabled"),
        "empty keyword must not arm Delete"
    );

    ts::set_input_value(gate, "delete");
    ts::tick().await;
    assert!(
        confirm().has_attribute("disabled"),
        "a wrong-case keyword must not arm Delete"
    );
    confirm().click();
    ts::tick().await;
    assert_eq!(
        ts::call_count("bulk_delete_applications"),
        0,
        "a wrong-case keyword must not run a bulk delete"
    );

    ts::set_input_value(gate, "DELETE");
    ts::wait_for(|| !confirm().has_attribute("disabled")).await;
    confirm().click();
    ts::wait_for(|| ts::call_count("bulk_delete_applications") == 1).await;
    let call = ts::last_call("bulk_delete_applications").unwrap();
    assert_eq!(
        call.args
            .get("objectIds")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
        Some(vec!["obj-Idle App"])
    );

    ts::wait_for(|| ts::body_contains("1 item failed:")).await;
    assert!(ts::body_contains("Insufficient privileges"));
    assert!(ts::body_contains("Deleted 0 apps; 1 failed."));
}

/// A bulk scoping run counts three kinds of app apart: scoped, not fully scoped
/// (one of two groups mistyped, or a grant that still reaches every mailbox)
/// and failed. The rows say why, and the button that narrows the selection
/// names and selects both kinds that need another look.
#[wasm_bindgen_test]
async fn a_bulk_scope_counts_the_apps_not_fully_scoped_apart() {
    ts::reset();
    let outcome = |id: &str, error: Option<(&str, &str)>| BulkScopeOutcome {
        object_id: id.into(),
        error: error.map(|(code, message)| BulkError {
            code: code.into(),
            message: message.into(),
            retryable: false,
        }),
    };
    ts::mock_ok(
        "bulk_scope_mailbox_access",
        &BulkScopeResult {
            outcomes: vec![
                outcome("a", None),
                outcome("b", None),
                outcome(
                    "c",
                    Some((SCOPED_WITH_WARNINGS, "group 'Sales' not found in Exchange")),
                ),
                outcome("d", Some(("forbidden", "Not an Exchange admin"))),
            ],
            cancelled: false,
        },
    );
    let m = ts::mount_view(|| {
        let selection = use_session().tenant_ui.selected_audit_ids;
        selection.set(["a", "b", "c", "d"].map(String::from).into());
        view! {
            <BulkActionBar
                selection=selection
                actions=Signal::derive(|| vec![BulkAction::ScopeMailbox])
            />
        }
    });
    // The bar disarms itself in its first effect; a click before that is lost.
    ts::tick().await;
    ts::wait_for(|| ts::has_button_labelled("Scope mailbox access")).await;
    ts::click_button_labelled("Scope mailbox access");
    ts::wait_for(|| ts::query(".bulk-action-bar__confirm textarea").is_some()).await;
    ts::set_textarea_value(".bulk-action-bar__confirm textarea", "Finance\nSales");
    let confirm = || ts::button_labelled_in(".bulk-action-bar__confirm", "Scope mailbox").unwrap();
    ts::wait_for(|| !confirm().has_attribute("disabled")).await;
    confirm().click();

    ts::wait_for(|| {
        ts::body_contains("Scoped mailbox access on 2 apps; 1 not fully scoped; 1 failed.")
    })
    .await;
    assert!(ts::body_contains("1 item failed, 1 not fully scoped:"));
    assert!(ts::body_contains("group 'Sales' not found in Exchange"));
    assert!(ts::body_contains("Not an Exchange admin"));

    ts::click_button_labelled("Select only the 2 failed or not fully scoped");
    ts::wait_for(|| ts::body_contains("2 selected")).await;
    let selected = m.session.tenant_ui.selected_audit_ids.get_untracked();
    assert_eq!(selected, ["c", "d"].map(String::from).into());
}

/// An app whose only note is an ended expiry date is a scoped app: counted as
/// one, listed so the date is seen, with nothing to select for another run.
#[wasm_bindgen_test]
async fn a_bulk_scope_counts_an_app_that_only_lost_its_expiry_date_as_scoped() {
    ts::reset();
    ts::mock_ok(
        "bulk_scope_mailbox_access",
        &BulkScopeResult {
            outcomes: vec![BulkScopeOutcome {
                object_id: "a".into(),
                error: Some(BulkError {
                    code: SCOPED_EXPIRY_ENDED.into(),
                    message: "Mail.Read was set to expire on 2099-01-01.".into(),
                    retryable: false,
                }),
            }],
            cancelled: false,
        },
    );
    let _m = ts::mount_view(|| {
        let selection = use_session().tenant_ui.selected_audit_ids;
        selection.set(["a"].map(String::from).into());
        view! {
            <BulkActionBar
                selection=selection
                actions=Signal::derive(|| vec![BulkAction::ScopeMailbox])
            />
        }
    });
    ts::tick().await;
    ts::wait_for(|| ts::has_button_labelled("Scope mailbox access")).await;
    ts::click_button_labelled("Scope mailbox access");
    ts::wait_for(|| ts::query(".bulk-action-bar__confirm textarea").is_some()).await;
    ts::set_textarea_value(".bulk-action-bar__confirm textarea", "Finance");
    let confirm = || ts::button_labelled_in(".bulk-action-bar__confirm", "Scope mailbox").unwrap();
    ts::wait_for(|| !confirm().has_attribute("disabled")).await;
    confirm().click();

    ts::wait_for(|| {
        ts::body_contains(
            "Scoped mailbox access on 1 app (expiry date not carried over on 1); 0 failed.",
        )
    })
    .await;
    assert!(ts::body_contains(
        "1 item scoped with an expiry date not carried over:"
    ));
    assert!(ts::body_contains(
        "Mail.Read was set to expire on 2099-01-01."
    ));
    assert!(!ts::body_contains("not fully scoped"));
    assert!(!ts::body_contains("Select only the"));
}

/// The legacy-policy migration Fix is plan-first: opening it must run a **dry
/// run** and refuse to commit until that plan has come back. A modal that
/// committed on the first click would perform an Exchange scope build + Entra
/// grant strip before the operator ever saw which mailboxes it covers.
#[wasm_bindgen_test]
async fn legacy_policy_fix_plans_before_it_migrates() {
    let m = mount_security().await;
    ts::mock_ok(
        "migrate_application_access_policies",
        &AapMigrationReport {
            dry_run: true,
            incomplete: false,
            unattempted: Vec::new(),
            items: vec![AapMigrationItem {
                app_id: "Legacy Policy App-appid".to_string(),
                source_policy_identities: vec!["policy-1".to_string()],
                scope_name: Some("app_scope_Legacy Policy App-appid".to_string()),
                scope_filter: Some("MemberOfGroup -eq 'CN=Sales'".to_string()),
                managed_group_name: Some("app_scope_group_Legacy Policy App-appid".to_string()),
                members_copied: vec!["ada@contoso.com".to_string()],
                members_unverified: Vec::new(),
                roles_assigned: vec!["Application Mail.Read".to_string()],
                removed_entra_grants: vec!["Mail.Read".to_string()],
                removed_policies: vec!["policy-1".to_string()],
                retired_groups: Vec::new(),
                status: AapItemStatus::Planned,
                warnings: Vec::new(),
            }],
            failures: Vec::new(),
        },
    );

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("legacy_mailbox_scope".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Migrate to RBAC for Applications")).await;
    ts::click_button_labelled("Migrate to RBAC for Applications");

    // Opening the modal plans; nothing is committed yet.
    ts::wait_for(|| ts::call_count("migrate_application_access_policies") == 1).await;
    let plan = ts::last_call("migrate_application_access_policies").unwrap();
    assert_eq!(
        plan.args.get("dryRun").and_then(|v| v.as_bool()),
        Some(true)
    );
    // Keyed on the appId (what a policy names), not the audit row's object id.
    assert_eq!(
        plan.arg_str("appId").as_deref(),
        Some("Legacy Policy App-appid")
    );
    ts::wait_for(|| ts::body_contains("Nothing has changed yet")).await;

    // Committing sends the same call with dry_run cleared.
    ts::click_button_labelled("Migrate");
    ts::wait_for(|| ts::call_count("migrate_application_access_policies") == 2).await;
    let commit = ts::last_call("migrate_application_access_policies").unwrap();
    assert_eq!(
        commit.args.get("dryRun").and_then(|v| v.as_bool()),
        Some(false)
    );
}

/// A section shows "Open" plus the Fix for **its own** rule and nothing else.
/// The Legacy-policy app also holds an expired credential, so before the
/// `kinds` gate its row rendered "Remove 1 expired credential" inside the
/// legacy-policy section — an action with nothing to do with the finding the
/// operator opened that section for.
#[wasm_bindgen_test]
async fn section_rows_offer_only_their_own_rules_fix() {
    let m = mount_security().await;
    let expand = |key: &str| {
        m.session
            .tenant_ui
            .audit_expanded_group
            .set(Some(key.to_string()))
    };

    expand("legacy_mailbox_scope");
    ts::wait_for(|| ts::has_button_labelled("Migrate to RBAC for Applications")).await;
    assert!(
        !ts::has_button_labelled("Remove 1 expired credential"),
        "the legacy-policy section must not offer the credential fix"
    );

    // …and symmetrically: the expired section owns the credential fix only.
    expand("expired");
    ts::wait_for(|| ts::has_button_labelled("Remove 1 expired credential")).await;
    assert!(
        !ts::has_button_labelled("Migrate to RBAC for Applications"),
        "the expired-credentials section must not offer the migration fix"
    );
}

/// "Open" lands on the tab for the section it was clicked in. The Legacy Policy
/// App trips both the legacy-scoping rule and the expired-credential one, and
/// the item-wide scan ranks scoping first — so from Expired credentials, Open
/// used to drop the operator on Permissions.
#[wasm_bindgen_test]
async fn open_deep_links_to_the_section_it_was_clicked_in() {
    let m = mount_security().await;
    let tab = || m.session.tenant_ui.pending_app_tab.get_untracked();

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("expired".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Remove 1 expired credential")).await;
    click_row_open("Legacy Policy App");
    assert_eq!(tab().as_deref(), Some("credentials"));
    // What the mounted detail pane does: consume the tab once. (The harness
    // mounts no workspace pane, so the test plays its part.)
    m.session.tenant_ui.pending_app_tab.set(None);

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("legacy_mailbox_scope".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Migrate to RBAC for Applications")).await;
    // The app is still open: it keeps its live tab, and no pane mounts to
    // consume a queued one — queuing it would land the NEXT app on it.
    click_row_open("Legacy Policy App");
    assert_eq!(
        tab(),
        None,
        "an already-open app must not queue a tab for the next app"
    );

    // Closed again, Open from this section lands on Permissions.
    m.session.close_all_items();
    click_row_open("Legacy Policy App");
    assert_eq!(tab().as_deref(), Some("permissions"));
}

/// Applying one section's Fix clears **that** remediation only. Clearing the
/// row's whole set made the credential fix take the legacy-policy section's
/// migration button with it — the operator's next stop vanished, with nothing
/// short of a full re-run to bring it back.
#[wasm_bindgen_test]
async fn applying_one_fix_leaves_the_other_sections_fix_standing() {
    let m = mount_security().await;
    ts::mock_ok(
        "remediate_remove_expired_credentials",
        &RemediationOutcome {
            removed_secrets: 1,
            removed_certificates: 0,
        },
    );

    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("expired".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Remove 1 expired credential")).await;
    ts::click_button_labelled("Remove 1 expired credential");
    ts::wait_for(|| ts::body_contains("Remove expired credentials?")).await;
    // The modal covers the row it was opened from, so it has to name what it
    // will remove — a static body describing the *kind* of change left the
    // operator trusting that the button they clicked belonged to the row they
    // meant.
    assert_eq!(
        ts::query(".confirm-dialog__subject")
            .and_then(|el| el.text_content())
            .as_deref(),
        Some("Legacy Policy App · old-secret (expired 2024-01-01)")
    );
    ts::click_button_labelled("Remove");
    ts::wait_for(|| ts::call_count("remediate_remove_expired_credentials") == 1).await;
    // The applied fix is gone for good.
    ts::wait_for(|| !ts::has_button_labelled("Remove 1 expired credential")).await;

    // The legacy-policy section still offers the migration nobody has run.
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("legacy_mailbox_scope".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Migrate to RBAC for Applications")).await;
}

#[wasm_bindgen_test]
async fn home_drills_route_severity_to_apps_and_findings_to_groups() {
    let m = mount_security().await;
    // Finding drill → Findings pane with the group expanded.
    m.session.open_posture_with_facet("ownership");
    assert_eq!(
        m.session.security_tab.get_untracked(),
        SecurityTab::Findings.value()
    );
    assert_eq!(
        m.session
            .tenant_ui
            .audit_expanded_group
            .get_untracked()
            .as_deref(),
        Some("ownership")
    );
    ts::wait_for(|| ts::body_contains("Adding an owner is purely additive")).await;

    // Severity drill → All apps pane with the severity filter seeded. Scope
    // queries to the apps pane — the findings pane stays keep-alive-mounted
    // (display:none) with its own tables still in the DOM.
    m.session.open_posture_with_facet("critical");
    assert_eq!(
        m.session.security_tab.get_untracked(),
        SecurityTab::Apps.value()
    );
    assert_eq!(
        m.session.tenant_ui.audit_severity.get_untracked(),
        "critical"
    );
    ts::wait_for(|| {
        ts::query_all(".audit-apps-pane tbody tr").iter().any(|r| {
            r.text_content()
                .unwrap_or_default()
                .contains("No Owner App")
        })
    })
    .await;
    // The severity filter narrows the table to the one Critical row.
    assert_eq!(
        ts::query_all(".audit-apps-pane tbody tr").len(),
        1,
        "only the Critical row survives the drill filter"
    );
}

/// A missing lock on an app registration links straight to its Conditional
/// Access tab, where the lock is set up (B2e).
#[wasm_bindgen_test]
async fn a_missing_lock_links_to_the_conditional_access_tab() {
    use azapptoolkit_core::audit::{ResourcePermission, UnscopableGrant};
    use azapptoolkit_core::conditional_access::NetworkLock;
    ts::reset();
    let mut run = cached_run();
    let mut app = fixtures::audit_item(
        "Call Reporter",
        RiskLevel::Medium,
        &[format!(
            "{} CallRecords.Read.All — Microsoft offers no way to narrow these",
            issue::UNSCOPABLE_PRIVILEGED
        )],
    );
    app.unscopable_grants = vec![UnscopableGrant {
        permission: ResourcePermission::graph("CallRecords.Read.All"),
        risk: RiskLevel::Medium,
        microsoft_mechanism: None,
        network_lock: NetworkLock::None,
        last_used: azapptoolkit_core::audit::GrantUsage::NotTracked,
        expires_on: None,
    }];
    let object_id = app.object_id.clone();
    run.items.push(app);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("No built-in scoping")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unscopable_privileged".to_string()));
    ts::wait_for(|| ts::has_button_labelled("the app's Conditional Access tab")).await;
    ts::click_button_labelled("the app's Conditional Access tab");
    assert_eq!(
        m.session
            .tenant_ui
            .pending_app_tab
            .get_untracked()
            .as_deref(),
        Some("conditionalAccess")
    );
    assert!(
        m.session
            .open_items
            .get_untracked()
            .iter()
            .any(|i| i.entity_id == object_id),
        "the app opens"
    );
}

/// Rule 24's group shows each grant with its network-lock line, and a vendor
/// (SP-only) row says a lock is not possible rather than missing.
#[wasm_bindgen_test]
async fn unscopable_group_renders_checklist() {
    use azapptoolkit_core::audit::{ResourcePermission, UnscopableGrant};
    use azapptoolkit_core::conditional_access::{LockIneligible, NetworkLock};
    ts::reset();
    let mut run = cached_run();
    let mut vendor = fixtures::audit_item(
        "Call Analytics Vendor",
        RiskLevel::Medium,
        &[format!(
            "{} CallRecords.Read.All — Microsoft offers no way to narrow these",
            issue::UNSCOPABLE_PRIVILEGED
        )],
    );
    vendor.principal_kind = AuditPrincipalKind::ServicePrincipal;
    vendor.unscopable_grants = vec![UnscopableGrant {
        permission: ResourcePermission::graph("CallRecords.Read.All"),
        risk: RiskLevel::Medium,
        microsoft_mechanism: None,
        network_lock: NetworkLock::NotPossible {
            reason: LockIneligible::OtherTenant,
        },
        last_used: azapptoolkit_core::audit::GrantUsage::NotSeen {
            since: "2026-08-27T00:00:00Z".parse().unwrap(),
        },
        expires_on: None,
    }];
    run.items.push(vendor);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("No built-in scoping")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("unscopable_privileged".to_string()));
    ts::wait_for(|| {
        ts::query(".finding-group__detail")
            .and_then(|el| el.text_content())
            .is_some_and(|t| t.contains("CallRecords.Read.All"))
    })
    .await;
    let detail = ts::query(".finding-group__detail")
        .and_then(|el| el.text_content())
        .unwrap_or_default();
    assert!(
        detail.contains(
            "not possible — Conditional Access can't target an app owned by another tenant"
        ),
        "{detail}"
    );
    assert!(
        detail.contains("No call it could authorize since 2026-08-27"),
        "{detail}"
    );
    assert!(
        !detail.contains("Credentials"),
        "a vendor row's app registration is in its home tenant: {detail}"
    );
}

/// Rule 25: a grant past its expiry gets its own group, whose Fix names the
/// app and the grants in a click-confirm and routes an SP-only row by kind.
#[wasm_bindgen_test]
async fn expired_grants_group_offers_revoke_with_a_named_confirm() {
    use azapptoolkit_core::audit::revoke_expired_remediation;
    use azapptoolkit_dto::permissions::RevokeExpiredResult;
    ts::reset();
    let mut run = cached_run();
    let mut vendor = fixtures::audit_item(
        "Chat Archiver",
        RiskLevel::Medium,
        &[format!(
            "{} Chat.Read.All (expired 2026-11-01)",
            issue::GRANT_EXPIRED
        )],
    );
    vendor.principal_kind = AuditPrincipalKind::ServicePrincipal;
    vendor.expired_grants = vec![chat_read_all_expired()];
    vendor.remediations = vec![revoke_expired_remediation(&vendor.expired_grants)];
    run.items.push(vendor);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok(
        "remediate_revoke_expired_grants",
        &RevokeExpiredResult {
            revoked: vec!["Chat.Read.All".to_string()],
            ..Default::default()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Grants past their expiry")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("expired_grants".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Revoke 1 expired grant")).await;
    assert!(
        ts::button_labelled("Revoke 1 expired grant")
            .unwrap()
            .class_list()
            .contains("button--danger"),
        "a Fix that revokes access looks destructive, like its siblings"
    );
    ts::click_button_labelled("Revoke 1 expired grant");
    ts::wait_for(|| ts::body_contains("Revoke expired grants?")).await;
    assert_eq!(
        ts::query(".confirm-dialog__subject")
            .and_then(|el| el.text_content())
            .as_deref(),
        Some("Chat Archiver: Chat.Read.All")
    );
    // In the dialog itself: the finding's description behind it says this too.
    let confirm = ts::query("[role='dialog']")
        .and_then(|el| el.text_content())
        .expect("the confirm is open");
    assert!(
        confirm.contains("A mailbox permission stays there if Exchange still gives it"),
        "the confirm must say which mailbox permissions stay declared: {confirm}"
    );
    ts::click_button_labelled("Revoke");
    ts::wait_for(|| ts::call_count("remediate_revoke_expired_grants") == 1).await;
    let args = ts::last_call("remediate_revoke_expired_grants")
        .unwrap()
        .args;
    assert_eq!(args["objectId"], "obj-Chat Archiver");
    assert_eq!(args["principalKind"], "service_principal");
    assert_eq!(
        args["grants"],
        serde_json::json!([{
            "resourceAppId": fixtures::MICROSOFT_GRAPH_APP_ID,
            "appRoleId": CHAT_READ_ALL_ROLE
        }]),
        "the Fix revokes exactly what the confirm named"
    );
    ts::wait_for(|| !ts::has_button_labelled("Revoke 1 expired grant")).await;
}

const CHAT_READ_ALL_ROLE: &str = "6b7d71aa-70aa-4810-a8d9-5d9fb2830017";

fn chat_read_all_expired() -> azapptoolkit_core::audit::ExpiredGrant {
    azapptoolkit_core::audit::ExpiredGrant {
        resource_app_id: fixtures::MICROSOFT_GRAPH_APP_ID.to_string(),
        app_role_id: CHAT_READ_ALL_ROLE.to_string(),
        name: "Chat.Read.All".to_string(),
        expires_on: "2026-11-01".parse().unwrap(),
    }
}

/// A revoke that landed but left work undone (here, the manifest write
/// failed) keeps the row's Fix and says why in an error toast, which stays.
#[wasm_bindgen_test]
async fn a_partial_revoke_keeps_the_fix_and_says_why() {
    use azapptoolkit_core::audit::revoke_expired_remediation;
    use azapptoolkit_dto::permissions::RevokeExpiredResult;
    use azapptoolkit_web_rs::components::toast::ToastKind;
    ts::reset();
    let mut run = cached_run();
    let mut app = fixtures::audit_item(
        "Chat Archiver",
        RiskLevel::Medium,
        &[format!(
            "{} Chat.Read.All (expired 2026-11-01)",
            issue::GRANT_EXPIRED
        )],
    );
    app.expired_grants = vec![chat_read_all_expired()];
    app.remediations = vec![revoke_expired_remediation(&app.expired_grants)];
    run.items.push(app);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok(
        "remediate_revoke_expired_grants",
        &RevokeExpiredResult {
            revoked: vec!["Chat.Read.All".to_string()],
            warnings: vec!["Removing them from the app's API permissions failed".to_string()],
            ..Default::default()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Grants past their expiry")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("expired_grants".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Revoke 1 expired grant")).await;
    ts::click_button_labelled("Revoke 1 expired grant");
    ts::wait_for(|| ts::body_contains("Revoke expired grants?")).await;
    ts::click_button_labelled("Revoke");
    ts::wait_for(|| ts::call_count("remediate_revoke_expired_grants") == 1).await;
    ts::wait_until("the error toast", || {
        m.session.toasts.with_untracked(|l| {
            l.iter()
                .any(|t| t.kind == ToastKind::Error && t.message.contains("API permissions failed"))
        })
    })
    .await;
    assert!(
        ts::has_button_labelled("Revoke 1 expired grant"),
        "unfinished work keeps the Fix"
    );
}

/// Rule 26: an org-wide directory write gets its own group, whose Fix opens
/// the admin-unit picker and limits the write (an app row sends no SP id; the
/// backend resolves it from the app id).
#[wasm_bindgen_test]
async fn orgwide_directory_write_group_offers_the_scope_fix() {
    use azapptoolkit_core::audit::{RemediationAction, RemediationKind};
    use azapptoolkit_dto::admin_units::{AdminUnitDto, DirectoryWriteScopeResult};
    ts::reset();
    let mut run = cached_run();
    let mut app = fixtures::audit_item(
        "Directory Sync",
        RiskLevel::High,
        &[format!(
            "{} User.ReadWrite.All",
            issue::ORG_WIDE_DIRECTORY_WRITE
        )],
    );
    app.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeDirectoryWrite,
        label: "Limit 1 directory write permission".into(),
        detail:
            "Assigns the matching admin role at an admin unit, then removes: User.ReadWrite.All"
                .into(),
        targets: vec!["User.ReadWrite.All".into()],
    }];
    run.items.push(app);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok(
        "list_admin_units",
        &vec![AdminUnitDto {
            id: "7d4f2a1b-2c3d-4e5f-9a0b-6c7d8e9f0a12".into(),
            display_name: "Sales".into(),
            dynamic: false,
            membership_rule: None,
            rule_processing_on: true,
            restricted: false,
        }],
    );
    ts::mock_ok(
        "scope_directory_write",
        &DirectoryWriteScopeResult {
            role_assigned: true,
            read_granted: true,
            orgwide_removed: true,
            ..Default::default()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Organization-wide directory write")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_directory_write".to_string()));
    ts::wait_for(|| ts::has_button_labelled("Limit 1 directory write permission")).await;
    ts::click_button_labelled("Limit 1 directory write permission");
    ts::wait_for(|| ts::query(".modal .admin-unit-panel label").is_some()).await;
    let radio: web_sys::HtmlInputElement = ts::query(".modal .admin-unit-panel label input")
        .unwrap()
        .unchecked_into();
    radio.click();
    ts::tick().await;
    assert!(
        ts::body_contains("Change users outside the unit"),
        "the disclosures show"
    );
    ts::click_button_labelled("Limit writes");
    ts::wait_for(|| ts::call_count("scope_directory_write") == 1).await;
    let args = ts::last_call("scope_directory_write").unwrap().args;
    assert!(args["spObjectId"].is_null(), "{args}");
    assert_eq!(args["objectId"], "obj-Directory Sync");
    assert_eq!(args["appId"], "Directory Sync-appid");
    assert_eq!(args["permissionValue"], "User.ReadWrite.All");
    assert_eq!(args["adminUnitId"], "7d4f2a1b-2c3d-4e5f-9a0b-6c7d8e9f0a12");
    assert_eq!(args["createdNow"], false);
    assert_eq!(
        args["requireHeld"], true,
        "the Fix limits only a write the app holds"
    );
    ts::wait_for(|| !ts::has_button_labelled("Limit 1 directory write permission")).await;
}

/// A write limited on an app that can give itself the write back: the Fix's
/// dialog stays open and says so, instead of a success toast.
#[wasm_bindgen_test]
async fn the_directory_write_fix_says_when_the_app_can_lift_the_limit() {
    use azapptoolkit_core::audit::{RemediationAction, RemediationKind};
    use azapptoolkit_dto::admin_units::{AdminUnitDto, DirectoryWriteScopeResult};
    const FIX: &str = "Limit 1 directory write permission";
    ts::reset();
    let mut run = cached_run();
    let mut app = fixtures::audit_item(
        "Directory Sync",
        RiskLevel::High,
        &[format!(
            "{} User.ReadWrite.All",
            issue::ORG_WIDE_DIRECTORY_WRITE
        )],
    );
    app.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeDirectoryWrite,
        label: FIX.into(),
        detail: "Assigns the matching admin role".into(),
        targets: vec!["User.ReadWrite.All".into()],
    }];
    run.items.push(app);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok(
        "list_admin_units",
        &vec![AdminUnitDto {
            id: "7d4f2a1b-2c3d-4e5f-9a0b-6c7d8e9f0a12".into(),
            display_name: "Sales".into(),
            dynamic: false,
            membership_rule: None,
            rule_processing_on: true,
            restricted: false,
        }],
    );
    ts::mock_ok(
        "scope_directory_write",
        &DirectoryWriteScopeResult {
            role_assigned: true,
            orgwide_removed: true,
            covering: vec!["Privileged Role Administrator".into()],
            ..Default::default()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Organization-wide directory write")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_directory_write".to_string()));
    ts::wait_for(|| ts::has_button_labelled(FIX)).await;
    ts::click_button_labelled(FIX);
    ts::wait_for(|| ts::query(".modal .admin-unit-panel label").is_some()).await;
    let radio: web_sys::HtmlInputElement = ts::query(".modal .admin-unit-panel label input")
        .unwrap()
        .unchecked_into();
    radio.click();
    ts::tick().await;
    ts::click_button_labelled("Limit writes");
    ts::wait_for(|| {
        ts::query(".modal").is_some_and(|m| {
            m.text_content().unwrap_or_default().contains(
                "The app also holds Privileged Role Administrator tenant-wide, so it can give \
                 itself tenant-wide write access again. Remove it to make the limit real.",
            )
        })
    })
    .await;
}

/// One Fix for two directory writes: limiting the first keeps the Fix for
/// the second, which it then offers (C1d).
#[wasm_bindgen_test]
async fn a_multi_permission_directory_fix_keeps_the_rest() {
    use azapptoolkit_core::audit::{RemediationAction, RemediationKind};
    use azapptoolkit_dto::admin_units::{AdminUnitDto, DirectoryWriteScopeResult};
    ts::reset();
    let mut run = cached_run();
    let mut app = fixtures::audit_item(
        "Directory Sync",
        RiskLevel::High,
        &[format!(
            "{} User.ReadWrite.All, Group.ReadWrite.All",
            issue::ORG_WIDE_DIRECTORY_WRITE
        )],
    );
    app.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeDirectoryWrite,
        label: "Limit 2 directory write permissions".into(),
        detail: "Assigns the matching admin role at an admin unit, then removes: User.ReadWrite.All, Group.ReadWrite.All".into(),
        targets: vec!["User.ReadWrite.All".into(), "Group.ReadWrite.All".into()],
    }];
    run.items.push(app);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok(
        "list_admin_units",
        &vec![AdminUnitDto {
            id: "7d4f2a1b-2c3d-4e5f-9a0b-6c7d8e9f0a12".into(),
            display_name: "Sales".into(),
            dynamic: false,
            membership_rule: None,
            rule_processing_on: true,
            restricted: false,
        }],
    );
    // The first limit lands with a note (its expiry doesn't carry over): it
    // still counts as done once the operator has read it.
    azapptoolkit_web_rs::ipc_mock::mock_each("scope_directory_write", |args| {
        let mut r = DirectoryWriteScopeResult {
            role_assigned: true,
            read_granted: true,
            orgwide_removed: true,
            ..Default::default()
        };
        if args["permissionValue"] == "User.ReadWrite.All" {
            r.warnings = vec!["User.ReadWrite.All was set to expire on 2026-12-31.".into()];
        }
        r
    });
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Organization-wide directory write")).await;
    let expand = || {
        m.session
            .tenant_ui
            .audit_expanded_group
            .set(Some("orgwide_directory_write".to_string()))
    };
    let pick_and_limit = || async {
        ts::wait_for(|| ts::query(".modal .admin-unit-panel label").is_some()).await;
        let radio: web_sys::HtmlInputElement = ts::query(".modal .admin-unit-panel label input")
            .unwrap()
            .unchecked_into();
        radio.click();
        ts::tick().await;
        ts::click_button_labelled("Limit writes");
    };
    expand();
    let two = "Limit 2 directory write permissions";
    ts::wait_for(|| ts::has_button_labelled(two)).await;
    ts::click_button_labelled(two);
    pick_and_limit().await;
    ts::wait_for(|| ts::call_count("scope_directory_write") == 1).await;
    assert_eq!(
        ts::last_call("scope_directory_write").unwrap().args["permissionValue"],
        "User.ReadWrite.All"
    );
    ts::wait_for(|| ts::body_contains("was set to expire on 2026-12-31")).await;
    ts::click_button_labelled_in(".modal", "Cancel");
    ts::wait_for(|| ts::query(".modal").is_none()).await;
    // What's left survives a remount of the group (collapse, re-expand).
    m.session.tenant_ui.audit_expanded_group.set(None);
    ts::tick().await;
    expand();
    let one = "Limit 1 directory write permission";
    ts::wait_for(|| ts::has_button_labelled(one)).await;
    ts::click_button_labelled(one);
    pick_and_limit().await;
    ts::wait_for(|| ts::call_count("scope_directory_write") == 2).await;
    assert_eq!(
        ts::last_call("scope_directory_write").unwrap().args["permissionValue"],
        "Group.ReadWrite.All",
        "the reopened Fix offers the one still to do"
    );
    ts::wait_for(|| !ts::has_button_labelled(one) && !ts::has_button_labelled(two)).await;
}

/// I7: reopening the Fix starts fresh — a unit created last time isn't
/// still marked "just created".
#[wasm_bindgen_test]
async fn reopening_the_directory_write_fix_starts_fresh() {
    use azapptoolkit_core::audit::{RemediationAction, RemediationKind};
    use azapptoolkit_dto::admin_units::{AdminUnitDto, DirectoryWriteScopeResult};
    ts::reset();
    let mut run = cached_run();
    let mut app = fixtures::audit_item(
        "Directory Sync",
        RiskLevel::High,
        &[format!(
            "{} User.ReadWrite.All",
            issue::ORG_WIDE_DIRECTORY_WRITE
        )],
    );
    app.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeDirectoryWrite,
        label: "Limit 1 directory write permission".into(),
        detail: String::new(),
        targets: vec!["User.ReadWrite.All".into()],
    }];
    run.items.push(app);
    run.total_apps = run.items.len();
    ts::mock_ok("get_cached_audit", &run);
    ts::mock_ok("list_admin_units", &Vec::<AdminUnitDto>::new());
    ts::mock_ok(
        "create_admin_unit_by_rule",
        &AdminUnitDto {
            id: "6c3e1f0a-1b2c-4d3e-8f4a-5b6c7d8e9f01".into(),
            display_name: "Finance".into(),
            dynamic: true,
            membership_rule: None,
            rule_processing_on: true,
            restricted: false,
        },
    );
    ts::mock_ok(
        "scope_directory_write",
        &DirectoryWriteScopeResult {
            role_assigned: true,
            write_held: true,
            kept_reason: Some("The admin unit was just created".into()),
            ..Default::default()
        },
    );
    let m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Organization-wide directory write")).await;
    m.session
        .tenant_ui
        .audit_expanded_group
        .set(Some("orgwide_directory_write".to_string()));
    let fix = "Limit 1 directory write permission";
    ts::wait_for(|| ts::has_button_labelled(fix)).await;
    ts::click_button_labelled(fix);
    ts::wait_for(|| ts::query(".modal .admin-unit-panel__name input").is_some()).await;
    ts::set_input_value(".modal .admin-unit-panel__name input", "Finance");
    ts::set_input_value(".modal .admin-unit-panel__value input", "Finance");
    ts::tick().await;
    ts::click_button_labelled("Create admin unit");
    ts::wait_for(|| ts::button_labelled_enabled("Limit writes")).await;
    ts::click_button_labelled("Limit writes");
    ts::wait_for(|| ts::body_contains("just created")).await;
    ts::click_button_labelled("Cancel");
    ts::wait_for(|| ts::query(".modal .admin-unit-panel").is_none()).await;
    ts::click_button_labelled(fix);
    ts::wait_for(|| ts::query(".modal .admin-unit-panel").is_some()).await;
    assert!(
        !ts::button_labelled_enabled("Limit writes"),
        "no unit picked on a fresh open"
    );
    assert!(
        !ts::body_contains("just created"),
        "last run's notes are gone"
    );
}

/// A failed read of the last run is not "no audit yet": both panes say it
/// failed, and Retry brings the run back.
#[wasm_bindgen_test]
async fn a_failed_hydrate_offers_retry_instead_of_an_empty_state() {
    ts::reset();
    ts::mock_err(
        "get_cached_audit",
        &fixtures::ui_error("network", "The cache did not answer"),
    );
    let _m = ts::mount_view(|| view! { <SecurityView /> });
    ts::wait_for(|| ts::body_contains("Couldn't read the last audit")).await;
    assert!(!ts::body_contains("Run an audit to populate the findings."));

    ts::mock_ok("get_cached_audit", &cached_run());
    ts::click_button_labelled("Retry");
    ts::wait_for(|| ts::body_contains("Missing or single owner")).await;
    assert!(!ts::body_contains("Couldn't read the last audit"));
}
