//! GUI tests for the Home dashboard's Security Posture card.
//!
//! The card reads the backend's counts-only `get_cached_audit_summary`, never
//! the run itself (the Security view holds the only copy), and carries two
//! keep-alive subtleties that regress silently: the "Scanned …" stamp that
//! qualifies every number on it, and the one-click "Run a security audit" that
//! trips the audit controller's `pending_audit_run` one-shot.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_dto::applications::AppRegistrationCounts;
use azapptoolkit_dto::audit::{CachedAuditSummary, DIRECTORY_ROLES_UNREAD};
use azapptoolkit_dto::credentials::CredentialHealthCounts;
use azapptoolkit_dto::enterprise_application::EnterpriseAppCounts;
use azapptoolkit_dto::managed_identity::ManagedIdentityCounts;
use azapptoolkit_web_rs::state::{ActiveView, SecurityTab};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::home_dashboard::HomeDashboard;

/// The inventory cards' reads, so only the posture card varies per test.
/// Home asks for counts, never rows; each is reduced from the list fixture
/// with the backend's own reducer.
fn mock_inventory() {
    let mut apps = fixtures::apps(&["Payroll API", "HR Sync"]);
    apps[0].password_credential_count = 1;
    ts::mock_ok(
        "get_app_registration_counts",
        &AppRegistrationCounts::of(&apps),
    );
    ts::mock_ok(
        "get_enterprise_app_counts",
        &EnterpriseAppCounts::of(&fixtures::enterprise_apps(&["Contoso CRM"])),
    );
    ts::mock_ok(
        "get_managed_identity_counts",
        &ManagedIdentityCounts::of(&fixtures::managed_identities(&["mi-build"])),
    );
    ts::mock_ok(
        "get_credential_health_counts",
        &CredentialHealthCounts::of(&fixtures::credential_expirations()),
    );
}

#[wasm_bindgen_test]
async fn posture_card_renders_the_summary_with_its_age_stamp() {
    ts::reset();
    mock_inventory();
    let five_minutes_ago =
        (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
    let summary = CachedAuditSummary::from_items(
        &fixtures::audit_run_result().items,
        Some(five_minutes_ago),
        false,
        None,
        0,
    );
    assert!(summary.posture.critical > 0, "fixture needs a Critical app");
    ts::mock_ok("get_cached_audit_summary", &Some(summary.clone()));

    let _m = ts::mount_view(|| view! { <HomeDashboard /> });
    ts::wait_for(|| ts::body_contains("Scanned ")).await;

    assert!(
        !ts::query_all(".posture-finding").is_empty(),
        "the ranked Top findings list renders from the summary's tallies"
    );
    let critical = ts::query(".dash-metric--link[title=\"Show Critical\"] .dash-metric__num")
        .expect("Critical drill");
    assert_eq!(
        critical.text_content().unwrap_or_default().trim(),
        summary.posture.critical.to_string()
    );
    // Unknown policy (the fixture's `false`/`None`): the card must not claim
    // anything about lifetime caps it could not read — Home has no per-app
    // evidence to mark, so a wrong "no cap" here is unfalsifiable on screen.
    assert!(
        !ts::body_contains("Tenant policy"),
        "an unknown/capless policy renders no posture line"
    );
    // The perf fix: Home asks for the summary, never the whole run.
    assert_eq!(ts::call_count("get_cached_audit"), 0);
    let call = ts::last_call("get_cached_audit_summary").expect("summary read");
    assert_eq!(call.arg_str("tenantId").as_deref(), Some("test-tenant"));
}

/// The mirror case: a tenant that DOES enforce a cap says so, once, quietly.
#[wasm_bindgen_test]
async fn posture_card_states_a_known_tenant_cap() {
    ts::reset();
    mock_inventory();
    let five_minutes_ago =
        (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
    let summary = CachedAuditSummary::from_items(
        &fixtures::audit_run_result().items,
        Some(five_minutes_ago),
        true,
        Some(90),
        0,
    );
    ts::mock_ok("get_cached_audit_summary", &Some(summary));

    let _m = ts::mount_view(|| view! { <HomeDashboard /> });
    ts::wait_for(|| ts::body_contains("Tenant policy caps secret lifetimes at 90 days.")).await;
}

/// Home shows counts only, and a flagged principal the audit couldn't match is
/// in none of them: the card says so instead of calling the tenant healthy.
#[wasm_bindgen_test]
async fn posture_card_never_calls_a_tenant_healthy_over_an_unmatched_risky_principal() {
    const HEALTHY: &str = "the tenant looks healthy";
    let clean = [fixtures::audit_item(
        "Clean App",
        azapptoolkit_core::audit::RiskLevel::Low,
        &[],
    )];
    let summary = |unmatched| {
        CachedAuditSummary::from_items(
            &clean,
            Some(jiff::Timestamp::now().to_string()),
            false,
            None,
            unmatched,
        )
    };
    ts::reset();
    mock_inventory();
    ts::mock_ok("get_cached_audit_summary", &Some(summary(1)));
    let _m = ts::mount_view(|| view! { <HomeDashboard /> });
    ts::wait_for(|| {
        ts::body_contains(
            "Identity Protection flags 1 principal this audit couldn't match. Check it in the \
             Entra admin center.",
        )
    })
    .await;
    assert!(!ts::body_contains(HEALTHY));

    // The control: with none unmatched the same counts do read as healthy.
    ts::reset();
    mock_inventory();
    ts::mock_ok("get_cached_audit_summary", &Some(summary(0)));
    let _m = ts::mount_view(|| view! { <HomeDashboard /> });
    ts::wait_for(|| ts::body_contains(HEALTHY)).await;
    assert!(!ts::body_contains("Identity Protection flags"));
}

/// A run with no findings that never looked for admin roles must say so, not
/// "the tenant looks healthy". The mirror: once they were read, it may.
#[wasm_bindgen_test]
async fn posture_card_never_calls_a_tenant_healthy_without_the_role_read() {
    for unread in [true, false] {
        ts::reset();
        mock_inventory();
        let summary = CachedAuditSummary {
            directory_roles_unavailable: unread,
            ..CachedAuditSummary::from_items(&[], None, false, None, 0)
        };
        ts::mock_ok("get_cached_audit_summary", &Some(summary));
        let _m = ts::mount_view(|| view! { <HomeDashboard /> });
        ts::wait_for(|| ts::body_contains("Open security audit")).await;
        assert_eq!(ts::body_contains(DIRECTORY_ROLES_UNREAD), unread);
        assert_eq!(ts::body_contains("the tenant looks healthy"), !unread);
    }
}

/// One scored finding is enough: the severity counts sit right above the
/// healthy line, so "High 1" must never read beside it. Each of these is the
/// tenant's only finding, and the card names it.
#[wasm_bindgen_test]
async fn posture_card_names_a_lone_finding_and_never_calls_it_healthy() {
    use azapptoolkit_core::audit::{RiskLevel, issue};
    let summary = |level, line: &str| {
        let items = [fixtures::audit_item("Lone App", level, &[line.to_string()])];
        CachedAuditSummary::from_items(&items, None, false, None, 0)
    };
    for (level, line, title) in [
        (
            RiskLevel::High,
            issue::RISKY_SERVICE_PRINCIPAL,
            Some("Risky service principal"),
        ),
        (
            RiskLevel::Critical,
            issue::PRIVILEGED_DIRECTORY_ROLES,
            Some("Tenant-wide admin roles"),
        ),
        (
            RiskLevel::Medium,
            issue::DIRECT_SP_CREDENTIALS,
            Some("Credentials on the service principal"),
        ),
        // Scored by a rule the card doesn't list.
        (RiskLevel::Medium, "A finding with no bucket", None),
    ] {
        ts::reset();
        mock_inventory();
        ts::mock_ok("get_cached_audit_summary", &Some(summary(level, line)));
        let _m = ts::mount_view(|| view! { <HomeDashboard /> });
        ts::wait_for(|| ts::body_contains("Open security audit")).await;
        assert!(!ts::body_contains("the tenant looks healthy"), "{line}");
        let listed: Vec<String> = ts::query_all(".posture-finding")
            .iter()
            .filter_map(|el| el.text_content())
            .collect();
        assert_eq!(listed.len(), usize::from(title.is_some()), "{listed:?}");
        if let Some(title) = title {
            assert!(listed[0].contains(title), "{listed:?}");
        }
    }
}

/// The card lists the widest-reaching findings only, so it counts the kinds it
/// leaves to the audit: one from outside the posture buckets, one from inside.
#[wasm_bindgen_test]
async fn posture_card_says_how_many_kinds_of_finding_it_leaves_out() {
    use azapptoolkit_core::audit::{RiskLevel, issue};
    for (lines, note) in [
        (
            vec![issue::UNIT_LIMITED_ADMIN_ROLES, issue::REDUNDANT_APP_PERMS],
            Some("Plus 2 other kinds of finding in the security audit."),
        ),
        (
            vec![issue::UNIT_LIMITED_ADMIN_ROLES],
            Some("Plus 1 other kind of finding in the security audit."),
        ),
        (vec![issue::PRIVILEGED_DIRECTORY_ROLES], None),
    ] {
        ts::reset();
        mock_inventory();
        let lines: Vec<String> = lines.into_iter().map(str::to_string).collect();
        let items = [fixtures::audit_item("App", RiskLevel::Medium, &lines)];
        let summary = CachedAuditSummary::from_items(&items, None, false, None, 0);
        ts::mock_ok("get_cached_audit_summary", &Some(summary));
        let _m = ts::mount_view(|| view! { <HomeDashboard /> });
        ts::wait_for(|| ts::body_contains("Open security audit")).await;
        match note {
            Some(note) => assert!(ts::body_contains(note), "{}", ts::body_text()),
            None => {
                assert!(!ts::body_contains("in the security audit."));
                assert!(ts::query(".posture-finding [aria-label='Worst: Medium']").is_some());
            }
        }
    }
}

#[wasm_bindgen_test]
async fn no_cached_run_trips_pending_audit_run_in_one_click() {
    ts::reset();
    mock_inventory();
    ts::mock_ok("get_cached_audit_summary", &None::<CachedAuditSummary>);

    let m = ts::mount_view(|| view! { <HomeDashboard /> });
    ts::wait_for(|| ts::body_contains("No audit run in this session.")).await;

    ts::click_button_labelled("Run a security audit");
    ts::tick().await;

    assert!(
        m.session.tenant_ui.pending_audit_run.get_untracked(),
        "one click must start the scan on arrival, not just navigate"
    );
    assert_eq!(m.session.view.get_untracked(), ActiveView::Security);
    assert_eq!(
        m.session.security_tab.get_untracked(),
        SecurityTab::Findings.value()
    );
}

/// A failed read of the last audit is not "no audit run": the card says it
/// failed, and Retry reads it again.
#[wasm_bindgen_test]
async fn a_failed_summary_read_is_not_shown_as_no_audit() {
    ts::reset();
    mock_inventory();
    ts::mock_err(
        "get_cached_audit_summary",
        &fixtures::ui_error("network", "The cache did not answer"),
    );

    let _m = ts::mount_view(|| view! { <HomeDashboard /> });
    ts::wait_for(|| ts::body_contains("Couldn't read the last audit")).await;
    assert!(!ts::body_contains("No audit run in this session."));

    ts::mock_ok("get_cached_audit_summary", &None::<CachedAuditSummary>);
    ts::click_button_labelled("Retry");
    ts::wait_for(|| ts::body_contains("No audit run in this session.")).await;
}

/// "With secrets" was the one number on Home you couldn't click; it now drills
/// into the App Registrations chip of the same name.
#[wasm_bindgen_test]
async fn with_secrets_metric_drills_into_the_apps_facet() {
    ts::reset();
    mock_inventory();
    ts::mock_ok("get_cached_audit_summary", &None::<CachedAuditSummary>);

    let m = ts::mount_view(|| view! { <HomeDashboard /> });
    const WITH_SECRETS: &str = "button.dash-metric--link[title=\"Show With secrets\"]";
    ts::wait_for(|| ts::query(WITH_SECRETS).is_some()).await;
    ts::click(WITH_SECRETS);
    ts::tick().await;

    assert_eq!(m.session.view.get_untracked(), ActiveView::Apps);
    assert_eq!(m.session.tenant_ui.apps_facet.get_untracked(), "secrets");
    assert_eq!(
        ts::call_count("list_applications_with_pairing"),
        0,
        "Home must read the counts, not the rows"
    );
    assert_eq!(
        m.session.tenant_ui.pending_open_filters.get_untracked(),
        Some(ActiveView::Apps),
        "the drawer-open one-shot names the App Registrations list"
    );
}
