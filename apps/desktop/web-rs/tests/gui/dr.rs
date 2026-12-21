//! GUI tests for the Disaster Recovery view.
//!
//! Two halves, and the second was missing entirely. Backup progress renders
//! from streamed `backup-progress` events, with a rate-limit back-off notice
//! once the adaptive concurrency cap drops below its observed peak.
//!
//! The RESTORE half had no coverage at all — the riskiest path in the app, the
//! one flow that both reads and writes a whole tenant, and the only one whose
//! partial outcome is irreversible. What that leaves untested is not the happy
//! path but the reporting of a run that stopped: a restore which cancelled or
//! whose session died has already created N applications, and the report is the
//! operator's only record of which ones. Presenting that as a completed restore
//! is the failure mode the backend's `cancelled` / `session_expired` pair
//! exists to prevent, and nothing checked that the view honoured it.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

use azapptoolkit_dto::backup::{
    PermissionRisk, PlannedFederatedCredential, PrivilegedKind, PrivilegedPermission,
    PrivilegedRestoreItem, RegeneratedSecret, RestorePlan, RestoreReport, RestoredApp,
    SchemaTooNew, SkippedObject, TenantBackup,
};
use azapptoolkit_dto::events as names;
use azapptoolkit_web_rs::components::toast::ToastHost;
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::dr::DisasterRecoveryView;
use azapptoolkit_web_rs::views::shell::AppShell;

#[wasm_bindgen_test]
async fn backup_progress_renders_count_and_throttle_notice() {
    ts::reset();
    let _m = ts::mount_view(|| view! { <DisasterRecoveryView /> });
    // Let `use_progress_stream` register its listener before we emit.
    ts::tick().await;
    ts::tick().await;

    // Healthy cap: the readout shows count + live concurrency, no back-off notice.
    ts::emit_event(names::BACKUP_PROGRESS, &fixtures::backup_progress(2, 10, 4));
    ts::wait_for(|| ts::body_contains("Captured 2/10")).await;
    assert!(ts::body_contains("4 concurrent"));
    assert!(
        ts::query(".dr-view__notice").is_none(),
        "no back-off notice while the cap is at its peak"
    );

    // The cap drops below the peak → Graph is throttling → the notice appears.
    ts::emit_event(names::BACKUP_PROGRESS, &fixtures::backup_progress(4, 10, 2));
    ts::wait_for(|| ts::query(".dr-view__notice").is_some()).await;
    assert!(ts::body_contains("2 concurrent"));
}

/// The backup's first event comes before the estate is enumerated (a full
/// directory scan on a cold cache), with no total yet: it reads as that wait,
/// never as "Captured 0/0".
#[wasm_bindgen_test]
async fn backup_progress_before_the_enumeration_says_it_is_reading_the_lists() {
    ts::reset();
    let _m = ts::mount_view(|| view! { <DisasterRecoveryView /> });
    ts::tick().await;
    ts::tick().await;

    ts::emit_event(names::BACKUP_PROGRESS, &fixtures::backup_progress(0, 0, 4));
    ts::wait_for(|| ts::body_contains("Reading the tenant's app and service-principal lists…"))
        .await;
    assert!(!ts::body_contains("Captured 0/0"));

    ts::emit_event(names::BACKUP_PROGRESS, &fixtures::backup_progress(0, 12, 4));
    ts::wait_for(|| ts::body_contains("Captured 0/12")).await;
}

/// Restore progress reads as the run's work, not just its creates: the
/// backend counts every pass's items, so the label says "Restoring", never
/// "Created N/N" sitting full while wiring and consent go on.
#[wasm_bindgen_test]
async fn restore_progress_reads_as_the_whole_run() {
    ts::reset();
    let _m = ts::mount_view(|| view! { <DisasterRecoveryView /> });
    ts::tick().await;
    ts::tick().await;

    ts::emit_event(
        names::RESTORE_PROGRESS,
        &azapptoolkit_dto::bulk::BulkProgress {
            done: 3,
            total: 7,
            current_app: Some("App A".into()),
            cancelled: false,
            in_flight_cap: None,
        },
    );
    ts::wait_for(|| ts::body_contains("Restoring 3/7 — App A")).await;
    assert!(!ts::body_contains("Created 3/7"));
}

/// A minimal manifest — the view only passes it back to `restore_tenant`.
fn backup() -> TenantBackup {
    TenantBackup {
        schema_version: 1,
        created_at: jiff::Timestamp::now(),
        source_tenant_id: "source-tenant".to_string(),
        cloud: azapptoolkit_core::cloud::CloudEnvironment::Commercial,
        app_registrations: Vec::new(),
        enterprise_apps: Vec::new(),
        managed_identities: Vec::new(),
        skipped: Vec::new(),
    }
}

fn plan() -> RestorePlan {
    RestorePlan {
        cloud_mismatch: None,
        tenant_changed: true,
        source_tenant_id: "source-tenant".to_string(),
        destination_tenant_id: "test-tenant".to_string(),
        app_registrations_to_create: 2,
        secrets_to_regenerate: 0,
        expired_secrets_skipped: 0,
        certificates_needing_manual_upload: 0,
        federated_credentials_to_restore: 0,
        owners_to_remap: 0,
        ..Default::default()
    }
}

/// Mocks Load file → `plan_restore` answering `p`, mounts the view, and waits
/// for the plan to render. `ts::reset()` is the caller's to have done.
async fn load_plan(p: RestorePlan) -> ts::Mounted {
    ts::mock_ok("load_backup_from_file", &Some(backup()));
    ts::mock_ok("plan_restore", &p);

    let m = ts::mount_view(|| view! { <DisasterRecoveryView /> });
    ts::tick().await;

    ts::click_button_labelled("Load backup file…");
    ts::wait_for(|| ts::query(".dr-view__plan").is_some()).await;
    m
}

/// Drives Load file → confirm → Restore, with `restore_tenant` answering
/// `report`.
async fn run_restore(report: RestoreReport) -> ts::Mounted {
    ts::reset();
    ts::mock_ok("restore_tenant", &report);
    let m = load_plan(plan()).await;

    // The plan lands before the restore button is offered.
    ts::wait_for(|| ts::has_button_labelled("Restore into this tenant…")).await;
    ts::click_button_labelled("Restore into this tenant…");
    // The confirm dialog's own "Restore" is the one that fires the command.
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::query(".dr-view__result").is_some()).await;
    m
}

/// Runs a backup whose `backup_tenant` answers `b`, and waits for the result
/// panel (summary + Save). `ts::reset()` is the caller's to have done.
async fn run_backup(b: TenantBackup) -> ts::Mounted {
    ts::mock_ok("backup_tenant", &b);
    let m = ts::mount_view(|| view! { <DisasterRecoveryView /> });
    ts::tick().await;
    ts::click_button_labelled("Back up this tenant");
    ts::wait_for(|| ts::query(".dr-view__result").is_some()).await;
    m
}

/// An object the backup could not read restores as if it never existed, so
/// the result must say so — by name — BEFORE the operator decides to save
/// this file as the tenant's DR artifact.
#[wasm_bindgen_test]
async fn a_backup_with_skipped_objects_warns_before_save() {
    ts::reset();
    let _m = run_backup(TenantBackup {
        skipped: vec![SkippedObject::new(
            "application",
            "obj-9",
            Some("Payroll API".to_string()),
            "owners read failed",
        )],
        ..backup()
    })
    .await;

    assert!(
        ts::body_contains("1 object could not be fully read"),
        "{}",
        ts::body_text()
    );
    assert!(ts::body_contains("restoring it will not recreate it"));
    assert!(ts::body_contains("Payroll API"));
    assert!(ts::body_contains("owners read failed"));
    assert_eq!(ts::query_all(".dr-view__skipped-list li").len(), 1);

    // The notice precedes the save decision in document order.
    let list = ts::query(".dr-view__skipped-list").expect("skipped list");
    let save = ts::query_all(".dr-view__result button")
        .into_iter()
        .find(|el| {
            el.text_content()
                .unwrap_or_default()
                .contains("Save backup file")
        })
        .expect("save button");
    let following = web_sys::Node::DOCUMENT_POSITION_FOLLOWING;
    assert_ne!(
        list.compare_document_position(&save) & following,
        0,
        "the skipped-object notice must come before Save backup file…"
    );
}

#[wasm_bindgen_test]
async fn a_clean_backup_shows_no_skipped_notice() {
    ts::reset();
    let _m = run_backup(backup()).await;
    assert!(ts::body_contains("Save backup file"));
    assert!(ts::query(".dr-view__skipped-list").is_none());
    assert!(!ts::body_contains("could not be fully read"));
}

/// A manifest from a newer build is blocked in the plan, before Confirm — not
/// refused by `restore_tenant` only after the operator has confirmed.
#[wasm_bindgen_test]
async fn a_too_new_manifest_blocks_restore_before_confirm() {
    ts::reset();
    let _m = load_plan(RestorePlan {
        schema_too_new: Some(SchemaTooNew {
            manifest_version: 2,
            supported_version: 1,
        }),
        ..plan()
    })
    .await;
    assert!(ts::body_contains("newer version of azapptoolkit"));
    assert!(
        ts::query(".dr-view__plan [role=alert]").is_some(),
        "the blocker is announced"
    );
    assert!(
        !ts::has_button_labelled("Restore into this tenant…"),
        "a blocked plan must not offer the restore"
    );
}

/// A manifest with a repeated or malformed source appId is blocked in the
/// plan, naming the problem, before Confirm.
#[wasm_bindgen_test]
async fn an_invalid_manifest_blocks_restore_before_confirm() {
    ts::reset();
    let _m = load_plan(RestorePlan {
        invalid_manifest: vec!["app registration 'Payroll' has no source appId".into()],
        ..plan()
    })
    .await;
    assert!(ts::body_contains("not a valid manifest"));
    assert!(ts::body_contains("'Payroll' has no source appId"));
    assert!(
        ts::query(".dr-view__plan [role=alert]").is_some(),
        "the blocker is announced"
    );
    assert!(
        !ts::has_button_labelled("Restore into this tenant…"),
        "a blocked plan must not offer the restore"
    );
}

/// Restoring into the tenant the backup came from duplicates the estate — the
/// one case the tenant-change note never covered.
#[wasm_bindgen_test]
async fn restoring_into_the_source_tenant_warns_of_duplicates() {
    ts::reset();
    let _m = load_plan(RestorePlan {
        tenant_changed: false,
        ..plan()
    })
    .await;
    assert!(ts::body_contains("second copy of every app registration"));
    // Not a blocker: an operator may mean it.
    assert!(ts::has_button_labelled("Restore into this tenant…"));
}

/// The plan describes the enterprise-app, managed-identity and backup-gap
/// work too, not just the app registrations.
#[wasm_bindgen_test]
async fn the_plan_lists_enterprise_and_managed_identity_work() {
    ts::reset();
    let _m = load_plan(RestorePlan {
        enterprise_apps_to_reapply: 3,
        enterprise_apps_manual: 2,
        managed_identities_to_rebind: 4,
        skipped_in_backup: 1,
        ..plan()
    })
    .await;
    assert!(ts::body_contains("3 enterprise apps to re-apply access to"));
    assert!(ts::body_contains("2 enterprise apps need manual follow-up"));
    assert!(ts::body_contains("4 managed identities to re-bind by name"));
    assert!(ts::body_contains("1 gap recorded in the backup"));
    assert!(
        !ts::body_contains("second copy"),
        "a cross-tenant plan has no duplicate warning"
    );
}

/// A completed restore reads as completed — and says nothing about stopping.
#[wasm_bindgen_test]
async fn a_completed_restore_carries_no_partial_wording() {
    let _m = run_restore(RestoreReport::default()).await;
    let body = ts::body_text();
    assert!(
        !body.contains("cancelled before completing") && !body.contains("session expired"),
        "a clean run must not be described as stopped: {body}"
    );
}

/// Once a report renders, the Restore button is withdrawn: a second click would
/// be a second restore, so running it again needs a deliberate re-load.
#[wasm_bindgen_test]
async fn the_restore_button_is_withdrawn_once_a_report_renders() {
    let _m = run_restore(RestoreReport::default()).await;
    assert!(
        !ts::has_button_labelled("Restore into this tenant…"),
        "the restore must not be re-runnable with one click"
    );
    assert!(
        ts::has_button_labelled("Load backup file…"),
        "re-loading stays possible (once the report is saved or cleared)"
    );
}

/// An app a re-run recognised from an earlier run (by its restore tag) is
/// labelled, so it does not read as a second, freshly created copy.
#[wasm_bindgen_test]
async fn an_app_recognised_from_an_earlier_run_is_labelled() {
    let _m = run_restore(RestoreReport {
        apps: vec![RestoredApp {
            adopted: true,
            display_name: "App A".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .await;
    assert!(
        ts::body_contains("already restored"),
        "an adopted app must be labelled: {}",
        ts::body_text()
    );
}

/// A CANCELLED restore is never presented as a completed one.
///
/// The apps it did create are real and wired; the ones it never reached do not
/// exist. Only the summary line distinguishes the two, so this pins its wording
/// rather than merely that a report rendered.
#[wasm_bindgen_test]
async fn a_cancelled_restore_says_it_stopped_partway() {
    let _m = run_restore(RestoreReport {
        cancelled: true,
        ..Default::default()
    })
    .await;
    assert!(
        ts::body_contains("cancelled before completing"),
        "a cancelled restore must say so: {}",
        ts::body_text()
    );
    // A plain cancel is resumable as-is, so it must NOT raise the
    // re-authenticate callout — that is the expired-session remedy.
    assert!(
        !ts::body_contains("Re-authenticate and run the restore again"),
        "a cancel is not a dead session"
    );
}

/// A restore stopped by a DEAD SESSION says so, and says what to do next.
///
/// `cancelled` is set for both cases; `session_expired` is the only thing that
/// tells them apart, and the operator's next action differs — a cancel is
/// resumable as-is, an expired session means re-authenticating first. The
/// backend has always set this flag; the point of the callout is that the view
/// reads it.
#[wasm_bindgen_test]
async fn an_expired_session_during_restore_asks_for_re_authentication() {
    let _m = run_restore(RestoreReport {
        cancelled: true,
        session_expired: true,
        ..Default::default()
    })
    .await;
    let body = ts::body_text();
    assert!(
        body.contains("the sign-in session expired"),
        "the summary must name the expired session, not just 'partial': {body}"
    );
    assert!(
        body.contains("Re-authenticate and run the restore again"),
        "the operator needs the remedy, not only the diagnosis: {body}"
    );
}

/// An app the run created but stopped before wiring fully is listed — it
/// exists in the tenant — and marked, so it never reads as a finished one.
#[wasm_bindgen_test]
async fn an_app_the_run_did_not_finish_is_marked_not_finished() {
    let _m = run_restore(RestoreReport {
        apps: vec![
            RestoredApp {
                display_name: "App A".into(),
                ..Default::default()
            },
            RestoredApp {
                display_name: "App B".into(),
                new_app_id: "app-b".into(),
                incomplete: true,
                warnings: vec!["not wired — the restore stopped before reaching this app".into()],
                ..Default::default()
            },
        ],
        cancelled: true,
        ..Default::default()
    })
    .await;
    let body = ts::body_text();
    assert!(
        body.contains("Restored 2 apps, 1 not finished"),
        "the summary counts the unfinished app: {body}"
    );
    assert!(
        body.contains("new appId app-b"),
        "its new id is listed: {body}"
    );
    assert_eq!(
        ts::query_all(".dr-view__report-app")
            .iter()
            .filter(|el| el
                .text_content()
                .unwrap_or_default()
                .contains("Not finished"))
            .count(),
        1,
        "only the unfinished app is marked"
    );
}

/// A report holding one show-once regenerated secret.
fn report_with_a_secret() -> RestoreReport {
    RestoreReport {
        apps: vec![RestoredApp {
            display_name: "App A".into(),
            regenerated_secrets: vec![RegeneratedSecret {
                display_name: "ci".into(),
                key_id: "key-1".into(),
                secret_value: "s3cr3t-value".into(),
                expires: None,
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// The view is keep-alive, so a report's show-once secret values would stay in
/// its (hidden) DOM for the whole session. "Done — clear secrets" drops them —
/// asking first while the report is unsaved, because cleared values cannot be
/// shown again: Keep leaves the report as it was, Clear without saving drops
/// it, values and all.
#[wasm_bindgen_test]
async fn done_asks_before_clearing_an_unsaved_report_and_its_secrets() {
    let _m = run_restore(report_with_a_secret()).await;
    ts::wait_for(|| ts::body_contains("s3cr3t-value")).await;
    // Loading another file would replace the unsaved report, so Load waits.
    assert!(
        !ts::button_labelled_enabled("Load backup file…"),
        "one click on Load must not discard an unsaved report"
    );
    assert!(ts::body_contains(
        "Save the restore report or press Done before loading another backup file."
    ));

    ts::click_button_labelled("Done — clear secrets");
    ts::wait_for(|| ts::body_contains("Clear the restore report?")).await;
    ts::click_button_labelled("Keep the report");
    ts::wait_for(|| !ts::has_button_labelled("Keep the report")).await;
    assert!(
        ts::body_contains("s3cr3t-value"),
        "Keep leaves the report on screen"
    );

    ts::click_button_labelled("Done — clear secrets");
    ts::wait_for(|| ts::has_button_labelled("Clear without saving")).await;
    ts::click_button_labelled("Clear without saving");
    ts::wait_for(|| ts::query(".dr-view__result").is_none()).await;
    assert!(
        !ts::body_contains("s3cr3t-value"),
        "the secret value is gone from the page: {}",
        ts::body_text()
    );
    assert!(!ts::body_contains("Clear the restore report?"));
    // The next restore starts from a file, as after any report.
    assert!(ts::button_labelled_enabled("Load backup file…"));
    assert!(!ts::has_button_labelled("Restore into this tenant…"));
}

/// A report with no secrets says "Done", and its confirmation does not claim
/// secret values are being lost — only the report and its follow-ups.
#[wasm_bindgen_test]
async fn done_on_a_report_without_secrets_says_only_what_is_lost() {
    let _m = run_restore(RestoreReport::default()).await;
    ts::click_button_labelled("Done");
    ts::wait_for(|| ts::body_contains("Clear the restore report?")).await;
    assert!(ts::body_contains("manual follow-ups"));
    assert!(
        !ts::body_contains("regenerated secret values"),
        "no secrets, so none to lose: {}",
        ts::body_text()
    );
    ts::click_button_labelled("Clear without saving");
    ts::wait_for(|| ts::query(".dr-view__result").is_none()).await;
}

/// Once the report is saved to a file, Done clears it without asking: the file
/// is the copy the operator keeps.
#[wasm_bindgen_test]
async fn done_clears_a_saved_report_without_asking() {
    ts::reset();
    ts::mock_ok("load_backup_from_file", &Some(backup()));
    ts::mock_ok("plan_restore", &plan());
    ts::mock_ok("restore_tenant", &report_with_a_secret());
    ts::mock_ok(
        "save_restore_report_to_file",
        &Some("/tmp/restore-report.json".to_string()),
    );
    // The toast stack shows when the save has landed.
    let _m = ts::mount_view(|| {
        view! {
            <ToastHost />
            <DisasterRecoveryView />
        }
    });
    ts::tick().await;
    ts::click_button_labelled("Load backup file…");
    ts::wait_for(|| ts::has_button_labelled("Restore into this tenant…")).await;
    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::body_contains("s3cr3t-value")).await;

    ts::click_button_labelled("Save report (contains secrets)…");
    ts::wait_for(|| ts::body_contains("Report saved to /tmp/restore-report.json")).await;
    // Saved, Load is offered again — and a cancelled file dialog keeps the
    // report rather than clearing it on the click.
    assert!(ts::button_labelled_enabled("Load backup file…"));
    ts::mock_ok("load_backup_from_file", &None::<TenantBackup>);
    ts::click_button_labelled("Load backup file…");
    ts::wait_for(|| ts::call_count("load_backup_from_file") == 2).await;
    ts::tick().await;
    assert!(
        ts::body_contains("s3cr3t-value"),
        "a cancelled load keeps the report"
    );
    ts::click_button_labelled("Done — clear secrets");
    ts::wait_for(|| ts::query(".dr-view__result").is_none()).await;
    assert!(!ts::body_contains("s3cr3t-value"));
    assert!(
        !ts::body_contains("Clear the restore report?"),
        "a saved report clears without a confirmation"
    );
}

/// An app whose admin consent covers one Graph application permission.
fn consenting(
    src: &str,
    name: &str,
    value: Option<&str>,
    risk: PermissionRisk,
) -> PrivilegedRestoreItem {
    PrivilegedRestoreItem {
        kind: PrivilegedKind::App,
        source_app_id: src.into(),
        display_name: name.into(),
        admin_consent: true,
        app_roles: vec![PrivilegedPermission {
            resource_app_id: "00000003-0000-0000-c000-000000000000".into(),
            resource_display_name: Some("Microsoft Graph".into()),
            permission_id: "role-id-1".into(),
            value: value.map(Into::into),
            risk,
            restored_api: false,
        }],
        // Consent to any application permission needs approval.
        requires_approval: true,
        ..Default::default()
    }
}

/// What the file would grant renders in the plan, before Confirm: each
/// consented permission with its risk, and each federated credential's issuer
/// and subject. The restore still runs without approvals (the clearer UX: a
/// DR restore is never blocked on ticking boxes), but only the apps ticked
/// are sent as approved — the backend withholds the rest's standing access.
#[wasm_bindgen_test]
async fn privileged_grants_render_before_confirm_and_only_ticked_apps_are_approved() {
    ts::reset();
    ts::mock_ok("restore_tenant", &RestoreReport::default());
    let fic_only = PrivilegedRestoreItem {
        source_app_id: "src-c".into(),
        display_name: "Deployer".into(),
        federated_credentials: vec![PlannedFederatedCredential {
            name: "gh-main".into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
            subject: "repo:contoso/app:ref:refs/heads/main".into(),
            // Refused by validation, so it is shown but never created.
            rejected: Some("issuer must be an https URL".into()),
        }],
        app_role_assignees: vec!["Ops (Reader)".into()],
        ..Default::default()
    };
    let hr_sync = PrivilegedRestoreItem {
        group_memberships: vec!["Global Admins".into()],
        owners: vec!["alice@contoso.com".into()],
        reply_urls: vec!["https://hr.example/cb".into()],
        public_client: true,
        ..consenting("src-b", "HR Sync", None, PermissionRisk::Unknown)
    };
    let _m = load_plan(RestorePlan {
        privileged: vec![
            consenting(
                "src-a",
                "Payroll API",
                Some("Application.ReadWrite.All"),
                PermissionRisk::High,
            ),
            hr_sync,
            fic_only,
        ],
        ..plan()
    })
    .await;

    // Shown before Confirm, by value — and by id when unresolvable.
    assert!(
        ts::body_contains("Access this restore grants"),
        "{}",
        ts::body_text()
    );
    assert!(ts::body_contains("Application.ReadWrite.All"));
    // What the restore would do, not what the original app had: the file's
    // consent flag covers the whole app, and an older build's can be wrong.
    assert!(ts::body_contains(
        "Application permissions to grant tenant-wide:"
    ));
    assert!(ts::body_contains(
        "The original app may not have had admin consent for every permission listed."
    ));
    // The badge ranks by value: Application.ReadWrite.All is tier-0.
    assert!(ts::body_contains("Tier-0"));
    assert!(
        ts::body_contains("role-id-1"),
        "an unresolved permission shows its id"
    );
    assert!(ts::body_contains("Unknown"));
    // Where consented tokens would be delivered is shown with the item.
    assert!(ts::body_contains("Reply URL: https://hr.example/cb"));
    assert!(ts::body_contains("Public client"));
    assert!(ts::body_contains(
        "issuer https://token.actions.githubusercontent.com"
    ));
    assert!(ts::body_contains(
        "subject repo:contoso/app:ref:refs/heads/main"
    ));
    // Owners and group memberships (withheld unless approved) and role
    // assignees (shown only) are named too.
    assert!(ts::body_contains("Joins group: Global Admins"));
    assert!(ts::body_contains("Owners: alice@contoso.com"));
    assert!(ts::body_contains(
        "Assigned to the app's roles: Ops (Reader)"
    ));
    // One approval box per item that needs it; none for the item whose only
    // credential validation refuses.
    assert_eq!(ts::query_all(".dr-view__approve input").len(), 2);
    assert!(
        ts::has_button_labelled("Restore into this tenant…"),
        "approvals gate the grants, not the restore"
    );

    // Approve Payroll API only.
    ts::click(".dr-view__privileged-item .dr-view__approve input");
    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    assert!(
        ts::body_contains("1 item needing approval is not approved"),
        "the confirm dialog names what will be skipped: {}",
        ts::body_text()
    );
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::call_count("restore_tenant") == 1).await;

    let call = ts::last_call("restore_tenant").expect("restore_tenant called");
    assert_eq!(
        call.args["approvals"],
        serde_json::json!([{ "kind": "app", "sourceAppId": "src-a" }])
    );
}

/// Nothing ticked: the restore sends no approvals at all.
#[wasm_bindgen_test]
async fn an_unticked_plan_restores_with_no_approvals() {
    ts::reset();
    ts::mock_ok("restore_tenant", &RestoreReport::default());
    let _m = load_plan(RestorePlan {
        privileged: vec![consenting(
            "src-a",
            "Payroll API",
            Some("Application.ReadWrite.All"),
            PermissionRisk::High,
        )],
        ..plan()
    })
    .await;
    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::call_count("restore_tenant") == 1).await;
    let call = ts::last_call("restore_tenant").expect("restore_tenant called");
    assert_eq!(call.args["approvals"], serde_json::json!([]));
}

/// "Approve all listed" ticks every item that needs approval in one click —
/// offered after the list, with nothing ticked until it is pressed.
#[wasm_bindgen_test]
async fn approve_all_listed_ticks_every_item_needing_approval() {
    ts::reset();
    ts::mock_ok("restore_tenant", &RestoreReport::default());
    let mi = PrivilegedRestoreItem {
        kind: PrivilegedKind::ManagedIdentity,
        ..consenting("src-a", "mi-one", Some("Mail.Send"), PermissionRisk::High)
    };
    let _m = load_plan(RestorePlan {
        privileged: vec![
            consenting(
                "src-a",
                "Payroll API",
                Some("Application.ReadWrite.All"),
                PermissionRisk::High,
            ),
            mi,
        ],
        ..plan()
    })
    .await;

    // Default unticked.
    assert!(
        ts::query_all(".dr-view__approve input").iter().all(|el| !el
            .clone()
            .unchecked_into::<web_sys::HtmlInputElement>()
            .checked()),
        "nothing starts approved"
    );
    // The bulk control comes after the list it approves.
    let list = ts::query(".dr-view__privileged .dr-view__report-list").expect("privileged list");
    let all = ts::button_labelled("Approve all listed").expect("Approve all listed");
    assert_ne!(
        list.compare_document_position(&all) & web_sys::Node::DOCUMENT_POSITION_FOLLOWING,
        0,
        "Approve all listed must follow the list"
    );

    ts::click_button_labelled("Approve all listed");
    ts::wait_for(|| {
        ts::query_all(".dr-view__approve input").iter().all(|el| {
            el.clone()
                .unchecked_into::<web_sys::HtmlInputElement>()
                .checked()
        })
    })
    .await;

    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::call_count("restore_tenant") == 1).await;
    let call = ts::last_call("restore_tenant").expect("restore_tenant called");
    // Kind-keyed: the app and the identity sharing "src-a" are two approvals.
    assert_eq!(
        call.args["approvals"],
        serde_json::json!([
            { "kind": "app", "sourceAppId": "src-a" },
            { "kind": "managedIdentity", "sourceAppId": "src-a" }
        ])
    );
}

/// Cancel reads as taken: "Cancelling…" and disabled until the run ends. The
/// backup stops only at its next chunk boundary, and a Cancel that looked
/// unclicked invited a second click, or a wait for nothing. The next run gets
/// a fresh Cancel.
#[wasm_bindgen_test]
async fn backup_cancel_reads_as_cancelling_until_the_run_ends() {
    ts::reset();
    ts::mock_pending("backup_tenant");
    ts::mock_ok("cancel_backup", &());
    let _m = ts::mount_view(|| view! { <DisasterRecoveryView /> });
    ts::tick().await;

    ts::click_button_labelled("Back up this tenant");
    ts::wait_for(|| ts::has_button_labelled("Cancel")).await;
    ts::click_button_labelled("Cancel");
    ts::wait_for(|| ts::has_button_labelled("Cancelling…")).await;
    assert!(
        !ts::button_labelled_enabled("Cancelling…"),
        "a second click is not offered"
    );
    assert_eq!(ts::call_count("cancel_backup"), 1);

    // The run ends; the next one starts with Cancel, not "Cancelling…".
    assert_eq!(ts::resolve_pending("backup_tenant", &backup()), 1);
    ts::wait_for(|| ts::query(".dr-view__result").is_some()).await;
    ts::click_button_labelled("Back up this tenant");
    ts::wait_for(|| ts::has_button_labelled("Cancel")).await;
    assert!(ts::button_labelled_enabled("Cancel"));
}

/// The restore's Cancel behaves the same way.
#[wasm_bindgen_test]
async fn restore_cancel_reads_as_cancelling() {
    ts::reset();
    ts::mock_pending("restore_tenant");
    ts::mock_ok("cancel_restore", &());
    let _m = load_plan(plan()).await;
    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::call_count("restore_tenant") == 1).await;

    ts::wait_for(|| ts::has_button_labelled("Cancel")).await;
    ts::click_button_labelled("Cancel");
    ts::wait_for(|| ts::has_button_labelled("Cancelling…")).await;
    assert!(!ts::button_labelled_enabled("Cancelling…"));
    assert_eq!(ts::call_count("cancel_restore"), 1);
}

/// Runs a restore inside the shell, answering `report`, and waits for it.
async fn restore_in_shell(report: RestoreReport) -> ts::Mounted {
    ts::mock_ok("load_backup_from_file", &Some(backup()));
    ts::mock_ok("plan_restore", &plan());
    ts::mock_ok("restore_tenant", &report);
    ts::mock_ok("sign_out", &());
    let m = ts::mount_view(|| view! { <AppShell><DisasterRecoveryView /></AppShell> });
    ts::wait_for(|| ts::has_button_labelled("Load backup file…")).await;
    ts::click_button_labelled("Load backup file…");
    ts::wait_for(|| ts::has_button_labelled("Restore into this tenant…")).await;
    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::query(".dr-view__result").is_some()).await;
    m
}

/// Opens the account menu and presses Sign Out.
async fn press_sign_out() {
    ts::wait_for(|| ts::query(".shell__tenant-chip").is_some()).await;
    ts::click(".shell__tenant-chip");
    ts::wait_for(|| ts::query(".shell__account-item--signout").is_some()).await;
    ts::click(".shell__account-item--signout");
}

/// Sign-out discards the DR view's report — and an unsaved one's one-time
/// secret values cannot be shown again — so Sign Out asks first: Stay keeps
/// the report and the session, Sign out anyway goes ahead.
#[wasm_bindgen_test]
async fn signing_out_over_an_unsaved_secret_report_asks_first() {
    ts::reset();
    let _m = restore_in_shell(report_with_a_secret()).await;
    ts::wait_for(|| ts::body_contains("s3cr3t-value")).await;

    press_sign_out().await;
    ts::wait_for(|| ts::body_contains("Signing out discards them")).await;
    assert_eq!(
        ts::call_count("sign_out"),
        0,
        "nothing is signed out before the answer"
    );
    ts::click_button_labelled("Stay signed in");
    ts::wait_for(|| !ts::has_button_labelled("Stay signed in")).await;
    assert!(ts::body_contains("s3cr3t-value"), "the report is kept");
    assert_eq!(ts::call_count("sign_out"), 0);

    press_sign_out().await;
    ts::wait_for(|| ts::has_button_labelled("Sign out anyway")).await;
    ts::click_button_labelled("Sign out anyway");
    ts::wait_for(|| ts::call_count("sign_out") == 1).await;
}

/// With nothing to lose — no secrets in the report — Sign Out does not ask.
#[wasm_bindgen_test]
async fn signing_out_over_a_report_without_secrets_does_not_ask() {
    ts::reset();
    let _m = restore_in_shell(RestoreReport::default()).await;
    press_sign_out().await;
    ts::wait_for(|| ts::call_count("sign_out") == 1).await;
    assert!(!ts::body_contains("Signing out discards them"));
}

/// A restore whose card is gone when it lands (signed out and back in to the
/// same tenant while it ran) cannot keep its report: the toast says so, and
/// that the secrets need reissuing — never "Save the report", which would
/// point at a report that is not there.
#[wasm_bindgen_test]
async fn a_report_landing_after_its_card_is_gone_says_it_was_not_kept() {
    ts::reset();
    ts::mock_ok("load_backup_from_file", &Some(backup()));
    ts::mock_ok("plan_restore", &plan());
    ts::mock_pending("restore_tenant");
    let shown = RwSignal::new(true);
    let m = ts::mount_view(move || {
        view! {
            <ToastHost />
            <Show when=move || shown.get()>
                <DisasterRecoveryView />
            </Show>
        }
    });
    ts::tick().await;
    ts::click_button_labelled("Load backup file…");
    ts::wait_for(|| ts::has_button_labelled("Restore into this tenant…")).await;
    ts::click_button_labelled("Restore into this tenant…");
    ts::wait_for(|| ts::has_button_labelled("Restore")).await;
    ts::set_input_value(".confirm-dialog__keyword input", "RESTORE");
    ts::tick().await;
    ts::click_button_labelled("Restore");
    ts::wait_for(|| ts::call_count("restore_tenant") == 1).await;
    // While it runs, signing out would lose its report.
    let flag = m.session.tenant_ui.dr_unsaved_secrets;
    ts::wait_for(|| flag.get_untracked()).await;

    shown.set(false);
    ts::wait_for(|| ts::query(".dr-view").is_none()).await;
    assert!(!flag.get_untracked(), "the card's unmount clears the flag");
    assert_eq!(
        ts::resolve_pending("restore_tenant", &report_with_a_secret()),
        1
    );
    ts::wait_for(|| ts::body_contains("could not be kept")).await;
    assert!(
        ts::body_contains("Issue new secrets"),
        "{}",
        ts::body_text()
    );
    assert!(!ts::body_contains("Save the report"));
}
