//! Unit tests for the audit command layer (`super`).

use super::*;
use jiff::SignedDuration;

use super::export::cached_run_coverage;
use super::prefetch::{
    GraphUsage, UsagePrefetch, ca_pre_acquire_outcome, conditional_access_outcome,
    directory_roles_refused, graph_usage_from_tables, held_directory_roles,
    prefetch_admin_consent_grants, prefetch_directory_roles, prefetch_office365_role_grants,
    prefetch_sp_credentials, prefetch_sp_index, refresh_outdated_sp_index,
    risky_pre_acquire_outcome, risky_service_principals_outcome, sign_in_activity_outcome,
    sign_in_pre_acquire_outcome,
};
use super::run::await_usage;
use super::score::{
    ExpiryNames, SpAdmission, apply_grant_expiries_with, apply_graph_usage, apply_network_locks,
    combine_granted_roles, derive_orgwide_mail_scopes, ews_full_access_holders,
    merge_granted_roles, score_one, score_sp_only, sp_audit_candidates,
};

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use azapptoolkit_core::audit::{
    AppPermissions, AuditItem, AuditPrincipalKind, CredentialStatus, HeldDirectoryRole,
    ResourcePermission, RiskLevel, issue,
};
use azapptoolkit_core::cache::{Cache, CacheKind};
use azapptoolkit_core::models::{Application, RequiredResourceAccess, ServicePrincipal};
use azapptoolkit_core::scoping::{
    EWS_FULL_ACCESS_AS_APP, MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID,
    OFFICE365_SHAREPOINT_ONLINE_APP_ID,
};
use azapptoolkit_core::token::{BearerProvider, StaticTokenProvider, TokenError};
use azapptoolkit_graph::GraphClient;

use crate::dto::audit::{
    AuditCoverageGap, AuditExportCoverage, DIRECTORY_ROLES_UNREAD, MAILBOX_SCOPING_UNRESOLVED,
    risky_principals_unmatched,
};
use crate::state::AppState;

#[test]
fn a_dead_session_stops_the_audit_but_one_bad_app_does_not() {
    // Regression: every non-cancelled failure used to collapse to a warning,
    // so a session that died mid-run produced a report silently missing apps
    // — and then cached it under CacheKind::Audit as authoritative.
    let cases = [
        ("cancelled", AuditFailure::Cancelled),
        ("refresh_missing", AuditFailure::SessionDead),
        ("not_signed_in", AuditFailure::SessionDead),
        ("forbidden", AuditFailure::Transient),
        ("throttled", AuditFailure::Transient),
        ("graph", AuditFailure::Transient),
    ];
    for (code, expected) in cases {
        let err = UiError::new(code, "boom", false);
        assert_eq!(
            classify_audit_failure(&err),
            expected,
            "{code} should classify as {expected:?}"
        );
    }
}

#[test]
fn session_dead_classification_tracks_the_shared_definition() {
    // `UiError::is_reauth_fatal` is the single definition (azapptoolkit-dto,
    // shared by both tiers). Adding a code there must extend the audit's stop
    // condition automatically — this asserts the coupling rather than a list.
    for code in ["refresh_missing", "not_signed_in", "forbidden", "cancelled"] {
        let err = UiError::new(code, "boom", false);
        let expected_stop = err.is_reauth_fatal();
        let stops = classify_audit_failure(&err) == AuditFailure::SessionDead;
        assert_eq!(stops, expected_stop, "{code} diverged from is_reauth_fatal");
    }
}

/// The cache guard, exhaustively. AGENTS.md states that a
/// cancelled/truncated/degraded run is never cached; until this the rule
/// lived only in an `if` inside a `State`-taking command, so nothing could
/// fail when it changed.
///
/// Every combination on purpose: the failure mode is one condition being
/// dropped from the conjunction, which any single-case test would miss.
#[test]
fn only_a_complete_undegraded_run_is_cacheable() {
    let gap = vec![AuditCoverageGap::PermissionResolution];
    for &cancelled in &[false, true] {
        for &truncated in &[false, true] {
            for degraded in [Vec::new(), gap.clone()] {
                let clean = !cancelled && !truncated && degraded.is_empty();
                assert_eq!(
                    run_is_cacheable(cancelled, truncated, &degraded),
                    clean,
                    "cancelled={cancelled} truncated={truncated} degraded={} \
                         — a partial or degraded run cached here reads as a clean \
                         full scan on the next open",
                    degraded.len()
                );
            }
        }
    }
}

/// A run that scored everything and resolved everything is the ONE case
/// that caches — stated separately so the intent survives if the loop above
/// is ever rewritten.
#[test]
fn a_clean_full_run_is_cached() {
    assert!(run_is_cacheable(false, false, &[]));
}

/// The audit key must carry the `{tenant_id}|` prefix every other kind
/// uses, because sign-out invalidates by prefix. The original `run:{tenant}`
/// shape was invisible to that sweep — one tenant's audit survived into the
/// next session, which is the cross-tenant leak AGENTS.md calls the #1
/// footgun. Nothing pinned the shape.
#[test]
fn the_audit_cache_key_is_tenant_prefixed_so_sign_out_reaches_it() {
    let key = audit_cache_key("contoso-tenant-id");
    assert!(
        key.starts_with("contoso-tenant-id|"),
        "key {key:?} does not start with the tenant prefix sign-out sweeps"
    );
    // And distinct tenants never collide.
    assert_ne!(audit_cache_key("tenant-a"), audit_cache_key("tenant-b"));
}

fn sample(name: &str) -> AuditItem {
    AuditItem {
        application_name: name.to_string(),
        app_id: "00000000-0000-0000-0000-000000000001".to_string(),
        object_id: "obj-1".to_string(),
        created_date: None,
        publisher: None,
        sign_in_audience: Some("AzureADMyOrg".to_string()),
        risk_score: 7,
        risk_level: RiskLevel::Medium,
        issues: vec!["one".to_string(), "two".to_string()],
        recommendations: vec![],
        remediations: vec![],
        credential_status: CredentialStatus::Active,
        permission_count: 2,
        service_principal_enabled: Some(true),
        days_since_created: Some(30),
        certificates: vec![],
        secrets: vec![],
        last_sign_in: None,
        unused: false,
        sign_in_report_available: false,
        principal_kind: AuditPrincipalKind::Application,
        app_owner_organization_id: None,
        sp_risk_state: None,
        sp_risk_level: None,
        unscopable_grants: Vec::new(),
        expired_grants: Vec::new(),
    }
}

/// The run entry is stored typed, so every reader must use `get_typed` —
/// an untyped `get` on it misses, which would read as "no audit run" on
/// Home and fail the by-reference export. And the Home summary carries the
/// stamp the run wrote, never the read time.
#[test]
fn the_cached_run_is_stored_typed_and_summarized_from_its_own_stamp() {
    let cache = Cache::new();
    let key = audit_cache_key("t1");
    cache.put_typed(
        CacheKind::Audit,
        key.clone(),
        Arc::new(CachedAuditRun::new(
            "t1".into(),
            "2026-01-01T00:00:00Z".into(),
            vec![sample("A"), sample("B")],
            false,
            true,
            true,
            Some(90),
            3,
        )),
    );
    let run = cache
        .get_typed::<CachedAuditRun>(CacheKind::Audit, &key)
        .expect("typed read hits");
    assert_eq!(run.items().len(), 2);
    assert_eq!(run.result.total_apps, 2);
    assert!(!run.result.sign_in_consent_required);
    // The wrong door: `CachedAuditRun` is no longer `Deserialize`, so probe
    // with the item vector the untyped path would have to decode.
    assert!(
        cache
            .get::<Vec<AuditItem>>(CacheKind::Audit, &key)
            .is_none(),
        "an untyped read of the typed run entry must miss"
    );
    let summary = run.summary();
    assert_eq!(
        summary.completed_at.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(summary.posture.medium, 2);
    // The policy state survives the round trip into the Home summary.
    assert_eq!(summary.credential_policy_max_days, Some(90));
    assert!(summary.credential_policy_available);
    // A run with flagged principals it couldn't match is cached, so every read
    // of the entry has to repeat them: the workbench, Home and the export.
    assert_eq!(run.result.unmatched_risky_principals, 3);
    assert_eq!(summary.unmatched_risky_principals, 3);
    assert_eq!(cached_run_coverage(&run).unmatched_risky_principals, 3);
    // So does "the run never looked for admin roles": Home must not call the
    // tenant healthy on it.
    assert!(run.result.directory_roles_unavailable);
    assert!(summary.directory_roles_unavailable);
    assert!(!run.result.mailbox_scoping_resolved);
}

fn sp(id: &str, app_id: &str, sp_type: Option<&str>) -> ServicePrincipal {
    ServicePrincipal {
        id: id.to_string(),
        app_id: app_id.to_string(),
        service_principal_type: sp_type.map(str::to_string),
        ..ServicePrincipal::default()
    }
}

#[test]
fn orgwide_mail_scopes_include_the_ews_scope_from_the_legacy_resource() {
    // The EWS `full_access_as_app` grant lives on Office 365 Exchange Online,
    // not Microsoft Graph, so the Graph matrix can't see it. Without it a
    // principal with a scoped RBAC role but a surviving org-wide EWS grant
    // scored as scoped — an under-report, since it still reaches every mailbox.
    let graph_roles: HashMap<String, Vec<String>> = [
        (
            "sp-mixed".to_string(),
            vec!["Mail.Read".to_string(), "User.Read.All".to_string()],
        ),
        // Holds no mail role at all: the EWS grant must still register, so this
        // has to insert rather than only extend.
        ("sp-ews-only".to_string(), vec!["User.Read.All".to_string()]),
    ]
    .into();
    let ews: HashSet<String> = ["sp-mixed".to_string(), "sp-ews-only".to_string()].into();

    let out = derive_orgwide_mail_scopes(&graph_roles, &ews);

    assert_eq!(
        out.get("sp-mixed"),
        Some(
            &["Mail.Read".to_string(), EWS_FULL_ACCESS_AS_APP.to_string()]
                .into_iter()
                .collect::<HashSet<_>>()
        ),
        "the Graph mail role and the EWS scope must both be reconciled against"
    );
    assert_eq!(
        out.get("sp-ews-only"),
        Some(&[EWS_FULL_ACCESS_AS_APP.to_string()].into_iter().collect())
    );
}

#[test]
fn orgwide_mail_scopes_drop_principals_with_no_mailbox_grant() {
    // Non-mail roles alone leave nothing to reconcile — the entry is dropped so
    // the map stays the mail-relevant subset it claims to be.
    let graph_roles: HashMap<String, Vec<String>> =
        [("sp-1".to_string(), vec!["Directory.Read.All".to_string()])].into();
    assert!(derive_orgwide_mail_scopes(&graph_roles, &HashSet::new()).is_empty());
}

/// The combined granted-role map from bare Graph values (+ Office 365 grants).
fn granted(graph: &[(&str, &[&str])]) -> HashMap<String, Vec<ResourcePermission>> {
    let graph: HashMap<String, Vec<String>> = graph
        .iter()
        .map(|(sp, vs)| (sp.to_string(), vs.iter().map(|v| v.to_string()).collect()))
        .collect();
    combine_granted_roles(&graph, &HashMap::new())
}

// The SP-only candidate filter: no local application AND a reason to score
// (here, ≥1 application grant on any resource the run reads). Managed
// identities and disabled SPs are candidates; paired and grantless-unflagged
// SPs are not.
#[test]
fn sp_audit_candidates_filters_paired_and_grantless() {
    let local_app_ids: HashSet<String> = ["paired-app".to_string()].into();
    let roles = granted(&[
        ("sp-foreign", &["Mail.Read"]),
        ("sp-paired", &["Mail.Read"]),
        ("sp-mi", &["User.Read.All"]),
        ("sp-empty", &[]),
    ]);
    let index = vec![
        sp("sp-foreign", "foreign-app", Some("Application")),
        sp("sp-paired", "paired-app", Some("Application")),
        sp("sp-mi", "mi-app", Some("ManagedIdentity")),
        sp("sp-grantless", "gallery-app", Some("Application")),
        sp("sp-empty", "empty-app", Some("Application")),
    ];
    let got: Vec<String> = sp_audit_candidates(
        &index,
        &local_app_ids,
        &SpAdmission {
            granted_roles: Arc::new(roles),
            ..Default::default()
        },
        jiff::Timestamp::now(),
    )
    .into_iter()
    .map(|s| s.id)
    .collect();
    // Paired (has a local app), grantless (not in the matrix), and
    // empty-role-list SPs are all excluded; the foreign SP and the MI stay.
    assert_eq!(got, vec!["sp-foreign".to_string(), "sp-mi".to_string()]);
}

#[test]
fn sp_holding_only_office365_roles_is_a_candidate_and_is_scored() {
    // `full_access_as_app` and `Exchange.ManageAsApp` live on Office 365
    // Exchange Online, `Sites.FullControl.All` here on Office 365 SharePoint
    // Online — no Graph role at all, so the Graph-only filter dropped these
    // principals entirely despite tenant-wide mailbox / site reach.
    let office: HashMap<String, Vec<ResourcePermission>> = [
        (
            "sp-ews".to_string(),
            vec![ResourcePermission::exchange_online(EWS_FULL_ACCESS_AS_APP)],
        ),
        (
            "sp-exo-admin".to_string(),
            vec![ResourcePermission::exchange_online("Exchange.ManageAsApp")],
        ),
        (
            "sp-spo".to_string(),
            vec![ResourcePermission::on(
                OFFICE365_SHAREPOINT_ONLINE_APP_ID,
                "Sites.FullControl.All",
            )],
        ),
    ]
    .into();
    let roles = Arc::new(combine_granted_roles(&HashMap::new(), &office));
    let index = vec![
        sp("sp-ews", "ews-app", Some("Application")),
        sp("sp-exo-admin", "exo-app", Some("ManagedIdentity")),
        sp("sp-spo", "spo-app", Some("Application")),
    ];
    let candidates = sp_audit_candidates(
        &index,
        &HashSet::new(),
        &SpAdmission {
            granted_roles: roles.clone(),
            ..Default::default()
        },
        jiff::Timestamp::now(),
    );
    assert_eq!(
        candidates.len(),
        3,
        "every Office 365 holder is a candidate"
    );

    let ctx = ScoreCtx {
        granted_roles_by_sp: roles,
        ..server_less_ctx()
    };
    let now = Timestamp::now();
    let by_id = |id: &str| {
        let sp = candidates.iter().find(|s| s.id == id).unwrap();
        score_sp_only(sp, &ctx, &HashMap::new(), now)
    };
    let high_risk = |item: &AuditItem| {
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::HIGH_RISK_APP_PERMS))
    };
    let ews = by_id("sp-ews");
    assert!(high_risk(&ews) && ews.risk_score > 0, "{:?}", ews.issues);
    let exo_admin = by_id("sp-exo-admin");
    assert!(
        high_risk(&exo_admin) && exo_admin.risk_score > 0,
        "Exchange.ManageAsApp alone scores high: {:?}",
        exo_admin.issues
    );
    let spo = by_id("sp-spo");
    assert!(
        spo.issues
            .iter()
            .any(|i| i.starts_with(issue::UNCONFINABLE_SHAREPOINT)),
        "{:?}",
        spo.issues
    );
    assert!(high_risk(&spo) && spo.risk_score > 0, "{:?}", spo.issues);
}

#[test]
fn ews_holders_are_read_off_the_resource_carrying_map() {
    let office: HashMap<String, Vec<ResourcePermission>> = [
        (
            "sp-ews".to_string(),
            vec![
                ResourcePermission::exchange_online("Exchange.ManageAsApp"),
                ResourcePermission::exchange_online(EWS_FULL_ACCESS_AS_APP),
            ],
        ),
        (
            "sp-other".to_string(),
            vec![ResourcePermission::exchange_online("Mail.Read")],
        ),
        // Same value on another resource is not the EWS scope.
        (
            "sp-lookalike".to_string(),
            vec![ResourcePermission::graph(EWS_FULL_ACCESS_AS_APP)],
        ),
    ]
    .into();
    assert_eq!(
        ews_full_access_holders(&office),
        HashSet::from(["sp-ews".to_string()])
    );
}

/// One risky-service-principal row in the shape Microsoft documents: `id` and
/// `appId`, no `servicePrincipalId`.
fn risky_row(id: &str, app_id: &str, state: &str, level: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "isEnabled": true,
        "isProcessing": false,
        "riskLastUpdatedDateTime": "2021-08-14T13:06:51.0451374Z",
        "riskLevel": level,
        "riskState": state,
        "riskDetail": "none",
        "displayName": "Contoso App",
        "appId": app_id,
        "servicePrincipalType": "Application"
    })
}

/// The flagged principals of a report holding `rows`.
fn flagged(rows: Vec<serde_json::Value>) -> Arc<RiskyPrincipals> {
    Arc::new(RiskyPrincipals::new(
        serde_json::from_value(serde_json::Value::Array(rows)).unwrap(),
    ))
}

#[test]
fn a_risky_grantless_sp_is_a_candidate_without_any_grant() {
    // Identity Protection flags a managed identity that holds no enumerable
    // grant (or holds it on a resource no matrix reads). "No grants ⇒ skip"
    // is the wrong inference exactly when a live security vendor says the
    // principal is compromised, so the risky set admits on its own.
    let index = vec![
        sp("sp-clean-gallery", "gallery-app", Some("Application")),
        sp("sp-risky-mi", "mi-app", Some("ManagedIdentity")),
    ];
    let risky = flagged(vec![risky_row(
        "sp-risky-mi",
        "mi-app",
        "confirmedCompromised",
        "high",
    )]);
    let got: Vec<String> = sp_audit_candidates(
        &index,
        &HashSet::new(),
        &SpAdmission {
            risky,
            ..Default::default()
        },
        jiff::Timestamp::now(),
    )
    .into_iter()
    .map(|s| s.id)
    .collect();
    assert_eq!(got, vec!["sp-risky-mi".to_string()]);
}

/// A foreign app whose only reach is delegated consent for every user holds no
/// app role, so the grant matrices never admitted it: `Mail.ReadWrite` across
/// the tenant was not in the audit at all. It is admitted on a high-risk scope
/// alone, and its row names that scope, so the operator sees why it is listed.
#[test]
fn tenant_wide_high_risk_delegated_consent_admits_an_sp_and_the_row_names_it() {
    let index = vec![
        sp("sp-mail", "mail-app", Some("Application")),
        // The scope every consented app holds, and the least-privilege
        // Selected model: noise, not a reason to list the app.
        sp("sp-basic", "basic-app", Some("Application")),
        sp("sp-selected", "selected-app", Some("Application")),
        sp("sp-no-consent", "gallery-app", Some("Application")),
        // Scored by the app-registration phase, never twice.
        sp("sp-paired", "paired-app", Some("Application")),
    ];
    let scopes = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
    let delegated = Arc::new(HashMap::from([
        (
            "sp-mail".to_string(),
            scopes(&["openid", "User.Read", "Mail.ReadWrite"]),
        ),
        (
            "sp-basic".to_string(),
            scopes(&["openid", "profile", "User.Read"]),
        ),
        (
            "sp-selected".to_string(),
            scopes(&["User.Read", "Sites.Selected"]),
        ),
        ("sp-paired".to_string(), scopes(&["Mail.ReadWrite"])),
    ]));
    let now = jiff::Timestamp::now();
    let candidates = sp_audit_candidates(
        &index,
        &HashSet::from(["paired-app".to_string()]),
        &SpAdmission {
            delegated_scopes: delegated.clone(),
            ..Default::default()
        },
        now,
    );
    let ids: Vec<&str> = candidates.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["sp-mail"]);

    let mut ctx = server_less_ctx();
    ctx.admin_consent_clients = Arc::new(delegated.keys().cloned().collect());
    let item = score_sp_only(&candidates[0], &ctx, &delegated, now);
    assert!(
        item.issues
            .iter()
            .any(|i| i == &format!("{} Mail.ReadWrite", issue::HIGH_RISK_DELEGATED_PERMS)),
        "the row must name the scope that admitted it: {:?}",
        item.issues
    );
    assert_eq!(item.principal_kind, AuditPrincipalKind::ServicePrincipal);
}

/// Admission and Rule 13 read one classifier, so no scope can admit a row that
/// then says nothing. A sample from each half of `is_risky_delegated_scope`:
/// the ported list, a broad prefix, a write-only prefix and an exact match.
#[test]
fn every_admitting_delegated_scope_is_named_on_its_row() {
    let ctx = server_less_ctx();
    let now = jiff::Timestamp::now();
    let index = vec![sp("sp-1", "app-1", Some("Application"))];
    for scope in [
        "Directory.AccessAsUser.All",
        "user_impersonation",
        "Files.ReadWrite.All",
        "Sites.FullControl.All",
        "Policy.ReadWrite.ConditionalAccess",
        "Calendars.ReadWrite",
        "User.ReadWrite.All",
    ] {
        let delegated = Arc::new(HashMap::from([(
            "sp-1".to_string(),
            vec![scope.to_string()],
        )]));
        let candidates = sp_audit_candidates(
            &index,
            &HashSet::new(),
            &SpAdmission {
                delegated_scopes: delegated.clone(),
                ..Default::default()
            },
            now,
        );
        assert_eq!(candidates.len(), 1, "{scope} admits the principal");
        let item = score_sp_only(&candidates[0], &ctx, &delegated, now);
        assert!(
            item.issues
                .iter()
                .any(|i| i == &format!("{} {scope}", issue::HIGH_RISK_DELEGATED_PERMS)),
            "{scope}: {:?}",
            item.issues
        );
    }
}

#[test]
fn merge_granted_roles_adds_only_undeclared_grants_with_their_resource() {
    let mut perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::on(
            // Upper-cased on purpose: casing is not identity.
            MICROSOFT_GRAPH_APP_ID.to_ascii_uppercase(),
            "User.Read.All",
        )],
        ..Default::default()
    };
    let granted = vec![
        ResourcePermission::graph("User.Read.All"), // declared
        ResourcePermission::graph("RoleManagement.ReadWrite.Directory"),
        // Same value, different resource: a separate grant.
        ResourcePermission::exchange_online("Mail.Read"),
        ResourcePermission::graph("Mail.Read"),
        ResourcePermission::graph("Mail.Read"), // repeated grant row
    ];
    merge_granted_roles(&mut perms, &granted, &HashSet::new());
    assert_eq!(
        perms.undeclared_grants,
        vec![
            ResourcePermission::graph("RoleManagement.ReadWrite.Directory"),
            ResourcePermission::exchange_online("Mail.Read"),
            ResourcePermission::graph("Mail.Read"),
        ]
    );
    assert_eq!(
        perms.app_role_grants.len(),
        4,
        "{:?}",
        perms.app_role_grants
    );
    assert!(
        perms
            .app_role_grants
            .iter()
            .any(|g| g.resource_app_id.as_deref() == Some(OFFICE365_EXCHANGE_ONLINE_APP_ID)),
        "the resource rides along"
    );
}

/// A declared resource whose permission index failed to resolve had its
/// declarations dropped, so "not in the manifest" is unknowable for grants on
/// it: they still score, but Rule 23 must not tell the operator to revoke what
/// may well be a declared permission.
#[test]
fn merge_granted_roles_never_calls_an_unresolved_resource_undeclared() {
    let mut perms = AppPermissions::default();
    let unresolved = HashSet::from([MICROSOFT_GRAPH_APP_ID.to_string()]);
    let granted = vec![
        ResourcePermission::graph("Mail.Read"),
        ResourcePermission::exchange_online(EWS_FULL_ACCESS_AS_APP),
    ];
    merge_granted_roles(&mut perms, &granted, &unresolved);
    assert_eq!(perms.app_role_grants, granted, "both still score");
    assert_eq!(
        perms.undeclared_grants,
        vec![ResourcePermission::exchange_online(EWS_FULL_ACCESS_AS_APP)],
        "only the resolved resource's grant is provably undeclared"
    );
}

/// A run that covered everything — the shape every export took before the
/// coverage travelled with the items.
fn complete(total: usize) -> AuditExportCoverage {
    AuditExportCoverage {
        total_apps: total,
        cancelled: false,
        truncated: false,
        degraded: Vec::new(),
        sign_in_report_available: true,
        completed_at: Some("2026-09-02T09:00:00+00:00".to_string()),
        mailbox_scoping_resolved: true,
        unmatched_risky_principals: 0,
        directory_roles_unavailable: false,
    }
}

/// The one run that ships its items to the exporter instead of being served
/// from the cache — and so the one whose caveat can only travel this way.
fn cancelled(total: usize) -> AuditExportCoverage {
    AuditExportCoverage {
        cancelled: true,
        ..complete(total)
    }
}

/// Lines of a CSV export that are not part of the `#` coverage preamble.
fn csv_data_lines(csv: &str) -> Vec<&str> {
    csv.lines().filter(|l| !l.starts_with('#')).collect()
}

#[test]
fn export_audit_csv_appends_new_columns_last() {
    let mut item = sample("SP App");
    item.principal_kind = AuditPrincipalKind::ServicePrincipal;
    item.app_owner_organization_id = Some("tenant-x".to_string());
    let csv = export_audit_csv(vec![item], &complete(1));
    let lines = csv_data_lines(&csv);
    assert!(lines[0].ends_with(",PrincipalKind,AppOwnerOrgId"));
    assert!(lines[1].ends_with(",ServicePrincipal,tenant-x"));
}

#[test]
fn export_audit_csv_has_header_and_one_row_per_item() {
    let csv = export_audit_csv(vec![sample("App A"), sample("App B")], &complete(2));
    let lines = csv_data_lines(&csv);
    assert!(lines[0].starts_with("ApplicationName,AppId,ObjectId"));
    assert_eq!(lines.len(), 3); // header + 2 rows
    assert!(lines[1].starts_with("App A,"));
    // Issues are joined with "; " and the field is quoted (contains no comma
    // here, so it stays bare) — just confirm both issues survive.
    assert!(csv.contains("one; two"));
}

#[test]
fn export_audit_csv_neutralizes_malicious_display_name() {
    // Comma in the name forces CSV quoting AND the leading '=' is defused,
    // so the cell can never be parsed as a formula by a spreadsheet.
    let csv = export_audit_csv(vec![sample("=cmd|'/c calc',A1")], &complete(1));
    assert!(csv.contains("\"'=cmd|'/c calc',A1\""));
    // No data row begins with a bare formula character.
    assert!(!csv.lines().skip(1).any(|l| l.starts_with('=')));
}

/// The caveat has to reach the file itself — the export is the artifact
/// that leaves the app, and a cancelled run is exactly the one whose items
/// are handed to the writer rather than read back from a (never-written)
/// cache entry.
#[test]
fn a_cancelled_run_says_so_in_every_format() {
    let items = vec![sample("App A")];
    let coverage = cancelled(40);

    let csv = export_audit_csv(items.clone(), &coverage);
    assert!(
        csv.starts_with("# azapptoolkit security audit — 1 of 40 principal(s) scored"),
        "csv preamble missing the coverage fraction:\n{csv}"
    );
    assert!(csv.contains("# This scan was cancelled early — 1 of 40 principals were scored."));
    // …without disturbing the columns a spreadsheet reads.
    assert!(csv_data_lines(&csv)[0].starts_with("ApplicationName,AppId,ObjectId"));

    let html = audit_to_html(&items, &coverage);
    assert!(html.contains("1 of 40 principal(s) scored"));
    assert!(html.contains("This scan was cancelled early"));

    let json = audit_to_json(&items, &coverage).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["cancelled"], serde_json::json!(true));
    assert_eq!(v["complete"], serde_json::json!(false));
    assert_eq!(v["scored"], serde_json::json!(1));
    assert_eq!(v["total_apps"], serde_json::json!(40));
}

/// A run whose tenant-wide reads partly failed scores every app it saw and
/// so reads as a clean scan everywhere the gap isn't stated — the same
/// reason the Findings pane shows its lede unconditionally.
#[test]
fn degraded_gaps_are_listed_by_description_not_by_flag() {
    let items = vec![sample("App A")];
    let coverage = AuditExportCoverage {
        degraded: vec![AuditCoverageGap::PermissionResolution],
        ..complete(1)
    };
    let expected = AuditCoverageGap::PermissionResolution.description();

    let html = audit_to_html(&items, &coverage);
    assert!(html.contains("Part of this scan could not run"));
    assert!(html.contains(&html_escape(expected)));

    let csv = export_audit_csv(items.clone(), &coverage);
    assert!(csv.contains(expected));

    let json = audit_to_json(&items, &coverage).expect("serialize");
    assert!(json.contains("permissionResolution"));
}

/// The export's unused-detection note follows the workbench: a transient
/// sign-in read failure says to re-run, never to get a consent or license that
/// may already be in place; an unavailable report names all three causes.
#[test]
fn the_unused_detection_note_matches_the_cause_in_every_export() {
    let items = vec![sample("App A")];
    let gap = AuditExportCoverage {
        sign_in_report_available: false,
        degraded: vec![AuditCoverageGap::SignInActivity],
        ..complete(1)
    };
    for text in [
        audit_to_html(&items, &gap),
        export_audit_csv(items.clone(), &gap),
    ] {
        assert!(text.contains("be read just now"), "{text}");
        assert!(!text.contains("needs AuditLog.Read.All consent"), "{text}");
    }

    let unavailable = AuditExportCoverage {
        sign_in_report_available: false,
        ..complete(1)
    };
    let csv = export_audit_csv(items, &unavailable);
    assert!(
        csv.contains("AuditLog.Read.All consent, an Entra ID P1/P2 license and a reporting role"),
        "{csv}"
    );
    assert!(!csv.contains("be read just now"));
}

/// Unresolved mailbox scoping is a caveat, not a gap: the run is complete
/// and cacheable, yet every export has to carry the sentence the org-wide
/// mailbox group shows, or an over-reported finding reads as confirmed.
#[test]
fn an_unresolved_mailbox_scoping_run_says_so_in_every_export() {
    let items = vec![sample("App A")];
    let coverage = AuditExportCoverage {
        mailbox_scoping_resolved: false,
        ..complete(1)
    };
    assert!(coverage.is_complete());

    let csv = export_audit_csv(items.clone(), &coverage);
    assert!(
        csv.contains(&format!("# {MAILBOX_SCOPING_UNRESOLVED}")),
        "csv preamble missing the caveat:\n{csv}"
    );

    let json = audit_to_json(&items, &coverage).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["mailbox_scoping_resolved"], serde_json::json!(false));
    assert!(
        v["coverage_notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == MAILBOX_SCOPING_UNRESOLVED)
    );

    let html = audit_to_html(&items, &coverage);
    assert!(html.contains(&html_escape(MAILBOX_SCOPING_UNRESOLVED)));

    // Still cacheable: it is not one of the three completeness flags.
    assert!(run_is_cacheable(false, false, &[]));

    // …and a resolved run carries none of it.
    let clean = audit_to_json(&items, &complete(1)).expect("serialize");
    assert!(!clean.contains(MAILBOX_SCOPING_UNRESOLVED));
}

/// A flagged principal the run couldn't match has no row in the file, so the
/// file has to say it exists. The run itself is complete and cacheable.
#[test]
fn an_unmatched_risky_principal_is_said_in_every_export() {
    let items = vec![sample("App A")];
    let coverage = AuditExportCoverage {
        unmatched_risky_principals: 2,
        ..complete(1)
    };
    assert!(coverage.is_complete());
    let line = risky_principals_unmatched(2).unwrap();

    let csv = export_audit_csv(items.clone(), &coverage);
    assert!(csv.contains(&format!("# {line}")), "{csv}");

    let html = audit_to_html(&items, &coverage);
    assert!(html.contains(&html_escape(&line)), "{html}");

    let json = audit_to_json(&items, &coverage).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["unmatched_risky_principals"], serde_json::json!(2));
    assert_eq!(v["coverage_notes"], serde_json::json!([line]));

    let clean = export_audit_csv(items, &complete(1));
    assert!(!clean.contains("Identity Protection"), "{clean}");
}

/// A refused role read is no gap, but no export may call that run complete:
/// a Global Administrator would read clean in it.
#[test]
fn a_run_that_could_not_read_admin_roles_says_so_in_every_export() {
    let items = vec![sample("App A")];
    let coverage = AuditExportCoverage {
        directory_roles_unavailable: true,
        ..complete(1)
    };
    let csv = export_audit_csv(items.clone(), &coverage);
    assert!(
        csv.contains(&format!("# {DIRECTORY_ROLES_UNREAD}")),
        "{csv}"
    );
    assert!(!csv.contains("# Coverage: complete"), "{csv}");
    let html = audit_to_html(&items, &coverage);
    assert!(html.contains(&html_escape(DIRECTORY_ROLES_UNREAD)));
    let json = audit_to_json(&items, &coverage).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["complete"], serde_json::json!(false));
    assert_eq!(v["directory_roles_unavailable"], serde_json::json!(true));
    // A run that read them carries none of it.
    let clean = audit_to_json(&items, &complete(1)).expect("serialize");
    assert!(!clean.contains(DIRECTORY_ROLES_UNREAD));
}

/// The positive case must stay boring: a complete run's export carries the
/// counts and the run time, and none of the caveat prose.
#[test]
fn a_complete_run_exports_without_caveats() {
    let items = vec![sample("App A"), sample("App B")];
    let csv = export_audit_csv(items.clone(), &complete(2));
    assert!(csv.contains("# Coverage: complete"));
    assert!(csv.contains("# Scan completed: 2026-09-02T09:00:00+00:00"));
    assert!(!csv.contains("cancelled"));
    assert!(!csv.contains("not an all-clear"));

    let html = audit_to_html(&items, &complete(2));
    assert!(html.contains("2 of 2 principal(s) scored"));
    assert!(!html.contains("class=\"caveat\""));
}

/// The severity summary is a count of the rows in THIS file, so an auditor
/// reading the header can't be told about principals the export omits.
#[test]
fn the_severity_summary_counts_the_exported_rows() {
    let mut critical = sample("Critical App");
    critical.risk_level = RiskLevel::Critical;
    let items = vec![critical, sample("App B")]; // sample() is Medium

    assert_eq!(
        severity_summary(&items),
        [("Critical", 1), ("High", 0), ("Medium", 1), ("Low", 0)]
    );
    let html = audit_to_html(&items, &complete(2));
    assert!(html.contains("<li><b>1</b> Critical</li>"));
    assert!(html.contains("<li><b>0</b> High</li>"));
}

#[test]
fn html_escape_covers_the_five_entities() {
    assert_eq!(
        html_escape("<a href=\"x\">&'</a>"),
        "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
    );
}

#[test]
fn audit_to_html_escapes_a_script_payload_in_the_name() {
    let html = audit_to_html(&[sample("<script>alert(1)</script>")], &complete(1));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert(1)</script>"));
}

#[test]
fn audit_to_json_round_trips() {
    let items = vec![sample("App A")];
    let json = audit_to_json(&items, &complete(1)).expect("audit items serialize");
    // The rows keep the shape they always had — a consumer reaches one
    // level deeper for them, and nothing about a row changed.
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let back: Vec<AuditItem> = serde_json::from_value(v["items"].clone()).unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].application_name, "App A");
    assert_eq!(v["complete"], serde_json::json!(true));
    assert_eq!(
        v["completed_at"],
        serde_json::json!("2026-09-02T09:00:00+00:00")
    );
}

// ── Producers of `degraded` ────────────────────────────────────────────
//
// `only_a_complete_undegraded_run_is_cacheable` pins the guard; these pin
// what FEEDS it from `score_one`. A failed SP lookup used to come back as
// a clean `Ok(AuditItem)`, invisible to the guard.

/// A `ScoreCtx` with every tenant-wide input empty and Exchange off — the
/// shape of a run whose prefetch found nothing, so only the per-app SP
/// lookup reaches the (mock) Graph.
fn score_ctx(client: Arc<GraphClient>, cache: Arc<Cache>) -> ScoreCtx {
    ScoreCtx {
        resolver: Arc::new(ResourceResolver::new(client.clone())),
        client,
        cache,
        tenant_id: "tenant-test".to_string(),
        run_sps: RunSps::default(),
        exo: None,
        admin_consent_clients: Arc::default(),
        admin_consented_scopes_by_client: None,
        orgwide_mail_by_sp: Arc::default(),
        granted_roles_by_sp: Arc::default(),
        legacy_policies: Arc::default(),
        exo_tripped: Arc::new(AtomicBool::new(false)),
        mail_scoping_unresolved: AtomicBool::new(false),
        sign_in_available: false,
        sign_in_map: Arc::default(),
        credential_usage_available: false,
        credential_activity_map: Arc::default(),
        risky_available: false,
        risky: Arc::default(),
        app_policy_available: false,
        app_policy: Arc::default(),
        ca_available: false,
        ca_policies: Arc::default(),
        directory_roles: None,
        direct_sp_credentials: Arc::default(),
    }
}

/// An app declaring no permissions, so the resolver makes no Graph call.
fn bare_app() -> Application {
    Application {
        app_id: "app-1".into(),
        display_name: "Demo".into(),
        ..Default::default()
    }
}

async fn mock_sp_lookup(server: &wiremock::MockServer, response: wiremock::ResponseTemplate) {
    use wiremock::matchers::{method, path, query_param};
    wiremock::Mock::given(method("GET"))
        .and(path("/servicePrincipals"))
        .and(query_param("$filter", "appId eq 'app-1'"))
        .respond_with(response)
        .mount(server)
        .await;
}

/// A [`ScoreCtx`] over a client that can reach nothing, for the SP-only phase:
/// it scores from the run's prefetched maps alone.
fn server_less_ctx() -> ScoreCtx {
    let cache = Cache::new();
    let token = StaticTokenProvider::new("tok");
    let client = Arc::new(GraphClient::with_base_url(
        "tenant-test",
        token.clone(),
        token,
        cache.clone(),
        "http://127.0.0.1:9".to_string(),
    ));
    score_ctx(client, cache)
}

fn graph_over(server: &wiremock::MockServer, token: Arc<dyn BearerProvider>) -> ScoreCtx {
    let cache = Cache::new();
    let client = Arc::new(GraphClient::with_base_url(
        "tenant-test",
        token.clone(),
        token,
        cache.clone(),
        server.uri(),
    ));
    score_ctx(client, cache)
}

#[tokio::test]
async fn a_failed_sp_lookup_leaves_the_app_unscored_instead_of_clean() {
    let server = wiremock::MockServer::start().await;
    // `Retry-After: 0` keeps the retry budget from sleeping out its backoff.
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(503).insert_header("Retry-After", "0"),
    )
    .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));

    let err = score_one(&ctx, &bare_app(), None)
        .await
        .expect_err("a failed SP read must not score the app as holding nothing");
    // → `unscored += 1` → `PerPrincipalScoring` in the collector …
    assert_eq!(classify_audit_failure(&err), AuditFailure::Transient);
    // … and a run carrying that gap is never cached as a clean scan.
    assert!(!run_is_cacheable(
        false,
        false,
        &[AuditCoverageGap::PerPrincipalScoring]
    ));
}

/// The run's SP index answers `score_one` with no Graph request, and nothing
/// from it reaches the shared cache. The run used to seed the `|lean`
/// read-through keys from it with a plain put, after its slowest tenant-wide
/// read had landed, which undid any SP sweep in between for the TTL.
#[tokio::test]
async fn score_one_answers_from_the_runs_sp_index_and_writes_nothing_shared() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/servicePrincipals"))
        .respond_with(wiremock::ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let indexed = ServicePrincipal {
        id: "sp-1".into(),
        app_id: "app-1".into(),
        account_enabled: Some(false),
        ..Default::default()
    };
    let ctx = ScoreCtx {
        run_sps: RunSps::new(Arc::new(vec![indexed])),
        ..graph_over(&server, StaticTokenProvider::new("tok"))
    };

    let item = score_one(&ctx, &bare_app(), None)
        .await
        .expect("scored from the run's own index");

    assert_eq!(item.service_principal_enabled, Some(false));
    assert!(
        ctx.cache
            .get::<Option<ServicePrincipal>>(CacheKind::ServicePrincipal, "tenant-test|app-1|lean")
            .is_none(),
        "the run's snapshot must not be written to the shared SP cache"
    );
    server.verify().await;
}

#[tokio::test]
async fn a_tenant_without_the_sp_still_scores() {
    // Control: a real "no service principal" answer is not a gap.
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []})),
    )
    .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));

    let item = score_one(&ctx, &bare_app(), None)
        .await
        .expect("an app with no SP scores normally");
    assert_eq!(item.service_principal_enabled, None);
    // No mail permission, so nothing was left unprobed.
    assert!(!ctx.mail_scoping_unresolved.load(Ordering::Acquire));
}

// A scopable mail permission scored with no Exchange client is left at
// org-wide weight unchecked — the run must say its scoping is unresolved.
#[tokio::test]
async fn an_unprobed_mail_permission_marks_scoping_unresolved() {
    use wiremock::matchers::{method, path, query_param};
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []})),
    )
    .await;
    wiremock::Mock::given(method("GET"))
        .and(path("/servicePrincipals"))
        .and(query_param(
            "$filter",
            format!("appId eq '{MICROSOFT_GRAPH_APP_ID}'"),
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "id": "graph-sp",
                    "appId": MICROSOFT_GRAPH_APP_ID,
                    "appRoles": [{"id": "role-mail-read", "value": "Mail.Read"}],
                }]
            })),
        )
        .mount(&server)
        .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    let app = Application {
        required_resource_access: vec![RequiredResourceAccess {
            resource_app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
            resource_access: vec![azapptoolkit_core::models::ResourceAccess {
                id: "role-mail-read".into(),
                r#type: "Role".into(),
            }],
        }],
        ..bare_app()
    };

    score_one(&ctx, &app, None).await.expect("scores");
    assert!(
        !ctx.resolver.had_unresolved(),
        "the Graph index must resolve, or the flag proves nothing"
    );
    assert!(ctx.mail_scoping_unresolved.load(Ordering::Acquire));
}

// ── The sign-in report: unavailable ≠ gap ──────────────────────────────
//
// A tenant that cannot read the report (no P1/P2, no reporting role) only
// switches unused-app detection off; a transient failure on one that can is a
// hole in this run, so it must keep the run out of the cache and off the
// all-clear — and the findings must not ask for a consent already granted.

async fn mock_sign_in_report(server: &wiremock::MockServer, response: wiremock::ResponseTemplate) {
    use wiremock::matchers::{method, path};
    wiremock::Mock::given(method("GET"))
        .and(path("/reports/servicePrincipalSignInActivities"))
        .respond_with(response)
        .mount(server)
        .await;
}

/// A client whose `AuditLog.Read.All` token is in hand — the state after
/// `prefetch_sign_in_activity`'s pre-acquire succeeded.
fn sign_in_client(server: &wiremock::MockServer) -> GraphClient {
    let token: Arc<dyn BearerProvider> = StaticTokenProvider::new("tok");
    GraphClient::with_base_url(
        "tenant-test",
        token.clone(),
        token.clone(),
        Cache::new(),
        server.uri(),
    )
    .with_audit_log_token(token)
}

#[tokio::test]
async fn a_transient_sign_in_report_failure_is_a_gap_and_the_run_is_not_cached() {
    for response in [
        wiremock::ResponseTemplate::new(503).insert_header("Retry-After", "0"),
        wiremock::ResponseTemplate::new(429).insert_header("Retry-After", "0"),
    ] {
        let server = wiremock::MockServer::start().await;
        mock_sign_in_report(&server, response).await;
        let client = sign_in_client(&server);

        let (available, consent_required, map, gap) =
            sign_in_activity_outcome(client.list_service_principal_sign_in_activities().await);
        assert!(
            !available && map.is_empty(),
            "no data, so no app is flagged"
        );
        assert!(!consent_required, "a 5xx / 429 is not a missing consent");
        assert_eq!(gap, Some(AuditCoverageGap::SignInActivity));
        let degraded: Vec<AuditCoverageGap> = gap.into_iter().collect();
        assert!(
            !run_is_cacheable(false, false, &degraded),
            "a run whose unused-app check silently failed must not cache as clean"
        );
    }
    // An unreachable token endpoint at the lazy refresh is the same class.
    let (_, _, _, gap) = sign_in_activity_outcome(Err(azapptoolkit_graph::GraphError::Token(
        TokenError::new("network_error", "unreachable"),
    )));
    assert_eq!(gap, Some(AuditCoverageGap::SignInActivity));
}

#[tokio::test]
async fn an_unentitled_sign_in_report_is_unavailable_not_a_gap() {
    for body in [
        // No P1/P2 license.
        r#"{"error":{"code":"Authentication_RequestFromNonPremiumTenantOrB2CTenant"}}"#,
        // No reporting role.
        r#"{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}"#,
    ] {
        let server = wiremock::MockServer::start().await;
        mock_sign_in_report(
            &server,
            wiremock::ResponseTemplate::new(403).set_body_string(body),
        )
        .await;
        let client = sign_in_client(&server);

        let (available, consent_required, _, gap) =
            sign_in_activity_outcome(client.list_service_principal_sign_in_activities().await);
        assert!(!available && !consent_required);
        assert_eq!(gap, None, "an unentitled tenant must not read as degraded");
        assert!(run_is_cacheable(false, false, &[]));
    }
    // A missing consent surfacing at the read (the pre-acquire normally
    // answers it) is not a gap either.
    let (_, _, _, gap) = sign_in_activity_outcome(Err(azapptoolkit_graph::GraphError::Token(
        TokenError::new("consent_required", "AADSTS65001"),
    )));
    assert_eq!(gap, None);
}

/// The pre-acquire half: a token endpoint that never gave Entra's verdict —
/// unreachable (`AuthError::Http` → `network`), still busy after its retries
/// (`ServiceUnavailable`) or answered by a proxy (`UnexpectedResponder`) — is
/// the transient gap for every check that needs its own token; a missing
/// consent is the grant button, not a gap; an unclassified `/token` refusal
/// stays unavailable.
#[test]
fn a_failed_pre_acquire_is_a_gap_only_when_entra_never_answered() {
    use azapptoolkit_auth::AuthError;
    for ui in [
        // `AuthError::Http` wraps a `reqwest::Error`, which a unit test can't
        // build; `From<AuthError>` maps it to `network` (pinned in the dto).
        UiError::new("network", "connection refused", true),
        UiError::from(AuthError::ServiceUnavailable {
            status: 503,
            detail: "temporarily_unavailable (AADSTS90033)".into(),
        }),
        UiError::from(AuthError::UnexpectedResponder {
            status: 403,
            content_type_class: "html",
        }),
    ] {
        let (available, consent_required, _, gap) = sign_in_pre_acquire_outcome(&ui);
        assert!(!available && !consent_required, "{}", ui.code);
        assert_eq!(gap, Some(AuditCoverageGap::SignInActivity), "{}", ui.code);

        // The compromised-principal check used to read every one of these as
        // "not available in this tenant", so the run cached itself as complete.
        let (available, _, gap) = risky_pre_acquire_outcome(&ui);
        assert!(!available, "{}", ui.code);
        assert_eq!(
            gap,
            Some(AuditCoverageGap::RiskyServicePrincipals),
            "{}",
            ui.code
        );

        let (available, _, gap) = ca_pre_acquire_outcome(&ui);
        assert!(!available, "{}", ui.code);
        assert_eq!(
            gap,
            Some(AuditCoverageGap::ConditionalAccess),
            "{}",
            ui.code
        );
    }
    for gap in [
        AuditCoverageGap::SignInActivity,
        AuditCoverageGap::RiskyServicePrincipals,
        AuditCoverageGap::ConditionalAccess,
    ] {
        assert!(!run_is_cacheable(false, false, &[gap]), "{gap:?}");
    }

    let (_, consent_required, _, gap) =
        sign_in_pre_acquire_outcome(&UiError::new("consent_required", "AADSTS65001", false));
    assert!(consent_required);
    assert_eq!(gap, None);

    let (_, consent_required, _, gap) =
        sign_in_pre_acquire_outcome(&UiError::new("token_exchange", "HTTP 400", true));
    assert!(!consent_required);
    assert_eq!(gap, None);

    // Entra's own refusals say the tenant can't use the check today:
    // unavailable, never a permanent degraded banner.
    for code in ["consent_required", "token_exchange", "interaction_required"] {
        let ui = UiError::new(code, "refused", false);
        let (available, _, gap) = risky_pre_acquire_outcome(&ui);
        assert!(!available, "{code}");
        assert_eq!(gap, None, "{code}");
    }
}

#[tokio::test]
async fn a_readable_sign_in_report_maps_each_app_to_its_last_sign_in() {
    let server = wiremock::MockServer::start().await;
    mock_sign_in_report(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [
                { "appId": "app-1", "lastSignInActivity": { "lastSignInDateTime": "2026-10-01T00:00:00Z" } },
                { "appId": "app-2", "lastSignInActivity": null }
            ]
        })),
    )
    .await;
    let client = sign_in_client(&server);
    let (available, _, map, gap) =
        sign_in_activity_outcome(client.list_service_principal_sign_in_activities().await);
    assert!(available);
    assert_eq!(gap, None);
    assert!(map.get("app-1").is_some_and(Option::is_some));
    assert_eq!(map.get("app-2"), Some(&None));
}

// ── The risky-service-principal report: retried, then unavailable ≠ gap ──

/// A client whose `IdentityRiskyServicePrincipal.Read.All` token is in hand —
/// the state after `prefetch_risky_service_principals`' pre-acquire succeeded.
fn risky_client(server: &wiremock::MockServer) -> GraphClient {
    let token: Arc<dyn BearerProvider> = StaticTokenProvider::new("tok");
    GraphClient::with_base_url(
        "tenant-test",
        token.clone(),
        token.clone(),
        Cache::new(),
        server.uri(),
    )
    .with_risky_sp_token(token)
}

async fn mock_risky_report(server: &wiremock::MockServer, response: wiremock::ResponseTemplate) {
    use wiremock::matchers::{method, path};
    wiremock::Mock::given(method("GET"))
        .and(path("/identityProtection/riskyServicePrincipals"))
        .respond_with(response)
        .mount(server)
        .await;
}

/// One 429 from the risky-SP report used to be the whole run's
/// `RiskyServicePrincipals` gap, and every compromised-SP flag was lost with
/// it: the read was one-shot. It now rides the retrying transport, so a
/// throttle that clears leaves no gap and the flags land.
#[tokio::test]
async fn a_throttled_risky_report_is_retried_and_leaves_no_gap() {
    use wiremock::matchers::{method, path};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("GET"))
        .and(path("/identityProtection/riskyServicePrincipals"))
        .respond_with(wiremock::ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    mock_risky_report(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [
                risky_row("sp-1", "app-1", "atRisk", "medium"),
                risky_row("sp-2", "app-2", "dismissed", "none"),
            ]
        })),
    )
    .await;

    let (available, risky, gap) = risky_service_principals_outcome(
        risky_client(&server).list_risky_service_principals().await,
    );

    assert!(available);
    assert_eq!(gap, None, "a throttle the retries rode out is not a gap");
    assert_eq!(
        risky.flag_for(Some("sp-1"), "app-1"),
        Some(("atRisk", "medium"))
    );
    assert_eq!(
        risky.flag_for(Some("sp-2"), "app-2"),
        None,
        "only flagged states are kept"
    );
}

/// Microsoft's own example response, from the wire to the finding. The model
/// used to read a `servicePrincipalId` Graph never sends, so every row lost its
/// key and Rule 22 fired for nobody while the run said the check had run; the
/// fixtures here invented the same field, so nothing noticed.
#[tokio::test]
async fn microsofts_documented_risky_row_becomes_a_finding_on_both_kinds_of_row() {
    // https://learn.microsoft.com/graph/api/identityprotectionroot-list-riskyserviceprincipals
    const DOCUMENTED: &str = r##"{
      "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#riskyServicePrincipal",
      "value": [
        {
          "id": "9089a539-a539-9089-39a5-899039a58990",
          "isEnabled": true,
          "isProcessing": false,
          "riskLastUpdatedDateTime": "2021-08-14T13:06:51.0451374Z",
          "riskLevel": "high",
          "riskState": "atRisk",
          "riskDetail": "none",
          "displayName": "Contoso App",
          "appId": "b55552fe-a272-4b56-990b-95038d917878",
          "servicePrincipalType": "Application"
        }
      ]
    }"##;
    const SP_ID: &str = "9089a539-a539-9089-39a5-899039a58990";
    const APP_ID: &str = "b55552fe-a272-4b56-990b-95038d917878";
    let server = wiremock::MockServer::start().await;
    mock_risky_report(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_raw(DOCUMENTED, "application/json"),
    )
    .await;
    let (available, risky, gap) = risky_service_principals_outcome(
        risky_client(&server).list_risky_service_principals().await,
    );
    assert!(available);
    assert_eq!(gap, None);

    // No app registration here: the flag alone admits the principal.
    let now = Timestamp::now();
    let candidates = sp_audit_candidates(
        &[
            sp(SP_ID, APP_ID, Some("Application")),
            sp("sp-clean", "app-clean", Some("Application")),
        ],
        &HashSet::new(),
        &SpAdmission {
            risky: risky.clone(),
            ..Default::default()
        },
        now,
    );
    let ids: Vec<&str> = candidates.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, [SP_ID]);
    let mut ctx = server_less_ctx();
    ctx.risky_available = true;
    ctx.risky = risky;
    let sp_row = score_sp_only(&candidates[0], &ctx, &HashMap::new(), now);

    // An app registration, whose principal the run's SP index holds.
    ctx.run_sps = RunSps::new(Arc::new(vec![sp(SP_ID, APP_ID, Some("Application"))]));
    let app = Application {
        app_id: APP_ID.into(),
        ..bare_app()
    };
    let app_row = score_one(&ctx, &app, None).await.expect("scores");

    for row in [sp_row, app_row] {
        assert_eq!(row.sp_risk_state.as_deref(), Some("atRisk"));
        assert_eq!(row.sp_risk_level.as_deref(), Some("high"));
        assert!(
            row.issues
                .iter()
                .any(|i| i.starts_with(issue::RISKY_SERVICE_PRINCIPAL)),
            "{:?}: {:?}",
            row.principal_kind,
            row.issues
        );
    }
}

/// Either key is enough, in any letter case; an omitted one matches nothing,
/// so a row without an `appId` can't flag a principal without one.
#[test]
fn a_risky_row_matches_by_object_id_or_app_id() {
    let mut no_app = risky_row("SP-ONE", "", "atRisk", "low");
    no_app["appId"] = serde_json::Value::Null;
    let mut no_ids = risky_row("", "", "atRisk", "low");
    no_ids.as_object_mut().unwrap().remove("id");
    let risky = flagged(vec![
        no_app,
        // An `id` that is not the directory object id.
        risky_row("some-other-id", "APP-TWO", "confirmedCompromised", "hidden"),
        no_ids,
    ]);
    let hit = |id: Option<&str>, app_id: &str| risky.flag_for(id, app_id);
    assert_eq!(hit(Some("sp-one"), "app-one"), Some(("atRisk", "low")));
    let two = Some(("confirmedCompromised", "hidden"));
    assert_eq!(hit(Some("sp-two"), "app-two"), two);
    // An app registration whose principal the run never found.
    assert_eq!(hit(None, "app-two"), two);
    assert_eq!(hit(Some("sp-three"), ""), None);
    assert_eq!(hit(None, ""), None);
}

/// Rows that reach one principal, by whichever key, report the worse one.
#[test]
fn the_worse_of_two_risky_rows_wins() {
    let same_key = flagged(vec![
        risky_row("sp-1", "app-1", "atRisk", "high"),
        risky_row("sp-1", "app-1", "confirmedCompromised", "low"),
        risky_row("sp-2", "app-2", "atRisk", "hidden"),
        risky_row("sp-2", "app-2", "atRisk", "medium"),
    ]);
    assert_eq!(
        same_key.flag_for(Some("sp-1"), "app-1"),
        Some(("confirmedCompromised", "low"))
    );
    assert_eq!(
        same_key.flag_for(Some("sp-2"), "app-2"),
        Some(("atRisk", "medium"))
    );
    // One row by object id, the other by `appId`, in both orders.
    let by_id = risky_row("sp-1", "elsewhere", "atRisk", "high");
    let by_app = risky_row("elsewhere", "app-1", "confirmedCompromised", "high");
    for rows in [
        vec![by_id.clone(), by_app.clone()],
        vec![by_app.clone(), by_id.clone()],
    ] {
        assert_eq!(
            flagged(rows).flag_for(Some("sp-1"), "app-1"),
            Some(("confirmedCompromised", "high"))
        );
    }
}

/// A flagged principal the run holds no row for is counted, so the run can say
/// so instead of losing it.
#[test]
fn risky_rows_that_match_nothing_are_counted() {
    let risky = flagged(vec![
        risky_row("SP-1", "x", "atRisk", "high"),
        risky_row("x", "APP-2", "atRisk", "high"),
        // Only the registration is known: the SP index missed its principal.
        risky_row("y", "app-3", "atRisk", "high"),
        risky_row("gone", "gone-app", "confirmedCompromised", "high"),
        risky_row("gone-2", "", "atRisk", "low"),
        risky_row("cleared", "cleared-app", "dismissed", "none"),
    ]);
    let index = [
        sp("sp-1", "app-1", Some("Application")),
        sp("sp-2", "app-2", Some("Application")),
        // Graph omits `appId` for some kinds: no match for an omitted one.
        sp("sp-3", "", Some("Application")),
    ];
    assert_eq!(risky.unmatched(&index, ["app-3"].into_iter()), 2);
    assert_eq!(risky.unmatched(&[], std::iter::empty()), 5);
    assert_eq!(flagged(vec![]).unmatched(&index, std::iter::empty()), 0);
}

/// The other cause: a `riskState` this version doesn't know is neither a flag
/// nor proof of safety. It counts even when it is all the report holds and its
/// principal is one the run read, while the four settled states never do.
#[test]
fn a_risk_state_this_version_does_not_know_counts_as_unmatched() {
    let index = [sp("sp-1", "app-1", Some("Application"))];
    let count = |rows| flagged(rows).unmatched(&index, std::iter::empty());
    let mut no_state = risky_row("sp-1", "app-1", "atRisk", "high");
    no_state["riskState"] = serde_json::Value::Null;

    assert_eq!(
        count(vec![risky_row(
            "sp-1",
            "app-1",
            "unknownFutureValue",
            "high"
        )]),
        1
    );
    assert_eq!(count(vec![no_state.clone()]), 1);
    for settled in ["none", "confirmedSafe", "remediated", "dismissed"] {
        assert_eq!(
            count(vec![risky_row("gone", "gone-app", settled, "none")]),
            0,
            "{settled}"
        );
    }
    // Beside a matched flag, and added to one that matches nothing.
    let matched = risky_row("sp-1", "app-1", "atRisk", "high");
    assert_eq!(count(vec![matched, no_state.clone()]), 1);
    let gone = risky_row("gone", "gone-app", "atRisk", "high");
    assert_eq!(count(vec![gone, no_state]), 2);
    // An unknown state is never shown as a flag.
    let unknown = flagged(vec![risky_row("sp-1", "app-1", "somethingNew", "high")]);
    assert_eq!(unknown.flag_for(Some("sp-1"), "app-1"), None);
}

/// The SP index can fail or stop at its cap. An app registration's `appId` is
/// known anyway, so its flag survives with no service principal in hand (and
/// with nothing to disable, no Fix).
#[tokio::test]
async fn a_risky_app_is_flagged_even_when_its_service_principal_is_unknown() {
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []})),
    )
    .await;
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.risky_available = true;
    ctx.risky = flagged(vec![risky_row(
        "sp-1",
        "app-1",
        "confirmedCompromised",
        "high",
    )]);
    let item = score_one(&ctx, &bare_app(), None).await.expect("scores");
    assert_eq!(item.sp_risk_state.as_deref(), Some("confirmedCompromised"));
    assert!(item.remediations.is_empty(), "{:?}", item.remediations);
}

/// What the retries cannot clear is still the gap, and an unlicensed tenant's
/// 403 is still "not available here", never a gap.
#[tokio::test]
async fn a_risky_report_failure_is_a_gap_and_an_unlicensed_one_is_not() {
    let server = wiremock::MockServer::start().await;
    mock_risky_report(
        &server,
        wiremock::ResponseTemplate::new(503).insert_header("Retry-After", "0"),
    )
    .await;
    let (available, _, gap) = risky_service_principals_outcome(
        risky_client(&server).list_risky_service_principals().await,
    );
    assert!(!available);
    assert_eq!(gap, Some(AuditCoverageGap::RiskyServicePrincipals));

    let server = wiremock::MockServer::start().await;
    mock_risky_report(
        &server,
        wiremock::ResponseTemplate::new(403).set_body_string(
            r#"{"error":{"code":"Authentication_RequestFromNonPremiumTenantOrB2CTenant"}}"#,
        ),
    )
    .await;
    let (available, _, gap) = risky_service_principals_outcome(
        risky_client(&server).list_risky_service_principals().await,
    );
    assert!(!available);
    assert_eq!(gap, None, "an unlicensed tenant must not read as degraded");
}

async fn mock_grants(server: &wiremock::MockServer, response: wiremock::ResponseTemplate) {
    use wiremock::matchers::{method, path};
    wiremock::Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(response)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_failed_grants_read_reports_consent_as_unknown() {
    let server = wiremock::MockServer::start().await;
    mock_grants(&server, wiremock::ResponseTemplate::new(403)).await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));

    let (clients, scopes, gap) = prefetch_admin_consent_grants(&ctx.client).await;
    // Empty maps alone read as "nothing admin-consented"; the gap is what
    // lets Rule 13 fall back to the declared scopes instead of hiding them …
    assert_eq!(
        gap,
        Some(AuditCoverageGap::DelegatedConsentGrants),
        "a failed read must not claim the consent state is known"
    );
    assert!(clients.is_empty() && scopes.is_empty());
    // … and what keeps the run out of the cache: admin-consent flags and
    // delegated scoring silently vanished, so it is not an all-clear.
    let degraded: Vec<AuditCoverageGap> = gap.into_iter().collect();
    assert!(!run_is_cacheable(false, false, &degraded));
}

#[tokio::test]
async fn the_grants_read_keeps_only_all_principals_scopes() {
    let server = wiremock::MockServer::start().await;
    mock_grants(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [
                {"id": "g1", "clientId": "sp-1", "resourceId": "graph-sp",
                 "consentType": "AllPrincipals", "principalId": null,
                 "scope": "Mail.Read  User.Read"},
                {"id": "g2", "clientId": "sp-1", "resourceId": "graph-sp",
                 "consentType": "Principal", "principalId": "user-1",
                 "scope": "Files.ReadWrite.All"},
                {"id": "g3", "clientId": "sp-2", "resourceId": "graph-sp",
                 "consentType": "Principal", "principalId": "user-1",
                 "scope": "Mail.ReadWrite"},
            ]
        })),
    )
    .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));

    let (clients, scopes, gap) = prefetch_admin_consent_grants(&ctx.client).await;
    assert_eq!(gap, None);
    assert_eq!(clients, HashSet::from(["sp-1".to_string()]));
    assert_eq!(
        scopes.len(),
        1,
        "a user-consented grant is not admin consent"
    );
    assert_eq!(
        scopes["sp-1"],
        vec!["Mail.Read".to_string(), "User.Read".to_string()]
    );
}

#[tokio::test]
async fn score_one_hands_rule_13_the_apps_admin_consented_scopes() {
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{"id": "sp-1", "appId": "app-1", "accountEnabled": true}]
        })),
    )
    .await;
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.admin_consented_scopes_by_client = Some(Arc::new(HashMap::from([(
        "sp-1".to_string(),
        vec!["Mail.ReadWrite".to_string()],
    )])));

    // The app declares nothing, so the only way the broad scope can reach
    // Rule 13 is through its SP's AllPrincipals grant (dynamic consent).
    let item = score_one(&ctx, &bare_app(), None).await.expect("scores");
    assert!(
        item.issues.iter().any(|i| i
            == &format!(
                "{} Mail.ReadWrite",
                azapptoolkit_core::audit::issue::HIGH_RISK_DELEGATED_PERMS
            )),
        "{:?}",
        item.issues
    );
}

/// Rule 23 end-to-end: an app whose manifest declares NOTHING but whose SP was
/// granted `RoleManagement.ReadWrite.Directory` directly — the classic way to
/// hide privilege on an innocuous app. It used to score zero (only
/// `requiredResourceAccess` was read); now the grant is scored (tier-0 ⇒
/// Critical alone) and named as granted-but-undeclared.
#[tokio::test]
async fn an_undeclared_granted_role_is_scored_and_named() {
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{"id": "sp-1", "appId": "app-1", "accountEnabled": true}]
        })),
    )
    .await;
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.granted_roles_by_sp = Arc::new(HashMap::from([(
        "sp-1".to_string(),
        vec![ResourcePermission::graph(
            "RoleManagement.ReadWrite.Directory",
        )],
    )]));

    let item = score_one(&ctx, &bare_app(), None).await.expect("scores");
    assert_eq!(item.risk_level, RiskLevel::Critical, "{:?}", item.issues);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::HIGH_RISK_APP_PERMS)
                && i.contains("RoleManagement.ReadWrite.Directory")),
        "the grant carries the high-risk marker: {:?}",
        item.issues
    );
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::GRANTED_NOT_DECLARED)
                && i.contains("RoleManagement.ReadWrite.Directory on Microsoft Graph")),
        "{:?}",
        item.issues
    );
}

#[tokio::test]
async fn a_dead_session_during_the_sp_lookup_stops_the_run() {
    struct DeadSession;
    #[async_trait::async_trait]
    impl BearerProvider for DeadSession {
        async fn bearer(&self) -> Result<String, TokenError> {
            Err(TokenError::new("refresh_missing", "gone"))
        }
    }
    // Never answered: the token fails before any request is sent.
    let server = wiremock::MockServer::start().await;
    let ctx = graph_over(&server, Arc::new(DeadSession));

    let err = score_one(&ctx, &bare_app(), None)
        .await
        .expect_err("a dead session must surface, not score the app");
    // Swallowed to `None` before, this now stops the run for re-auth.
    assert_eq!(classify_audit_failure(&err), AuditFailure::SessionDead);
}

/// Rule 22 end-to-end at the command layer: the run's tenant-wide risky report
/// joins onto the app row, and a risky AND unused SP keeps exactly one DisableSignIn fix (the risky pass attaches it first; the
/// unused post-pass must not stack a second).
#[tokio::test]
async fn a_risky_sp_anchors_its_row_at_high_with_one_disable_fix() {
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{"id": "sp-1", "appId": "app-1", "accountEnabled": true}]
        })),
    )
    .await;
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.risky_available = true;
    ctx.risky = flagged(vec![risky_row("sp-1", "app-1", "atRisk", "high")]);
    // Old + never signed in: the unused post-pass runs too, so this pins the
    // dedupe as well as the join.
    let app = Application {
        created_date_time: Some(Timestamp::now() - SignedDuration::from_hours(400 * 24)),
        ..bare_app()
    };

    let item = score_one(&ctx, &app, Some(None)).await.expect("scores");
    assert!(item.unused, "the unused post-pass must have run");
    assert_eq!(item.sp_risk_state.as_deref(), Some("atRisk"));
    assert_eq!(item.sp_risk_level.as_deref(), Some("high"));
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(azapptoolkit_core::audit::issue::RISKY_SERVICE_PRINCIPAL)),
        "{:?}",
        item.issues
    );
    assert_eq!(
        item.remediations
            .iter()
            .filter(|r| r.kind == azapptoolkit_core::audit::RemediationKind::DisableSignIn)
            .count(),
        1,
        "a risky AND unused SP gets one Fix, not two"
    );
}

/// The `unavailable` half of the Rule 22 contract: when the report could not
/// be read, `risk_for` answers `None` even for a principal that IS
/// flagged — the run must not fire a security finding on an unchecked assumption.
#[tokio::test]
async fn risk_for_is_silent_while_the_report_is_unavailable() {
    // No request is ever made; the mock server just hosts the client.
    let server = wiremock::MockServer::start().await;
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.risky = flagged(vec![risky_row(
        "sp-1",
        "app-1",
        "confirmedCompromised",
        "high",
    )]);
    assert!(
        ctx.risk_for(Some("sp-1"), "app-1").is_none(),
        "a present entry must not fire while risky_available is false"
    );
    ctx.risky_available = true;
    assert_eq!(
        ctx.risk_for(Some("sp-1"), "app-1"),
        Some(("confirmedCompromised", "high"))
    );
    assert!(ctx.risk_for(Some("sp-absent"), "app-absent").is_none());
}

/// F259 end-to-end at the command layer: the run's tenant-wide credential
/// report joins onto the app row per credential (`appId|keyId`), and only
/// positive evidence flags. Pins the three never-false-positive guards:
/// report unavailable ⇒ rule off; no report row ⇒ `Unknown`; expired ⇒ the
/// credential-expiry finding's job.
#[tokio::test]
async fn credential_usage_post_pass_flags_only_tracked_stale_credentials() {
    use azapptoolkit_core::audit::CredentialActivity;
    use azapptoolkit_core::models::PasswordCredential;

    const MARKER: &str = azapptoolkit_core::audit::issue::UNUSED_CREDENTIAL;
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []})),
    )
    .await;
    let now = Timestamp::now();
    let secret = |key: &str, end: Option<Timestamp>| PasswordCredential {
        key_id: key.into(),
        display_name: Some("ci".into()),
        // Older than the 90-day window, so this exercises the staleness rule,
        // not the "avoid flagging brand-new" age gate.
        start_date_time: Some(now - SignedDuration::from_hours(200 * 24)),
        end_date_time: end,
        ..Default::default()
    };
    let app_with = |creds: Vec<PasswordCredential>| Application {
        password_credentials: creds,
        ..bare_app()
    };
    let stale_secret = || {
        app_with(vec![secret(
            "k-stale",
            Some(now + SignedDuration::from_hours(30 * 24)),
        )])
    };

    // Control: the report was never read ⇒ rule off, evidence notwithstanding.
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    let item = score_one(&ctx, &stale_secret(), None)
        .await
        .expect("scores");
    assert!(!item.issues.iter().any(|i| i.starts_with(MARKER)));

    // Tracked + last used 150 days ago ⇒ flagged, day count named.
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.credential_usage_available = true;
    ctx.credential_activity_map = Arc::new(HashMap::from([(
        "app-1|k-stale".to_string(),
        CredentialActivity::LastSeen(now - SignedDuration::from_hours(150 * 24)),
    )]));
    let item = score_one(&ctx, &stale_secret(), None)
        .await
        .expect("scores");
    let issue = item
        .issues
        .iter()
        .find(|i| i.starts_with(MARKER))
        .expect("a stale tracked credential flags");
    assert!(
        issue.contains("secret \"ci\" (last used 150 days ago)"),
        "{issue}"
    );

    // Absent from the report ⇒ `Unknown`. A live credential the preview
    // report simply doesn't surface must never be flagged "unused".
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.credential_usage_available = true;
    ctx.credential_activity_map = Arc::new(HashMap::from([(
        "app-1|other-key".to_string(),
        CredentialActivity::Never,
    )]));
    let item = score_one(&ctx, &stale_secret(), None)
        .await
        .expect("scores");
    assert!(!item.issues.iter().any(|i| i.starts_with(MARKER)));

    // Already expired ⇒ the credential-expiry finding covers it; no second
    // advisory line for the same credential.
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.credential_usage_available = true;
    ctx.credential_activity_map = Arc::new(HashMap::from([(
        "app-1|k-stale".to_string(),
        CredentialActivity::Never,
    )]));
    let expired = app_with(vec![secret(
        "k-stale",
        Some(now - SignedDuration::from_hours(5 * 24)),
    )]);
    let item = score_one(&ctx, &expired, None).await.expect("scores");
    assert!(!item.issues.iter().any(|i| i.starts_with(MARKER)));
}

/// F260+F270 at the scorer layer: the run's tenant-wide policy pair joins onto
/// the app per principal (an override assigned to the APP or its SP replaces
/// the default), and the result reaches the row as a *recommendation* only —
/// recommendation-only is the whole contract, so every no-verdict form is
/// checked end to end: policy unread, override without a cap, date-gate
/// grandfathering, and an unknowable multi-override combination.
#[tokio::test]
async fn secret_lifetime_advisory_is_recommendation_only_and_never_guesses() {
    use azapptoolkit_core::models::{
        AppManagementConfiguration, AppManagementPolicy, CredentialRestrictionConfiguration,
        PasswordCredential, TenantAppManagementPolicy,
    };

    let lifetime = |max: &str, gate: Option<Timestamp>| CredentialRestrictionConfiguration {
        restriction_type: Some("passwordLifetime".into()),
        state: Some("enabled".into()),
        max_lifetime: Some(max.into()),
        restrict_for_apps_created_after_date_time: gate,
    };
    let restrict = |caps: Vec<CredentialRestrictionConfiguration>| AppManagementConfiguration {
        password_credentials: caps,
        ..Default::default()
    };
    let now = Timestamp::now();
    let long_secret = || PasswordCredential {
        key_id: "k-long".into(),
        display_name: Some("long".into()),
        start_date_time: Some(now - SignedDuration::from_hours(200 * 24)),
        // Still valid — a past end date is the expiry finding's job, not this
        // advisory's.
        end_date_time: Some(now + SignedDuration::from_hours(20 * 24)),
        ..Default::default()
    };
    let app = |id: &str| Application {
        id: id.into(),
        created_date_time: Some(now - SignedDuration::from_hours(400 * 24)),
        password_credentials: vec![long_secret()],
        ..bare_app()
    };
    let marker = "Policy caps secret lifetimes";
    let no_sp =
        || wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []}));

    // Control: the policy read failed ⇒ no advisory at all. An unread policy
    // is unknown, never "no cap".
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(&server, no_sp()).await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    let item = score_one(&ctx, &app("app-obj-1"), None)
        .await
        .expect("scores");
    assert!(
        item.recommendations.iter().all(|r| !r.contains(marker)),
        "an unread policy is unknown, never \"no cap\": {:?}",
        item.recommendations
    );

    // Tenant default cap 90 days, retroactive ⇒ the over-long secret advises…
    let default_90 = TenantAppManagementPolicy {
        id: "default".into(),
        display_name: None,
        is_enabled: true,
        application_restrictions: Some(restrict(vec![lifetime("P90D", None)])),
    };
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.app_policy_available = true;
    ctx.app_policy = Arc::new(AppPolicyData {
        default: Some(default_90.clone()),
        by_target: HashMap::new(),
    });
    let item = score_one(&ctx, &app("app-obj-1"), None)
        .await
        .expect("scores");
    let rec = item
        .recommendations
        .iter()
        .find(|r| r.starts_with(marker))
        .expect("the over-long secret is over the 90-day default cap");
    assert!(
        rec.contains("90 days") && rec.contains("secret \"long\" (220-day lifetime)"),
        "{rec}"
    );
    assert!(
        item.issues.iter().all(|i| !i.contains(marker)),
        "the advisory is recommendation-only: {:?}",
        item.issues
    );

    // …while an app predating a date gate is grandfathered out of the same
    // cap (gate 100 days ago, app created 400 days ago) ⇒ no verdict.
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.app_policy_available = true;
    ctx.app_policy = Arc::new(AppPolicyData {
        default: Some(TenantAppManagementPolicy {
            application_restrictions: Some(restrict(vec![lifetime(
                "P90D",
                Some(now - SignedDuration::from_hours(100 * 24)),
            )])),
            ..default_90.clone()
        }),
        by_target: HashMap::new(),
    });
    let item = score_one(&ctx, &app("app-obj-1"), None)
        .await
        .expect("scores");
    assert!(
        item.recommendations.iter().all(|r| !r.contains(marker)),
        "an app predating the gate is grandfathered: {:?}",
        item.recommendations
    );

    // A per-app override REPLACES the default — even one carrying no lifetime
    // rule of its own.
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.app_policy_available = true;
    ctx.app_policy = Arc::new(AppPolicyData {
        default: Some(default_90.clone()),
        by_target: HashMap::from([(
            "app-obj-1".to_string(),
            vec![AppManagementPolicy {
                id: "custom-bare".into(),
                display_name: "Bare".into(),
                is_enabled: true,
                restrictions: Some(restrict(Vec::new())),
                applies_to: vec![],
            }],
        )]),
    });
    let item = score_one(&ctx, &app("app-obj-1"), None)
        .await
        .expect("scores");
    assert!(
        item.recommendations.iter().all(|r| !r.contains(marker)),
        "an assigned override silences the default: {:?}",
        item.recommendations
    );

    // The override join also runs on the SP object id, and an enabled
    // override's own cap is the effective one (30 < 90).
    let server = wiremock::MockServer::start().await;
    mock_sp_lookup(
        &server,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{"id": "sp-1", "appId": "app-1", "accountEnabled": true}]
        })),
    )
    .await;
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.app_policy_available = true;
    ctx.app_policy = Arc::new(AppPolicyData {
        default: Some(default_90.clone()),
        by_target: HashMap::from([(
            "sp-1".to_string(),
            vec![AppManagementPolicy {
                id: "custom-strict".into(),
                display_name: "Strict".into(),
                is_enabled: true,
                restrictions: Some(restrict(vec![lifetime("P30D", None)])),
                applies_to: vec![],
            }],
        )]),
    });
    let item = score_one(&ctx, &app("app-obj-1"), None)
        .await
        .expect("scores");
    let rec = item
        .recommendations
        .iter()
        .find(|r| r.starts_with(marker))
        .expect("the SP-assigned override caps this app at 30 days");
    assert!(rec.contains("30 days"), "{rec}");

    // Two overrides on one principal: the combination is unknowable, so the
    // whole advisory declines — never a guess at the stricter cap.
    let mut ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    ctx.app_policy_available = true;
    ctx.app_policy = Arc::new(AppPolicyData {
        default: Some(default_90),
        by_target: HashMap::from([(
            "sp-1".to_string(),
            vec![
                AppManagementPolicy {
                    id: "custom-a".into(),
                    display_name: "A".into(),
                    is_enabled: true,
                    restrictions: Some(restrict(Vec::new())),
                    applies_to: vec![],
                },
                AppManagementPolicy {
                    id: "custom-b".into(),
                    display_name: "B".into(),
                    is_enabled: true,
                    restrictions: Some(restrict(vec![lifetime("P30D", None)])),
                    applies_to: vec![],
                },
            ],
        )]),
    });
    let item = score_one(&ctx, &app("app-obj-1"), None)
        .await
        .expect("scores");
    assert!(
        item.recommendations.iter().all(|r| !r.contains(marker)),
        "≥2 overrides read as no verdict: {:?}",
        item.recommendations
    );
}

/// Mounts one Office 365 resource: its SP lookup and (unless `assigned` is
/// `None`) its `appRoleAssignedTo` read.
async fn mock_office365_resource(
    server: &wiremock::MockServer,
    resource_app_id: &str,
    lookup: wiremock::ResponseTemplate,
    assigned: Option<wiremock::ResponseTemplate>,
    sp_id: &str,
) {
    use wiremock::matchers::{method, path, query_param};
    wiremock::Mock::given(method("GET"))
        .and(path("/servicePrincipals"))
        .and(query_param(
            "$filter",
            format!("appId eq '{resource_app_id}'"),
        ))
        .respond_with(lookup)
        .mount(server)
        .await;
    if let Some(assigned) = assigned {
        wiremock::Mock::given(method("GET"))
            .and(path(format!(
                "/servicePrincipals/{sp_id}/appRoleAssignedTo"
            )))
            .respond_with(assigned)
            .mount(server)
            .await;
    }
}

fn resource_sp(sp_id: &str, app_id: &str, roles: &[(&str, &str)]) -> wiremock::ResponseTemplate {
    let roles: Vec<serde_json::Value> = roles
        .iter()
        .map(|(id, value)| serde_json::json!({"id": id, "value": value}))
        .collect();
    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "value": [{"id": sp_id, "appId": app_id, "appRoles": roles}]
    }))
}

fn assigned_to(rows: &[(&str, &str, &str)]) -> wiremock::ResponseTemplate {
    let rows: Vec<serde_json::Value> = rows
        .iter()
        .enumerate()
        .map(|(i, (principal, role, kind))| {
            serde_json::json!({
                "id": format!("a{i}"), "principalId": principal, "resourceId": "r",
                "appRoleId": role, "principalType": kind,
            })
        })
        .collect();
    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": rows }))
}

/// Every Exchange Online role (not just `full_access_as_app`) and every
/// SharePoint Online role is captured with its resource; user rows are not.
#[tokio::test]
async fn office365_grants_capture_every_role_on_both_resources() {
    let server = wiremock::MockServer::start().await;
    mock_office365_resource(
        &server,
        OFFICE365_EXCHANGE_ONLINE_APP_ID,
        resource_sp(
            "exo-sp",
            OFFICE365_EXCHANGE_ONLINE_APP_ID,
            &[
                ("r-ews", EWS_FULL_ACCESS_AS_APP),
                ("r-manage", "Exchange.ManageAsApp"),
            ],
        ),
        Some(assigned_to(&[
            ("sp-a", "r-ews", "ServicePrincipal"),
            ("sp-b", "r-manage", "ServicePrincipal"),
            ("user-1", "r-manage", "User"),
        ])),
        "exo-sp",
    )
    .await;
    mock_office365_resource(
        &server,
        OFFICE365_SHAREPOINT_ONLINE_APP_ID,
        resource_sp(
            "spo-sp",
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            &[("r-full", "Sites.FullControl.All")],
        ),
        Some(assigned_to(&[("sp-c", "r-full", "ServicePrincipal")])),
        "spo-sp",
    )
    .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));

    let (grants, gaps) = prefetch_office365_role_grants(&ctx.client).await;
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(
        grants["sp-a"],
        vec![ResourcePermission::exchange_online(EWS_FULL_ACCESS_AS_APP)]
    );
    assert_eq!(
        grants["sp-b"],
        vec![ResourcePermission::exchange_online("Exchange.ManageAsApp")]
    );
    assert_eq!(
        grants["sp-c"],
        vec![ResourcePermission::on(
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            "Sites.FullControl.All"
        )]
    );
    assert!(!grants.contains_key("user-1"));
}

/// A failed SharePoint Online read is its own gap and does not take the
/// Exchange Online grants down with it; a failed resource LOOKUP is a gap too,
/// while a resource with no SP in the tenant is an ordinary empty answer.
#[tokio::test]
async fn office365_grant_failures_are_gaps_but_an_absent_resource_is_not() {
    // SPO assignment read fails; EXO is fine.
    let server = wiremock::MockServer::start().await;
    mock_office365_resource(
        &server,
        OFFICE365_EXCHANGE_ONLINE_APP_ID,
        resource_sp(
            "exo-sp",
            OFFICE365_EXCHANGE_ONLINE_APP_ID,
            &[("r-ews", EWS_FULL_ACCESS_AS_APP)],
        ),
        Some(assigned_to(&[("sp-a", "r-ews", "ServicePrincipal")])),
        "exo-sp",
    )
    .await;
    mock_office365_resource(
        &server,
        OFFICE365_SHAREPOINT_ONLINE_APP_ID,
        resource_sp(
            "spo-sp",
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            &[("r-full", "Sites.FullControl.All")],
        ),
        Some(wiremock::ResponseTemplate::new(403)),
        "spo-sp",
    )
    .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    let (grants, gaps) = prefetch_office365_role_grants(&ctx.client).await;
    assert_eq!(gaps, vec![AuditCoverageGap::SharePointOnlineGrants]);
    assert!(
        grants.contains_key("sp-a"),
        "EXO grants survive the SPO failure"
    );
    assert!(!run_is_cacheable(false, false, &gaps));

    // EXO lookup fails (a gap); SPO has no SP in this tenant (not a gap).
    let server = wiremock::MockServer::start().await;
    mock_office365_resource(
        &server,
        OFFICE365_EXCHANGE_ONLINE_APP_ID,
        wiremock::ResponseTemplate::new(403),
        None,
        "exo-sp",
    )
    .await;
    mock_office365_resource(
        &server,
        OFFICE365_SHAREPOINT_ONLINE_APP_ID,
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []})),
        None,
        "spo-sp",
    )
    .await;
    let ctx = graph_over(&server, StaticTokenProvider::new("tok"));
    let (grants, gaps) = prefetch_office365_role_grants(&ctx.client).await;
    assert_eq!(gaps, vec![AuditCoverageGap::EwsFullAccessGrants]);
    assert!(grants.is_empty());
}

/// The SP index answers `Ok` when it stops at its cap. A run over a capped
/// index never scored the service principals past it, so it carries the
/// `ServicePrincipalIndex` gap (and is therefore not cached or shown clean).
#[test]
fn a_capped_sp_index_is_a_coverage_gap() {
    use azapptoolkit_graph::client::SP_INDEX_MAX;
    assert!(!super::prefetch::sp_index_capped(SP_INDEX_MAX - 1));
    assert!(super::prefetch::sp_index_capped(SP_INDEX_MAX));
    assert!(!run_is_cacheable(
        false,
        false,
        &[AuditCoverageGap::ServicePrincipalIndex]
    ));
}

// ---- Conditional Access prefetch + network locks (Rule 24) ---------------

fn graph_lock_policy() -> azapptoolkit_core::models::ConditionalAccessPolicy {
    serde_json::from_value(serde_json::json!({
        "id": "lock-1",
        "state": "enabled",
        "conditions": {
            "applications": { "includeApplications": [MICROSOFT_GRAPH_APP_ID] },
            "clientApplications": { "includeServicePrincipals": ["ServicePrincipalsInMyTenant"] },
            "locations": { "includeLocations": ["All"], "excludeLocations": ["AllTrusted"] }
        },
        "grantControls": { "builtInControls": ["block"], "operator": "OR" }
    }))
    .unwrap()
}

#[test]
fn ca_outcome_ok_is_available() {
    let (available, policies, gap) = conditional_access_outcome(Ok(vec![graph_lock_policy()]));
    assert!(available);
    assert_eq!(policies.len(), 1);
    assert_eq!(gap, None);
}

#[test]
fn ca_outcome_forbidden_is_unavailable_not_a_gap() {
    // An operator without a role that reads Conditional Access (or a tenant
    // without the license) gets "unknown" on every grant — never a degraded
    // run, which would also stop the run being cached.
    let (available, policies, gap) =
        conditional_access_outcome(Err(azapptoolkit_graph::GraphError::Forbidden(
            r#"{"error":{"code":"Authorization_RequestDenied"}}"#.into(),
        )));
    assert!(!available);
    assert!(policies.is_empty());
    assert_eq!(gap, None);
}

#[test]
fn ca_outcome_throttled_is_a_gap() {
    for err in [
        azapptoolkit_graph::GraphError::Server {
            status: 503,
            body: String::new(),
        },
        azapptoolkit_graph::GraphError::Throttled {
            retry_after_secs: Some(1),
        },
    ] {
        let (available, policies, gap) = conditional_access_outcome(Err(err));
        assert!(!available);
        assert!(policies.is_empty());
        assert_eq!(gap, Some(AuditCoverageGap::ConditionalAccess));
    }
}

#[test]
fn ca_pre_acquire_network_is_a_gap_consent_is_not() {
    let (available, _, gap) = ca_pre_acquire_outcome(&UiError::new("network", "offline", true));
    assert!(!available);
    assert_eq!(gap, Some(AuditCoverageGap::ConditionalAccess));
    let (available, _, gap) =
        ca_pre_acquire_outcome(&UiError::new("consent_required", "AADSTS65001", false));
    assert!(!available);
    assert_eq!(gap, None);
}

/// An item holding `CallRecords.Read.All` on Graph plus a grant on another
/// resource, which no policy covers — the per-grant shape the lock rides on.
fn item_with_two_unscopable_grants() -> AuditItem {
    use azapptoolkit_core::audit::UnscopableGrant;
    use azapptoolkit_core::conditional_access::NetworkLock;
    let mut item = azapptoolkit_core::audit::score_application(
        &bare_app(),
        Some(true),
        &AppPermissions::default(),
        jiff::Timestamp::now(),
    );
    item.unscopable_grants = vec![
        UnscopableGrant {
            permission: ResourcePermission::graph("CallRecords.Read.All"),
            risk: RiskLevel::Medium,
            microsoft_mechanism: None,
            network_lock: NetworkLock::Unknown,
            last_used: Default::default(),
            expires_on: None,
        },
        UnscopableGrant {
            permission: ResourcePermission {
                resource_app_id: Some("99999999-9999-9999-9999-999999999999".into()),
                value: "Other.Read.All".into(),
            },
            risk: RiskLevel::Medium,
            microsoft_mechanism: None,
            network_lock: NetworkLock::Unknown,
            last_used: Default::default(),
            expires_on: None,
        },
    ];
    item
}

fn lock_ctx(ca_available: bool) -> ScoreCtx {
    let cache = Cache::new();
    let token = StaticTokenProvider::new("tok");
    let client = Arc::new(GraphClient::with_base_url(
        "tenant-test",
        token.clone(),
        token,
        cache.clone(),
        "http://127.0.0.1:9".to_string(),
    ));
    ScoreCtx {
        ca_available,
        ca_policies: Arc::new(if ca_available {
            vec![graph_lock_policy()]
        } else {
            Vec::new()
        }),
        ..score_ctx(client, cache)
    }
}

#[test]
fn network_locks_unknown_when_ca_unavailable() {
    use azapptoolkit_core::conditional_access::NetworkLock;
    let mut item = item_with_two_unscopable_grants();
    apply_network_locks(&mut item, &lock_ctx(false), Some("sp-1"), None);
    assert!(
        item.unscopable_grants
            .iter()
            .all(|g| g.network_lock == NetworkLock::Unknown)
    );
}

#[test]
fn network_locks_not_possible_when_ineligible() {
    use azapptoolkit_core::conditional_access::{LockIneligible, NetworkLock};
    let mut item = item_with_two_unscopable_grants();
    apply_network_locks(
        &mut item,
        &lock_ctx(true),
        Some("sp-1"),
        Some(LockIneligible::OtherTenant),
    );
    assert!(item.unscopable_grants.iter().all(|g| g.network_lock
        == NetworkLock::NotPossible {
            reason: LockIneligible::OtherTenant
        }));
}

#[test]
fn network_locks_evaluated_per_grant() {
    use azapptoolkit_core::conditional_access::NetworkLock;
    let mut item = item_with_two_unscopable_grants();
    apply_network_locks(&mut item, &lock_ctx(true), Some("sp-1"), None);
    assert_eq!(
        item.unscopable_grants[0].network_lock,
        NetworkLock::Enforced {
            policy_ids: vec!["lock-1".into()]
        }
    );
    assert_eq!(item.unscopable_grants[1].network_lock, NetworkLock::None);
}

/// "Not possible" is known without reading Conditional Access: an operator
/// who can't read it must not be told a role would help on a vendor row.
#[test]
fn network_locks_not_possible_even_when_ca_unavailable() {
    use azapptoolkit_core::conditional_access::{LockIneligible, NetworkLock};
    let mut item = item_with_two_unscopable_grants();
    apply_network_locks(
        &mut item,
        &lock_ctx(false),
        Some("sp-1"),
        Some(LockIneligible::ManagedIdentity),
    );
    assert!(item.unscopable_grants.iter().all(|g| g.network_lock
        == NetworkLock::NotPossible {
            reason: LockIneligible::ManagedIdentity
        }));
}

// ---- Graph activity usage (B1) -------------------------------------------

fn la_table(columns: &[&str], rows: serde_json::Value) -> azapptoolkit_arm::LogsQueryTable {
    let cols: Vec<serde_json::Value> = columns
        .iter()
        .map(|c| serde_json::json!({ "name": c, "type": "string" }))
        .collect();
    serde_json::from_value(serde_json::json!({
        "name": "PrimaryResult",
        "columns": cols,
        "rows": rows,
    }))
    .unwrap()
}

fn ts(s: &str) -> jiff::Timestamp {
    s.parse().unwrap()
}

#[test]
fn graph_usage_from_tables_maps_by_column_name() {
    // Columns reordered, an unknown family, an upper-case appId.
    let rows = la_table(
        &["LastSeen", "Family", "AppId"],
        serde_json::json!([
            [
                "2026-11-20T10:00:00Z",
                "call_records",
                "AAAAAAAA-0000-0000-0000-00000000APP1"
            ],
            [
                "2026-11-21T00:00:00Z",
                "not_a_family",
                "AAAAAAAA-0000-0000-0000-00000000APP1"
            ]
        ]),
    );
    let window = la_table(
        &["Until", "Since"],
        serde_json::json!([["2026-11-24T20:00:00Z", "2026-09-01T00:00:00Z"]]),
    );
    let u = graph_usage_from_tables(&rows, &window, ts("2026-11-25T00:00:00Z")).unwrap();
    assert_eq!(u.since, ts("2026-09-01T00:00:00Z"));
    let app = u
        .by_app
        .get("aaaaaaaa-0000-0000-0000-00000000app1")
        .expect("keyed lower-case");
    assert_eq!(app.get("call_records"), Some(&ts("2026-11-20T10:00:00Z")));
    assert_eq!(app.len(), 1, "an unknown family is dropped");
}

/// The one claim this feature makes ("no call since X") must never rest on an
/// invented window: no logs in the window, logs that stopped arriving, a
/// missing column or an unreadable cell are all Unknown, never NotSeen.
#[test]
fn graph_usage_fails_closed() {
    use azapptoolkit_core::audit::UsageUnknownReason as R;
    let now = ts("2026-11-25T00:00:00Z");
    let rows = || la_table(&["AppId", "Family", "LastSeen"], serde_json::json!([]));
    let no_rows = la_table(&["Since", "Until"], serde_json::json!([]));
    assert_eq!(
        graph_usage_from_tables(&rows(), &no_rows, now).err(),
        Some(R::NoLogs)
    );
    let nulls = la_table(&["Since", "Until"], serde_json::json!([[null, null]]));
    assert_eq!(
        graph_usage_from_tables(&rows(), &nulls, now).err(),
        Some(R::NoLogs)
    );
    // The export stopped two days ago.
    let stale = la_table(
        &["Since", "Until"],
        serde_json::json!([["2026-09-01T00:00:00Z", "2026-11-23T00:00:00Z"]]),
    );
    assert_eq!(
        graph_usage_from_tables(&rows(), &stale, now).err(),
        Some(R::Stale)
    );
    let fresh = la_table(
        &["Since", "Until"],
        serde_json::json!([["2026-09-01T00:00:00Z", "2026-11-24T23:00:00Z"]]),
    );
    let no_app_column = la_table(&["Family", "LastSeen"], serde_json::json!([]));
    assert_eq!(
        graph_usage_from_tables(&no_app_column, &fresh, now).err(),
        Some(R::Failed)
    );
    let bad_cell = la_table(
        &["AppId", "Family", "LastSeen"],
        serde_json::json!([["app-1", "call_records", "not a time"]]),
    );
    assert_eq!(
        graph_usage_from_tables(&bad_cell, &fresh, now).err(),
        Some(R::Failed)
    );
    assert!(graph_usage_from_tables(&rows(), &fresh, now).is_ok());
}

#[tokio::test]
async fn await_usage_stops_at_the_deadline() {
    use azapptoolkit_core::audit::UsageUnknownReason as R;
    let task: tokio::task::JoinHandle<UsagePrefetch> = tokio::spawn(std::future::pending());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
    let usage = await_usage(task, deadline, || false).await;
    assert_eq!(usage.err(), Some(R::TimedOut));
}

#[tokio::test]
async fn await_usage_stops_on_cancel_as_not_checked() {
    use azapptoolkit_core::audit::UsageUnknownReason as R;
    let task: tokio::task::JoinHandle<UsagePrefetch> = tokio::spawn(std::future::pending());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let started = std::time::Instant::now();
    let usage = await_usage(task, deadline, || true).await;
    assert_eq!(usage.err(), Some(R::NotChecked));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// Rule 24's grants for an app holding CallRecords (tracked) and a directory
/// permission (not tracked), under `app_id`.
fn usage_item(app_id: &str) -> AuditItem {
    let app = Application {
        app_id: app_id.into(),
        display_name: "Demo".into(),
        ..Default::default()
    };
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("CallRecords.Read.All"),
            ResourcePermission::graph("RoleManagement.ReadWrite.Directory"),
        ],
        ..Default::default()
    };
    azapptoolkit_core::audit::score_application(
        &app,
        Some(true),
        &perms,
        ts("2026-11-25T00:00:00Z"),
    )
}

#[test]
fn apply_graph_usage_sets_seen_not_seen_and_unknown() {
    use azapptoolkit_core::audit::{GrantUsage, UsageUnknownReason};
    let since = ts("2026-09-01T00:00:00Z");
    let seen_at = ts("2026-11-20T10:00:00Z");
    let mut by_app = HashMap::new();
    by_app.insert(
        "app-1".to_string(),
        HashMap::from([("call_records", seen_at)]),
    );
    let usage: UsagePrefetch = Ok(GraphUsage { since, by_app });

    let mut items = vec![usage_item("app-1"), usage_item("app-2")];
    apply_graph_usage(&mut items, &usage);
    assert_eq!(
        items[0].unscopable_grants[0].last_used,
        GrantUsage::Seen { at: seen_at }
    );
    assert_eq!(
        items[0].unscopable_grants[1].last_used,
        GrantUsage::NotTracked
    );
    assert_eq!(
        items[1].unscopable_grants[0].last_used,
        GrantUsage::NotSeen { since },
        "the table's own since, not now - 90 days"
    );

    let mut items = vec![usage_item("app-1")];
    apply_graph_usage(&mut items, &Err(UsageUnknownReason::TimedOut));
    assert_eq!(
        items[0].unscopable_grants[0].last_used,
        GrantUsage::Unknown {
            reason: UsageUnknownReason::TimedOut
        }
    );
    assert_eq!(
        items[0].unscopable_grants[1].last_used,
        GrantUsage::NotTracked
    );
}

#[test]
fn apply_graph_usage_matches_app_id_case_insensitively() {
    use azapptoolkit_core::audit::GrantUsage;
    let seen_at = ts("2026-11-20T10:00:00Z");
    let usage: UsagePrefetch = Ok(GraphUsage {
        since: ts("2026-09-01T00:00:00Z"),
        by_app: HashMap::from([(
            "app-abc".to_string(),
            HashMap::from([("call_records", seen_at)]),
        )]),
    });
    let mut items = vec![usage_item("APP-ABC")];
    apply_graph_usage(&mut items, &usage);
    assert_eq!(
        items[0].unscopable_grants[0].last_used,
        GrantUsage::Seen { at: seen_at }
    );
}

// ---- grant expiries (Rule 25) --------------------------------------------

const EXPIRY_ROLE_A: &str = "45bbb07e-7321-4fd7-a8f6-3ff27e6a81c8";
const EXPIRY_ROLE_B: &str = "7ab1d382-f21e-4acd-a863-ba3e13f7da61";
const UNKNOWN_RESOURCE: &str = "99999999-9999-9999-9999-999999999999";

fn expiry_tag(resource: &str, role: &str, date: &str) -> String {
    azapptoolkit_core::audit::encode_expiry_tag(&azapptoolkit_core::audit::GrantExpiry {
        resource_app_id: resource.into(),
        app_role_id: role.into(),
        expires_on: date.parse().unwrap(),
    })
    .unwrap()
}

#[test]
fn sp_audit_candidates_admits_a_passed_expiry() {
    let now = ts("2026-11-25T00:00:00Z");
    let sp = |id: &str, date: &str| ServicePrincipal {
        id: id.into(),
        app_id: format!("app-{id}"),
        tags: vec![expiry_tag(MICROSOFT_GRAPH_APP_ID, EXPIRY_ROLE_A, date)],
        ..Default::default()
    };
    // A mistyped date (an unreadable tag of ours) is admitted too, so its
    // advisory line reaches a vendor whose grant no matrix covers.
    let index = vec![
        sp("sp-past", "2026-11-01"),
        sp("sp-future", "2027-01-01"),
        ServicePrincipal {
            id: "sp-typo".into(),
            app_id: "app-sp-typo".into(),
            tags: vec![format!(
                "azapptoolkit:grantExpiry:v1|{MICROSOFT_GRAPH_APP_ID}|{EXPIRY_ROLE_A}|2026-11-31"
            )],
            ..Default::default()
        },
    ];
    let got: Vec<String> =
        sp_audit_candidates(&index, &HashSet::new(), &SpAdmission::default(), now)
            .into_iter()
            .map(|s| s.id)
            .collect();
    assert_eq!(got, vec!["sp-past", "sp-typo"]);
}

#[test]
fn grant_expiries_post_pass_flags_and_names() {
    use azapptoolkit_core::audit::{RemediationKind, issue};
    let now = ts("2026-11-25T00:00:00Z");
    let mut items = vec![usage_item("app-1"), usage_item("app-2")];
    let tags = vec![
        expiry_tag(MICROSOFT_GRAPH_APP_ID, EXPIRY_ROLE_A, "2026-11-01"),
        expiry_tag(MICROSOFT_GRAPH_APP_ID, EXPIRY_ROLE_B, "2027-01-31"),
        expiry_tag(UNKNOWN_RESOURCE, EXPIRY_ROLE_A, "2026-10-01"),
        expiry_tag(
            OFFICE365_EXCHANGE_ONLINE_APP_ID,
            EXPIRY_ROLE_B,
            "2026-11-02",
        ),
    ];
    let roles = HashMap::from([
        (
            (
                MICROSOFT_GRAPH_APP_ID.to_string(),
                EXPIRY_ROLE_A.to_string(),
            ),
            "Chat.Read.All".to_string(),
        ),
        (
            (
                MICROSOFT_GRAPH_APP_ID.to_string(),
                EXPIRY_ROLE_B.to_string(),
            ),
            "CallRecords.Read.All".to_string(),
        ),
        (
            (
                OFFICE365_EXCHANGE_ONLINE_APP_ID.to_string(),
                EXPIRY_ROLE_B.to_string(),
            ),
            "Mail.Read".to_string(),
        ),
    ]);
    // Graph names stay bare; another resource's say which resource (B3c).
    let names = ExpiryNames {
        roles,
        resources: HashMap::from([(
            OFFICE365_EXCHANGE_ONLINE_APP_ID.to_string(),
            "Office 365 Exchange Online".to_string(),
        )]),
    };
    apply_grant_expiries_with(
        &mut items,
        |app_id| (app_id == "app-1").then(|| tags.clone()),
        &names,
        now,
    );
    let line = items[0]
        .issues
        .iter()
        .find(|i| i.starts_with(issue::GRANT_EXPIRED))
        .expect("Rule 25 issue");
    assert!(line.contains("Chat.Read.All"), "{line}");
    assert!(
        line.contains(EXPIRY_ROLE_A),
        "an unknown resource names the role id: {line}"
    );
    assert!(
        !line.contains("CallRecords.Read.All"),
        "the future one isn't flagged: {line}"
    );
    let fix: Vec<_> = items[0]
        .remediations
        .iter()
        .filter(|r| r.kind == RemediationKind::RevokeExpiredGrants)
        .collect();
    assert_eq!(fix.len(), 1);
    assert_eq!(fix[0].targets.len(), 3);
    assert!(
        line.contains("Mail.Read on Office 365 Exchange Online"),
        "{line}"
    );
    let expired: Vec<(&str, &str, &str)> = items[0]
        .expired_grants
        .iter()
        .map(|e| {
            (
                e.resource_app_id.as_str(),
                e.app_role_id.as_str(),
                e.name.as_str(),
            )
        })
        .collect();
    assert_eq!(
        expired,
        vec![
            (MICROSOFT_GRAPH_APP_ID, EXPIRY_ROLE_A, "Chat.Read.All"),
            (UNKNOWN_RESOURCE, EXPIRY_ROLE_A, EXPIRY_ROLE_A),
            (
                OFFICE365_EXCHANGE_ONLINE_APP_ID,
                EXPIRY_ROLE_B,
                "Mail.Read on Office 365 Exchange Online"
            ),
        ],
        "the pairs the Fix revokes, and the names the confirm shows"
    );
    // The future expiry still shows on the checklist's grant.
    let call_records = items[0]
        .unscopable_grants
        .iter()
        .find(|g| g.permission.value == "CallRecords.Read.All")
        .unwrap();
    assert_eq!(call_records.expires_on, Some("2027-01-31".parse().unwrap()));
    // An app with no expiry tags is untouched.
    assert!(
        !items[1]
            .issues
            .iter()
            .any(|i| i.starts_with(issue::GRANT_EXPIRED))
    );
    assert!(
        items[1]
            .remediations
            .iter()
            .all(|r| r.kind != RemediationKind::RevokeExpiredGrants)
    );
}

#[test]
fn grant_expiries_post_pass_reports_unreadable_tags() {
    use azapptoolkit_core::audit::{RemediationKind, issue};
    let now = ts("2026-11-25T00:00:00Z");
    let mut items = vec![usage_item("app-1"), usage_item("app-2")];
    let bad =
        format!("azapptoolkit:grantExpiry:v1|{MICROSOFT_GRAPH_APP_ID}|{EXPIRY_ROLE_A}|2026-11-31");
    let only_bad = vec!["HideApp".to_string(), bad.clone()];
    let mixed = vec![
        bad,
        expiry_tag(MICROSOFT_GRAPH_APP_ID, EXPIRY_ROLE_B, "2027-01-31"),
    ];
    apply_grant_expiries_with(
        &mut items,
        |app_id| match app_id {
            "app-1" => Some(only_bad.clone()),
            _ => Some(mixed.clone()),
        },
        &ExpiryNames::default(),
        now,
    );
    for item in &items {
        let line = item
            .issues
            .iter()
            .find(|i| i.starts_with(issue::UNREADABLE_GRANT_EXPIRY))
            .unwrap_or_else(|| panic!("{}: {:?}", item.app_id, item.issues));
        assert!(line.contains("1 tag"), "{line}");
        assert!(line.contains("|2026-11-31"), "the tag is quoted: {line}");
        assert!(
            item.remediations
                .iter()
                .all(|r| r.kind != RemediationKind::RevokeExpiredGrants),
            "an unreadable tag is advisory, never a revoke"
        );
    }
}

/// A missing consent anywhere in the usage chain (Log Analytics, or the
/// ARM consent workspace discovery needs) reads as "no consent", not
/// "couldn't read" (B1a).
#[test]
fn discovery_consent_failure_reads_no_consent() {
    use super::prefetch::usage_reason;
    use azapptoolkit_core::audit::UsageUnknownReason as R;
    assert_eq!(
        usage_reason(&UiError::new("consent_required", "x", false)),
        R::NoConsent
    );
    assert_eq!(
        usage_reason(&UiError::new("arm_error", "x", true)),
        R::Failed
    );
}

// ---- Rule 26: directory roles prefetch -----------------------------------

#[test]
fn directory_roles_join_by_principal_and_name_units() {
    use azapptoolkit_core::models::DirectoryRoleAssignment;
    let ra = |id: &str, principal: &str, role: &str, scope: &str| DirectoryRoleAssignment {
        id: id.into(),
        principal_id: principal.into(),
        role_definition_id: role.into(),
        directory_scope_id: scope.into(),
        role_definition: None,
    };
    let assignments = vec![
        ra("1", "sp-a", "role-user", "/administrativeUnits/au-1"),
        ra("2", "sp-a", "role-ga", "/"),
        ra("3", "sp-b", "role-user", "/administrativeUnits/au-2"),
        // Scoped to one object: neither tenant nor admin unit, left out.
        ra("4", "sp-b", "role-app", "/0000-app-object"),
    ];
    let names = HashMap::from([("au-1".to_string(), "Finance".to_string())]);
    let by_principal = held_directory_roles(&assignments, &names);
    assert_eq!(
        by_principal["sp-a"],
        vec![
            HeldDirectoryRole {
                role_template_id: "role-user".into(),
                admin_unit: Some(("au-1".into(), "Finance".into())),
            },
            HeldDirectoryRole {
                role_template_id: "role-ga".into(),
                admin_unit: None,
            },
        ]
    );
    assert_eq!(
        by_principal["sp-b"],
        vec![HeldDirectoryRole {
            role_template_id: "role-user".into(),
            admin_unit: Some(("au-2".into(), "au-2".into())),
        }],
        "an unnamed unit falls back to its id; an object-scoped role is left out"
    );
}

#[tokio::test]
async fn an_unreadable_directory_roles_read_is_unknown_not_empty() {
    use wiremock::matchers::{method, path};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/roleManagement/directory/roleAssignments"))
        .respond_with(
            wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "Authorization_RequestDenied", "message": "denied" }
            })),
        )
        .mount(&server)
        .await;
    let client = crate::commands::test_support::mock_graph(&server);
    let (roles, gap) = prefetch_directory_roles(&client).await;
    assert!(roles.is_none());
    assert_eq!(gap, None, "a 403 is unavailable, not a gap");
    // So the run flags it itself; a gap or a read that worked needs no flag.
    assert!(directory_roles_refused(roles.as_ref(), gap));
    assert!(!directory_roles_refused(
        roles.as_ref(),
        Some(AuditCoverageGap::DirectoryRoles)
    ));
    assert!(!directory_roles_refused(Some(&()), None));
}

/// Rule 27's reason to exist: a service principal that is a Global
/// Administrator and holds no permission was not in the audit at all. The body
/// is Microsoft's documented response for "List unifiedRoleAssignments"
/// (`rbacapplication-list-roleassignments`, first example, its principals made
/// service principals); 62e90394-… is Global Administrator's template id on the
/// Entra "permissions-reference" page.
#[tokio::test]
async fn a_global_administrator_with_no_grant_is_admitted_and_critical() {
    use wiremock::matchers::{method, path};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/roleManagement/directory/roleAssignments"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleAssignments(principal())",
                "value": [
                    {
                        "id": "lAPpYvVpN0KRkAEhdxReEMmO4KwRqtpKkUWt3wOYIz4-1",
                        "principalId": "ace08ec9-aa11-4ada-9145-addf0398233e",
                        "resourceScope": "/",
                        "directoryScopeId": "/",
                        "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"
                    },
                    {
                        "id": "lAPpYvVpN0KRkAEhdxReEC6Xh29-LklLmYDrOIi9z-E-1",
                        "principalId": "6f87972e-2e7e-4b49-9980-eb3888bdcfe1",
                        "resourceScope": "/",
                        "directoryScopeId": "/administrativeUnits/5d107bba-d8e2-4e13-b6ae-884be90e5d1a",
                        "roleDefinitionId": "fe930be7-5e62-47db-91af-98c3a49a38b1"
                    }
                ]
            })),
        )
        .mount(&server)
        .await;
    let client = crate::commands::test_support::mock_graph(&server);
    let (roles, gap) = prefetch_directory_roles(&client).await;
    assert_eq!(gap, None);

    let index = vec![
        sp(
            "ace08ec9-aa11-4ada-9145-addf0398233e",
            "admin-app",
            Some("Application"),
        ),
        // Its role reaches one admin unit only: listed too, never Critical.
        sp(
            "6f87972e-2e7e-4b49-9980-eb3888bdcfe1",
            "unit-app",
            Some("Application"),
        ),
        sp("sp-none", "gallery-app", Some("Application")),
    ];
    let now = jiff::Timestamp::now();
    let admission = SpAdmission {
        directory_roles: roles.clone(),
        ..Default::default()
    };
    let candidates = sp_audit_candidates(&index, &HashSet::new(), &admission, now);
    let ids: Vec<&str> = candidates.iter().map(|s| s.app_id.as_str()).collect();
    assert_eq!(ids, ["admin-app", "unit-app"]);

    let mut ctx = server_less_ctx();
    ctx.directory_roles = roles;
    // The healthy line names it, so the row is not an empty one.
    let limited = score_sp_only(&candidates[1], &ctx, &HashMap::new(), now);
    assert_eq!(limited.risk_level, RiskLevel::Low);
    assert_eq!(
        limited.issues,
        [format!(
            "{} User Administrator (5d107bba-d8e2-4e13-b6ae-884be90e5d1a)",
            issue::SCOPED_DIRECTORY_WRITE
        )]
    );
    let item = score_sp_only(&candidates[0], &ctx, &HashMap::new(), now);
    assert_eq!(item.risk_level, RiskLevel::Critical);
    assert_eq!(
        item.issues,
        [format!(
            "{} Global Administrator (tier-0)",
            issue::PRIVILEGED_DIRECTORY_ROLES
        )]
    );
    // Unreadable roles admit nobody and claim nothing.
    assert!(sp_audit_candidates(&index, &HashSet::new(), &SpAdmission::default(), now).is_empty());
}

/// Rule 29: a service principal whose only reach is an admin role over a unit
/// had no row at all. It gets one that names the role, whichever privileged
/// role it is; a role outside the table still admits nobody.
#[test]
fn an_admin_role_over_a_unit_admits_a_principal_with_no_grant() {
    use azapptoolkit_core::audit::PRIVILEGED_DIRECTORY_ROLES;
    let over_unit = |template_id: &str| {
        vec![HeldDirectoryRole {
            role_template_id: template_id.to_string(),
            admin_unit: Some(("au-1".into(), "Finance".into())),
        }]
    };
    let mut held = HashMap::new();
    let mut index = Vec::new();
    for role in PRIVILEGED_DIRECTORY_ROLES {
        // The join is by lower-cased object id.
        held.insert(role.template_id.to_string(), over_unit(role.template_id));
        index.push(sp(&role.template_id.to_uppercase(), role.name, None));
    }
    // Directory Readers.
    held.insert(
        "sp-reader".into(),
        over_unit("88d8e3e3-8f55-4a1e-953a-9b9898b8876b"),
    );
    index.push(sp("sp-reader", "reader-app", None));

    let now = jiff::Timestamp::now();
    let mut ctx = server_less_ctx();
    ctx.directory_roles = Some(Arc::new(held));
    let admission = SpAdmission {
        directory_roles: ctx.directory_roles.clone(),
        ..Default::default()
    };
    let candidates = sp_audit_candidates(&index, &HashSet::new(), &admission, now);
    let ids: Vec<&str> = candidates.iter().map(|c| c.app_id.as_str()).collect();
    let all: Vec<&str> = PRIVILEGED_DIRECTORY_ROLES.iter().map(|r| r.name).collect();
    assert_eq!(ids, all);
    for c in &candidates {
        let item = score_sp_only(c, &ctx, &HashMap::new(), now);
        assert_eq!(item.issues.len(), 1, "{:?}", item.issues);
        assert!(
            item.issues[0].contains(&format!("{} (Finance)", c.app_id)),
            "{:?}",
            item.issues
        );
        assert!(item.risk_score > 0, "{}", c.app_id);
    }
}

/// Rule 28: a secret on the service principal itself was invisible to the
/// audit, on an app registered here and on one from another tenant alike. The
/// secret is the documented response of `servicePrincipal: addPassword`; the
/// signing set has the shape of the SAML tutorial's
/// (`/graph/application-saml-sso-configure-api`).
#[tokio::test]
async fn a_credential_on_the_service_principal_is_found_on_both_row_kinds() {
    use wiremock::matchers::{method, path, query_param};
    let server = wiremock::MockServer::start().await;
    let secret = serde_json::json!({
        "customKeyIdentifier": null,
        "endDateTime": "2099-09-09T19:50:29.3086381Z",
        "keyId": "f0b0b335-1d71-4883-8f98-567911bfdca6",
        "startDateTime": "2019-09-09T19:50:29.3086381Z",
        "secretText": null,
        "hint": "[6g",
        "displayName": "Password friendly name"
    });
    let half = |usage: &str, key_id: &str, key_type: &str| {
        serde_json::json!({
            "customKeyIdentifier": "5214D6BA9438F984A0CC2C856CCEA6A76EDCEC3A",
            "endDateTime": "2099-01-22T00:00:00Z",
            "keyId": key_id,
            "type": key_type,
            "usage": usage,
            "displayName": "CN=AWSContoso"
        })
    };
    // The third object of the documented set: the private key's password.
    let signing_password = serde_json::json!({
        "customKeyIdentifier": "5214D6BA9438F984A0CC2C856CCEA6A76EDCEC3A",
        "endDateTime": "2099-01-22T00:00:00Z",
        "keyId": "4c266507-3e74-4b91-aeba-18a25b450f6e"
    });
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .and(query_param(
            "$select",
            "id,appId,servicePrincipalType,passwordCredentials,keyCredentials",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [
                    { "id": "sp-foreign", "appId": "vendor-app", "servicePrincipalType": "Application",
                      "passwordCredentials": [secret], "keyCredentials": [] },
                    { "id": "sp-paired", "appId": "app-1", "servicePrincipalType": "Application",
                      "passwordCredentials": [secret], "keyCredentials": [] },
                    { "id": "sp-saml", "appId": "gallery-app", "servicePrincipalType": "Application",
                      "passwordCredentials": [signing_password],
                      "keyCredentials": [
                          half("Sign", "4c266507-3e74-4b91-aeba-18a25b450f6e", "X509CertAndPassword"),
                          half("Verify", "e35a7d11-fef0-49ad-9f3e-aacbe0a42c42", "AsymmetricX509Cert")
                      ] },
                    { "id": "sp-mi", "appId": "mi-app", "servicePrincipalType": "ManagedIdentity",
                      "passwordCredentials": [],
                      "keyCredentials": [
                          half("Verify", "e35a7d11-fef0-49ad-9f3e-aacbe0a42c42", "AsymmetricX509Cert")
                      ] }
                ]
            })),
        )
        .mount(&server)
        .await;
    let client = crate::commands::test_support::mock_graph(&server);
    let (rows, gap) = prefetch_sp_credentials(&client).await;
    assert_eq!(gap, None);
    let now = jiff::Timestamp::now();
    let held = Arc::new(azapptoolkit_core::audit::direct_sp_credentials(&rows, now));

    let index = vec![
        sp("sp-foreign", "vendor-app", Some("Application")),
        sp("sp-paired", "app-1", Some("Application")),
        sp("sp-saml", "gallery-app", Some("Application")),
        sp("sp-mi", "mi-app", Some("ManagedIdentity")),
    ];
    let candidates = sp_audit_candidates(
        &index,
        &HashSet::from(["app-1".to_string()]),
        &SpAdmission {
            direct_credentials: held.clone(),
            ..Default::default()
        },
        now,
    );
    let ids: Vec<&str> = candidates.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["sp-foreign"], "admitted on the credential alone");

    let line = format!(
        "{} secret \"Password friendly name\" with key ID f0b0b335-1d71-4883-8f98-567911bfdca6 \
         (expires 2099-09-09)",
        issue::DIRECT_SP_CREDENTIALS
    );
    let mut ctx = server_less_ctx();
    ctx.run_sps = RunSps::new(Arc::new(index.clone()));
    let bare = score_one(&ctx, &bare_app(), None).await.expect("scores");
    ctx.direct_sp_credentials = held;
    let foreign = score_sp_only(&candidates[0], &ctx, &HashMap::new(), now);
    assert_eq!(foreign.issues, std::slice::from_ref(&line));
    assert_eq!(
        (foreign.risk_score, foreign.risk_level),
        (10, RiskLevel::Medium)
    );

    // The app registered here, whose own credential list is empty.
    let paired = score_one(&ctx, &bare_app(), None).await.expect("scores");
    assert!(paired.issues.contains(&line), "{:?}", paired.issues);
    assert_eq!(paired.risk_score, bare.risk_score + 10);
    assert!(paired.secrets.is_empty());
}

/// Any failure of the credential read is a gap, a refusal included, and so is
/// a scan that hit its cap (which keeps the rows it read), or a principal that
/// came back without one of its two collections: unread is not "none".
#[tokio::test]
async fn an_incomplete_credential_read_is_a_gap() {
    use wiremock::matchers::{method, path};
    for (response, kept) in [
        (wiremock::ResponseTemplate::new(403), 0),
        (
            wiremock::ResponseTemplate::new(503).insert_header("Retry-After", "0"),
            0,
        ),
        (
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": (0..10_001)
                    .map(|i| serde_json::json!({
                        "id": format!("sp-{i}"), "passwordCredentials": [], "keyCredentials": []
                    }))
                    .collect::<Vec<_>>()
            })),
            10_000,
        ),
        (
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [
                    { "id": "sp-read", "passwordCredentials": [], "keyCredentials": [] },
                    { "id": "sp-unread" }
                ]
            })),
            2,
        ),
        (
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{ "id": "sp-half-read", "passwordCredentials": [] }]
            })),
            1,
        ),
    ] {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .respond_with(response)
            .mount(&server)
            .await;
        let client = crate::commands::test_support::mock_graph(&server);
        let (rows, gap) = prefetch_sp_credentials(&client).await;
        assert_eq!(rows.len(), kept);
        assert_eq!(gap, Some(AuditCoverageGap::ServicePrincipalCredentials));
        assert!(!run_is_cacheable(false, false, &[gap.unwrap()]));
    }
}

/// The list returns AI agent principals too, and those come without the two
/// collections. One of them must not cost every run of its tenant the cache.
#[tokio::test]
async fn an_agent_principal_leaves_the_credential_read_complete() {
    use wiremock::matchers::{method, path};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .respond_with(index_page(serde_json::json!([
            { "id": "sp-app", "servicePrincipalType": "Application",
              "passwordCredentials": [], "keyCredentials": [] },
            { "@odata.type": "#microsoft.graph.agentIdentityBlueprintPrincipal",
              "id": "sp-blueprint", "servicePrincipalType": "Application",
              "passwordCredentials": null, "keyCredentials": null },
            { "@odata.type": "#microsoft.graph.agentIdentity",
              "id": "sp-agent", "servicePrincipalType": "ServiceIdentity" }
        ])))
        .mount(&server)
        .await;
    let client = crate::commands::test_support::mock_graph(&server);
    let (rows, gap) = prefetch_sp_credentials(&client).await;
    assert_eq!((rows.len(), gap), (3, None));
}

/// A tenant whose SP index was cached holding only `sp-old`, and whose live
/// `/servicePrincipals` answers the audit's credential read with `live` and an
/// index scan with `index`, which must be asked for `scans` times.
async fn tenant_with_an_old_index(
    live: serde_json::Value,
    index: wiremock::ResponseTemplate,
    scans: u64,
) -> (wiremock::MockServer, AppState) {
    use wiremock::matchers::{method, path, query_param, query_param_contains};
    let (server, state) = crate::commands::test_support::mock_state("t1").await;
    crate::commands::applications::sp_index_store(
        &state.cache,
        "t1",
        vec![sp("sp-old", "old-app", Some("Application"))],
    );
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .and(query_param(
            "$select",
            "id,appId,servicePrincipalType,passwordCredentials,keyCredentials",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "value": live })),
        )
        .mount(&server)
        .await;
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .and(query_param_contains("$select", "accountEnabled,"))
        .respond_with(index)
        .expect(scans)
        .mount(&server)
        .await;
    (server, state)
}

/// A row of the credential read, holding `secrets`.
fn live_row(id: &str, app_id: &str, secrets: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "id": id, "appId": app_id, "servicePrincipalType": "Application",
        "passwordCredentials": secrets, "keyCredentials": []
    })
}

/// The documented response of `servicePrincipal: addPassword`, its secret left
/// out as every read of it does and its end date moved on.
fn planted_secret() -> serde_json::Value {
    serde_json::json!([{
        "customKeyIdentifier": null,
        "endDateTime": "2099-09-09T19:50:29.3086381Z",
        "keyId": "f0b0b335-1d71-4883-8f98-567911bfdca6",
        "startDateTime": "2019-09-09T19:50:29.3086381Z",
        "secretText": null,
        "hint": "[6g",
        "displayName": "Password friendly name"
    }])
}

fn index_page(rows: serde_json::Value) -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": rows }))
}

/// Roles and credentials are read live, but service-principal rows come from an
/// index that can be an hour old, so a vendor's app added since held a secret or
/// Global Administrator and appeared nowhere. The live credential read names
/// it, which brings one fresh index.
#[tokio::test]
async fn a_principal_added_since_the_index_was_cached_gets_a_row() {
    use azapptoolkit_core::scoping::admin_unit::GLOBAL_ADMIN_ROLE_TEMPLATE_ID;
    let (server, state) = tenant_with_an_old_index(
        serde_json::json!([
            live_row("sp-old", "old-app", serde_json::json!([])),
            live_row("sp-secret", "secret-app", planted_secret()),
            live_row("sp-admin", "admin-app", serde_json::json!([])),
        ]),
        index_page(serde_json::json!([
            { "id": "sp-old", "appId": "old-app", "servicePrincipalType": "Application" },
            { "id": "sp-secret", "appId": "secret-app", "servicePrincipalType": "Application" },
            { "id": "sp-admin", "appId": "admin-app", "servicePrincipalType": "Application" },
        ])),
        1,
    )
    .await;
    let client = state.graph_for("t1");
    let read = prefetch_sp_index(&state, &client, "t1").await;
    assert_eq!((read.0.len(), read.1), (1, None), "the old copy, no gap");
    let (rows, gap) = prefetch_sp_credentials(&client).await;
    assert_eq!(gap, None);
    // Flagged since the index was cached, and a principal deleted since then.
    let risky = flagged(vec![
        risky_row("sp-secret", "secret-app", "atRisk", "high"),
        risky_row("sp-deleted", "deleted-app", "atRisk", "high"),
    ]);
    assert_eq!(risky.unmatched(&read.0, std::iter::empty()), 2);

    let (index, gap) = refresh_outdated_sp_index(&state, &client, "t1", read, &rows).await;
    assert_eq!(gap, None);
    // Only the one that really has no row is left in the count.
    assert_eq!(risky.unmatched(&index, std::iter::empty()), 1);
    let now = jiff::Timestamp::now();
    let mut ctx = server_less_ctx();
    ctx.direct_sp_credentials =
        Arc::new(azapptoolkit_core::audit::direct_sp_credentials(&rows, now));
    ctx.directory_roles = Some(Arc::new(HashMap::from([(
        "sp-admin".to_string(),
        vec![HeldDirectoryRole {
            role_template_id: GLOBAL_ADMIN_ROLE_TEMPLATE_ID.to_string(),
            admin_unit: None,
        }],
    )])));
    let candidates = sp_audit_candidates(
        &index,
        &HashSet::new(),
        &SpAdmission {
            directory_roles: ctx.directory_roles.clone(),
            direct_credentials: ctx.direct_sp_credentials.clone(),
            ..Default::default()
        },
        now,
    );
    let findings: Vec<(String, bool, bool)> = candidates
        .iter()
        .map(|c| {
            let item = score_sp_only(c, &ctx, &HashMap::new(), now);
            let has = |line: &str| item.issues.iter().any(|i| i.starts_with(line));
            (
                item.app_id.clone(),
                has(issue::DIRECT_SP_CREDENTIALS),
                has(issue::PRIVILEGED_DIRECTORY_ROLES),
            )
        })
        .collect();
    assert_eq!(
        findings,
        [
            ("secret-app".to_string(), true, false),
            ("admin-app".to_string(), false, true),
        ]
    );
    // The fresh copy replaced the old one for every other reader, and knowing
    // every live principal it is not read again.
    let cached = crate::commands::applications::sp_index_hit(&state.cache, "t1");
    assert_eq!(cached.expect("stored").len(), 3);
    let again = refresh_outdated_sp_index(&state, &client, "t1", (index, None), &rows).await;
    assert_eq!((again.0.len(), again.1), (3, None));
    server.verify().await;
}

/// An app registered here is no exception. Its row asks Graph for a principal
/// the index lacks, but that answer is cached too: audited an hour ago without
/// one, the app still reads as having none.
#[tokio::test]
async fn a_principal_added_to_a_registered_app_is_not_hidden_by_a_cached_miss() {
    use wiremock::matchers::{method, path, query_param};
    let (server, state) = tenant_with_an_old_index(
        serde_json::json!([
            live_row("sp-old", "old-app", serde_json::json!([])),
            live_row("sp-new", "app-1", planted_secret()),
        ]),
        index_page(serde_json::json!([
            { "id": "sp-old", "appId": "old-app" }, { "id": "sp-new", "appId": "app-1" }
        ])),
        1,
    )
    .await;
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .and(query_param("$filter", "appId eq 'app-1'"))
        .respond_with(index_page(serde_json::json!([])))
        .with_priority(1)
        .mount(&server)
        .await;
    let client = state.graph_for("t1");
    let miss = client.get_service_principal_by_app_id_lean("app-1").await;
    assert!(miss.expect("answers").is_none(), "the cached miss");

    let read = prefetch_sp_index(&state, &client, "t1").await;
    let (rows, _) = prefetch_sp_credentials(&client).await;
    let (index, gap) = refresh_outdated_sp_index(&state, &client, "t1", read, &rows).await;
    assert_eq!(gap, None);
    let mut ctx = score_ctx(client, state.cache.clone());
    ctx.run_sps = RunSps::new(index);
    ctx.direct_sp_credentials = Arc::new(azapptoolkit_core::audit::direct_sp_credentials(
        &rows,
        jiff::Timestamp::now(),
    ));
    let item = score_one(&ctx, &bare_app(), None).await.expect("scores");
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::DIRECT_SP_CREDENTIALS)),
        "{:?}",
        item.issues
    );
    server.verify().await;
}

/// A principal deleted between the credential read and the fresh index is gone,
/// not unread: the old index held it, so its absence is no gap.
#[tokio::test]
async fn a_principal_deleted_during_the_run_is_no_gap() {
    let (server, state) = tenant_with_an_old_index(
        serde_json::json!([
            live_row("sp-old", "old-app", serde_json::json!([])),
            live_row("sp-new", "new-app", serde_json::json!([])),
        ]),
        index_page(serde_json::json!([{ "id": "sp-new", "appId": "new-app" }])),
        1,
    )
    .await;
    let client = state.graph_for("t1");
    let read = prefetch_sp_index(&state, &client, "t1").await;
    let (rows, _) = prefetch_sp_credentials(&client).await;
    let (index, gap) = refresh_outdated_sp_index(&state, &client, "t1", read, &rows).await;
    assert_eq!(gap, None);
    let ids: Vec<&str> = index.iter().map(|sp| sp.id.as_str()).collect();
    assert_eq!(ids, ["sp-new"], "the fresh index, without the deleted one");
    server.verify().await;
}

/// One more read, never two: a principal the fresh index lacks as well, or a
/// second read that fails, is a gap. An index that was already incomplete is
/// not read again, since a capped one would miss rows on every run.
#[tokio::test]
async fn a_principal_the_second_index_read_lacks_is_a_gap() {
    const GAP: AuditCoverageGap = AuditCoverageGap::ServicePrincipalIndex;
    let live = || {
        serde_json::json!([
            live_row("sp-old", "old-app", serde_json::json!([])),
            live_row("sp-lost", "lost-app", planted_secret()),
        ])
    };
    let old_only = || index_page(serde_json::json!([{ "id": "sp-old", "appId": "old-app" }]));
    for (index, scans, before) in [
        (old_only(), 1, None),
        (wiremock::ResponseTemplate::new(403), 1, None),
        (old_only(), 0, Some(GAP)),
    ] {
        let (server, state) = tenant_with_an_old_index(live(), index, scans).await;
        let client = state.graph_for("t1");
        let (sps, _) = prefetch_sp_index(&state, &client, "t1").await;
        let (rows, _) = prefetch_sp_credentials(&client).await;
        let (sps, gap) =
            refresh_outdated_sp_index(&state, &client, "t1", (sps, before), &rows).await;
        assert_eq!(gap, Some(GAP));
        assert!(!run_is_cacheable(false, false, &[GAP]));
        // What was read still counts.
        assert_eq!(sps.len(), 1);
        server.verify().await;
    }
}

/// A transient roles read is a coverage gap: without it an app's unit-scoped
/// admin role loses its weight while the run looks complete (C1c).
#[tokio::test]
async fn a_transient_directory_roles_read_is_a_gap() {
    use wiremock::matchers::{method, path};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("GET"))
        .and(path("/v1.0/roleManagement/directory/roleAssignments"))
        .respond_with(wiremock::ResponseTemplate::new(503).insert_header("Retry-After", "0"))
        .mount(&server)
        .await;
    let client = crate::commands::test_support::mock_graph(&server);
    let (roles, gap) = prefetch_directory_roles(&client).await;
    assert!(roles.is_none());
    assert_eq!(gap, Some(AuditCoverageGap::DirectoryRoles));
}

/// The Conditional Access gap is dropped when no grant in a complete run
/// needed the read: the run is then whole (A3).
#[test]
fn ca_gap_is_dropped_when_no_grant_needed_it() {
    use super::run::retain_needed_ca_gap;
    let both = || {
        vec![
            AuditCoverageGap::ConditionalAccess,
            AuditCoverageGap::SignInActivity,
        ]
    };
    let mut plain = usage_item("app-1");
    plain.unscopable_grants.clear();
    let mut degraded = both();
    retain_needed_ca_gap(&mut degraded, &[plain.clone()], true);
    assert_eq!(degraded, vec![AuditCoverageGap::SignInActivity]);
    // A grant whose lock is unknown needed the read.
    let needed = usage_item("app-2");
    assert!(
        needed
            .unscopable_grants
            .iter()
            .any(|g| g.network_lock == azapptoolkit_core::conditional_access::NetworkLock::Unknown)
    );
    let mut degraded = both();
    retain_needed_ca_gap(&mut degraded, &[plain.clone(), needed], true);
    assert_eq!(degraded, both());
    // A run that didn't see everyone can't say no grant needed it.
    let mut degraded = both();
    retain_needed_ca_gap(&mut degraded, &[plain.clone()], false);
    assert_eq!(degraded, both());
    // Nor can one whose grant reads failed: the grants it missed may need it.
    for hidden in [
        AuditCoverageGap::GraphAppRoleAssignments,
        AuditCoverageGap::ServicePrincipalIndex,
        AuditCoverageGap::PermissionResolution,
    ] {
        let mut degraded = vec![AuditCoverageGap::ConditionalAccess, hidden];
        retain_needed_ca_gap(&mut degraded, &[plain.clone()], true);
        assert_eq!(
            degraded,
            vec![AuditCoverageGap::ConditionalAccess, hidden],
            "{hidden:?}"
        );
    }
}
