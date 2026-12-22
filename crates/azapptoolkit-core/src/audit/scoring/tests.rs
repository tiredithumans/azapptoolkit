//! Table-driven scoring tests (`super`), kept out of `scoring.rs` so the
//! production code reads in one pass. Each rule cites the legacy PowerShell
//! `file:line` it was ported from.

use std::collections::HashMap;

use super::*;
use crate::models::{
    Application, KeyCredential, PasswordCredential, ServicePrincipalLockConfiguration,
    VerifiedPublisher,
};
use jiff::{SignedDuration, Timestamp};

fn now() -> Timestamp {
    "2026-04-22T12:00:00Z".parse::<Timestamp>().unwrap()
}

fn base_app() -> Application {
    Application {
        id: "obj-1".into(),
        app_id: "app-1".into(),
        display_name: "Demo".into(),
        created_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        ..Default::default()
    }
}

fn base_sp() -> SpAuditInput {
    SpAuditInput {
        display_name: "Foreign App".into(),
        app_id: "app-f".into(),
        sp_object_id: "sp-1".into(),
        created_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        account_enabled: Some(true),
        app_owner_organization_id: Some("11111111-2222-3333-4444-555555555555".into()),
        service_principal_type: Some("Application".into()),
        disabled_by_microsoft_status: None,
    }
}

fn sp_perms(roles: &[&str]) -> AppPermissions {
    AppPermissions {
        app_role_grants: roles
            .iter()
            .map(|s| ResourcePermission::graph(*s))
            .collect(),
        ..Default::default()
    }
}

// ---- score_service_principal (SP-only principals: foreign enterprise
// apps, managed identities, orphaned SPs) --------------------------------

#[test]
fn sp_orgwide_mail_grant_scores_high_risk_with_scope_remediation() {
    let item = score_service_principal(&base_sp(), &sp_perms(&["Mail.ReadWrite"]), now());
    assert_eq!(item.risk_score, PTS_HIGH_RISK_APP_PERM);
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with(issue::ORG_WIDE_MAILBOX))
    );
    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::ScopeMailboxAccess)
        .expect("org-wide mail grant gets a scope-mailbox Fix");
    assert_eq!(fix.targets, vec!["Mail.ReadWrite".to_string()]);
    // Row identity is the SP object id; the owner tenant rides
    // `app_owner_organization_id`, not `publisher` (a publisher DOMAIN on app
    // rows — one column must not mean two things).
    assert_eq!(item.object_id, "sp-1");
    assert_eq!(item.publisher, None);
    assert_eq!(
        item.app_owner_organization_id.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(item.principal_kind, AuditPrincipalKind::ServicePrincipal);
}

#[test]
fn sp_scoped_mail_verdict_earns_reduced_weight_and_no_fix() {
    let mut perms = sp_perms(&["Mail.ReadWrite"]);
    perms.mail_scopes.insert(
        "Mail.ReadWrite".into(),
        MailPermissionScope::Scoped {
            scope_name: Some("azapptoolkit_app-f".into()),
            recipient_filter: None,
            group_count: Some(1),
            mechanism: ScopeMechanism::Rbac,
        },
    );
    let item = score_service_principal(&base_sp(), &perms, now());
    assert_eq!(item.risk_score, PTS_SCOPED_HIGH_RISK_MAIL);
    assert!(
        item.issues
            .iter()
            .any(|x| x.contains(issue::SCOPED_VIA_RBAC))
    );
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeMailboxAccess)
    );
}

#[test]
fn sp_orgwide_sharepoint_grant_gets_sites_selected_remediation() {
    let item = score_service_principal(&base_sp(), &sp_perms(&["Sites.Read.All"]), now());
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with(issue::ORG_WIDE_SHAREPOINT))
    );
    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::ScopeSharePointAccess)
        .expect("org-wide Sites grant gets a scope-SharePoint Fix");
    assert_eq!(fix.targets, vec!["Sites.Read.All".to_string()]);

    // Sites.Selected is the scoped model: advisory only, no Fix.
    let scoped = score_service_principal(&base_sp(), &sp_perms(&["Sites.Selected"]), now());
    assert!(
        scoped
            .issues
            .iter()
            .any(|x| x.starts_with(issue::SCOPED_SHAREPOINT))
    );
    assert!(scoped.remediations.is_empty());
}

#[test]
fn the_sharepoint_fix_is_offered_only_where_the_handler_can_confine_the_grant() {
    use crate::scoping::{MICROSOFT_GRAPH_APP_ID, OFFICE365_SHAREPOINT_ONLINE_APP_ID};
    // `Sites.*` lives on two resources, and only Graph's is confinable by
    // `convert_site_access_to_selected` (it resolves Sites.Selected on the
    // Graph SP and strips org-wide grants whose resource_id is Graph's).
    // Offering the Fix for the legacy resource would strip NOTHING and
    // leave the app org-wide while the audit re-scored it as confined.
    for (resource, value, expect_fix, marker) in [
        (
            MICROSOFT_GRAPH_APP_ID,
            "Sites.Read.All",
            true,
            issue::ORG_WIDE_SHAREPOINT,
        ),
        (
            MICROSOFT_GRAPH_APP_ID,
            "Sites.FullControl.All",
            true,
            issue::ORG_WIDE_SHAREPOINT,
        ),
        (
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            "Sites.Read.All",
            false,
            issue::UNCONFINABLE_SHAREPOINT,
        ),
        (
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            "Sites.FullControl.All",
            false,
            issue::UNCONFINABLE_SHAREPOINT,
        ),
    ] {
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::on(resource, value)],
            ..Default::default()
        };
        let item = score_service_principal(&base_sp(), &perms, now());
        assert!(
            item.issues.iter().any(|x| x.starts_with(marker)),
            "{resource} {value} must be reported under {marker}: {:?}",
            item.issues
        );
        assert_eq!(
            item.remediations
                .iter()
                .any(|r| r.kind == RemediationKind::ScopeSharePointAccess),
            expect_fix,
            "{resource} {value}: a Sites.Selected Fix must be offered only where it applies"
        );
    }
}

/// The healthy `SCOPED_SHAREPOINT` note asserts SharePoint reach is confined
/// AND knowable. Office 365 SharePoint Online exposes `Sites.Selected` too,
/// but the per-site grants this toolkit reads are Graph's — so a legacy
/// grant is unverifiable, and the bare `value == "Sites.Selected"` check
/// this replaces reported it as confirmed-scoped. Same class of bug as the
/// mailbox side's, which is gated positively and pinned three ways.
#[test]
fn the_scoped_sharepoint_note_requires_the_graph_resource() {
    use crate::scoping::{MICROSOFT_GRAPH_APP_ID, OFFICE365_SHAREPOINT_ONLINE_APP_ID};
    for (resource, expect_note) in [
        (MICROSOFT_GRAPH_APP_ID, true),
        (OFFICE365_SHAREPOINT_ONLINE_APP_ID, false),
    ] {
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::on(resource, "Sites.Selected")],
            ..Default::default()
        };
        let item = score_service_principal(&base_sp(), &perms, now());
        assert_eq!(
            item.issues
                .iter()
                .any(|x| x.starts_with(issue::SCOPED_SHAREPOINT)),
            expect_note,
            "{resource} Sites.Selected: the healthy note may be claimed only where the \
                 toolkit can actually inspect the per-site grants: {:?}",
            item.issues
        );
        // And neither resource may read as reaching every site: Sites.Selected
        // is excluded from `is_sharepoint_orgwide` by construction, so a
        // legacy grant must fall silent rather than into either org-wide
        // bucket.
        assert!(
            !item
                .issues
                .iter()
                .any(|x| x.starts_with(issue::ORG_WIDE_SHAREPOINT)
                    || x.starts_with(issue::UNCONFINABLE_SHAREPOINT)),
            "{resource} Sites.Selected must not be reported as org-wide: {:?}",
            item.issues
        );
    }
}

#[test]
fn an_unconfinable_sharepoint_grant_is_never_reported_as_org_wide_confinable() {
    use crate::scoping::OFFICE365_SHAREPOINT_ONLINE_APP_ID;
    // The two markers must stay disjoint: the frontend groups on
    // `starts_with`, so a legacy grant leaking into ORG_WIDE_SHAREPOINT
    // would pull it back into the "has a Fix" bucket.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::on(
            OFFICE365_SHAREPOINT_ONLINE_APP_ID,
            "Sites.Read.All",
        )],
        ..Default::default()
    };
    let item = score_service_principal(&base_sp(), &perms, now());
    assert!(
        !item
            .issues
            .iter()
            .any(|x| x.starts_with(issue::ORG_WIDE_SHAREPOINT))
    );
    assert!(
        !issue::UNCONFINABLE_SHAREPOINT.starts_with(issue::ORG_WIDE_SHAREPOINT),
        "the markers must not prefix-alias"
    );
}

#[test]
fn sp_disabled_and_consent_rules_apply() {
    let disabled = SpAuditInput {
        account_enabled: Some(false),
        ..base_sp()
    };
    let item = score_service_principal(&disabled, &sp_perms(&["User.Read.All"]), now());
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with("Service principal is disabled"))
    );
    assert_eq!(item.service_principal_enabled, Some(false));

    let mut perms = sp_perms(&[]);
    perms.has_admin_consent = true;
    perms.scope_values = vec!["Directory.AccessAsUser.All".into()];
    let consented = score_service_principal(&base_sp(), &perms, now());
    assert_eq!(consented.risk_score, PTS_ADMIN_CONSENT_DELEGATED);
    assert!(
        consented
            .issues
            .iter()
            .any(|x| x.starts_with(issue::HIGH_RISK_DELEGATED_PERMS))
    );
}

#[test]
fn sp_scoring_never_emits_credential_or_manifest_findings() {
    // Old SP + a redundant permission pair — the app path would raise the
    // stale-app and Rule-18 findings; the SP path must not (those judge the
    // application, in its home tenant; the SP's own credentials are Rule 28).
    let old = SpAuditInput {
        created_date_time: Some(now() - SignedDuration::from_hours(2000 * 24)),
        ..base_sp()
    };
    let item = score_service_principal(&old, &sp_perms(&["Mail.Read", "Mail.ReadWrite"]), now());
    assert_eq!(item.credential_status, CredentialStatus::Unknown);
    assert!(item.certificates.is_empty() && item.secrets.is_empty());
    assert!(!item.issues.iter().any(|x| x.contains("days ago")));
    assert!(
        !item
            .issues
            .iter()
            .any(|x| x.starts_with(issue::REDUNDANT_APP_PERMS))
    );
    assert!(item.remediations.iter().all(|r| matches!(
        r.kind,
        RemediationKind::ScopeMailboxAccess | RemediationKind::ScopeSharePointAccess
    )));
    // days_since_created still populates the column.
    assert_eq!(item.days_since_created, Some(2000));
}

#[test]
fn sp_principal_kind_follows_service_principal_type() {
    let mi = SpAuditInput {
        service_principal_type: Some("ManagedIdentity".into()),
        ..base_sp()
    };
    let item = score_service_principal(&mi, &sp_perms(&["User.Read.All"]), now());
    assert_eq!(item.principal_kind, AuditPrincipalKind::ManagedIdentity);
    let none = SpAuditInput {
        service_principal_type: None,
        ..base_sp()
    };
    let item = score_service_principal(&none, &sp_perms(&[]), now());
    assert_eq!(item.principal_kind, AuditPrincipalKind::ServicePrincipal);
}

#[test]
fn principal_kind_is_additive_on_the_wire() {
    // snake_case wire values, matching the rest of the AuditItem payload…
    assert_eq!(
        serde_json::to_string(&AuditPrincipalKind::ServicePrincipal).unwrap(),
        "\"service_principal\""
    );
    // …and absent-field JSON (a cached run from before the field existed)
    // deserializes as Application — the additive-only wire guarantee.
    let scored = score_application(&base_app(), None, &AppPermissions::default(), now());
    let mut v = serde_json::to_value(&scored).unwrap();
    v.as_object_mut().unwrap().remove("principal_kind");
    let item: AuditItem = serde_json::from_value(v).unwrap();
    assert_eq!(item.principal_kind, AuditPrincipalKind::Application);
}

#[test]
fn app_owner_organization_id_is_additive_on_the_wire() {
    // A cached SP row from before the field existed deserializes as `None`.
    let scored = score_service_principal(&base_sp(), &AppPermissions::default(), now());
    let mut v = serde_json::to_value(&scored).unwrap();
    assert!(v.get("app_owner_organization_id").is_some());
    v.as_object_mut()
        .unwrap()
        .remove("app_owner_organization_id");
    let item: AuditItem = serde_json::from_value(v).unwrap();
    assert_eq!(item.app_owner_organization_id, None);

    // An application row lives in this tenant: no owner-tenant value, and its
    // `publisher` is still the verified publisher domain.
    let app = Application {
        publisher_domain: Some("contoso.com".into()),
        ..base_app()
    };
    let item = score_application(&app, None, &AppPermissions::default(), now());
    assert_eq!(item.app_owner_organization_id, None);
    assert_eq!(item.publisher.as_deref(), Some("contoso.com"));
}

#[test]
fn clean_app_scores_zero() {
    let item = score_application(&base_app(), Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 0);
    assert_eq!(item.risk_level, RiskLevel::Low);
    assert!(item.issues.is_empty());
}

#[test]
fn one_high_risk_permission_adds_ten() {
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Directory.ReadWrite.All")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 10);
    assert_eq!(item.risk_level, RiskLevel::Medium);
}

#[test]
fn two_high_risk_permissions_adds_twenty() {
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Directory.ReadWrite.All"),
            ResourcePermission::graph("Mail.Send"),
        ],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 20);
    assert_eq!(item.risk_level, RiskLevel::High);
}

#[test]
fn medium_risk_permission_adds_five() {
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("User.Read.All")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 5);
}

#[test]
fn admin_consent_delegated_adds_five() {
    let perms = AppPermissions {
        scope_values: vec!["User.Read".into()],
        has_admin_consent: true,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 5);
}

#[test]
fn high_risk_delegated_permissions_surface_without_score() {
    // Rule 13. The pair `Directory.AccessAsUser.All` / `user_impersonation` is
    // ported from `Constants.ps1:104-130` and reported whenever requested. The
    // broad-reach prefixes (`Mail.`, `Files.`, `Sites.`, `Group.`, …) are
    // net-new (no PowerShell origin) and reported only when an admin consented
    // to the scope for every user — a user-consented delegated scope reaches
    // only that user's data. Consent unknown (`None`: the grants read failed)
    // falls back to the declared scopes rather than hiding them. Advisory only:
    // the legacy module weighted delegated perms only via the admin-consent
    // check (Rule 3), so no row adds score.
    //
    // Each row: (declared scopes, admin-consented scopes, scope, expect_issue).
    type Row = (
        &'static [&'static str],
        Option<&'static [&'static str]>,
        &'static str,
        bool,
    );
    let cases: &[Row] = &[
        // Consent unknown — the ported pair and the declared fallback.
        (
            &["Directory.AccessAsUser.All"],
            None,
            "Directory.AccessAsUser.All",
            true,
        ),
        (&["user_impersonation"], None, "user_impersonation", true),
        (&["User.Read"], None, "User.Read", false),
        (&["Mail.Read"], None, "Mail.Read", true),
        (&["Files.ReadWrite.All"], None, "Files.ReadWrite.All", true),
        (&["Sites.Read.All"], None, "Sites.Read.All", true),
        // The least-privilege SharePoint scope is never risky.
        (&["Sites.Selected"], None, "Sites.Selected", false),
        // Consent known, nothing admin-consented: broad scopes are only
        // declared (user-consentable), the ported pair still surfaces.
        (&["Mail.Read"], Some(&[]), "Mail.Read", false),
        (
            &["Files.ReadWrite.All"],
            Some(&[]),
            "Files.ReadWrite.All",
            false,
        ),
        (
            &["Directory.AccessAsUser.All"],
            Some(&[]),
            "Directory.AccessAsUser.All",
            true,
        ),
        (
            &["user_impersonation"],
            Some(&[]),
            "user_impersonation",
            true,
        ),
        // Admin-consented.
        (&["Mail.Read"], Some(&["Mail.Read"]), "Mail.Read", true),
        (
            &["Group.ReadWrite.All"],
            Some(&["Group.ReadWrite.All"]),
            "Group.ReadWrite.All",
            true,
        ),
        (
            &["Sites.Selected"],
            Some(&["Sites.Selected"]),
            "Sites.Selected",
            false,
        ),
        (&["User.Read"], Some(&["User.Read"]), "User.Read", false),
        // Consented but not declared (dynamic consent) still surfaces.
        (&[], Some(&["Mail.ReadWrite"]), "Mail.ReadWrite", true),
    ];
    for (declared, consented, scope, expect_issue) in cases {
        let perms = AppPermissions {
            scope_values: declared.iter().map(|v| v.to_string()).collect(),
            admin_consented_scopes: consented
                .map(|set| set.iter().map(|v| v.to_string()).collect()),
            ..Default::default()
        };
        let item = score_application(&base_app(), Some(true), &perms, now());
        // Advisory only — never changes the score.
        assert_eq!(
            item.risk_score, 0,
            "{scope} ({consented:?}) must not add score"
        );
        let surfaced = item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::HIGH_RISK_DELEGATED_PERMS) && i.contains(scope));
        assert_eq!(
            surfaced, *expect_issue,
            "issue mismatch for {scope} declared={declared:?} consented={consented:?}: {:?}",
            item.issues
        );
    }

    // An SP-only row's `scope_values` ARE its AllPrincipals grant set, so a
    // broad scope surfaces there without any `admin_consented_scopes`.
    let sp = AppPermissions {
        scope_values: vec!["Mail.Read".into()],
        ..Default::default()
    };
    let item = score_service_principal(&base_sp(), &sp, now());
    assert!(
        item.issues
            .iter()
            .any(|i| i == &format!("{} Mail.Read", issue::HIGH_RISK_DELEGATED_PERMS)),
        "{:?}",
        item.issues
    );
}

/// Rules 19 & 20 — external exposure. Table-driven over the axes that decide
/// whether the rule fires at all: the audience, and whether the app holds
/// anything worth reaching from outside.
#[test]
fn external_exposure_scores_only_reachable_multitenant_apps() {
    struct Case {
        name: &'static str,
        audience: Option<&'static str>,
        app_perms: bool,
        credentials: bool,
        expect_audience_issue: bool,
    }
    // A multi-tenant app with NOTHING to reach is not a finding: the audience
    // is a blast-radius multiplier, and flagging bare app shells would bury
    // the apps that actually hold permissions.
    let cases = [
        Case {
            name: "single-tenant with app permissions",
            audience: Some("AzureADMyOrg"),
            app_perms: true,
            credentials: false,
            expect_audience_issue: false,
        },
        Case {
            name: "multi-tenant holding nothing",
            audience: Some("AzureADMultipleOrgs"),
            app_perms: false,
            credentials: false,
            expect_audience_issue: false,
        },
        Case {
            name: "multi-tenant with app permissions",
            audience: Some("AzureADMultipleOrgs"),
            app_perms: true,
            credentials: false,
            expect_audience_issue: true,
        },
        Case {
            name: "multi-tenant with only a credential",
            audience: Some("AzureADMultipleOrgs"),
            app_perms: false,
            credentials: true,
            expect_audience_issue: true,
        },
        Case {
            name: "multi-tenant + personal accounts",
            audience: Some("AzureADandPersonalMicrosoftAccount"),
            app_perms: true,
            credentials: false,
            expect_audience_issue: true,
        },
        // Personal accounts only still reaches principals outside this directory.
        Case {
            name: "personal Microsoft accounts only",
            audience: Some("PersonalMicrosoftAccount"),
            app_perms: true,
            credentials: false,
            expect_audience_issue: true,
        },
        // An unrecognised audience must never INFLATE a score.
        Case {
            name: "unknown audience",
            audience: Some("SomethingNew"),
            app_perms: true,
            credentials: false,
            expect_audience_issue: false,
        },
        Case {
            name: "absent audience",
            audience: None,
            app_perms: true,
            credentials: false,
            expect_audience_issue: false,
        },
    ];

    for case in cases {
        let mut app = base_app();
        app.sign_in_audience = case.audience.map(str::to_string);
        if case.credentials {
            app.password_credentials = vec![PasswordCredential {
                key_id: "k1".into(),
                display_name: Some("secret".into()),
                start_date_time: Some(now() - SignedDuration::from_hours(24)),
                end_date_time: Some(now() + SignedDuration::from_hours(90 * 24)),
                ..Default::default()
            }];
        }
        let perms = AppPermissions {
            app_role_grants: if case.app_perms {
                vec![ResourcePermission::graph("User.Read.All")]
            } else {
                Vec::new()
            },
            ..Default::default()
        };
        let issues = score_application(&app, Some(true), &perms, now()).issues;
        let fired = issues
            .iter()
            .any(|i| i.starts_with(issue::MULTITENANT_AUDIENCE));
        assert_eq!(
            fired, case.expect_audience_issue,
            "{}: expected audience issue = {}, got {issues:?}",
            case.name, case.expect_audience_issue
        );
    }
}

/// Rule 19's wording names only the population the audience actually opens:
/// `PersonalMicrosoftAccount` is personal Microsoft accounts ONLY (no other
/// Entra directory can consent), so it must not claim "any Entra tenant". The
/// score is the same for all three — the grant is reachable from outside this
/// directory either way.
#[test]
fn external_exposure_names_only_the_population_the_audience_opens() {
    let cases: &[(&str, &str, Option<&str>, &str)] = &[
        (
            "AzureADMultipleOrgs",
            "from any Entra tenant,",
            Some("personal"),
            "Confirm this app is intended to be multi-tenant.",
        ),
        (
            "AzureADandPersonalMicrosoftAccount",
            "from any Entra tenant and personal Microsoft accounts",
            None,
            "Confirm this app is intended to be multi-tenant.",
        ),
        (
            "PersonalMicrosoftAccount",
            "from personal Microsoft accounts,",
            Some("Entra tenant"),
            "Confirm this app is intended to accept personal Microsoft accounts.",
        ),
    ];
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("User.Read.All")],
        ..Default::default()
    };
    for (audience, must_contain, must_not_contain, recommendation) in cases {
        let mut app = base_app();
        app.sign_in_audience = Some(audience.to_string());
        let item = score_application(&app, Some(true), &perms, now());
        let line = item
            .issues
            .iter()
            .find(|i| i.starts_with(issue::MULTITENANT_AUDIENCE))
            .unwrap_or_else(|| panic!("{audience}: no audience issue in {:?}", item.issues));
        assert!(line.contains(must_contain), "{audience}: {line}");
        if let Some(absent) = must_not_contain {
            assert!(
                !line.contains(absent),
                "{audience} must not mention {absent}: {line}"
            );
        }
        assert!(
            item.recommendations
                .iter()
                .any(|r| r.starts_with(recommendation)),
            "{audience}: {:?}",
            item.recommendations
        );
        assert_eq!(
            item.risk_score,
            PTS_MULTITENANT_EXPOSURE + PTS_UNVERIFIED_PUBLISHER + PTS_MEDIUM_RISK_APP_PERM,
            "{audience}: the wording changes, the score does not"
        );
    }
}

/// Publisher verification only matters where a foreign admin has to attribute
/// the app — so it rides the multi-tenant rule rather than firing on every
/// internal app.
#[test]
fn unverified_publisher_is_scored_only_alongside_multitenant_reach() {
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("User.Read.All")],
        ..Default::default()
    };
    let unverified = |audience: &str, publisher: Option<VerifiedPublisher>| {
        let mut app = base_app();
        app.sign_in_audience = Some(audience.to_string());
        app.verified_publisher = publisher;
        score_application(&app, Some(true), &perms, now())
    };

    // Single-tenant: never flagged, however unverified.
    let internal = unverified("AzureADMyOrg", None);
    assert!(
        !internal
            .issues
            .iter()
            .any(|i| i.starts_with(issue::UNVERIFIED_PUBLISHER))
    );

    // Multi-tenant + unverified: flagged, and scored above the audience alone.
    let exposed = unverified("AzureADMultipleOrgs", None);
    assert!(
        exposed
            .issues
            .iter()
            .any(|i| i.starts_with(issue::UNVERIFIED_PUBLISHER))
    );

    // Multi-tenant + verified: audience still flagged, publisher is not, and
    // the score is lower by exactly the publisher weight.
    let verified = unverified(
        "AzureADMultipleOrgs",
        Some(VerifiedPublisher {
            display_name: Some("Contoso Ltd".into()),
            verified_publisher_id: Some("1234567".into()),
            added_date_time: None,
        }),
    );
    assert!(
        !verified
            .issues
            .iter()
            .any(|i| i.starts_with(issue::UNVERIFIED_PUBLISHER))
    );
    assert_eq!(
        exposed.risk_score - verified.risk_score,
        PTS_UNVERIFIED_PUBLISHER,
    );

    // A publisher object with an EMPTY id is not verification.
    let empty_id = unverified(
        "AzureADMultipleOrgs",
        Some(VerifiedPublisher {
            display_name: Some("".into()),
            verified_publisher_id: Some(String::new()),
            added_date_time: None,
        }),
    );
    assert!(
        empty_id
            .issues
            .iter()
            .any(|i| i.starts_with(issue::UNVERIFIED_PUBLISHER)),
        "an empty verifiedPublisherId must not read as verified"
    );
}

#[test]
fn emitted_issue_markers_are_stable() {
    // Ties `score_application`'s issue strings to the `issue::*` constants the
    // UI facets match on: renaming a scorer string without updating the
    // constant (and the facet that reads it) fails here instead of silently
    // zeroing a facet. One app triggers the perm / org-wide / ownerless
    // markers at once.
    use crate::models::DirectoryObject;
    use crate::scoping::admin_unit::GLOBAL_ADMIN_ROLE_TEMPLATE_ID;
    let mut app = base_app();
    app.owners = Some(Vec::new()); // ownerless → NO_OWNERS
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Directory.ReadWrite.All"), // HIGH_RISK_APP_PERMS
            ResourcePermission::graph("Directory.Read.All"), // REDUNDANT_APP_PERMS (⊂ ReadWrite)
            ResourcePermission::graph("Mail.Read"),          // ORG_WIDE_MAILBOX
            ResourcePermission::graph("Sites.Read.All"),     // ORG_WIDE_SHAREPOINT
            ResourcePermission::graph("Sites.Selected"),     // SCOPED_SHAREPOINT
            ResourcePermission::graph("Files.ReadWrite.All"), // ORG_WIDE_FILES
            ResourcePermission::graph("CallRecords.Read.All"), // UNSCOPABLE_PRIVILEGED
        ],
        scope_values: vec!["Directory.AccessAsUser.All".into()], // HIGH_RISK_DELEGATED_PERMS
        directory_roles: Some(vec![
            tenant_role(GLOBAL_ADMIN_ROLE_TEMPLATE_ID), // PRIVILEGED_DIRECTORY_ROLES
            unit_role(HELPDESK_ADMIN_ROLE, "Finance"),  // UNIT_LIMITED_ADMIN_ROLES
        ]),
        ..Default::default()
    };
    let issues = score_application(&app, Some(true), &perms, now()).issues;
    let emits = |m: &str| issues.iter().any(|i| i.starts_with(m));
    for marker in [
        issue::HIGH_RISK_APP_PERMS,
        issue::HIGH_RISK_DELEGATED_PERMS,
        issue::ORG_WIDE_MAILBOX,
        issue::ORG_WIDE_SHAREPOINT,
        issue::ORG_WIDE_FILES,
        issue::SCOPED_SHAREPOINT,
        issue::NO_OWNERS,
        issue::REDUNDANT_APP_PERMS,
        issue::UNSCOPABLE_PRIVILEGED,
        issue::PRIVILEGED_DIRECTORY_ROLES,
        issue::UNIT_LIMITED_ADMIN_ROLES,
    ] {
        assert!(
            emits(marker),
            "scorer no longer emits {marker:?}: {issues:?}"
        );
    }

    // A single-owner app triggers SINGLE_OWNER.
    let mut solo = base_app();
    solo.owners = Some(vec![DirectoryObject {
        id: "o0".into(),
        display_name: None,
        user_principal_name: None,
        mail: None,
        odata_type: None,
    }]);
    let solo_issues =
        score_application(&solo, Some(true), &AppPermissions::default(), now()).issues;
    assert!(
        solo_issues
            .iter()
            .any(|i| i.starts_with(issue::SINGLE_OWNER)),
        "scorer no longer emits {:?}: {solo_issues:?}",
        issue::SINGLE_OWNER
    );

    // A confirmed-scoped mail permission's advisory contains SCOPED_VIA_RBAC.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Read".to_string(), scoped());
    let scoped_perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Read")],
        mail_scopes,
        ..Default::default()
    };
    let scoped_issues = score_application(&base_app(), Some(true), &scoped_perms, now()).issues;
    assert!(
        scoped_issues
            .iter()
            .any(|i| i.contains(issue::SCOPED_VIA_RBAC)),
        "scorer no longer emits {:?}: {scoped_issues:?}",
        issue::SCOPED_VIA_RBAC
    );

    // ...and the same permission confined by a legacy policy emits
    // LEGACY_MAILBOX_POLICY instead.
    let mut legacy_scopes = HashMap::new();
    legacy_scopes.insert("Mail.Read".to_string(), legacy_scoped());
    let legacy_perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Read")],
        mail_scopes: legacy_scopes,
        ..Default::default()
    };
    let legacy_issues = score_application(&base_app(), Some(true), &legacy_perms, now()).issues;
    assert!(
        legacy_issues
            .iter()
            .any(|i| i.starts_with(issue::LEGACY_MAILBOX_POLICY)),
        "scorer no longer emits {:?}: {legacy_issues:?}",
        issue::LEGACY_MAILBOX_POLICY
    );

    // Org-wide reach the toolkit cannot confine: its three markers feed the
    // Security workbench's two advisory groups (`unscopable_legacy_mailbox`,
    // `unconfinable_orgwide`), so they are pinned here like every sibling.
    // Kept off the first app so none of these shapes can mask the confinable
    // ORG_WIDE_* markers above.
    use crate::scoping::OFFICE365_SHAREPOINT_ONLINE_APP_ID;
    let unconfinable_perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::exchange_online("Mail.Read"), // UNSCOPABLE_LEGACY_MAILBOX
            ResourcePermission::graph("Mail.ReadWrite.Shared"), // UNCONFINABLE_MAILBOX
            ResourcePermission::on(OFFICE365_SHAREPOINT_ONLINE_APP_ID, "Sites.Read.All"), // UNCONFINABLE_SHAREPOINT
        ],
        ..Default::default()
    };
    let unconfinable_issues =
        score_application(&base_app(), Some(true), &unconfinable_perms, now()).issues;
    for marker in [
        issue::UNSCOPABLE_LEGACY_MAILBOX,
        issue::UNCONFINABLE_MAILBOX,
        issue::UNCONFINABLE_SHAREPOINT,
    ] {
        assert!(
            unconfinable_issues.iter().any(|i| i.starts_with(marker)),
            "scorer no longer emits {marker:?}: {unconfinable_issues:?}"
        );
    }

    // Rule 23: a grant the manifest does not declare. Its own app, so the
    // undeclared list can't ride along on any marker above.
    let undeclared_perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("User.Read.All")],
        undeclared_grants: vec![ResourcePermission::graph("User.Read.All")],
        ..Default::default()
    };
    let undeclared_issues =
        score_application(&base_app(), Some(true), &undeclared_perms, now()).issues;
    assert!(
        undeclared_issues
            .iter()
            .any(|i| i.starts_with(issue::GRANTED_NOT_DECLARED)),
        "scorer no longer emits {:?}: {undeclared_issues:?}",
        issue::GRANTED_NOT_DECLARED
    );
}

/// Net-new tier (no `Constants.ps1` line): each tier-0 value ALONE takes an app
/// to Critical, scoring the tier-0 weight only — never tier-0 + high — and the
/// line carries the `high_risk_perms` marker. Table-driven over the whole list
/// so a new entry is covered by construction.
#[test]
fn each_tier0_permission_alone_is_critical() {
    for value in TIER0_APP_PERMISSIONS {
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::graph(*value)],
            ..Default::default()
        };
        let app = score_application(&base_app(), Some(true), &perms, now());
        assert_eq!(
            app.risk_score, PTS_TIER0_APP_PERM,
            "{value}: {:?}",
            app.issues
        );
        assert_eq!(app.risk_level, RiskLevel::Critical, "{value}");
        let tier0_lines: Vec<&String> = app
            .issues
            .iter()
            .filter(|i| i.starts_with(issue::HIGH_RISK_APP_PERMS))
            .collect();
        assert_eq!(tier0_lines.len(), 1, "{value}: {:?}", app.issues);
        assert!(
            tier0_lines[0].contains("tier-0") && tier0_lines[0].contains(*value),
            "{value}: {tier0_lines:?}"
        );
        // SP-only rows run the same rule.
        let sp = score_service_principal(&base_sp(), &perms, now());
        assert_eq!(sp.risk_level, RiskLevel::Critical, "{value} (SP-only)");
    }
    // High-list values stay at the ported weight — below Critical alone.
    for value in ["Directory.ReadWrite.All", "Application.ReadWrite.OwnedBy"] {
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::graph(value)],
            ..Default::default()
        };
        let item = score_application(&base_app(), Some(true), &perms, now());
        assert_eq!(item.risk_score, PTS_HIGH_RISK_APP_PERM, "{value}");
        assert!(
            item.issues.iter().all(|i| !i.contains("tier-0")),
            "{value}: {:?}",
            item.issues
        );
    }
}

#[test]
fn ownership_rules_are_advisory_and_owner_aware() {
    use crate::models::DirectoryObject;
    let owners = |n: usize| {
        Some(
            (0..n)
                .map(|i| DirectoryObject {
                    id: format!("o{i}"),
                    display_name: None,
                    user_principal_name: None,
                    mail: None,
                    odata_type: None,
                })
                .collect::<Vec<_>>(),
        )
    };
    // (owners, expected issue substring or None) — advisory: never scores.
    let cases: [(Option<Vec<DirectoryObject>>, Option<&str>); 4] = [
        (None, None),                            // not fetched → skip
        (owners(0), Some("No owners assigned")), // ownerless
        (owners(1), Some("Single owner")),       // single owner
        (owners(2), None),                       // healthy
    ];
    for (owners, expect) in cases {
        let mut app = base_app();
        app.owners = owners;
        let item = score_application(&app, Some(true), &AppPermissions::default(), now());
        assert_eq!(item.risk_score, 0, "ownership rule must not add score");
        match expect {
            Some(sub) => assert!(
                item.issues.iter().any(|i| i.starts_with(sub)),
                "expected issue starting with {sub:?}, got {:?}",
                item.issues
            ),
            None => assert!(
                item.issues.is_empty(),
                "expected no issues, got {:?}",
                item.issues
            ),
        }
    }
}

#[test]
fn ownership_gap_offers_add_owner_remediation() {
    use crate::models::DirectoryObject;
    let owners = |n: usize| {
        Some(
            (0..n)
                .map(|i| DirectoryObject {
                    id: format!("o{i}"),
                    display_name: None,
                    user_principal_name: None,
                    mail: None,
                    odata_type: None,
                })
                .collect::<Vec<_>>(),
        )
    };
    // (owners, expected AddOwner label) — attaches exactly when Rule 14 fires.
    let cases: [(Option<Vec<DirectoryObject>>, Option<&str>); 4] = [
        (None, None), // not fetched → skip, like the issue
        (owners(0), Some("Add an owner")),
        (owners(1), Some("Add a second owner")),
        (owners(2), None), // healthy
    ];
    for (owners, expect) in cases {
        let mut app = base_app();
        app.owners = owners;
        let item = score_application(&app, Some(true), &AppPermissions::default(), now());
        let add_owner: Vec<_> = item
            .remediations
            .iter()
            .filter(|r| r.kind == RemediationKind::AddOwner)
            .collect();
        match expect {
            Some(label) => {
                assert_eq!(add_owner.len(), 1, "expected one AddOwner remediation");
                assert_eq!(add_owner[0].label, label);
                assert!(add_owner[0].targets.is_empty());
            }
            None => assert!(
                add_owner.is_empty(),
                "expected no AddOwner remediation, got {:?}",
                item.remediations
            ),
        }
    }

    // SP-only rows never get AddOwner (owners aren't audited there).
    let sp_item = score_service_principal(&base_sp(), &AppPermissions::default(), now());
    assert!(
        !sp_item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::AddOwner)
    );
}

#[test]
fn disable_sign_in_remediation_shape() {
    // Runner-attached (unused is a post-pass flag) — pin the action the
    // runner pushes so the frontend's kind-matching stays honest.
    let r = disable_sign_in_remediation();
    assert_eq!(r.kind, RemediationKind::DisableSignIn);
    assert_eq!(r.label, "Disable sign-in");
    assert!(r.detail.contains("reversible"));
    assert!(r.targets.is_empty());
}

fn scoped() -> MailPermissionScope {
    MailPermissionScope::Scoped {
        scope_name: Some("azapptoolkit_app-1".into()),
        recipient_filter: Some("MemberOfGroup -eq 'CN=Shared,DC=x'".into()),
        group_count: Some(1),
        mechanism: ScopeMechanism::Rbac,
    }
}

/// The same confinement, via the deprecated Application Access Policy — the
/// verdict `aap_verdict_for` produces for a `RestrictAccess` policy.
fn legacy_scoped() -> MailPermissionScope {
    MailPermissionScope::Scoped {
        scope_name: Some("Sales Mailboxes".into()),
        recipient_filter: None,
        group_count: None,
        mechanism: ScopeMechanism::LegacyApplicationAccessPolicy,
    }
}

#[test]
fn legacy_policy_scoping_is_its_own_finding_with_a_migrate_fix() {
    // A `RestrictAccess` Application Access Policy really does confine the
    // grant, so the permission keeps the REDUCED scoped weight — this is not
    // an org-wide finding and must not be reported as one. What it is, is a
    // deprecated mechanism: its own advisory + the migration fix.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Send".to_string(), legacy_scoped());
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Send")],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());

    assert_eq!(item.risk_score, PTS_SCOPED_HIGH_RISK_MAIL);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::LEGACY_MAILBOX_POLICY)),
        "legacy-policy scoping must raise its own finding: {:?}",
        item.issues
    );
    // It is confined, so neither the org-wide finding nor the healthy
    // "scoped via RBAC" positive applies — the latter would demote the row
    // into the collapsed Healthy section and hide the migration.
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
        "legacy-scoped access is not org-wide: {:?}",
        item.issues
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.contains(issue::SCOPED_VIA_RBAC)),
        "the legacy advisory must not carry the RBAC marker: {:?}",
        item.issues
    );

    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::MigrateApplicationAccessPolicy)
        .expect("legacy-policy scoping gets the migrate fix");
    assert_eq!(fix.targets, vec!["Mail.Send".to_string()]);
    // Scoping it again is not the remedy — the policy already confines it.
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeMailboxAccess)
    );
}

#[test]
fn rbac_and_legacy_scopes_on_one_app_split_into_both_findings() {
    // Migration is per app, but an app can hold one permission already
    // migrated to RBAC and another still on the policy (a partial migration
    // that kept the policy). Each permission must land under its own
    // mechanism's finding, and only the legacy values ride the fix.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Send".to_string(), scoped());
    mail_scopes.insert("Mail.Read".to_string(), legacy_scoped());
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.Send"),
            ResourcePermission::graph("Mail.Read"),
        ],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());

    let issue_with = |m: &str| {
        item.issues
            .iter()
            .find(|i| i.starts_with(m))
            .unwrap_or_else(|| panic!("no issue {m:?}: {:?}", item.issues))
    };
    assert!(issue_with(issue::LEGACY_MAILBOX_POLICY).contains("Mail.Read"));
    assert!(!issue_with(issue::LEGACY_MAILBOX_POLICY).contains("Mail.Send"));
    assert!(issue_with("Mailbox access scoped via RBAC for Applications:").contains("Mail.Send"));

    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::MigrateApplicationAccessPolicy)
        .expect("migrate fix");
    assert_eq!(fix.targets, vec!["Mail.Read".to_string()]);
}

#[test]
fn legacy_policy_scoping_applies_to_sp_only_principals_too() {
    // A foreign enterprise app / managed identity confined by a policy is
    // the same finding with the same fix: the migration is keyed on appId
    // and works from granted roles, so it needs no local application.
    let mut perms = sp_perms(&["Mail.ReadWrite"]);
    perms
        .mail_scopes
        .insert("Mail.ReadWrite".into(), legacy_scoped());
    let item = score_service_principal(&base_sp(), &perms, now());
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::LEGACY_MAILBOX_POLICY))
    );
    assert!(
        item.remediations
            .iter()
            .any(|r| r.kind == RemediationKind::MigrateApplicationAccessPolicy)
    );
}

#[test]
fn scoped_mail_permission_uses_reduced_weight() {
    // Mail.Send is high-risk (+10 org-wide). Confirmed scoped via Exchange
    // RBAC ⇒ reduced to PTS_SCOPED_HIGH_RISK_MAIL (+3), and Rule 11 emits the
    // positive "scoped" note instead of the org-wide advisory.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Send".to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Send")],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_SCOPED_HIGH_RISK_MAIL);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("High-risk mailbox permissions scoped via RBAC"))
    );
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("Mailbox access scoped via RBAC for Applications:"))
    );
    // No org-wide advisory once it's scoped.
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with("Organization-wide mailbox access"))
    );
}

#[test]
fn ews_full_access_as_app_is_high_risk_org_wide_mailbox_reach() {
    // `full_access_as_app` grants full access to EVERY mailbox in the tenant —
    // strictly broader than Mail.ReadWrite. It scored ZERO before: it is named
    // nothing like a mail permission, so Rule 11's `Mail.*`/`MailboxSettings.*`
    // prefix filter never saw it, and the risk tables only listed Graph names.
    // The result was the tenant's most dangerous mailbox grant raising no
    // finding and offering no fix.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::exchange_online(
            crate::scoping::EWS_FULL_ACCESS_AS_APP,
        )],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_HIGH_RISK_APP_PERM);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
        "must raise the org-wide mailbox finding: {:?}",
        item.issues
    );
    // ...and it IS scopable (via `Application EWS.AccessAsApp`), so the
    // one-click fix must be attached and must name it as the target.
    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::ScopeMailboxAccess)
        .expect("ScopeMailboxAccess remediation");
    assert_eq!(fix.targets, vec![crate::scoping::EWS_FULL_ACCESS_AS_APP]);
}

#[test]
fn an_rbac_scoped_ews_grant_earns_the_reduced_weight() {
    // The consumer half of the EWS fix: once the resolver keys a verdict under
    // `full_access_as_app` (see `the_ews_scope_is_resolved_not_short_circuited`
    // in the command layer), `scope_mechanism` — which already passes the
    // resource gate for (Office 365 Exchange Online, full_access_as_app) —
    // must find it and apply the scoped weight. It scored full org-wide weight
    // before because the key never arrived.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert(crate::scoping::EWS_FULL_ACCESS_AS_APP.to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::exchange_online(
            crate::scoping::EWS_FULL_ACCESS_AS_APP,
        )],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_SCOPED_HIGH_RISK_MAIL);
    assert!(
        item.issues
            .iter()
            .any(|i| i.contains(issue::SCOPED_VIA_RBAC)),
        "a scoped EWS grant is the healthy RBAC verdict: {:?}",
        item.issues
    );
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeMailboxAccess),
        "already scoped — nothing to fix"
    );
}

#[test]
fn newer_rbac_scopable_mailbox_grants_are_scored_and_offered_the_scope_fix() {
    // The risk tables mirror `Constants.ps1:104-130`; every entry here is
    // net-new, from Learn's RBAC-for-Applications "Supported Application
    // Roles" table
    // (https://learn.microsoft.com/exchange/permissions-exo/application-rbac#supported-application-roles).
    // Before: an org-wide `Mail-Advanced.ReadWrite.All` — create, read, update
    // and delete every email in every mailbox, non-draft bodies included —
    // scored ZERO and raised no finding, because the advisory's name test knew
    // only `Mail.`/`MailboxSettings.`/`Calendars.`/`Contacts.` and no risk
    // table listed it. Write/export variants are high like `Mail.ReadWrite`,
    // read variants medium like `Mail.Read`.
    let cases: &[(&str, u32)] = &[
        ("MailboxItem.ReadWrite.All", PTS_HIGH_RISK_APP_PERM),
        ("MailboxItem.Export.All", PTS_HIGH_RISK_APP_PERM),
        ("MailboxItem.ImportExport.All", PTS_HIGH_RISK_APP_PERM),
        ("MailboxFolder.ReadWrite.All", PTS_HIGH_RISK_APP_PERM),
        ("Mail-Advanced.ReadWrite.All", PTS_HIGH_RISK_APP_PERM),
        ("MailboxItem.Read.All", PTS_MEDIUM_RISK_APP_PERM),
        ("MailboxFolder.Read.All", PTS_MEDIUM_RISK_APP_PERM),
        // Advisory only, deliberately: UserConfiguration objects are not
        // mailbox content, so the grant enters the org-wide finding (and gets
        // the fix) but carries no weight.
        ("MailboxConfigItem.Read", 0),
    ];
    for (value, points) in cases {
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::graph(*value)],
            ..Default::default()
        };
        let item = score_application(&base_app(), Some(true), &perms, now());
        assert_eq!(item.risk_score, *points, "{value} weight");
        assert!(
            item.issues
                .iter()
                .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
            "{value} must raise the org-wide mailbox finding: {:?}",
            item.issues
        );
        assert!(
            !item
                .issues
                .iter()
                .any(|i| i.starts_with(issue::UNCONFINABLE_MAILBOX)),
            "{value} IS confinable — RBAC exposes a role for it: {:?}",
            item.issues
        );
        let fix = item
            .remediations
            .iter()
            .find(|r| r.kind == RemediationKind::ScopeMailboxAccess)
            .unwrap_or_else(|| panic!("{value} must offer the ScopeMailboxAccess fix"));
        assert_eq!(fix.targets, vec![*value]);
    }
}

#[test]
fn graph_calendar_contacts_and_mailbox_settings_grants_raise_the_mailbox_finding() {
    // Rule 11, ported from `Resource-Analysis.ps1::Add-ExchangePermissionAnalysis`,
    // end to end through `score_application`. A narrower `Mail.` /
    // `MailboxSettings.`-only name test once dropped Graph `Calendars.*` and
    // `Contacts.*` grants out of the mailbox advisory entirely (see the
    // `scoping.rs` role-map doc); that regression was pinned only there.
    // Weights: `Calendars.*` is the ported medium tier (`Constants.ps1:123-130`);
    // `Contacts.Read` / `MailboxSettings.Read` are the net-new medium read halves
    // of the high-weighted `Contacts.ReadWrite` / `MailboxSettings.ReadWrite`.
    let cases: &[(&str, u32)] = &[
        ("Calendars.Read", PTS_MEDIUM_RISK_APP_PERM),
        ("Calendars.ReadWrite", PTS_MEDIUM_RISK_APP_PERM),
        ("Contacts.Read", PTS_MEDIUM_RISK_APP_PERM),
        ("Contacts.ReadWrite", PTS_HIGH_RISK_APP_PERM),
        ("MailboxSettings.Read", PTS_MEDIUM_RISK_APP_PERM),
        ("MailboxSettings.ReadWrite", PTS_HIGH_RISK_APP_PERM),
    ];
    for (value, points) in cases {
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::graph(*value)],
            ..Default::default()
        };
        let item = score_application(&base_app(), Some(true), &perms, now());
        assert_eq!(item.risk_score, *points, "{value} weight");
        assert!(
            item.issues
                .iter()
                .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
            "{value} must raise the org-wide mailbox finding: {:?}",
            item.issues
        );
        assert!(
            !item
                .issues
                .iter()
                .any(|i| i.starts_with(issue::UNCONFINABLE_MAILBOX)),
            "{value} on Graph IS confinable by RBAC for Applications: {:?}",
            item.issues
        );
        let fix = item
            .remediations
            .iter()
            .find(|r| r.kind == RemediationKind::ScopeMailboxAccess)
            .unwrap_or_else(|| panic!("{value} must offer the ScopeMailboxAccess fix"));
        assert_eq!(fix.targets, vec![*value]);
    }
}

#[test]
fn newer_rbac_scopable_mailbox_grants_earn_the_reduced_scoped_weight() {
    // Once confined, the newer roles take the same scoped path as `Mail.Send`.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("MailboxItem.ReadWrite.All".to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("MailboxItem.ReadWrite.All")],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_SCOPED_HIGH_RISK_MAIL);
    assert!(
        item.issues
            .iter()
            .any(|i| i.contains(issue::SCOPED_VIA_RBAC)),
        "{:?}",
        item.issues
    );
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeMailboxAccess)
    );
}

#[test]
fn a_scoped_graph_mail_verdict_never_covers_its_legacy_exchange_namesake() {
    // Both Microsoft Graph and the legacy Office 365 Exchange Online resource
    // expose a `Mail.Read`. Only Graph's is confinable by RBAC for
    // Applications. Keyed on the value alone, the Graph row's "scoped" verdict
    // was borrowed by the legacy row — so a genuinely org-wide grant dropped
    // out of the mailbox findings and scored at the reduced scoped weight.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Read".to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.Read"),
            ResourcePermission::exchange_online("Mail.Read"),
        ],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());

    // The Graph one earns the reduced weight; the legacy one keeps full weight.
    assert_eq!(
        item.risk_score,
        PTS_SCOPED_MEDIUM_RISK_MAIL + PTS_MEDIUM_RISK_APP_PERM
    );
    // The legacy grant is called out under its OWN finding — RBAC cannot
    // confine it, so it must not appear under the scopable org-wide heading...
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::UNSCOPABLE_LEGACY_MAILBOX)),
        "legacy grant must raise its own finding: {:?}",
        item.issues
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
        "nothing scopable is org-wide here: {:?}",
        item.issues
    );
    // ...and must NOT get a "Scope…" button that could never be honoured.
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeMailboxAccess),
        "an unscopable legacy grant must offer no scoping fix"
    );
}

#[test]
fn scope_mailbox_fix_is_offered_only_where_rbac_can_actually_confine() {
    // The remediation gate is the POSITIVE `is_scopable_exchange_resource_permission`
    // test. The negation of the legacy test used to stand in for it, which
    // let three unscopable shapes through into a Fix the handler could never
    // apply: a `None` resource, a resource this build doesn't map, and a
    // mail-named Graph permission outside the mapped role set.
    let unresolved = |value: &str| ResourcePermission {
        resource_app_id: None,
        value: value.to_string(),
    };
    // (grant, expects_scope_fix, expected issue prefix)
    let cases: Vec<(ResourcePermission, bool, &str)> = vec![
        (
            ResourcePermission::graph("Mail.Read"),
            true,
            issue::ORG_WIDE_MAILBOX,
        ),
        (
            ResourcePermission::exchange_online(crate::scoping::EWS_FULL_ACCESS_AS_APP),
            true,
            issue::ORG_WIDE_MAILBOX,
        ),
        (
            ResourcePermission::exchange_online("Mail.Read"),
            false,
            issue::UNSCOPABLE_LEGACY_MAILBOX,
        ),
        (unresolved("Mail.Read"), false, issue::UNCONFINABLE_MAILBOX),
        (
            ResourcePermission::on("11111111-2222-3333-4444-555555555555", "Mail.Read"),
            false,
            issue::UNCONFINABLE_MAILBOX,
        ),
        (
            ResourcePermission::graph("Mail.ReadWrite.Shared"),
            false,
            issue::UNCONFINABLE_MAILBOX,
        ),
    ];

    for (grant, expects_fix, expected_issue) in cases {
        let label = format!("{:?}/{}", grant.resource_app_id, grant.value);
        let perms = AppPermissions {
            app_role_grants: vec![grant],
            ..Default::default()
        };
        let item = score_application(&base_app(), Some(true), &perms, now());
        let has_fix = item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeMailboxAccess);
        assert_eq!(
            has_fix, expects_fix,
            "ScopeMailboxAccess offered={has_fix} for {label}, expected {expects_fix}: {:?}",
            item.remediations
        );
        assert!(
            item.issues.iter().any(|i| i.starts_with(expected_issue)),
            "{label} must raise {expected_issue:?}: {:?}",
            item.issues
        );
    }
}

#[test]
fn unconfinable_mailbox_reach_is_not_reported_as_a_legacy_grant() {
    // "Remove these legacy Office 365 Exchange Online grants" is actively
    // wrong advice for a permission whose resource merely failed to resolve,
    // so the two unconfinable buckets must stay distinct findings.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission {
            resource_app_id: None,
            value: "Mail.Read".to_string(),
        }],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::UNSCOPABLE_LEGACY_MAILBOX)),
        "an unresolved resource is not a legacy Office 365 grant: {:?}",
        item.issues
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
        "and it must not join the scopable org-wide bucket either: {:?}",
        item.issues
    );
}

#[test]
fn a_surviving_legacy_namesake_keeps_the_narrower_permission_redundant() {
    // Redundancy asks whether a broader held permission already covers a
    // narrower one. `Mail.ReadWrite` scoped on Graph would normally stop
    // covering `Mail.Read` — but an unscopable legacy `Mail.ReadWrite` still
    // reaches every mailbox, so the coverage (and the redundancy) survives.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.ReadWrite".to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.ReadWrite"),
            ResourcePermission::exchange_online("Mail.ReadWrite"),
            ResourcePermission::graph("Mail.Read"),
        ],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::REDUNDANT_APP_PERMS)),
        "Mail.Read is still covered by the unconfined legacy Mail.ReadWrite: {:?}",
        item.issues
    );
}

#[test]
fn medium_scoped_mail_permission_uses_reduced_weight() {
    // Mail.Read is medium-risk (+5 org-wide) → +2 when scoped.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Read".to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Read")],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_SCOPED_MEDIUM_RISK_MAIL);
}

#[test]
fn org_wide_and_unknown_verdicts_keep_full_weight() {
    // A scopable mail perm that resolved to OrgWide or Unknown must score
    // exactly like the unresolved (empty-map) case — never under-report.
    for verdict in [MailPermissionScope::OrgWide, MailPermissionScope::Unknown] {
        let mut mail_scopes = HashMap::new();
        mail_scopes.insert("Mail.Send".to_string(), verdict.clone());
        let perms = AppPermissions {
            app_role_grants: vec![ResourcePermission::graph("Mail.Send")],
            mail_scopes,
            ..Default::default()
        };
        let item = score_application(&base_app(), Some(true), &perms, now());
        assert_eq!(
            item.risk_score, PTS_HIGH_RISK_APP_PERM,
            "verdict {verdict:?}"
        );
        assert!(
            item.issues
                .iter()
                .any(|i| i.starts_with("Organization-wide mailbox access"))
        );
    }
}

#[test]
fn scoped_only_reduces_the_scoped_permission() {
    // Mail.Send scoped (+3) but Directory.ReadWrite.All is not a mail perm
    // and keeps full weight (+10) → 13. Confirms scoping is per-permission,
    // not all-or-nothing.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Send".to_string(), scoped());
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.Send"),
            ResourcePermission::graph("Directory.ReadWrite.All"),
        ],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(
        item.risk_score,
        PTS_SCOPED_HIGH_RISK_MAIL + PTS_HIGH_RISK_APP_PERM
    );
}

/// A rich app that triggers most scoring + advisory rules at once: used by
/// the characterization tests to pin the exact ordered issues /
/// recommendations / remediations before the rule-extraction refactor.
fn rich_app() -> Application {
    let n = now();
    Application {
        id: "obj-rich".into(),
        app_id: "app-rich".into(),
        display_name: "Rich".into(),
        created_date_time: Some(n - SignedDuration::from_hours(400 * 24)), // stale (>90d)
        owners: Some(vec![]),                                              // no owners
        service_principal_lock_configuration: None,                        // lock off
        is_fallback_public_client: Some(true),                             // public-client flows
        password_credentials: vec![
            PasswordCredential {
                key_id: "k-exp".into(),
                display_name: Some("expired".into()),
                start_date_time: Some(n - SignedDuration::from_hours(800 * 24)),
                end_date_time: Some(n - SignedDuration::from_hours(5 * 24)), // expired
                ..Default::default()
            },
            PasswordCredential {
                key_id: "k-act".into(),
                display_name: Some("active-long".into()),
                start_date_time: Some(n - SignedDuration::from_hours(200 * 24)),
                end_date_time: Some(n + SignedDuration::from_hours(200 * 24)), // active, 400d span > 365 = long-lived
                ..Default::default()
            },
        ],
        ..Default::default()
    }
}

fn rich_perms() -> AppPermissions {
    AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Directory.ReadWrite.All"), // high
            ResourcePermission::graph("Mail.ReadWrite"),          // high + org-wide mailbox
            ResourcePermission::graph("Mail.Read"), // medium + mailbox; redundant (covered by Mail.ReadWrite)
            ResourcePermission::graph("Sites.ReadWrite.All"), // high + org-wide SharePoint
            ResourcePermission::graph("User.Read.All"), // medium
        ],
        scope_values: vec!["Directory.AccessAsUser.All".into()], // high-risk delegated
        has_admin_consent: true,
        ..Default::default()
    }
}

/// A second scenario covering the branches the rich app's mutual exclusions
/// skip: scoped (not org-wide) mail, all-credentials-expiring-soon, single
/// owner, and the Sites.Selected scoped-SharePoint note.
fn scoped_app() -> Application {
    let n = now();
    Application {
        id: "obj-scoped".into(),
        app_id: "app-scoped".into(),
        display_name: "Scoped".into(),
        created_date_time: Some(n - SignedDuration::from_hours(10 * 24)), // fresh (not stale)
        owners: Some(vec![crate::models::DirectoryObject::default()]),    // single owner
        service_principal_lock_configuration: Some(ServicePrincipalLockConfiguration {
            is_enabled: Some(true),
            all_properties: Some(true),
            ..Default::default()
        }),
        password_credentials: vec![PasswordCredential {
            key_id: "k-soon".into(),
            display_name: Some("soon".into()),
            start_date_time: Some(n - SignedDuration::from_hours(30 * 24)),
            end_date_time: Some(n + SignedDuration::from_hours(7 * 24)), // expiring soon, none active
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn scoped_perms() -> AppPermissions {
    let mut mail_scopes = std::collections::HashMap::new();
    mail_scopes.insert(
        "Mail.ReadWrite".to_string(),
        MailPermissionScope::Scoped {
            scope_name: Some("azapptoolkit_x".into()),
            recipient_filter: None,
            group_count: None,
            mechanism: ScopeMechanism::Rbac,
        },
    );
    AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.ReadWrite"),
            ResourcePermission::graph("Sites.Selected"),
        ],
        mail_scopes,
        ..Default::default()
    }
}

fn as_strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

// ---- score_application characterization (Q-H1) -------------------------
// These snapshot the ENTIRE pipeline output — exact issue / recommendation
// text AND order, plus remediation kinds — for two scenarios chosen to hit
// (between them) every rule branch. The per-rule tests below pin individual
// contributions; these pin how they compose and order, so the rule
// extraction is provably behavior-preserving. A deliberate wording change
// updates the snapshot; an accidental reorder/edit fails the test.

#[test]
fn characterizes_full_output_for_a_rich_app() {
    let item = score_application(&rich_app(), Some(false), &rich_perms(), now());
    assert_eq!(item.risk_score, 56);
    assert_eq!(item.risk_level, RiskLevel::Critical);
    // The exported column: 5 app roles + 1 delegated scope.
    assert_eq!(item.permission_count, 6);
    assert_eq!(
        as_strs(&item.issues),
        vec![
            "High-risk application permissions: Directory.ReadWrite.All, Mail.ReadWrite, Sites.ReadWrite.All",
            "Medium-risk application permissions: Mail.Read, User.Read.All",
            "Admin consent granted for delegated permissions",
            "Service principal is disabled",
            "Mixed credential status: expired are expired but 1 credentials are active",
            "Long-lived secrets (>1 year): expired, active-long",
            "Application created 400 days ago - consider if still needed",
            "Organization-wide mailbox access: Mail.ReadWrite, Mail.Read",
            "Organization-wide SharePoint access: Sites.ReadWrite.All",
            "High-risk delegated permissions: Directory.AccessAsUser.All",
            "No built-in scoping: Directory.ReadWrite.All — Microsoft offers no way to narrow these, so each reaches the whole tenant",
            "No owners assigned — ownership/accountability gap",
            "App instance property lock is not fully enabled — credentials could be added to the service principal to abuse its permissions",
            "Public client flows are enabled and credentials are present — if this app is used only as a public/installed client, the credentials should be removed",
            "Uses client secret(s) — less secure than certificates or federated credentials",
            "Redundant application permissions: Mail.Read on Microsoft Graph (covered by Mail.ReadWrite), User.Read.All on Microsoft Graph (covered by Directory.ReadWrite.All)",
        ]
    );
    assert_eq!(
        as_strs(&item.recommendations),
        vec![
            "Review necessity of high-risk permissions and consider principle of least privilege",
            "Review delegated permissions with admin consent - consider user consent where appropriate",
            "Enable service principal if application is actively used",
            "Remove expired credentials to clean up authentication configuration",
            "Consider shorter credential lifespans and automated rotation",
            "Review application usage and consider removal if no longer needed",
            "Scope mailbox access to specific mailboxes using RBAC for Applications",
            "Restrict SharePoint access to specific sites using Sites.Selected",
            "Review high-risk delegated permissions; prefer narrowly-scoped delegated permissions and user consent where appropriate",
            "Remove any the app doesn't need; for the rest, review the safeguards around it (a Conditional Access network lock, certificate-only credentials, owners)",
            "Assign at least one owner so the application has clear accountability",
            "Enable the app instance property lock for all sensitive properties (servicePrincipalLockConfiguration) — especially for multitenant apps, where a foreign tenant's admin could otherwise add credentials to the service principal",
            "If this app is used only as a public/installed client, remove its client secrets/certificates — public clients authenticate without app credentials. (A confidential app that merely allows public-client flows can keep them.)",
            "Prefer a certificate or federated identity credential over client secrets where possible",
            "Remove redundant narrower permissions — a broader permission the app holds already grants the same access",
            "Narrower alternatives exist if the broader capability is unused: Directory.ReadWrite.All → Directory.Read.All / User.Read.All / Group.Read.All / …; Mail.ReadWrite → Mail.Read / Mail.ReadBasic / Mail.ReadBasic.All; Mail.Read → Mail.ReadBasic / Mail.ReadBasic.All; Sites.ReadWrite.All → Sites.Read.All; User.Read.All → User.ReadBasic.All",
        ]
    );
    assert_eq!(
        item.remediations.iter().map(|r| r.kind).collect::<Vec<_>>(),
        vec![
            RemediationKind::RemoveExpiredCredentials,
            RemediationKind::ScopeMailboxAccess,
            RemediationKind::ScopeSharePointAccess,
            RemediationKind::RemoveRedundantPermissions,
            RemediationKind::AddOwner,
        ]
    );
}

#[test]
fn characterizes_scoped_and_expiring_branches() {
    let item = score_application(&scoped_app(), Some(true), &scoped_perms(), now());
    assert_eq!(item.risk_score, 6);
    assert_eq!(
        as_strs(&item.issues),
        vec![
            "High-risk mailbox permissions scoped via RBAC for Applications (reduced risk): Mail.ReadWrite",
            "All credentials expiring soon: soon",
            "Mailbox access scoped via RBAC for Applications: Mail.ReadWrite",
            "SharePoint access scoped to selected sites: Sites.Selected",
            "Single owner — vulnerable to owner departure",
            "Uses client secret(s) — less secure than certificates or federated credentials",
        ]
    );
    // NOTE: no "Narrower alternatives exist …" line for `Mail.ReadWrite`,
    // and that is the point of this fixture. The grant is confined via RBAC
    // for Applications (the issues above say so), so the broader capability
    // is not org-wide and a downgrade pointer is advice for a problem the
    // operator has already solved by another mechanism.
    // `rule_downgrade_pointers` used to read resource-stripped values and
    // had no way to know.
    assert_eq!(
        as_strs(&item.recommendations),
        vec![
            "Plan credential renewal for expiring certificates/secrets",
            "Assign a second owner to avoid losing management access if the sole owner leaves",
            "Prefer a certificate or federated identity credential over client secrets where possible",
        ]
    );
    assert_eq!(
        item.remediations.iter().map(|r| r.kind).collect::<Vec<_>>(),
        vec![RemediationKind::AddOwner],
        "no expired creds, no org-wide mailbox/SharePoint, no redundancy — only the single-owner AddOwner fix"
    );
}

#[test]
fn empty_mail_scopes_is_byte_for_byte_original_behavior() {
    // The default (scoping not resolved) must not change any score: Mail.Send
    // stays at the full high-risk weight with the org-wide advisory.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Send")],
        ..Default::default()
    };
    assert!(perms.mail_scopes.is_empty());
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_HIGH_RISK_APP_PERM);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("Organization-wide mailbox access"))
    );
}

#[test]
fn disabled_sp_adds_two() {
    let item = score_application(&base_app(), Some(false), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 2);
    assert!(
        item.issues
            .iter()
            .any(|i| i.contains("Service principal is disabled"))
    );
}

#[test]
fn all_creds_expired_adds_eight() {
    let mut app = base_app();
    app.password_credentials = vec![PasswordCredential {
        key_id: "k1".into(),
        display_name: Some("s1".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(200 * 24)),
        end_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        ..Default::default()
    }];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 8);
    assert_eq!(item.credential_status, CredentialStatus::Expired);
}

#[test]
fn expired_creds_offer_remove_remediation() {
    // A clean app exposes no remediation.
    let clean = score_application(&base_app(), Some(true), &AppPermissions::default(), now());
    assert!(clean.remediations.is_empty());

    // An app with two expired secrets offers exactly one remove-expired fix.
    let mut app = base_app();
    app.password_credentials = vec![
        PasswordCredential {
            key_id: "k1".into(),
            display_name: Some("old-a".into()),
            end_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
            ..Default::default()
        },
        PasswordCredential {
            key_id: "k2".into(),
            display_name: Some("old-b".into()),
            end_date_time: Some(now() - SignedDuration::from_hours(3 * 24)),
            ..Default::default()
        },
    ];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.remediations.len(), 1);
    let r = &item.remediations[0];
    assert_eq!(r.kind, RemediationKind::RemoveExpiredCredentials);
    assert!(r.label.contains('2'), "label = {}", r.label);
    assert!(r.detail.contains("old-a") && r.detail.contains("old-b"));
}

#[test]
fn scope_remediations_track_the_org_wide_findings() {
    // ScopeMailboxAccess appears for org-wide mail perms; ScopeSharePointAccess
    // for org-wide Sites.* — keyed off the same Rule-11/12 sets as the issues.
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.Send"),
            ResourcePermission::graph("Sites.ReadWrite.All"),
        ],
        ..Default::default()
    };
    let kinds: Vec<_> = score_application(&base_app(), Some(true), &perms, now())
        .remediations
        .iter()
        .map(|r| r.kind)
        .collect();
    assert!(kinds.contains(&RemediationKind::ScopeMailboxAccess));
    assert!(kinds.contains(&RemediationKind::ScopeSharePointAccess));

    // A confirmed-scoped mail perm + the least-privilege Sites.Selected offer
    // no scoping fix (nothing org-wide left to confine).
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.Send".to_string(), scoped());
    let scoped_perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.Send"),
            ResourcePermission::graph("Sites.Selected"),
        ],
        mail_scopes,
        ..Default::default()
    };
    let kinds2: Vec<_> = score_application(&base_app(), Some(true), &scoped_perms, now())
        .remediations
        .iter()
        .map(|r| r.kind)
        .collect();
    assert!(!kinds2.contains(&RemediationKind::ScopeMailboxAccess));
    assert!(!kinds2.contains(&RemediationKind::ScopeSharePointAccess));
}

#[test]
fn redundant_permissions_rule_is_advisory_with_remediation() {
    // Rule 18: issue + one-click remediation, no score beyond what the
    // permissions already earn individually (Mail.ReadWrite high=10,
    // Mail.Read medium=5 — redundancy itself adds nothing).
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.ReadWrite"),
            ResourcePermission::graph("Mail.Read"),
        ],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 15, "redundancy must not add score");
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::REDUNDANT_APP_PERMS)
                && i.contains("Mail.Read on Microsoft Graph (covered by Mail.ReadWrite)"))
    );

    let r = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::RemoveRedundantPermissions)
        .expect("remediation should track the finding");
    assert!(r.label.contains('1'), "label = {}", r.label);
    assert_eq!(r.targets, vec!["Mail.Read".to_string()]);

    // A broader mail permission confirmed scoped via Exchange RBAC no longer
    // covers the org-wide narrower one — finding and fix both disappear.
    let mut mail_scopes = HashMap::new();
    mail_scopes.insert("Mail.ReadWrite".to_string(), scoped());
    let scoped_perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.ReadWrite"),
            ResourcePermission::graph("Mail.Read"),
        ],
        mail_scopes,
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &scoped_perms, now());
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::REDUNDANT_APP_PERMS))
    );
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::RemoveRedundantPermissions)
    );
}

#[test]
fn downgrade_recommendation_names_concrete_alternatives() {
    // Risk-flagged permission with a narrower equivalent → recommendation
    // names the concrete swap. Recommendation only: no issue, no score change.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.ReadWrite")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert!(
        item.recommendations
            .iter()
            .any(|r| r.starts_with("Narrower alternatives exist")
                && r.contains("Mail.ReadWrite → Mail.Read")),
        "recommendations = {:?}",
        item.recommendations
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.contains("Narrower alternatives"))
    );

    // A risk-flagged permission with no narrower equivalent suggests nothing.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Send")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert!(
        !item
            .recommendations
            .iter()
            .any(|r| r.starts_with("Narrower alternatives exist"))
    );
}

#[test]
fn mixed_expired_and_active_adds_four() {
    let mut app = base_app();
    app.password_credentials = vec![
        PasswordCredential {
            key_id: "k1".into(),
            display_name: Some("expired".into()),
            start_date_time: Some(now() - SignedDuration::from_hours(200 * 24)),
            end_date_time: Some(now() - SignedDuration::from_hours(24)),
            ..Default::default()
        },
        PasswordCredential {
            key_id: "k2".into(),
            display_name: Some("fresh".into()),
            start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
            end_date_time: Some(now() + SignedDuration::from_hours(200 * 24)),
            ..Default::default()
        },
    ];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 4);
    assert_eq!(item.credential_status, CredentialStatus::Expired);
}

#[test]
fn all_expiring_soon_adds_three() {
    let mut app = base_app();
    app.password_credentials = vec![PasswordCredential {
        key_id: "k1".into(),
        display_name: Some("s1".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        end_date_time: Some(now() + SignedDuration::from_hours(3 * 24)),
        ..Default::default()
    }];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 3);
    assert_eq!(item.credential_status, CredentialStatus::ExpiringSoon);
    // Expiring-soon is not yet expired, so no remove-expired remediation is
    // offered (guards the `!expired.is_empty()` gate against regressions).
    assert!(item.remediations.is_empty());
}

/// One expired secret plus one expiring-soon secret is NOT "all credentials
/// expired" — the expiring one still authenticates.
///
/// `active_count` excludes `ExpiringSoon` so the expiring-soon rules can
/// say "nothing but expiring credentials left". That exclusion is sound in
/// the branch it was written for and wrong one branch above it: the app read
/// as dead, so an operator stopped looking, and the ranking overstated the
/// risk.
#[test]
fn one_expired_beside_one_expiring_is_mixed_not_all_expired() {
    let mut app = base_app();
    app.password_credentials = vec![
        PasswordCredential {
            key_id: "k1".into(),
            display_name: Some("dead".into()),
            start_date_time: Some(now() - SignedDuration::from_hours(400 * 24)),
            end_date_time: Some(now() - SignedDuration::from_hours(24)),
            ..Default::default()
        },
        PasswordCredential {
            key_id: "k2".into(),
            display_name: Some("expiring".into()),
            start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
            end_date_time: Some(now() + SignedDuration::from_hours(3 * 24)),
            ..Default::default()
        },
    ];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    let issues = item.issues.join(" | ");
    assert!(
        !issues.contains("All credentials expired"),
        "a working credential is still authenticating: {issues}"
    );
    assert!(
        issues.contains("Mixed credential status"),
        "expected the mixed verdict: {issues}"
    );
    // The count names credentials that still work, not just fully-active
    // ones — "0 credentials are active" beside a live secret is the same lie
    // one sentence shorter.
    assert!(
        issues.contains("but 1 credentials are active"),
        "the count must include the expiring-soon credential: {issues}"
    );
}

/// The other side of the branch: when nothing survives, "all expired" is
/// still the right verdict and still carries the heavier score.
#[test]
fn every_credential_expired_is_still_reported_as_all_expired() {
    let mut app = base_app();
    app.password_credentials = vec![PasswordCredential {
        key_id: "k1".into(),
        display_name: Some("dead".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(400 * 24)),
        end_date_time: Some(now() - SignedDuration::from_hours(24)),
        ..Default::default()
    }];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert!(item.issues.join(" | ").contains("All credentials expired"));
}

#[test]
fn mixed_expiring_and_active_adds_two() {
    let mut app = base_app();
    app.password_credentials = vec![
        PasswordCredential {
            key_id: "k1".into(),
            display_name: Some("expiring".into()),
            start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
            end_date_time: Some(now() + SignedDuration::from_hours(3 * 24)),
            ..Default::default()
        },
        PasswordCredential {
            key_id: "k2".into(),
            display_name: Some("fresh".into()),
            start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
            end_date_time: Some(now() + SignedDuration::from_hours(200 * 24)),
            ..Default::default()
        },
    ];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 2);
}

#[test]
fn long_lived_secret_adds_three() {
    let mut app = base_app();
    app.password_credentials = vec![PasswordCredential {
        key_id: "k1".into(),
        display_name: Some("s1".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        end_date_time: Some(now() + SignedDuration::from_hours(400 * 24)),
        ..Default::default()
    }];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 3);
}

#[test]
fn stale_app_adds_two() {
    let mut app = base_app();
    app.created_date_time = Some(now() - SignedDuration::from_hours(100 * 24));
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 2);
    assert_eq!(item.days_since_created, Some(100));
}

// ---- Tier-2 advisory rules (net-new; no PowerShell source) ----

fn full_lock() -> ServicePrincipalLockConfiguration {
    ServicePrincipalLockConfiguration {
        is_enabled: Some(true),
        all_properties: Some(true),
        ..Default::default()
    }
}

// A secret that is Active: not expired, not within EXPIRY_WARNING_DAYS, and
// a lifetime under LONG_LIVED_SECRET_DAYS — so it trips no scoring rule and
// an advisory's "no score" claim is isolable.
fn active_secret() -> PasswordCredential {
    PasswordCredential {
        key_id: "k1".into(),
        display_name: Some("s1".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        end_date_time: Some(now() + SignedDuration::from_hours(100 * 24)),
        ..Default::default()
    }
}

#[test]
fn instance_lock_disabled_is_advisory_for_apps_with_permissions() {
    let mut app = base_app();
    // Holds an application permission, lock not configured (None).
    // A benign (non-risky) permission keeps the score at 0 so the advisory's
    // "no score" property is observable.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Benign.Read")],
        ..Default::default()
    };
    let item = score_application(&app, Some(true), &perms, now());
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::INSTANCE_LOCK_DISABLED))
    );
    assert_eq!(item.risk_score, 0, "instance-lock advisory must not score");

    // A fully-set lock clears the advisory.
    app.service_principal_lock_configuration = Some(full_lock());
    let locked = score_application(&app, Some(true), &perms, now());
    assert!(
        !locked
            .issues
            .iter()
            .any(|i| i.starts_with(issue::INSTANCE_LOCK_DISABLED))
    );
}

#[test]
fn instance_lock_not_flagged_for_app_with_nothing_to_protect() {
    // No permissions and no credentials → no advisory even with the lock off.
    let item = score_application(&base_app(), Some(true), &AppPermissions::default(), now());
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::INSTANCE_LOCK_DISABLED))
    );
}

#[test]
fn partial_lock_is_not_treated_as_fully_locked() {
    let mut app = base_app();
    app.service_principal_lock_configuration = Some(ServicePrincipalLockConfiguration {
        is_enabled: Some(true),
        all_properties: Some(false),
        // Missing token_encryption_key_id ⇒ not fully locked.
        credentials_with_usage_verify: Some(true),
        credentials_with_usage_sign: Some(true),
        token_encryption_key_id: None,
    });
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Benign.Read")],
        ..Default::default()
    };
    let item = score_application(&app, Some(true), &perms, now());
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::INSTANCE_LOCK_DISABLED))
    );
}

#[test]
fn public_client_with_credentials_is_advised() {
    let mut app = base_app();
    app.is_fallback_public_client = Some(true);
    app.password_credentials = vec![active_secret()];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::PUBLIC_CLIENT_CREDENTIALS))
    );

    // A public client with no credentials is fine.
    let mut clean = base_app();
    clean.is_fallback_public_client = Some(true);
    let clean_item = score_application(&clean, Some(true), &AppPermissions::default(), now());
    assert!(
        !clean_item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::PUBLIC_CLIENT_CREDENTIALS))
    );
}

#[test]
fn client_secret_nudges_toward_certificate() {
    let mut app = base_app();
    app.password_credentials = vec![active_secret()];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::PREFER_CERT_OVER_SECRET))
    );
    assert_eq!(item.risk_score, 0, "cert/secret nudge must not score");

    // A certificate-only app gets no secret nudge.
    let mut cert_app = base_app();
    cert_app.key_credentials = vec![KeyCredential {
        key_id: "c1".into(),
        ..Default::default()
    }];
    let cert_item = score_application(&cert_app, Some(true), &AppPermissions::default(), now());
    assert!(
        !cert_item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::PREFER_CERT_OVER_SECRET))
    );
}

#[test]
fn certificates_do_not_trip_long_lived_when_no_dates() {
    let mut app = base_app();
    app.key_credentials = vec![KeyCredential {
        key_id: "c1".into(),
        display_name: Some("cert".into()),
        ..Default::default()
    }];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 0);
    assert_eq!(item.certificates.len(), 1);
    assert_eq!(item.certificates[0].status, CredentialStatus::Unknown);
}

/// Rules 5/6 for a certificate: the expired-credential rules and their
/// remediation are kind-agnostic, and the Remove fix's handler deletes expired
/// certificates as well as secrets.
#[test]
fn expired_certificate_is_all_expired_and_offers_remove_fix() {
    let mut app = base_app();
    // Under a year of lifetime, so Rule 7 stays out of the score.
    app.key_credentials = vec![KeyCredential {
        key_id: "c1".into(),
        display_name: Some("cert".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(200 * 24)),
        end_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        ..Default::default()
    }];
    let item = score_application(&app, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, PTS_ALL_CREDS_EXPIRED);
    assert_eq!(item.credential_status, CredentialStatus::Expired);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("All credentials expired: cert")),
        "{:?}",
        item.issues
    );
    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::RemoveExpiredCredentials)
        .expect("an expired certificate is offered the Remove fix");
    assert!(fix.detail.contains("cert"), "{}", fix.detail);
}

/// Rule 7 (`Credential-Analysis.ps1:169`) checks secrets and certificates
/// alike against the one-year threshold, scores `PTS_LONG_LIVED` flat and once
/// whatever the mix, and names each kind on its own line — a multi-year
/// certificate is not a "long-lived secret".
#[test]
fn long_lived_credentials_are_named_by_kind() {
    fn secret(days: i64) -> PasswordCredential {
        let start = now() - SignedDuration::from_hours(10 * 24);
        PasswordCredential {
            key_id: "k1".into(),
            display_name: Some("s".into()),
            start_date_time: Some(start),
            end_date_time: Some(start + SignedDuration::from_hours(days * 24)),
            ..Default::default()
        }
    }
    fn cert(days: i64) -> KeyCredential {
        let start = now() - SignedDuration::from_hours(10 * 24);
        KeyCredential {
            key_id: "c1".into(),
            display_name: Some("c".into()),
            start_date_time: Some(start),
            end_date_time: Some(start + SignedDuration::from_hours(days * 24)),
            ..Default::default()
        }
    }
    const SECRETS: &str = "Long-lived secrets (>1 year): ";
    const CERTS: &str = "Long-lived certificates (>1 year): ";
    // (name, secrets, certificates, expected secret line, expected cert line, score)
    type Row = (
        &'static str,
        Vec<PasswordCredential>,
        Vec<KeyCredential>,
        Option<&'static str>,
        Option<&'static str>,
        u32,
    );
    let cases: Vec<Row> = vec![
        (
            "400-day secret",
            vec![secret(400)],
            vec![],
            Some("s"),
            None,
            PTS_LONG_LIVED,
        ),
        (
            "400-day certificate",
            vec![],
            vec![cert(400)],
            None,
            Some("c"),
            PTS_LONG_LIVED,
        ),
        // Exactly a year is not long-lived (boundary detail in
        // `long_lived_boundary_uses_whole_days_with_grace`).
        ("365-day secret", vec![secret(365)], vec![], None, None, 0),
        (
            "long-lived secret and certificate",
            vec![secret(400)],
            vec![cert(400)],
            Some("s"),
            Some("c"),
            PTS_LONG_LIVED,
        ),
    ];
    for (name, secrets, certs, secret_line, cert_line, score) in cases {
        let mut app = base_app();
        app.password_credentials = secrets;
        app.key_credentials = certs;
        let item = score_application(&app, Some(true), &AppPermissions::default(), now());
        let line = |prefix: &str| {
            item.issues
                .iter()
                .find(|i| i.starts_with(prefix))
                .map(|i| i[prefix.len()..].to_string())
        };
        assert_eq!(
            line(SECRETS).as_deref(),
            secret_line,
            "{name}: {:?}",
            item.issues
        );
        assert_eq!(
            line(CERTS).as_deref(),
            cert_line,
            "{name}: {:?}",
            item.issues
        );
        // Rules 15/17 add advisories here but no points.
        assert_eq!(item.risk_score, score, "{name}: {:?}", item.issues);
    }
}

/// Rule 7's boundary is whole days with one day of grace (net-new over the
/// strict `Credential-Analysis.ps1:169` comparison, which flagged one-year
/// credentials). Each row is (name, start, end, long-lived?).
#[test]
fn long_lived_boundary_uses_whole_days_with_grace() {
    use jiff::{SignedDuration, Timestamp};
    let leap_start = "2027-06-01T00:00:00Z".parse::<Timestamp>().unwrap();
    let base = now() - SignedDuration::from_hours(10 * 24);
    // (name, start, end, long-lived?)
    type Row = (&'static str, Timestamp, Option<Timestamp>, bool);
    let rows: [Row; 5] = [
        // The toolkit's own default certificate: one year, `not_before`
        // backdated an hour for clock skew.
        (
            "365 d + 1 h (toolkit default cert)",
            base,
            Some(base + SignedDuration::from_hours(365 * 24) + SignedDuration::from_hours(1)),
            false,
        ),
        // A 12-month secret whose year contains 29 February 2028.
        (
            "366 d over a leap day",
            leap_start,
            Some("2028-06-01T00:00:00Z".parse::<Timestamp>().unwrap()),
            false,
        ),
        (
            "367 d",
            base,
            Some(base + SignedDuration::from_hours(367 * 24)),
            true,
        ),
        (
            "400 d",
            base,
            Some(base + SignedDuration::from_hours(400 * 24)),
            true,
        ),
        // No end date: the longest lifetime there is (as `credential_over_cap`
        // reads it).
        ("no end date", base, None, true),
    ];
    for (name, start, end, long) in rows {
        let mut app = base_app();
        app.key_credentials = vec![KeyCredential {
            key_id: "c1".into(),
            display_name: Some("c".into()),
            start_date_time: Some(start),
            end_date_time: end,
            ..Default::default()
        }];
        let item = score_application(&app, Some(true), &AppPermissions::default(), now());
        let flagged = item
            .issues
            .iter()
            .any(|i| i.starts_with("Long-lived certificates (>1 year): "));
        assert_eq!(flagged, long, "{name}: {:?}", item.issues);
        // Rule 7's +3 is the only point source for a cert-only app this young.
        let expected = if long { PTS_LONG_LIVED } else { 0 };
        assert_eq!(item.risk_score, expected, "{name}: {:?}", item.issues);
    }
}

#[test]
fn worst_case_combines_multiple_rules() {
    // 2 high-risk app perms (+20) + admin consent (+5) + disabled SP (+2)
    // + all-expired (+8) + stale (+2) = 37 → Critical
    let mut app = base_app();
    app.created_date_time = Some(now() - SignedDuration::from_hours(200 * 24));
    app.password_credentials = vec![PasswordCredential {
        key_id: "k1".into(),
        display_name: Some("s1".into()),
        start_date_time: Some(now() - SignedDuration::from_hours(200 * 24)),
        end_date_time: Some(now() - SignedDuration::from_hours(10 * 24)),
        ..Default::default()
    }];
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Directory.ReadWrite.All"),
            ResourcePermission::graph("Mail.Send"),
        ],
        scope_values: vec!["Directory.AccessAsUser.All".into()],
        has_admin_consent: true,
        ..Default::default()
    };
    let item = score_application(&app, Some(false), &perms, now());
    assert_eq!(item.risk_score, 37);
    assert_eq!(item.risk_level, RiskLevel::Critical);
    // 10 issues: high perms, admin consent, SP disabled, all expired, stale
    // app, the advisory org-wide mailbox access flag (Mail.Send), the advisory
    // high-risk delegated flag (Directory.AccessAsUser.All), the Rule 24
    // no-built-in-scoping advisory (Directory.ReadWrite.All), the instance-lock
    // advisory (app holds permissions/credentials with the lock off), and the
    // prefer-certificate-over-secret advisory (the app carries a secret). All
    // advisory flags add no score (still 37).
    assert_eq!(item.issues.len(), 10);
}

#[test]
fn broad_mailbox_access_flags_issue_without_extra_score() {
    // Mail.Send is already a high-risk perm (+10); the advisory mailbox flag
    // adds an issue but no extra score.
    // Source: Resource-Analysis.ps1::Add-ExchangePermissionAnalysis.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Send")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 10);
    assert!(
        item.issues
            .iter()
            .any(|i| i.contains("Organization-wide mailbox access"))
    );
    assert!(
        item.recommendations
            .iter()
            .any(|r| r.contains("RBAC for Applications"))
    );
}

#[test]
fn broad_sharepoint_readwrite_is_high_risk_and_flagged() {
    // Normalized (net-new vs the PowerShell source): org-wide
    // `Sites.ReadWrite.All` now scores as high-risk (+10), consistent with
    // `Sites.FullControl.All`, AND still raises the org-wide advisory.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Sites.ReadWrite.All")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, PTS_HIGH_RISK_APP_PERM);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("Organization-wide SharePoint access"))
    );
}

#[test]
fn broad_sharepoint_manage_flags_issue_without_score() {
    // A broad `Sites.*` that is *not* in a risk list (e.g. Sites.Manage.All)
    // still raises the advisory with no score — confirms Rule 12 is
    // independent of the risk-list weighting.
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Sites.Manage.All")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 0);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("Organization-wide SharePoint access"))
    );
}

#[test]
fn sites_selected_is_scoped_not_org_wide() {
    // Sites.Selected is the scoped model: no score, no org-wide advisory, but
    // a positive "scoped to selected sites" note (parity with the mailbox
    // scoped note).
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Sites.Selected")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.risk_score, 0);
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with("Organization-wide SharePoint access"))
    );
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with("SharePoint access scoped to selected sites"))
    );
}

// ---- (resource, value) is the key everywhere ---------------------------

/// A permission listed twice is one permission, and must score once.
///
/// The risk rules multiply their point constants by the LENGTH of the
/// matching grant vector, so a duplicate entry doubled the contribution. An
/// app's `requiredResourceAccess` can carry the same `resourceAppId` in more
/// than one block, and nothing between Graph and the scorer collapsed them —
/// so a manifest quirk could push an app across the 25 / 15 / 8 thresholds
/// operators rank by, and two tenants with identical effective access could
/// score differently.
#[test]
fn a_duplicated_grant_does_not_score_twice() {
    let once = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.ReadWrite")],
        ..Default::default()
    };
    let twice = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.ReadWrite"),
            ResourcePermission::graph("Mail.ReadWrite"),
        ],
        ..Default::default()
    };
    assert_eq!(
        score_application(&base_app(), Some(true), &twice, now()).risk_score,
        score_application(&base_app(), Some(true), &once, now()).risk_score,
        "a grant listed twice must score once"
    );
    // `permission_count` is taken after the dedupe too.
    assert_eq!(
        score_application(&base_app(), Some(true), &twice, now()).permission_count,
        1
    );
    // Same rule for an SP's granted roles.
    assert_eq!(
        score_service_principal(&base_sp(), &twice, now()).risk_score,
        score_service_principal(&base_sp(), &once, now()).risk_score
    );
}

/// ...but the SAME VALUE on two DIFFERENT resources is two permissions.
///
/// The mirror-image mistake: `Mail.ReadWrite` on Microsoft Graph and on
/// Office 365 Exchange Online grant different access, and only Graph's is
/// confinable by RBAC. Collapsing them would under-count real reach, which
/// for a security tool is the worse direction to be wrong in.
#[test]
fn the_same_value_on_two_resources_is_not_a_duplicate() {
    let one = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.ReadWrite")],
        ..Default::default()
    };
    let both = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("Mail.ReadWrite"),
            ResourcePermission::exchange_online("Mail.ReadWrite"),
        ],
        ..Default::default()
    };
    assert!(
        score_application(&base_app(), Some(true), &both, now()).risk_score
            > score_application(&base_app(), Some(true), &one, now()).risk_score,
        "two resources means two grants, and must score higher than one"
    );
}

/// Rule 21 (`disabledByMicrosoftStatus`). Net-new signal (no PowerShell
/// ancestor): Microsoft's own disable flag alone takes an item to High, leads
/// the issue list, and never inflates on any other status value.
#[test]
fn disabled_by_microsoft_alone_reaches_high_and_leads_the_issues() {
    let flagged = Application {
        disabled_by_microsoft_status: Some("DisabledDueToViolationOfServicesAgreement".into()),
        ..base_app()
    };
    let item = score_application(&flagged, Some(true), &AppPermissions::default(), now());
    assert_eq!(item.risk_score, 15, "flag alone: High is 15");
    assert_eq!(item.risk_level, RiskLevel::High);
    assert_eq!(item.issues.len(), 1);
    assert!(
        item.issues[0].starts_with(issue::DISABLED_BY_MICROSOFT),
        "issue must lead with the finding-group marker: {:?}",
        item.issues[0]
    );

    // Unknown/absent statuses score nothing — an unrecognised value must never
    // inflate, the same guard the audience rule keeps.
    for status in [None, Some("Success"), Some(""), Some("SomethingNew")] {
        let app = Application {
            disabled_by_microsoft_status: status.map(str::to_string),
            ..base_app()
        };
        let item = score_application(&app, Some(true), &AppPermissions::default(), now());
        assert_eq!(item.risk_score, 0, "status {status:?} must not inflate");
    }
}

/// The flag rides the service principal too, so SP-only rows (foreign apps,
/// managed identities — no local application object) surface it.
#[test]
fn disabled_by_microsoft_flags_sp_only_rows() {
    let sp = SpAuditInput {
        disabled_by_microsoft_status: Some("DisabledDueToViolationOfServicesAgreement".into()),
        ..base_sp()
    };
    let item = score_service_principal(&sp, &sp_perms(&[]), now());
    assert_eq!(item.risk_score, 15);
    assert_eq!(item.risk_level, RiskLevel::High);
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with(issue::DISABLED_BY_MICROSOFT))
    );
    // …and the flag alone trips no other finding group.
    assert_eq!(item.issues.len(), 1);
}

// ---- Rule 22: Identity Protection risky service principals --------------

/// Builds a scored item, stamps the vendor risk fields the way the audit
/// runner does, then runs the Rule 22 post-pass.
fn risky_item(
    state: Option<&str>,
    level: Option<&str>,
    sp_enabled: Option<bool>,
    perms: &AppPermissions,
) -> AuditItem {
    let mut item = score_application(&base_app(), sp_enabled, perms, now());
    item.sp_risk_state = state.map(str::to_string);
    item.sp_risk_level = level.map(str::to_string);
    apply_service_principal_risk(&mut item);
    item
}

#[test]
fn risky_flag_alone_is_high_and_stacks_to_critical() {
    // 20 alone ≥ the 15-point High threshold; 20 + one high-risk grant
    // (10) crosses the 25-point Critical line. The flag multiplies whatever
    // else the row already carries — deliberate for a live-abuse signal.
    let alone = risky_item(
        Some("atRisk"),
        Some("medium"),
        Some(true),
        &AppPermissions::default(),
    );
    assert_eq!(alone.risk_score, PTS_RISKY_SERVICE_PRINCIPAL);
    assert_eq!(alone.risk_level, RiskLevel::High);
    assert!(
        alone
            .issues
            .iter()
            .any(|x| x.starts_with(issue::RISKY_SERVICE_PRINCIPAL)),
        "{:?}",
        alone.issues
    );
    let stacked = risky_item(
        Some("confirmedCompromised"),
        Some("high"),
        Some(true),
        &sp_perms(&["Mail.ReadWrite"]),
    );
    assert_eq!(
        stacked.risk_score,
        PTS_RISKY_SERVICE_PRINCIPAL + PTS_HIGH_RISK_APP_PERM
    );
    assert_eq!(stacked.risk_level, RiskLevel::Critical);
}

#[test]
fn only_the_risky_states_emit() {
    // The report ships every principal it tracks, not just risky ones;
    // non-risky states must leave the item byte-identical.
    for state in [
        None,
        Some("none"),
        Some("remediated"),
        Some("dismissed"),
        Some("SomethingNew"),
    ] {
        let item = risky_item(state, Some("low"), Some(true), &AppPermissions::default());
        assert_eq!(item.risk_score, 0, "state {state:?} must not inflate");
        assert!(item.issues.is_empty(), "state {state:?}");
        assert!(item.remediations.is_empty(), "state {state:?}");
    }
}

#[test]
fn risky_flag_offers_disable_sign_in_only_while_enabled_and_once() {
    let on = risky_item(Some("atRisk"), None, Some(true), &AppPermissions::default());
    assert!(
        on.remediations
            .iter()
            .any(|r| r.kind == RemediationKind::DisableSignIn),
        "an enabled risky SP must carry the one-click Fix"
    );
    // Already disabled: the Fix would be a no-op; the issue + advice stay.
    let off = risky_item(
        Some("atRisk"),
        None,
        Some(false),
        &AppPermissions::default(),
    );
    assert!(
        !off.remediations
            .iter()
            .any(|r| r.kind == RemediationKind::DisableSignIn),
        "a disabled SP needs no disable Fix"
    );
    assert!(
        off.issues
            .iter()
            .any(|x| x.starts_with(issue::RISKY_SERVICE_PRINCIPAL))
    );
    // Dedupe: an item that already got the Fix from the unused pass gets no
    // second copy from the risk pass.
    let mut item = score_application(&base_app(), Some(true), &AppPermissions::default(), now());
    item.remediations.push(disable_sign_in_remediation());
    item.sp_risk_state = Some("confirmedCompromised".into());
    item.sp_risk_level = Some("high".into());
    apply_service_principal_risk(&mut item);
    let fixes = item
        .remediations
        .iter()
        .filter(|r| r.kind == RemediationKind::DisableSignIn)
        .count();
    assert_eq!(fixes, 1, "{:?}", item.remediations);
}

/// Microsoft: a managed identity can't be disabled like an app. So the row
/// offers no Disable sign-in, and has to say what works instead.
#[test]
fn a_risky_managed_identity_is_told_to_lose_its_access_not_its_sign_in() {
    let risky = |kind: &str| {
        let sp = SpAuditInput {
            account_enabled: Some(true),
            service_principal_type: Some(kind.to_string()),
            ..base_sp()
        };
        let mut item = score_service_principal(&sp, &sp_perms(&[]), now());
        item.sp_risk_state = Some("atRisk".into());
        apply_service_principal_risk(&mut item);
        item
    };
    let app = risky("Application");
    assert_eq!(app.remediations.len(), 1);
    assert_eq!(app.remediations[0].kind, RemediationKind::DisableSignIn);

    let identity = risky("ManagedIdentity");
    assert_eq!(identity.risk_score, app.risk_score);
    assert!(
        identity.remediations.is_empty(),
        "{:?}",
        identity.remediations
    );
    let advice = identity.recommendations.join(" ");
    for fact in [
        "remove its Azure role assignments",
        // Never of any managed identity: a system-assigned one can't be detached.
        "A user-assigned identity can also be detached",
        "up to 24 hours",
    ] {
        assert!(advice.contains(fact), "{fact}: {advice}");
    }
    assert!(!advice.contains("disable sign-in"), "{advice}");
}

#[test]
fn risky_flag_applies_to_sp_only_rows_too() {
    let mut item = score_service_principal(&base_sp(), &sp_perms(&[]), now());
    item.sp_risk_state = Some("confirmedCompromised".into());
    item.sp_risk_level = Some("high".into());
    apply_service_principal_risk(&mut item);
    assert_eq!(item.risk_score, PTS_RISKY_SERVICE_PRINCIPAL);
    assert_eq!(item.risk_level, RiskLevel::High);
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with(issue::RISKY_SERVICE_PRINCIPAL))
    );
}

/// Rule 23's grants are scored (Rules 1/2) but never seed a manifest-acting
/// finding or Fix: Rule 18's Remove-redundant and Rule 11's Scope-mailbox both
/// re-plan from `requiredResourceAccess`, so an undeclared grant there gave a
/// phantom "Removed 0" or a `no_scopable_permission` refusal — or scoped the
/// declared half while the undeclared org-wide grant kept every mailbox.
#[test]
fn undeclared_grants_score_but_never_seed_a_manifest_fix() {
    let undeclared = |grants: &[&str], hidden: &[&str]| AppPermissions {
        app_role_grants: grants
            .iter()
            .chain(hidden)
            .map(|v| ResourcePermission::graph(*v))
            .collect(),
        undeclared_grants: hidden
            .iter()
            .map(|v| ResourcePermission::graph(*v))
            .collect(),
        ..Default::default()
    };

    // Declared broader + undeclared narrower: no redundancy finding, no Fix.
    let item = score_application(
        &base_app(),
        Some(true),
        &undeclared(&["Mail.ReadWrite"], &["Mail.Read"]),
        now(),
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::REDUNDANT_APP_PERMS)),
        "{:?}",
        item.issues
    );
    assert!(
        !item
            .remediations
            .iter()
            .any(|r| r.kind == RemediationKind::RemoveRedundantPermissions)
    );
    // …but both grants still weigh in (high 10 + medium 5).
    assert_eq!(
        item.risk_score,
        PTS_HIGH_RISK_APP_PERM + PTS_MEDIUM_RISK_APP_PERM
    );

    // Undeclared-only mailbox grant: scored and named, no org-wide finding/Fix.
    let item = score_application(
        &base_app(),
        Some(true),
        &undeclared(&[], &["Mail.ReadWrite"]),
        now(),
    );
    assert_eq!(item.risk_score, PTS_HIGH_RISK_APP_PERM);
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::GRANTED_NOT_DECLARED))
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|i| i.starts_with(issue::ORG_WIDE_MAILBOX)),
        "{:?}",
        item.issues
    );
    assert!(item.remediations.is_empty(), "{:?}", item.remediations);

    // Mixed: the Scope Fix targets the declared permission only.
    let item = score_application(
        &base_app(),
        Some(true),
        &undeclared(&["Mail.Send"], &["Mail.ReadWrite"]),
        now(),
    );
    let fix = item
        .remediations
        .iter()
        .find(|r| r.kind == RemediationKind::ScopeMailboxAccess)
        .expect("the declared mail permission keeps its Scope Fix");
    assert_eq!(fix.targets, vec!["Mail.Send".to_string()]);
}

// ---- Rule 24: no built-in scoping (advisory) ----------------------------

fn unscopable(value: &str, risk: RiskLevel, m: Option<UnmanagedMechanism>) -> UnscopableGrant {
    UnscopableGrant {
        permission: ResourcePermission::graph(value),
        risk,
        microsoft_mechanism: m,
        network_lock: crate::conditional_access::NetworkLock::Unknown,
        // Every value these tests use is a tracked communications permission.
        last_used: GrantUsage::Unknown {
            reason: UsageUnknownReason::NotChecked,
        },
        expires_on: None,
    }
}

/// The issue line says what Microsoft offers for each grant: nothing for
/// most, a named mechanism for some, so it never contradicts the checklist.
#[test]
fn rule24_issue_names_the_mechanism_microsoft_offers() {
    let perms = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("CallRecords.Read.All"),
            ResourcePermission::graph("GroupMember.ReadWrite.All"),
        ],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    let line = item
        .issues
        .iter()
        .find(|i| i.starts_with(issue::UNSCOPABLE_PRIVILEGED))
        .expect("the Rule 24 line");
    assert!(
        line.contains("CallRecords.Read.All — Microsoft offers no way to narrow these, so each reaches the whole tenant"),
        "{line}"
    );
    assert!(
        line.contains("GroupMember.ReadWrite.All — tenant-wide; Microsoft can narrow these with an admin role assigned over an administrative unit"),
        "{line}"
    );
    assert!(!line.contains("GroupMember.ReadWrite.All, "), "{line}");
}

#[test]
fn rule24_marks_directory_permissions_not_tracked() {
    let perms = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph(
            "RoleManagement.ReadWrite.Directory",
        )],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(item.unscopable_grants.len(), 1);
    assert_eq!(item.unscopable_grants[0].last_used, GrantUsage::NotTracked);
}

#[test]
fn rule24_lists_unscopable_grants_without_score() {
    let with = AppPermissions {
        app_role_grants: vec![
            ResourcePermission::graph("CallRecords.Read.All"),
            ResourcePermission::graph("Mail.Read"),
        ],
        ..Default::default()
    };
    let without = AppPermissions {
        app_role_grants: vec![ResourcePermission::graph("Mail.Read")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &with, now());
    let baseline = score_application(&base_app(), Some(true), &without, now());
    assert_eq!(
        item.unscopable_grants,
        vec![unscopable("CallRecords.Read.All", RiskLevel::Medium, None)]
    );
    let line = item
        .issues
        .iter()
        .find(|i| i.starts_with(issue::UNSCOPABLE_PRIVILEGED))
        .expect("Rule 24 issue line");
    assert!(line.contains("CallRecords.Read.All"), "{line}");
    assert!(!line.contains("Mail.Read"), "{line}");
    // Rule 24 itself adds nothing: the difference is the grant's tier weight.
    assert_eq!(
        item.risk_score,
        baseline.risk_score + PTS_MEDIUM_RISK_APP_PERM
    );
    assert!(baseline.unscopable_grants.is_empty());
    assert!(
        !baseline
            .issues
            .iter()
            .any(|i| i.starts_with(issue::UNSCOPABLE_PRIVILEGED))
    );
}

#[test]
fn rule24_counts_undeclared_grants_once() {
    let perms = AppPermissions {
        // Declared AND granted-but-undeclared: merged into the list twice.
        app_role_grants: vec![
            ResourcePermission::graph("CallRecords.Read.All"),
            ResourcePermission::graph("CallRecords.Read.All"),
        ],
        undeclared_grants: vec![ResourcePermission::graph("CallRecords.Read.All")],
        ..Default::default()
    };
    let item = score_application(&base_app(), Some(true), &perms, now());
    assert_eq!(
        item.unscopable_grants,
        vec![unscopable("CallRecords.Read.All", RiskLevel::Medium, None)]
    );
}

#[test]
fn rule24_runs_on_sp_only_rows() {
    let item = score_service_principal(&base_sp(), &sp_perms(&["Chat.Read.All"]), now());
    assert_eq!(
        item.unscopable_grants,
        vec![unscopable(
            "Chat.Read.All",
            RiskLevel::Medium,
            Some(UnmanagedMechanism::ResourceSpecificConsent)
        )]
    );
    assert!(
        item.issues
            .iter()
            .any(|i| i.starts_with(issue::UNSCOPABLE_PRIVILEGED))
    );
}

// ---- Rule 26: org-wide directory writes and admin-unit limits (net-new) ---

const USER_ADMIN_ROLE: &str = "fe930be7-5e62-47db-91af-98c3a49a38b1";

fn unit_role(role: &str, unit: &str) -> HeldDirectoryRole {
    HeldDirectoryRole {
        role_template_id: role.into(),
        admin_unit: Some((format!("au-{unit}"), unit.into())),
    }
}

fn tenant_role(role: &str) -> HeldDirectoryRole {
    HeldDirectoryRole {
        role_template_id: role.into(),
        admin_unit: None,
    }
}

#[test]
fn an_orgwide_directory_write_gets_the_scope_fix_and_no_extra_score() {
    let plain = score_service_principal(&base_sp(), &sp_perms(&["User.ReadWrite.All"]), now());
    let mut perms = sp_perms(&["User.ReadWrite.All"]);
    perms.directory_roles = Some(Vec::new());
    let item = score_service_principal(&base_sp(), &perms, now());
    let line = item
        .issues
        .iter()
        .find(|x| x.starts_with(issue::ORG_WIDE_DIRECTORY_WRITE))
        .expect("org-wide directory write issue");
    assert!(line.contains("User.ReadWrite.All"), "{line}");
    let fix: Vec<_> = item
        .remediations
        .iter()
        .filter(|r| r.kind == RemediationKind::ScopeDirectoryWrite)
        .collect();
    assert_eq!(fix.len(), 1);
    assert_eq!(fix[0].targets, vec!["User.ReadWrite.All".to_string()]);
    assert_eq!(
        item.risk_score, plain.risk_score,
        "the weight is Rule 1's alone"
    );
    // A Graph read or a value on another resource is never the finding.
    let read = score_service_principal(&base_sp(), &sp_perms(&["User.Read.All"]), now());
    assert!(
        !read
            .issues
            .iter()
            .any(|x| x.starts_with(issue::ORG_WIDE_DIRECTORY_WRITE))
    );
}

#[test]
fn a_unit_limited_write_is_healthy_and_scores_the_scoped_weight() {
    let mut perms = sp_perms(&["User.Read.All"]);
    perms.directory_roles = Some(vec![unit_role(USER_ADMIN_ROLE, "Finance")]);
    let item = score_service_principal(&base_sp(), &perms, now());
    let line = item
        .issues
        .iter()
        .find(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE))
        .expect("healthy line");
    assert!(line.contains("User Administrator (Finance)"), "{line}");
    let baseline = score_service_principal(&base_sp(), &sp_perms(&["User.Read.All"]), now());
    assert_eq!(item.risk_score, baseline.risk_score + 3);
    assert!(
        item.remediations
            .iter()
            .all(|r| r.kind != RemediationKind::ScopeDirectoryWrite)
    );
}

#[test]
fn a_covering_tenant_role_is_not_healthy() {
    use crate::scoping::admin_unit::GLOBAL_ADMIN_ROLE_TEMPLATE_ID;
    for covering in [USER_ADMIN_ROLE, GLOBAL_ADMIN_ROLE_TEMPLATE_ID] {
        let mut perms = sp_perms(&["User.Read.All"]);
        perms.directory_roles = Some(vec![
            unit_role(USER_ADMIN_ROLE, "Finance"),
            tenant_role(covering),
        ]);
        let item = score_service_principal(&base_sp(), &perms, now());
        assert!(
            !item
                .issues
                .iter()
                .any(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE)),
            "{covering}: {:?}",
            item.issues
        );
    }
}

#[test]
fn unreadable_roles_never_read_as_limited() {
    let mut perms = sp_perms(&["User.ReadWrite.All"]);
    perms.directory_roles = None;
    let item = score_service_principal(&base_sp(), &perms, now());
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with(issue::ORG_WIDE_DIRECTORY_WRITE))
    );
    assert!(
        !item
            .issues
            .iter()
            .any(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE))
    );
    // Still holding the tenant-wide permission: never healthy, even with a
    // unit role alongside it.
    let mut both = sp_perms(&["User.ReadWrite.All"]);
    both.directory_roles = Some(vec![unit_role(USER_ADMIN_ROLE, "Finance")]);
    let item = score_service_principal(&base_sp(), &both, now());
    assert!(
        !item
            .issues
            .iter()
            .any(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE))
    );
}

#[test]
fn app_rows_get_rule_26_too() {
    let mut perms = sp_perms(&["Group.ReadWrite.All"]);
    perms.directory_roles = Some(Vec::new());
    let item = score_application(&base_app(), None, &perms, now());
    assert!(
        item.remediations
            .iter()
            .any(|r| r.kind == RemediationKind::ScopeDirectoryWrite)
    );
}

/// A permission that writes everyone, or lets the app give itself that write
/// back, voids the limit: no healthy line. The role is still held over the unit,
/// so Rule 29 names it, with the same weight.
#[test]
fn a_covering_graph_permission_voids_the_limit() {
    for covering in [
        "Directory.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "AppRoleAssignment.ReadWrite.All",
    ] {
        let mut perms = sp_perms(&["User.Read.All", covering]);
        let unlimited = score_service_principal(&base_sp(), &perms, now());
        perms.directory_roles = Some(vec![unit_role(USER_ADMIN_ROLE, "Finance")]);
        let item = score_service_principal(&base_sp(), &perms, now());
        assert!(
            !item
                .issues
                .iter()
                .any(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE)),
            "{covering}: {:?}",
            item.issues
        );
        assert_eq!(
            unit_line(&item).map(String::as_str),
            Some("Admin roles limited to an admin unit: User Administrator (Finance)"),
            "{covering}"
        );
        assert_eq!(item.risk_score, unlimited.risk_score + 3, "{covering}");
    }
    // The same value on another resource is no such permission.
    let mut perms = sp_perms(&["User.Read.All"]);
    perms.app_role_grants.push(ResourcePermission {
        resource_app_id: Some("00000002-0000-0ff1-ce00-000000000000".into()),
        value: "RoleManagement.ReadWrite.Directory".into(),
    });
    perms.directory_roles = Some(vec![unit_role(USER_ADMIN_ROLE, "Finance")]);
    let item = score_service_principal(&base_sp(), &perms, now());
    assert!(
        item.issues
            .iter()
            .any(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE))
    );
}

#[test]
fn a_unit_groups_admin_beside_a_tenant_user_admin_is_not_healthy() {
    let mut perms = sp_perms(&["Group.Read.All"]);
    perms.directory_roles = Some(vec![
        unit_role("fdd7a751-b60b-444a-984c-02652fe8fa1c", "Finance"),
        tenant_role(USER_ADMIN_ROLE),
    ]);
    let item = score_service_principal(&base_sp(), &perms, now());
    assert!(
        !item
            .issues
            .iter()
            .any(|x| x.starts_with(issue::SCOPED_DIRECTORY_WRITE)),
        "{:?}",
        item.issues
    );
}

// ---- Rule 27: tenant-wide privileged directory roles (net-new) -------------

/// A principal holding only `roles`, scored as both kinds of row.
fn scored_with_roles(roles: Option<Vec<HeldDirectoryRole>>) -> [AuditItem; 2] {
    let perms = AppPermissions {
        directory_roles: roles,
        ..Default::default()
    };
    [
        score_service_principal(&base_sp(), &perms, now()),
        score_application(&base_app(), None, &perms, now()),
    ]
}

fn role_line(item: &AuditItem) -> Option<&String> {
    item.issues
        .iter()
        .find(|x| x.starts_with(issue::PRIVILEGED_DIRECTORY_ROLES))
}

// ---- Rule 29: privileged roles held over admin units only (net-new) --------

const HELPDESK_ADMIN_ROLE: &str = "729827e3-9c14-49f7-bb1b-9608f156bbb8";
const PRIVILEGED_AUTH_ADMIN_ROLE: &str = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13";

fn unit_line(item: &AuditItem) -> Option<&String> {
    item.issues
        .iter()
        .find(|x| x.starts_with(issue::UNIT_LIMITED_ADMIN_ROLES))
}

/// The finding this rule exists for: every one of these but User and Cloud
/// Device Administrator was named nowhere. Scored per role, once however many
/// units, on both row kinds; advice only.
#[test]
fn a_role_over_units_is_named_with_them_and_scored_once() {
    let [sp_base, app_base] = scored_with_roles(Some(Vec::new())).map(|i| i.risk_score);
    for (role, points, level, line) in [
        (
            HELPDESK_ADMIN_ROLE,
            3,
            RiskLevel::Low,
            "Admin roles limited to an admin unit: Helpdesk Administrator (Finance, Sales)",
        ),
        // Resets an administrator's sign-in methods when one is a member.
        (
            PRIVILEGED_AUTH_ADMIN_ROLE,
            10,
            RiskLevel::Medium,
            "Admin roles limited to an admin unit: Privileged Authentication Administrator \
             (Finance, Sales)",
        ),
    ] {
        let held = vec![
            unit_role(&role.to_ascii_uppercase(), "Finance"),
            unit_role(role, "Sales"),
        ];
        let [sp, app] = scored_with_roles(Some(held));
        assert_eq!(sp.risk_score, sp_base + points, "{line}");
        assert_eq!(app.risk_score, app_base + points, "{line}");
        // Home leaves the group out, and its healthy line hides only over Medium
        // and up: `card_lists` in `home_dashboard.rs` says which role does that.
        assert_eq!(RiskLevel::from_score(points), level, "{line}");
        for item in [&sp, &app] {
            assert_eq!(unit_line(item).map(String::as_str), Some(line));
            assert!(role_line(item).is_none(), "{:?}", item.issues);
            assert!(item.remediations.is_empty(), "advice only");
            let advice = item
                .recommendations
                .iter()
                .find(|r| r.contains("over an administrative unit"))
                .expect("advice");
            assert!(advice.contains("who is in the unit"), "{advice}");
            // The audit can't know this, so it may not say it.
            for word in ["safe", "scoped", "confined"] {
                assert!(!advice.contains(word), "{advice}");
            }
        }
    }
    // Two roles add up.
    let [item, _] = scored_with_roles(Some(vec![
        unit_role(HELPDESK_ADMIN_ROLE, "Finance"),
        unit_role(PRIVILEGED_AUTH_ADMIN_ROLE, "Sales"),
    ]));
    assert_eq!(item.risk_score, sp_base + 13);
    // Unreadable roles are unknown, never a finding.
    assert!(
        scored_with_roles(None)
            .iter()
            .all(|i| unit_line(i).is_none())
    );
}

/// Every privileged role a principal holds is named by exactly one of Rule 26's
/// limited line, Rule 27 and Rule 29, whatever it holds beside it: a role named
/// by none is invisible, and one named by two is scored twice.
#[test]
fn a_held_privileged_role_is_named_by_exactly_one_rule() {
    use crate::scoping::admin_unit::{
        DIRECTORY_WRITE_MAPPINGS, GLOBAL_ADMIN_ROLE_TEMPLATE_ID,
        PRIVILEGED_ROLE_ADMIN_ROLE_TEMPLATE_ID,
    };
    // The roles a finding line names, less its units.
    let named_by = |item: &AuditItem, marker: &str| -> Vec<String> {
        item.issues
            .iter()
            .filter_map(|i| i.strip_prefix(marker))
            .flat_map(|list| list.split(", "))
            .map(|r| r.split(" (").next().unwrap_or(r).trim().to_string())
            .collect()
    };
    let mut permissions: Vec<Vec<&str>> = vec![
        vec![],
        vec!["User.Read.All"],
        vec!["Directory.ReadWrite.All"],
        vec!["RoleManagement.ReadWrite.Directory"],
        vec!["AppRoleAssignment.ReadWrite.All"],
    ];
    permissions.extend(DIRECTORY_WRITE_MAPPINGS.iter().map(|m| vec![m.permission]));
    let beside: [Vec<HeldDirectoryRole>; 4] = [
        vec![],
        vec![tenant_role(GLOBAL_ADMIN_ROLE_TEMPLATE_ID)],
        vec![tenant_role(PRIVILEGED_ROLE_ADMIN_ROLE_TEMPLATE_ID)],
        vec![tenant_role(USER_ADMIN_ROLE)],
    ];
    let mut by_rule = [0; 3];
    for role in PRIVILEGED_DIRECTORY_ROLES {
        for own in [
            vec![unit_role(role.template_id, "Finance")],
            vec![tenant_role(role.template_id)],
            vec![
                unit_role(role.template_id, "Finance"),
                tenant_role(role.template_id),
            ],
        ] {
            for values in &permissions {
                for other in &beside {
                    let mut perms = sp_perms(values);
                    perms.directory_roles = Some([own.clone(), other.clone()].concat());
                    for item in [
                        score_service_principal(&base_sp(), &perms, now()),
                        score_application(&base_app(), None, &perms, now()),
                    ] {
                        let times = [
                            issue::SCOPED_DIRECTORY_WRITE,
                            issue::PRIVILEGED_DIRECTORY_ROLES,
                            issue::UNIT_LIMITED_ADMIN_ROLES,
                        ]
                        .map(|m| {
                            named_by(&item, m)
                                .iter()
                                .filter(|n| *n == role.name)
                                .count()
                        });
                        assert_eq!(
                            times.iter().sum::<usize>(),
                            1,
                            "{} {times:?} with {:?} and {values:?}: {:?}",
                            role.name,
                            perms.directory_roles,
                            item.issues
                        );
                        for (n, t) in by_rule.iter_mut().zip(times) {
                            *n += t;
                        }
                    }
                }
            }
        }
    }
    assert!(by_rule.iter().all(|n| *n > 0), "{by_rule:?}");
}

/// The finding this rule exists for: a Global Administrator with no
/// application permission scored zero and was not even listed.
#[test]
fn each_privileged_role_scores_its_tier_on_both_row_kinds() {
    let [sp_base, app_base] = scored_with_roles(Some(Vec::new())).map(|i| i.risk_score);
    for role in PRIVILEGED_DIRECTORY_ROLES {
        let points = match role.tier {
            PrivilegedRoleTier::TierZero => 25,
            PrivilegedRoleTier::Write => 10,
            PrivilegedRoleTier::ReadOnly => 5,
        };
        // Graph's ids are compared without case.
        let held = Some(vec![tenant_role(&role.template_id.to_ascii_uppercase())]);
        let [sp, app] = scored_with_roles(held);
        assert_eq!(sp.risk_score, sp_base + points, "{}", role.name);
        assert_eq!(app.risk_score, app_base + points, "{}", role.name);
        for item in [&sp, &app] {
            let line = role_line(item).unwrap_or_else(|| panic!("no finding for {}", role.name));
            assert!(line.contains(role.name), "{line}");
            assert!(item.remediations.is_empty(), "{}: advice only", role.name);
        }
        if role.tier == PrivilegedRoleTier::TierZero {
            assert_eq!(sp.risk_level, RiskLevel::Critical, "{}", role.name);
        }
    }
}

/// The roles an operator would call "tier 0" must stay there: each matches a
/// permission `TIER0_APP_PERMISSIONS` already ranks Critical.
#[test]
fn the_tier_zero_roles_are_pinned() {
    let tier0: Vec<&str> = PRIVILEGED_DIRECTORY_ROLES
        .iter()
        .filter(|r| r.tier == PrivilegedRoleTier::TierZero)
        .map(|r| r.name)
        .collect();
    assert_eq!(
        tier0,
        [
            "Global Administrator",
            "Privileged Role Administrator",
            "Privileged Authentication Administrator",
            "Application Administrator",
            "Cloud Application Administrator",
            "Domain Name Administrator",
            "Hybrid Identity Administrator",
            "External Identity Provider Administrator",
            "Conditional Access Administrator",
            "Security Administrator",
            "Partner Tier1 Support",
            "Partner Tier2 Support",
        ]
    );
}

/// Most of these roles can't be limited to an administrative unit, so the
/// advice may suggest one only for those Microsoft lists as assignable there
/// ("Assign Microsoft Entra roles", `manage-roles-portal`), by name.
#[test]
fn an_admin_unit_is_suggested_only_for_a_role_that_fits_one() {
    let fits: Vec<&str> = PRIVILEGED_DIRECTORY_ROLES
        .iter()
        .filter(|r| r.fits_admin_unit)
        .map(|r| r.name)
        .collect();
    assert_eq!(
        fits,
        [
            "Privileged Authentication Administrator",
            "Authentication Administrator",
            "Cloud Device Administrator",
            "Helpdesk Administrator",
            "Password Administrator",
            "User Administrator",
        ]
    );
    for role in PRIVILEGED_DIRECTORY_ROLES {
        for item in scored_with_roles(Some(vec![tenant_role(role.template_id)])) {
            let advice = item
                .recommendations
                .iter()
                .find(|r| r.contains("holds an admin role"))
                .unwrap_or_else(|| panic!("no advice for {}", role.name));
            assert_eq!(
                advice.contains(&format!("{} can be limited", role.name)),
                fits.contains(&role.name),
                "{advice}"
            );
            assert_eq!(
                advice.contains("administrative unit"),
                fits.contains(&role.name),
                "{advice}"
            );
        }
    }
    // Held together, only the one that fits is named.
    use crate::scoping::admin_unit::GLOBAL_ADMIN_ROLE_TEMPLATE_ID;
    let [item, _] = scored_with_roles(Some(vec![
        tenant_role(GLOBAL_ADMIN_ROLE_TEMPLATE_ID),
        tenant_role(USER_ADMIN_ROLE),
    ]));
    let advice = item.recommendations.last().expect("advice");
    assert!(
        advice.contains(". User Administrator can be limited to an administrative unit"),
        "{advice}"
    );
}

/// Points add up per role, and a role listed twice counts once.
#[test]
fn privileged_roles_add_up_and_are_named_by_tier() {
    use crate::scoping::admin_unit::GLOBAL_ADMIN_ROLE_TEMPLATE_ID;
    const GLOBAL_READER: &str = "f2ef992c-3afb-46b9-b7cf-a126ee74c451";
    let [item, _] = scored_with_roles(Some(vec![
        tenant_role(GLOBAL_READER),
        tenant_role(USER_ADMIN_ROLE),
        tenant_role(GLOBAL_ADMIN_ROLE_TEMPLATE_ID),
        tenant_role(GLOBAL_ADMIN_ROLE_TEMPLATE_ID),
    ]));
    assert_eq!(item.risk_score, 25 + 10 + 5);
    assert_eq!(
        role_line(&item).map(String::as_str),
        Some(
            "Tenant-wide admin roles: Global Administrator (tier-0), User Administrator, \
             Global Reader (read-only)"
        )
    );
}

/// A unit-scoped role doesn't reach the whole tenant, a role outside the table
/// can't be judged, and an unreadable list is unknown: none of them is this
/// finding.
#[test]
fn only_a_known_tenant_wide_role_is_a_finding() {
    for roles in [
        None,
        Some(Vec::new()),
        Some(vec![unit_role(USER_ADMIN_ROLE, "Finance")]),
        // Directory Readers, then a custom role.
        Some(vec![tenant_role("88d8e3e3-8f55-4a1e-953a-9b9898b8876b")]),
        Some(vec![tenant_role("00000000-aaaa-bbbb-cccc-000000000000")]),
    ] {
        for item in scored_with_roles(roles.clone()) {
            assert!(role_line(&item).is_none(), "{roles:?}: {:?}", item.issues);
        }
    }
}
