//! Unit tests for the Exchange command layer (`super`).
//!
//! Pure decisions are tested beside their code in `azapptoolkit-exchange`;
//! only the command-layer glue is tested here.

use super::*;

use azapptoolkit_core::models::AppRoleAssignment;
use azapptoolkit_core::scoping::{
    EWS_FULL_ACCESS_AS_APP, MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID,
};

use crate::dto::exchange::AapItemStatus;

/// A Microsoft Graph permission as the resolver receives it.
fn graph_perm(value: &str) -> ScopableMailPermission {
    ScopableMailPermission::on_resource(MICROSOFT_GRAPH_APP_ID, value)
        .expect("a scopable Graph mail permission")
}

fn grant(resource_sp_id: &str, app_role_id: &str) -> AppRoleAssignment {
    AppRoleAssignment {
        id: format!("assign-{app_role_id}"),
        resource_id: resource_sp_id.to_string(),
        app_role_id: app_role_id.to_string(),
        ..Default::default()
    }
}

#[test]
fn scope_and_group_names_follow_distinct_conventions() {
    let app = "71487acd-ec93-476d-bd0e-6c8b31831053";
    // The management scope and its backing mail-group are deliberately named
    // apart so they never collide: scope = `app_scope_<app>`,
    // group = `app_scope_group_<app>`. Both defaults are user-overridable via
    // the Settings naming patterns (resolved by `TenantDefaults`).
    let d = TenantDefaults::default();
    assert_eq!(d.scope_name_for(app), format!("app_scope_{app}"));
    assert_eq!(d.group_name_for(app), format!("app_scope_group_{app}"));
    assert_ne!(d.scope_name_for(app), d.group_name_for(app));
}

#[test]
fn alias_is_safe_and_bounded() {
    let app = "71487acd-ec93-476d-bd0e-6c8b31831053";
    let alias = sanitize_alias(&TenantDefaults::default().group_name_for(app));
    // A GUID-based name is already alias-safe and well under the 64 cap.
    assert_eq!(alias, format!("app_scope_group_{app}"));
    assert!(alias.len() <= 64);
    // Disallowed characters are dropped; length is capped.
    let messy = sanitize_alias(&format!("azapptoolkit_a b@c!{}", "x".repeat(80)));
    assert!(
        messy
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    );
    assert_eq!(messy.len(), 64);
}

#[tokio::test]
async fn audit_cached_scopes_skip_probe_and_cache_for_nonmail_perms() {
    // An app with no scopable mail permission must short-circuit before any
    // Exchange call (the base points nowhere) AND leave no cache entry —
    // otherwise the audit would create a useless entry per non-mail app,
    // bloating the cache it's meant to reuse. The resolver now takes
    // `(value, role)` pairs the caller's resource-aware gate produced, so a
    // non-mail value can no longer even be passed: the empty slice IS that
    // app's vetted set.
    use azapptoolkit_core::token::StaticTokenProvider;
    let cache = Cache::new();
    let exo = ExchangeClient::with_base_url(
        StaticTokenProvider::new("t"),
        "tenant-1",
        "admin@contoso.com",
        "http://127.0.0.1:9".to_string(),
    );
    let out =
        resolve_mail_scopes_audit_cached(&cache, "tenant-1", &exo, "app-1", &[], &HashSet::new())
            .await
            .unwrap();
    assert!(out.is_empty());
    // The whole audit discriminator for this app is absent (empty perm set).
    let key = audit_mail_scopes_key("tenant-1", "app-1", &[], &HashSet::new());
    assert!(
        cache
            .get::<HashMap<String, MailPermissionScope>>(CacheKind::Lists, &key)
            .is_none()
    );
}

/// A `Test-ServicePrincipalAuthorization` mock that answers every cmdlet POST
/// with one scoped row for `role`, and the client pointed at it.
async fn exo_answering_one_scoped_row(
    role: &str,
    granted: &str,
) -> (wiremock::MockServer, ExchangeClient) {
    use azapptoolkit_core::token::StaticTokenProvider;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "RoleName": role,
                "GrantedPermissions": granted,
                "AllowedResourceScope": "app_scope_app-1",
                "ScopeType": "CustomRecipientScope",
                "InScope": "Not Run"
            }]
        })))
        .mount(&server)
        .await;
    let exo = ExchangeClient::with_base_url(
        StaticTokenProvider::new("t"),
        "tenant-1",
        "admin@contoso.com",
        server.uri(),
    );
    (server, exo)
}

#[tokio::test]
async fn the_ews_scope_is_resolved_not_short_circuited() {
    // The join the two halves lacked: `azapptoolkit_exchange::targets`'s
    // `declared_targets_span_graph_and_the_legacy_ews_scope` proves the EWS
    // `full_access_as_app` target reaches the resolver, and this proves the resolver PROBES for it and keys a verdict
    // under it. The resolver used to re-derive the role against Microsoft
    // Graph, which has no such permission, so an EWS-only set returned
    // `Ok(empty)` with zero requests — the Permissions tab showed `Unknown`
    // forever and the audit scored a correctly scoped EWS grant org-wide.
    // `enrich = false` keeps the AAP / Get-ManagementScope calls out of it.
    let (server, exo) =
        exo_answering_one_scoped_row("Application EWS.AccessAsApp", "EWS.AccessAsApp").await;
    let out = resolve_mail_scopes(
        &exo,
        "app-1",
        &[ScopableMailPermission::on_resource(
            OFFICE365_EXCHANGE_ONLINE_APP_ID,
            EWS_FULL_ACCESS_AS_APP,
        )
        .expect("the EWS scope is scopable")],
        &HashSet::new(),
        false,
    )
    .await
    .unwrap();
    assert!(
        matches!(
            out.get(EWS_FULL_ACCESS_AS_APP),
            Some(MailPermissionScope::Scoped {
                mechanism: ScopeMechanism::Rbac,
                scope_name: Some(name),
                ..
            }) if name == "app_scope_app-1"
        ),
        "the EWS row must carry the probe's verdict: {out:?}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "exactly one Test-ServicePrincipalAuthorization probe was attempted"
    );
}

#[tokio::test]
async fn a_graph_mail_row_resolves_through_the_same_path() {
    // Positive control for the test above: a Graph row takes the identical
    // path, so the EWS fix did not special-case one resource.
    let (server, exo) = exo_answering_one_scoped_row("Application Mail.Read", "Mail.Read").await;
    let out = resolve_mail_scopes(
        &exo,
        "app-1",
        &[graph_perm("Mail.Read")],
        &HashSet::new(),
        false,
    )
    .await
    .unwrap();
    assert!(matches!(
        out.get("Mail.Read"),
        Some(MailPermissionScope::Scoped {
            mechanism: ScopeMechanism::Rbac,
            ..
        })
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[test]
fn the_audit_verdict_key_carries_the_orgwide_snapshot_it_was_reconciled_against() {
    let scopable = |vals: &[&str]| -> Vec<ScopableMailPermission> {
        vals.iter()
            .map(|v| ScopableMailPermission {
                value: v.to_string(),
                exchange_role: "Application Mail.Read",
                aap_confinable: true,
            })
            .collect()
    };
    let set = |vals: &[&str]| -> HashSet<String> { vals.iter().map(|v| v.to_string()).collect() };
    let key = |s: &[&str], o: &[&str]| audit_mail_scopes_key("t1", "app-1", &scopable(s), &set(o));

    // Order-insensitive, and an org-wide grant the app's scopable set does not
    // name cannot change the verdict, so it does not split the key.
    assert_eq!(
        key(&["Mail.Send", "Mail.Read"], &[]),
        key(&["Mail.Read", "Mail.Send"], &["Calendars.Read"])
    );
    // A stripped (or newly consented) org-wide grant the verdict reconciles
    // against is a different key: a verdict built from the run-start snapshot
    // is never read by a run that sees the live set.
    assert_ne!(
        key(&["Mail.Read"], &["Mail.Read"]),
        key(&["Mail.Read"], &[])
    );
    // Still under the one prefix `invalidate_app_details` drops.
    assert!(key(&["Mail.Read"], &[]).starts_with("t1|mail_scopes|audit|app-1|"));
}

#[tokio::test]
async fn a_verdict_cached_against_a_stale_orgwide_snapshot_is_not_served_to_a_fresh_one() {
    // Run 1 read the org-wide set at its start, before a strip removed
    // `Mail.Read`; its verdict is cached. Run 2 reads the live (stripped) set
    // and must probe again rather than serve run 1's reconciliation.
    let (server, exo) = exo_answering_one_scoped_row("Application Mail.Read", "Mail.Read").await;
    let cache = Cache::new();
    let scopable = [graph_perm("Mail.Read")];
    let stale: HashSet<String> = ["Mail.Read".to_string()].into();

    let first =
        resolve_mail_scopes_audit_cached(&cache, "tenant-1", &exo, "app-1", &scopable, &stale)
            .await
            .unwrap();
    let fresh = resolve_mail_scopes_audit_cached(
        &cache,
        "tenant-1",
        &exo,
        "app-1",
        &scopable,
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        2,
        "the fresh snapshot must miss the stale verdict and probe"
    );
    assert!(matches!(
        fresh.get("Mail.Read"),
        Some(MailPermissionScope::Scoped { .. })
    ));
    assert_ne!(
        format!("{first:?}"),
        format!("{fresh:?}"),
        "the stale snapshot reconciled to a different verdict, which is why it must not be served"
    );

    // The same snapshot again is a hit: no further probe.
    resolve_mail_scopes_audit_cached(
        &cache,
        "tenant-1",
        &exo,
        "app-1",
        &scopable,
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

/// A Graph target on its own appRole, keyed `role-<value>`.
fn graph_target(value: &str) -> ExchangeTarget {
    ExchangeTarget {
        graph_value: value.to_string(),
        exchange_role: "Application Mail.Read",
        app_role_id: format!("role-{value}"),
        resource_app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
        resource_sp_object_id: "graph-sp".to_string(),
        aap_confinable: true,
    }
}

#[test]
fn a_declared_but_never_granted_permission_is_not_reported_org_wide() {
    // The wizard declares each permission before scoping it, so a target is
    // routinely declared but NOT held. Only a live assignment is org-wide reach:
    // "targets minus removed" would name Mail.Send on every wizard run.
    let targets = [graph_target("Mail.Read"), graph_target("Mail.Send")];
    let assignments = [grant("graph-sp", "role-Mail.Read")];
    assert_eq!(
        still_held_orgwide(&targets, &assignments, &[]),
        ["Mail.Read"]
    );
    assert!(still_held_orgwide(&targets, &assignments, &["Mail.Read".to_string()]).is_empty());
}

#[test]
fn still_org_wide_matches_on_resource_and_role() {
    // Graph's appRole id assigned on Exchange Online's resource is not the
    // Graph grant the target names.
    let targets = [graph_target("Mail.Read")];
    let assignments = [grant("exo-sp", "role-Mail.Read")];
    assert!(still_held_orgwide(&targets, &assignments, &[]).is_empty());
}

#[test]
fn still_org_wide_names_a_permission_once() {
    // Two targets can carry one value (several values map to one role, or a
    // caller repeats it); the note names it once.
    let targets = [graph_target("Mail.Read"), graph_target("Mail.Read")];
    let assignments = [grant("graph-sp", "role-Mail.Read")];
    assert_eq!(
        still_held_orgwide(&targets, &assignments, &[]),
        ["Mail.Read"]
    );
}

#[test]
fn the_not_effective_note_names_every_permission() {
    let note = still_granted_orgwide(&["Mail.Read", "Mail.Send"]);
    assert!(note.contains("Mail.Read"), "{note}");
    assert!(note.contains("Mail.Send"), "{note}");
    assert!(note.contains("organization-wide"), "{note}");
    assert_eq!(it_or_them(1), "it");
    assert_eq!(it_or_them(2), "them");
}

#[test]
fn retired_groups_note_names_them_and_only_claims_clean_when_it_is() {
    let clean = RetiredScopeGroupDto {
        display_name: Some("Sales Mailboxes".into()),
        primary_smtp_address: None,
        distinguished_name: "CN=Sales,DC=x".into(),
        still_referenced_by: Vec::new(),
        reference_check_complete: true,
    };
    let note = retired_groups_note(std::slice::from_ref(&clean));
    assert!(note.starts_with("'Sales Mailboxes' is"), "{note}");
    assert!(note.contains("can be cleaned up"), "{note}");

    // A live reference must NOT read as cleanable.
    let referenced = RetiredScopeGroupDto {
        still_referenced_by: vec!["management scope 'app_scope_other'".into()],
        ..clean.clone()
    };
    let note = retired_groups_note(&[referenced]);
    assert!(!note.contains("can be cleaned up"), "{note}");
    assert!(note.contains("review the notes"), "{note}");

    // Nor may an INCOMPLETE check — an unknown is not a clean bill of
    // health. The name falls back to the DN, still enough to find it.
    let unchecked = RetiredScopeGroupDto {
        display_name: None,
        primary_smtp_address: None,
        distinguished_name: "CN=Ghost,DC=x".into(),
        still_referenced_by: Vec::new(),
        reference_check_complete: false,
    };
    let note = retired_groups_note(&[unchecked]);
    assert!(note.starts_with("'CN=Ghost,DC=x' is"), "{note}");
    assert!(!note.contains("can be cleaned up"), "{note}");

    assert!(
        !retired_groups_note(&[]).is_empty(),
        "no resolved group must still read as a sentence"
    );
}

/// A pre-existing scope confining a DIFFERENT group set is not agreement.
///
/// This is the comparison behind the fail-closed guard. Before it, the
/// migration assigned roles against whatever scope was already there
/// whenever it was not permitted to repoint — so the app's live mailbox
/// reach became that stale scope's, its org-wide grants were stripped, the
/// legacy policy was deleted, and the report printed the filter this run had
/// computed rather than the one in force.
#[test]
fn a_divergent_or_unreadable_scope_filter_is_never_agreement() {
    let wanted =
        azapptoolkit_exchange::client::member_of_group_filter(&["CN=Managed,DC=x".to_string()]);

    // Same group set, different formatting: Exchange normalizes OPATH, so
    // this must NOT read as divergent or every re-run would refuse.
    assert!(scope_filter_agrees(
        "(MemberOfGroup  -eq  'CN=Managed,DC=x')",
        &wanted
    ));
    // Exchange echoes DNs in its own casing: still the same group.
    assert!(scope_filter_agrees(
        "MemberOfGroup -eq 'cn=managed,dc=X'",
        &wanted
    ));

    // A different group set is the case that used to sail through.
    assert!(!scope_filter_agrees(
        "MemberOfGroup -eq 'CN=SomethingElse,DC=x'",
        &wanted
    ));

    // A superset is still divergent — wider, and still not what was asked.
    assert!(!scope_filter_agrees(
        "MemberOfGroup -eq 'CN=Managed,DC=x' -or MemberOfGroup -eq 'CN=Extra,DC=x'",
        &wanted
    ));

    // Unreadable is never agreement: an unstatable reach cannot be asserted
    // equal to an intended one.
    assert!(!scope_filter_agrees(
        "MemberOfGroup -like 'CN=Managed,DC=x'",
        &wanted
    ));
    assert!(!scope_filter_agrees(
        "RecipientTypeDetails -eq 'UserMailbox'",
        &wanted
    ));
    assert!(!scope_filter_agrees("", &wanted));

    // Names the wanted group AND something else. The DN-set comparison this
    // used to be read every one of these as "confines exactly {Managed}", so
    // the migration bound the app's roles to the scope and stripped its
    // org-wide grants — against a reach of every user mailbox, every mailbox
    // but Managed, or a narrower set the report did not describe.
    for compound in [
        "MemberOfGroup -eq 'CN=Managed,DC=x' -or RecipientTypeDetails -eq 'UserMailbox'",
        "MemberOfGroup -eq 'CN=Managed,DC=x' -and RecipientTypeDetails -eq 'UserMailbox'",
        "-not (MemberOfGroup -eq 'CN=Managed,DC=x')",
        "(-not(MemberOfGroup -eq 'CN=Managed,DC=x'))",
        "CustomAttribute1 -eq \"MemberOfGroup -eq 'CN=Managed,DC=x'\"",
    ] {
        assert!(!scope_filter_agrees(compound, &wanted), "{compound}");
    }
    // ...while Exchange's own re-parenthesising of the pure chain still agrees.
    assert!(scope_filter_agrees(
        "((MemberOfGroup -eq 'CN=Managed,DC=x'))",
        &wanted
    ));
}

/// The migration and the scoped grant both refuse a pre-existing scope that
/// confines nothing, through the one guard.
///
/// `ensure_management_scope` is create-only, so such a scope is KEPT.
/// Proceeding assigned this app's roles against it, then stripped the
/// org-wide Entra grants and deleted the legacy policy — leaving the app
/// reaching every mailbox in the tenant while the report said it had been
/// confined, which is strictly worse than the policy it replaced. The
/// migration reached it through `repoint_scope_if_stale`, which returned
/// silently on `None`, and through the two branches that never called it at
/// all; the grant kept its own inline copy of the guard, now this one.
#[test]
fn a_scope_with_no_recipient_filter_fails_closed_on_either_path() {
    let scope = |filter: Option<&str>| ExoManagementScope {
        name: Some("app_scope_1".into()),
        identity: Some("app_scope_1".into()),
        recipient_filter: filter.map(str::to_string),
    };
    let migration = MIGRATION_ONTO_UNRESTRICTED_SCOPE;

    // No scope yet: the clean path — `ensure_management_scope` creates it
    // below with exactly the filter the migration computed.
    assert_eq!(
        scope_filter_decision(None, "app_scope_1", migration).unwrap(),
        None
    );

    // A scope with a filter is readable, and its filter is handed back so
    // the repoint can compare group sets without a second round trip.
    assert_eq!(
        scope_filter_decision(
            Some(scope(Some("MemberOfGroup -eq 'CN=a,DC=x'"))),
            "app_scope_1",
            migration
        )
        .unwrap()
        .as_deref(),
        Some("MemberOfGroup -eq 'CN=a,DC=x'")
    );

    // The fail-closed case, one code on both paths so one UI mapping covers
    // both, each naming its own stakes.
    for (consequence, other) in [
        (migration, GRANT_ONTO_UNRESTRICTED_SCOPE),
        (GRANT_ONTO_UNRESTRICTED_SCOPE, migration),
    ] {
        let err = scope_filter_decision(Some(scope(None)), "app_scope_1", consequence)
            .expect_err("an unrestricted scope must not be assigned against");
        assert_eq!(err.code, "scope_filter_unreadable");
        assert!(
            err.message.contains("confines nothing"),
            "the refusal must say WHY, not just that it refused: {}",
            err.message
        );
        assert!(
            err.message
                .contains(&format!("{consequence} Nothing was changed.")),
            "{}",
            err.message
        );
        assert!(!err.message.contains(other), "{}", err.message);
    }
}

/// The managed identity the grant-core tests scope, and its app.
const MI: &str = "mi-1";
const MI_APP: &str = "app-1";
const FINANCE_DN: &str = "CN=Finance,DC=x";

/// One tenant for a managed identity's scoped grant, Graph and Exchange on ONE
/// mock server, so `received_requests` is the whole run in order. `mi-1` is
/// app `app-1`, named `Payroll MI` in Graph, and holds Microsoft Graph's
/// `Mail.Read` org-wide (`a-mail`, whose DELETE succeeds); Exchange has no
/// pointer for it yet and resolves the group `Finance`; this app's management
/// scope is `existing_scope` (`None`: not there yet);
/// `New-ManagementRoleAssignment` answers `assign`.
async fn mi_scope_tenant(
    existing_scope: Option<serde_json::Value>,
    assign: wiremock::ResponseTemplate,
) -> (wiremock::MockServer, AppState, ExchangeClient) {
    use azapptoolkit_core::token::StaticTokenProvider;
    use wiremock::matchers::{body_string_contains, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let ok = |body: serde_json::Value| ResponseTemplate::new(200).set_body_json(body);
    let resource = |app_id: &str| {
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", format!("appId eq '{app_id}'")))
    };
    Mock::given(method("GET"))
        .and(path(format!("/v1.0/servicePrincipals/{MI}")))
        .respond_with(ok(serde_json::json!({
            "id": MI, "appId": MI_APP, "displayName": "Payroll MI"
        })))
        .mount(&server)
        .await;
    resource(MICROSOFT_GRAPH_APP_ID)
        .respond_with(ok(serde_json::json!({ "value": [{
            "id": "graph-sp", "appId": MICROSOFT_GRAPH_APP_ID,
            "appRoles": [{ "id": "r-mail", "value": "Mail.Read" }]
        }] })))
        .mount(&server)
        .await;
    resource(OFFICE365_EXCHANGE_ONLINE_APP_ID)
        .respond_with(ok(serde_json::json!({ "value": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1.0/servicePrincipals/{MI}/appRoleAssignments"
        )))
        .respond_with(ok(serde_json::json!({ "value": [{
            "id": "a-mail", "principalId": MI, "resourceId": "graph-sp", "appRoleId": "r-mail"
        }] })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/v1.0/servicePrincipals/{MI}/appRoleAssignments/a-mail"
        )))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    // Every cmdlet is a POST to the one InvokeCommand URL, told apart by name.
    let cmdlet =
        |name: &str| Mock::given(method("POST")).and(body_string_contains(format!("\"{name}\"")));
    cmdlet("Get-ServicePrincipal")
        .respond_with(ok(serde_json::json!({ "value": [] })))
        .mount(&server)
        .await;
    cmdlet("New-ServicePrincipal")
        .respond_with(ok(serde_json::json!({ "value": [{
            "AppId": MI_APP, "ObjectId": MI, "DisplayName": "Payroll MI"
        }] })))
        .mount(&server)
        .await;
    cmdlet("Get-Group")
        .respond_with(ok(serde_json::json!({ "value": [{
            "Name": "Finance", "DistinguishedName": FINANCE_DN
        }] })))
        .mount(&server)
        .await;
    let scopes: Vec<serde_json::Value> = existing_scope.into_iter().collect();
    cmdlet("Get-ManagementScope")
        .respond_with(ok(serde_json::json!({ "value": scopes })))
        .mount(&server)
        .await;
    cmdlet("New-ManagementScope")
        .respond_with(ok(serde_json::json!({ "value": [{
            "Name": "app_scope_app-1",
            "RecipientFilter": format!("MemberOfGroup -eq '{FINANCE_DN}'")
        }] })))
        .mount(&server)
        .await;
    cmdlet("Get-ManagementRoleAssignment")
        .respond_with(ok(serde_json::json!({ "value": [] })))
        .mount(&server)
        .await;
    cmdlet("New-ManagementRoleAssignment")
        .respond_with(assign)
        .mount(&server)
        .await;

    let state = AppState::for_test("t1", &server.uri());
    let exo = ExchangeClient::with_base_url(
        StaticTokenProvider::new("t"),
        "t1",
        "admin@contoso.com",
        server.uri(),
    );
    (server, state, exo)
}

/// `New-ManagementRoleAssignment` landing the scoped `Mail.Read` role.
fn role_assigned() -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [{
        "Role": "Application Mail.Read", "CustomResourceScope": "app_scope_app-1", "Identity": "ra-1"
    }] }))
}

/// Runs the managed-identity grant core for `mi-1` with the webview's
/// `app_id`: `Mail.Read`, scoped to `Finance`, its org-wide grant stripped.
async fn scope_mi(
    state: &AppState,
    exo: &ExchangeClient,
    app_id: &str,
) -> Result<ExchangeAccessResult, UiError> {
    grant_managed_identity_scope(
        state,
        exo,
        "t1",
        &TenantDefaults::default(),
        ManagedIdentityScope {
            managed_identity_id: MI,
            app_id,
            mail_permissions: &["Mail.Read".to_string()],
            groups: &["Finance".to_string()],
            remove_unscoped: true,
            report: ReportUntargeted::for_picked(None),
        },
    )
    .await
}

/// Whether `r` sent the Exchange cmdlet `name`.
fn is_cmdlet(r: &wiremock::Request, name: &str) -> bool {
    r.method == wiremock::http::Method::POST
        && String::from_utf8_lossy(&r.body).contains(&format!("\"{name}\""))
}

/// The webview sends the managed identity and its app as two ids, and the core
/// assigns roles to one and strips org-wide grants from the other. A pair that
/// names two principals is refused after one read, before Exchange or a Graph
/// write is touched: trusting it confined one app while stripping another
/// principal's mail access, and reported the scoping as done.
#[tokio::test]
async fn a_managed_identity_paired_with_another_app_is_refused_before_any_write() {
    let (server, state, exo) = mi_scope_tenant(None, role_assigned()).await;

    let err = scope_mi(&state, &exo, "app-2")
        .await
        .expect_err("a drifted pair is refused");

    assert_eq!(err.code, "principal_mismatch");
    let requests = server.received_requests().await.unwrap();
    let sent: Vec<String> = requests
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect();
    assert_eq!(
        sent,
        [format!("GET /v1.0/servicePrincipals/{MI}")],
        "only the service principal is read"
    );
}

/// End to end, in order: the pairing read, the existing-scope guard, the
/// scope, the scoped role, and only then the strip of the org-wide grant —
/// scoped access lands before broad access goes, so a failure never strands
/// the principal. `ensure_management_scope` reads the scope too, so the guard
/// is proven by TWO reads before the create, not by the first one alone.
#[tokio::test]
async fn a_scoped_grant_lands_before_the_org_wide_grant_is_stripped() {
    let (server, state, exo) = mi_scope_tenant(None, role_assigned()).await;

    let out = scope_mi(&state, &exo, MI_APP)
        .await
        .expect("the grant runs");

    assert_eq!(out.scope_name, "app_scope_app-1");
    assert_eq!(out.roles_assigned, ["Application Mail.Read"]);
    assert_eq!(out.removed_entra_grants, ["Mail.Read"]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);

    let requests = server.received_requests().await.unwrap();
    let first = |what: &str, hit: &dyn Fn(&wiremock::Request) -> bool| {
        requests
            .iter()
            .position(hit)
            .unwrap_or_else(|| panic!("no {what}"))
    };
    let pairing = first("pairing read", &|r| {
        r.url.path() == format!("/v1.0/servicePrincipals/{MI}")
    });
    let exchange = first("Exchange call", &|r| {
        r.url.path().ends_with("/InvokeCommand")
    });
    let pointer = first("pointer", &|r| is_cmdlet(r, "New-ServicePrincipal"));
    assert!(
        String::from_utf8_lossy(&requests[pointer].body).contains(r#""DisplayName":"Payroll MI""#),
        "the Exchange pointer takes the name Graph returned with the service principal"
    );
    let guard = first("guard", &|r| is_cmdlet(r, "Get-ManagementScope"));
    let scope = first("scope", &|r| is_cmdlet(r, "New-ManagementScope"));
    let scope_reads = requests[..scope]
        .iter()
        .filter(|r| is_cmdlet(r, "Get-ManagementScope"))
        .count();
    assert_eq!(
        scope_reads, 2,
        "the guard's read and `ensure_management_scope`'s both precede the create"
    );
    let assign = first("scoped role", &|r| {
        is_cmdlet(r, "New-ManagementRoleAssignment")
    });
    let strip = first("strip", &|r| r.method == wiremock::http::Method::DELETE);
    assert!(
        pairing < exchange && guard < scope && scope < assign && assign < strip,
        "pairing {pairing} < exchange {exchange}; guard {guard} < scope {scope} < \
         role {assign} < strip {strip}"
    );
}

const GRAPH_MAIL_READ: &str = "810c84a8-4a9e-49e6-bf7d-12d183f40d01";

/// Mounts service principal `sp_id` holding one Graph `Mail.Read` grant set to
/// expire on `date`, over the tenant's own mocks, and accepts its removal and
/// the tag write.
async fn mount_expiring_mail_read(
    server: &wiremock::MockServer,
    sp_id: &str,
    app_id: &str,
    date: &str,
) {
    use wiremock::matchers::{method, path, path_regex, query_param};
    use wiremock::{Mock, ResponseTemplate};

    let ok = |body: serde_json::Value| ResponseTemplate::new(200).set_body_json(body);
    let tag =
        format!("azapptoolkit:grantExpiry:v1|{MICROSOFT_GRAPH_APP_ID}|{GRAPH_MAIL_READ}|{date}");
    Mock::given(method("GET"))
        .and(path(format!("/v1.0/servicePrincipals/{sp_id}")))
        .respond_with(ok(serde_json::json!({
            "id": sp_id, "appId": app_id, "displayName": "App", "tags": ["HideApp", tag]
        })))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .and(query_param(
            "$filter",
            format!("appId eq '{MICROSOFT_GRAPH_APP_ID}'"),
        ))
        .respond_with(ok(serde_json::json!({ "value": [{
            "id": "graph-sp", "appId": MICROSOFT_GRAPH_APP_ID,
            "appRoles": [{ "id": GRAPH_MAIL_READ, "value": "Mail.Read" }]
        }] })))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1.0/servicePrincipals/{sp_id}/appRoleAssignments"
        )))
        .respond_with(ok(serde_json::json!({ "value": [{
            "id": "a-mail", "principalId": sp_id, "resourceId": "graph-sp",
            "appRoleId": GRAPH_MAIL_READ
        }] })))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path_regex("/appRoleAssignments/a-mail$"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/v1.0/servicePrincipals/{sp_id}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
}

/// The bodies of the service principal writes `server` got.
async fn sp_patches(server: &wiremock::MockServer) -> Vec<serde_json::Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method == wiremock::http::Method::PATCH)
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

/// A scoped grant ends the expiry of the org-wide grant it strips, passed or
/// not, and says the scoped access has no date and where to remove it.
#[tokio::test]
async fn a_scoped_grant_ends_the_expiry_of_the_grant_it_strips() {
    for date in ["2020-01-01", "2099-01-01"] {
        let (server, state, exo) = mi_scope_tenant(None, role_assigned()).await;
        mount_expiring_mail_read(&server, MI, MI_APP, date).await;

        let out = scope_mi(&state, &exo, MI_APP)
            .await
            .expect("the grant runs");

        assert_eq!(out.removed_entra_grants, ["Mail.Read"]);
        assert_eq!(
            sp_patches(&server).await,
            [serde_json::json!({ "tags": ["HideApp"] })]
        );
        assert_eq!(
            out.warnings,
            [format!(
                "Mail.Read was set to expire on {date}. The limited mailbox access doesn't carry \
                 that date and can't be given one: if the app's access should end then, remove \
                 it under Exchange scoping on the Permissions tab."
            )]
        );
        assert!(out.limited_as_asked(), "only a date ended");
    }
}

/// A scoped role Exchange refuses keeps its org-wide grant: nothing is
/// stripped, and the result says the app still reaches every mailbox instead
/// of reading as scoped.
#[tokio::test]
async fn a_refused_scoped_role_strips_nothing() {
    let refused = wiremock::ResponseTemplate::new(400)
        .set_body_json(serde_json::json!({ "error": { "message": "assignment refused" } }));
    let (server, state, exo) = mi_scope_tenant(None, refused).await;

    let out = scope_mi(&state, &exo, MI_APP)
        .await
        .expect("a failed role is reported, not thrown");

    assert!(out.roles_assigned.is_empty());
    assert!(out.removed_entra_grants.is_empty());
    let all = out.warnings.join("\n");
    assert!(
        all.contains("failed to assign Application Mail.Read"),
        "{all}"
    );
    assert!(
        all.contains("Scoping is NOT effective for Mail.Read"),
        "{all}"
    );
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| r.method != wiremock::http::Method::DELETE),
        "the org-wide grant stays when its scoped replacement failed"
    );
}

/// `full_access_as_app` reaches every mailbox whatever else is scoped, and a
/// run asked to scope only `Mail.Read` never targets it: held beside it, the
/// result says scoping is not effective instead of reading as done. It is
/// reported, never stripped. When Office 365 Exchange Online can't be read, a
/// grant on a resource nothing identified may be that one, so the result says
/// it couldn't check; with no such service principal in the tenant, or no such
/// grant, there is nothing to say.
#[tokio::test]
async fn a_blanket_mailbox_grant_the_run_did_not_target_is_reported() {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, ResponseTemplate};

    let ews_app = || {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [{
            "id": "exo-sp", "appId": OFFICE365_EXCHANGE_ONLINE_APP_ID,
            "appRoles": [
                { "id": "r-ews", "value": EWS_FULL_ACCESS_AS_APP },
                { "id": "r-imap", "value": "IMAP.AccessAsApp" }
            ]
        }] }))
    };
    let absent = || ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] }));
    let refused = || ResponseTemplate::new(403);
    let not_effective = "Scoping is NOT effective: full_access_as_app still granted \
                         organization-wide in Microsoft Entra ID, and it reaches every mailbox";
    let unchecked = "could not read the Office 365 Exchange Online permissions";
    for (case, exchange_online, other_grant, says) in [
        (
            "held",
            ews_app(),
            Some(("exo-sp", "r-ews")),
            Some(not_effective),
        ),
        (
            "another role there",
            ews_app(),
            Some(("exo-sp", "r-imap")),
            None,
        ),
        (
            "not in the tenant",
            absent(),
            Some(("spo-sp", "r-site")),
            None,
        ),
        (
            "unreadable",
            refused(),
            Some(("exo-sp", "r-ews")),
            Some(unchecked),
        ),
        ("unreadable, nothing else held", refused(), None, None),
    ] {
        let (server, state, exo) = mi_scope_tenant(None, role_assigned()).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param(
                "$filter",
                format!("appId eq '{OFFICE365_EXCHANGE_ONLINE_APP_ID}'"),
            ))
            .respond_with(exchange_online)
            .with_priority(1)
            .mount(&server)
            .await;
        let mut grants = vec![serde_json::json!({
            "id": "a-mail", "principalId": MI, "resourceId": "graph-sp", "appRoleId": "r-mail"
        })];
        if let Some((resource, role)) = other_grant {
            grants.push(serde_json::json!({
                "id": "a-other", "principalId": MI, "resourceId": resource, "appRoleId": role
            }));
        }
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{MI}/appRoleAssignments"
            )))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": grants })),
            )
            .with_priority(1)
            .mount(&server)
            .await;

        let out = scope_mi(&state, &exo, MI_APP)
            .await
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));

        assert_eq!(out.removed_entra_grants, ["Mail.Read"], "{case}");
        match says {
            Some(text) => {
                assert_eq!(out.warnings.len(), 1, "{case}: {:?}", out.warnings);
                assert!(
                    out.warnings[0].starts_with(text),
                    "{case}: {:?}",
                    out.warnings
                );
            }
            None => assert!(out.warnings.is_empty(), "{case}: {:?}", out.warnings),
        }
        let stripped: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method == wiremock::http::Method::DELETE)
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(
            stripped,
            [format!(
                "/v1.0/servicePrincipals/{MI}/appRoleAssignments/a-mail"
            )],
            "{case}: only the scoped permission's grant is removed"
        );
    }
}

/// Unless a person picked the permissions, a mail permission the run did not
/// target and the principal still holds org-wide is reported: `Mail.Read`
/// scoped beside a live `Mail.ReadWrite` still reaches every mailbox, and read
/// as a scoped app. The audit's Fix sends a list worked out from what the app
/// declares, and a bare service principal's comes from a tab or an audit older
/// than the grant, so a list alone never quiets the report. Nothing extra is
/// stripped, a clean run stays clean, a grant RBAC can't scope is not the run's
/// business, and an unreadable Exchange Online doesn't hide what Microsoft
/// Graph's index did name. Where a person did pick, only a blanket grant is
/// named.
#[tokio::test]
async fn a_scoping_nobody_picked_names_every_mail_permission_left_orgwide() {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, ResponseTemplate};

    struct Case {
        name: &'static str,
        /// `None` scopes all the app declares; only an app registration can.
        listed: bool,
        picked: Option<bool>,
        others: &'static [(&'static str, &'static str)],
        exchange_online: fn() -> ResponseTemplate,
        says: &'static [&'static str],
    }
    const LEFT: &str = "Mail.ReadWrite still granted organization-wide in Microsoft Entra ID, and \
                        this run didn't scope it. Use Grant access on the app to scope it, or \
                        remove it.";
    const LEFT_TWO: &str = "Mail.ReadWrite, Mail.Send still granted organization-wide in Microsoft \
                            Entra ID, and this run didn't scope them. Use Grant access on the app \
                            to scope them, or remove them.";
    const UNREAD: &str = "could not read the Office 365 Exchange Online permissions";
    const BLANKET: &str = "Scoping is NOT effective: full_access_as_app still granted \
                           organization-wide in Microsoft Entra ID";
    fn ok(body: serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }
    let absent = || ok(serde_json::json!({ "value": [] }));
    let ews = || {
        ok(serde_json::json!({ "value": [{
            "id": "exo-sp", "appId": OFFICE365_EXCHANGE_ONLINE_APP_ID,
            "appRoles": [{ "id": "r-ews", "value": EWS_FULL_ACCESS_AS_APP }]
        }] }))
    };
    let case = |name, listed, picked, others, says| Case {
        name,
        listed,
        picked,
        others,
        exchange_online: absent,
        says,
    };
    for Case {
        name,
        listed,
        picked,
        others,
        exchange_online,
        says,
    } in [
        case("all it declares, nothing else held", false, None, &[], &[]),
        case(
            "all it declares",
            false,
            None,
            &[("graph-sp", "r-rw")],
            &[LEFT],
        ),
        case("a computed list, nothing else held", true, None, &[], &[]),
        case(
            "a computed list",
            true,
            None,
            &[("graph-sp", "r-rw")],
            &[LEFT],
        ),
        case(
            "a list said not to be picked, two left",
            true,
            Some(false),
            &[("graph-sp", "r-rw"), ("graph-sp", "r-send")],
            &[LEFT_TWO],
        ),
        case("not scopable", true, None, &[("graph-sp", "r-user")], &[]),
        Case {
            exchange_online: || ResponseTemplate::new(403),
            ..case(
                "Exchange Online unreadable",
                true,
                None,
                &[("graph-sp", "r-rw"), ("exo-sp", "r-ews")],
                &[UNREAD, LEFT],
            )
        },
        case(
            "picked in the wizard",
            true,
            Some(true),
            &[("graph-sp", "r-rw")],
            &[],
        ),
        Case {
            exchange_online: ews,
            ..case(
                "picked in the wizard, with a blanket grant",
                true,
                Some(true),
                &[("graph-sp", "r-rw"), ("exo-sp", "r-ews")],
                &[BLANKET],
            )
        },
    ] {
        for bare in [false, true] {
            if bare && !listed {
                continue;
            }
            let case = format!("{name}, bare service principal: {bare}");
            let (server, state, exo) = mi_scope_tenant(None, role_assigned()).await;
            let sp_lookup = |app_id: &str| {
                Mock::given(method("GET"))
                    .and(path("/v1.0/servicePrincipals"))
                    .and(query_param("$filter", format!("appId eq '{app_id}'")))
            };
            Mock::given(method("GET"))
                .and(path("/v1.0/applications/obj-1"))
                .respond_with(ok(serde_json::json!({
                    "id": "obj-1", "appId": MI_APP, "displayName": "Payroll",
                    "requiredResourceAccess": [{
                        "resourceAppId": MICROSOFT_GRAPH_APP_ID,
                        "resourceAccess": [{ "id": "r-mail", "type": "Role" }]
                    }]
                })))
                .mount(&server)
                .await;
            sp_lookup(MI_APP)
                .respond_with(ok(serde_json::json!({ "value": [{
                    "id": MI, "appId": MI_APP, "displayName": "Payroll"
                }] })))
                .mount(&server)
                .await;
            sp_lookup(MICROSOFT_GRAPH_APP_ID)
                .respond_with(ok(serde_json::json!({ "value": [{
                    "id": "graph-sp", "appId": MICROSOFT_GRAPH_APP_ID,
                    "appRoles": [
                        { "id": "r-mail", "value": "Mail.Read" },
                        { "id": "r-rw", "value": "Mail.ReadWrite" },
                        { "id": "r-send", "value": "Mail.Send" },
                        { "id": "r-user", "value": "User.Read.All" }
                    ]
                }] })))
                .with_priority(1)
                .mount(&server)
                .await;
            sp_lookup(OFFICE365_EXCHANGE_ONLINE_APP_ID)
                .respond_with(exchange_online())
                .with_priority(1)
                .mount(&server)
                .await;
            let grants: Vec<serde_json::Value> = [("graph-sp", "r-mail")]
                .iter()
                .chain(others)
                .enumerate()
                .map(|(i, (resource, role))| {
                    serde_json::json!({
                        "id": if i == 0 { "a-mail".to_string() } else { format!("a-{i}") },
                        "principalId": MI, "resourceId": resource, "appRoleId": role
                    })
                })
                .collect();
            Mock::given(method("GET"))
                .and(path(format!(
                    "/v1.0/servicePrincipals/{MI}/appRoleAssignments"
                )))
                .respond_with(ok(serde_json::json!({ "value": grants })))
                .with_priority(1)
                .mount(&server)
                .await;

            let list = ["Mail.Read".to_string()];
            let groups = ["Finance".to_string()];
            let defaults = TenantDefaults::default();
            let report = ReportUntargeted::for_picked(picked);
            let out = if bare {
                let request = ManagedIdentityScope {
                    managed_identity_id: MI,
                    app_id: MI_APP,
                    mail_permissions: &list,
                    groups: &groups,
                    remove_unscoped: true,
                    report,
                };
                grant_managed_identity_scope(&state, &exo, "t1", &defaults, request).await
            } else {
                let request = AppMailboxScope {
                    object_id: "obj-1",
                    permissions: listed.then_some(list.as_slice()),
                    groups: &groups,
                    remove_unscoped: true,
                    report,
                };
                grant_app_mailbox_scope(&state, &exo, "t1", &defaults, request).await
            }
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));

            assert_eq!(out.removed_entra_grants, ["Mail.Read"], "{case}");
            assert_eq!(out.warnings.len(), says.len(), "{case}: {:?}", out.warnings);
            for (warning, text) in out.warnings.iter().zip(says) {
                assert!(warning.starts_with(text), "{case}: {warning}");
            }
            let deletes = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method == wiremock::http::Method::DELETE)
                .count();
            assert_eq!(deletes, 1, "{case}: only the scoped permission is stripped");
        }
    }
}

/// The grant's existing-scope guard is the migration's
/// (`existing_scope_filter_checked`, `scope_filter_agrees`), and it still
/// refuses before any scope, role or grant write: a scope with no recipient
/// filter, and one whose filter names the group but also reaches other
/// mailboxes. A scope that already confines exactly that group, in Exchange's
/// own casing, is reused rather than refused.
#[tokio::test]
async fn the_grant_refuses_an_existing_scope_it_cannot_prove_and_reuses_one_it_can() {
    let scope = |filter: Option<&str>| {
        serde_json::json!({
            "Name": "app_scope_app-1", "Identity": "app_scope_app-1", "RecipientFilter": filter
        })
    };
    let compound =
        format!("MemberOfGroup -eq '{FINANCE_DN}' -or RecipientTypeDetails -eq 'UserMailbox'");
    for (existing, refusal) in [
        (scope(None), Some("scope_filter_unreadable")),
        (scope(Some(compound.as_str())), Some("scope_group_mismatch")),
        (scope(Some("MemberOfGroup -eq 'cn=finance,dc=X'")), None),
    ] {
        let (server, state, exo) = mi_scope_tenant(Some(existing), role_assigned()).await;

        let out = scope_mi(&state, &exo, MI_APP).await;

        let requests = server.received_requests().await.unwrap();
        let sent = |name: &str| requests.iter().filter(|r| is_cmdlet(r, name)).count();
        assert_eq!(sent("New-ManagementScope"), 0, "an existing scope is kept");
        match refusal {
            Some(code) => {
                let err = out.expect_err(code);
                assert_eq!(err.code, code);
                if code == "scope_filter_unreadable" {
                    assert!(
                        err.message.contains(GRANT_ONTO_UNRESTRICTED_SCOPE),
                        "the grant's own stakes: {}",
                        err.message
                    );
                }
                assert_eq!(sent("New-ManagementRoleAssignment"), 0, "{code}");
                assert!(
                    requests
                        .iter()
                        .all(|r| r.method != wiremock::http::Method::DELETE),
                    "{code}: nothing stripped"
                );
            }
            None => {
                let out = out.expect("the same group, cased by Exchange, is agreement");
                assert_eq!(out.roles_assigned, ["Application Mail.Read"]);
                assert_eq!(out.removed_entra_grants, ["Mail.Read"]);
            }
        }
    }
}

/// An Exchange role assignment row for the command-layer tests.
fn exo_assignment(
    role: &str,
    scope: Option<&str>,
    identity: Option<&str>,
) -> azapptoolkit_exchange::models::ExoRoleAssignment {
    azapptoolkit_exchange::models::ExoRoleAssignment {
        name: None,
        role: Some(role.to_string()),
        role_assignee_name: None,
        custom_resource_scope: scope.map(str::to_string),
        identity: identity.map(str::to_string),
        recipient_write_scope: None,
        custom_recipient_write_scope: None,
        recipient_administrative_unit_scope: None,
    }
}

/// RBAC unions: a scoped role added beside an org-wide assignment of the same
/// role confines nothing, so the scoped grant must say so — in the
/// "Scoping is NOT effective" voice — rather than report success. A confined
/// assignment (custom scope or administrative unit) is not org-wide.
#[test]
fn an_org_wide_exchange_assignment_makes_scoping_not_effective() {
    let targets = [graph_target("Mail.Read")];
    let orgwide = exo_assignment("Application Mail.Read", None, Some("legacy-orgwide"));
    let warnings = orgwide_assignment_warnings(&[orgwide], &targets);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("Scoping is NOT effective for Application Mail.Read")
            && warnings[0].contains("legacy-orgwide"),
        "{}",
        warnings[0]
    );

    let scoped = exo_assignment("Application Mail.Read", Some("app_scope_x"), Some("s"));
    let mut au = exo_assignment("Application Mail.Read", None, Some("au"));
    au.recipient_administrative_unit_scope = Some("au-1".into());
    assert!(orgwide_assignment_warnings(&[scoped, au], &targets).is_empty());
}

/// A removal that took nothing off but left something in place is a failure,
/// not "Removed 0"; a partial removal returns its result with the failures
/// named; an identity-less row is counted as failed, never skipped silently.
#[test]
fn a_failed_exchange_removal_is_reported_as_a_failure() {
    let row = exo_assignment("Application Mail.Read", None, None);
    let identityless = identityless_failure(&row);
    assert_eq!(identityless.assignment, "Application Mail.Read");

    // Nothing removed, one identity-less row: a validation failure naming it.
    let err = removal_failed_outright(&[], std::slice::from_ref(&identityless), None)
        .expect("nothing removed and something left is a failure");
    assert_eq!(err.code, "exchange_assignment_unremovable");
    assert!(
        err.message.contains("Application Mail.Read"),
        "{}",
        err.message
    );

    // Nothing removed, a rejected removal: the rejection's code survives (a
    // dead session must still read as one).
    let rejected = UiError::new("refresh_missing", "session ended", false);
    let err =
        removal_failed_outright(&[], std::slice::from_ref(&identityless), Some(rejected)).unwrap();
    assert_eq!(err.code, "refresh_missing");

    // Partial: some removed — the result is returned and carries `failed`.
    assert!(
        removal_failed_outright(&["Application Mail.Send".into()], &[identityless], None).is_none()
    );
    // Nothing to remove at all is not a failure.
    assert!(removal_failed_outright(&[], &[], None).is_none());
}

/// A real migration run that reached `migrate_one` busts the caches even when
/// that app returned `Err` — it can fail after a write landed. A dry run never
/// does, and neither does a run that reached no app.
#[test]
fn a_migration_invalidates_whenever_a_real_run_attempted_an_app() {
    assert!(migration_should_invalidate(false, true));
    assert!(!migration_should_invalidate(false, false));
    assert!(!migration_should_invalidate(true, true));
}

/// A principal holding the role through TWO scopes gets the joined display
/// name "A, B", which names no scope. Enrichment must not look it up as one —
/// that found nothing and silently dropped the filter/group count — so the
/// verdict keeps `group_count: None` and no `Get-ManagementScope` is sent.
#[tokio::test]
async fn a_two_scope_verdict_is_not_enriched_as_one_scope() {
    use azapptoolkit_core::token::StaticTokenProvider;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("Test-ServicePrincipalAuthorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [
                { "RoleName": "Application Mail.Read", "GrantedPermissions": "Mail.Read",
                  "AllowedResourceScope": "scope_a", "ScopeType": "CustomRecipientScope" },
                { "RoleName": "Application Mail.Read", "GrantedPermissions": "Mail.Read",
                  "AllowedResourceScope": "scope_b", "ScopeType": "CustomRecipientScope" }
            ]
        })))
        .mount(&server)
        .await;
    // Everything else (the legacy-AAP lookup, and a scope lookup were one sent)
    // answers empty.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })))
        .mount(&server)
        .await;
    let exo = ExchangeClient::with_base_url(
        StaticTokenProvider::new("t"),
        "tenant-1",
        "admin@contoso.com",
        server.uri(),
    );
    let out = resolve_mail_scopes(
        &exo,
        "app-1",
        &[graph_perm("Mail.Read")],
        &HashSet::new(),
        true,
    )
    .await
    .unwrap();
    match out.get("Mail.Read") {
        Some(MailPermissionScope::Scoped {
            scope_name: Some(name),
            group_count,
            recipient_filter,
            ..
        }) => {
            assert_eq!(name, "scope_a, scope_b");
            assert_eq!(*group_count, None);
            assert_eq!(*recipient_filter, None);
        }
        other => panic!("expected a two-scope RBAC verdict, got {other:?}"),
    }
    let bodies: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    assert!(
        !bodies.iter().any(|b| b.contains("Get-ManagementScope")),
        "no scope lookup for a joined name: {bodies:?}"
    );
}

/// An Exchange mock whose `Test-ServicePrincipalAuthorization` answers
/// `probe` and whose `Get-ApplicationAccessPolicy` reports one
/// `RestrictAccess` policy confining `app-1` to `Sales`.
async fn exo_with_restrict_policy_and_probe(
    probe: wiremock::ResponseTemplate,
) -> (wiremock::MockServer, ExchangeClient) {
    use azapptoolkit_core::token::StaticTokenProvider;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("Test-ServicePrincipalAuthorization"))
        .respond_with(probe)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-ApplicationAccessPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "Identity": "app-1\\policy",
                "AppId": "app-1",
                "ScopeName": "Sales",
                "AccessRight": "RestrictAccess"
            }]
        })))
        .mount(&server)
        .await;
    let exo = ExchangeClient::with_base_url(
        StaticTokenProvider::new("t"),
        "tenant-1",
        "admin@contoso.com",
        server.uri(),
    );
    (server, exo)
}

fn is_legacy(scope: Option<&MailPermissionScope>) -> bool {
    matches!(
        scope,
        Some(MailPermissionScope::Scoped {
            mechanism: ScopeMechanism::LegacyApplicationAccessPolicy,
            ..
        })
    )
}

/// A legacy policy confines only what it governed. `MailboxItem.ReadWrite.All`
/// is RBAC-scopable but no Application Access Policy ever confined it, so on a
/// policy-confined app with no RBAC scope it stays org-wide — gating the
/// override on the scopable set read it "Scoped (legacy)" and scored it at the
/// reduced weight.
#[tokio::test]
async fn the_legacy_override_skips_an_rbac_only_permission() {
    let (_server, exo) = exo_with_restrict_policy_and_probe(
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })),
    )
    .await;
    let out = resolve_mail_scopes(
        &exo,
        "app-1",
        &[
            graph_perm("Mail.Read"),
            graph_perm("MailboxItem.ReadWrite.All"),
        ],
        &HashSet::new(),
        true,
    )
    .await
    .unwrap();
    assert!(is_legacy(out.get("Mail.Read")), "{out:?}");
    assert_eq!(
        out.get("MailboxItem.ReadWrite.All"),
        Some(&MailPermissionScope::OrgWide)
    );
}

/// A policy constrains the app's Entra grants, never an Exchange RBAC
/// assignment. An app with a `RestrictAccess` policy AND an unscoped
/// `Application Mail.Read` assignment (a half-done manual migration) reaches
/// every mailbox; the override read it "Scoped (legacy)". With no assignment
/// at all the policy still answers, on the detail path and — by leaving the
/// entry out for the fold — on the lean audit path.
#[tokio::test]
async fn the_legacy_override_never_masks_an_unscoped_rbac_assignment() {
    let unscoped = wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "value": [{
            "RoleName": "Application Mail.Read",
            "GrantedPermissions": "Mail.Read",
            "AllowedResourceScope": "Not Applicable",
            "ScopeType": "None"
        }]
    }));
    let (_server, exo) = exo_with_restrict_policy_and_probe(unscoped).await;
    let perms = [graph_perm("Mail.Read")];
    for enrich in [true, false] {
        let out = resolve_mail_scopes(&exo, "app-1", &perms, &HashSet::new(), enrich)
            .await
            .unwrap();
        assert_eq!(
            out.get("Mail.Read"),
            Some(&MailPermissionScope::OrgWide),
            "enrich={enrich}: {out:?}"
        );
    }
    // The audit's fold must leave that verdict alone.
    let mut lean = resolve_mail_scopes(&exo, "app-1", &perms, &HashSet::new(), false)
        .await
        .unwrap();
    let legacy = MailPermissionScope::Scoped {
        scope_name: Some("Sales".into()),
        recipient_filter: None,
        group_count: None,
        mechanism: ScopeMechanism::LegacyApplicationAccessPolicy,
    };
    let grants = [azapptoolkit_core::audit::ResourcePermission::graph(
        "Mail.Read",
    )];
    azapptoolkit_exchange::verdict::apply_legacy_policy_verdict(&mut lean, &grants, Some(&legacy));
    assert_eq!(lean.get("Mail.Read"), Some(&MailPermissionScope::OrgWide));

    // No assignment: the lean path names nothing, so the policy can answer.
    let (_server, exo) = exo_with_restrict_policy_and_probe(
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })),
    )
    .await;
    let mut lean = resolve_mail_scopes(&exo, "app-1", &perms, &HashSet::new(), false)
        .await
        .unwrap();
    assert!(lean.is_empty(), "{lean:?}");
    azapptoolkit_exchange::verdict::apply_legacy_policy_verdict(&mut lean, &grants, Some(&legacy));
    assert!(is_legacy(lean.get("Mail.Read")), "{lean:?}");
}

/// The probe-failure fallback honours the same gate. A principal Exchange
/// can't resolve has no RBAC scope, so its RBAC-only grant is org-wide while
/// the policy still answers for `Mail.Read`; a genuine 403 leaves the RBAC-only
/// value indeterminate rather than lending it the policy's scope, and with
/// nothing the policy governs, the 403 propagates as before.
#[tokio::test]
async fn the_probe_failure_fallback_skips_an_rbac_only_permission() {
    let perms = [
        graph_perm("Mail.Read"),
        graph_perm("MailboxItem.ReadWrite.All"),
    ];

    let (_server, exo) =
        exo_with_restrict_policy_and_probe(wiremock::ResponseTemplate::new(404).set_body_string(
            "The operation couldn't be performed because object couldn't be found",
        ))
        .await;
    let out = resolve_mail_scopes(&exo, "app-1", &perms, &HashSet::new(), true)
        .await
        .unwrap();
    assert!(is_legacy(out.get("Mail.Read")), "{out:?}");
    assert_eq!(
        out.get("MailboxItem.ReadWrite.All"),
        Some(&MailPermissionScope::OrgWide)
    );

    let (_server, exo) = exo_with_restrict_policy_and_probe(
        wiremock::ResponseTemplate::new(403).set_body_string("Forbidden"),
    )
    .await;
    let out = resolve_mail_scopes(&exo, "app-1", &perms, &HashSet::new(), true)
        .await
        .unwrap();
    assert!(is_legacy(out.get("Mail.Read")), "{out:?}");
    assert_eq!(
        out.get("MailboxItem.ReadWrite.All"),
        Some(&MailPermissionScope::Unknown)
    );
    // That failure-derived `Unknown` must not be cached by the commands.
    let entry = |scope: MailPermissionScope| MailScopeEntry {
        graph_permission: "MailboxItem.ReadWrite.All".into(),
        exchange_role: "Application MailboxItem.ReadWrite".into(),
        scope,
    };
    assert!(!verdicts_are_cacheable(&[
        entry(MailPermissionScope::OrgWide),
        entry(MailPermissionScope::Unknown)
    ]));
    assert!(verdicts_are_cacheable(&[entry(
        MailPermissionScope::OrgWide
    )]));
    let err = resolve_mail_scopes(&exo, "app-1", &perms[1..], &HashSet::new(), true)
        .await
        .expect_err("no policy-governed permission: the 403 must reach the UI");
    assert!(matches!(err, ExchangeError::Forbidden { .. }), "{err:?}");
}

/// The managed group's name for `app-1` under the default pattern.
const MANAGED: &str = "app_scope_group_app-1";

/// A mock Exchange for `consolidate_scope_group`: the source group `CN=Src`
/// holds `source`; the managed group (DN `CN=Managed,DC=x`) lists `managed`
/// on every read; `add` answers `Add-DistributionGroupMember`; anything else
/// answers empty. `token` lets a test end the session partway.
async fn exo_for_consolidation_with(
    source: &[&str],
    managed: &[&str],
    add: impl wiremock::Respond + 'static,
    token: std::sync::Arc<dyn azapptoolkit_core::token::BearerProvider>,
) -> (wiremock::MockServer, ExchangeClient) {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let members = |smtps: &[&str]| {
        serde_json::json!({
            "value": smtps
                .iter()
                .map(|s| serde_json::json!({ "PrimarySmtpAddress": s }))
                .collect::<Vec<_>>()
        })
    };
    Mock::given(method("POST"))
        .and(body_string_contains("Get-DistributionGroupMember"))
        .and(body_string_contains("CN=Src"))
        .respond_with(ResponseTemplate::new(200).set_body_json(members(source)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-DistributionGroupMember"))
        .and(body_string_contains(MANAGED))
        .respond_with(ResponseTemplate::new(200).set_body_json(members(managed)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-DistributionGroup\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "Name": MANAGED, "DistinguishedName": "CN=Managed,DC=x" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Add-DistributionGroupMember"))
        .respond_with(add)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })))
        .with_priority(10)
        .mount(&server)
        .await;
    let exo = ExchangeClient::with_base_url(token, "tenant-1", "admin@contoso.com", server.uri());
    (server, exo)
}

/// [`exo_for_consolidation_with`] with source `a` + `b`, adds that succeed and
/// a token that never expires.
async fn exo_for_consolidation(managed: &[&str]) -> (wiremock::MockServer, ExchangeClient) {
    exo_for_consolidation_with(
        &["a@contoso.com", "b@contoso.com"],
        managed,
        ok_empty(),
        azapptoolkit_core::token::StaticTokenProvider::new("t"),
    )
    .await
}

fn ok_empty() -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] }))
}

/// `n` source mailboxes, `m0@contoso.com` … — enough that a stop partway shows.
fn many(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("m{i}@contoso.com")).collect()
}

fn params<'a>(
    exo: &'a ExchangeClient,
    defaults: &'a TenantDefaults,
    source: &'a [String],
    dry_run: bool,
    live_filter: Option<&'a str>,
    cancel: &'a CancelToken,
) -> ConsolidateParams<'a> {
    ConsolidateParams {
        exo,
        app_id: "app-1",
        source_dns: source,
        tenant_defaults: defaults,
        dry_run,
        live_filter,
        cancel,
    }
}

async fn sent_cmdlets(server: &wiremock::MockServer, needle: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| String::from_utf8_lossy(&r.body).contains(needle))
        .count()
}

/// Cancel before the copy stops it and keeps the source: not consolidated,
/// flagged incomplete, nothing written.
#[tokio::test]
async fn a_cancelled_consolidation_keeps_the_source_and_is_incomplete() {
    let (server, exo) = exo_for_consolidation(&[]).await;
    let flag = crate::state::CancelFlag::new();
    let cancel = flag.claim();
    flag.cancel();
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(!out.consolidated, "a stopped copy must never repoint");
    assert!(out.incomplete);
    assert_eq!(out.scope_dns, source);
    assert_eq!(out.unverified.len(), 2, "both mailboxes are uncopied");
    assert_eq!(
        sent_cmdlets(&server, "Add-DistributionGroupMember").await,
        0
    );
    assert_eq!(sent_cmdlets(&server, "New-DistributionGroup").await, 0);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("nothing this app can reach has changed")),
        "{warnings:?}"
    );
}

/// Responds to an add by pressing Cancel: the operator stops the run while
/// the first wave of adds is in flight.
struct CancelOnAdd(crate::state::CancelFlag);

impl wiremock::Respond for CancelOnAdd {
    fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
        self.0.cancel();
        ok_empty()
    }
}

/// Cancel pressed MID-copy: the adds already in flight finish, no further add
/// starts, and the source is kept with the result flagged incomplete.
#[tokio::test]
async fn a_cancel_mid_copy_stops_the_remaining_adds() {
    let source_members = many(12);
    let refs: Vec<&str> = source_members.iter().map(String::as_str).collect();
    let flag = crate::state::CancelFlag::new();
    let cancel = flag.claim();
    let (server, exo) = exo_for_consolidation_with(
        &refs,
        &[],
        CancelOnAdd(flag.clone()),
        azapptoolkit_core::token::StaticTokenProvider::new("t"),
    )
    .await;
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    let adds = sent_cmdlets(&server, "Add-DistributionGroupMember").await;
    assert!(
        (1..12).contains(&adds),
        "the copy started and then stopped partway: {adds} add(s)"
    );
    assert!(!out.consolidated && out.incomplete);
    assert_eq!(out.copied.len() + out.unverified.len(), 12);
    assert!(
        warnings.iter().any(|w| w.contains("the run was cancelled")),
        "{warnings:?}"
    );
}

/// The session dies partway through the adds: the `SessionDead` latch stops
/// the copy (no add starts after it, and the failed ones are not retried), the
/// source is kept and the result is incomplete.
#[tokio::test]
async fn a_session_that_dies_mid_copy_latches_and_stops_the_adds() {
    let source_members = many(12);
    let refs: Vec<&str> = source_members.iter().map(String::as_str).collect();
    // Three reads (source, managed pre-read, the group lookup) then two adds.
    let (server, exo) = exo_for_consolidation_with(
        &refs,
        &[],
        ok_empty(),
        crate::commands::test_support::dies_after(5),
    )
    .await;
    let cancel = crate::state::CancelFlag::new().claim();
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    let adds = sent_cmdlets(&server, "Add-DistributionGroupMember").await;
    assert!(
        adds < 12,
        "the latch stopped the remaining adds: {adds} sent"
    );
    assert!(!out.consolidated && out.incomplete);
    assert!(
        warnings.iter().any(|w| w.contains("the session ended")),
        "the stop is attributed to the dead session: {warnings:?}"
    );
}

/// An add that collides on Exchange's "object modified" conflict under
/// concurrency is retried once, serially, and the consolidation then verifies.
#[tokio::test]
async fn a_conflicting_add_is_retried_once_before_verifying() {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};
    let (server, exo) = exo_for_consolidation(&["a@contoso.com", "b@contoso.com"]).await;
    // The pre-copy read finds the managed group empty, so both mailboxes are
    // added; the verify re-read then lists both.
    Mock::given(method("POST"))
        .and(body_string_contains("Get-DistributionGroupMember"))
        .and(body_string_contains(MANAGED))
        .respond_with(ok_empty())
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Add-DistributionGroupMember"))
        .and(body_string_contains("b@contoso.com"))
        .respond_with(
            ResponseTemplate::new(400).set_body_string("The object has been modified by another"),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let cancel = crate::state::CancelFlag::new().claim();
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(out.consolidated, "the retry landed: {warnings:?}");
    assert_eq!(
        sent_cmdlets(&server, "\"Member\":\"b@contoso.com\"").await,
        2
    );
    assert!(
        !warnings.iter().any(|w| w.contains("could not add")),
        "a retried success is not a failure: {warnings:?}"
    );
}

/// A managed group already holding a mailbox the source does not (G1 left by an
/// earlier refused run, source now G2) would WIDEN reach if repointed at. The
/// plan names it and carries it as the refusal; a real run refuses before
/// writing anything.
#[tokio::test]
async fn a_managed_group_with_extra_members_is_named_in_the_plan_and_refused() {
    let (_server, exo) = exo_for_consolidation(&["A@Contoso.com", "g1@contoso.com"]).await;
    let cancel = crate::state::CancelFlag::new().claim();
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);

    let mut warnings = Vec::new();
    let plan = consolidate_scope_group(
        params(&exo, &defaults, &source, true, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(!plan.consolidated);
    let named = warnings.iter().find(|w| w.contains("would be refused"));
    assert!(
        named.is_some_and(|w| w.contains("g1@contoso.com") && !w.contains("A@Contoso.com")),
        "the plan names the extra (case-folded compare, so `A@Contoso.com` is not one): \
         {warnings:?}"
    );
    assert!(
        plan.refusal
            .as_deref()
            .is_some_and(|r| r.contains("g1@contoso.com")),
        "the plan carries the refusal for its headline"
    );

    let (server, exo) = exo_for_consolidation(&["g1@contoso.com"]).await;
    let mut warnings = Vec::new();
    let run = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(
        !run.consolidated,
        "a superset managed group must not be repointed at"
    );
    assert_eq!(run.scope_dns, source);
    assert_eq!(
        sent_cmdlets(&server, "Add-DistributionGroupMember").await,
        0
    );
    assert!(
        warnings.iter().any(|w| w.contains("g1@contoso.com")),
        "{warnings:?}"
    );
}

/// When the live scope ALREADY names the managed group alone, its members are
/// the app's current reach — an extra there is not a widening, and refusing
/// blocked every re-run after an operator edited the managed group.
#[tokio::test]
async fn extras_are_not_refused_when_the_managed_group_is_already_the_live_scope() {
    let (_server, exo) =
        exo_for_consolidation(&["a@contoso.com", "b@contoso.com", "x@contoso.com"]).await;
    let cancel = crate::state::CancelFlag::new().claim();
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);
    let live = member_of_group_filter(&["CN=Managed,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, Some(&live), &cancel),
        &mut warnings,
    )
    .await;
    assert!(out.consolidated, "{warnings:?}");

    // The same managed group while the live scope still names the source:
    // `x@contoso.com` would be new reach, so it is refused.
    let live_src = member_of_group_filter(&source);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, Some(&live_src), &cancel),
        &mut warnings,
    )
    .await;
    assert!(!out.consolidated, "{warnings:?}");
}

/// A mailbox the managed group already holds gets no `Add-DistributionGroupMember`:
/// the pre-copy read is the skip set (case-folded keys), and the post-copy
/// re-read still decides the repoint. Re-runs are routine — after a Cancel, a
/// KEPT policy or a refused repoint — and each used to spend one proxied
/// cmdlet per mailbox to change nothing.
#[tokio::test]
async fn a_mailbox_already_in_the_managed_group_is_not_added_again() {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};
    let cancel = crate::state::CancelFlag::new().claim();
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);

    // Everything already there, in Exchange's own casing: no add at all, and
    // the move still verifies and reports both mailboxes copied.
    let (server, exo) = exo_for_consolidation(&["a@contoso.com", "B@Contoso.com"]).await;
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(out.consolidated, "{warnings:?}");
    assert_eq!(out.copied, ["a@contoso.com", "b@contoso.com"]);
    assert_eq!(
        sent_cmdlets(&server, "Add-DistributionGroupMember").await,
        0
    );

    // Half there: only the missing mailbox is added.
    let (server, exo) = exo_for_consolidation(&["a@contoso.com", "b@contoso.com"]).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-DistributionGroupMember"))
        .and(body_string_contains(MANAGED))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "PrimarySmtpAddress": "a@contoso.com" }]
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(out.consolidated, "{warnings:?}");
    assert_eq!(
        sent_cmdlets(&server, "\"Member\":\"a@contoso.com\"").await,
        0
    );
    assert_eq!(
        sent_cmdlets(&server, "\"Member\":\"b@contoso.com\"").await,
        1
    );

    // The KEPT-policy re-run: the live scope already names the managed group,
    // so its extra member is the app's current reach, not a refusal — and a
    // real run still reads the group, to skip what it holds.
    let (server, exo) =
        exo_for_consolidation(&["a@contoso.com", "b@contoso.com", "x@contoso.com"]).await;
    let live = member_of_group_filter(&["CN=Managed,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, Some(&live), &cancel),
        &mut warnings,
    )
    .await;
    assert!(out.consolidated, "{warnings:?}");
    assert_eq!(
        sent_cmdlets(&server, "Add-DistributionGroupMember").await,
        0
    );
}

/// When Cancel stops the copy, the mailboxes the group already held count as
/// copied (they are there, and none was re-added), and "N of M not copied"
/// counts only the ones that really are missing.
#[tokio::test]
async fn a_stopped_copy_counts_the_mailboxes_already_there_as_copied() {
    let source_members = many(12);
    let refs: Vec<&str> = source_members.iter().map(String::as_str).collect();
    let flag = crate::state::CancelFlag::new();
    let cancel = flag.claim();
    let (server, exo) = exo_for_consolidation_with(
        &refs,
        &refs[..4],
        CancelOnAdd(flag.clone()),
        azapptoolkit_core::token::StaticTokenProvider::new("t"),
    )
    .await;
    let (defaults, source) = (TenantDefaults::default(), vec!["CN=Src,DC=x".to_string()]);
    let mut warnings = Vec::new();
    let out = consolidate_scope_group(
        params(&exo, &defaults, &source, false, None, &cancel),
        &mut warnings,
    )
    .await;
    assert!(!out.consolidated && out.incomplete);
    for present in &refs[..4] {
        assert!(
            out.copied.iter().any(|c| c == present),
            "{present} was already in the group: {:?}",
            out.copied
        );
        assert_eq!(
            sent_cmdlets(&server, &format!("\"Member\":\"{present}\"")).await,
            0
        );
    }
    let adds = sent_cmdlets(&server, "Add-DistributionGroupMember").await;
    assert!(
        (1..=8).contains(&adds),
        "the copy started and then stopped: {adds} add(s)"
    );
    assert_eq!(out.copied.len() + out.unverified.len(), 12);
    let missing = out.unverified.len();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains(&format!("({missing} of 12 not copied)"))),
        "{warnings:?}"
    );
}

/// The removal loop counts an identity-less row as failed (never a silent
/// skip), fails outright when nothing came off, and reports a partial removal
/// with its failures — and only a landed removal sets the invalidation flag.
#[tokio::test]
async fn remove_role_assignments_counts_identityless_rows_as_failed() {
    let (server, exo) = exo_for_consolidation(&[]).await;
    let nameless = exo_assignment("Application Mail.Read", None, None);

    let (result, removed_any) =
        remove_role_assignments(&exo, "app-1".into(), vec![nameless.clone()]).await;
    let err = result.expect_err("nothing removed and something left is a failure");
    assert_eq!(err.code, "exchange_assignment_unremovable");
    assert!(!removed_any);
    assert_eq!(
        sent_cmdlets(&server, "Remove-ManagementRoleAssignment").await,
        0
    );

    let removable = exo_assignment("Application Mail.Send", Some("app_scope_x"), Some("id-2"));
    let (result, removed_any) =
        remove_role_assignments(&exo, "app-1".into(), vec![nameless, removable]).await;
    let res = result.expect("a partial removal returns its result");
    assert_eq!(res.removed_assignments, ["Application Mail.Send"]);
    assert_eq!(res.failed.len(), 1);
    assert_eq!(res.failed[0].assignment, "Application Mail.Read");
    assert!(removed_any, "a landed removal busts the caches");
}

/// `assign_scoped_roles` itself emits the org-wide warning from the live
/// role snapshot, beside the scoped assignment it creates.
#[tokio::test]
async fn assign_scoped_roles_warns_about_an_org_wide_assignment() {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};
    let (server, exo) = exo_for_consolidation(&[]).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-ManagementRoleAssignment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "Role": "Application Mail.Read", "Identity": "orgwide-1" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("New-ManagementRoleAssignment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "Role": "Application Mail.Read", "CustomResourceScope": "app_scope_app-1" }]
        })))
        .mount(&server)
        .await;
    let mut warnings = Vec::new();
    let (assigned, _, scoped) = assign_scoped_roles(
        &exo,
        "app-1",
        "app_scope_app-1",
        &[graph_target("Mail.Read")],
        &mut warnings,
    )
    .await
    .unwrap();
    assert_eq!(assigned, ["Application Mail.Read"]);
    assert!(scoped[0].1);
    assert!(
        warnings.iter().any(|w| w
            .starts_with("Scoping is NOT effective for Application Mail.Read")
            && w.contains("orgwide-1")),
        "{warnings:?}"
    );
}

const UPPER_APP: &str = "71487ACD-EC93-476D-BD0E-6C8B31831053";

/// Graph + Exchange mocks for one `migrate_one` run on [`UPPER_APP`]: the SP
/// resolves, it holds no grants, the policy group is `CN=Src`.
async fn migration_mocks() -> (
    wiremock::MockServer,
    AppState,
    wiremock::MockServer,
    ExchangeClient,
) {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let graph_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "id": "sp-1", "appId": UPPER_APP.to_ascii_lowercase(), "displayName": "Legacy" }]
        })))
        .mount(&graph_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals/sp-1/appRoleAssignments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })))
        .mount(&graph_server)
        .await;
    let state = AppState::for_test("t1", &graph_server.uri());

    let (exo_server, exo) = exo_for_consolidation(&[]).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-Group\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "Name": "Src", "DistinguishedName": "CN=Src,DC=x" }]
        })))
        .mount(&exo_server)
        .await;
    (graph_server, state, exo_server, exo)
}

fn policy() -> ExoApplicationAccessPolicy {
    ExoApplicationAccessPolicy {
        app_id: Some(UPPER_APP.to_string()),
        access_right: Some("RestrictAccess".into()),
        scope_name: Some("Src".into()),
        identity: Some("policy-1".into()),
        ..Default::default()
    }
}

/// `migrate_one` names the scope and the managed group from the LOWER-cased
/// AppId even when Exchange stored the policy's AppId upper-case, so it agrees
/// with every other path (and with the scope a previous run created).
#[tokio::test]
async fn migrate_one_names_scope_and_group_from_the_lowercased_app_id() {
    let (_g, state, exo_server, exo) = migration_mocks().await;
    let defaults = TenantDefaults::default();
    let cancel = crate::state::CancelFlag::new().claim();
    let ctx = MigrationContext {
        state: &state,
        tenant_id: "t1",
        exo: &exo,
        resources: &[],
        scope_override: None,
        tenant_defaults: &defaults,
        dry_run: true,
        cancel: &cancel,
    };
    let out = migrate_one(ctx, UPPER_APP, &[policy()]).await.unwrap();
    let lower = UPPER_APP.to_ascii_lowercase();
    assert_eq!(
        out.item.scope_name.as_deref(),
        Some(format!("app_scope_{lower}").as_str())
    );
    assert!(
        sent_cmdlets(&exo_server, &format!("\"app_scope_{lower}\"")).await > 0,
        "the scope lookup used the lower-cased name"
    );
    assert!(
        sent_cmdlets(&exo_server, &format!("\"app_scope_group_{lower}\"")).await > 0,
        "the managed-group read used the lower-cased name"
    );
    assert_eq!(sent_cmdlets(&exo_server, UPPER_APP).await, 0);
}

/// Cancel during an app's member copy stops THAT app before any scope, role,
/// grant or policy write, reports it `partial`, and marks the run stopped.
#[tokio::test]
async fn a_cancel_during_the_copy_stops_the_app_before_any_scope_write() {
    let (graph_server, state, exo_server, exo) = migration_mocks().await;
    let defaults = TenantDefaults::default();
    let flag = crate::state::CancelFlag::new();
    let cancel = flag.claim();
    flag.cancel();
    let ctx = MigrationContext {
        state: &state,
        tenant_id: "t1",
        exo: &exo,
        resources: &[],
        scope_override: None,
        tenant_defaults: &defaults,
        dry_run: false,
        cancel: &cancel,
    };
    let out = migrate_one(ctx, UPPER_APP, &[policy()]).await.unwrap();
    assert!(out.stopped);
    assert_eq!(out.item.status, AapItemStatus::Partial);
    assert!(out.item.removed_policies.is_empty() && out.item.roles_assigned.is_empty());
    for write in [
        "New-ManagementScope",
        "Set-ManagementScope",
        "New-ServicePrincipal",
        "New-ManagementRoleAssignment",
        "Remove-ApplicationAccessPolicy",
        "Add-DistributionGroupMember",
    ] {
        assert_eq!(
            sent_cmdlets(&exo_server, write).await,
            0,
            "{write} was sent"
        );
    }
    let graph_writes = graph_server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method != wiremock::http::Method::GET)
        .count();
    assert_eq!(graph_writes, 0, "no Entra grant was touched");
    assert!(
        out.item.warnings.iter().any(|w| w.starts_with("STOPPED")),
        "{:?}",
        out.item.warnings
    );
}

fn item(app_id: &str) -> AapMigrationItem {
    AapMigrationItem {
        app_id: app_id.into(),
        source_policy_identities: Vec::new(),
        scope_name: None,
        scope_filter: None,
        managed_group_name: None,
        members_copied: Vec::new(),
        members_unverified: Vec::new(),
        roles_assigned: Vec::new(),
        removed_entra_grants: Vec::new(),
        removed_policies: Vec::new(),
        retired_groups: Vec::new(),
        status: AapItemStatus::Migrated,
        warnings: Vec::new(),
    }
}

fn batches(ids: &[&str]) -> Vec<(String, Vec<ExoApplicationAccessPolicy>)> {
    ids.iter().map(|id| (id.to_string(), Vec::new())).collect()
}

/// The run loop: an app that returned `Err` was still ATTEMPTED, so a real run
/// invalidates; a stop inside the last (or only) app makes the run incomplete;
/// a pre-cancelled run attempts nothing and names every app unattempted.
#[tokio::test]
async fn the_migration_loop_tracks_attempts_and_stops() {
    let cancel = crate::state::CancelFlag::new().claim();
    let session = SessionDead::new();
    let run = run_migration_batches(batches(&["app-1"]), &cancel, &session, |_, _| async {
        Err(UiError::validation(
            "scope_filter_mismatch",
            "refused after a write",
        ))
    })
    .await;
    assert!(run.attempted && run.items.is_empty() && run.failures.len() == 1);
    assert!(
        run.should_invalidate(false),
        "an Err after a landed write still busts"
    );
    assert!(!run.should_invalidate(true), "a dry run never does");

    let run = run_migration_batches(batches(&["app-1"]), &cancel, &session, |id, _| async move {
        Ok(MigratedApp {
            item: item(&id),
            stopped: true,
            retired_dns: Vec::new(),
        })
    })
    .await;
    assert!(
        run.cancelled,
        "a stop inside the only app makes the run incomplete"
    );

    let flag = crate::state::CancelFlag::new();
    let stopped = flag.claim();
    flag.cancel();
    let run = run_migration_batches(
        batches(&["a", "b"]),
        &stopped,
        &session,
        |id, _| async move {
            Ok(MigratedApp {
                item: item(&id),
                stopped: false,
                retired_dns: Vec::new(),
            })
        },
    )
    .await;
    assert!(run.cancelled && !run.attempted && !run.should_invalidate(false));
    assert_eq!(run.unattempted, ["a", "b"]);
}

/// The command busts the caches from the run's own verdict, before returning.
/// Pinned at the call site because the helper alone passes on a revert of the
/// command to the old `!items.is_empty()` gate.
#[test]
fn the_migration_command_invalidates_from_the_run_verdict() {
    // Normalised: a Windows checkout has CRLF line endings.
    let src = include_str!("aap_migration.rs").replace("\r\n", "\n");
    let body = src
        .split_once("pub async fn migrate_application_access_policies(")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .map(|(body, _)| body)
        .expect("command body");
    assert!(
        body.contains(
            "if run.should_invalidate(dry_run) {\n        invalidate_app_detail_state(&state.cache, &tenant_id);"
        ),
        "the command must invalidate on `run.should_invalidate(dry_run)`"
    );
    assert!(!body.contains("items.is_empty()"));
}

/// The command names the retired groups once, from the run's items, after the
/// run. Pinned at the call site: the two tests below drive the loop and the
/// pass themselves, so a command that dropped the pass (mapping its items
/// straight into the report) would pass them and lose every retired group.
#[test]
fn the_migration_command_names_retired_groups_after_the_run() {
    // Normalised: a Windows checkout has CRLF line endings.
    let src = include_str!("aap_migration.rs").replace("\r\n", "\n");
    let body = src
        .split_once("pub async fn migrate_application_access_policies(")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .map(|(body, _)| body)
        .expect("command body");
    let run = body.find("run_migration_batches(").expect("the run loop");
    let named = body
        .find("name_retired_groups(&exo, run.items)")
        .expect("the command must name the retired groups from the run's items");
    assert!(run < named, "the groups are named after the run");
}

/// Exchange answering the retired-group check for four groups: `CN=Shared` is
/// still named by another app's management scope, `CN=Kept` by a kept legacy
/// policy, `CN=Free` by nothing, and `CN=Gone` no longer resolves.
async fn exo_for_retired_groups() -> (wiremock::MockServer, ExchangeClient) {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let reply = |value: serde_json::Value| {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": value }))
    };
    Mock::given(method("POST"))
        .and(body_string_contains("Get-ManagementScope"))
        .respond_with(reply(serde_json::json!([{
            "Name": "app_scope_other",
            "RecipientFilter": "MemberOfGroup -eq 'CN=Shared,DC=x'"
        }])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Get-ApplicationAccessPolicy"))
        .respond_with(reply(serde_json::json!([{
            "Identity": "policy-kept",
            "AppId": "other-app",
            "AccessRight": "RestrictAccess",
            "ScopeName": "Kept"
        }])))
        .mount(&server)
        .await;
    for name in ["Shared", "Kept", "Free"] {
        Mock::given(method("POST"))
            .and(body_string_contains("Get-Group\""))
            .and(body_string_contains(format!("CN={name},")))
            .respond_with(reply(serde_json::json!([{
                "Name": name,
                "DistinguishedName": format!("CN={name},DC=x")
            }])))
            .mount(&server)
            .await;
    }
    // Anything else — `CN=Gone` included — answers empty: not found.
    Mock::given(method("POST"))
        .respond_with(reply(serde_json::json!([])))
        .with_priority(10)
        .mount(&server)
        .await;
    let exo = ExchangeClient::with_base_url(
        azapptoolkit_core::token::StaticTokenProvider::new("t"),
        "tenant-1",
        "admin@contoso.com",
        server.uri(),
    );
    (server, exo)
}

/// The post-run pass names every app's retired groups on ONE read of each
/// reference authority and one `Get-Group` per distinct group — and each app
/// gets exactly the list and note its own check reports against the same
/// state (`retired_scope_groups`, the single-app path the scope move uses),
/// with the note still its last warning.
#[tokio::test]
async fn retired_groups_are_named_in_one_pass_and_match_each_app_s_own_check() {
    let (server, exo) = exo_for_retired_groups().await;
    let dn = |name: &str| format!("CN={name},DC=x");
    let retired: Vec<Vec<String>> = vec![
        vec![dn("Shared"), dn("Free")],
        vec![dn("Free"), dn("Kept")],
        // Not consolidated: its scope still names its groups.
        Vec::new(),
        vec![dn("Gone")],
    ];
    let apps: Vec<MigratedApp> = retired
        .iter()
        .enumerate()
        .map(|(i, dns)| {
            let mut item = item(&format!("app-{i}"));
            item.warnings.push("an earlier note".into());
            MigratedApp {
                item,
                stopped: false,
                retired_dns: dns.clone(),
            }
        })
        .collect();

    let items = name_retired_groups(&exo, apps).await;

    assert_eq!(sent_cmdlets(&server, "Get-ManagementScope").await, 1);
    assert_eq!(
        sent_cmdlets(&server, "Get-ApplicationAccessPolicy").await,
        1
    );
    assert_eq!(
        sent_cmdlets(&server, "Get-Group\"").await,
        4,
        "`CN=Free` is resolved once for both apps that retired it"
    );

    let note = |groups: &[RetiredScopeGroupDto]| {
        format!(
            "{} The toolkit can only check Exchange management scopes and policies — not mail \
             flow, transport rules, or anything outside Exchange.",
            retired_groups_note(groups)
        )
    };
    for (item, dns) in items.iter().zip(&retired) {
        let named: Vec<&str> = item
            .retired_groups
            .iter()
            .map(|g| g.distinguished_name.as_str())
            .collect();
        assert_eq!(named, *dns, "{}", item.app_id);
        let alone = retired_scope_groups(&exo, dns).await;
        assert_eq!(
            serde_json::to_value(&item.retired_groups).unwrap(),
            serde_json::to_value(&alone).unwrap(),
            "{}: the shared pass reports what the app's own check does",
            item.app_id
        );
        if dns.is_empty() {
            assert_eq!(item.warnings, ["an earlier note"]);
        } else {
            assert_eq!(item.warnings.len(), 2, "{:?}", item.warnings);
            assert_eq!(item.warnings.last(), Some(&note(&item.retired_groups)));
        }
    }
    let group = |name: &str| {
        items
            .iter()
            .flat_map(|i| &i.retired_groups)
            .find(|g| g.distinguished_name == dn(name))
            .expect("named")
    };
    assert!(
        !group("Shared").still_referenced_by.is_empty(),
        "another app's scope names it"
    );
    assert!(
        !group("Kept").still_referenced_by.is_empty(),
        "a kept policy names it"
    );
    assert!(group("Free").still_referenced_by.is_empty() && group("Free").reference_check_complete);
    assert!(
        !group("Gone").reference_check_complete,
        "a group that no longer resolves is never a clean bill of health"
    );
}

/// A whole-tenant run through the real per-app migration: three apps on the
/// same legacy group each consolidate and repoint, and the two tenant-wide
/// reference reads happen once, after the run — they used to happen inside
/// every app's migration.
#[tokio::test]
async fn a_whole_tenant_run_reads_the_reference_authorities_once() {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};
    let (_g, state, exo_server, exo) = migration_mocks().await;
    // Each app's managed group already holds the source's two mailboxes, so
    // every consolidation verifies; the scope and the SP pointer are new.
    Mock::given(method("POST"))
        .and(body_string_contains("Get-DistributionGroupMember"))
        .and(body_string_contains("app_scope_group_"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [
                { "PrimarySmtpAddress": "a@contoso.com" },
                { "PrimarySmtpAddress": "b@contoso.com" }
            ]
        })))
        .mount(&exo_server)
        .await;
    for created in ["New-ManagementScope", "New-ServicePrincipal"] {
        Mock::given(method("POST"))
            .and(body_string_contains(created))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [{}] })),
            )
            .mount(&exo_server)
            .await;
    }
    let defaults = TenantDefaults::default();
    let cancel = crate::state::CancelFlag::new().claim();
    let ctx = MigrationContext {
        state: &state,
        tenant_id: "t1",
        exo: &exo,
        resources: &[],
        scope_override: None,
        tenant_defaults: &defaults,
        dry_run: false,
        cancel: &cancel,
    };
    let batches: Vec<(String, Vec<ExoApplicationAccessPolicy>)> = ["1", "2", "3"]
        .iter()
        .map(|n| {
            (
                format!("{}-0000-0000-0000-000000000000", n.repeat(8)),
                vec![policy()],
            )
        })
        .collect();
    let run = run_migration_batches(
        batches,
        &cancel,
        &SessionDead::new(),
        |id, batch| async move { migrate_one(ctx, &id, &batch).await },
    )
    .await;
    assert!(run.failures.is_empty(), "{:?}", run.failures);
    assert_eq!(run.items.len(), 3);
    assert!(
        run.items.iter().all(|a| a.retired_dns == ["CN=Src,DC=x"]),
        "every app repointed off the policy group"
    );
    assert_eq!(
        sent_cmdlets(&exo_server, "Get-ApplicationAccessPolicy").await,
        0,
        "no app reads the tenant's policies itself"
    );

    let items = name_retired_groups(&exo, run.items).await;
    assert_eq!(
        sent_cmdlets(&exo_server, "Get-ApplicationAccessPolicy").await,
        1
    );
    assert_eq!(
        sent_cmdlets(&exo_server, "\"Get-ManagementScope\",\"Parameters\":{}").await,
        1,
        "one list of every management scope, for three apps"
    );
    for item in &items {
        assert_eq!(item.retired_groups.len(), 1, "{}", item.app_id);
        assert!(
            item.warnings.last().is_some_and(|w| w.contains("'Src'")),
            "{:?}",
            item.warnings
        );
    }
}

/// Migrating a legacy policy strips the org-wide grant too, so its expiry ends
/// with it and the result names the date.
#[tokio::test]
async fn a_migration_ends_the_expiry_of_the_grant_it_strips() {
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    let (graph_server, state, exo_server, exo) = migration_mocks().await;
    mount_expiring_mail_read(
        &graph_server,
        "sp-1",
        &UPPER_APP.to_ascii_lowercase(),
        "2020-01-01",
    )
    .await;
    for (cmdlet, object) in [
        (
            "New-ServicePrincipal",
            serde_json::json!({ "ObjectId": "sp-1" }),
        ),
        (
            "New-ManagementScope",
            serde_json::json!({ "Name": "app_scope" }),
        ),
        (
            "New-ManagementRoleAssignment",
            serde_json::json!({ "Role": "Application Mail.Read" }),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_string_contains(cmdlet))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [object] })),
            )
            .mount(&exo_server)
            .await;
    }
    let resources = [ResourceRoles {
        app_id: MICROSOFT_GRAPH_APP_ID,
        sp_object_id: "graph-sp".into(),
        role_value_by_id: HashMap::from([(GRAPH_MAIL_READ.to_string(), "Mail.Read".to_string())]),
    }];
    let defaults = TenantDefaults::default();
    let cancel = crate::state::CancelFlag::new().claim();
    let ctx = MigrationContext {
        state: &state,
        tenant_id: "t1",
        exo: &exo,
        resources: &resources,
        scope_override: None,
        tenant_defaults: &defaults,
        dry_run: false,
        cancel: &cancel,
    };

    let out = migrate_one(ctx, UPPER_APP, &[policy()]).await.unwrap();

    assert_eq!(out.item.removed_entra_grants, ["Mail.Read"]);
    assert_eq!(
        sp_patches(&graph_server).await,
        [serde_json::json!({ "tags": ["HideApp"] })]
    );
    assert!(
        out.item
            .warnings
            .iter()
            .any(|w| w.starts_with("Mail.Read was set to expire on 2020-01-01.")),
        "{:?}",
        out.item.warnings
    );
}

/// A migration targets everything the app holds, so a blanket
/// `full_access_as_app` whose scoped role was refused stays, and with it the
/// legacy policy that still confines it: the app is reported partly migrated,
/// naming the grant, never as migrated.
#[tokio::test]
async fn a_migration_that_leaves_a_blanket_grant_keeps_the_policy() {
    use wiremock::matchers::{body_string_contains, method, path, path_regex};
    use wiremock::{Mock, ResponseTemplate};

    let (graph_server, state, exo_server, exo) = migration_mocks().await;
    Mock::given(method("GET"))
        .and(path("/v1.0/servicePrincipals/sp-1/appRoleAssignments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [
            { "id": "a-mail", "principalId": "sp-1", "resourceId": "graph-sp", "appRoleId": "r-mail" },
            { "id": "a-ews", "principalId": "sp-1", "resourceId": "exo-sp", "appRoleId": "r-ews" }
        ] })))
        .with_priority(1)
        .mount(&graph_server)
        .await;
    Mock::given(method("DELETE"))
        .and(path_regex(
            "^/v1.0/servicePrincipals/sp-1/appRoleAssignments/",
        ))
        .respond_with(ResponseTemplate::new(204))
        .mount(&graph_server)
        .await;
    for (cmdlet, object) in [
        (
            "New-ServicePrincipal",
            serde_json::json!({ "ObjectId": "sp-1" }),
        ),
        (
            "New-ManagementScope",
            serde_json::json!({ "Name": "app_scope" }),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_string_contains(cmdlet))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [object] })),
            )
            .mount(&exo_server)
            .await;
    }
    Mock::given(method("POST"))
        .and(body_string_contains("New-ManagementRoleAssignment"))
        .and(body_string_contains("Application Mail.Read"))
        .respond_with(role_assigned())
        .mount(&exo_server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("New-ManagementRoleAssignment"))
        .and(body_string_contains("Application EWS.AccessAsApp"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": { "message": "refused" } })),
        )
        .mount(&exo_server)
        .await;
    let resources = [
        ResourceRoles {
            app_id: MICROSOFT_GRAPH_APP_ID,
            sp_object_id: "graph-sp".into(),
            role_value_by_id: HashMap::from([("r-mail".to_string(), "Mail.Read".to_string())]),
        },
        ResourceRoles {
            app_id: OFFICE365_EXCHANGE_ONLINE_APP_ID,
            sp_object_id: "exo-sp".into(),
            role_value_by_id: HashMap::from([(
                "r-ews".to_string(),
                EWS_FULL_ACCESS_AS_APP.to_string(),
            )]),
        },
    ];
    let defaults = TenantDefaults::default();
    let cancel = crate::state::CancelFlag::new().claim();
    let ctx = MigrationContext {
        state: &state,
        tenant_id: "t1",
        exo: &exo,
        resources: &resources,
        scope_override: None,
        tenant_defaults: &defaults,
        dry_run: false,
        cancel: &cancel,
    };

    let out = migrate_one(ctx, UPPER_APP, &[policy()]).await.unwrap();

    assert_eq!(out.item.status, AapItemStatus::Partial);
    assert_eq!(out.item.removed_entra_grants, ["Mail.Read"]);
    assert!(out.item.removed_policies.is_empty());
    assert_eq!(
        sent_cmdlets(&exo_server, "Remove-ApplicationAccessPolicy").await,
        0
    );
    let kept = out
        .item
        .warnings
        .iter()
        .find(|w| w.starts_with("KEPT the legacy policy"))
        .expect("the kept policy is explained");
    assert!(
        kept.contains("full_access_as_app still granted organization-wide"),
        "{kept}"
    );
}
