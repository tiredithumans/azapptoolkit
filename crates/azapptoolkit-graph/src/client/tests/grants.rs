// Grant/assignment tests reach the client only through `common::make_client`;
// nothing from the client module itself is referenced by name.
use super::common::*;

#[tokio::test]
async fn list_oauth2_grants_filters_by_client_id() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .and(query_param("$filter", "clientId eq 'sp-1'"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "id": "grant-1",
                "clientId": "sp-1",
                "resourceId": "sp-graph",
                "consentType": "AllPrincipals",
                "scope": "email User.Read"
            }]
        })))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let grants = client.list_oauth2_grants("sp-1").await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope, "email User.Read");
}

#[tokio::test]
async fn grant_app_role_posts_expected_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicePrincipals/sp-client/appRoleAssignments"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "principalId": "sp-client",
            "resourceId": "sp-resource",
            "appRoleId": "role-1",
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "ara-1",
            "principalId": "sp-client",
            "resourceId": "sp-resource",
            "appRoleId": "role-1",
        })))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let ara = client
        .grant_app_role("sp-client", "sp-resource", "role-1")
        .await
        .unwrap();
    assert_eq!(ara.id, "ara-1");
}

#[tokio::test]
async fn remove_app_role_assignment_deletes_nested_path() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(
            "/servicePrincipals/sp-client/appRoleAssignments/ara-1",
        ))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    client
        .remove_app_role_assignment("sp-client", "ara-1")
        .await
        .unwrap();
}

#[tokio::test]
async fn upsert_admin_oauth2_grant_creates_when_absent() {
    let server = MockServer::start().await;
    // Lookup returns no existing grants.
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [] })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth2PermissionGrants"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "clientId": "sp-client",
            "resourceId": "sp-graph",
            "consentType": "AllPrincipals",
            "scope": "User.Read email",
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "grant-new",
            "clientId": "sp-client",
            "resourceId": "sp-graph",
            "consentType": "AllPrincipals",
            "scope": "User.Read email",
        })))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let grant = client
        .upsert_admin_oauth2_grant("sp-client", "sp-graph", &["User.Read", "email"])
        .await
        .unwrap();
    assert_eq!(grant.id.as_deref(), Some("grant-new"));
}

#[tokio::test]
async fn upsert_admin_oauth2_grant_merges_scopes_when_existing_is_partial() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "id": "g-1",
                "clientId": "sp-client",
                "resourceId": "sp-graph",
                "consentType": "AllPrincipals",
                "scope": "User.Read"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/oauth2PermissionGrants/g-1"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "scope": "User.Read email"
        })))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let grant = client
        .upsert_admin_oauth2_grant("sp-client", "sp-graph", &["email", "User.Read"])
        .await
        .unwrap();
    assert!(grant.scope.split_whitespace().any(|s| s == "email"));
    assert!(grant.scope.split_whitespace().any(|s| s == "User.Read"));
}

/// The pre-read variant must make NO grant-collection read of its own — that is the entire
/// reason it exists (the admin-consent path upserts once per declared resource, so a read
/// inside the call is an N+1 in the resource count). Only the PATCH is mocked: any GET would
/// fall through to wiremock's 404 and fail the upsert, so a reintroduced read cannot pass
/// silently.
#[tokio::test]
async fn upsert_admin_oauth2_grant_in_reads_no_grants_of_its_own() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/oauth2PermissionGrants/g-1"))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "scope": "User.Read email"
        })))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let existing = vec![
        // A grant on a DIFFERENT resource must not be matched…
        azapptoolkit_core::models::OAuth2PermissionGrant {
            id: Some("g-other".into()),
            client_id: "sp-client".into(),
            resource_id: "sp-exchange".into(),
            consent_type: "AllPrincipals".into(),
            principal_id: None,
            scope: "Mail.Read".into(),
        },
        // …nor a user-consent grant on the right one.
        azapptoolkit_core::models::OAuth2PermissionGrant {
            id: Some("g-user".into()),
            client_id: "sp-client".into(),
            resource_id: "sp-graph".into(),
            consent_type: "Principal".into(),
            principal_id: Some("u-1".into()),
            scope: "openid".into(),
        },
        azapptoolkit_core::models::OAuth2PermissionGrant {
            id: Some("g-1".into()),
            client_id: "sp-client".into(),
            resource_id: "sp-graph".into(),
            consent_type: "AllPrincipals".into(),
            principal_id: None,
            scope: "User.Read".into(),
        },
    ];
    let client = make_client(&server.uri());
    let grant = client
        .upsert_admin_oauth2_grant_in("sp-client", "sp-graph", &["email"], &existing)
        .await
        .unwrap();
    assert_eq!(grant.id.as_deref(), Some("g-1"));
    assert!(grant.scope.split_whitespace().any(|s| s == "email"));
}

/// A matching pre-read grant without an `id` is a client-side contract
/// violation, reported as `Protocol` — never a fabricated Graph 500. No mocks:
/// any request would fall through to wiremock's 404 and come back `NotFound`.
#[tokio::test]
async fn upsert_in_refuses_a_matching_grant_without_an_id() {
    let server = MockServer::start().await;
    let existing = vec![azapptoolkit_core::models::OAuth2PermissionGrant {
        id: None,
        client_id: "sp-client".into(),
        resource_id: "sp-graph".into(),
        consent_type: "AllPrincipals".into(),
        principal_id: None,
        scope: "User.Read".into(),
    }];
    let client = make_client(&server.uri());
    let err = client
        .upsert_admin_oauth2_grant_in("sp-client", "sp-graph", &["email"], &existing)
        .await
        .unwrap_err();
    assert!(matches!(err, crate::GraphError::Protocol(_)), "got {err:?}");
}

/// With no matching grant in the pre-read list, the variant creates one — and
/// still makes no read.
#[tokio::test]
async fn upsert_admin_oauth2_grant_in_creates_when_the_pre_read_list_has_no_match() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "grant-new",
            "clientId": "sp-client",
            "resourceId": "sp-graph",
            "consentType": "AllPrincipals",
            "scope": "User.Read"
        })))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let grant = client
        .upsert_admin_oauth2_grant_in("sp-client", "sp-graph", &["User.Read"], &[])
        .await
        .unwrap();
    assert_eq!(grant.id.as_deref(), Some("grant-new"));
}

#[tokio::test]
async fn upsert_admin_oauth2_grant_noops_when_scopes_are_subset() {
    let server = MockServer::start().await;
    // Only the GET is mocked; any PATCH/POST would fail the test because
    // wiremock returns 404 for unmatched requests.
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "id": "g-1",
                "clientId": "sp-client",
                "resourceId": "sp-graph",
                "consentType": "AllPrincipals",
                "scope": "User.Read email profile"
            }]
        })))
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let grant = client
        .upsert_admin_oauth2_grant("sp-client", "sp-graph", &["email"])
        .await
        .unwrap();
    assert_eq!(grant.id.as_deref(), Some("g-1"));
}

/// The tenant-wide grant matrices are cached, so a second read must not hit
/// Graph. `expect(1)` on the mock is the assertion.
#[tokio::test]
async fn tenant_wide_grant_reads_are_cached() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "id": "grant-1",
                "clientId": "sp-1",
                "resourceId": "sp-graph",
                "consentType": "AllPrincipals",
                "scope": "User.Read"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    assert_eq!(client.list_all_oauth2_grants().await.unwrap().len(), 1);
    assert_eq!(client.list_all_oauth2_grants().await.unwrap().len(), 1);
}

/// The invariant that makes caching a security-posture read safe: any grant
/// WRITE drops the cached matrices, so a revoked grant can never keep rendering
/// as present. Pinned here rather than trusted to seven command call sites —
/// this is why the invalidation lives in the client (see `invalidate_grant_cache`).
#[tokio::test]
async fn a_grant_write_invalidates_the_cached_matrices() {
    let server = MockServer::start().await;
    // Two reads are expected: the cold one, then the re-read after the write.
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{
                "id": "grant-1",
                "clientId": "sp-1",
                "resourceId": "sp-graph",
                "consentType": "AllPrincipals",
                "scope": "User.Read"
            }]
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/oauth2PermissionGrants/grant-1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    client.list_all_oauth2_grants().await.unwrap();
    client.delete_oauth2_grant("grant-1").await.unwrap();
    // Cache was swept by the delete, so this re-reads rather than serving stale.
    client.list_all_oauth2_grants().await.unwrap();
}

/// The sweep is scoped to the `grants:` segment, so it must NOT evict the
/// sign-in-activity report that shares `CacheKind::Permissions` — that is a slow
/// beta endpoint and dumping it on every grant write would be a bad trade.
#[tokio::test]
async fn the_grant_sweep_spares_the_sign_in_activity_cache() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/reports/servicePrincipalSignInActivities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value": [{ "appId": "app-1", "lastSignInActivity": null }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/oauth2PermissionGrants/grant-1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let client = make_client(&server.uri()).with_audit_log_token(StaticTokenProvider::new("a"));
    client
        .list_service_principal_sign_in_activities()
        .await
        .unwrap();
    client.delete_oauth2_grant("grant-1").await.unwrap();
    // Still cached — the `expect(1)` above fails if the sweep was over-broad.
    client
        .list_service_principal_sign_in_activities()
        .await
        .unwrap();
}

/// One inbound app-role assignment on the Microsoft Graph SP.
fn assigned_to_page() -> serde_json::Value {
    serde_json::json!({
        "value": [{
            "id": "ara-1",
            "principalId": "sp-client",
            "resourceId": "sp-graph",
            "appRoleId": "role-1"
        }]
    })
}

/// The tenant-wide inbound read (`appRoleAssignedTo` on the Graph SP) is the
/// one the audit and the consent view both walk end to end, so they read it
/// through the cached variant. `expect(1)` is the assertion.
#[tokio::test]
async fn the_tenant_wide_assigned_to_read_is_cached() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicePrincipals/sp-graph/appRoleAssignedTo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(assigned_to_page()))
        .expect(1)
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    assert_eq!(
        client
            .list_app_role_assigned_to_cached("sp-graph")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        client
            .list_app_role_assigned_to_cached("sp-graph")
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A grant write sweeps the cached inbound read, so a new or revoked
/// application permission is never hidden behind the cache.
#[tokio::test]
async fn a_grant_write_invalidates_the_cached_assigned_to_read() {
    let server = MockServer::start().await;
    // The cold read, then the re-read after the write.
    Mock::given(method("GET"))
        .and(path("/servicePrincipals/sp-graph/appRoleAssignedTo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(assigned_to_page()))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/servicePrincipals/sp-client/appRoleAssignments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": "ara-2",
            "principalId": "sp-client",
            "resourceId": "sp-graph",
            "appRoleId": "role-2",
        })))
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    client
        .list_app_role_assigned_to_cached("sp-graph")
        .await
        .unwrap();
    client
        .grant_app_role("sp-client", "sp-graph", "role-2")
        .await
        .unwrap();
    client
        .list_app_role_assigned_to_cached("sp-graph")
        .await
        .unwrap();
}

/// The plain inbound read stays live: the Enterprise Access tab, the
/// permission tester, the EWS check and the backup fallback must see a grant
/// made in the portal on their next reload. `expect(3)` pins the absence of a
/// cache (one cold cached read, then two live reads) even after the cached
/// variant has seeded the same key.
#[tokio::test]
async fn the_plain_assigned_to_read_is_live() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicePrincipals/sp-graph/appRoleAssignedTo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(assigned_to_page()))
        .expect(3)
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    client
        .list_app_role_assigned_to_cached("sp-graph")
        .await
        .unwrap();
    client.list_app_role_assigned_to("sp-graph").await.unwrap();
    client.list_app_role_assigned_to("sp-graph").await.unwrap();
}

/// What one SP holds (`appRoleAssignments`) is read live every time: the
/// pre-write `existing` checks read it, and they must see current state, not a
/// copy up to the Permissions TTL old. `expect(2)` pins the absence of a cache.
#[tokio::test]
async fn per_sp_app_role_assignments_are_read_live() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicePrincipals/sp-1/appRoleAssignments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(assigned_to_page()))
        .expect(2)
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    client.list_app_role_assignments("sp-1").await.unwrap();
    client.list_app_role_assignments("sp-1").await.unwrap();
}

/// The admin-consent read asks Graph for admin consents only, and when a
/// tenant refuses the filter it falls back to the full read. A per-user grant
/// is dropped from either answer.
#[tokio::test]
async fn admin_consent_grants_are_filtered_server_side_with_a_client_side_fallback() {
    use wiremock::matchers::query_param;
    let admin = serde_json::json!({ "id": "g1", "clientId": "sp-1", "resourceId": "r", "consentType": "AllPrincipals", "scope": "User.Read" });
    let user = serde_json::json!({ "id": "g2", "clientId": "sp-2", "resourceId": "r", "consentType": "Principal", "principalId": "u", "scope": "User.Read" });

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .and(query_param("$filter", "consentType eq 'AllPrincipals'"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [admin, user] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    assert_eq!(client.list_admin_consent_grants().await.unwrap().len(), 1);
    // Cached: no second request.
    assert_eq!(client.list_admin_consent_grants().await.unwrap().len(), 1);
    server.verify().await;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .and(query_param("$filter", "consentType eq 'AllPrincipals'"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth2PermissionGrants"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": [admin, user] })),
        )
        .mount(&server)
        .await;
    let client = make_client(&server.uri());
    let grants = client.list_admin_consent_grants().await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].client_id, "sp-1");
}
