use super::*;

/// `$select` projections: the exact fields the typed models deserialize, so paged/fanned-out
/// reads don't pull full objects. `appRoleAssignment` and `oauth2PermissionGrant` are their own
/// entity types (not directoryObject casts), so projecting their fields is lossless.
const APP_ROLE_ASSIGNMENT_SELECT: &str = "id,principalId,resourceId,appRoleId,principalDisplayName,principalType,resourceDisplayName,createdDateTime";
const OAUTH2_GRANT_SELECT: &str = "id,clientId,resourceId,consentType,principalId,scope";

impl GraphClient {
    /// Cache key for the tenant-wide grant matrices: the shared `grants:` segment is what
    /// [`Self::invalidate_grant_cache`] sweeps, so the sweep cannot reach the sign-in-activity
    /// entry that also lives under `CacheKind::Permissions` (a slow beta report — dumping it on
    /// every grant write would be a bad trade).
    fn grant_cache_key(tenant_id: &str, what: &str) -> String {
        format!("{tenant_id}|grants:{what}")
    }

    /// Drops this tenant's cached grant matrices.
    ///
    /// Lives in the client — NOT in the command aggregators — for the same reason
    /// `CacheKind::ServicePrincipal` self-invalidates: grants are written from seven command
    /// files (consent, permissions, exchange, sharepoint, remediation, enterprise_application,
    /// bulk), and a cached security-posture read that outlives a revoke is the worst kind of
    /// staleness — the UI would show access that no longer exists, or hide access that does.
    /// Routing every mutator through here makes the invalidation correct by construction rather
    /// than by remembering.
    pub(crate) fn invalidate_grant_cache(&self) {
        self.cache.invalidate_prefix(
            CacheKind::Permissions,
            &format!("{}|grants:", self.tenant_id),
        );
    }
    /// The application permissions **held by** one service principal
    /// (`appRoleAssignments`, the outbound direction).
    ///
    /// Deliberately uncached: per-SP and small, and it is what the pre-write `existing` checks
    /// read (the grant paths in permissions, SharePoint, Exchange and remediation), which must
    /// see live state, not a copy up to the Permissions TTL old. The read-through cache belongs
    /// to the tenant-wide inbound read, [`Self::list_app_role_assigned_to_cached`].
    pub async fn list_app_role_assignments(
        &self,
        service_principal_id: &str,
    ) -> Result<Vec<AppRoleAssignment>> {
        validate::require_path_segment("service principal id", service_principal_id)?;
        let path = format!("/servicePrincipals/{service_principal_id}/appRoleAssignments");
        let params: [(&str, &str); 2] = [
            ("$select", APP_ROLE_ASSIGNMENT_SELECT),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<AppRoleAssignment> = self.get_json(&path, &params, false).await?;
        self.collect_all_pages(page, false).await
    }

    /// Principals (users/groups/SPs) assigned **to** this SP's app roles — the inbound "who has
    /// access" direction (`appRoleAssignedTo`), as opposed to what the SP itself has been
    /// granted (`appRoleAssignments`).
    ///
    /// Read live, every time: the Enterprise Access tab, the permission tester, the audit's EWS
    /// full-access check and the DR backup's per-SP fallback all read it, and each must reflect a
    /// grant made outside the app (the portal) the moment it is re-run — a reload serving a copy
    /// up to the Permissions TTL old would be a no-op Refresh. The two surfaces that walk the
    /// tenant-wide collection end to end use [`Self::list_app_role_assigned_to_cached`] instead.
    pub async fn list_app_role_assigned_to(
        &self,
        service_principal_id: &str,
    ) -> Result<Vec<AppRoleAssignment>> {
        validate::require_path_segment("service principal id", service_principal_id)?;
        let path = format!("/servicePrincipals/{service_principal_id}/appRoleAssignedTo");
        let params: [(&str, &str); 2] = [
            ("$select", APP_ROLE_ASSIGNMENT_SELECT),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<AppRoleAssignment> = self.get_json(&path, &params, false).await?;
        self.collect_all_pages(page, false).await
    }

    /// [`Self::list_app_role_assigned_to`] read through the cache
    /// (`{tenant}|grants:assigned_to:{sp}`, Permissions kind).
    ///
    /// The heaviest paged read in the app: pointed at the Microsoft Graph SP this collection
    /// holds every app-permission grant in the tenant, so the page size decides how many serial
    /// round trips run before a surface can score anything (see `MAX_PAGE_SIZE`). The audit's
    /// `prefetch_graph_app_roles` and the consent view's Application-permissions scan BOTH walk
    /// it end to end — browsing between them paid for the same full-tenant scan twice. Those two
    /// are its ONLY callers; every other reader stays on the live method.
    ///
    /// Every in-app grant writer sweeps the `grants:` prefix on `Ok` (`Self::invalidate_grant_cache`),
    /// so an in-app revoke never survives here. A grant changed OUTSIDE the app can lag by up to
    /// the Permissions TTL (the same contract as `grants:oauth2_all`); the Cache dialog's
    /// Permissions clear resets it.
    pub async fn list_app_role_assigned_to_cached(
        &self,
        service_principal_id: &str,
    ) -> Result<Vec<AppRoleAssignment>> {
        let cache_key = Self::grant_cache_key(
            &self.tenant_id,
            &format!("assigned_to:{service_principal_id}"),
        );
        if let Some(cached) = self
            .cache
            .get::<Vec<AppRoleAssignment>>(CacheKind::Permissions, &cache_key)
        {
            return Ok(cached);
        }
        // A multi-page walk: watched, so a grant written while it runs (every
        // grant writer sweeps `grants:`) does not leave the pre-write matrix
        // cached for the TTL.
        let watch = self
            .cache
            .generation_for(CacheKind::Permissions, &cache_key);
        let all = self.list_app_role_assigned_to(service_principal_id).await?;
        self.cache.put_if_current(watch, &all);
        Ok(all)
    }

    /// Batched [`Self::list_app_role_assigned_to`], many SPs per `$batch` POST: returns each SP's
    /// assignments (the rare overflow paginates outside the batch) in input order. The DR
    /// backup's Pass-2 "who's assigned" read. An id that is not a single path segment is its
    /// own `Err(Protocol)` row and costs no sub-request.
    pub async fn batch_list_app_role_assigned_to(
        &self,
        sp_ids: &[String],
    ) -> Result<Vec<Result<Vec<AppRoleAssignment>>>> {
        let (urls, refused) = checked_sub_urls(sp_ids, |id| {
            validate::require_path_segment("service principal id", id)?;
            Ok(batch_sub_url(
                &format!("/servicePrincipals/{id}/appRoleAssignedTo"),
                &[
                    ("$select", APP_ROLE_ASSIGNMENT_SELECT),
                    ("$top", MAX_PAGE_SIZE),
                ],
            ))
        });
        let pages: Vec<Result<Paged<AppRoleAssignment>>> = self.batch_get_json(&urls).await?;
        let lists = self.finish_paged_batch(pages, false).await?;
        Ok(rejoin_refused(refused, lists))
    }

    /// Batched [`Self::list_app_role_assignments`]: the application permissions
    /// **held by** many SPs, one `$batch` POST per 20. The DR backup's Pass-3
    /// managed-identity read. An id that is not a single path segment is its own
    /// `Err(Protocol)` row and costs no sub-request.
    pub async fn batch_list_app_role_assignments(
        &self,
        sp_ids: &[String],
    ) -> Result<Vec<Result<Vec<AppRoleAssignment>>>> {
        let (urls, refused) = checked_sub_urls(sp_ids, |id| {
            validate::require_path_segment("service principal id", id)?;
            Ok(batch_sub_url(
                &format!("/servicePrincipals/{id}/appRoleAssignments"),
                &[
                    ("$select", APP_ROLE_ASSIGNMENT_SELECT),
                    ("$top", MAX_PAGE_SIZE),
                ],
            ))
        });
        let pages: Vec<Result<Paged<AppRoleAssignment>>> = self.batch_get_json(&urls).await?;
        let lists = self.finish_paged_batch(pages, false).await?;
        Ok(rejoin_refused(refused, lists))
    }

    /// Assigns a principal (user/group) to a role on `resource_sp_id` — grants access to the
    /// enterprise application; `app_role_id` may be the all-zero GUID for the "default access"
    /// (no-specific-role) assignment. Posts to the resource side (`appRoleAssignedTo`) so it
    /// works for any principal type.
    pub async fn assign_app_role_to(
        &self,
        resource_sp_id: &str,
        principal_id: &str,
        app_role_id: &str,
    ) -> Result<AppRoleAssignment> {
        validate::require_path_segment("resource service principal id", resource_sp_id)?;
        let path = format!("/servicePrincipals/{resource_sp_id}/appRoleAssignedTo");
        let body = serde_json::json!({
            "principalId": principal_id,
            "resourceId": resource_sp_id,
            "appRoleId": app_role_id,
        });
        let created = self.send_json(Method::POST, &path, &body).await?;
        self.invalidate_grant_cache();
        Ok(created)
    }

    /// Removes an `appRoleAssignedTo` assignment from `resource_sp_id` — revokes
    /// a principal's access to the enterprise application.
    pub async fn remove_app_role_assigned_to(
        &self,
        resource_sp_id: &str,
        assignment_id: &str,
    ) -> Result<()> {
        validate::require_path_segment("resource service principal id", resource_sp_id)?;
        validate::require_path_segment("assignment id", assignment_id)?;
        let path = format!("/servicePrincipals/{resource_sp_id}/appRoleAssignedTo/{assignment_id}");
        let result = self
            .send_no_content::<()>(Method::DELETE, &path, None)
            .await;
        if delete_may_have_landed(&result) {
            self.invalidate_grant_cache();
        }
        result
    }

    pub async fn list_oauth2_grants(
        &self,
        service_principal_id: &str,
    ) -> Result<Vec<OAuth2PermissionGrant>> {
        let filter = format!("clientId eq '{}'", escape_odata(service_principal_id));
        let params: [(&str, &str); 3] = [
            ("$filter", filter.as_str()),
            ("$select", OAUTH2_GRANT_SELECT),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<OAuth2PermissionGrant> = self
            .get_json("/oauth2PermissionGrants", &params, false)
            .await?;
        self.collect_all_pages(page, false).await
    }

    /// The tenant's ADMIN-consent delegated grants only
    /// (`consentType eq 'AllPrincipals'`), for the security audit and the
    /// disaster-recovery backup.
    ///
    /// The unfiltered collection holds one `Principal` row per user × app
    /// consent, so it grows with the number of users; the audit keeps only the
    /// `AllPrincipals` rows and used to page through all of it (serially, 999
    /// at a time) to throw the rest away. Cached under its own `grants:` key,
    /// which `invalidate_grant_cache` sweeps with the others. Should a
    /// tenant's Graph refuse the filter (a 400), the full read answers instead
    /// — never an empty result. Either answer is held to
    /// [`OAuth2PermissionGrant::is_admin_consent`] here, so a row that is not
    /// admin consent never reaches a caller.
    pub async fn list_admin_consent_grants(&self) -> Result<Vec<OAuth2PermissionGrant>> {
        let cache_key = Self::grant_cache_key(&self.tenant_id, "oauth2_admin");
        if let Some(cached) = self
            .cache
            .get::<Vec<OAuth2PermissionGrant>>(CacheKind::Permissions, &cache_key)
        {
            return Ok(cached);
        }
        let watch = self
            .cache
            .generation_for(CacheKind::Permissions, &cache_key);
        let filter = format!("consentType eq '{}'", OAuth2PermissionGrant::ADMIN_CONSENT);
        let params: [(&str, &str); 3] = [
            ("$filter", filter.as_str()),
            ("$top", MAX_PAGE_SIZE),
            ("$select", OAUTH2_GRANT_SELECT),
        ];
        let first: Result<Paged<OAuth2PermissionGrant>> = self
            .get_json("/oauth2PermissionGrants", &params, false)
            .await;
        let mut all = match first {
            Ok(page) => self.collect_all_pages(page, false).await?,
            Err(GraphError::Api { status: 400, .. }) => self.list_all_oauth2_grants().await?,
            Err(err) => return Err(err),
        };
        all.retain(OAuth2PermissionGrant::is_admin_consent);
        self.cache.put_if_current(watch, &all);
        Ok(all)
    }

    /// Every delegated permission grant in the tenant (`/oauth2PermissionGrants`,
    /// unfiltered). Used by the consent-grant audit. Follows `@odata.nextLink`.
    pub async fn list_all_oauth2_grants(&self) -> Result<Vec<OAuth2PermissionGrant>> {
        // Read-through cache, same reasoning as `list_app_role_assigned_to_cached`: the audit's
        // `prefetch_admin_consent_grants` and the Delegated-grants lens each walked this
        // tenant-wide collection independently.
        let cache_key = Self::grant_cache_key(&self.tenant_id, "oauth2_all");
        if let Some(cached) = self
            .cache
            .get::<Vec<OAuth2PermissionGrant>>(CacheKind::Permissions, &cache_key)
        {
            return Ok(cached);
        }
        let watch = self
            .cache
            .generation_for(CacheKind::Permissions, &cache_key);
        let params: [(&str, &str); 2] = [("$top", MAX_PAGE_SIZE), ("$select", OAUTH2_GRANT_SELECT)];
        let page: Paged<OAuth2PermissionGrant> = self
            .get_json("/oauth2PermissionGrants", &params, false)
            .await?;
        let all = self.collect_all_pages(page, false).await?;
        self.cache.put_if_current(watch, &all);
        Ok(all)
    }

    /// Grants an application permission (appRole) on a resource service principal; returns the
    /// created assignment (201 with the new row). `client_sp_id` is the SP receiving the
    /// permission (the app's own SP); `resource_sp_id` is the API provider (e.g. Microsoft
    /// Graph's SP).
    pub async fn grant_app_role(
        &self,
        client_sp_id: &str,
        resource_sp_id: &str,
        app_role_id: &str,
    ) -> Result<AppRoleAssignment> {
        validate::require_path_segment("service principal id", client_sp_id)?;
        let path = format!("/servicePrincipals/{client_sp_id}/appRoleAssignments");
        let body = serde_json::json!({
            "principalId": client_sp_id,
            "resourceId": resource_sp_id,
            "appRoleId": app_role_id,
        });
        let created = self.send_json(Method::POST, &path, &body).await?;
        self.invalidate_grant_cache();
        Ok(created)
    }

    /// Removes an application-permission assignment from a service principal.
    /// Used to drop the org-wide (unscoped) Entra grant for a mailbox
    /// permission when access is being constrained via Exchange RBAC instead —
    /// without this, the unscoped Entra grant unions with the scoped Exchange
    /// grant and defeats the scoping.
    pub async fn remove_app_role_assignment(
        &self,
        service_principal_id: &str,
        assignment_id: &str,
    ) -> Result<()> {
        validate::require_path_segment("service principal id", service_principal_id)?;
        validate::require_path_segment("assignment id", assignment_id)?;
        let path =
            format!("/servicePrincipals/{service_principal_id}/appRoleAssignments/{assignment_id}");
        let result = self
            .send_no_content::<()>(Method::DELETE, &path, None)
            .await;
        if delete_may_have_landed(&result) {
            self.invalidate_grant_cache();
        }
        result
    }

    pub async fn create_oauth2_grant(
        &self,
        grant: &OAuth2PermissionGrant,
    ) -> Result<OAuth2PermissionGrant> {
        let created = self
            .send_json(Method::POST, "/oauth2PermissionGrants", grant)
            .await?;
        self.invalidate_grant_cache();
        Ok(created)
    }

    /// PATCHes the `scope` field of an existing oauth2PermissionGrant. Used
    /// when admin consent needs to add scopes to a grant that already exists.
    pub async fn update_oauth2_grant_scope(&self, grant_id: &str, scope: &str) -> Result<()> {
        validate::require_path_segment("grant id", grant_id)?;
        let path = format!("/oauth2PermissionGrants/{grant_id}");
        let body = serde_json::json!({ "scope": scope });
        self.send_no_content(Method::PATCH, &path, Some(&body))
            .await?;
        self.invalidate_grant_cache();
        Ok(())
    }

    /// Reads a single oauth2PermissionGrant by id — needed by the per-scope
    /// revoke path which computes the new scope string from the current value.
    pub async fn get_oauth2_grant(&self, grant_id: &str) -> Result<OAuth2PermissionGrant> {
        validate::require_path_segment("grant id", grant_id)?;
        let path = format!("/oauth2PermissionGrants/{grant_id}");
        self.get_json(&path, &[], false).await
    }

    /// Deletes an oauth2PermissionGrant outright. Used when revoking the last
    /// scope from a delegated grant — Graph keeps the empty grant around
    /// otherwise.
    pub async fn delete_oauth2_grant(&self, grant_id: &str) -> Result<()> {
        validate::require_path_segment("grant id", grant_id)?;
        let path = format!("/oauth2PermissionGrants/{grant_id}");
        let result = self
            .send_no_content::<()>(Method::DELETE, &path, None)
            .await;
        if delete_may_have_landed(&result) {
            self.invalidate_grant_cache();
        }
        result
    }

    /// Ensures an admin-consent OAuth2 grant exists for `(client_sp_id, resource_sp_id)` and
    /// covers every scope in `desired_scopes`; returns the final grant (new or updated).
    /// Idempotent.
    ///
    /// Reads the client's grant collection itself, so a caller upserting for
    /// **several** resources in a row should read it once and use
    /// [`Self::upsert_admin_oauth2_grant_in`] instead.
    pub async fn upsert_admin_oauth2_grant(
        &self,
        client_sp_id: &str,
        resource_sp_id: &str,
        desired_scopes: &[&str],
    ) -> Result<OAuth2PermissionGrant> {
        let existing = self.list_oauth2_grants(client_sp_id).await?;
        self.upsert_admin_oauth2_grant_in(client_sp_id, resource_sp_id, desired_scopes, &existing)
            .await
    }

    /// [`Self::upsert_admin_oauth2_grant`] against an **already-read** grant list, so a
    /// per-resource upsert loop doesn't re-read the client's whole grant collection on every
    /// iteration — the same hoist the admin-consent path applies to `appRoleAssignments` on its
    /// Role branch.
    ///
    /// `existing_grants` may go stale as the loop writes, but only for the
    /// resource just upserted: the match is `resourceId` + `AllPrincipals`, and
    /// an application declares each resource at most once, so no later iteration
    /// reads an entry this one wrote.
    pub async fn upsert_admin_oauth2_grant_in(
        &self,
        client_sp_id: &str,
        resource_sp_id: &str,
        desired_scopes: &[&str],
        existing_grants: &[OAuth2PermissionGrant],
    ) -> Result<OAuth2PermissionGrant> {
        if let Some(existing) = existing_grants
            .iter()
            .find(|g| g.resource_id == resource_sp_id && g.is_admin_consent())
            .cloned()
        {
            let current: std::collections::BTreeSet<&str> =
                existing.scope.split_whitespace().collect();
            let desired: std::collections::BTreeSet<&str> =
                desired_scopes.iter().copied().collect();
            if desired.is_subset(&current) {
                return Ok(existing);
            }
            let merged: std::collections::BTreeSet<&str> =
                current.union(&desired).copied().collect();
            let scope_str = merged.into_iter().collect::<Vec<_>>().join(" ");
            let grant_id = existing
                .id
                .as_ref()
                // A client-side contract violation, not a Graph server error.
                .ok_or_else(|| {
                    GraphError::Protocol("existing oauth2PermissionGrant has no id".into())
                })?
                .clone();
            self.update_oauth2_grant_scope(&grant_id, &scope_str)
                .await?;
            return Ok(OAuth2PermissionGrant {
                scope: scope_str,
                ..existing
            });
        }

        let scope_str = desired_scopes.join(" ");
        let new_grant = OAuth2PermissionGrant {
            id: None,
            client_id: client_sp_id.to_string(),
            resource_id: resource_sp_id.to_string(),
            consent_type: OAuth2PermissionGrant::ADMIN_CONSENT.to_string(),
            principal_id: None,
            scope: scope_str,
        };
        self.create_oauth2_grant(&new_grant).await
    }
}
