use super::*;

/// `PATCH /servicePrincipals/{id}` setting the single-sign-on mode (e.g. `saml`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePrincipalSsoModePatch {
    pub preferred_single_sign_on_mode: String,
}

/// `PATCH /servicePrincipals/{id}` activating a token-signing certificate (by
/// thumbprint) as the preferred SAML signing key.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePrincipalSigningKeyPatch {
    pub preferred_token_signing_key_thumbprint: String,
}

/// The `$select` of the tenant service-principal index
/// ([`GraphClient::list_service_principals_index`]). [`sp_index_row`] keeps
/// exactly these fields, so a row patched into the cached index matches a
/// scanned one.
///
/// `alternativeNames` is here so the managed-identity list can be a filter
/// over THIS index rather than a second, near-identical `/servicePrincipals`
/// scan of its own. It is what `MiSubtype::from_alternative_names` reads to
/// tell a system-assigned identity from a user-assigned one, and it is empty
/// for the non-MI service principals that dominate the index.
/// `disabledByMicrosoftStatus` rides along so SP-only audit rows (foreign apps,
/// MIs, orphaned SPs, with no local application object) can carry Microsoft's
/// own disable flag (Rule 21).
pub(crate) const SP_INDEX_SELECT: &[&str] = &[
    "id",
    "appId",
    "displayName",
    "accountEnabled",
    "servicePrincipalType",
    "appOwnerOrganizationId",
    "createdDateTime",
    "alternativeNames",
    "disabledByMicrosoftStatus",
    // Grant expiries (`audit::grant_expiry`) are SP tags: the audit reads every
    // principal's from the index, and a tag write patches the row.
    "tags",
];

/// `sp` projected to the fields the tenant index selects. A write
/// that created a service principal patches this into the cached index
/// instead of dropping it, and the projection keeps the patched row identical
/// to what the next scan would return.
pub fn sp_index_row(sp: &ServicePrincipal) -> ServicePrincipal {
    ServicePrincipal {
        id: sp.id.clone(),
        app_id: sp.app_id.clone(),
        display_name: sp.display_name.clone(),
        account_enabled: sp.account_enabled,
        service_principal_type: sp.service_principal_type.clone(),
        app_owner_organization_id: sp.app_owner_organization_id.clone(),
        created_date_time: sp.created_date_time,
        alternative_names: sp.alternative_names.clone(),
        disabled_by_microsoft_status: sp.disabled_by_microsoft_status.clone(),
        tags: sp.tags.clone(),
        ..ServicePrincipal::default()
    }
}

/// `$select` projection for a single `ServicePrincipal` read — the full set of
/// fields the typed [`ServicePrincipal`] model deserializes. Directory-object
/// resources (`servicePrincipal` included) need an explicit `$select` to
/// reliably return non-default properties; without it Graph may omit fields the
/// detail view reads (and injects a `@microsoft.graph.tips` nag).
fn default_service_principal_select() -> &'static [&'static str] {
    &[
        "id",
        "appId",
        "displayName",
        "accountEnabled",
        "appRoleAssignmentRequired",
        "servicePrincipalType",
        "passwordCredentials",
        "keyCredentials",
        "appRoles",
        "oauth2PermissionScopes",
        "appOwnerOrganizationId",
        "alternativeNames",
        "tags",
        "createdDateTime",
        "notes",
        // Microsoft's disable flag — see the SP-index projection above; the
        // detail pane's badge and the batched reads mirror the index here so a
        // detail and a list never disagree about whether an app is disabled.
        "disabledByMicrosoftStatus",
    ]
}

/// The security audit's lean SP projection. `score_one` reads only `id` and
/// `accountEnabled` (and matches on `appId`); the full SP for a first-party
/// resource (Microsoft Graph, Office 365 Exchange Online, …) carries hundreds
/// of `appRoles`/`oauth2PermissionScopes` — tens of KB each — so projecting
/// these three fields cuts the audit's largest per-app transfer by 10–100×.
const SP_LEAN_SELECT: &str = "id,appId,accountEnabled";

/// Projection for resolving a *resource* SP's permission definitions
/// (appRoles + oauth2PermissionScopes) — shared by [`GraphClient::resolve_resource_sp`]
/// and its batch prewarm so the single and batched lookups stay in lockstep.
const RESOURCE_SP_SELECT: &str = "id,appId,displayName,appRoles,oauth2PermissionScopes";

impl GraphClient {
    /// Returns `None` when the app registration has no backing SP (e.g. a
    /// newly-created single-tenant app before consent).
    pub async fn get_service_principal_by_app_id(
        &self,
        app_id: &str,
    ) -> Result<Option<ServicePrincipal>> {
        let cache_key = self.sp_cache_key(app_id);
        if let Some(cached) = self.cache.get(CacheKind::ServicePrincipal, &cache_key) {
            return Ok(cached);
        }
        // Watched across the fetch: a mutator's sweep landing while this read
        // is in flight bumps the watch, and the pre-mutation object is then
        // not stored for the TTL (`invalidate_prefix` only bumps watches it
        // finds, so an unwatched store won the race).
        let watch = self
            .cache
            .generation_for(CacheKind::ServicePrincipal, &cache_key);
        let filter = format!("appId eq '{}'", escape_odata(app_id));
        let params: [(&str, &str); 2] = [("$filter", filter.as_str()), ("$top", "1")];
        let page: Paged<ServicePrincipal> =
            self.get_json("/servicePrincipals", &params, false).await?;
        let sp = page.items.into_iter().next();
        self.cache.put_if_current(watch, &sp);
        Ok(sp)
    }

    /// The service principal for `app_id` with its credential lists, read live:
    /// never answered from the cache and never stored in it. For a decision
    /// that must see the principal as it is now — restore adoption refuses an
    /// app whose service principal holds a credential, and a cached copy from
    /// before a credential was added would let that one through. `None` when
    /// the app has no service principal.
    pub async fn get_service_principal_credentials_by_app_id(
        &self,
        app_id: &str,
    ) -> Result<Option<ServicePrincipal>> {
        let filter = format!("appId eq '{}'", escape_odata(app_id));
        let params: [(&str, &str); 3] = [
            ("$filter", filter.as_str()),
            (
                "$select",
                "id,appId,displayName,passwordCredentials,keyCredentials",
            ),
            ("$top", "1"),
        ];
        let page: Paged<ServicePrincipal> =
            self.get_json("/servicePrincipals", &params, false).await?;
        Ok(page.items.into_iter().next())
    }

    /// Lean variant of [`Self::get_service_principal_by_app_id`] for the
    /// security audit: projects only `SP_LEAN_SELECT` and caches under a
    /// distinct `|lean` key, so a huge first-party SP is neither transferred
    /// nor cached in full for a scan that needs two fields. The detail pane and
    /// the scoping/tester flows keep the full lookup (and its own cache key),
    /// so the lean object never poisons the full-SP cache.
    pub async fn get_service_principal_by_app_id_lean(
        &self,
        app_id: &str,
    ) -> Result<Option<ServicePrincipal>> {
        let cache_key = self.sp_lean_cache_key(app_id);
        if let Some(cached) = self.cache.get(CacheKind::ServicePrincipal, &cache_key) {
            return Ok(cached);
        }
        let watch = self
            .cache
            .generation_for(CacheKind::ServicePrincipal, &cache_key);
        let filter = format!("appId eq '{}'", escape_odata(app_id));
        let params: [(&str, &str); 3] = [
            ("$filter", filter.as_str()),
            ("$select", SP_LEAN_SELECT),
            ("$top", "1"),
        ];
        let page: Paged<ServicePrincipal> =
            self.get_json("/servicePrincipals", &params, false).await?;
        let sp = page.items.into_iter().next();
        self.cache.put_if_current(watch, &sp);
        Ok(sp)
    }

    /// Lists managed-identity service principals in the tenant (system- and
    /// user-assigned). Graph models these as service principals with
    /// `servicePrincipalType eq 'ManagedIdentity'`, so enumerating them for
    /// permission management needs no Azure Resource Graph call.
    pub async fn list_managed_identities(&self) -> Result<Vec<ServicePrincipal>> {
        let params: [(&str, &str); 3] = [
            ("$filter", "servicePrincipalType eq 'ManagedIdentity'"),
            (
                "$select",
                "id,appId,displayName,accountEnabled,servicePrincipalType,alternativeNames",
            ),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<ServicePrincipal> =
            self.get_json("/servicePrincipals", &params, false).await?;
        self.collect_all_pages(page, false).await
    }

    /// Tenant-owned service principals that may expose app roles, for the
    /// Grant-access picker's "Tenant app registrations" group. Filters
    /// server-side to `appOwnerOrganizationId == this tenant` — the org's own
    /// apps, excluding Microsoft first-party and foreign multi-tenant SPs (the
    /// same comparison `sp_to_enterprise_dto` uses for `is_foreign_tenant`) —
    /// and projects `appRoles` so the caller can keep only those exposing an
    /// Application role. Sourcing from `/servicePrincipals` (not `/applications`)
    /// guarantees the resource has an SP in the tenant, so the later grant's
    /// `resolve_resource_sp` resolves. `$count=true` + `ConsistencyLevel:
    /// eventual` keep the `eq` filter valid regardless of how the property is
    /// indexed; pagination follows `@odata.nextLink` to exhaustion. Managed
    /// identities match the owner filter but carry no app roles, so the caller's
    /// role filter drops them.
    pub async fn list_tenant_app_role_resources(&self) -> Result<Vec<ServicePrincipal>> {
        // `appOwnerOrganizationId` is an `Edm.Guid`, so its `$filter` literal is
        // **unquoted** (`eq <guid>`) — unlike the `appId` string filter above
        // (`eq '<guid>'`). Quoting a GUID property makes Graph reject the whole
        // request with 400, which the picker silently swallows into an empty
        // group. `self.tenant_id` is the trusted GUID from the auth context.
        let filter = format!("appOwnerOrganizationId eq {}", self.tenant_id);
        let params: [(&str, &str); 4] = [
            ("$filter", filter.as_str()),
            ("$select", "id,appId,displayName,appRoles"),
            ("$count", "true"),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<ServicePrincipal> =
            self.get_json("/servicePrincipals", &params, true).await?;
        self.collect_all_pages(page, true).await
    }

    /// Single per-tenant service-principal scan shared by both list views'
    /// pairing joins. Selects the superset of fields the two views need so one
    /// cached enumeration serves the App Registrations list (which joins on
    /// `appId -> id` to render the paired-Enterprise-App arrow) and the
    /// Enterprise Applications list (which renders these rows directly, after
    /// filtering managed identities out client-side).
    ///
    /// Returning *every* SP — rather than a server-side
    /// `servicePrincipalType ne 'ManagedIdentity'` slice — is deliberate: the
    /// App Registrations join needs all SPs, and a single unfiltered result is
    /// what lets both views reuse one cache entry.
    ///
    /// A **plain** read: no `$count`, no `ConsistencyLevel`. It used to send
    /// both, which made every page an *advanced query* served from the
    /// eventually-consistent index (lagging a just-created SP) while the app
    /// scan it is joined with reads the directory — for an `@odata.count`
    /// nothing read. Every continuation therefore pages with
    /// `consistency_eventual = false`, matching page one.
    ///
    /// Reads up to [`SP_INDEX_MAX`] rows. Graph documents `/servicePrincipals`
    /// at a page size of 100 whatever `$top` asks for, so serially this is the
    /// longest chain a cold launch waits on; a large tenant is therefore read
    /// as 16 concurrent `appId` slices (`partition.rs`). The
    /// `azapptoolkit::graph::scan` line records the strategy and the page size
    /// Graph granted.
    pub async fn list_service_principals_index(&self) -> Result<Vec<ServicePrincipal>> {
        let select = SP_INDEX_SELECT.join(",");
        let params: [(&str, &str); 2] = [("$select", select.as_str()), ("$top", MAX_PAGE_SIZE)];
        // A tenant with more than SP_INDEX_MAX service principals degrades to
        // the first SP_INDEX_MAX rows instead of failing the Enterprise Apps
        // list, the App Registrations pairing join, and global search outright
        // (all three read this one index).
        //
        // NOTE for callers: unlike the App Registrations list — whose `total` IS
        // this capped set, so a `len() >= cap` notice reads correctly — the
        // Enterprise Apps and Managed Identities lists are FILTERED SUBSETS of
        // this index. Their row counts sit below the cap even when the index
        // truncated, so neither can detect truncation from its own length; they
        // must ask about the index itself (`sp_index_truncated`).
        //
        // Read as concurrent `appId` slices when the tenant is large enough to pay
        // (`partition.rs`), which also writes the scan's log line.
        let (all, truncated) = self
            .scan_directory_capped::<ServicePrincipal>(
                "service_principals",
                "/servicePrincipals",
                &params,
                SP_INDEX_MAX,
            )
            .await?;
        if truncated {
            tracing::warn!(
                target: "azapptoolkit::graph",
                cap = SP_INDEX_MAX,
                "service-principal index hit the cap; returning the first {SP_INDEX_MAX} \
                 — lists/search cover this subset",
            );
        }
        Ok(all)
    }

    /// Every SAML-SSO service principal in the tenant with the fields needed to
    /// judge its token-signing certificate, as raw JSON
    /// (`preferredSingleSignOnMode` / `preferredTokenSigningKeyThumbprint` aren't
    /// on the typed [`ServicePrincipal`] — same reason as
    /// [`Self::get_service_principal_sso_fields`], whose `$select` this mirrors).
    ///
    /// **Server-side filtered, not fanned out.** `preferredSingleSignOnMode`
    /// supports `$filter eq` on the default query surface (no `ConsistencyLevel`
    /// header, no `$count`), so the SAML apps — a small slice of a tenant's
    /// service principals — come back in one paged scan instead of a per-SP
    /// batch over everything. Only SAML apps have a signing certificate at all,
    /// so anything wider is pure waste.
    ///
    /// Bounded by [`SP_INDEX_MAX`] like the SP index: an expiry roll-up that
    /// degrades to the first N rows beats one that fails outright. Returns
    /// `(rows, truncated)` so the caller can tell the operator its coverage is
    /// partial rather than showing a short list as if it were complete.
    pub async fn list_saml_sso_service_principals(&self) -> Result<(Vec<serde_json::Value>, bool)> {
        let params: [(&str, &str); 3] = [
            ("$filter", "preferredSingleSignOnMode eq 'saml'"),
            (
                "$select",
                "id,appId,displayName,preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint,keyCredentials,notificationEmailAddresses",
            ),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<serde_json::Value> =
            self.get_json("/servicePrincipals", &params, false).await?;
        let (all, truncated) = self
            .collect_all_pages_capped(page, SP_INDEX_MAX, false)
            .await?;
        if truncated {
            tracing::warn!(
                target: "azapptoolkit::graph",
                cap = SP_INDEX_MAX,
                "SAML SSO service-principal scan hit the cap; signing-certificate \
                 coverage is partial",
            );
        }
        Ok((all, truncated))
    }

    /// Every service principal's own credentials, for the audit's Rule 28.
    /// Deliberately **uncached and apart from `SP_INDEX_SELECT`**: in the index
    /// they would make every service-principal credential write bust it.
    ///
    /// Read one page at a time, not in partitioned slices like the index:
    /// Microsoft limits a `$select` of `keyCredentials` to 150 requests a
    /// minute per tenant and serves at most 100 rows a page (`List
    /// servicePrincipals`), so [`SP_INDEX_MAX`] rows cost at most 100 requests.
    /// Returns `(rows, truncated)`; the caller must say when it is partial.
    pub async fn list_service_principal_credentials(&self) -> Result<(Vec<SpCredentialRow>, bool)> {
        let params: [(&str, &str); 2] = [
            (
                "$select",
                "id,appId,servicePrincipalType,passwordCredentials,keyCredentials",
            ),
            ("$top", MAX_PAGE_SIZE),
        ];
        let page: Paged<SpCredentialRow> =
            self.get_json("/servicePrincipals", &params, false).await?;
        let (rows, truncated) = self
            .collect_all_pages_capped(page, SP_INDEX_MAX, false)
            .await?;
        if truncated {
            tracing::warn!(
                target: "azapptoolkit::graph",
                cap = SP_INDEX_MAX,
                "service-principal credential scan hit the cap; coverage is partial",
            );
        }
        Ok((rows, truncated))
    }

    /// Core of [`Self::prewarm_resource_sps`] (it once served the audit's lean
    /// SP prewarm too, before the audit answered from its own SP index) —
    /// parameterised by cache `kind`, key derivation, and `$select`.
    /// Batch-resolves the
    /// not-yet-cached `app_ids` (one `$batch` POST per 20) and seeds `kind`
    /// under `key(id)`, so the single lookup each prewarm mirrors is a later
    /// cache hit. Best-effort by contract: any error is swallowed (the
    /// per-item fallback still resolves), and the fetch is capped at the
    /// cache size so seeding can't LRU-evict its own entries before the
    /// caller's loop reads them.
    ///
    /// Every `key(id)` starts with `prefix`, the prefix the kind's writers
    /// sweep, and one watch on it guards every store: a sweep that lands
    /// while the batch is in flight leaves the cache cold instead of being
    /// undone by the pre-sweep reply for the whole TTL.
    async fn prewarm_sps(
        &self,
        app_ids: &[String],
        kind: CacheKind,
        prefix: &str,
        select: &'static str,
        label: &'static str,
        key: impl Fn(&str) -> String,
    ) {
        let mut missing: Vec<&String> = app_ids
            .iter()
            .filter(|id| {
                self.cache
                    .get::<Option<ServicePrincipal>>(kind, &key(id))
                    .is_none()
            })
            .collect();
        if missing.is_empty() {
            return;
        }
        // Bound by the cap of the bucket being SEEDED, not the global
        // `max_size`: `CacheKind::ServicePrincipal` gets a larger, per-object
        // allowance (`Cache::capacity_for`), so measuring against `max_size`
        // would under-seed it.
        let cap = self.cache.capacity_for(kind);
        if missing.len() > cap {
            tracing::info!(
                missing = missing.len(),
                cap,
                "{label} prewarm capped at the cache size; the remainder resolves per-item"
            );
            missing.truncate(cap);
        }
        let urls: Vec<String> = missing
            .iter()
            .map(|id| {
                // `batch_sub_url` percent-encodes the query values, so the
                // sub-request URL stays byte-identical to the single lookup's.
                let filter = format!("appId eq '{}'", escape_odata(id));
                batch_sub_url(
                    "/servicePrincipals",
                    &[
                        ("$filter", filter.as_str()),
                        ("$select", select),
                        ("$top", "1"),
                    ],
                )
            })
            .collect();

        let watch = self.cache.generation_for(kind, prefix);
        let pages: Vec<Result<Paged<ServicePrincipal>>> = match self.batch_get_json(&urls).await {
            Ok(p) => p,
            Err(err) => {
                tracing::debug!(
                    ?err,
                    "{label} prewarm batch failed; per-item lookups will resolve"
                );
                return;
            }
        };
        for (id, page) in missing.iter().zip(pages) {
            // A failed sub-request leaves the cache cold; the per-item lookup
            // retries. An empty page caches `None`, exactly like the single
            // lookup it mirrors. One prefix watch guards them all (a watch
            // per id would overflow `Cache::MAX_WATCHES`).
            if let Ok(page) = page {
                let sp = page.items.into_iter().next();
                self.cache.put_under_watch_if_current(&watch, key(id), &sp);
            }
        }
    }

    /// Owners on a service principal — used by the Enterprise Applications
    /// detail pane. Mirrors `list_owners` but targets `/servicePrincipals/{id}`.
    pub async fn list_service_principal_owners(
        &self,
        sp_object_id: &str,
    ) -> Result<Vec<DirectoryObject>> {
        validate::require_path_segment("service principal id", sp_object_id)?;
        let path = format!("/servicePrincipals/{sp_object_id}/owners");
        let params: [(&str, &str); 1] = [("$top", MAX_PAGE_SIZE)];
        let page: Paged<DirectoryObject> = self.get_json(&path, &params, false).await?;
        self.collect_all_pages(page, false).await
    }

    /// Adds an owner to a service principal (`POST /servicePrincipals/{id}/owners/$ref`).
    /// Mirrors [`add_owner`](Self::add_owner) but targets the SP. Only users can
    /// own a service principal — Graph rejects a group principal here.
    pub async fn add_service_principal_owner(
        &self,
        sp_object_id: &str,
        principal_id: &str,
    ) -> Result<()> {
        validate::require_path_segment("service principal id", sp_object_id)?;
        validate::require_path_segment("principal id", principal_id)?;
        let odata_id = format!(
            "{}/directoryObjects/{principal_id}",
            self.base_url.trim_end_matches('/')
        );
        let body = serde_json::json!({ "@odata.id": odata_id });
        let path = format!("/servicePrincipals/{sp_object_id}/owners/$ref");
        self.send_no_content(Method::POST, &path, Some(&body)).await
    }

    /// Removes an owner from a service principal
    /// (`DELETE /servicePrincipals/{id}/owners/{principal_id}/$ref`).
    pub async fn remove_service_principal_owner(
        &self,
        sp_object_id: &str,
        principal_id: &str,
    ) -> Result<()> {
        validate::require_path_segment("service principal id", sp_object_id)?;
        validate::require_path_segment("principal id", principal_id)?;
        let path = format!("/servicePrincipals/{sp_object_id}/owners/{principal_id}/$ref");
        self.send_no_content::<()>(Method::DELETE, &path, None)
            .await
    }

    /// Drops every per-app service-principal cache entry (full **and** `|lean`)
    /// for this client's tenant. The SP cache is keyed by `appId`, but the SP
    /// mutators below only know the SP *object* id, so a targeted single-key
    /// bust isn't possible — sweep the whole `{tenant}|` prefix (the can't-miss
    /// option, matching `commands::applications::invalidate_app_details`). SP
    /// writes are infrequent user-initiated actions and the bucket refills
    /// lazily (the detail pane) or via the batch prewarm (the audit), so the
    /// re-fetch cost is acceptable. Without this, a patched/deleted SP stays
    /// cached up to the 60-min TTL, skewing the audit's `accountEnabled` read and
    /// the app-registration detail pane's paired-SP fields.
    /// `pub(crate)` so the SP-side credential mutators in `client::credentials`
    /// (staging / retiring a SAML signing certificate) invalidate through the
    /// same door rather than growing a second sweep.
    pub(crate) fn invalidate_sp_cache(&self) {
        self.cache
            .invalidate_prefix(CacheKind::ServicePrincipal, &format!("{}|", self.tenant_id));
    }

    /// Drops this tenant's cached **resource**-SP definitions — the appRoles and
    /// oauth2PermissionScopes `resolve_resource_sp` caches.
    ///
    /// Called by every mutator that changes them. None of the three did before:
    /// `set_application_app_roles` invalidated nothing,
    /// `set_service_principal_app_roles` swept only `ServicePrincipal`, and
    /// `patch_application_expose_api` invalidated nothing — while
    /// `invalidate_app_details` sweeps only `Lists`. So an operator published a
    /// new app role on their own API (which `list_tenant_app_role_resources`
    /// exists to make grantable), opened the Grant-access wizard, and the role
    /// was not there.
    ///
    /// A tenant-wide sweep rather than a targeted key because the mutators are
    /// addressed by *object* id and the cache is keyed by *app* id; the bucket
    /// is small and the alternative is an extra read per write.
    pub(crate) fn invalidate_resource_sp_cache(&self) {
        self.cache.invalidate_prefix(
            CacheKind::Permissions,
            &format!("{}|resource:", self.tenant_id),
        );
    }

    /// Drops **everything** cached about this tenant's service principals: the
    /// SP objects themselves, the resource-SP permission definitions
    /// (`resolve_resource_sp` — a deleted API's roles would otherwise resolve,
    /// and a restored one stay "absent", for the TTL) and the tenant-wide
    /// grant matrices that describe what they can reach.
    ///
    /// The two live under different `CacheKind`s, so `invalidate_sp_cache`
    /// alone left `{tenant}|grants:oauth2_all` and
    /// `{tenant}|grants:assigned_to:{sp_id}` intact after a **delete** — and no
    /// command compensated, because `invalidate_app_lists` touches `Lists` and
    /// the audit cache, never the `grants:` prefix. An operator deleted an
    /// over-privileged enterprise application and the Security tab kept
    /// reporting its application permissions as live, which is the worst
    /// direction for a least-privilege view to be wrong in.
    ///
    /// Lives on the client for the same reason `invalidate_grant_cache` does:
    /// grants are written from seven command files, and spreading the pairing
    /// across them is how the halves drifted apart.
    pub(crate) fn invalidate_principal_caches(&self) {
        self.invalidate_sp_cache();
        self.invalidate_resource_sp_cache();
        self.invalidate_grant_cache();
    }

    /// Creates a service principal for `app_id` if one does not exist. Returns
    /// the SP and whether it was **newly created** — callers bust the Lists
    /// caches (the shared SP index / search corpus) only on first creation,
    /// since that is what adds a row to them. On creation, sweeps this tenant's
    /// SP cache so a `None` cached by an earlier lookup (before the SP existed)
    /// can't survive under the full or `|lean` key.
    pub async fn ensure_service_principal(&self, app_id: &str) -> Result<(ServicePrincipal, bool)> {
        if let Some(existing) = self.get_service_principal_by_app_id(app_id).await? {
            return Ok((existing, false));
        }
        let body = serde_json::json!({ "appId": app_id });
        let created: Result<ServicePrincipal> = self
            .send_json(Method::POST, "/servicePrincipals", &body)
            .await;
        match created {
            Ok(sp) => {
                self.invalidate_sp_cache();
                Ok((sp, true))
            }
            // The lookup above is cached, `None` included. A principal created
            // since (consent in the portal, another admin, or this very POST
            // on an earlier call whose reply was lost) makes Graph answer 409
            // — and with the cached `None` untouched, every later call POSTed
            // into the same 409 until the TTL. Drop the cache and read live
            // once: if the principal is there, that is the answer.
            Err(err)
                if matches!(err, GraphError::Api { status: 409, .. })
                    || err.may_have_committed() =>
            {
                self.invalidate_sp_cache();
                match self.get_service_principal_by_app_id(app_id).await {
                    Ok(Some(existing)) => Ok((existing, false)),
                    _ => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// GET `/servicePrincipals/{id}`. Returns `Ok(None)` for 404.
    pub async fn get_service_principal_by_object_id(
        &self,
        object_id: &str,
    ) -> Result<Option<ServicePrincipal>> {
        validate::require_path_segment("service principal id", object_id)?;
        let path = format!("/servicePrincipals/{object_id}");
        // Explicit `$select` (directoryObject-derived resource) so the detail
        // view's non-default fields are returned reliably.
        let select = default_service_principal_select().join(",");
        let params: [(&str, &str); 1] = [("$select", select.as_str())];
        self.get_json_optional(&path, &params).await
    }

    /// Batched [`Self::get_service_principal_by_object_id`]: one `$batch` POST
    /// per 20 ids, each sub-result mapped `404 → Ok(None)` so a principal that
    /// vanished between the index read and the backup is `Ok(None)` (skipped),
    /// not an error. Used by the DR backup for both the enterprise-app SP read
    /// (Pass 2) and the managed-identity resource-SP resolves (Pass 3). Returns
    /// one result per input id, in order; an id that is not a single path segment is its own
    /// `Err(Protocol)` row and costs no sub-request.
    pub async fn batch_get_service_principals(
        &self,
        object_ids: &[String],
    ) -> Result<Vec<Result<Option<ServicePrincipal>>>> {
        let select = default_service_principal_select().join(",");
        let (urls, refused) = checked_sub_urls(object_ids, |id| {
            validate::require_path_segment("service principal id", id)?;
            Ok(batch_sub_url(
                &format!("/servicePrincipals/{id}"),
                &[("$select", &select)],
            ))
        });
        let raw: Vec<Result<ServicePrincipal>> = self.batch_get_json(&urls).await?;
        let found = raw.into_iter().map(not_found_as_none).collect();
        Ok(rejoin_refused(refused, found))
    }

    /// GET `/servicePrincipals/{id}` selecting only the SSO-relevant fields, as
    /// raw JSON (`preferredSingleSignOnMode` /
    /// `preferredTokenSigningKeyThumbprint` aren't on the typed
    /// [`ServicePrincipal`]). Returns `Ok(None)` for 404.
    pub async fn get_service_principal_sso_fields(
        &self,
        object_id: &str,
    ) -> Result<Option<serde_json::Value>> {
        validate::require_path_segment("service principal id", object_id)?;
        let path = format!("/servicePrincipals/{object_id}");
        let params: [(&str, &str); 1] = [(
            "$select",
            "id,appId,preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint,keyCredentials,notificationEmailAddresses",
        )];
        self.get_json_optional(&path, &params).await
    }

    /// A service principal's `tags`, read live on their own (uncached). Tag
    /// writers re-read the set with this before writing the whole collection
    /// back with [`Self::set_service_principal_tags`].
    pub async fn get_service_principal_tags(&self, object_id: &str) -> Result<Vec<String>> {
        validate::require_path_segment("service principal id", object_id)?;
        #[derive(serde::Deserialize)]
        struct SpTags {
            #[serde(default)]
            tags: Option<Vec<String>>,
        }
        let path = format!("/servicePrincipals/{object_id}");
        let params: [(&str, &str); 1] = [("$select", "id,tags")];
        let sp: SpTags = self.get_json(&path, &params, false).await?;
        Ok(sp.tags.unwrap_or_default())
    }

    /// Replaces a service principal's `tags` array (full-set PATCH): the
    /// `HideApp` tag that controls My Apps portal visibility, and grant
    /// expiries. Callers serialize per SP and write the re-read set back.
    pub async fn set_service_principal_tags(&self, object_id: &str, tags: &[String]) -> Result<()> {
        validate::require_path_segment("service principal id", object_id)?;
        let path = format!("/servicePrincipals/{object_id}");
        let body = serde_json::json!({ "tags": tags });
        self.send_no_content(Method::PATCH, &path, Some(&body))
            .await?;
        self.invalidate_sp_cache();
        Ok(())
    }

    /// DELETE `/servicePrincipals/{id}`. Removes the enterprise application's
    /// service principal from the tenant. Destructive — deleting a first-party
    /// or foreign-tenant SP can break sign-in or orphan consent, so callers
    /// must guard this behind explicit confirmation.
    pub async fn delete_service_principal(&self, object_id: &str) -> Result<()> {
        validate::require_path_segment("service principal id", object_id)?;
        let path = format!("/servicePrincipals/{object_id}");
        let result = self
            .send_no_content::<()>(Method::DELETE, &path, None)
            .await;
        if delete_may_have_landed(&result) {
            self.invalidate_principal_caches();
        }
        result
    }

    /// PATCH `/servicePrincipals/{id}` with a caller-built body. Used to set
    /// `preferredSingleSignOnMode` and `preferredTokenSigningKeyThumbprint`
    /// during SSO setup. Accepts any `Serialize` body (a typed patch struct or
    /// a `serde_json::Value`).
    pub async fn patch_service_principal<B: serde::Serialize + Sync>(
        &self,
        object_id: &str,
        body: &B,
    ) -> Result<()> {
        validate::require_path_segment("service principal id", object_id)?;
        let path = format!("/servicePrincipals/{object_id}");
        self.send_no_content(Method::PATCH, &path, Some(body))
            .await?;
        self.invalidate_sp_cache();
        Ok(())
    }

    /// GET `/servicePrincipals/{id}?$select=appRoles`, returning the raw
    /// `appRoles` array. `appRoles` is a full-collection PATCH (see
    /// [`Self::set_service_principal_app_roles`]), and gallery/enterprise SPs
    /// publish a default role (`msiam_access`) with `value: null` plus a
    /// read-only `origin`, so entries are kept as raw JSON to round-trip every
    /// field losslessly for the roles a caller isn't editing. Empty when the SP
    /// exposes no roles.
    pub async fn get_service_principal_app_roles_raw(
        &self,
        object_id: &str,
    ) -> Result<Vec<serde_json::Value>> {
        validate::require_path_segment("service principal id", object_id)?;
        let path = format!("/servicePrincipals/{object_id}");
        let params: [(&str, &str); 1] = [("$select", "appRoles")];
        let v: serde_json::Value = self.get_json(&path, &params, false).await?;
        Ok(v.get("appRoles")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default())
    }

    /// PATCH `/servicePrincipals/{id}` replacing the whole `appRoles` collection
    /// (Graph treats `appRoles` as a full replacement, not a delta).
    pub async fn set_service_principal_app_roles(
        &self,
        object_id: &str,
        roles: &[serde_json::Value],
    ) -> Result<()> {
        let body = serde_json::json!({ "appRoles": roles });
        self.patch_service_principal(object_id, &body).await?;
        // These roles ARE the resource-SP definitions the permission picker
        // reads. Only on the success path.
        self.invalidate_resource_sp_cache();
        Ok(())
    }

    /// Looks up a resource SP by app id to resolve permission display names
    /// (appRoles + oauth2PermissionScopes). Result is cached under
    /// [`CacheKind::Permissions`] with the matching TTL.
    pub async fn resolve_resource_sp(
        &self,
        resource_app_id: &str,
    ) -> Result<Option<ServicePrincipal>> {
        let cache_key = self.resource_sp_cache_key(resource_app_id);
        if let Some(cached) = self
            .cache
            .get::<Option<ServicePrincipal>>(CacheKind::Permissions, &cache_key)
        {
            return Ok(cached);
        }
        let watch = self
            .cache
            .generation_for(CacheKind::Permissions, &cache_key);
        let filter = format!("appId eq '{}'", escape_odata(resource_app_id));
        let params: [(&str, &str); 3] = [
            ("$filter", filter.as_str()),
            ("$select", RESOURCE_SP_SELECT),
            ("$top", "1"),
        ];
        let page: Paged<ServicePrincipal> =
            self.get_json("/servicePrincipals", &params, false).await?;
        let sp = page.items.into_iter().next();
        self.cache.put_if_current(watch, &sp);
        Ok(sp)
    }

    /// Best-effort batch pre-resolution of resource app ids via Graph `$batch`
    /// (one POST per 20), seeding the [`CacheKind::Permissions`] cache so a
    /// following per-resource [`Self::resolve_resource_sp`] is a cache hit
    /// instead of a round trip — the admin-consent grant path's per-resource
    /// fan-out. Only not-already-cached ids are fetched, and any error is
    /// swallowed: the per-resource fallback still works, so resilience is
    /// unchanged.
    pub async fn prewarm_resource_sps(&self, resource_app_ids: &[String]) {
        self.prewarm_sps(
            resource_app_ids,
            CacheKind::Permissions,
            &format!("{}|resource:", self.tenant_id),
            RESOURCE_SP_SELECT,
            "resource-SP",
            |id| self.resource_sp_cache_key(id),
        )
        .await
    }
}
