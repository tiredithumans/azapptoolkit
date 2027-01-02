---
paths:
  - "crates/azapptoolkit-exchange/**"
  - "crates/azapptoolkit-core/src/audit/**"
  - "crates/azapptoolkit-core/src/scoping.rs"
  - "apps/desktop/src-tauri/src/commands/exchange/**"
  - "apps/desktop/src-tauri/src/commands/{audit,permissions}/**"
  - "apps/desktop/src-tauri/src/commands/{sharepoint,remediation,bulk,permission_tester,graph_roles}.rs"
  - "apps/desktop/web-rs/src/views/audit_view/**"
  - "apps/desktop/web-rs/src/views/{security_view,bulk_actions_view}.rs"
  - "apps/desktop/web-rs/src/views/resource_access/**"
  - "apps/desktop/web-rs/src/components/{scope_wizard,scope_badge,bulk_action_bar,exchange_scoping_section,sharepoint_sites_section,app_site_access_panel,aap_migration_report,managed_scope_group_panel,orgwide_scope_callout,legacy_exchange_grants_callout,exchange_rbac_roles}.rs"
---

# Scoping & audit — what to know before the first edit

Detail in `docs/architecture/`: `exchange-scoping.md`, `sharepoint-selected.md`, `audit-findings-and-remediation.md` (the "audit deep-dive"), `resource-access-and-permission-tester.md`.

- **Mailbox AND SharePoint permissions live on TWO resources each — carry the resource, never the bare value.** Only Graph's are confinable, so a shortcut keyed by value silently widens access. Use `audit::ResourcePermission` and the positive gates (`is_scopable_exchange_resource_permission`, `is_scopable_sharepoint_resource_permission`, `scope_kind_for`).
- **Scope-aware risk:** `score_application` reads `AppPermissions.mail_scopes`; an empty map means org-wide, so an unresolved probe never under-reports. A **legacy AAP** verdict is its own finding with a migrate Fix, never the healthy `SCOPED_VIA_RBAC`.
- **No built-in scoping (Rule 24) is visibility, never a scope.** `audit::is_unscopable_privileged` is the one classifier; the finding is score-free and no copy calls a safeguard "scoped". An unreadable Conditional Access read is `Unknown`, never "no lock"; of the usage verdicts only `NotSeen` is evidence about the grant, and usage never degrades a run.
- **Network lock:** created report-only, changed only through `toolkit_lock_for` after a live re-read; named locations it creates are untrusted.
- **Teams meeting policy (C3)** generates a script and runs nothing. Every value is a single-quoted literal with all five PowerShell quote characters doubled (`'`, U+2018–U+201B); never `-Global`, never the `Global` policy.
- **Expiring grants (Rule 25) are tags on the holding SP, never a scheduler**, and untrusted input (`audit::grant_expiry`): two tags for one grant read as the earliest, and a grant expires at the end of its UTC day. Every revoke path calls `prune_unheld_expiries`, a scoping's strip `end_expiries`, a downgrade `carry_expiry`. The Fix acts only on the confirmed pairs, re-read live; a role held on a resource that didn't resolve is never called gone.
- **Admin-unit scoping (C1, Rule 26) assigns a role at the unit, never tenant-wide.** `scoping::admin_unit::DIRECTORY_WRITE_MAPPINGS` is the one table. The tenant-wide write is stripped only when the unit wasn't just created, holds members of the right kind and its rule isn't paused.
- **`Sites.Selected` reach is knowable only from the site side:** one tenant index, projected only by `AppSiteAccessDto::from_sweep`. An empty list means "no grants" only when `is_complete()` (not cancelled, no failed site, not stopped at the 5000-site cap).
- **Sub-site Selected scopes (`ScopeKind::SharePointItem`) are a SECOND mechanism with no sweep.** The body is **`grantedToV2`**, not the site endpoint's `grantedToIdentities`. Resolve the URL first and check it with `selected_scope_accepts`; a mismatch is skipped, never granted one level up. Declare the appRole (`declare_graph_role`) before assigning it, or the Permissions tab shows nothing. Empty means "this resource has no grants", never "this app has none", and `Unreadable` is never `NotGranted`. 403s use their own capability, `sharepoint_selected_items`.
- **The per-app item list is `azapptoolkit:spItem:v1|…` tags on the app registration:** untrusted (strict id shapes, they go into Graph paths), written full-collection under the per-app `single_flight`. Before a delete, check that the entry is this app's and that `object_id` is `app_id`'s registration. There is no role change in place: remove, then add.
- **SharePoint input is checked at the graph client:** `site_lookup_path` rebuilds the pasted URL from parsed segments, and every spliced id passes `validate::require_path_segment`. Grant commands admit only `read` / `write`, and check that `object_id` / `sp_object_id` carry the grant's `app_id` (`principal_mismatch`).
- **AAP migration is guarded, not mechanical:** `RestrictAccess` only (a `DenyAccess` list inverts), one batch per **app**, and policies are deleted only once every grant they confined is re-scoped **and** both mailbox resources resolved. Unverifiable → fail closed.
- **Scoped grants reuse the shared cores, which grant scoped access *before* stripping org-wide.** Each reports what is STILL org-wide (`still_held_orgwide`, `residual_orgwide_reach`); a warned result stays on screen and keeps its Fix. Scope and group names come from `scope_name_for` / `group_name_for` via `load_tenant_defaults`. Membership changes don't invalidate caches.
- **A scoped bare SP holds no Entra grant**, so its Permissions tab reads its Exchange role assignments itself and shows `ExchangeScopingSection` on a held mail value OR an assignment; gating on grants alone hides correctly scoped access.
- **Repointing a management scope is explicit and fail-closed.** `ensure_management_scope` only creates; `set_management_scope_filter` is the one filter mutator, and Exchange applies it to **every** assignment on that scope. Rewrite only a proven pure `MemberOfGroup` OR-chain.
- **Grant access wizard (`ScopeWizard`):** `mechanism` is `Some(kind)` only when every cart item is an Application permission of the **same** `ScopeKind`. A new mechanism also touches copy, cart state and row gates the compiler can't see: follow the list in the audit deep-dive.
- **One-click Fix:** only for a safe, existing mutation, and the handler **re-resolves live state**.
- **SP-only principals are scored but are NOT bulk targets** (no checkbox, not in select-all). `AuditItem.principal_kind` routes them to the SP-only cores, **never** `remediate_scope_*` (it reads the application first → 404).
- **Structured signals:** facets, cards and groups key off `AuditItem` fields, never issue text. A cancelled, truncated or degraded run is never cached nor shown as an all-clear.
- **Security tab:** filtering has exactly two homes (the Findings accordion, All-apps `audit_severity`); `BulkActionBar` is the only bulk caller; **no bulk admin consent** on audit surfaces. The `scoped_mailbox` matcher asymmetry is load-bearing (`frontend-workspace.md`).
- **Scoring rule:** in `azapptoolkit-core::audit`, with a table-driven test citing the legacy PowerShell `file:line`. A rule that shifts ranking needs a CHANGELOG note, because operators watch the scores.
