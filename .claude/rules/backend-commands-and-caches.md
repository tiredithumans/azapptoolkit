---
paths:
  - "apps/desktop/src-tauri/**"
  - "crates/azapptoolkit-graph/**"
  - "crates/azapptoolkit-dto/**"
  - "crates/azapptoolkit-core/src/cache.rs"
  - "crates/azapptoolkit-core/src/http_*.rs"
  - "crates/azapptoolkit-core/src/{defaults,settings}.rs"
---

# Backend, commands & caches — what to know before the first edit

Detail: `docs/architecture/caching-and-search.md` ("§" names a section there). Most rules are pinned by `apps/desktop/src-tauri/tests/repo_invariants/`; a failing test names its rule.

- **Tauri commands:** `#[tauri::command] async fn` → `State<'_, AppState>` → `Result<T, UiError>`, listed in `generate_handler![]`, with a typed stub in `web-rs/src/bindings/` that calls `bindings::ipc::invoke_result` (args `#[serde(rename_all = "camelCase")]`, shared shapes in `bindings/common.rs`). Event names come only from `azapptoolkit_dto::events`; `*_not_found` codes only from `UiError::not_found`. § The IPC boundary.
- **Tenant-scoped caches — cross-tenant leakage is the #1 footgun.** Keys are `{tenant_id}|{kind}`. A command that can answer from cache proves the session first (`session::prove_tenant_session`); a `graph_for` call is not a proof, and every index accessor or Graph-client read-through (`resolve_resource_sp`, …) counts as a cache read. A pinned entry is keyed by an `IndexKey<T>` (made only by the builders in `INDEX_KEY_BUILDERS`): read it through its `*_hit` / `*_cached` accessor or `get_index`. **Never pass `key.as_str()` to `cache.get`**: it compiles, always misses and rescans the tenant. Never pin a per-object key. The full `/applications` scan lives only in `scan_app_list`, the SP index scan only behind `sp_index_cached`'s gate. A new per-tenant map on `AppState` goes into `forget_tenant`, which `sign_out` and `sign_in` call and `reauthenticate` never does.
- **Invalidate only on `Ok`, with the narrowest helper that fits:**

  | Write | Helper |
  |---|---|
  | Clean create / delete / rename of an app, object in hand | `record_created_apps` / `record_deleted_apps` / `record_renamed_app` |
  | App or SP set changed any other way (restore, partial failure, lost bulk DELETE), or an SP field in `SP_INDEX_SELECT` (`accountEnabled`) | `invalidate_app_lists` |
  | SP `tags` | `record_sp_tags`, under the per-SP `grant_expiry::sp_tags_gate_key` gate |
  | Credentials only | `invalidate_app_credentials` |
  | Grant, revoke, scope, owner, authentication settings, remediation | `invalidate_app_detail_state` (details + audit run) |
  | In-place app PATCH (SSO URLs, redirect URIs, claims, exposed roles/scopes), or an SP field outside the index | `invalidate_app_details` |
  | Exposed app roles, in addition | `invalidate_app_role_resources` |
  | Azure role assignment, in addition | `invalidate_kv_sweep` |

  A grant-expiry tag write also drops the audit run; a HideApp toggle doesn't. Two cases invalidate although an error is returned: a DELETE that may have landed (`client::delete_may_have_landed`) or a POST that may have committed, and a core that failed after its first write (it returns landed-write flags + `Option<UiError>`; bust on the flags, then return the error). Patches must be idempotent. § Invalidation.
- **A scan that raced a write must not be stored.** Take the watch before the function's first await and store through the guarded form; a watch taken after the fetch looks right and guards nothing. Pinned index: `watch_index(&key)` → `put_index_if_current`. Long scan (audit, sweeps, cert board, per-app detail, mailbox verdicts): `generation_for(kind, key)` → `put_if_current` / `put_typed_if_current`, never pinned. `put_static_index` is unguarded, for the gallery only. § The other half.
- **`CacheKind::ServicePrincipal` invalidates itself in the graph client**, on every write that affects an SP (app delete and restore included); `invalidate_app_lists` does not touch it. Graph client functions store only through a watch. A command whose webview `app_id` reaches an SP read calls `guid::require_app_id` first. Data a caller fetched earlier stays in the caller, never written to the shared cache.
- **Long-running writes stop on Cancel AND on a dead session.** `claim()` the `CancelToken` once, before the first await (a later claim discards a cancel issued meanwhile); latch `dispatch::SessionDead`, break on both, flag the result incomplete. A **read** fan-out returns the dead-session error, never a partial result; a **mutating** one returns what landed, with the fatal code on its failures. One flag per run kind, each with exactly one `cancel_*` command. § Cancellation.
- **Fan-outs** use Graph `$batch` + `FanOutMeter::attach` (`|| meter.limit()`), degrading to per-object reads when a whole batch fails; never a hand-rolled tracker or per-item loop. `$expand` with an advanced query fails *silently*: 200 with the property missing.
- **Every paged read sends `$top`** (`client::MAX_PAGE_SIZE`; `/applications` uses `DEFAULT_APP_PAGE_SIZE`): paging is serial and Graph's default is 100. A paging helper takes the consistency flag page 1 used. Tenant-wide scans go through `scan_directory_capped`; never slice an `$expand` read.
- **`appRoles` / `oauth2PermissionScopes` are full-replace arrays:** re-read live, mutate, write the whole array (never a cached payload). Deleting an enabled entry takes two PATCHes: disable, then remove. Exposed app roles edit the **paired application** when one exists (else the SP), as **raw JSON**, so the `value: null` SAML default survives.
- **camelCase vs snake_case:** Graph models (`Application`, `ServicePrincipal`) are camel, DTOs and bindings snake. `Application` and `AuditItem` cross IPC **as-is**, so renaming a field changes the wire format.
- **One definition per policy** — never write a second one in a client: errors `core::http_error_enum!` (Exchange is hand-written, conformance-tested), retries `core::http_retry::with_retries` with a `retry_class_for`, error text `core::http_error::sanitize_error_body`, bodies `core::http_body::BodyCap` (never `.bytes()` / `.text()` / `.json()`), a `CONNECT_TIMEOUT` on every client, and an id check (`validate::require_path_segment`, `require_guid`, …) in the function that splices it into a path. § HTTP clients.
- **Auth classification survives the `BearerProvider` boundary** as `core::token::TokenError { code, message }`, mapped only by `token_adapter::token_error`. Flattening it to a string or to `token_error` means no client call ever reports a dead session. The codes that stop a run live only in `core::reauth::REAUTH_FATAL_CODES`.
- **`settings.json` is written only through `UserSettings::mutate`**, awaited off the worker with `state::mutate_settings_off_worker` (both its locks block). It refuses to overwrite a file it can't read. `apply_tenant_defaults` keeps the rotation-owned `default_vault` / `app_vaults`. § Settings writes.
- **Build-time config:** `build.rs` bakes `.env` into `AZAPPTOOLKIT_BUILD_*` (env vars override): public-client identifiers only, never a credential.
- **CSP governs the webview only.** `connect-src` stays `'self'`: the frontend has no HTTP client, and backend egress needs no CSP change.
- **Permission definitions resolve live** through `resolve_resource_sp()`. `azapptoolkit-permissions/data/catalog.json` is only a directory of resource names. What can't be resolved shows its raw GUID with the declared kind; there is no stale fallback, by design.
- **Audit signals are structured:** key off `AuditItem` fields, never issue text. A `cancelled` / `truncated` / `degraded` run is **never cached** nor shown as an all-clear; a backup records what it missed in `TenantBackup::skipped`.
- **Bulk remediations** loop the single-app cores through `run_bulk_seq`; only the `Send` writes (delete, consent grant, expired-secret sweep) fan out, through `run_bulk_capped`. SP-only rows (`AuditItem.principal_kind`) call the SP-only cores, **never** `remediate_scope_*` (it reads the application first → 404).
