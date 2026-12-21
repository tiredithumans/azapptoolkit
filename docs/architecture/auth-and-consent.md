# Auth, consent & role feedback

Deep-dive companion to the auth/consent gotchas in [AGENTS.md](../../AGENTS.md). Read this before
editing `azapptoolkit-auth`, `AppState` token plumbing, consent flows, or anything touching the
capability catalog / readiness checklist.

## Token lifecycle

Access tokens are refreshed lazily (~60s before expiry) behind a shared mutex; refresh tokens
persist in the OS keyring, access tokens never touch disk (in-memory, zeroized on drop). Write
scopes are consented **incrementally** on first write — a browse-only session holds no
mutate-capable token. Error codes distinguish failure modes (`not_signed_in`, `keyring`,
`keyring_unavailable`, `token_exchange`, `unexpected_responder`, `service_unavailable`, `network`,
`loopback`, `authorization`, `consent_required`, `interaction_required`, `cancelled`), and the
sign-in card and a failed recovery lever read one hint table for them
(`web-rs` `state::auth_hints`, worded so it names no control only one surface has).
`keyring_unavailable` is a credential store that could not be
registered at all (on Linux: no Secret Service provider on the session bus) — memoised for the
process, so its sign-in hint says to start one and restart, never to "unlock" it. `sign_in`
registers the store before its browser round trip (`ensure_keyring_store` on the blocking pool;
it touches no credential, so it never prompts), so a machine without one is told before the
operator signs in rather than after; there is deliberately no session-only fallback.

**The cache keys on CAE-ness.** Access tokens are cached per `(tenant, scope_key, cae)`. Every Graph
adapter is `ScopedTokenAdapter::new_cae` (tokens minted with the `cp1` client capability, revoked
promptly on a password reset, disabled user or risky sign-in), while ARM / Exchange / Key Vault /
Log Analytics stay non-CAE. With CAE-ness outside the key, whichever flow seeded a slot first decided
for both; now a mismatch costs one extra silent refresh, never a wrong token. The flows that seed a
Graph slot mint CAE to match: `sign_in` and `reauthenticate` (the `claims` parameter rides both the
`/authorize` URL and the code redemption), `refresh_session` / `restore_session`
(`access_token_for_scopes_cae`), and consent / step-up when `EntraAuthService::is_graph_scope_set`
says the requested set is a Graph one. The per-scope refresh lock stays keyed on
`(tenant, scope_key)` only.

**The `/token` POST rides the shared retry budget** (`core::http_retry::with_retries`): a 429
(honouring `Retry-After`) or a 5xx / network failure is retried; any other rejection is terminal and
classified as before. The class comes from the grant (`retry_class_for`): a `refresh_token` grant is
idempotent, an `authorization_code` is single-use, so only a 429 replays it. A timeout is terminal,
and so is a `Retry-After` above `TOKEN_RETRY_AFTER_MAX_SECS` (30 s), because the refresh holds its
per-scope lock across the backoff (intended for a short wait — same-key waiters get the retried
result instead of re-POSTing into the same throttle — but not for the minutes the shared policy
honours for Graph / ARM writes).

**A `/token` answer that is not Entra's verdict says so.** A non-success response whose body is not
an OAuth error body — a TLS-inspecting proxy's or WAF's block page, a captive portal, an unfollowed
3xx — or a 200 whose body is not JSON is `AuthError::UnexpectedResponder { status,
content_type_class }` (code `unexpected_responder`; the class is `html`/`json`/`text`/`other`/
`untyped`, never the body, which such a responder commonly fills with the intercepted request); so
is an oversized body unless it is a JSON success. A 429 or 5xx the retry policy did not clear — a
refresh grant after its retries, an authorization-code grant at once (a 5xx is never replayed on a
single-use code), or a `Retry-After` too long to wait — is
`AuthError::ServiceUnavailable { status, detail }` (code `service_unavailable`, `detail` the
redacted AAD error or the body's class). They used to be `token_exchange` (a non-JSON 200 was
`serde`), whose hint sent the operator to re-check the client and tenant ids; both are retryable, never re-auth-fatal, and stay
`token_error` on the client plane (the token POST already spent the retry budget).

**The `/token` response is distrusted at the edges.** Its client follows no redirects (a 307/308
would replay the code + verifier or the refresh token to the `Location` host; a 3xx is a terminal
`unexpected_responder`), the body is read into a wiped buffer capped at `MAX_TOKEN_RESPONSE_BYTES`
(64 KiB — "token response too large", never parsed), and `expires_in` is capped at
`MAX_TOKEN_TTL_SECS` (2 days) before any date arithmetic, which used to panic under the refresh lock
on an absurd value.

**An abandoned browser round trip is `cancelled`.** (Its hint covers both: "closed, or not finished
within 5 minutes".) The redirect wait (`REDIRECT_WAIT`, 300 s)
timing out, or Entra redirecting `access_denied` with `error_subcode=cancel` or with no AADSTS code
in its description, is `AuthError::Cancelled`. A coded `access_denied` (AADSTS65004, a declined
consent) stays `authorization`.

**Only the pending `state` ends the redirect wait.** The loopback port is reachable by any local
process and by a blind cross-origin request from any page in the browser, so a request whose `state`
is missing or foreign (a bare `error=` included) is answered 400, logged at warn (which parameters
were present, never their values) and ignored; a non-`GET` (a CORS/PNA preflight) gets a 404. The
trade-off is deliberate: a genuinely mismatched redirect now waits out `REDIRECT_WAIT` and surfaces as
`cancelled` rather than failing fast as `StateMismatch`. A matching `error=` redirect keeps its
OAuth code (gated to `[a-z_]`) and the AADSTS code from `error_description`, redacted by the same
`wire::redact_aad_error` as a `/token` error, so the sign-in card's AADSTS hint fires. Connections
are read concurrently, up to `MAX_INFLIGHT_CONNECTIONS` (16) at once and each limited to 5 s, so an
idle socket accepted first (a browser's pooled preconnect, or any local process) no longer holds
the redirect behind it for those 5 s; the wait ending drops the connections still being read.

**Launch restore.** The keyring entry is keyed `{tenant}:{oid}`, and the oid used to live only in
memory — so nothing could read the refresh token back at startup, and every launch showed the
sign-in card and a `prompt=select_account` browser bounce. `UserSettings.last_account` now persists
that pointer (object ids + UPN — identifiers, never the token), and the `restore_session` command
redeems it for the sign-in read scopes through the ordinary silent-refresh path. It is guarded on
the *configured* tenant: an account remembered under a different directory is refused rather than
used to address someone else's keyring entry. Every empty case — nothing stored, signed out, tenant
repointed, token revoked, keyring locked — returns `Ok(None)`, not an error, and lands on the normal
sign-in card. A failed attempt leaves nothing behind, because the remembered context is registered
only once the refresh proved it, with its token, in the critical section that caches it — until
then no other flow can resolve (or mint for) an account nothing has proven, and no cache-only
command's session check (`commands::session::prove_tenant_session`) passes on it. `restore_session`
captures the session-epoch fence when it starts; if the epoch moves meanwhile (the operator chose
"Sign in instead" and signed in while the refresh was in flight), it leaves the registry, the cache
and the keyring (`delete_refresh_token_if`) to the newer session. A restore that finds the tenant
already registered — a live session; only a proven flow registers one — returns that registration
as it is, with no grant: re-registering the remembered context over it would relabel another
account's session, and a fresh cached token would pass for proof (a cache hit carries no id token),
which is also why a restore never takes a cached token.
The restore failures returned as an error are a token endpoint that gave no verdict
(`commands::auth::RETRY_CAN_RESTORE`): unreachable (`network`: offline, a proxy down), answered by
something else (`unexpected_responder`: a captive portal, a TLS-inspecting proxy) or throttled /
down past the retry budget (`service_unavailable`) — the refresh token is untouched (only
`InvalidGrant` purges it), so the launch screen shows a warning Callout with a Retry of the silent
restore (`views::sign_in::attempt_restore`, shared by `Root`'s launch attempt and the button)
instead of sending the operator to a browser that can't get through either. Such a restore can run
for a minute or more, so the `RestoringSession` card offers **Sign in instead** after
`SLOW_RESTORE_AFTER` (5 s); that moves the restore fence (`attempt_restore`'s `generation`, which
the card's own Sign in also moves, and whose Retry is disabled while that sign-in is open), so a
late answer never signs a session in under the operator's browser sign-in nor repaints the offline
callout. The callout keeps the failure's code: `network` says to check the connection, while
`unexpected_responder` / `service_unavailable` show the shared hint (a proxy or an unavailable
endpoint, where checking the network would not help). The remembered UPN and display
name are only what was true at the last sign-in: when the restoring refresh returns an id token, its
`tid`/`oid` must match the remembered context (`ensure_same_identity`, checked before anything is
stored; a mismatch is refused, caches nothing, writes no rotated refresh token, deletes the foreign
one stored under the remembered keyring entry, and the command drops `last_account` so the next
launch shows sign-in rather than repeating the refusal) and its `preferred_username`/`name` replace
the stored ones, which the command writes back with `remember_account` — so a renamed UPN reaches
`login_hint` and `X-AnchorMailbox`. No id token → the stored names stand; one that does not parse
is refused (unknown identity), as the interactive flows refuse it, and stores nothing either.

**A browser that won't launch offers its link in the app.** When `open_system_browser` fails (no
default handler, a confined `xdg-open`, a policy blocking the handler), `run_auth_code_flow` hands
the authorize URL to the hook installed with `EntraAuthService::set_browser_fallback` —
`Some(url)`, then `None` when the browser leg ends however it ends (a `ManualLinkOffer` guard). The
desktop emits it as the `auth-browser-fallback` event (`commands::auth::offer_sign_in_link_in_the_webview`,
wired in `lib.rs` setup), and `BrowserFallbackNotice`, mounted once in `Root` above every screen,
shows it through `CopyBlock` — so sign-in, consent, step-up and re-auth are all covered. The URL is
single-use (PKCE + `state`) and redeemable only through this process's loopback listener; it is
shown to the operator, never logged.

**Keyring chunking (Windows footgun).** Refresh tokens are chunked across numbered keyring entries
(`{tenant}:{oid}`, `{tenant}:{oid}#1`, …) in `token_cache.rs` because Windows Credential Manager
caps a blob at 2560 UTF-16 bytes and Entra tokens exceed that — don't collapse them back to a
single `set_password`, or Windows sign-in breaks. Chunk 0 is `azapp2:{count}:{gen}:<data>` and
every later chunk `{gen}:<data>`, `gen` a fresh random base64url id per write (so never `:`); the
budget covers the header. A load whose count or any chunk's `gen` disagrees with chunk 0 is a torn
set (a crash or a second instance mid-write) and reads as no session, never a splice — the count
alone missed two tokens of equal chunk count. An `azapp2` set is read by its declared count, and
the trailing chunks a shrinking write leaves behind are ignored; sweeping them is best-effort and
never rolls back the new set. An older build reads `azapp2` as an unmarked token and fails once
(a sign-in on downgrade). The older `azapp1:{count}:` chunk 0 (bare later
chunks) and the unmarked pre-chunking form still load, so an upgrade signs no one out; new writes
are always `azapp2`. A failed write is rolled back to nothing only
once chunk 0 was overwritten; one refused at chunk 0 (a locked store) leaves the previous set whole,
since that token is still valid. The silent refresh treats the write as best-effort
(`RefreshTokenSave::BestEffort`: a `keyring` error is logged, the access token cached and returned);
the interactive flows keep failing on it, so a session the keyring could not record is reported
while the operator is present.

## Optional on-demand extra-scope tokens

Some features need admin-consent/premium scopes beyond the sign-in bundle:

| Scope | Feature |
|---|---|
| `Synchronization.Read.All` | SCIM provisioning |
| `AuditLog.Read.All` | Directory activity / change log (the Activity tab), **and** the two sign-in reports: the service-principal sign-in-activity report behind the audit's unused-app detection, **and** the beta `reports/appCredentialSignInActivities` behind the unused-credential advisory and the Credentials tab's Last-used column (that one is **Global cloud only** — a sovereign cloud reads it as unavailable and the feature stays off). Both reports' least-privileged scope is `AuditLog.Read.All`, **not** `Reports.Read.All`. |
| `Policy.Read.All` | Conditional Access visibility (the Conditional Access tab) **and** the app-management-policy reads (tenant default + per-app overrides) behind the Credentials tab's lifetime markers, the add-secret pre-warning, the audit's lifetime advisory and the Home posture line. Both ride the ONE `policy` consent feature / `policy_token`, so the Conditional Access tab's own "Grant consent & retry" (its read pre-acquires the token, so a missing consent arrives typed) also enables the policy reads (v1.0 endpoints, no P1/P2 needed for the lifetime half, unlike CA). |
| `Policy.ReadWrite.ApplicationConfiguration` + `Application.ReadWrite.All` (one token) | Claims-mapping policies — SAML attribute & claim customization in the SSO wizard / detail "SSO" tab. The policy object itself needs only the Policy scope, but the service-principal `$ref` assign/list/remove need both in the same token, so one bundle (and one consent) covers reading and saving. A failed claims read sets `SsoConfigDto.claims_read_failed`; the SSO tab then turns Save off and offers "Load claims" (consent + reload) rather than saving over claims it never loaded. The same token also reads the admin center's **custom claims policy** (beta `servicePrincipals/{id}/claimsPolicy`; see "Attributes & claims: what the admin center shows" below). |
| `Policy.Read.All` + `Policy.ReadWrite.ConditionalAccess` (one token) | The network lock on the Conditional Access tab: create, read back, turn on and delete the app's one toolkit-owned Conditional Access policy, and create an untrusted IP named location. Verify-then-write reads the policy on the same token, so one consent covers both. Feature `conditional_access_write`; capability `conditional_access_lock` (Conditional Access Administrator, Security Administrator or Global Administrator). |
| `RoleManagement.ReadWrite.Directory` + `AdministrativeUnit.ReadWrite.All` + the write pair `Application.ReadWrite.All` / `AppRoleAssignment.ReadWrite.All` (one token) | Admin-unit scoping: assign and remove an admin role at an administrative unit, and create a unit by rule. The write pair is what the same run's read grant and strip use, so one consent covers the whole apply. Feature and capability `admin_unit_roles` (Privileged Role Administrator or Global Administrator). |
| `Sites.FullControl.All` | SharePoint `Sites.Selected` — list/grant/revoke a site's per-app permissions in the Permissions tab's SharePoint site access section. The site-permission endpoints require it even for **reads**, since the verb-selected read token only holds `Directory.Read.All`. |
| `GroupMember.ReadWrite.All` + `Application.ReadWrite.All` (one token) | Group-membership add/remove for a service principal (the enterprise-app Access tab's "Group memberships" section) — the access model for group-gated APIs like Power BI / Fabric tenant settings. Learn's "Add members" table documents the pair for a `servicePrincipal` member (Graph must also write the SP); `Application.ReadWrite.All` is already in the write bundle, so this widens nothing. Deliberately the membership-only group scope, not `Group.ReadWrite.All` (the app never creates/deletes groups). Membership **reads** ride the sign-in `Directory.Read.All`; only the `$ref` writes need this. |
| ARM `management.azure.com/.default` | Managed-identity Azure RBAC |
| Log Analytics `api.loganalytics.azure.com/.default` | Observed Graph activity (granted-vs-used) — queries `MicrosoftGraphActivityLogs` from a Log Analytics workspace (its own data-plane host + audience, distinct from ARM; sovereign variants via `CloudEnvironment::log_analytics_resource`). Also needs the Log Analytics Reader Azure RBAC role on the workspace and Entra diagnostic settings exporting the table. |

These are **never** added to the sign-in scope set (that could block sign-in for un-consented
tenants). Instead they ride a `ScopedTokenAdapter` acquired lazily:
`GraphClient.sync_token`/`audit_log_token`/`policy_token`/`policy_write_token`/`conditional_access_write_token`/`sharepoint_token`/
`group_member_token` (via `with_sync_token`/`with_audit_log_token`/`with_policy_token`/
`with_policy_write_token`/`with_conditional_access_write_token`/`with_sharepoint_token`/`with_group_member_token`; reads go through
`GraphClient::scoped_get`, claims/site/membership writes through the scoped POST/PATCH/DELETE
helpers), `AppState::arm_for` for the ARM client, and `AppState::log_analytics_for` for the Azure
Monitor Logs query client.

Any call must **degrade gracefully** — a missing scope/license/consent surfaces as an "unavailable"
message, never a hard failure of the surrounding view. New optional-scope features must follow this
pattern (and add the origin to the CSP only if the *frontend* fetches it directly — see the CSP
gotcha in AGENTS.md).

## Silent grants can't *obtain* consent — only use it

A `refresh_token` grant for a not-yet-consented scope returns AADSTS65001/65004, which
`azapptoolkit_auth::service::wire::classify_token_error` maps to `AuthError::ConsentRequired` (code `consent_required`),
**distinct from `InvalidGrant`** — the refresh token is still valid, so `access_token_for_scopes`
must NOT purge it (purging here = signing the user out over a missing optional scope; that was the
bug).

To actually acquire consent, call `EntraAuthService::consent_for_scopes` — an interactive
`/authorize` round trip with `prompt=consent`, pinned to the signed-in account via `login_hint`,
that seeds the token cache so the next silent acquisition succeeds. The UI reaches it through the
`request_scope_consent(tenant_id, feature)` command (feature → scopes via
`AppState::consent_scopes_for`).

**The front-end has one shared fallback.** `Session::report_consent_required` is the consent twin of
`report_if_session_dead`: any command failing `consent_required` raises a toast offering the grant,
so a missing consent is recoverable even where no bespoke button exists — from the toast path
(`run_toast_err`) and the inline-error path (`run`, which keeps its inline text too) alike, both via
`Session::report_recovery_action`. `CommandState` carries the
scope set to offer as `consent_feature`, defaulting to `"write"` — the Graph write scopes, which are
consented lazily on first write and which, before this, had no grant path anywhere in the UI. A
component whose mutations ride an on-demand feature scope overrides it
(`use_command().with_consent_feature("exchange")`); offering the wrong set is a real bug this repo
has shipped, when the scope wizard offered the Exchange scopes for a failed org-wide Graph grant.

**`consent_required` crosses the `BearerProvider` boundary; pre-acquire anyway where it matters.**
`token_adapter::token_error` carries the classification as `TokenError { code }`, and every client's
`Token` arm passes it through (`core::reauth::passthrough_code` — the re-auth-fatal codes plus the
non-fatal `PASSTHROUGH_NON_FATAL_CODES`: `consent_required`, and `network_error` for a refresh that
couldn't reach the token endpoint, which so stays retryable). So the shared toast fallback fires for
any command whose scoped call hits a missing consent. Pre-acquire the token with a typed call anyway
when the command has side effects before the scoped call (a grant must not half-land before it
discovers the gap) or needs a specific feature's button (e.g. `AppState::ensure_arm_token`,
`ensure_policy_write_token`, `ensure_sharepoint_token`, `ensure_audit_log_token`,
`ensure_exchange_token`, `ensure_group_member_token`, `ensure_sync_token`, or
`ensure_log_analytics_token`). Each wrapper is a one-liner over `AppState::ensure_feature_token`,
which reads the scope set from the `ConsentFeature` table (`AppState::feature_scopes` — the same
table `consent_scopes_for` serves) and derives CAE-ness from it via `is_graph_scope_set`, so no
caller picks the CAE slot by hand. Examples:

- `list_managed_identity_azure_roles` (ARM)
- `commands::sso::create_saml_sso_application` / `set_claims_mapping` (policy write)
- the `commands::sharepoint` site-permission commands — the SharePoint site access section shows the button on
  `consent_required` and retries the listing after consent
- `add_sp_to_group` / `remove_sp_from_group` — the Access tab's "Group memberships" section stashes
  the attempted change and offers "Grant consent & retry", replaying it after the grant
- the `commands::exchange` commands — they build their client via `exchange_client_checked` →
  `ensure_exchange_token`, so the Exchange/Permissions tabs can offer "Grant consent & retry"
- `rotate_app_credential`, with no `ensure_*` call: its Key Vault ownership read (tags only) is the
  vault token's first use and runs before `addPassword`, and every failure but `NotFound` refuses
  with the vault's own code, so a missing consent reaches the rotation dialog's Key Vault grant
  with nothing minted (see *Client-secret rotation into Key Vault* below)
- `get_enterprise_app_provisioning` (`ensure_sync_token`) — the Provisioning tab
  (`FeatureLoadError` with a `forbidden_lead`) turns `consent_required` into "Grant consent &
  retry" for the `sync` feature and reloads; a 403 keeps a role/license message instead
- `list_directory_audits_for_app` / `get_app_sign_in_activity` (`ensure_audit_log_token`) and
  `list_conditional_access_for_app` (`ensure_feature_token(ConsentFeature::Policy)`) — the
  Activity and Conditional Access tabs (`components::feature_load_error::FeatureLoadError`) turn
  `consent_required` into "Grant consent & retry" for `audit_log` / `policy`, `interaction_required`
  into "Verify identity & retry", raise the session's lever for a dead session or rejected token,
  and keep the backend's `activity_unavailable` / `ca_unavailable` notice for a license or role
  gap. The Activity tab's sign-in summary reads on the same token and holds no lever of its own:
  it names the cause in a muted line and defers to the change log's, so the tab shows one button.
  `graph_err::premium_feature_err` keeps any classified token code
  (`core::reauth::passthrough_code`) instead of folding it into `*_unavailable`, and words a
  non-license 403 from the feature's catalog remediation (`audit_reports` /
  `conditional_access`) — a missing consent fails at `/token`, never as a Graph 403
- `run_audit` — pre-acquires the `AuditLog.Read.All` token so the Security-audit view can offer a
  "Grant consent & re-run" button that enables the **Unused** tab. The sign-in activity report
  behind it is gated on that scope + Entra ID P1/P2;
  `AuditRunResult.sign_in_report_available`/`sign_in_consent_required` drive the banner/empty state.
  A transient failure — the report throttled, failing (5xx) or unreachable, or the token endpoint
  unreachable (`network`), busy (`service_unavailable`) or answered by a proxy
  (`unexpected_responder`) — is `AuditCoverageGap::SignInActivity` instead (the report's
  pages ride `scoped_get_retried`, so the gap is what is left after the retry budget): the run is
  degraded (never cached, never an
  all-clear) and the findings say to re-run, not to grant a consent already in place.

## A step-up is not a dead session

A Conditional Access policy can demand an interactive step — MFA, registration, an external
challenge — for **one resource** (a "Require MFA for Azure management" or authentication-strength
policy). The silent grant for that audience then fails `interaction_required` / `login_required`,
or `invalid_grant` carrying one of `wire::CONDITIONAL_ACCESS_CODES` — AADSTS50074/50076/50078/50079/
50158 (MFA, expired MFA, registration, an external challenge), 53000–53002 (a compliant or joined
device, an approved client app), 53004 (proof-up) and the outright blocks 53003/530032. The blocks
are not fixable by MFA, but a purge was worse (below); as `interaction_required` they get the
step-up for that one resource, whose browser page names the policy. Only a dead token —
AADSTS70008 expired, 70000 revoked, 50173 password change, 70043 sign-in frequency — stays
`InvalidGrant`. `classify_token_error` maps all of the interrupts
to `AuthError::InteractionRequired` (code **`interaction_required`**) — after the consent check, so a
consent gap still wins — and `access_token_inner` does **not** purge on it: the refresh token is
still valid for every other audience (MSAL keeps the account on `InteractionRequiredAuthError`).
Classifying it as `InvalidGrant` used to delete the keyring token and forget the tenant, so an
ARM-only MFA policy signed the operator out of Graph browsing, and re-authenticating on the Graph
read scopes never met the ARM policy, so the purge repeated.

- `interaction_required` is a `core::reauth::PASSTHROUGH_NON_FATAL_CODES` entry: it survives every
  client's `Token` arm, never halts a fan-out, and is not retryable. It must never join
  `REAUTH_FATAL_CODES`.
- Recovery: `request_scope_step_up(tenant_id, feature)` →
  `EntraAuthService::step_up_where_required` → `step_up_for_scopes` — one `prompt=login` round trip
  (the shared core with `consent_for_scopes`, identity-checked the same way), which seeds the token
  cache so the retried command is silent. Nothing in the error names the audience, so the caller
  names the feature, and `step_up_where_required` aims it:
  - **every Graph feature steps up on the sign-in read scopes** — a policy targets the resource,
    not individual scopes, and the read set is the one always consented; stepping up on the
    `"write"` default would show an operator who never consented the write bundle a consent screen
    instead of the MFA prompt. It runs unconditionally, because a cached read token masks the need;
  - **a non-Graph feature** (ARM, Exchange, Key Vault, Log Analytics) is first acquired silently and
    opens the browser only when that still fails `interaction_required`; any other failure (a
    missing consent) comes back as-is. So a surface can name every audience its command acquires.
- **A step-up sends the claims challenge the silent grant could not meet.** Entra asks for a
  Conditional Access *authentication context* only when the request names it, so a step-up that sent
  the bare `cp1` capability never satisfied one, and the retried command was challenged again. The
  challenge comes from the resource (the base64 `claims` of a Graph `401 insufficient_claims`, already
  merged into the silent re-mint) and from Entra itself (the `claims` string in the `/token`
  rejection, a JSON string rather than base64); `EntraAuthService::unmet_challenges` keeps the two
  merged when the grant ends `interaction_required`.
  - **Keyed by `(tenant, audience)`**, not scope set (`scopes::audience`), because a Graph step-up
    runs on the read scopes whichever feature was challenged. The latest interrupt that names a
    challenge replaces the one before it.
  - **Carried by `step_up_for_scopes` and `reauthenticate`** (the Graph read scopes' other step-up),
    on `/authorize` and on the code redemption. Consent does not carry it. A non-Graph audience gets
    the challenge without `cp1`, so its token still belongs in the non-CAE slot.
  - **Spent by one browser flow**, whatever its result (`challenge_spent`). A policy can block the
    operator outright, and Entra's block page never redirects back, so all the app sees is a
    `Cancelled`: a challenge kept until it was met went along with every later step-up and
    re-authentication and blocked those too, until a sign-out. A command that still needs it is
    challenged again when it is retried, so a tab closed by mistake costs one more round trip. A
    challenge raised while the browser was open was not in that flow and stays.
  - **Dropped with its session:** on `sign_in` and `sign_out`, and wherever a session is found dead:
    a missing, purged or twice-replaced refresh token (`session_dead`, the only place the service
    constructs `RefreshTokenMissing`), or an authorization code rejected `invalid_grant`, which the UI
    reads the same way. So the first re-authentication of a dead session is a plain one, unless
    another grant still in flight is challenged after that. Each entry also names the epoch it was
    raised under and counts under no other, and none is recorded while the tenant is not registered.
  - **Untrusted:** it must parse as a JSON object, and it is at most `MAX_CLAIMS_CHALLENGE_BYTES`
    long, also once merged (when the two together are longer, Entra's answer is kept alone).
    Anything else is dropped, and the step-up then sends what it always has. It lives in memory only
    and is never logged (the interrupt's log line says only whether there was one), and it travels
    beside the `AuthError`, never in it.
- Two front-end levers call it, both one per pattern: the toast sink
  (`Session::report_interaction_required`, **Verify identity**, with the caller's
  `consent_feature` — ARM / Exchange writes declare theirs) and, for a surface that renders its own
  error, the inline `components::verify_identity_button::VerifyIdentityButton` (**Verify identity &
  retry**, which re-runs the surface). The inline one sits beside each hand-rolled "Grant consent &
  retry": the managed-identity Azure RBAC tab (`arm`; its Assign form routes through
  `report_recovery_action(.., "arm")`), the Key Vault RBAC sweep (`arm`), Observed Graph activity
  (`log_analytics` then `arm` — the query acquires both) and the mailbox-scoping banner
  (`exchange`).
- A step-up on the Graph read scopes (tenant-wide MFA, sign-in frequency) comes back from
  `refresh_session` as `interaction_required`; **Refresh token** falls back to `reauthenticate`
  for it, which is exactly that step-up.

## Force re-auth in place — never make the user sign out

A dead refresh token can't be re-minted silently: `InvalidGrant` / `RefreshTokenMissing` both map
to `UiError` code **`refresh_missing`** (`NotSignedIn` → **`not_signed_in`**). The recovery is the
`reauthenticate` command → `EntraAuthService::reauthenticate(&TenantContext)`: ONE interactive
browser round trip (`prompt=login`, `login_hint` = the current account) that validates the
returned `tid` + `oid` match the session (cache safety, mirroring `consent_for_scopes`; a
different account errors) — restoring the session **without** dropping the tenant's data caches,
which a sign-out/sign-in cycle would.

- It takes the full `TenantContext`, not a bare tenant id, because `InvalidGrant` purges
  `known_tenants` — the front-end still holds the context in `active_tenant`. That context is all
  there is only then: while the tenant is registered, the registration says who is signed in, and a
  context naming another account is refused (`authorization`) before the browser opens. Three gaps
  stay open: after a purge the caller's context is still taken on trust (only a forged context can
  use that, since the UI hands back the backend's own outcome; closing it needs a tombstone of the
  purged account, because refusing when `remembered_account()` is `None` would lock out an operator
  whose pointer write failed); a refresh token can be orphaned in the keyring, where nothing
  addresses it again (a lost `last_account`, a failed best-effort delete, a sign-out that read the
  registered account before its delete while a sign-in switched it); and the `sign_in` command's
  `remember_account` / `forget_tenant` steps are not fenced by the epoch. A store refused after its
  keyring write takes its token back out (`discard_refused_refresh`, a compare-and-delete that keeps
  a newer token), and the `sign_out` command's steps are fenced (below).
- The `InvalidGrant` purge is conditional (`token_cache::delete_refresh_token_if_current`): it
  deletes only if the keyring still holds the token that just failed, compared and deleted under
  the chunk-set lock. Refresh locks are per scope set, so a slow refresh can fail with the old token
  after `reauthenticate` stored a new one; that newer session is kept and the refresh is retried
  once with it (a second rejection then purges as usual, unless a third token replaced it meanwhile,
  which is kept for the next refresh) — but not once the epoch (below) moved, since the newer token
  is then a newer session's. The in-memory cleanup after a purge runs only while the session epoch
  is unchanged, so a `sign_in` that landed during the POST keeps its registration and slots.
- **A session epoch fences late stores.** `EntraAuthService::session_epoch` moves on `sign_in` and
  `sign_out` (never on `reauthenticate`, `restore_session` or a consent/step-up round trip). Every
  token-yielding flow captures it before its round trip, and `store_token_outcome` stores nothing
  once it has moved: the keyring write goes through `save_refresh_token_if`, whose check runs
  under the chunk-set lock the sign-out delete also takes, and the cache put runs under the
  registry lock `sign_in`/`sign_out` hold while they sweep. A late refresh therefore fails
  `NotSignedIn` instead of writing the previous account's rotated refresh token back (stranded,
  since `last_account` is gone) or serving its access token to the next account's writes.
  A flow's registration rides that same critical section: `store_token_outcome` registers the
  context (`Registration`: `sign_in` replaces, `reauthenticate` and `restore_session` claim) where
  it checked the fence and cached the token, so a sign-out or a second sign-in can never land
  between a token and its registration (`sign_in` used to register after the store, unfenced).
  And since only the account switches move the epoch, a registered tenant's account never changes
  without one: no other flow caches a token, or registers, while another account holds the tenant.
  `ScopedTokenAdapter` captures the epoch when built and refuses to mint under a newer one, so a
  write run holding an `Arc<GraphClient>` across a same-tenant account switch stops at the
  dead-session latch rather than minting the new account's tokens (`forget_tenant` drops the client
  maps, but not the `Arc`s a run already holds).
- `sign_out` deletes the keyring token (the one fallible step) and moves the epoch inside that
  delete, under the chunk-set lock and only once it succeeded (`delete_refresh_token_then`), then
  clears the token cache and `known_tenants`; so a failure never leaves a refresh token for the
  next launch to restore, and leaves the epoch — and every live client — as it was. A multi-chunk
  (Windows) delete that fails after chunk 0 leaves fragments behind a gap; the retry walks past up
  to three missing chunks (`delete_chunks`), so a retried sign-out removes them. The token it
  deletes is the registered account's, whatever context it is handed (that context addresses the
  keyring only when nothing is registered, after a purge): a mismatched one used to leave the live
  session's refresh token on disk with nothing to address it again. Its sweep runs only while its
  own epoch move is still the latest (`sweep_after_sign_out`): a sign-in that lands in between
  has already swept the tenant and registered its own session, which the sweep used to drop.
  `sign_out` returns that epoch, and the command fences its own steps on it the same way: it
  clears `last_account` only inside the settings write while the epoch is still its own
  (`AppState::forget_account_after_sign_out`, under the settings lock `remember_account` takes),
  and runs `forget_tenant` only while it is (pinned by
  `the_sign_out_command_fences_its_steps_on_its_own_bump`).
- `reauthenticate`, consent and step-up round trips do not move the epoch, so the purge's
  epoch check does not cover them: one landing between the purge's keyring delete and its
  in-memory cleanup still loses its cached tokens and registration (its keyring token survives for
  launch restore) — the same narrow window as before. Every keyring call in the
  service runs on the blocking pool (pinned by a source scan in `service/mod.rs`).
- A CAE claims challenge bypasses the cache, but the double-checked read under the refresh lock
  still returns a token minted while the caller waited (its expiry differs from the one the caller
  saw before the lock): a fan-out whose every request is challenged makes one `/token` POST.
- The interactive **`sign_in`** is the one flow that sweeps: the account picker can return a
  different operator on the same tenant, and neither token slots nor data caches key on the account.
  `EntraAuthService::sign_in` drops every token slot of the tenant before seeding the new read
  token; the `sign_in` command deletes a different previous account's keyring token
  (`forget_previous_account`, a no-op for the live account) and calls `AppState::forget_tenant`.
  `reauthenticate` and the `InvalidGrant` purge never do.
- The configured tenant id is canonicalised (`core::identity::canonical_tenant_id`: trimmed,
  lowercase) wherever it enters (`EntraAuthService::new`, `AppState` resolution, `set_auth_config`),
  because Entra issues `tid` lowercase and the tid check, cache keys and launch restore compare
  verbatim.
- Front-end wiring: `Session::spawn_refresh_token` tries silent `refresh_session` first, then
  falls back to `reauthenticate` on those two codes (and on `interaction_required`, the Graph
  read-scope step-up). It is the one entry for the top-bar **Refresh
  token** button (`shell.rs`, next to the tenant chip) and the 401 toast below, and its in-flight
  guard (`Session.token_refreshing` / `token_reauthing`) lives on the session, so neither trigger
  can race a second refresh or a second browser flow.
  `Session::report_recovery_action` is the one ordering of the recovery toasts — dead session
  (**Re-authenticate**) → rejected token (**Refresh token**) → missing consent (**Grant consent**)
  → Conditional Access step-up (**Verify identity**) —
  used by both `report_command_error_for` (the central sink behind `run_toast_err`; anything else
  is a plain error toast) and `CommandState::run` (inline-error surfaces, which keep their inline
  text as well). Surfaces with their own consent / step-up button (the Permission Tester, the
  Resource Access Sites and Key Vault sweeps, the Activity / Conditional Access / Provisioning tabs
  through `components::feature_load_error::FeatureLoadError`, the Scope-column
  `ScopeUnavailableBanner` — the last two raise it themselves, once per mount) call only the
  session levers first (`report_if_session_lost`) and show
  their inline text when it returns false; ones without (the mailbox probe, the Key Vault browser)
  take the whole `report_recovery_action` ladder; global search points its status row at the toast.
  A recovery toast dedupes by lever + feature (`Session::push_recovery_toast`: `reauth`,
  `refresh-token:{text}`, `consent:{feature}`, `step-up:{feature}`), so a burst of failures raises
  one lever. A lever whose own round trip fails (a closed tab, a timeout, a proxy) re-raises the
  SAME sticky lever with "Couldn't re-authenticate / grant consent / complete verification — {hint}"
  (`state::auth_hints::lever_failure_message`), never an auto-dismissing error — the failure it
  recovers is still there; a consent or step-up that finds the session dead raises Re-authenticate
  instead, a step-up that finds consent missing raises Grant consent, and nothing lands once the
  tenant changed. An AADSTS hint that points at the sign-in card (its Change link, for the
  wrong-tenant / wrong-client codes) is flagged `card_only` in `AADSTS_HINTS` and never reaches a
  toast; the failure's own message is shown there instead. The stack cap (`MAX_TOASTS`) drops transient
  toasts before any sticky one (`Toast::is_sticky`: an error with an action). Only `CommandState::run_toast_err` adds **Retry**
  (`report_command_error_with_retry`), for a failure the backend marks `retryable` (throttled,
  5xx, network) and no recovery lever outranks; the Retry is pinned to the tenant the call ran for,
  because toasts survive a tenant switch, and bounded by the owning component: a sticky toast
  outlives its detail pane, so a Retry whose `CommandState.busy` is disposed (or still busy) says
  why instead of re-running an op that would read disposed signals and panic. Direct `report_command_error` callers hold no op to
  re-run and keep a plain toast.
- `unauthorized` (a client 401 — a revoked token, or a CAE claims challenge the silent re-mint
  couldn't satisfy for an unclassified reason) gets the **Refresh token** action but is deliberately
  NOT re-auth-fatal: one 401 doesn't prove the session dead, so a fan-out keeps going. A re-mint
  that fails *classified* (`core::reauth::passthrough_code` knows its code — a dead session, a
  step-up, a missing consent, an unreachable token endpoint) leaves the Graph transport as
  `GraphError::Token` with that code instead, so it gets its own lever and a dead session still
  stops a fan-out (pinned by `a_failed_cae_remint_keeps_the_classified_token_error`). The
  Exchange/Key Vault/ARM 401 hints and `premium_feature_err` point at the same control, never at
  signing out. The toast shows
  that curated text (`UiError::unauthorized_guidance`, everything past the shared
  `core::reauth::UNAUTHORIZED_STATUS` line) and falls back to a generic lead only for a bare 401,
  because the hint's "if it persists" advice is all that separates a persistent 401 from a
  refresh loop.
- **Adding a new re-auth-fatal code → add it to `core::reauth::REAUTH_FATAL_CODES`, nothing
  else**; every predicate and client pass-through reads that slice.

## Capability catalog — role/scope feedback rides one source of truth

There is no single role that unlocks the app — it runs with the signed-in user's delegated rights
across **three independent auth planes** (Entra directory, Azure RBAC, Exchange Online RBAC), each
with its own PIM ([docs/operator-rbac/OPERATOR-ROLES.md](../operator-rbac/OPERATOR-ROLES.md)).

`azapptoolkit-core::capabilities` is the single source of truth mapping each privileged feature →
its `plane`, required role(s) (`directory_roles_any`, **any one** satisfies — encodes built-in
alternatives), delegated `scopes`, and a `remediation` string. When adding a privileged feature,
add a catalog entry instead of hardcoding a role string.

Three surfaces read it so the guidance never drifts:

1. **Reactive 403 hints** — `ArmError`/`KeyVaultError::ui_hint()` (appended in the dto `From<…>`
   impls, like Exchange) and command-level `forbidden` overrides (`permissions.rs`
   `grant_failure_message`, `managed_identity.rs`, `sharepoint.rs` `sharepoint_err`,
   `enterprise_application.rs` `group_membership_err` / `provisioning_err` → `provisioning_read`,
   `sso::set_claims_mapping`'s `claims_policy_err` → `sso_claims_mapping`) pull `remediation`. There is deliberately no blanket `GraphError::ui_hint` — a Graph 403 is too
   ambiguous to name a role.
2. **Proactive `RequiresRole` label** (`web-rs/components/requires_role.rs`, on the privileged
   tabs/actions).
3. **Live readiness checklist** (`commands::readiness::check_readiness` → `ActiveView::Readiness`,
   shell nav above Refresh Token). The checklist reports **two halves per capability** (role +
   scope — "Two halves, both required"):
   - role half via `GraphClient::me_active_directory_roles`
     (`/me/transitiveMemberOf/...directoryRole`, **active-only by design** so a
     PIM-eligible-but-inactive role reads as missing — the nudge to activate). A Missing row says
     "activate if eligible, otherwise request an assignment" and links the cloud-correct PIM
     "My roles" page (`ReadinessReport.pim_activation_url` from
     `CloudEnvironment::pim_my_roles_url`). Telling eligible from unassigned would need
     `RoleEligibilitySchedule.Read.Directory`, deliberately not requested;
   - scope half via a **silent token probe** per audience (`AppState::ensure_feature_token` over
     `ConsentFeature` — the same scope-set + CAE derivation the `ensure_*` wrappers use, so a probe
     can never seed a token in a different CAE slot from the adapter that reuses it; `Ok`=Have,
     `consent_required`=Missing, else Unknown).
   - a Missing scope is named through `Capability::display_scopes(cloud)`: the catalog writes a
     resource audience as a `{keyvault}` / `{arm}` / `{log_analytics}` / `{exchange}` placeholder
     (never a literal host, pinned by `no_catalog_scope_hardcodes_a_cloud_host`), expanded to the
     configured cloud's origin — the same audience the probe asks for (pinned by
     `displayed_resource_scopes_are_the_probed_ones` in `readiness.rs`).

   Every `ConsentFeature` has a catalog row and every catalog `scope_feature` is a
   `ConsentFeature` (pinned by `every_consent_feature_has_a_catalog_row` /
   `every_catalog_scope_feature_is_a_consent_feature` in `state.rs`), so each on-demand scope the
   app can request shows up on the checklist.

   `check_readiness` is **never cached** (freshness after a PIM activation is the point); the Azure
   and Exchange *role* halves are deliberately `Unknown` (not per-user enumerable — verify in PIM /
   use the scoping action).

   A roles read that fails comes back as `ReadinessReport.directory_roles_error` (the client's own
   `UiError`): the banner shows its message — never a guessed cause; the read rides the sign-in
   scopes, so "missing consent" cannot be it — and the view hands it to `report_recovery_action`
   (Graph feature `"write"`) once per check, so a dead session raises the Re-authenticate lever.
   An `interaction_required` one is the exception: the banner shows `VERIFY_IDENTITY_MESSAGE` and
   its own `VerifyIdentityButton` (which re-runs the check), and the sink adds no second lever.
   The Azure-RBAC sweep runs under `AZURE_PLANE_BUDGET` (15 s, `azure_plane_within`): a blocked
   ARM egress used to hold the whole page for the ARM retry budget. The sweep records each
   subscription's assignments as they land, so past the budget what it confirmed still reads
   Have and the other Azure rows read `Unknown` with a "didn't finish — re-check" detail, never
   Missing.

## Reply and logout URLs — validated on every write path

A reply URL decides where auth codes are delivered, and a front-channel logout URL is loaded by
Entra in a hidden iframe at sign-out, so both are validated locally before any PATCH, on every
path (the Authentication tab, the SAML URL editor and create wizard, the OIDC flows, the DR
restore). Reply URLs go through `core::redirect::validate_redirect_uri(s)`; a **logout URL goes
through `validate_logout_url`** — the same rules plus https (or loopback http) only, never a custom
scheme — trimmed first, so the value written is the value checked. A reply-URL check alone does not
cover it. Interactive paths reject with `invalid_redirect_uri` (the SAML paths prefix
`Logout URL:` so the operator finds the field); the restore drops the value with a warning.
Pinned per function by `repo_invariants/trust.rs` (`every_command_that_writes_a_redirect_uri_…` and
`every_command_that_writes_a_logout_url_validates_it_first`).

## Signed-AuthnRequest visibility — read-only, never-flag-on-unknown

`requestSignatureVerification` on the paired **application** (`isSignedRequestRequired` +
`allowedWeakAlgorithms`) is the tenant-side gate for whether Entra verifies signed SAML
authentication requests. `get_application_sso_fields` selects it (no new scope — it rides the
already-consented default token on a round trip that already happens), and
`extract_request_signature_verification` projects it onto `SsoConfigDto` as
`signed_requests_required` + `allowed_weak_signature_algorithms`.

**Two invariants.** (1) A missing or malformed block is **unknown** and renders *nothing* — the
tab must never imply unsigned requests are acceptable just because Graph omitted a field
(the never-flag-on-unknown contract, shared with the credential-lifetime advisory). A
`"none"`/empty `allowedWeakAlgorithms` normalises to `None`: present means a real allowance.
(2) **There is deliberately no write path.** The v1.0 `application-update` property list (checked
2026-10-03) does not list the property as updatable, so the SSO tab shows the state and points to
the Entra admin center instead of PATCHing an undocumented field on an auth-trust control; a
toggle may only be added with evidence the PATCH lands. The tab also does not score it —
adding a rule would need a per-app SSO read inside the audit fan-out and is CHANGELOG-gated as a
ranking change.

## Tenant consent posture — decidable-only, no new scope

The portal's three consent modes ("allow user consent for Microsoft-verified apps" /
"for any app" / "block") are not a single readable v1.0 property, so F274 ships only what is
decidable on the existing `Policy.Read.All` token: `get_tenant_consent_posture`
(`commands/consent.rs`) runs the `authorizationPolicy` + `adminConsentRequestPolicy` pair
through `tokio::join!` and normalises it via `consent_posture_from` (table-tested).
`defaultUserRolePermissions.permissionGrantPoliciesAssigned` IS the assignment list —
`Some(vec![])` confirms users cannot self-consent, a non-empty list means they can under those
policies (names shown verbatim: whether each still allows what its name implies is not knowable
from this read). `allowUserConsentForRiskyApps: null` is **unknown** (the docs say default-false,
real payloads emit `null`), and a 404 on the ACW policy really does read "not enabled" — enabling
the workflow requires the policy object to exist.

**Deliberately not read.** `permissionGrantPolicies` is a *catalog*, not the assignment; Learn
also warns against treating the assignment principals as an exhaustive list, and reading the
bodies needs `Policy.Read.PermissionGrant`, which the policy token does not carry — while the
assignment list above already names what the default user role holds. Pending
`appConsentRequests` are a deferred second step needing a dedicated consent-requests scope.
Both deferrals are recorded in the `TenantConsentPostureDto` doc comment.

**Rendering contract.** The pair is all-or-nothing — a partial policy picture is deliberately no
picture (`available: false`) — and the command never `Err`s and never degrades a run. Both
surfaces (the grants view's `AuditDashboard` `header_note` Callout and the Home posture card's
independent Suspense island) render *nothing* on unknown, the same never-flag-on-unknown contract
as signed-request visibility above. The reads are mount-time and uncached: one tiny pair per
view mount, not fan-out scale, and freshness is the feature (portal edits show up on reopen).

## Client-secret rotation into Key Vault — fail closed

`rotate_app_credential` (`commands/keyvault.rs`, body `rotate_app_credential_core`) mints a client
secret with `addPassword` and stores it as a new version of a vault secret the operator names. The
result DTO carries no value, so the backend is the value's only holder: `store_minted` moves it into
the Drop-zeroizing `SecretSetRequest` and drops that as soon as the write returns.

- **Ownership gate, before the mint, tags only.** Every version this app writes carries the
  `azapptoolkit-object-id` / `-app-id` / `-key-id` tags. The gate reads them with
  `KeyVaultClient::list_secret_versions` (`GET /secrets/{name}/versions`: metadata, never a value,
  so it needs the secrets *list* permission, `readMetadata`, not *get*) and judges the newest
  `created` version that claims an owner (carries the object-id or app-id tag). A version written
  outside the app (a portal "New version", a script) carries no tags and claims nothing, so it
  can't hide the claim an older version still makes. Claimed versions it can't order (the same
  second, no `created`) are all weighed. A claim naming another app refuses with
  `secret_owned_by_other_app`; a secret no version of which claims an owner stays rotatable
  (absence proves nothing).
- **Only `NotFound` goes on without a check.** Any other failure refuses before minting and keeps
  the vault error's code and retryability (`ownership_unknown`): a 403 carries the
  `keyvault_secrets` catalog hint, which names `readMetadata`; `consent_required` reaches the
  dialog's Key Vault grant; a dead session raises re-auth; a throttle or 5xx stays retryable. The
  gate used to log and carry on, so a Set-only operator, or any vault hiccup, could overwrite
  another app's secret. Being the vault token's first use, it is also the pre-acquisition above.
- **A failed store is read back before it is rolled back.** Only
  `KeyVaultError::sent_nothing` (a token that couldn't be minted, a refused name; the transport
  mints its bearer once, before its first attempt) proves a write absent. Any other failure may
  follow a committed write: a replayed `PUT` that failed after an earlier attempt landed, or a 2xx
  whose body didn't arrive or parse. So `store_minted` searches the versions for the new key id:
  found, the rotation completes with a warning; absent, `removePassword` takes the secret back;
  the read-back fails, the secret is kept and the error names its key id, because revoking a
  secret the vault may already serve is an outage. **Known residual:** a final timeout or reset
  can leave the last `PUT` still in flight at the vault. A read-back that runs before it commits
  finds no such version, so the secret is rolled back, and the vault goes on to serve the revoked
  value once the write lands. Nothing the client sees tells these apart; the next rotation, or a
  manual write of a live secret, repairs it.
- **The rollback's own result is checked** (`roll_back`). A failed `removePassword` leaves a live
  secret nobody holds; the error keeps the first failure's code, names the leftover's display name
  and key id, and is not retryable (a blind re-run mints another). Whenever a minted secret stays on
  the app, the credential tier is busted on that landed write before the error returns
  (`Unstored::left_on_app`).
- **No plaintext the transport doesn't force.** The gate reads no value, and `set_secret` returns
  the new version's metadata (`SecretItem`), so the parser skips the vault's echo of the value
  instead of copying it into a `String`. The request body and reply buffers stay the accepted
  limit `SecretSetRequest` documents.

The wiremock tests in `commands/keyvault.rs` (`handler_tests`) pin each branch: a 403, a 401, a
5xx, a dead session and a bad name on the gate mint nothing; a refused store rolls back; a landed one
completes; an unknown one keeps the secret; a failed rollback names it and busts the tier. The
claimed-version rule has unit tests of its own (`an_untagged_newer_version_cannot_hide_an_older_claim`,
`the_newest_claimed_version_decides_and_unordered_ones_fail_closed`).

## SAML signing-certificate rollover — staged, resumable, revertible

A SAML signing certificate is the trust the *application* validates assertions against, so replacing
it is a two-sided change. Entra can hold several certificates on the service principal at once and
nominates one via `preferredTokenSigningKeyThumbprint`; downtime comes entirely from promoting a key
the application has never seen. Commands live in `commands/sso/mod.rs`.

**Phase is derived, never stored.** `build_rollover` projects `RolloverPhase` from live SP state
(`keyCredentials` + `preferredTokenSigningKeyThumbprint` + `now`) on every read. Nothing about an
in-flight rollover is persisted, so one abandoned half way — app closed, tenant switched, handed to a
colleague — resumes exactly where it was, and two operators can't hold different ideas about it.
`get_sso_config` carries the SSO tab's initial `SigningCertRolloverDto` and the app-owner
`SsoSummary`, both projected from its single service-principal read; the panel calls
`get_signing_cert_rollover` only to re-read after its own actions.
Phases: `Steady` · `Staged` (a valid newer cert is not yet preferred) · `PendingRetire` (the newest
is live, the previous one still present as the rollback) · `Unconfigured`.

**Three Graph behaviours are load-bearing:**

1. **One certificate is two `keyCredentials` entries** — a `Sign` and a `Verify` half sharing one
   `customKeyIdentifier`. Dedupe by thumbprint or every certificate lists twice and a
   one-certificate app reads as mid-rollover. `remove_service_principal_key_credential` drops *both*
   halves for the same reason — removing one strands the other.
2. **`customKeyIdentifier` is uppercase** while `preferredTokenSigningKeyThumbprint` can differ in
   case. Every comparison is `eq_ignore_ascii_case`; a case-sensitive match shows no active
   certificate and reads as a broken app.
3. **Entra auto-promotes.** Once the active certificate expires with a valid inactive one present,
   Entra signs with the inactive one whether or not anyone activated it. So a staged certificate
   turns the active cert's expiry into an *activation deadline* (`auto_promote_deadline`), and an
   expired-but-still-nominated certificate means the promotion already happened.

**Expired-ness is decided once, by timestamp.** `CertStatus::Expired` comes from `end <= now`, and
`days_to_expiry` is **floored** (`div_euclid`), not truncated — a certificate expired 12 hours ago is
`-1`, never a `0` indistinguishable from "expires today". The board's `sso_cert_status` additionally
reads Expired off `CertStatus` rather than re-deriving it from the day count, so the board and the
SSO tab can't disagree about the same certificate during the first 24 hours after expiry.

**Guards.** `activate` and `revert` share one PATCH (`set_preferred_signing_key`) that re-resolves
live state and refuses a thumbprint that is missing or expired; activating the already-active
certificate is a no-op, not an error. `retire` refuses the active certificate (breaks sign-in — or,
when it's expired-but-still-nominated, would leave the nomination dangling; the message says which)
and the staged one (that's a pending rollover, not a leftover) — and because the superseded
certificate *is* the rollback, retiring is what ends the ability to revert, so it stays an explicit
action. An **expired, non-nominated** certificate passes both guards and gets a per-row **Remove**
button in the rollover table (the portal's "Delete certificate" on inactive certs); the superseded
one deliberately does not — its removal stays on the explicit "Retire previous certificate" action.

**Deliberately not a guard:** activation is not gated on `probe_federation_metadata` having run. The
probe reads the public metadata endpoint (a backend `reqwest` call — `connect-src` governs the
webview only) and can fail for reasons unrelated to the rollover; blocking on it would strand an
operator mid-window. It is an unchecked precondition in the UI instead, and a failed probe renders as
"couldn't check", never as "not published" — a false negative there talks an operator out of a safe
activation. The probe compares base64 DER bodies rather than thumbprints: the bodies are what the metadata
document actually publishes, so the comparison needs no digest at all.

**Bulk.** Staging is additive, reversible, and changes nothing for users, so it is the only phase safe
to fan out (via `run_bulk_seq`, like the other bulk remediations). Activation stays per-app and gated.

### Thumbprints — one algorithm, one converter

A certificate thumbprint in Entra is the **SHA-1** digest of the certificate DER. That is not a
choice we make; it is what Entra derives, and it is the value the portal's Thumbprint column shows,
the value a JWT client assertion carries as `x5t`, and the only value an operator can look up. Any
other digest displayed as "the thumbprint" sends them hunting for a string that exists nowhere.

It reaches us written **three ways**, and mixing them up has broken this codebase twice:

| Where | Encoding | Example |
|---|---|---|
| `keyCredentials[].customKeyIdentifier` | `Edm.Binary` → base64 of the 20 SHA-1 bytes | `2iD8ppbE+D6Kmu1ZvjM2jtQh88E=` |
| `preferredTokenSigningKeyThumbprint` | String → hex of the same 20 bytes | `DA20FCA696C4F83E8A9AED59BE33368ED421F3C1` |
| a hand-uploaded `customKeyIdentifier` | already hex, case not guaranteed | `da20fca6…` |

`azapptoolkit-core::thumbprint::canonical` is the **single** converter: it normalises all three to
uppercase hex, and every display and every comparison in both trees goes through it — the backend
(`commands::sso::canonical_thumbprint`) and the WASM frontend (`util::thumbprint_hex`) are thin
delegates. The nomination is canonicalised too — `active_thumbprint` (the expiry board's Thumbprint
column) and `signing_cert_thumbprint` go through `preferred_thumbprint`, which upper-cases a hex
value and keeps an unparseable nomination raw rather than re-decoding it as base64 into a thumbprint
that exists nowhere. Two failures are pinned by its tests:

- **Comparing base64 to hex raw** matched nothing, so no certificate ever read as active: every app
  showed "Staged", every expiry "Unknown", the work-queue filter matched nothing, and bulk staging
  silently skipped every app. Nothing errored.
- **Blindly base64-decoding an already-hex identifier.** A 40-character hex string is *also* valid
  base64 (length divisible by 4, every character in the alphabet), so the decode succeeds, yields 30
  meaningless bytes, and renders 60 plausible-looking hex characters. `canonical` checks for the hex
  form first and passes it through.

**Generation follows the same rule.** `cert.rs::generate_self_signed` digests SHA-1 over the DER it
just produced — via `aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY`, the same aws-lc-rs backend rcgen
signs with, so no crate enters the graph and no `sha2` dependency is declared. SHA-1 is used **only**
as this identifier, never as a security primitive. A SHA-256 thumbprint is returned alongside it for
operators who verify or pin on the stronger digest, and wherever both are shown they are **labelled
by algorithm**; the reveal modal previously showed only the SHA-256 value under the bare label
"Thumbprint", which never matched the Credentials tab row for the same certificate.

### The generated `.pfx` — same certificate, second encoding

The reveal hands back the private key as PKCS#8 PEM **and** as a password-protected PKCS#12
bundle. Both are the *same key*: `build_pfx` takes the PKCS#8 DER `rcgen` already holds
(`KeyPair::serialized_der()`), never a second key pair, so the one public half now sitting on the
app registration authenticates whichever the operator installs. rcgen's `KeyPair` is held in
`Zeroizing` (rcgen's `zeroize` feature), so its PKCS#8 copy is wiped on every path; the copy
p12-keystore takes into its `KeyStore` is not reachable and is not wiped.

Why both. PEM is what Linux and macOS hosts, the Python/Node MSAL libraries, the Azure SDK's
`certificate_path` and a Key Vault import consume. Windows consumes neither of those: an operator
running `Connect-MgGraph -CertificateThumbprint` needs the certificate **with its private key** in
`Cert:\CurrentUser\My`, and the only supported route in is `Import-PfxCertificate`. Before the
bundle existed, that meant pasting a one-time private key into an `openssl pkcs12 -export`
invocation — which also made the system clipboard the private key's only export channel.

**The bundle's `localKeyId` is the certificate's SHA-1 digest**, so the same-string rule above
holds inward too. This is not cosmetic: Windows' PKCS#12 reader binds the key bag to the
certificate bag through that attribute. A mismatch imports *successfully*, with
`HasPrivateKey = False` — a silent failure the operator meets much later, as a client assertion
that will not sign. `the_pfx_local_key_id_is_the_certificate_thumbprint` pins it.

The profile is **PBES2 / AES-256-CBC with an HMAC-SHA256 MAC**, set explicitly rather than
inherited from the writer's defaults. One consequence worth knowing: **Windows Server 2016 and
older cannot read an AES-256 `.pfx`** (Server 2019 / Windows 10 and newer can). The reveal says
so, and points at the PEM for those hosts.

The password is generated by the app — 24 bytes of `OsRng` as unpadded base64url, ~192 bits — not
typed by the operator. The alphabet (`A-Za-z0-9-_`) is load-bearing: the string is pasted into a
PowerShell `ConvertTo-SecureString` and an `openssl -passin pass:` argument, and a PKCS#12
password is encoded as a BMPString, so it stays free of shell metacharacters and stays ASCII.
It is shown once beside the bundle and never persisted. `GeneratedCert` redacts the bundle and its
password from `Debug`, as it does the PEM key, and zeroizes all three on drop, which wipes only what
it still holds: all of it on a path that reveals nothing (Entra refusing the upload after
generation), and on success the PKCS#12 DER, which the command borrows to base64-encode. The PEM,
the password and the encoded bundle move out into the one-time reveal, and the copies that crossing
IPC makes (Tauri's serialized reply, the webview's strings and DOM) are beyond any wipe. So the
reveal DTO has no zeroizing `Drop`: it would wipe one short-lived copy among several that cannot
be, and would put `zeroize` into the frontend's lockfile.

Generation runs on the blocking pool (`tauri::async_runtime::spawn_blocking`). RSA-2048 key
generation is a prime search with a long tail and the bundle adds two PBKDF2 derivations, CPU-bound
work that would otherwise hold a tokio worker for the whole run (pinned by a source scan in
`commands/applications/credentials.rs`).

The file itself goes through `private_file::write_owner_only` like every other artifact this app
writes — `0600`, temp-sibling then atomic rename. The crate pin behind all this
(`p12-keystore` 0.2.x, and why not 0.3) is in
[release-updater-demo.md](release-updater-demo.md#crypto-dependencies-no-rsa-deliberate-randsha2-pins).

### The tenant-wide expiry board

`list_sso_certificate_expirations` (Security → **SSO certificates**) is what makes rotation
schedulable instead of reactive. The audit's credential rules read an *application's*
`keyCredentials`, so a signing certificate — which lives on the service principal — was invisible
in-app entirely.

- **One filtered scan, not a fan-out.** `preferredSingleSignOnMode` supports `$filter eq` on the
  default query surface (no `ConsistencyLevel`, no `$count`), and only SAML apps have a signing
  certificate, so `list_saml_sso_service_principals` returns exactly the rows that matter in one
  paged GET. The `SP_INDEX_MAX` cap applies to that filtered subset, which no real tenant reaches.
- **Coverage caveat (documented Graph behaviour).** Microsoft's docs note `preferredSingleSignOnMode`
  "might be null for older SAML apps" — the filtered scan cannot see those, so an app with signing
  certificates can be missing from the board entirely. The board carries a hint saying so; don't
  present it as tenant-wide proof, and don't "fix" this by scanning every SP (that's the fan-out the
  filter exists to avoid).
- **Same projection as the SSO tab.** Rows are built by `build_rollover`, so the board and the
  per-app panel can never disagree about whether a replacement is staged.
- **Not a risk-score input.** An expiring certificate is an *availability* risk; `risk_score` ranks
  exposure. Points here would move apps up a ranking operators read as "most over-permissioned"
  because they are due for maintenance. It reuses `CredentialStatus` and `EXPIRY_WARNING_DAYS` so
  "Expiring Soon" means the same thing on both expiry boards, and an unreadable expiry is `Unknown`,
  never `Active`.
- **Cache busting is wider than it looks.** The board caches on `CacheKind::Lists`, and
  `invalidate_sso_cert_board` fires on `Ok` from every certificate mutation **plus**
  `set_notification_emails` (it flips the "nobody is warned" column) and `set_sso_mode` (it decides
  whether the app is on the board at all). Missing either of those last two leaves the board
  contradicting the SSO tab for up to the TTL.

### Bulk staging

`bulk_stage_sso_certificates` is the only rollover phase offered across a selection. Staging is
additive and inactive, so a bulk run changes nothing for users; activation flips
`preferredTokenSigningKeyThumbprint` and is a coordinated switch, which is why it stays per-app.

- Runs through `run_bulk_seq` like the other bulk remediations — sequential (the per-app core takes
  `State`, so it is not `Send`), claiming `bulk_cancel` before any suspension point, degrading to a
  per-app `BulkError`, and halting on a re-auth-fatal code rather than failing every remaining app
  identically.
- **Idempotent by design.** `stage_if_not_already` re-resolves live state and skips an app that
  already has a valid replacement staged. The board's work-queue filter lists an app until its
  rollover is *finished*, not until it is started, so without this an operator who stages on Monday
  and returns on Wednesday mints a second spare on every app they already prepared.
- The outcome distinguishes `thumbprint: Some(..)` (staged) from `skipped: true` (already prepared);
  the summary reports them separately, because folding skips into "staged" claims work that did not
  happen.
- Takes **service-principal** ids. `Session.tenant_ui.selected_sso_cert_ids` is deliberately a third
  selection set alongside `selected_app_ids`/`selected_audit_ids`, which hold app-registration object
  ids — feeding SP ids to an app-registration bulk command would target the wrong objects entirely.

## Attributes & claims: what the admin center shows

An app's SAML claims can live in three places, and Entra applies the first that exists:

| Source | Where | Notes |
|---|---|---|
| Claims mapping policy | `servicePrincipals/{id}/claimsMappingPolicies` (v1.0) | The legacy model, and what the SSO tab's editor writes. Authoritative: while one is assigned the admin center can't edit the app's claims, and it overrides the admin center's policy. |
| Custom claims policy | `servicePrincipals/{id}/claimsPolicy` (**beta only, global cloud only**) | What the admin center's "Attributes & Claims" page writes: `customClaim` entries plus a `samlNameIdClaim` (the Name ID, with `nameIdFormat`). A 404 or an empty `value` collection means none; both documented response shapes (the bare object and a `value` collection) are accepted, and any other shape is an error, never an empty policy. Not asked for outside the global cloud (`sso::config::portal_claims_readable`): the view then sets `portal_policy_unreadable` and says admin-center claims can't be shown, and editing stays available. |
| Defaults | `dto::sso::DEFAULT_SAML_CLAIMS` | Name ID `user.userprincipalname` (`emailAddress` format) plus `emailaddress`, `givenname`, `name`, `surname`. |

`get_sso_config` reads both policies in its first wave and `commands::sso::claims_view` projects
them into `SsoConfigDto.claims_view`: the Required claim (Name ID) and every Additional claim,
written as the admin center writes values (`user.mail`, `"constant"`,
`Join(user.givenname, ".", user.surname)`), with the basic claim set merged in when a policy turns it
on and the application's `groupMembershipClaims` listed as the `groups` claim. Before this, only the
mapping policy was read, so claims configured in the admin center never showed. The view is `None`
when either read fails (a half-read view could name the wrong claims), and that also sets
`claims_read_failed`, keeping Save off.

The editor still writes a claims mapping policy (the custom claims policy has no v1.0 write). When
the claims in effect are not already a mapping policy's, the tab warns that saving creates one that
replaces the admin center's claims and stops the admin center editing them.
