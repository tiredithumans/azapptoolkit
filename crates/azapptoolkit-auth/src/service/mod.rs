//! Entra ID sign-in via OAuth2 authorization code + PKCE.
//!
//! High-level flow:
//!   1. Bind a loopback listener on an ephemeral port.
//!   2. Build the authorize URL (read-only scopes from
//!      `azapptoolkit_core::constants::GRAPH_READ_SCOPES` plus `offline_access`),
//!      open it in the system browser — or, if that fails, hand the URL to the
//!      app's browser fallback. Write scopes are consented incrementally the
//!      first time a mutating Graph call needs them.
//!   3. Accept requests until a redirect carrying the pending `state` arrives
//!      (others are answered 400 and ignored), pull `code`, reply with a result
//!      page, shut down.
//!   4. Exchange the code at `/token` with our own reqwest call so we can read
//!      `id_token` from the response.
//!   5. Resolve tenant id + account oid from the ID token claims.
//!
//! Access tokens are kept in memory only. Callers invoke
//! [`EntraAuthService::access_token_for_scopes`] on every Graph request; it
//! refreshes lazily 60s ahead of expiry under the shared refresh locks and
//! caches per scope set so the read and write tokens coexist.
//!
//! Module layout: `wire` (AAD response shapes, error classification and
//! redaction, claims decoding), `loopback` (redirect listener + browser
//! launch), `scopes` (the per-feature scope catalog). This file keeps the
//! service struct, the token lifecycle, and the interactive/silent flows.

mod loopback;
mod scopes;
mod wire;

use crate::pkce::{CsrfToken, PkceCodeChallenge};
use jiff::{SignedDuration, Timestamp};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use azapptoolkit_core::cloud::CloudEnvironment;
use azapptoolkit_core::http_retry::{
    Attempt, RetryClass, RetryReason, parse_retry_after_seconds, with_retries,
};
use azapptoolkit_core::identity::{SignInOutcome, TenantContext, canonical_tenant_id};

use crate::error::{AuthError, Result};
use crate::token_cache::{
    AccessToken, PurgeOutcome, TokenCache, delete_refresh_token, delete_refresh_token_if,
    delete_refresh_token_if_current, delete_refresh_token_then, ensure_keyring_store,
    load_refresh_token, save_refresh_token_if, scope_key,
};
use loopback::{listen_for_code, open_system_browser};
use scopes::audience;
use wire::{
    ClaimsChallenge, IdClaims, TokenErrorBody, TokenResponse, build_cae_claims,
    classify_token_error, interactive_claims, is_request_loop, parse_id_token, parse_scopes,
    redacted_aad_error, rejection_claims,
};

const REFRESH_LEEWAY_SECS: i64 = 60;

/// The longest lifetime an access token is trusted for, whatever `expires_in`
/// says. Entra issues at most ~28 hours (a CAE token); a larger value is a
/// broken or hostile responder, and taken as-is it could overflow the expiry
/// arithmetic under the refresh lock.
/// Capped, the token just refreshes early.
const MAX_TOKEN_TTL_SECS: i64 = 2 * 24 * 60 * 60;

/// The largest `/token` response body read. A real one (access, refresh and id
/// tokens) is a few KiB; past this the read stops with an error rather than
/// buffering whatever the responder streams, and the body buffer is pre-sized
/// to it so growth never reallocates and strands an un-wiped copy.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// How long an interactive flow waits for the browser's redirect before it
/// treats the sign-in as abandoned ([`AuthError::Cancelled`]). Bounds a
/// sleeping machine or a closed tab, which otherwise hold the loopback socket
/// and block the caller forever.
const REDIRECT_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Per-`(tenant, scope_key)` refresh locks, created lazily. See
/// `EntraAuthService::refresh_locks`.
type RefreshLocks = Mutex<HashMap<(String, String), Arc<AsyncMutex<()>>>>;

/// The claims challenges no silent grant could satisfy, per `(tenant,
/// audience)`, each with the session epoch it was raised under. See
/// `EntraAuthService::unmet_challenges`.
type UnmetChallenges = Mutex<HashMap<(String, String), (u64, ClaimsChallenge)>>;

/// A failed `/token` call: the classified error, plus the claims Entra asked
/// the next interactive request to carry. They travel beside the error, not in
/// it, because an [`AuthError`] is logged and crosses to the UI.
struct TokenFailure {
    error: AuthError,
    claims: Option<ClaimsChallenge>,
}

impl From<AuthError> for TokenFailure {
    fn from(error: AuthError) -> Self {
        Self {
            error,
            claims: None,
        }
    }
}

impl From<TokenFailure> for AuthError {
    fn from(failure: TokenFailure) -> Self {
        failure.error
    }
}

/// The error alone: `with_retries` logs this.
impl std::fmt::Display for TokenFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

/// Launches the `/authorize` URL for an interactive flow. See
/// `EntraAuthService::open_browser`.
type BrowserOpener = Box<dyn Fn(&str) -> Result<()> + Send + Sync>;

/// Offers the `/authorize` URL in the app when the browser can't be launched.
/// See `EntraAuthService::browser_fallback`.
type BrowserFallback = Arc<dyn Fn(Option<&str>) + Send + Sync>;

/// Withdraws a manually offered sign-in link when the browser leg of the flow
/// ends — however it ends: a redirect, an error, the timeout, or the future
/// being dropped (the operator's Cancel).
struct ManualLinkOffer(BrowserFallback);

impl Drop for ManualLinkOffer {
    fn drop(&mut self) {
        (self.0)(None)
    }
}

/// Whether a flow fails when the keyring refuses its rotated refresh token.
#[derive(Debug, Clone, Copy)]
enum RefreshTokenSave {
    /// The interactive flows: the operator is present, and a session the
    /// keyring could not record is one the next launch cannot restore — say so
    /// now (`keyring` / `keyring_unavailable`), not on the next launch.
    Required,
    /// The silent refresh: a `Keyring` error is logged and the fresh access
    /// token is cached and returned anyway.
    BestEffort,
}

/// What a flow's store does with the tenant's registration. It happens in the
/// critical section that caches the token, under the fence, so a sign-out or
/// an account switch can never land between the token and its registration
/// (see `EntraAuthService::store_token_outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registration {
    /// The silent refresh, consent and step-up: the account came from the
    /// registration, which is left as it is.
    Keep,
    /// `reauthenticate` and `restore_session`: registers the context the flow
    /// proved, never over another account's. Neither moves the epoch, so while
    /// the tenant is registered neither may change whose session it fences.
    /// With nothing registered (after a dead-session purge) there is no account
    /// to compare: `reauthenticate` then takes its caller's context on trust.
    Claim,
    /// `sign_in`: the session it just started (it moved the epoch and swept
    /// the tenant) replaces whatever is registered.
    Replace,
}

/// A launch restore's silent acquisition (`EntraAuthService::restore_session`):
/// the remembered account whose stored refresh token is redeemed (registered
/// only once the refresh proves it), and the fence the restore captured.
#[derive(Clone, Copy)]
struct Restoring<'a> {
    remembered: &'a TenantContext,
    fence: u64,
}

pub struct EntraAuthService {
    client_id: String,
    /// Single-tenant authority. The OAuth authorize/token URLs are
    /// constructed as `{auth_root}/{tenant_id}/...`.
    tenant_id: String,
    /// Authority host, derived from [`Self::cloud`] (commercial =
    /// `https://login.microsoftonline.com`). A field (not a const) so tests can
    /// point the token/authorize endpoints at a mock server.
    auth_root: String,
    /// Selected Microsoft cloud — drives the Graph/Exchange scope audiences
    /// (and, via `auth_root`, the login host). Chosen by the caller
    /// ([`Self::new_in_cloud`]): `AZAPPTOOLKIT_CLOUD`, else the desktop
    /// build's bake, else commercial.
    cloud: CloudEnvironment,
    cache: Arc<TokenCache>,
    /// Per-`(tenant, scope_key)` refresh locks, created lazily. The token cache
    /// also keys on CAE-ness; the lock deliberately does not — a CAE and a
    /// non-CAE refresh of the same scope set serialising is harmless and rare.
    /// A refresh holds its lock across the token round trip (up to the 30s HTTP
    /// timeout) and across `post_token`'s retry backoff — intended, so the
    /// same-key waiters get the retried result instead of each re-POSTing into
    /// the same throttle. A single global lock would let a slow Graph refresh
    /// stall an unrelated Key Vault or cross-tenant refresh. Same-key
    /// concurrency still collapses to one network call via the double-checked
    /// cache read taken under the lock.
    refresh_locks: RefreshLocks,
    known_tenants: Mutex<HashMap<String, TenantContext>>,
    /// The session epoch: bumped by `sign_in` and `sign_out` (never by
    /// `reauthenticate`, `restore_session` or a consent/step-up round trip).
    /// Every token-yielding flow captures it before its round trip and
    /// `store_token_outcome` stores nothing — keyring or cache — once it has
    /// moved, so a refresh that completes after the operator signed out or
    /// switched account cannot write the old account's rotated refresh token
    /// back or serve its access token to the new account's writes. A
    /// `ScopedTokenAdapter` built under one epoch refuses to mint under the
    /// next, which stops a write run that straddled a same-tenant account
    /// switch. `Arc` so the blocking keyring write can check it.
    session_epoch: Arc<AtomicU64>,
    /// What the last interrupted silent grant for each audience could not
    /// satisfy: the claims challenge a resource raised, and any Entra answered
    /// with. A refresh token cannot meet a Conditional Access authentication
    /// context the operator has not completed, and a step-up that does not
    /// name it never asks for it, so "Verify identity" used to loop. The next
    /// step-up for the audience sends it ([`Self::unmet_challenge`]), once: a
    /// policy may block the operator outright, and a challenge kept until it
    /// was met would then block every later step-up and re-authentication.
    ///
    /// Keyed by audience, not scope set: a Graph step-up runs on the read
    /// scopes whichever feature was challenged. An entry counts only under the
    /// epoch it was raised in, so none outlives its session.
    unmet_challenges: UnmetChallenges,
    http: reqwest::Client,
    /// Opens the `/authorize` URL of an interactive flow. Always
    /// [`open_system_browser`] in the app; a field (not a direct call) so tests
    /// can stand in for the browser and drive `sign_in`, `consent_for_scopes`
    /// and `reauthenticate` end to end — the loopback `redirect_uri`, `state`
    /// and `nonce` all travel in the URL it is handed.
    open_browser: BrowserOpener,
    /// Told `Some(authorize_url)` when the system browser can't be launched,
    /// and `None` when that flow ends however it ends (success, error, Cancel,
    /// timeout), so a UI can offer the link only while it is live. Unset (the
    /// default), a launch failure is only logged. Installed by the app via
    /// [`Self::set_browser_fallback`].
    browser_fallback: Mutex<Option<BrowserFallback>>,
    /// Wakes every interactive flow waiting on its browser redirect
    /// ([`Self::cancel_interactive`]). A flow that is not waiting misses the
    /// wake by design — there is nothing to cancel.
    interactive_cancel: tokio::sync::Notify,
    /// Registers the OS credential store before `sign_in` opens the browser.
    /// Always `token_cache::ensure_keyring_store` in the app; a field (not a
    /// direct call) for the same reason as [`Self::open_browser`] — the test
    /// binary shares one memoised mock store, so a test stands in for a
    /// machine that has none.
    ensure_store: fn() -> Result<()>,
}

impl EntraAuthService {
    /// `tenant_id` is stored in its canonical (lowercase) spelling, the form
    /// the id token's `tid` claim takes, so `sign_in`'s tid check and every
    /// tenant-keyed map agree however the operator typed the GUID.
    ///
    /// The cloud comes from the `AZAPPTOOLKIT_CLOUD` env var alone; the desktop
    /// app resolves its build-time bake too and calls [`Self::new_in_cloud`].
    pub fn new(client_id: impl Into<String>, tenant_id: impl AsRef<str>) -> Arc<Self> {
        Self::new_in_cloud(client_id, tenant_id, CloudEnvironment::from_env())
    }

    /// [`Self::new`] targeting an explicit `cloud` — the caller owns the
    /// resolution order (runtime env var → build-time bake → commercial).
    pub fn new_in_cloud(
        client_id: impl Into<String>,
        tenant_id: impl AsRef<str>,
        cloud: CloudEnvironment,
    ) -> Arc<Self> {
        Arc::new(Self {
            client_id: client_id.into(),
            tenant_id: canonical_tenant_id(tenant_id.as_ref()),
            auth_root: cloud.login_authority_root().to_string(),
            cloud,
            cache: TokenCache::new(),
            refresh_locks: Mutex::new(HashMap::new()),
            known_tenants: Mutex::new(HashMap::new()),
            session_epoch: Arc::new(AtomicU64::new(1)),
            unmet_challenges: Mutex::new(HashMap::new()),
            http: token_http_client(),
            open_browser: Box::new(open_system_browser),
            browser_fallback: Mutex::new(None),
            interactive_cancel: tokio::sync::Notify::new(),
            ensure_store: ensure_keyring_store,
        })
    }

    /// Installs the hook an interactive flow calls when the system browser
    /// can't be launched: `Some(authorize_url)` so the app can show the link,
    /// then `None` once that flow's browser leg is over. The URL is single-use
    /// (PKCE + `state`) and redeemable only through this process's loopback
    /// listener; the hook must never log it. Replaces any earlier hook.
    /// Abandons every interactive flow currently waiting on its browser
    /// redirect: each returns [`AuthError::Cancelled`] and releases its
    /// loopback socket. Without it the only exit was `REDIRECT_WAIT`, so a
    /// closed tab (or the wrong browser profile) left the sign-in button
    /// disabled for five minutes. Nothing is stored and no epoch moves — the
    /// flow simply never redeems a code.
    pub fn cancel_interactive(&self) {
        self.interactive_cancel.notify_waiters();
    }

    pub fn set_browser_fallback(&self, f: impl Fn(Option<&str>) + Send + Sync + 'static) {
        *self.browser_fallback.lock() = Some(Arc::new(f));
    }

    /// The Microsoft cloud this service targets — chosen by the caller:
    /// `AZAPPTOOLKIT_CLOUD`, else the build-time bake.
    /// Lets `AppState` derive the matching Graph/Exchange/Key Vault/ARM base URLs
    /// from the same source as the scope audiences.
    pub fn cloud(&self) -> CloudEnvironment {
        self.cloud
    }

    // The scope catalog (default_graph_*_scopes, default_exchange_scopes,
    // resource_default_scopes) lives in the `scopes` sibling module.

    // Each parameter maps to a distinct OAuth `/authorize` query param; a
    // params struct would only add indirection for a single private call site.
    #[allow(clippy::too_many_arguments)]
    fn authorize_url(
        &self,
        authority: &str,
        redirect: &str,
        state: &str,
        nonce: &str,
        challenge: &PkceCodeChallenge,
        scope: &str,
        prompt: &str,
        login_hint: Option<&str>,
        claims: Option<&str>,
    ) -> Result<url::Url> {
        let mut url = url::Url::parse(&format!("{authority}/oauth2/v2.0/authorize"))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("client_id", &self.client_id)
                .append_pair("response_type", "code")
                .append_pair("redirect_uri", redirect)
                .append_pair("response_mode", "query")
                .append_pair("scope", scope)
                .append_pair("state", state)
                // OIDC nonce binds the returned id_token to this request: it's
                // echoed in the token's `nonce` claim and verified after
                // exchange (Microsoft marks it required when an id_token is
                // requested).
                .append_pair("nonce", nonce)
                .append_pair("code_challenge", challenge.as_str())
                .append_pair("code_challenge_method", "S256")
                .append_pair("prompt", prompt);
            // Best-effort pre-fill of the consent screen with the signed-in
            // account (absent when the ID token carried no `preferred_username`).
            // A UX hint, not the identity guarantee — a consent screen can
            // still switch tenant/account — but the post-exchange tid/oid check
            // in `consent_for_scopes` rejects a token for a different one.
            if let Some(hint) = login_hint {
                pairs.append_pair("login_hint", hint);
            }
            // CAE: advertise the `cp1` client capability for a Graph scope set,
            // so the code redeemed below mints a CAE token. A step-up adds the
            // claims challenge it has to meet.
            if let Some(claims) = claims {
                pairs.append_pair("claims", claims);
            }
        }
        Ok(url)
    }

    /// POSTs one `/token` request under the shared retry budget
    /// (`core::http_retry`): a 429 (honouring `Retry-After`) or a 5xx / network
    /// failure is retried when [`retry_class_for`] allows it for this grant; any
    /// other rejection is terminal and classified exactly as before. A timeout
    /// is terminal too — a 30s-silent endpoint retried would hold the caller's
    /// per-scope refresh lock for minutes — and so is a `Retry-After` above
    /// [`TOKEN_RETRY_AFTER_MAX_SECS`], for the same reason. `params` carry the
    /// refresh token / code verifier, so only the grant type ever reaches the
    /// log label.
    async fn post_token(
        &self,
        authority: &str,
        params: &[(&str, &str)],
    ) -> std::result::Result<TokenResponse, TokenFailure> {
        let url = format!("{authority}/oauth2/v2.0/token");
        let label = format!("aad token {}", grant_type(params).unwrap_or("unknown"));
        with_retries(&label, retry_class_for(params), |_| {
            self.token_attempt(&url, params)
        })
        .await
    }

    /// One `/token` attempt, classified for [`with_retries`].
    async fn token_attempt(
        &self,
        url: &str,
        params: &[(&str, &str)],
    ) -> Attempt<TokenResponse, TokenFailure> {
        let mut resp = match self.http.post(url).form(params).send().await {
            Ok(resp) => resp,
            Err(e) if e.is_timeout() => return Attempt::Done(Err(AuthError::Http(e).into())),
            Err(e) => {
                return Attempt::Retry {
                    reason: RetryReason::Transient,
                    status: None,
                    retry_after_secs: None,
                    err: AuthError::Http(e).into(),
                };
            }
        };
        let status = resp.status();
        let retry_after_secs = parse_retry_after_seconds(
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );
        // Captured before the body consumes `resp`: on the non-Entra branches
        // below it is the one genuinely diagnostic, non-content signal — an
        // `text/html` here says "a proxy answered", which is the question an
        // operator is asking.
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        // The success body carries the access, refresh and id tokens, so it is
        // read into one owned, wiped buffer rather than `resp.bytes()`, whose
        // `Bytes` would be freed un-wiped. Pre-sized from `Content-Length`
        // (else to the cap), and never grown past `MAX_TOKEN_RESPONSE_BYTES`,
        // so no realloc strands a copy and no responder can stream unbounded.
        let capacity = resp
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .map_or(MAX_TOKEN_RESPONSE_BYTES, |n| {
                n.min(MAX_TOKEN_RESPONSE_BYTES)
            });
        let mut body = Zeroizing::new(Vec::with_capacity(capacity));
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_TOKEN_RESPONSE_BYTES {
                        tracing::warn!(
                            target: "auth",
                            %status,
                            limit = MAX_TOKEN_RESPONSE_BYTES,
                            content_type = content_type.as_deref().unwrap_or("<none>"),
                            "AAD token endpoint response exceeded the size limit"
                        );
                        // Only a JSON success is a (broken) Entra answer; a
                        // big error status or page is a proxy's block page
                        // or an outage, and says so.
                        let entra_shaped = status.is_success()
                            && content_type_class(content_type.as_deref()) == "json";
                        let err = if entra_shaped {
                            AuthError::TokenExchange("token response too large".into())
                        } else {
                            not_entras_answer(status, content_type.as_deref())
                        };
                        return Attempt::Done(Err(err.into()));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => return Attempt::Done(Err(AuthError::Http(e).into())),
            }
        }
        if status.is_success() {
            return Attempt::Done(match serde_json::from_slice::<TokenResponse>(&body) {
                Ok(token) => Ok(token),
                // JSON of the wrong shape is a broken Entra answer (`serde`);
                // a body that is not JSON at all is a portal or proxy that
                // answered 200 in Entra's place.
                Err(e) if !e.is_data() => {
                    tracing::warn!(
                        target: "auth",
                        %status,
                        bytes = body.len(),
                        content_type = content_type.as_deref().unwrap_or("<none>"),
                        "AAD token endpoint returned success with a non-JSON body"
                    );
                    Err(not_entras_answer(status, content_type.as_deref()).into())
                }
                Err(e) => Err(AuthError::Serde(e).into()),
            });
        }
        let err = if let Ok(err_body) = serde_json::from_slice::<TokenErrorBody>(&body) {
            // Log the OAuth error code, the AADSTS numeric code, and the
            // correlation id for operators, but never the raw
            // error_description: it routinely embeds tenant/user GUIDs and
            // client IPs that should not flow into the UI or audit log.
            tracing::warn!(
                target: "auth",
                aad_error = %err_body.error,
                aad_description = redacted_aad_error(&err_body),
                correlation_id = err_body.correlation_id.as_deref().unwrap_or(""),
                "AAD token endpoint rejected request"
            );
            match classify_token_error(&err_body) {
                // Entra answered, but with a throttle or an outage rather than
                // a verdict on the request: nothing to fix in the config, and
                // the refresh token is untouched.
                AuthError::TokenExchange(detail)
                    if is_throttle_or_outage(status) || is_request_loop(&err_body) =>
                {
                    AuthError::ServiceUnavailable {
                        status: status.as_u16(),
                        detail,
                    }
                }
                classified => classified,
            }
        } else {
            // Body wasn't a TokenErrorBody. Tracing is wired to a daily rolling
            // FILE appender at info, so this lands on disk — and every other AAD
            // error path here is redacted (`redacted_aad_error` drops
            // `error_description` because it embeds tenant/user GUIDs and
            // client IPs). This branch fires precisely when the responder is
            // NOT Entra: a TLS-intercepting proxy, WAF or captive portal, which
            // commonly echo the offending request back in the block page. So
            // only non-content metadata is logged.
            tracing::warn!(
                target: "auth",
                %status,
                bytes = body.len(),
                content_type = content_type.as_deref().unwrap_or("<none>"),
                "AAD token endpoint returned non-success without TokenErrorBody"
            );
            not_entras_answer(status, content_type.as_deref())
        };
        // Only an interrupt sends the operator to `/authorize`, which is where
        // the claims Entra names go.
        let claims = match &err {
            AuthError::InteractionRequired(_) => rejection_claims(&body),
            _ => None,
        };
        let err = TokenFailure { error: err, claims };
        if retry_after_secs.is_some_and(|s| s > TOKEN_RETRY_AFTER_MAX_SECS) {
            // Waiting it out would hold the caller's per-scope refresh lock
            // (and, on the interactive paths, the operator) for minutes; fail
            // now with the throttle error.
            return Attempt::Done(Err(err));
        }
        match status.as_u16() {
            429 => Attempt::Retry {
                reason: RetryReason::Throttled,
                status: Some(429),
                retry_after_secs,
                err,
            },
            code if code >= 500 => Attempt::Retry {
                reason: RetryReason::Transient,
                status: Some(code),
                retry_after_secs,
                err,
            },
            _ => Attempt::Done(Err(err)),
        }
    }
}

/// The longest `Retry-After` a `/token` retry waits out. A throttle or 5xx
/// asking for longer is terminal: the shared policy honours up to
/// `core::http_retry::RETRY_AFTER_MAX_SECS` (minutes) for Graph / ARM writes,
/// but a token call runs under the per-(tenant, scope) refresh lock, so every
/// same-key caller would queue behind the wait.
const TOKEN_RETRY_AFTER_MAX_SECS: u64 = 30;

/// A 429 or a 5xx: the path to Entra is throttled or down, whoever answered.
fn is_throttle_or_outage(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// The error for a `/token` answer that is not Entra's verdict — no OAuth
/// error body, a success that is not JSON, or an oversized page:
/// [`AuthError::ServiceUnavailable`] for a throttle or an outage (a gateway's
/// 502/503/504, a bare 429 — whoever wrote the page), else
/// [`AuthError::UnexpectedResponder`] (a proxy's block page, a portal, an
/// unfollowed 3xx). Metadata only: the status and the content-type class.
fn not_entras_answer(status: reqwest::StatusCode, content_type: Option<&str>) -> AuthError {
    let content_type_class = content_type_class(content_type);
    if is_throttle_or_outage(status) {
        AuthError::ServiceUnavailable {
            status: status.as_u16(),
            detail: format!("{content_type_class} body"),
        }
    } else {
        AuthError::UnexpectedResponder {
            status: status.as_u16(),
            content_type_class,
        }
    }
}

/// The coarse class of a `/token` response's `Content-Type` — the one detail of
/// a non-Entra answer worth reporting ("an HTML page answered" says "a proxy"),
/// and safe to: it is metadata, never content.
fn content_type_class(content_type: Option<&str>) -> &'static str {
    let Some(content_type) = content_type else {
        return "untyped";
    };
    let media = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media == "text/html" || media == "application/xhtml+xml" {
        "html"
    } else if media == "application/json" || media.ends_with("+json") {
        "json"
    } else if media.starts_with("text/") {
        "text"
    } else if media.is_empty() {
        "untyped"
    } else {
        "other"
    }
}

/// The `/token` HTTP client. Redirects are never followed: a 307/308 would
/// replay the POST body — the authorization code + PKCE verifier, or the
/// refresh token — to whatever host the `Location` names. A 3xx instead lands
/// in `token_attempt`'s non-success branch as a terminal
/// [`AuthError::UnexpectedResponder`].
///
/// No response compression (`.no_gzip()`): the body carries the access and
/// refresh tokens, read into a `Zeroizing` buffer; an inflate buffer would hold
/// a plaintext copy that is never wiped. A token reply is a few KiB, so there
/// is nothing to save.
fn token_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("azapptoolkit/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(azapptoolkit_core::http_retry::CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip()
        .build()
        .expect("reqwest client builds")
}

/// The `grant_type` of a `/token` request — the one parameter safe to log.
fn grant_type<'a>(params: &[(&str, &'a str)]) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| *k == "grant_type")
        .map(|(_, v)| *v)
}

/// Whether a `/token` request may be replayed after an unknown outcome. A
/// `refresh_token` grant is idempotent (Entra does not revoke the refresh token
/// on use), so any transient failure may be replayed. An `authorization_code`
/// is single-use: once Entra has redeemed it, a replay can only fail, so it is
/// [`RetryClass::NonIdempotent`] — only a 429 (refused before any work) is
/// retried. That is narrower than "retry a transport error before any
/// response", which the shared seam cannot express without inventing a reason;
/// a failed code exchange is recovered by the operator signing in again.
fn retry_class_for(params: &[(&str, &str)]) -> RetryClass {
    match grant_type(params) {
        Some("refresh_token") => RetryClass::Idempotent,
        _ => RetryClass::NonIdempotent,
    }
}

impl EntraAuthService {
    /// Runs one loopback authorization-code + PKCE round trip for `scopes`:
    /// binds an ephemeral loopback listener, opens the system browser at the
    /// `/authorize` endpoint (with the given `prompt` and optional
    /// `login_hint`), waits for the redirect, and redeems the code at `/token`.
    /// Returns the redeemed token response plus the parsed ID-token claims.
    /// Shared by [`Self::sign_in`] (read scopes, `prompt=select_account`),
    /// [`Self::reauthenticate`] (read scopes, `prompt=login`),
    /// [`Self::consent_for_scopes`] (incremental scopes, `prompt=consent`) and
    /// [`Self::step_up_for_scopes`] (a resource's scopes, `prompt=login`).
    ///
    /// `cae` requests a Continuous Access Evaluation token: the `cp1` claims
    /// ride both the `/authorize` URL and the code redemption, so the token the
    /// caller seeds into the CAE cache slot is one the Graph adapters
    /// (`ScopedTokenAdapter::new_cae`) may serve. Pass it for a Graph scope
    /// set. `challenge` is the claims challenge a step-up has to meet; it rides
    /// both requests too.
    async fn run_auth_code_flow(
        &self,
        scopes: &[String],
        prompt: &str,
        login_hint: Option<&str>,
        cae: bool,
        challenge: Option<&ClaimsChallenge>,
    ) -> Result<(TokenResponse, IdClaims)> {
        let authority = format!("{}/{}", self.auth_root, self.tenant_id);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| AuthError::Loopback(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| AuthError::Loopback(e.to_string()))?
            .port();
        let redirect = format!("http://127.0.0.1:{port}");

        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let csrf_state = CsrfToken::new_random();
        // Fresh per-request nonce, verified against the id_token's `nonce` claim
        // after the code exchange (reuses the CSPRNG-backed primitive).
        let nonce = CsrfToken::new_random();

        let scope = scopes.join(" ");
        let request_claims = interactive_claims(cae, challenge);
        let auth_url = self.authorize_url(
            &authority,
            &redirect,
            csrf_state.secret(),
            nonce.secret(),
            &pkce_challenge,
            &scope,
            prompt,
            login_hint,
            request_claims.as_deref(),
        )?;

        // Log the non-sensitive fields needed to diagnose AAD rejections
        // (missing-scope, wrong-client, wrong-redirect). PKCE `code_challenge`
        // and CSRF `state` stay redacted — the query string is stripped for the
        // endpoint URL; scope/client_id/redirect_uri are logged explicitly.
        let mut redacted_url = auth_url.clone();
        redacted_url.set_query(None);
        tracing::info!(
            authorize_endpoint = %redacted_url,
            scope = %scope,
            prompt = %prompt,
            client_id = %self.client_id,
            redirect_uri = %redirect,
            url_length = auth_url.as_str().len(),
            "opening system browser for Entra authorize"
        );
        let manual_link = match (self.open_browser)(auth_url.as_str()) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "failed to auto-open browser; offering the sign-in link in the app"
                );
                // Cloned out: the hook is never called under the lock.
                let fallback = self.browser_fallback.lock().clone();
                fallback.map(|fallback| {
                    fallback(Some(auth_url.as_str()));
                    ManualLinkOffer(fallback)
                })
            }
        };

        // Bound the wait on the browser redirect (`REDIRECT_WAIT`) so a sleeping
        // machine or a browser that never completes the flow can't hang sign-in
        // forever (the future holds the loopback socket and blocks the caller).
        // A redirect that never arrives is an abandoned sign-in — the operator
        // closed the tab — not a network fault, so it surfaces as `Cancelled`.
        // …or the operator's Cancel (`cancel_interactive`), which ends the wait
        // the same way.
        let code = tokio::select! {
            code = tokio::time::timeout(
                REDIRECT_WAIT,
                listen_for_code(listener, csrf_state.secret()),
            ) => code.map_err(|_| ()),
            () = self.interactive_cancel.notified() => Err(()),
        };
        // The browser leg is over, whatever it returned: withdraw the link.
        drop(manual_link);
        let code = code.map_err(|_| AuthError::Cancelled)??;

        // Moved, not copied: this is the only verifier string, wiped on drop
        // (as are the random bytes it was encoded from — see `pkce`).
        let verifier_secret = pkce_verifier.into_secret();
        let mut params = vec![
            ("client_id", self.client_id.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("code_verifier", verifier_secret.as_str()),
            ("scope", scope.as_str()),
        ];
        if let Some(claims) = request_claims.as_deref() {
            params.push(("claims", claims));
        }
        let token = self.post_token(&authority, &params).await?;
        let claims = parse_id_token(token.id_token.as_deref().map(String::as_str))?;
        // Bind the id_token to THIS request: its `nonce` must equal the value we
        // sent. An absent/mismatched nonce means the token isn't ours — reject.
        if claims.nonce.as_deref() != Some(nonce.secret().as_str()) {
            return Err(AuthError::TokenExchange("id_token nonce mismatch".into()));
        }
        Ok((token, claims))
    }

    pub async fn sign_in(&self) -> Result<SignInOutcome> {
        // The id token's `tid` is always the tenant GUID, so a tenant configured
        // by domain (env, settings.json or the `.env` bake — the config screen
        // only accepts a GUID) fails the tid check below every time. Say so
        // before sending the operator through the browser for nothing. A GUID
        // never contains a dot, so no second copy of the GUID rule is needed.
        if self.tenant_id.contains('.') {
            return Err(AuthError::TokenExchange(format!(
                "configured tenant {} is a domain; azapptoolkit needs the Directory (tenant) ID GUID from the app registration's Overview page",
                self.tenant_id
            )));
        }
        // A sign-in the keyring cannot keep fails at its end
        // (`RefreshTokenSave::Required`). A machine with no credential store at
        // all (Linux without a Secret Service) is knowable now: say so before
        // the operator spends a browser round trip — and an MFA prompt — on it.
        self.ensure_credential_store().await?;
        // The Graph read scopes: minted CAE, the slot `graph_for` reads.
        let initial_scopes = self.default_graph_read_scopes();
        let (token, claims) = self
            .run_auth_code_flow(&initial_scopes, "select_account", None, true, None)
            .await?;

        let tenant_id = claims
            .tid
            .ok_or_else(|| AuthError::TokenExchange("id token missing tid".into()))?;
        // Defense-in-depth: Entra already enforces the audience server-side
        // for single-tenant registrations, but a local check produces a
        // clearer error if anything drifts (e.g. a misconfigured
        // AZAPPTOOLKIT_TENANT_ID against a multi-tenant app reg).
        if tenant_id != self.tenant_id {
            return Err(AuthError::TokenExchange(format!(
                "id token tid {tenant_id} does not match configured tenant {}",
                self.tenant_id
            )));
        }
        let account_oid = claims
            .oid
            .ok_or_else(|| AuthError::TokenExchange("id token missing oid".into()))?;

        let tenant = TenantContext {
            tenant_id: tenant_id.clone(),
            account_oid: account_oid.clone(),
            username: claims.preferred_username,
            display_name: claims.name,
        };

        // A sign-in may be a DIFFERENT account on this tenant than the one
        // whose tokens are cached (the slots key on the tenant, not the
        // account), so drop every audience's slot — write, ARM, Exchange, Key
        // Vault — before seeding the new account's read token. Otherwise the
        // next write would be served the previous operator's token.
        // ...and move the session epoch in the same critical section, so a
        // refresh of the previous account that completes from here on stores
        // nothing (see `session_epoch`).
        let fence = {
            let mut registry = self.known_tenants.lock();
            self.cache.invalidate_tenant(&tenant_id);
            self.forget_challenges(&tenant_id, self.session_epoch());
            // The previous account's registration goes too: a concurrent
            // acquisition between here and the store below would otherwise
            // resolve the old account under the new epoch and cache its token
            // in a slot the new account then reads.
            registry.remove(&tenant_id);
            self.bump_session_epoch()
        };
        // Initial sign-in: no requested-scope fallback (matches the original
        // `unwrap_or_default`); the grant response always echoes `scope` here.
        // The store registers the new account in the critical section that
        // caches its token, under the fence: a sign-out (or a second sign-in)
        // that moves the epoch from here on leaves nothing registered.
        self.store_token_outcome(
            &tenant,
            &initial_scopes,
            &[],
            true,
            RefreshTokenSave::Required,
            fence,
            Registration::Replace,
            token,
        )
        .await?;
        Ok(SignInOutcome { tenant })
    }

    /// Registers the OS credential store (memoised for the process; touches no
    /// credential, so it never prompts) — `KeyringUnavailable` when there is
    /// none. On the blocking pool: the first registration is an OS round trip
    /// (a D-Bus call on Linux).
    async fn ensure_credential_store(&self) -> Result<()> {
        tokio::task::spawn_blocking(self.ensure_store)
            .await
            .map_err(|e| AuthError::Keyring(format!("keyring registration task failed: {e}")))?
    }

    /// Obtains **interactive incremental consent** for `scopes`: one fresh
    /// authorization-code round trip (system browser + loopback) with
    /// `prompt=consent`, pinned to the already-signed-in account, then seeds
    /// the token cache under `scopes` and persists the refreshed refresh token.
    ///
    /// The recovery path for [`AuthError::ConsentRequired`]: a silent
    /// `refresh_token` grant can only *use* consent that already exists, never
    /// *obtain* it, so the first use of a scope the tenant hasn't consented to
    /// takes a user through the browser once. After this returns `Ok`, the
    /// next [`Self::access_token_for_scopes`] for the same `scopes` is silent.
    pub async fn consent_for_scopes(&self, tenant_id: &str, scopes: &[String]) -> Result<()> {
        self.interactive_for_scopes(tenant_id, scopes, "consent", "consent")
            .await
    }

    /// Completes a **Conditional Access step-up** for `scopes`' resource: one
    /// browser round trip with `prompt=login`, pinned to the signed-in account,
    /// forcing the credential plus whatever interactive challenge (MFA,
    /// registration, an external factor) a policy demands for that audience.
    /// The new refresh token carries the satisfied claims, so later silent
    /// refreshes for the resource succeed.
    ///
    /// It carries the claims challenge the last interrupted grant for that
    /// audience left unmet (see `Self::unmet_challenges`), because Entra asks
    /// for an authentication context only when the request names it. The round
    /// trip uses the challenge up whatever its result; the retried command is
    /// challenged again if it still needs to be.
    ///
    /// The recovery path for [`AuthError::InteractionRequired`]. It is
    /// scope-targeted on purpose: re-authenticating on the Graph read scopes
    /// never meets a policy scoped to ARM (or Exchange, or Log Analytics), so
    /// the next refresh for that audience would fail again — a loop.
    pub async fn step_up_for_scopes(&self, tenant_id: &str, scopes: &[String]) -> Result<()> {
        self.interactive_for_scopes(tenant_id, scopes, "login", "verification")
            .await
    }

    /// The step-up the UI's "Verify identity" lever runs for a failed
    /// command's feature scope set — [`Self::step_up_for_scopes`] aimed at the
    /// set that can actually take it:
    ///
    /// - **A Graph set** steps up on the Graph **read** scopes, whatever
    ///   feature failed. Conditional Access targets the resource, not
    ///   individual scopes, so a verified Graph read token satisfies any Graph
    ///   policy; the read set is consented at sign-in, while stepping up on
    ///   the write (or another on-demand) set would show an operator who never
    ///   consented it a consent or admin-approval screen instead of the MFA
    ///   prompt. The token cache would mask the need (a cached read token is
    ///   still valid while the refresh behind a write needs MFA), so this runs
    ///   unconditionally.
    /// - **Any other set** (ARM, Exchange, Key Vault, Log Analytics) is first
    ///   acquired silently and stepped up only on [`AuthError::InteractionRequired`].
    ///   Nothing in the error names the audience that raised it, so a surface
    ///   whose command touches two audiences (Log Analytics then ARM for the
    ///   usage query) asks for both in order; the one needing no step-up costs
    ///   no browser round trip. Any other silent failure (e.g.
    ///   `ConsentRequired`) is returned as-is: `prompt=login` cannot fix it.
    pub async fn step_up_where_required(&self, tenant_id: &str, scopes: &[String]) -> Result<()> {
        if self.is_graph_scope_set(scopes) {
            let read = self.default_graph_read_scopes();
            return self.step_up_for_scopes(tenant_id, &read).await;
        }
        match self.access_token_for_scopes(tenant_id, scopes).await {
            Err(AuthError::InteractionRequired(_)) => {
                self.step_up_for_scopes(tenant_id, scopes).await
            }
            other => other.map(|_| ()),
        }
    }

    /// Shared core of [`Self::consent_for_scopes`] and
    /// [`Self::step_up_for_scopes`]: one interactive round trip for `scopes`
    /// with `prompt`, identity-checked against the session (`action` names the
    /// flow in a mismatch error), cached under the requested `scopes` — in the
    /// CAE slot for a Graph scope set, matching the consuming adapter.
    async fn interactive_for_scopes(
        &self,
        tenant_id: &str,
        scopes: &[String],
        prompt: &str,
        action: &str,
    ) -> Result<()> {
        let (tenant, fence) = {
            let registry = self.known_tenants.lock();
            let tenant = registry
                .get(tenant_id)
                .cloned()
                .ok_or(AuthError::NotSignedIn)?;
            (tenant, self.session_epoch())
        };
        // Consent asks for a permission, not for proof: a challenge the
        // operator cannot meet would only stand in the way of it.
        let challenge = if prompt == "login" {
            self.unmet_challenge(tenant_id, scopes, fence)
        } else {
            None
        };

        // The round trip needs an ID token (to confirm the same account
        // completed it) and a refresh token, so ensure the OIDC/offline scopes
        // are present even for bare resource `.default` scopes (e.g. ARM),
        // which omit them. The access token's audience is still set by the
        // resource scope; these reserved scopes only affect the id/refresh
        // tokens.
        let mut auth_scopes = scopes.to_vec();
        for reserved in ["offline_access", "openid", "profile"] {
            if !auth_scopes.iter().any(|s| s == reserved) {
                auth_scopes.push(reserved.to_string());
            }
        }

        let cae = self.is_graph_scope_set(scopes);
        let flow = self
            .run_auth_code_flow(
                &auth_scopes,
                prompt,
                tenant.username.as_deref(),
                cae,
                challenge.as_ref(),
            )
            .await;
        self.challenge_spent(tenant_id, scopes, challenge, fence, &flow);
        let (token, claims) = flow?;

        // Defense-in-depth: a consent/login screen can switch tenant/account
        // even with a login_hint. Refuse to cache a token for a different
        // identity.
        ensure_same_identity(&claims, &tenant, action)?;

        // Cache under the *requested* `scopes` (not `auth_scopes`) so the next
        // silent acquisition for the same set hits this entry. `scope_key`
        // canonicalizes, so order doesn't matter.
        self.store_token_outcome(
            &tenant,
            scopes,
            scopes,
            cae,
            RefreshTokenSave::Required,
            fence,
            Registration::Keep,
            token,
        )
        .await?;
        Ok(())
    }

    /// Bearer token for an arbitrary audience. Scopes should be explicit —
    /// e.g. `https://vault.azure.net/.default` for Key Vault. The refresh
    /// token, stored once per `(tenant, account)` in the OS keyring, is
    /// reused across audiences.
    pub async fn access_token_for_scopes(
        &self,
        tenant_id: &str,
        scopes: &[String],
    ) -> Result<AccessToken> {
        self.access_token_inner(tenant_id, scopes, None, false)
            .await
    }

    /// CAE-aware token acquisition for the Graph clients: advertises the `cp1`
    /// client capability so Microsoft Graph issues Continuous Access Evaluation
    /// tokens (which revoke promptly on a policy/credential change). When
    /// `challenge` is set — the base64 claims from a `401 insufficient_claims`
    /// CAE challenge — it's forwarded to the token endpoint and the cache is
    /// bypassed, so the re-minted token satisfies the resource's new claims.
    /// The access-token audience is still set by `scopes`.
    pub async fn access_token_for_scopes_cae(
        &self,
        tenant_id: &str,
        scopes: &[String],
        challenge: Option<&str>,
    ) -> Result<AccessToken> {
        let claims = build_cae_claims(challenge);
        self.access_token_inner(tenant_id, scopes, Some(&claims), challenge.is_some())
            .await
    }

    /// The current session epoch (see the field). A caller that builds a
    /// long-lived token consumer captures it and compares on every mint.
    pub fn session_epoch(&self) -> u64 {
        self.session_epoch.load(Ordering::SeqCst)
    }

    /// Moves the session epoch and returns the new value — the fence a flow
    /// that just started a session stores under.
    fn bump_session_epoch(&self) -> u64 {
        self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Remembers what a silent grant for `scopes` was interrupted over: the
    /// challenge in `sent`, the `claims` parameter it carried, merged with the
    /// one Entra `answered`. Whether there was anything to remember. An
    /// interrupt that names nothing leaves an earlier challenge standing. One
    /// is remembered only for the live session `fence` names: not once the
    /// epoch moved, nor while the tenant is not registered (a launch restore,
    /// or a grant that outlived a dead-session purge), because what follows
    /// those is a plain sign-in or re-authentication.
    fn remember_challenge(
        &self,
        tenant_id: &str,
        scopes: &[String],
        sent: Option<&str>,
        answered: Option<ClaimsChallenge>,
        fence: u64,
    ) -> bool {
        let challenge = match (sent.and_then(ClaimsChallenge::parse), answered) {
            (Some(raised), Some(answered)) => raised.merged_with(answered),
            (Some(only), None) | (None, Some(only)) => only,
            (None, None) => return false,
        };
        let Some(audience) = audience(scopes) else {
            return false;
        };
        let registry = self.known_tenants.lock();
        if self.session_epoch() != fence || !registry.contains_key(tenant_id) {
            return false;
        }
        let mut unmet = self.unmet_challenges.lock();
        unmet.insert(
            (tenant_id.to_string(), audience.to_string()),
            (fence, challenge),
        );
        true
    }

    /// The challenge a step-up for `scopes`' audience has to meet, if one was
    /// raised in the session `fence` names.
    fn unmet_challenge(
        &self,
        tenant_id: &str,
        scopes: &[String],
        fence: u64,
    ) -> Option<ClaimsChallenge> {
        let key = (tenant_id.to_string(), audience(scopes)?.to_string());
        self.unmet_challenges
            .lock()
            .get(&key)
            .filter(|(raised_under, _)| *raised_under == fence)
            .map(|(_, challenge)| challenge.clone())
    }

    /// Settles the challenge a browser round trip `carried`, once that ended
    /// with `flow`: it is used up whatever the result. No result can be left
    /// out, `Cancelled` least of all: Entra's block page never redirects back,
    /// so a policy the operator cannot meet looks like a closed tab. A command
    /// that still needs the challenge is given it again.
    ///
    /// Another challenge, raised while the browser was open, was not in this
    /// round trip and stays. A rejected code is the exception: the UI reads
    /// `invalid_grant` as a dead session, so it drops them all.
    fn challenge_spent<T>(
        &self,
        tenant_id: &str,
        scopes: &[String],
        carried: Option<ClaimsChallenge>,
        fence: u64,
        flow: &Result<T>,
    ) {
        if matches!(flow, Err(AuthError::InvalidGrant(_))) {
            self.forget_challenges(tenant_id, fence);
            return;
        }
        let (Some(carried), Some(audience)) = (carried, audience(scopes)) else {
            return;
        };
        let key = (tenant_id.to_string(), audience.to_string());
        let mut unmet = self.unmet_challenges.lock();
        if unmet.get(&key) == Some(&(fence, carried)) {
            unmet.remove(&key);
        }
    }

    /// Drops every challenge raised for `tenant_id` up to the session `epoch`
    /// names, which has ended.
    fn forget_challenges(&self, tenant_id: &str, epoch: u64) {
        self.unmet_challenges
            .lock()
            .retain(|(tenant, _), (raised_under, _)| tenant != tenant_id || *raised_under > epoch);
    }

    /// The verdict that the session `fence` names has no usable refresh token
    /// — the one place this file reaches it, so that no path to it leaves a
    /// challenge behind: the re-authentication it sends the operator to must
    /// not hang on a policy the dead session failed.
    fn session_dead(&self, tenant_id: &str, fence: u64) -> AuthError {
        self.forget_challenges(tenant_id, fence);
        AuthError::RefreshTokenMissing(tenant_id.to_string())
    }

    /// The lazily-created refresh lock for a `(tenant, scope set)`, keyed
    /// identically to the token cache (canonical `scope_key`) so two requests
    /// for the same audience serialize on one lock while unrelated audiences
    /// refresh concurrently.
    fn refresh_lock_for(&self, tenant_id: &str, scopes: &[String]) -> Arc<AsyncMutex<()>> {
        let key = (tenant_id.to_string(), scope_key(scopes));
        self.refresh_locks
            .lock()
            .entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Shared tail of every token-yielding flow (`sign_in`,
    /// `interactive_for_scopes`, `reauthenticate`, `acquire_token`): computes
    /// expiry, parses the issued scopes (`scope_fallback` covers responses
    /// that omit the `scope` echo), persists a rotated refresh token (`save`
    /// says whether failing to is fatal), and seeds the access-token cache
    /// under `cache_scopes` in the slot `cae` names — which must be how the
    /// token was minted. The keyring write is a blocking OS syscall (Windows
    /// Credential Manager iterates numbered chunk entries), so it runs off the
    /// async worker via `spawn_blocking` — centralizing here keeps the
    /// interactive flows from stalling other tokio tasks with an inline write.
    ///
    /// `fence` is the session epoch the flow captured before its round trip:
    /// once it has moved (a sign-out or an account switch landed meanwhile),
    /// nothing is stored and the call fails `NotSignedIn`, which every
    /// long-running loop already stops on. It fails the same way while another
    /// account holds the tenant (unless `registration` is `sign_in`'s
    /// `Replace`), caching and registering nothing. Both checks follow the
    /// keyring write, so a refused flow's rotated refresh token is saved by
    /// then, under its own account's `{tenant}:{oid}` entry; the refusal takes
    /// it back out ([`Self::discard_refused_refresh`]) while the keyring still
    /// holds exactly that token, so nothing newer is ever touched.
    ///
    /// `registration` is the one place a flow registers its context, in the
    /// critical section that caches the token and checked the fence: an
    /// insert after the store could land after a sign-out swept the tenant.
    #[allow(clippy::too_many_arguments)]
    async fn store_token_outcome(
        &self,
        tenant: &TenantContext,
        cache_scopes: &[String],
        scope_fallback: &[String],
        cae: bool,
        save: RefreshTokenSave,
        fence: u64,
        registration: Registration,
        mut token: TokenResponse,
    ) -> Result<AccessToken> {
        // A bogus `expires_in` (up to u64::MAX) is capped before any
        // arithmetic, so neither `Duration::seconds` nor the add can panic;
        // the checked add only makes that explicit.
        let ttl = i64::try_from(token.expires_in)
            .map_or(MAX_TOKEN_TTL_SECS, |secs| secs.min(MAX_TOKEN_TTL_SECS));
        let now = Timestamp::now();
        let expires_at = now
            .checked_add(SignedDuration::from_secs(ttl))
            .unwrap_or(now);
        let scopes = parse_scopes(token.scope.as_deref(), scope_fallback);
        // `refresh` is `Zeroizing`: wiped when the blocking closure drops it.
        // `written` keeps a copy (also `Zeroizing`) of a token that reached
        // the keyring, for a refusal below to take back out.
        let mut written: Option<Zeroizing<String>> = None;
        if let Some(refresh) = token.refresh_token.take() {
            let kept = refresh.clone();
            let (t, oid) = (tenant.tenant_id.clone(), tenant.account_oid.clone());
            let epoch = Arc::clone(&self.session_epoch);
            // The fence is evaluated under the keyring's chunk-set lock, which
            // a sign-out's delete also takes: a late write either lands first
            // (and the delete removes it) or sees the moved epoch and skips.
            let task = tokio::task::spawn_blocking(move || {
                save_refresh_token_if(&t, &oid, &refresh, || epoch.load(Ordering::SeqCst) == fence)
            });
            let saved = match task.await {
                Ok(saved) => saved,
                Err(e) => Err(AuthError::Keyring(format!(
                    "keyring write task failed: {e}"
                ))),
            };
            match (saved, save) {
                (Ok(false), _) => {
                    tracing::info!(
                        target: "auth",
                        tenant_id = %tenant.tenant_id,
                        "a token refresh finished after the session ended; discarding it"
                    );
                    return Err(AuthError::NotSignedIn);
                }
                (Ok(true), _) => written = Some(kept),
                (Err(AuthError::Keyring(_)), RefreshTokenSave::BestEffort) => {
                    // No error text. The access token below is still good; the
                    // previous refresh token survives a write refused at chunk
                    // 0, but not a torn one (rolled back to nothing — the next
                    // refresh then asks to re-authenticate).
                    tracing::warn!(
                        target: "auth",
                        tenant_id = %tenant.tenant_id,
                        "could not store the rotated refresh token"
                    );
                }
                (Err(err), _) => return Err(err),
            }
        }
        let access = AccessToken {
            // Moves the buffer out without a copy: `AccessToken` wipes it on
            // drop; the emptied `Zeroizing` left behind wipes nothing.
            token: std::mem::take(&mut *token.access_token),
            expires_at,
            scopes,
        };
        // Under the registry lock. `sign_in` moves the epoch and sweeps the
        // slots inside it; `sign_out` moves the epoch under the keyring's
        // chunk-set lock and only then sweeps inside it (unless a sign-in moved
        // it again, and swept, meanwhile). Either way a put that passes this
        // check lands before the sweep, which removes it, and one checked after
        // the move stores nothing: a late put cannot outlive it. The
        // registration rides the same critical section, so it cannot either.
        // The refusal is decided inside the lock's scope and acted on after
        // it: the guard is not `Send`, so no await may sit in its scope.
        let refused = {
            let mut registry = self.known_tenants.lock();
            if self.session_epoch() != fence {
                Some("a token refresh finished after the session ended; discarding it")
            // Only a sign-in or a sign-out moves the epoch, so while the tenant
            // is registered its account must not change without a move: this
            // token never seeds another account's live session (only
            // `sign_in`, which moved it, replaces one). With nothing registered
            // (after a purge) there is no account to compare.
            } else if registration != Registration::Replace
                && held_by_another_account(&registry, tenant)
            {
                Some("another account is signed in to the tenant; discarding this token")
            } else {
                self.cache
                    .put(tenant.tenant_id.clone(), cache_scopes, cae, access.clone());
                if registration != Registration::Keep {
                    registry.insert(tenant.tenant_id.clone(), tenant.clone());
                }
                None
            }
        };
        if let Some(why) = refused {
            tracing::info!(target: "auth", tenant_id = %tenant.tenant_id, "{why}");
            Self::discard_refused_refresh(tenant, written).await;
            return Err(AuthError::NotSignedIn);
        }
        Ok(access)
    }

    /// Takes a refused flow's refresh token back out of the keyring, so it
    /// isn't left under its account's `{tenant}:{oid}` entry with no session
    /// to use it. The compare and delete share the chunk-set lock with every
    /// save, so it removes only `written` itself: a newer token (a sign-in of
    /// the same account that landed meanwhile) is `Superseded` and kept.
    /// Best-effort: a failure leaves the entry, which is never served across
    /// identities.
    async fn discard_refused_refresh(tenant: &TenantContext, written: Option<Zeroizing<String>>) {
        let Some(refresh) = written else {
            return;
        };
        let (t, oid) = (tenant.tenant_id.clone(), tenant.account_oid.clone());
        let purge = tokio::task::spawn_blocking(move || {
            delete_refresh_token_if_current(&t, &oid, &refresh)
        })
        .await;
        match purge {
            Ok(Ok(outcome)) => tracing::debug!(
                target: "auth",
                tenant_id = %tenant.tenant_id,
                ?outcome,
                "took a refused flow's refresh token back out of the keyring"
            ),
            _ => tracing::warn!(
                target: "auth",
                tenant_id = %tenant.tenant_id,
                "could not remove a refused flow's refresh token from the keyring"
            ),
        }
    }

    async fn access_token_inner(
        &self,
        tenant_id: &str,
        scopes: &[String],
        claims: Option<&str>,
        bypass_cache: bool,
    ) -> Result<AccessToken> {
        self.acquire_token(tenant_id, scopes, claims, bypass_cache, None)
            .await
            .map(|(token, _)| token)
    }

    /// [`Self::access_token_inner`], plus — for a launch restore
    /// (`restoring`) — the context its refresh proved and registered: `Some`
    /// exactly then. A restore never takes a cached token (one carries no id
    /// token, so it proves nothing), redeems the remembered account's token
    /// rather than a registered one's, and checks the refresh's id token
    /// before anything is stored.
    async fn acquire_token(
        &self,
        tenant_id: &str,
        scopes: &[String],
        claims: Option<&str>,
        bypass_cache: bool,
        restoring: Option<Restoring<'_>>,
    ) -> Result<(AccessToken, Option<TenantContext>)> {
        // A CAE request (`claims` always carries cp1) reads and fills the CAE
        // slot; a plain one the non-CAE slot — never the other's token.
        let cae = claims.is_some();
        // What the slot held BEFORE waiting for the lock. A claims challenge
        // bypasses the cache, but a token minted while this caller waited is a
        // post-challenge token already: every challenged request in a fan-out
        // used to re-POST serially under the lock instead of sharing it.
        let before = self.cache.get(tenant_id, scopes, cae);
        if restoring.is_none()
            && !bypass_cache
            && let Some(existing) = before.as_ref()
            && !existing.needs_refresh(REFRESH_LEEWAY_SECS)
        {
            return Ok((existing.clone(), None));
        }

        let lock = self.refresh_lock_for(tenant_id, scopes);
        let _guard = lock.lock().await;
        if restoring.is_none()
            && let Some(fresh) = self.cache.get(tenant_id, scopes, cae)
            && !fresh.needs_refresh(REFRESH_LEEWAY_SECS)
            && (!bypass_cache
                || before
                    .as_ref()
                    .is_none_or(|b| b.expires_at != fresh.expires_at))
        {
            return Ok((fresh, None));
        }

        let (tenant, fence) = match restoring {
            Some(restoring) => (restoring.remembered.clone(), restoring.fence),
            None => {
                let registry = self.known_tenants.lock();
                let tenant = registry
                    .get(tenant_id)
                    .cloned()
                    .ok_or(AuthError::NotSignedIn)?;
                (tenant, self.session_epoch())
            }
        };

        let authority = format!("{}/{}", self.auth_root, tenant.tenant_id);
        let scope = scopes.join(" ");
        // One silent retry when the stored token was replaced while this
        // refresh was in flight (a `reauthenticate`/consent round trip under
        // another scope set's lock): the newer token is reloaded and used,
        // instead of reporting the live session dead.
        let mut retried_superseded = false;
        let token = loop {
            // Hold the plaintext refresh secret in a Zeroizing buffer so the
            // copy we POST is wiped when this scope ends, not left on a freed
            // heap page. The keyring read is a blocking OS syscall (Windows
            // Credential Manager iterates numbered chunk entries), so run it
            // off the async worker via spawn_blocking — otherwise it stalls
            // other tokio tasks while this holds the refresh lock.
            let refresh_secret = zeroize::Zeroizing::new({
                let (t, oid) = (tenant.tenant_id.clone(), tenant.account_oid.clone());
                tokio::task::spawn_blocking(move || load_refresh_token(&t, &oid))
                    .await
                    .map_err(|e| AuthError::Keyring(format!("keyring read task failed: {e}")))??
                    .ok_or_else(|| self.session_dead(&tenant.tenant_id, fence))?
            });
            let mut params = vec![
                ("client_id", self.client_id.as_str()),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_secret.as_str()),
                ("scope", scope.as_str()),
            ];
            // CAE: advertise cp1 and/or forward a claims challenge.
            if let Some(c) = claims {
                params.push(("claims", c));
            }
            match self.post_token(&authority, &params).await {
                Ok(t) => break t,
                Err(TokenFailure {
                    error: AuthError::InvalidGrant(reason),
                    ..
                }) => {
                    // The refresh token we sent is no longer usable. Purge it and
                    // drop any cached access tokens for the tenant so the next call
                    // surfaces a clean "not signed in" rather than looping on a
                    // stale token — but only if the keyring still holds THAT token.
                    // Refresh locks are per scope set, so this POST can have been
                    // in flight while a `reauthenticate`/consent stored a new one;
                    // an unconditional purge would erase the session the operator
                    // just re-established. The compare and delete run under the
                    // keyring's chunk-set lock (on the blocking pool), so no save
                    // can land between them.
                    tracing::warn!(tenant_id = %tenant.tenant_id, %reason, "refresh token rejected, purging");
                    let (t, oid) = (tenant.tenant_id.clone(), tenant.account_oid.clone());
                    let rejected = refresh_secret.clone();
                    let purge = tokio::task::spawn_blocking(move || {
                        delete_refresh_token_if_current(&t, &oid, &rejected)
                    })
                    .await;
                    if let Ok(Ok(PurgeOutcome::Superseded)) = purge {
                        if self.session_epoch() != fence {
                            // The newer token belongs to a newer session; a
                            // retry would mint for it and then be refused.
                            return Err(AuthError::NotSignedIn);
                        }
                        if !retried_superseded {
                            retried_superseded = true;
                            tracing::info!(
                                tenant_id = %tenant.tenant_id,
                                "refresh token was replaced while this refresh was in flight; retrying with the newer one"
                            );
                            continue;
                        }
                        // The newer session stays; the caller's silent retry
                        // (`refresh_session`) picks it up.
                        return Err(self.session_dead(&tenant.tenant_id, fence));
                    }
                    // Deleted, already gone, or the keyring failed (ignored, as the
                    // purge always was): the session is dead either way — unless
                    // the epoch moved meanwhile, in which case the registration and
                    // slots belong to a newer session (a sign-in that landed during
                    // this POST) and are left alone.
                    let mut registry = self.known_tenants.lock();
                    if self.session_epoch() == fence {
                        self.cache.invalidate_tenant(&tenant.tenant_id);
                        registry.remove(&tenant.tenant_id);
                    }
                    drop(registry);
                    return Err(self.session_dead(&tenant.tenant_id, fence));
                }
                Err(TokenFailure {
                    error: AuthError::ConsentRequired(reason),
                    ..
                }) => {
                    // The refresh token is still valid — only these specific scopes
                    // lack consent, which a silent grant cannot obtain. Do NOT purge
                    // (that would sign the user out over a missing optional scope);
                    // surface so the caller can run interactive incremental consent.
                    tracing::info!(tenant_id = %tenant.tenant_id, %scope, %reason, "scope needs interactive consent");
                    return Err(AuthError::ConsentRequired(reason));
                }
                Err(TokenFailure {
                    error: AuthError::InteractionRequired(reason),
                    claims: answered,
                }) => {
                    // A Conditional Access step-up for THIS resource (MFA,
                    // registration, an external challenge). The refresh token is
                    // still valid for every other audience — MSAL keeps the account
                    // on `InteractionRequiredAuthError` — so do NOT purge, drop the
                    // cached tokens or forget the tenant: that signed the operator
                    // out of Graph browsing over an ARM-only MFA policy. Surface so
                    // the caller can run `step_up_for_scopes`, which sends the
                    // claims this grant could not satisfy.
                    let challenged =
                        self.remember_challenge(&tenant.tenant_id, scopes, claims, answered, fence);
                    tracing::info!(tenant_id = %tenant.tenant_id, %scope, %reason, challenged, "resource needs an interactive step-up");
                    return Err(AuthError::InteractionRequired(reason));
                }
                Err(failure) => return Err(failure.error),
            }
        };

        // With `openid` in the set, a refresh returns an id token too: the
        // account's CURRENT profile (a UPN rename shows up here). A restore
        // checks it against the remembered account BEFORE anything is stored,
        // so a refresh for another (or an unknown) identity leaves neither its
        // access token nor the refresh token it rotated behind; the proven
        // context is registered with the token. Every other caller ignores it,
        // so a malformed one costs them nothing.
        let (owner, registration) = match restoring {
            Some(restoring) => {
                let id_claims = token
                    .id_token
                    .as_deref()
                    .map(|id| parse_id_token(Some(id.as_str())));
                let fresh = restored_context(restoring.remembered, id_claims)?;
                (fresh, Registration::Claim)
            }
            None => (tenant, Registration::Keep),
        };
        // Silent path: the keyring write is best-effort. The refresh token we
        // just used is still valid (Entra does not revoke it on rotation), and
        // a write refused at chunk 0 leaves it stored — failing here would
        // discard a good access token and send the operator to re-auth over a
        // momentarily locked credential store.
        let access = self
            .store_token_outcome(
                &owner,
                scopes,
                scopes,
                cae,
                RefreshTokenSave::BestEffort,
                fence,
                registration,
                token,
            )
            .await?;
        Ok((access, restoring.map(|_| owner)))
    }

    /// Ends `tenant`'s session: deletes the keyring refresh token, then drops
    /// the cached access tokens and the known-tenant entry.
    ///
    /// The token deleted is the registered account's, whatever account
    /// `tenant` names: a stale or mismatched context used to delete some other
    /// entry and unregister the live session, leaving its refresh token on disk
    /// with nothing to address it again. Only when nothing is registered (a
    /// dead-session purge removed it) does `tenant` address the keyring.
    ///
    /// The keyring delete is the one fallible step, so it goes first: a failure
    /// leaves the known-tenant entry and cached tokens intact (the UI
    /// truthfully says "still signed in" and Sign out can be retried), never a
    /// cleared session whose refresh token survives for the next launch to
    /// restore. For a refresh token split across several keyring chunks
    /// (Windows), a failure after the first chunk is gone still leaves the
    /// in-memory session, but the stored token can no longer be loaded, so the
    /// next launch does not restore it.
    ///
    /// The session epoch moves inside the delete, under the keyring's
    /// chunk-set lock and only once the delete succeeded: a silent refresh
    /// that finished before it has had its rotated token removed, one that
    /// finishes after it sees the moved epoch and stores nothing (keyring or
    /// cache), and a delete that fails leaves the epoch — and so every live
    /// client adapter — exactly as it was, so "still signed in" stays true.
    /// The sweep after it runs only while that move is the latest one (see
    /// `Self::sweep_after_sign_out`).
    ///
    /// Returns that epoch, so the command's own steps (the remembered
    /// account, the data caches) can be fenced on it too: a sign-in that
    /// moves the epoch again meanwhile keeps everything it set up.
    pub async fn sign_out(&self, tenant: &TenantContext) -> Result<u64> {
        let account_oid = self
            .known_tenants
            .lock()
            .get(&tenant.tenant_id)
            .map_or_else(
                || tenant.account_oid.clone(),
                |live| live.account_oid.clone(),
            );
        let (t, oid) = (tenant.tenant_id.clone(), account_oid);
        let epoch = Arc::clone(&self.session_epoch);
        let bumped = tokio::task::spawn_blocking(move || {
            delete_refresh_token_then(&t, &oid, || epoch.fetch_add(1, Ordering::SeqCst) + 1)
        })
        .await
        .map_err(|e| AuthError::Keyring(format!("keyring delete task failed: {e}")))??;
        self.sweep_after_sign_out(&tenant.tenant_id, bumped);
        Ok(bumped)
    }

    /// `sign_out`'s in-memory half, once its keyring delete moved the epoch
    /// to `bumped`: drops the tenant's cached tokens and registration — unless
    /// the epoch has moved again since. Only a sign-in moves it then, and that
    /// sign-in swept the tenant itself and registered its own session, which
    /// this sweep used to drop.
    fn sweep_after_sign_out(&self, tenant_id: &str, bumped: u64) {
        let mut registry = self.known_tenants.lock();
        if self.session_epoch() == bumped {
            self.cache.invalidate_tenant(tenant_id);
            registry.remove(tenant_id);
            self.forget_challenges(tenant_id, bumped);
        }
    }

    /// Re-mints `tenant_id`'s access tokens *without* ending the session: drops
    /// every cached access token (the keyring refresh token and the known-tenant
    /// entry are left in place) and re-acquires the base read scopes via a
    /// `refresh_token` grant. Entra issues each access token from the user's
    /// *current* directory state, so the new token reflects roles that became
    /// active after sign-in — notably a just-activated PIM role (its `wids`
    /// claim) — letting a user who activates e.g. "Exchange Administrator"
    /// mid-session recover without a full sign-out/sign-in. Every other
    /// audience token (Exchange, write, ARM, …) was dropped too, so each
    /// re-mints lazily on its next use and likewise picks up the new role.
    /// Re-acquiring the (already-consented) read scopes both validates the
    /// session and surfaces a dead refresh token immediately as
    /// [`AuthError::RefreshTokenMissing`] — the same "sign in again" signal a
    /// lazy refresh would have produced. The read token is minted CAE, seeding
    /// the slot the Graph adapter (`ScopedTokenAdapter::new_cae`) reads.
    pub async fn refresh_session(&self, tenant_id: &str) -> Result<()> {
        self.cache.invalidate_tenant(tenant_id);
        self.access_token_for_scopes_cae(tenant_id, &self.default_graph_read_scopes(), None)
            .await?;
        Ok(())
    }

    /// Revives a *previous process's* session for `tenant` from the refresh
    /// token already in the OS keyring — no browser, no account picker.
    ///
    /// The keyring entry outlives the process, but it is keyed `{tenant}:{oid}`
    /// and nothing in memory knows the oid at launch, so the caller supplies the
    /// [`TenantContext`] it persisted at sign-in (`settings.json`'s
    /// `last_account` — the pointer, never the token). From there this is an
    /// ordinary silent acquisition of the sign-in read scopes: the same lazy
    /// shared refresh every Graph call takes, which is also what makes it a
    /// real proof of the session rather than a claim — a revoked or expired
    /// token fails here, at launch, instead of on the operator's first click.
    ///
    /// Errors exactly as [`Self::refresh_session`] does, `RefreshTokenMissing`
    /// included; a dead session is the *expected* outcome, so the caller shows
    /// the normal sign-in card rather than an error. Like
    /// [`Self::refresh_session`] it mints the read token CAE, seeding the slot
    /// the Graph adapter reads.
    ///
    /// The remembered username and display name are only what was true at the
    /// last sign-in. When the refresh returns an id token, its `tid`/`oid` must
    /// match the remembered context (else the restore is refused, nothing of it
    /// kept), and its profile claims replace the stored ones — so a UPN rename
    /// reaches `login_hint` and the Exchange `X-AnchorMailbox`; the caller
    /// re-remembers the returned context. Without one, the stored names stand.
    ///
    /// The context is registered only once the refresh proved it, together
    /// with its token, and a tenant that is already registered — a live
    /// session — is returned as it is: no grant, and never relabelled as the
    /// remembered account.
    pub async fn restore_session(&self, tenant: &TenantContext) -> Result<SignInOutcome> {
        // Only a proven flow registers a tenant (this one too: not until the
        // refresh proved the remembered account), so a registration here is a
        // live session. Running the grant over it would relabel it as the
        // remembered account, and its fresh cached token would pass for proof.
        //
        // Fenced like every other late store: the launch screen lets the
        // operator stop waiting and sign in while this refresh is still in
        // flight, and that `sign_in` moves the epoch and registers its own
        // context. From then on this restore must leave the registry, the
        // cache and the keyring to the newer session.
        let fence = {
            let registry = self.known_tenants.lock();
            if let Some(live) = registry.get(&tenant.tenant_id) {
                return Ok(SignInOutcome {
                    tenant: live.clone(),
                });
            }
            self.session_epoch()
        };
        // Unregistered while the refresh is in flight, so no other flow can
        // resolve (and mint for) an account nothing has proven yet.
        let cae_claims = build_cae_claims(None);
        let restoring = Restoring {
            remembered: tenant,
            fence,
        };
        let acquired = self
            .acquire_token(
                &tenant.tenant_id,
                &self.default_graph_read_scopes(),
                Some(&cae_claims),
                false,
                Some(restoring),
            )
            .await;
        let err = match acquired {
            // Registered by the store, with the token it proved. A restoring
            // acquisition always returns that context; never fall back to the
            // unproven one.
            Ok((_, fresh)) => {
                return fresh
                    .map(|tenant| SignInOutcome { tenant })
                    .ok_or(AuthError::NotSignedIn);
            }
            Err(err) => err,
        };
        // Nothing of a refused refresh was stored or registered. Only a proven
        // mismatch (`Authorization`; a silent grant raises it nowhere else)
        // needs more.
        if !matches!(err, AuthError::Authorization(_)) {
            return Err(err);
        }
        if self.session_epoch() != fence {
            // Superseded — and not `Authorization`, which would have the
            // command drop the remembered pointer the newer sign-in just wrote.
            return Err(AuthError::NotSignedIn);
        }
        // The refresh token stored under the remembered `{tenant}:{oid}` is
        // someone else's, and keeping it would repeat this refresh + refusal
        // on every launch. Best-effort — the restore is refused either way;
        // the caller drops the remembered pointer. The fence is re-checked
        // under the keyring's chunk-set lock, so a sign-in that lands
        // meanwhile keeps its token.
        let (t, oid) = (tenant.tenant_id.clone(), tenant.account_oid.clone());
        let epoch = Arc::clone(&self.session_epoch);
        let deleted = tokio::task::spawn_blocking(move || {
            delete_refresh_token_if(&t, &oid, || epoch.load(Ordering::SeqCst) == fence)
        })
        .await;
        if !matches!(deleted, Ok(Ok(_))) {
            tracing::warn!(
                target: "auth",
                "could not delete the mismatched stored sign-in"
            );
        }
        Err(err)
    }

    /// Deletes the stored refresh token of `account_oid` — the account a
    /// previous sign-in left in the keyring when a different one has just
    /// signed in to `tenant_id`, which nothing would otherwise address again.
    /// A no-op for the live session's own account: ending that is
    /// [`Self::sign_out`], so this can never undo the sign-in it follows.
    pub async fn forget_previous_account(&self, tenant_id: &str, account_oid: &str) -> Result<()> {
        let live = self
            .known_tenants
            .lock()
            .get(tenant_id)
            .is_some_and(|t| t.account_oid == account_oid);
        if live {
            return Ok(());
        }
        delete_refresh_token_off_worker(tenant_id, account_oid).await
    }

    /// Interactively re-authenticates the already-signed-in account, minting a
    /// fresh refresh + access token *without* ending the session or dropping the
    /// tenant's data caches. The recovery path for a **dead** session — an
    /// expired/revoked refresh token (surfaced as [`AuthError::InvalidGrant`],
    /// re-mapped to [`AuthError::RefreshTokenMissing`] after the stale token is
    /// purged) or a missing one — which the silent [`Self::refresh_session`]
    /// can't fix, sparing the user a full sign-out/sign-in (the latter would
    /// also wipe the cached lists + audit run). It is also the step-up for the
    /// Graph read scopes: a tenant-wide MFA or sign-in-frequency policy fails
    /// `refresh_session` with [`AuthError::InteractionRequired`], and this very
    /// round trip is what satisfies it.
    ///
    /// Runs one browser round trip with `prompt=login` (forcing a fresh
    /// credential entry — the right behaviour for a revoked session) pinned to
    /// the current account via `login_hint`. Like [`Self::consent_for_scopes`],
    /// it refuses to cache a token for a different identity: re-authenticating
    /// as another tenant/account would let that operator read this session's
    /// tenant-keyed data caches, so a mismatch errors and the user is told to
    /// Sign Out to switch accounts.
    ///
    /// Takes the full [`TenantContext`] rather than a bare id because the
    /// `InvalidGrant` that sends the user here purges the `known_tenants` entry
    /// (see `Self::access_token_inner`), so the caller — which still holds the
    /// context — must supply the `login_hint`/identity to match against. While
    /// the tenant is registered, the registration says who is signed in: a
    /// context for another account is refused before the browser opens.
    pub async fn reauthenticate(&self, tenant: &TenantContext) -> Result<SignInOutcome> {
        // Re-auth keeps the session: no bump, but a sign-out that lands during
        // the browser round trip still wins. Nor does it switch a registered
        // tenant's account. Once a dead-session purge removed the registration
        // there is none to compare, and the caller's context is taken on trust
        // (a known gap: closing it needs a tombstone of the purged account).
        let fence = {
            let registry = self.known_tenants.lock();
            if held_by_another_account(&registry, tenant) {
                return Err(AuthError::Authorization(
                    "re-authentication was asked for an account other than the one signed in — use Sign Out to switch"
                        .into(),
                ));
            }
            self.session_epoch()
        };
        let initial_scopes = self.default_graph_read_scopes();
        // This is the Graph read scopes' step-up too, so it meets what Graph
        // was last challenged for.
        let challenge = self.unmet_challenge(&tenant.tenant_id, &initial_scopes, fence);
        let flow = self
            .run_auth_code_flow(
                &initial_scopes,
                "login",
                tenant.username.as_deref(),
                true,
                challenge.as_ref(),
            )
            .await;
        self.challenge_spent(&tenant.tenant_id, &initial_scopes, challenge, fence, &flow);
        let (token, claims) = flow?;

        // Defense-in-depth (mirrors `consent_for_scopes`): a login screen can
        // switch tenant/account even with a login_hint.
        ensure_same_identity(&claims, tenant, "re-authentication")?;

        // Restores the (validated) context — a prior `InvalidGrant` removed it,
        // and `tenant_context()` and every token lookup read `known_tenants` —
        // with the token, under the fence: a sign-out that landed meanwhile is
        // not undone by re-registering a tenant whose tokens it swept, and an
        // account that claimed the tenant meanwhile keeps it.
        self.store_token_outcome(
            tenant,
            &initial_scopes,
            &initial_scopes,
            true,
            RefreshTokenSave::Required,
            fence,
            Registration::Claim,
            token,
        )
        .await?;
        Ok(SignInOutcome {
            tenant: tenant.clone(),
        })
    }

    /// Synchronous lookup of a single signed-in tenant's context; `None` if that
    /// tenant has not signed in this session. Used by client factories that
    /// need the account (e.g. the admin UPN for the Exchange `X-AnchorMailbox`)
    /// without awaiting.
    pub fn tenant_context(&self, tenant_id: &str) -> Option<TenantContext> {
        self.known_tenants.lock().get(tenant_id).cloned()
    }
}

/// Keyring delete on the blocking pool — the same per-chunk OS round trips as
/// save/load, and it takes `CHUNK_SET_LOCK`, so never inline on a tokio worker.
async fn delete_refresh_token_off_worker(tenant_id: &str, account_oid: &str) -> Result<()> {
    let (t, oid) = (tenant_id.to_string(), account_oid.to_string());
    tokio::task::spawn_blocking(move || delete_refresh_token(&t, &oid))
        .await
        .map_err(|e| AuthError::Keyring(format!("keyring delete task failed: {e}")))?
}

/// The context a restored session runs under: `remembered`, with the profile
/// names taken from the refresh's id token when it returned one (a claim the
/// token omits keeps the stored value). The token must be for the remembered
/// tenant and account — anything else is refused (`Authorization`), never
/// re-labelled — and one that does not parse is refused too, as the
/// interactive flows refuse it: its identity is unknown. No id token at all
/// leaves the stored names standing.
fn restored_context(
    remembered: &TenantContext,
    claims: Option<Result<IdClaims>>,
) -> Result<TenantContext> {
    let Some(claims) = claims else {
        return Ok(remembered.clone());
    };
    let claims = claims?;
    ensure_same_identity(&claims, remembered, "session restore")?;
    Ok(TenantContext {
        username: claims
            .preferred_username
            .clone()
            .or_else(|| remembered.username.clone()),
        display_name: claims
            .name
            .clone()
            .or_else(|| remembered.display_name.clone()),
        ..remembered.clone()
    })
}

/// Whether `registry` holds `tenant`'s tenant for a different account — whose
/// session a flow that keeps the epoch must not touch.
fn held_by_another_account(
    registry: &HashMap<String, TenantContext>,
    tenant: &TenantContext,
) -> bool {
    registry
        .get(&tenant.tenant_id)
        .is_some_and(|live| live.account_oid != tenant.account_oid)
}

/// Refuses a token minted for a different identity than the session's. A
/// consent/login screen can switch tenant or account even with a
/// `login_hint`; caching such a token would cross this session's tenant-keyed
/// data caches with another operator's view. One implementation for every
/// interactive post-sign-in flow, so a future one can't check `tid` but forget
/// `oid`. (`sign_in` has a different contract — a tid-only match against the
/// *configured* tenant — and stays separate.) `action` names the flow in the
/// error ("consent", "re-authentication").
fn ensure_same_identity(claims: &IdClaims, tenant: &TenantContext, action: &str) -> Result<()> {
    if claims.tid.as_deref() != Some(tenant.tenant_id.as_str()) {
        return Err(AuthError::Authorization(format!(
            "{action} completed for a different tenant — use Sign Out to switch"
        )));
    }
    if claims.oid.as_deref() != Some(tenant.account_oid.as_str()) {
        return Err(AuthError::Authorization(format!(
            "{action} completed with a different account — use Sign Out to switch"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token_cache::save_refresh_token;
    use crate::token_cache::{fail_next_keyring_op, init_mock_keyring};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// An auth service for `tenant` whose token endpoint points at `auth_root`
    /// (a mock server), with no session yet.
    fn fresh_service(
        auth_root: String,
        tenant: &str,
        open_browser: BrowserOpener,
    ) -> EntraAuthService {
        init_mock_keyring();
        EntraAuthService {
            client_id: "client".into(),
            // The same canonicalisation `new` applies.
            tenant_id: canonical_tenant_id(tenant),
            auth_root,
            cloud: CloudEnvironment::Commercial,
            cache: TokenCache::new(),
            refresh_locks: Mutex::new(HashMap::new()),
            known_tenants: Mutex::new(HashMap::new()),
            session_epoch: Arc::new(AtomicU64::new(1)),
            unmet_challenges: Mutex::new(HashMap::new()),
            // The production client, so its redirect policy is under test.
            http: token_http_client(),
            open_browser,
            browser_fallback: Mutex::new(None),
            interactive_cancel: tokio::sync::Notify::new(),
            ensure_store: ensure_keyring_store,
        }
    }

    /// The silent paths never reach for a browser; one that does is a bug.
    fn no_browser() -> BrowserOpener {
        Box::new(|_| panic!("a silent path must not open a browser"))
    }

    /// Builds an auth service whose token endpoint points at `auth_root` (a mock
    /// server), already "signed in" to `tenant` with a stored refresh token.
    fn signed_in_service(auth_root: String, tenant: &str, oid: &str) -> EntraAuthService {
        let svc = fresh_service(auth_root, tenant, no_browser());
        save_refresh_token(tenant, oid, "stored-refresh-token").unwrap();
        svc.known_tenants.lock().insert(
            tenant.into(),
            TenantContext {
                tenant_id: tenant.into(),
                account_oid: oid.into(),
                username: None,
                display_name: None,
            },
        );
        svc
    }

    #[test]
    fn refresh_locks_are_keyed_per_tenant_and_scope_set() {
        let svc = signed_in_service("http://localhost".into(), "t1", "oid-1");
        let a1 = svc.refresh_lock_for("t1", &["b".into(), "a".into()]);
        // Same scope set, different order → canonical key → the same lock.
        let a2 = svc.refresh_lock_for("t1", &["a".into(), "b".into()]);
        // A different scope set or tenant gets its own lock, so those refreshes
        // proceed concurrently rather than serializing behind this one.
        let other_scope = svc.refresh_lock_for("t1", &["c".into()]);
        let other_tenant = svc.refresh_lock_for("t2", &["a".into(), "b".into()]);
        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &other_scope));
        assert!(!Arc::ptr_eq(&a1, &other_tenant));
    }

    async fn mount_token_error(server: &MockServer, tenant: &str, body: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(400).set_body_json(body))
            .mount(server)
            .await;
    }

    /// An unsigned id token carrying the given claims — the shape
    /// `wire::parse_id_token` reads (it never checks the signature segment).
    fn id_token(tid: &str, oid: Option<&str>, nonce: &str) -> String {
        let mut claims = serde_json::json!({
            "tid": tid,
            "nonce": nonce,
            "preferred_username": "ada@contoso.com",
            "name": "Ada",
        });
        if let Some(oid) = oid {
            claims["oid"] = oid.into();
        }
        format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    /// Stands in for the system browser: reads the loopback `redirect_uri`,
    /// `state` and `nonce` from the authorize URL, records the nonce for the
    /// mock `/token`, and delivers the redirect the way Entra would. Counts its
    /// calls in `opened`.
    fn redirecting_opener(
        nonce_slot: Arc<Mutex<Option<String>>>,
        opened: Arc<AtomicUsize>,
    ) -> BrowserOpener {
        Box::new(move |url: &str| {
            opened.fetch_add(1, Ordering::SeqCst);
            let query: HashMap<String, String> = url::Url::parse(url)
                .unwrap()
                .query_pairs()
                .into_owned()
                .collect();
            *nonce_slot.lock() = query.get("nonce").cloned();
            let redirect = query["redirect_uri"].clone();
            // A CSRF token is base64url, so it needs no URL encoding.
            let state = query["state"].clone();
            tokio::spawn(async move {
                let mut socket =
                    tokio::net::TcpStream::connect(redirect.trim_start_matches("http://"))
                        .await
                        .unwrap();
                let request =
                    format!("GET /?code=test-code&state={state} HTTP/1.1\r\nHost: x\r\n\r\n");
                socket.write_all(request.as_bytes()).await.unwrap();
                let mut response = Vec::new();
                let _ = socket.read_to_end(&mut response).await;
            });
            Ok(())
        })
    }

    /// Mounts the interactive code redemption at the CONFIGURED tenant's
    /// authority, answering with an id token for `tid`/`oid`. The nonce is the
    /// one the opener saw in the authorize URL unless `forged_nonce` is set.
    async fn mount_interactive_token(
        server: &MockServer,
        configured_tenant: &str,
        tid: &str,
        oid: Option<&str>,
        forged_nonce: Option<&str>,
        nonce_slot: Arc<Mutex<Option<String>>>,
    ) {
        Mock::given(method("POST"))
            .and(path(format!("/{configured_tenant}/oauth2/v2.0/token")))
            .respond_with(interactive_token_response(
                tid,
                oid,
                forged_nonce,
                nonce_slot,
            ))
            .mount(server)
            .await;
    }

    /// The code-redemption response `mount_interactive_token` serves, for a
    /// test that needs its own matchers on the same mock.
    fn interactive_token_response(
        tid: &str,
        oid: Option<&str>,
        forged_nonce: Option<&str>,
        nonce_slot: Arc<Mutex<Option<String>>>,
    ) -> impl wiremock::Respond + use<> {
        let (tid, oid) = (tid.to_string(), oid.map(str::to_string));
        let forged_nonce = forged_nonce.map(str::to_string);
        move |_: &wiremock::Request| {
            let nonce = forged_nonce
                .clone()
                .or_else(|| nonce_slot.lock().clone())
                .expect("the browser was opened before the code was redeemed");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "interactive-at",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "rt-interactive",
                "id_token": id_token(&tid, oid.as_deref(), &nonce),
            }))
        }
    }

    /// Wraps an opener so the authorize URL it was handed can be inspected.
    fn recording_opener(
        inner: BrowserOpener,
        url_slot: Arc<Mutex<Option<String>>>,
    ) -> BrowserOpener {
        Box::new(move |url: &str| {
            *url_slot.lock() = Some(url.to_string());
            inner(url)
        })
    }

    /// The query of the authorize URL a recording opener saw.
    fn recorded_query(url_slot: &Mutex<Option<String>>) -> HashMap<String, String> {
        let url = url_slot.lock().clone().expect("the browser was opened");
        url::Url::parse(&url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    /// A service for `tenant` wired to the redirecting opener, plus the shared
    /// nonce slot and call counter.
    fn interactive_service(
        auth_root: String,
        tenant: &str,
    ) -> (
        EntraAuthService,
        Arc<Mutex<Option<String>>>,
        Arc<AtomicUsize>,
    ) {
        let nonce_slot = Arc::new(Mutex::new(None));
        let opened = Arc::new(AtomicUsize::new(0));
        let svc = fresh_service(
            auth_root,
            tenant,
            redirecting_opener(nonce_slot.clone(), opened.clone()),
        );
        (svc, nonce_slot, opened)
    }

    fn stored_token(tenant: &str, oid: &str) -> Option<String> {
        load_refresh_token(tenant, oid)
            .unwrap()
            .map(|t| t.as_str().to_string())
    }

    /// Waits until the mock token endpoint has received a request: the point
    /// a race test lands its interleaved step at, while a delayed response
    /// holds the flow under test mid-POST.
    async fn until_a_token_request_arrives(server: &MockServer) {
        for _ in 0..200 {
            if !server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("no token request arrived");
    }

    #[tokio::test]
    async fn sign_in_caches_the_read_token_and_registers_the_tenant() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("signin-ok-tenant", "signin-ok-oid");
        let (svc, nonce, _) = interactive_service(server.uri(), tenant);
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce).await;

        let outcome = svc.sign_in().await.unwrap();

        assert_eq!(outcome.tenant.account_oid, oid);
        let context = svc.tenant_context(tenant).expect("tenant registered");
        assert_eq!(context.account_oid, oid);
        assert_eq!(context.username.as_deref(), Some("ada@contoso.com"));
        assert_eq!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .expect("read token cached")
                .token,
            "interactive-at"
        );
        assert_eq!(stored_token(tenant, oid).as_deref(), Some("rt-interactive"));
    }

    /// An operator-typed uppercase GUID signs in against Entra's lowercase
    /// `tid`, and the session registers under the tid spelling.
    #[tokio::test]
    async fn sign_in_accepts_an_uppercase_configured_tenant() {
        let server = MockServer::start().await;
        let (tid, oid) = ("5a0e3c1d-9b7f-4e2a-8c6d-1f2e3d4c5b6a", "signin-upper-oid");
        let (svc, nonce, _) = interactive_service(server.uri(), &tid.to_ascii_uppercase());
        // The authority is built from the canonical (lowercase) tenant.
        mount_interactive_token(&server, tid, tid, Some(oid), None, nonce).await;

        let outcome = svc.sign_in().await.unwrap();

        assert_eq!(outcome.tenant.tenant_id, tid);
        assert!(svc.tenant_context(tid).is_some());
        assert_eq!(stored_token(tid, oid).as_deref(), Some("rt-interactive"));
    }

    #[test]
    fn new_stores_the_canonical_tenant() {
        let svc = EntraAuthService::new("c", " 5A0E3C1D-9B7F-4E2A-8C6D-1F2E3D4C5B6A ");
        assert_eq!(svc.tenant_id, "5a0e3c1d-9b7f-4e2a-8c6d-1f2e3d4c5b6a");
    }

    #[tokio::test]
    async fn sign_in_rejects_a_token_for_another_tenant() {
        let server = MockServer::start().await;
        let (tenant, other, oid) = ("signin-tid-tenant", "signin-tid-other", "signin-tid-oid");
        let (svc, nonce, _) = interactive_service(server.uri(), tenant);
        mount_interactive_token(&server, tenant, other, Some(oid), None, nonce).await;

        let result = svc.sign_in().await;

        assert!(
            matches!(&result, Err(AuthError::TokenExchange(m)) if m.contains("does not match")),
            "{:?}",
            result.err()
        );
        // Nothing of the foreign token was kept anywhere.
        assert!(svc.known_tenants.lock().is_empty());
        let read = svc.default_graph_read_scopes();
        assert!(svc.cache.get(tenant, &read, true).is_none());
        assert!(svc.cache.get(other, &read, true).is_none());
        assert_eq!(stored_token(other, oid), None);
        assert_eq!(stored_token(tenant, oid), None);
    }

    #[tokio::test]
    async fn sign_in_rejects_an_id_token_with_the_wrong_nonce() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("signin-nonce-tenant", "signin-nonce-oid");
        let (svc, nonce, _) = interactive_service(server.uri(), tenant);
        mount_interactive_token(&server, tenant, tenant, Some(oid), Some("forged"), nonce).await;

        let result = svc.sign_in().await;

        assert!(
            matches!(&result, Err(AuthError::TokenExchange(m)) if m == "id_token nonce mismatch"),
            "{:?}",
            result.err()
        );
        assert!(svc.known_tenants.lock().is_empty());
        assert!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .is_none()
        );
        assert_eq!(stored_token(tenant, oid), None);
    }

    #[tokio::test]
    async fn sign_in_rejects_an_id_token_without_oid() {
        let server = MockServer::start().await;
        let tenant = "signin-no-oid-tenant";
        let (svc, nonce, _) = interactive_service(server.uri(), tenant);
        mount_interactive_token(&server, tenant, tenant, None, None, nonce).await;

        let result = svc.sign_in().await;

        assert!(
            matches!(&result, Err(AuthError::TokenExchange(m)) if m == "id token missing oid"),
            "{:?}",
            result.err()
        );
        assert!(svc.known_tenants.lock().is_empty());
        assert!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .is_none()
        );
    }

    #[tokio::test]
    async fn sign_in_refuses_a_domain_tenant_before_opening_the_browser() {
        let server = MockServer::start().await;
        let (svc, _, opened) = interactive_service(server.uri(), "contoso.onmicrosoft.com");

        let result = svc.sign_in().await;

        assert!(
            matches!(&result, Err(AuthError::TokenExchange(m)) if m.contains("GUID")),
            "{:?}",
            result.err()
        );
        assert_eq!(
            opened.load(Ordering::SeqCst),
            0,
            "no wasted browser round trip"
        );
        assert!(svc.known_tenants.lock().is_empty());
    }

    /// No credential store (Linux without a Secret Service) used to surface
    /// only after the browser round trip, when the refresh token could not be
    /// saved. It is knowable before: the browser is never opened.
    #[tokio::test]
    async fn sign_in_without_a_credential_store_fails_before_opening_the_browser() {
        let mut svc = fresh_service("http://localhost".into(), "no-store-tenant", no_browser());
        svc.ensure_store = || Err(AuthError::KeyringUnavailable("no session bus".into()));

        let result = svc.sign_in().await;

        assert!(
            matches!(&result, Err(AuthError::KeyringUnavailable(m)) if m == "no session bus"),
            "{:?}",
            result.err()
        );
        assert!(svc.known_tenants.lock().is_empty());
    }

    #[tokio::test]
    async fn consent_as_a_different_account_is_rejected_and_the_cache_untouched() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("consent-id-tenant", "consent-id-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let nonce_slot = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce_slot.clone(), Arc::new(AtomicUsize::new(0)));
        mount_interactive_token(
            &server,
            tenant,
            tenant,
            Some("someone-else"),
            None,
            nonce_slot,
        )
        .await;
        let scopes = vec!["https://management.azure.com/.default".to_string()];

        let result = svc.consent_for_scopes(tenant, &scopes).await;

        assert!(
            matches!(result, Err(AuthError::Authorization(_))),
            "{:?}",
            result.err()
        );
        assert!(svc.cache.get(tenant, &scopes, false).is_none());
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        assert!(svc.tenant_context(tenant).is_some());
    }

    #[tokio::test]
    async fn reauthenticate_restores_the_tenant_only_after_validation() {
        let context = |tenant: &str, oid: &str| TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada@contoso.com".into()),
            display_name: None,
        };

        // Same account: the session comes back (a dead grant had removed it).
        let server = MockServer::start().await;
        let (tenant, oid) = ("reauth-ok-tenant", "reauth-ok-oid");
        let mut svc = relaunched_service(server.uri(), tenant, oid);
        let nonce_slot = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce_slot.clone(), Arc::new(AtomicUsize::new(0)));
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce_slot).await;

        svc.reauthenticate(&context(tenant, oid)).await.unwrap();

        assert!(svc.tenant_context(tenant).is_some());
        assert_eq!(stored_token(tenant, oid).as_deref(), Some("rt-interactive"));

        // Another account at the login screen: refused, and not re-registered.
        let server = MockServer::start().await;
        let (tenant, oid) = ("reauth-other-tenant", "reauth-other-oid");
        let mut svc = relaunched_service(server.uri(), tenant, oid);
        let nonce_slot = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce_slot.clone(), Arc::new(AtomicUsize::new(0)));
        mount_interactive_token(
            &server,
            tenant,
            tenant,
            Some("someone-else"),
            None,
            nonce_slot,
        )
        .await;

        let result = svc.reauthenticate(&context(tenant, oid)).await;

        assert!(
            matches!(result, Err(AuthError::Authorization(_))),
            "{:?}",
            result.err()
        );
        assert!(svc.tenant_context(tenant).is_none());
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
    }

    /// The registration, not the caller's context, says who is signed in: a
    /// re-authentication handed another account's context while this one is
    /// live is refused before the browser opens. It used to run, and the
    /// other account's completed round trip replaced the live session's
    /// registration and read token under its tenant-keyed data caches.
    #[tokio::test]
    async fn reauthenticate_refuses_a_context_for_another_signed_in_account() {
        let server = MockServer::start().await;
        let (tenant, live, other) = (
            "reauth-registry-tenant",
            "reauth-registry-live-oid",
            "reauth-registry-other-oid",
        );
        let mut svc = signed_in_service(server.uri(), tenant, live);
        let (nonce, opened) = (Arc::new(Mutex::new(None)), Arc::new(AtomicUsize::new(0)));
        svc.open_browser = redirecting_opener(nonce.clone(), opened.clone());
        // Were the browser opened, the other account would complete it.
        mount_interactive_token(&server, tenant, tenant, Some(other), None, nonce).await;
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            fresh_token("live-read", &read),
        );
        let other_context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: other.into(),
            username: Some("other@contoso.com".into()),
            display_name: None,
        };

        let result = svc.reauthenticate(&other_context).await;

        assert!(
            matches!(result, Err(AuthError::Authorization(_))),
            "{:?}",
            result.err()
        );
        assert_eq!(opened.load(Ordering::SeqCst), 0, "no browser round trip");
        assert_eq!(
            svc.tenant_context(tenant).map(|t| t.account_oid).as_deref(),
            Some(live)
        );
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "live-read"
        );
        assert_eq!(stored_token(tenant, other), None);
        assert_eq!(
            stored_token(tenant, live).as_deref(),
            Some("stored-refresh-token")
        );
    }

    /// The registered account's own context re-authenticates in place, as the
    /// Refresh token lever's fallback does while the session is still
    /// registered (a Graph step-up): only another account is refused.
    #[tokio::test]
    async fn reauthenticate_runs_for_the_registered_account() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("reauth-live-tenant", "reauth-live-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let nonce = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0)));
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce).await;
        let context = svc.tenant_context(tenant).unwrap();

        svc.reauthenticate(&context).await.unwrap();

        assert_eq!(svc.tenant_context(tenant), Some(context));
        assert_eq!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .unwrap()
                .token,
            "interactive-at"
        );
        assert_eq!(stored_token(tenant, oid).as_deref(), Some("rt-interactive"));
    }

    /// Another account claims the tenant while a re-authentication's browser
    /// round trip is open: nothing was registered to check when it started (a
    /// dead-session purge), and nothing moves the epoch (a restore, or a
    /// second re-authentication). The round trip lands nothing over that
    /// session — neither its token in the read slot nor its context.
    #[tokio::test]
    async fn a_reauthentication_lands_nothing_over_an_account_that_claimed_the_tenant() {
        use wiremock::Respond as _;
        let server = MockServer::start().await;
        let (tenant, oid, other) = (
            "reauth-claimed-tenant",
            "reauth-claimed-oid",
            "reauth-claimed-other-oid",
        );
        let mut svc = relaunched_service(server.uri(), tenant, oid);
        let nonce = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0)));
        let redeem = interactive_token_response(tenant, Some(oid), None, nonce);
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(move |req: &wiremock::Request| {
                redeem
                    .respond(req)
                    .set_delay(std::time::Duration::from_millis(300))
            })
            .mount(&server)
            .await;
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada@contoso.com".into()),
            display_name: None,
        };
        let claimant = TenantContext {
            account_oid: other.into(),
            ..context.clone()
        };
        let read = svc.default_graph_read_scopes();
        let another_account_claims_the_tenant = async {
            until_a_token_request_arrives(&server).await;
            svc.known_tenants.lock().insert(tenant.into(), claimant);
            svc.cache.put(
                tenant.to_string(),
                &read,
                true,
                fresh_token("claimant-read", &read),
            );
        };

        let (result, ()) = tokio::join!(
            svc.reauthenticate(&context),
            another_account_claims_the_tenant
        );

        assert!(
            matches!(result, Err(AuthError::NotSignedIn)),
            "{:?}",
            result.err()
        );
        assert_eq!(
            svc.tenant_context(tenant).map(|t| t.account_oid).as_deref(),
            Some(other)
        );
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "claimant-read"
        );
        // N11: its refresh token reached the keyring before the refusal; the
        // refusal takes it back out instead of leaving it under its own entry.
        assert_eq!(stored_token(tenant, oid), None);
    }

    /// N11: a refused flow takes back only the refresh token it wrote. A newer
    /// one under the same entry (a sign-in of the same account that landed
    /// meanwhile) is kept, and nothing written means nothing removed.
    #[tokio::test]
    async fn a_refused_store_takes_back_only_its_own_refresh_token() {
        init_mock_keyring();
        let (tenant, oid) = ("refused-store-tenant", "refused-store-oid");
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: None,
            display_name: None,
        };

        save_refresh_token(tenant, oid, "rt-newer-sign-in").unwrap();
        EntraAuthService::discard_refused_refresh(
            &context,
            Some(Zeroizing::new("rt-refused".into())),
        )
        .await;
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("rt-newer-sign-in")
        );

        EntraAuthService::discard_refused_refresh(&context, None).await;
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("rt-newer-sign-in")
        );

        save_refresh_token(tenant, oid, "rt-refused").unwrap();
        EntraAuthService::discard_refused_refresh(
            &context,
            Some(Zeroizing::new("rt-refused".into())),
        )
        .await;
        assert_eq!(stored_token(tenant, oid), None);
    }

    /// A silent refresh (`Registration::Keep`) took its account from the
    /// registration and never writes one. If the registration changes while
    /// its POST is in flight, with no epoch move (a dead-session purge, then
    /// perhaps another account's re-authentication or restore), it lands
    /// nothing over the change: an account that claimed the tenant keeps its
    /// session and its token, and a purged session is never re-registered.
    #[tokio::test]
    async fn a_silent_refresh_never_registers_nor_lands_on_another_account() {
        for claimed in [true, false] {
            let server = MockServer::start().await;
            let tenant = format!("keep-mode-{claimed}");
            let (tenant, oid) = (tenant.as_str(), "keep-mode-oid");
            Mock::given(method("POST"))
                .and(path(format!("/{tenant}/oauth2/v2.0/token")))
                .respond_with(
                    token_ok("straggler").set_delay(std::time::Duration::from_millis(300)),
                )
                .mount(&server)
                .await;
            let svc = signed_in_service(server.uri(), tenant, oid);
            let arm = arm_scopes();
            let claimant = TenantContext {
                account_oid: "keep-mode-claimant-oid".into(),
                ..svc.tenant_context(tenant).unwrap()
            };
            let registration_changes = async {
                until_a_token_request_arrives(&server).await;
                let mut registry = svc.known_tenants.lock();
                svc.cache.invalidate_tenant(tenant);
                registry.remove(tenant);
                if claimed {
                    svc.cache.put(
                        tenant.to_string(),
                        &arm,
                        false,
                        fresh_token("claimant-arm", &arm),
                    );
                    registry.insert(tenant.into(), claimant);
                }
            };

            let (result, ()) = tokio::join!(
                svc.access_token_for_scopes(tenant, &arm),
                registration_changes
            );

            let registered = svc.tenant_context(tenant).map(|t| t.account_oid);
            if claimed {
                assert!(matches!(result, Err(AuthError::NotSignedIn)), "{result:?}");
                assert_eq!(registered.as_deref(), Some("keep-mode-claimant-oid"));
                assert_eq!(
                    svc.cache.get(tenant, &arm, false).unwrap().token,
                    "claimant-arm"
                );
            } else {
                assert_eq!(registered, None, "a refresh re-registered a purged session");
            }
        }
    }

    #[tokio::test]
    async fn sign_out_keeps_the_whole_session_when_the_keyring_delete_fails() {
        let (tenant, oid) = ("signout-tenant", "signout-oid");
        let svc = signed_in_service("http://localhost".into(), tenant, oid);
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            AccessToken {
                token: "cached".into(),
                expires_at: Timestamp::now() + SignedDuration::from_secs(3600),
                scopes: read.clone(),
            },
        );
        let context = svc.tenant_context(tenant).unwrap();
        let epoch = svc.session_epoch();
        fail_next_keyring_op(tenant, oid, 0);

        // A locked credential store: nothing is cleared, so "you are still
        // signed in" is true and the next launch has nothing stale to restore.
        // The session epoch stays too, so every live client keeps minting.
        let result = svc.sign_out(&context).await;
        assert!(matches!(result, Err(AuthError::Keyring(_))), "{result:?}");
        assert_eq!(
            svc.session_epoch(),
            epoch,
            "a failed sign-out moves no epoch"
        );
        assert!(svc.tenant_context(tenant).is_some());
        assert!(svc.cache.get(tenant, &read, true).is_some());
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );

        // The retry succeeds and clears all three, and moves the epoch.
        svc.sign_out(&context).await.unwrap();
        assert!(svc.session_epoch() > epoch);
        assert!(svc.tenant_context(tenant).is_none());
        assert!(svc.cache.get(tenant, &read, true).is_none());
        assert_eq!(stored_token(tenant, oid), None);
    }

    /// Sign-out ends the session the registry holds, whatever context it is
    /// handed. A context naming another account used to delete that
    /// account's (absent) keyring entry and unregister the live session,
    /// leaving its refresh token on disk with nothing to address it again.
    /// With nothing registered (after a dead-session purge), the handed
    /// context is all there is.
    #[tokio::test]
    async fn sign_out_deletes_the_registered_accounts_token_not_the_callers() {
        let (tenant, live, other) = (
            "signout-registry-tenant",
            "signout-registry-live-oid",
            "signout-registry-other-oid",
        );
        let svc = signed_in_service("http://localhost".into(), tenant, live);
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            fresh_token("live-read", &read),
        );
        let stale = TenantContext {
            tenant_id: tenant.into(),
            account_oid: other.into(),
            username: None,
            display_name: None,
        };

        svc.sign_out(&stale).await.unwrap();

        assert_eq!(stored_token(tenant, live), None, "the live account's token");
        assert!(svc.tenant_context(tenant).is_none());
        assert!(svc.cache.get(tenant, &read, true).is_none());

        let (tenant, oid) = ("signout-purged-tenant", "signout-purged-oid");
        let svc = relaunched_service("http://localhost".into(), tenant, oid);
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: None,
            display_name: None,
        };

        svc.sign_out(&context).await.unwrap();

        assert_eq!(stored_token(tenant, oid), None);
    }

    /// Sign-out sweeps only under its own epoch move. A sign-in that lands
    /// between its keyring delete and its sweep has moved the epoch again,
    /// swept the tenant itself and registered its own session, which the sweep
    /// used to drop: a fresh sign-in left unregistered, its read token gone.
    /// (The delete runs on the blocking pool, so the interleaving is staged
    /// step by step: no wiremock gate can hold a flow between the two.)
    #[tokio::test]
    async fn a_sign_in_that_lands_during_sign_out_keeps_its_session() {
        let (tenant, oid) = ("signout-overtaken-tenant", "signout-overtaken-oid");
        let svc = signed_in_service("http://localhost".into(), tenant, oid);
        let read = svc.default_graph_read_scopes();
        // The move `sign_out`'s keyring delete makes.
        let bumped = svc.bump_session_epoch();
        // A sign-in lands: its sweep and move, then its store.
        let newer = TenantContext {
            account_oid: "signed-in-oid".into(),
            ..svc.tenant_context(tenant).unwrap()
        };
        {
            let mut registry = svc.known_tenants.lock();
            svc.cache.invalidate_tenant(tenant);
            registry.remove(tenant);
            svc.bump_session_epoch();
            svc.cache.put(
                tenant.to_string(),
                &read,
                true,
                fresh_token("signed-in-read", &read),
            );
            registry.insert(tenant.into(), newer);
        }

        svc.sweep_after_sign_out(tenant, bumped);

        assert_eq!(
            svc.tenant_context(tenant).map(|t| t.account_oid).as_deref(),
            Some("signed-in-oid")
        );
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "signed-in-read"
        );

        // With its own move still the latest, the same sweep ends the session.
        let bumped = svc.bump_session_epoch();
        svc.sweep_after_sign_out(tenant, bumped);
        assert!(svc.tenant_context(tenant).is_none());
        assert!(svc.cache.get(tenant, &read, true).is_none());
    }

    /// `sign_out` hands its sweep the epoch its own keyring delete moved to.
    /// A fresh read there would always be current, so the sweep would drop a
    /// sign-in that landed in between, yet every behavioural test would pass
    /// (the staged one above calls the sweep itself). This pins the hand-off.
    #[test]
    fn sign_out_fences_its_sweep_on_its_own_bump() {
        // Normalised so a CRLF checkout (the Windows CI leg) matches the `\n` patterns.
        let source = include_str!("mod.rs").replace("\r\n", "\n");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let (_, body) = production
            .split_once("pub async fn sign_out(")
            .expect("sign_out");
        let (body, _) = body.split_once("\n    }\n").expect("the end of sign_out");
        let code = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            code.contains("let bumped = tokio::task::spawn_blocking(")
                && code.contains("fetch_add(1, Ordering::SeqCst) + 1"),
            "sign_out binds the epoch its keyring delete moved to as `bumped`"
        );
        assert!(
            code.contains("self.sweep_after_sign_out(&tenant.tenant_id, bumped)"),
            "sign_out fences its sweep on `bumped`"
        );
        assert!(
            !code.contains("session_epoch()"),
            "sign_out reads no fresh epoch: its sweep is fenced on its own move"
        );
    }

    /// The re-authentication lands while the old token's refresh is still in
    /// flight: the old token is rejected, the newer one is kept — and used,
    /// once, instead of reporting the live session dead.
    #[tokio::test]
    async fn invalid_grant_keeps_a_token_stored_during_the_refresh_and_retries_with_it() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("superseded-tenant", "superseded-oid");
        let (t, o) = (tenant.to_string(), oid.to_string());
        // The retry carries the newer token: it succeeds.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains("rt-reauthed"))
            .respond_with(token_ok("after-reauth"))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        // The first POST (the old token): the responder stores the new token
        // as a `reauthenticate` would, then rejects the old one.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(move |_: &wiremock::Request| {
                save_refresh_token(&t, &o, "rt-reauthed").unwrap();
                ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": "invalid_grant",
                    "error_description": "AADSTS70000: refresh token expired"
                }))
            })
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let token = svc
            .access_token_for_scopes(tenant, &["https://management.azure.com/.default".into()])
            .await
            .unwrap();

        assert_eq!(token.token, "after-reauth");
        assert_eq!(stored_token(tenant, oid).as_deref(), Some("rt-reauthed"));
        assert!(svc.tenant_context(tenant).is_some());
        server.verify().await;
    }

    /// The token was replaced while the refresh was in flight AND the session
    /// moved on (a sign-in or a sign-out landed during the POST): the newer
    /// token is a newer session's, whose store would refuse anything this
    /// refresh minted. So no retry — `NotSignedIn` after one POST — and the
    /// newer token and the registration are left to that session.
    #[tokio::test]
    async fn a_superseded_refresh_does_not_retry_into_a_newer_session() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("superseded-moved-tenant", "superseded-moved-oid");
        let svc = signed_in_service(server.uri(), tenant, oid);
        // The newer token is never sent.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains("rt-newer-session"))
            .respond_with(token_ok("minted-for-the-newer-session"))
            .with_priority(1)
            .expect(0)
            .mount(&server)
            .await;
        // The first POST: the epoch moves and a newer token is stored, as a
        // sign-in landing meanwhile would, then the old token is rejected.
        let (t, o) = (tenant.to_string(), oid.to_string());
        let epoch = Arc::clone(&svc.session_epoch);
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(move |_: &wiremock::Request| {
                epoch.fetch_add(1, Ordering::SeqCst);
                save_refresh_token(&t, &o, "rt-newer-session").unwrap();
                ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": "invalid_grant",
                    "error_description": "AADSTS70000: refresh token expired"
                }))
            })
            .expect(1)
            .mount(&server)
            .await;

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(matches!(result, Err(AuthError::NotSignedIn)), "{result:?}");
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("rt-newer-session")
        );
        assert!(svc.tenant_context(tenant).is_some());
        server.verify().await;
    }

    /// The retry is bounded: the newer token rejected too ends it. Still the
    /// stored one, the session is dead and purged as usual; replaced again
    /// meanwhile, the third token is kept for the next refresh. Either way two
    /// POSTs, never a third.
    #[tokio::test]
    async fn a_retried_refresh_that_is_rejected_again_is_not_retried_again() {
        let rejected = || {
            ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS70000: refresh token expired"
            }))
        };
        for (case, third) in [("purged", None), ("replaced again", Some("rt-third"))] {
            let server = MockServer::start().await;
            let tenant = format!("superseded-twice-{}", case.replace(' ', "-"));
            let (tenant, oid) = (tenant.as_str(), "superseded-twice-oid");
            // The retry, with the newer token: rejected as well.
            let (t, o) = (tenant.to_string(), oid.to_string());
            Mock::given(method("POST"))
                .and(path(format!("/{tenant}/oauth2/v2.0/token")))
                .and(wiremock::matchers::body_string_contains("rt-reauthed"))
                .respond_with(move |_: &wiremock::Request| {
                    if let Some(third) = third {
                        save_refresh_token(&t, &o, third).unwrap();
                    }
                    rejected()
                })
                .with_priority(1)
                .expect(1)
                .mount(&server)
                .await;
            // The first POST: a re-authentication stores the newer token
            // during it, then the old one is rejected.
            let (t, o) = (tenant.to_string(), oid.to_string());
            Mock::given(method("POST"))
                .and(path(format!("/{tenant}/oauth2/v2.0/token")))
                .respond_with(move |_: &wiremock::Request| {
                    save_refresh_token(&t, &o, "rt-reauthed").unwrap();
                    rejected()
                })
                .expect(1)
                .mount(&server)
                .await;
            let svc = signed_in_service(server.uri(), tenant, oid);

            let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

            assert!(
                matches!(result, Err(AuthError::RefreshTokenMissing(_))),
                "{case}: {result:?}"
            );
            assert_eq!(stored_token(tenant, oid).as_deref(), third, "{case}");
            assert_eq!(
                svc.tenant_context(tenant).is_some(),
                third.is_some(),
                "{case}"
            );
            server.verify().await;
        }
    }

    /// A silent refresh in flight when the operator signs out: its late
    /// result must store nothing — neither the rotated refresh token (which
    /// `sign_out` cleared `last_account` for, stranding it forever) nor the
    /// access token (served to the next account's writes by the cache fast
    /// path).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refresh_in_flight_across_sign_out_leaves_nothing_behind() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("signout-race-tenant", "signout-race-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "access_token": "late-at",
                        "refresh_token": "rotated-rt",
                        "expires_in": 3600,
                        "token_type": "Bearer"
                    }))
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .mount(&server)
            .await;
        let svc = Arc::new(signed_in_service(server.uri(), tenant, oid));
        let context = svc.tenant_context(tenant).unwrap();

        let refresh = {
            let svc = svc.clone();
            tokio::spawn(async move { svc.access_token_for_scopes(tenant, &arm_scopes()).await })
        };
        // Wait until the /token POST is in flight, then sign out under it.
        for _ in 0..200 {
            if !server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        svc.sign_out(&context).await.unwrap();

        let late = refresh.await.unwrap();
        assert!(matches!(late, Err(AuthError::NotSignedIn)), "{late:?}");
        assert_eq!(stored_token(tenant, oid), None);
        assert!(svc.cache.get(tenant, &arm_scopes(), false).is_none());
        assert!(svc.tenant_context(tenant).is_none());
    }

    /// A claims challenge bypasses the cache, but a token minted while this
    /// caller waited for the refresh lock is a post-challenge token already:
    /// eight challenged requests make one POST, not eight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cae_challenges_collapse_to_one_token_call() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("cae-stampede-tenant", "cae-stampede-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_ok("re-minted").set_delay(std::time::Duration::from_millis(200)))
            .expect(1)
            .mount(&server)
            .await;
        let svc = Arc::new(signed_in_service(server.uri(), tenant, oid));
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            fresh_token("revoked", &read),
        );
        let challenge = URL_SAFE_NO_PAD
            .encode(r#"{"access_token":{"nbf":{"essential":true,"value":"1700000000"}}}"#);

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (svc, read, challenge) = (svc.clone(), read.clone(), challenge.clone());
            set.spawn(async move {
                svc.access_token_for_scopes_cae("cae-stampede-tenant", &read, Some(&challenge))
                    .await
                    .map(|t| t.token.clone())
            });
        }
        let mut tokens = Vec::new();
        while let Some(joined) = set.join_next().await {
            tokens.push(joined.unwrap().unwrap());
        }

        assert_eq!(tokens.len(), 8);
        assert!(tokens.iter().all(|t| t == "re-minted"), "{tokens:?}");
        server.verify().await;
    }

    /// Every keyring call in the service runs on the blocking pool: they are
    /// OS round trips per chunk and take a blocking mutex, so an inline one
    /// parks a tokio worker (often while holding a refresh lock). The call must
    /// sit on the `spawn_blocking` line or, where rustfmt wraps the closure, the
    /// line right below it.
    #[test]
    fn keyring_calls_stay_on_the_blocking_pool() {
        let source = include_str!("mod.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let lines: Vec<&str> = production.lines().collect();
        let mut calls = 0;
        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            let calls_keyring = [
                "save_refresh_token(",
                "save_refresh_token_if(",
                "load_refresh_token(",
                "delete_refresh_token_then(",
                "delete_refresh_token(",
                "delete_refresh_token_if(",
                "delete_refresh_token_if_current(",
            ]
            .iter()
            .any(|call| line.contains(call));
            if !calls_keyring {
                continue;
            }
            calls += 1;
            let previous = idx.checked_sub(1).map_or("", |i| lines[i]);
            assert!(
                line.contains("spawn_blocking") || previous.contains("spawn_blocking"),
                "keyring call outside spawn_blocking: {}",
                line.trim()
            );
        }
        // save, load, the conditional purge and the sign-out delete.
        assert!(calls >= 4, "the scan found only {calls} keyring calls");
    }

    /// The registry is written only under the fence. A registration (an
    /// insert, an `entry`, a `get_mut`) lands only with its token, in
    /// `store_token_outcome`'s one critical section after the fence check; a
    /// removal only where its critical section checks or moves the epoch;
    /// every write goes through a guard bound from the lock, where this scan
    /// can see its critical section; and no child module touches the registry.
    /// `sign_in` used to register after the store had released the registry
    /// lock, unfenced, so a sign-out (or a second sign-in) that moved the epoch
    /// in between left a registration whose tokens it had just swept, or one
    /// account's context over the next one's token. That window held no await,
    /// so no interleaving test reaches it; this pins the shape that closes it.
    #[test]
    fn the_registry_is_written_only_under_the_fence() {
        const REGISTERS: [&str; 4] = [".insert(", ".entry(", ".get_mut(", ".extend("];
        const REMOVES: [&str; 4] = [".remove(", ".clear(", ".retain(", ".drain("];
        fn code(source: &str) -> Vec<&str> {
            source
                .split("#[cfg(test)]")
                .next()
                .unwrap()
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect()
        }
        for (file, source) in [
            ("loopback.rs", include_str!("loopback.rs")),
            ("scopes.rs", include_str!("scopes.rs")),
            ("wire.rs", include_str!("wire.rs")),
        ] {
            assert!(
                code(source)
                    .iter()
                    .all(|line| !line.contains("known_tenants")),
                "{file} touches the registry; only mod.rs may, under the fence"
            );
        }
        let production = code(include_str!("mod.rs"));
        for segment in production.join("\n").split([';', '{', '}']) {
            let chained = segment.contains("known_tenants")
                && REGISTERS
                    .iter()
                    .chain(&REMOVES)
                    .any(|w| segment.contains(w));
            assert!(
                !chained,
                "a registry write chained on the lock, with no critical section in sight: {}",
                segment.trim()
            );
        }

        let start = production
            .iter()
            .position(|line| line.contains("async fn store_token_outcome("))
            .expect("store_token_outcome");
        let end = start
            + production[start..]
                .iter()
                .position(|line| *line == "    }")
                .expect("the end of store_token_outcome");
        assert_eq!(
            production[start..end]
                .iter()
                .filter(|line| line.contains("known_tenants.lock()"))
                .count(),
            1,
            "the fence check, the cache put and the registration share one critical section"
        );
        let fence = (start..end)
            .find(|&i| production[i].contains("self.session_epoch() != fence"))
            .expect("the store checks its fence");

        // Every guard bound from the lock, and the writes made through it.
        let binding = |line: &str| -> Option<String> {
            let (lhs, rhs) = line.trim().split_once(" = ")?;
            rhs.starts_with("self.known_tenants.lock()").then(|| {
                lhs.trim_start_matches("let ")
                    .trim_start_matches("mut ")
                    .to_string()
            })
        };
        let mut guards: Vec<String> = production.iter().filter_map(|l| binding(l)).collect();
        guards.sort();
        guards.dedup();
        let (mut registrations, mut removals) = (0, 0);
        for (i, line) in production.iter().enumerate() {
            for guard in &guards {
                let writes =
                    |forms: &[&str]| forms.iter().any(|w| line.contains(&format!("{guard}{w}")));
                if writes(&REGISTERS) {
                    registrations += 1;
                    assert!(
                        fence < i && i < end,
                        "a registration outside the store's fenced critical section: {}",
                        line.trim()
                    );
                }
                if writes(&REMOVES) {
                    removals += 1;
                    let bound = (0..i)
                        .rev()
                        .find(|&b| binding(production[b]).as_ref() == Some(guard))
                        .expect("the guard the removal writes through");
                    let section = &production[bound..(i + 2).min(production.len())];
                    assert!(
                        section.iter().any(|l| {
                            l.contains("session_epoch() ==")
                                || l.contains("session_epoch() !=")
                                || l.contains("bump_session_epoch()")
                        }),
                        "a registry removal whose critical section neither checks nor moves the epoch: {}",
                        line.trim()
                    );
                }
            }
        }
        assert_eq!(registrations, 1, "the store's one registration");
        assert!(
            removals >= 3,
            "sign-in's sweep, the purge and sign-out's sweep: found {removals}"
        );
    }

    async fn mount_token_success(server: &MockServer, tenant: &str, access_token: &str) {
        let access_token = access_token.to_string();
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": access_token,
                "expires_in": 3600,
                "token_type": "Bearer"
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn invalid_grant_purges_the_refresh_token_and_signs_out() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("purge-tenant", "purge-oid");
        mount_token_error(
            &server,
            tenant,
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS70000: refresh token expired"
            }),
        )
        .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc
            .access_token_for_scopes(tenant, &["https://graph.microsoft.com/.default".into()])
            .await;
        // A dead grant purges the stored token and forgets the tenant.
        assert!(matches!(result, Err(AuthError::RefreshTokenMissing(_))));
        assert_eq!(load_refresh_token(tenant, oid).unwrap(), None);
        assert!(svc.known_tenants.lock().get(tenant).is_none());
    }

    #[tokio::test]
    async fn consent_required_keeps_the_refresh_token_and_session() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("consent-tenant", "consent-oid");
        // AADSTS65001 = not consented → ConsentRequired, which must NOT purge the
        // still-valid refresh token (the documented bug class).
        mount_token_error(
            &server,
            tenant,
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS65001: The user or administrator has not consented"
            }),
        )
        .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc
            .access_token_for_scopes(
                tenant,
                &["https://graph.microsoft.com/Policy.Read.All".into()],
            )
            .await;
        // The refresh token and session survive a missing-consent rejection.
        assert!(matches!(result, Err(AuthError::ConsentRequired(_))));
        assert_eq!(
            load_refresh_token(tenant, oid)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("stored-refresh-token")
        );
        assert!(svc.known_tenants.lock().get(tenant).is_some());
    }

    #[tokio::test]
    async fn refresh_session_drops_cached_tokens_and_re_mints() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("refresh-tenant", "refresh-oid");
        mount_token_success(&server, tenant, "freshly-minted").await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        // Seed a still-valid cached access token for the read scopes — without a
        // refresh this is exactly what `access_token_for_scopes` would return.
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            AccessToken {
                token: "stale-from-before-pim-activation".into(),
                expires_at: Timestamp::now() + SignedDuration::from_secs(3600),
                scopes: read.clone(),
            },
        );

        svc.refresh_session(tenant).await.unwrap();

        // The cache now holds the freshly minted token, not the stale one —
        // proving the session re-mints from the token endpoint (picking up the
        // user's current directory roles, e.g. a PIM role activated after
        // sign-in) instead of serving the cached pre-activation token.
        let cached = svc
            .cache
            .get(tenant, &read, true)
            .expect("read token re-cached");
        assert_eq!(cached.token, "freshly-minted");
        // The session is intact: the keyring refresh token and tenant survive.
        assert_eq!(
            load_refresh_token(tenant, oid)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("stored-refresh-token")
        );
        assert!(svc.known_tenants.lock().get(tenant).is_some());
    }

    /// A fresh process at launch: the keyring still holds the refresh token but
    /// nothing is in `known_tenants`, which is the state `restore_session` has
    /// to work from.
    fn relaunched_service(auth_root: String, tenant: &str, oid: &str) -> EntraAuthService {
        let svc = signed_in_service(auth_root, tenant, oid);
        svc.known_tenants.lock().clear();
        svc
    }

    /// The launch card lets the operator stop waiting ("Sign in instead") and
    /// sign in while the restore's refresh is still in flight. Whatever that
    /// refresh comes back with — a dead token, or a good one late — the
    /// restore must not un-register the newer session: it used to remove the
    /// tenant unconditionally, and every cache-only command then failed the
    /// session check right after a good sign-in.
    #[tokio::test]
    async fn a_restore_that_finishes_after_a_sign_in_leaves_the_new_session_alone() {
        for (case, response) in [
            (
                "dead token",
                ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": "invalid_grant",
                    "error_description": "AADSTS70008: The refresh token has expired."
                })),
            ),
            ("late success", token_ok("late-restore")),
        ] {
            let server = MockServer::start().await;
            let tenant = format!("restore-race-{}", case.replace(' ', "-"));
            let tenant = tenant.as_str();
            Mock::given(method("POST"))
                .and(path(format!("/{tenant}/oauth2/v2.0/token")))
                .respond_with(response.set_delay(std::time::Duration::from_millis(300)))
                .mount(&server)
                .await;
            let svc = relaunched_service(server.uri(), tenant, "remembered-oid");
            let remembered = TenantContext {
                tenant_id: tenant.into(),
                account_oid: "remembered-oid".into(),
                username: None,
                display_name: None,
            };
            let newer = TenantContext {
                account_oid: "signed-in-oid".into(),
                ..remembered.clone()
            };
            let sign_in_lands = async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                // What `sign_in` does once its browser round trip completes.
                let mut registry = svc.known_tenants.lock();
                svc.cache.invalidate_tenant(tenant);
                registry.remove(tenant);
                svc.bump_session_epoch();
                registry.insert(tenant.into(), newer.clone());
            };

            let (result, ()) = tokio::join!(svc.restore_session(&remembered), sign_in_lands);

            assert!(result.is_err(), "{case}: {result:?}");
            assert_eq!(
                svc.tenant_context(tenant).map(|t| t.account_oid).as_deref(),
                Some("signed-in-oid"),
                "{case}: the newer session's registration must survive"
            );
            assert!(
                svc.cache
                    .get(tenant, &svc.default_graph_read_scopes(), true)
                    .is_none(),
                "{case}: the superseded restore cached nothing"
            );
        }
    }

    /// Offline at launch: the token endpoint is unreachable, which is not a
    /// dead session — the stored refresh token survives for a retry, and no
    /// unproven context is left registered.
    #[tokio::test(start_paused = true)]
    async fn restore_session_while_offline_keeps_the_stored_token() {
        let (tenant, oid) = ("restore-offline-tenant", "restore-offline-oid");
        let svc = relaunched_service("http://127.0.0.1:1".into(), tenant, oid);
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: None,
            display_name: None,
        };

        let result = svc.restore_session(&context).await;

        assert!(matches!(result, Err(AuthError::Http(_))), "{result:?}");
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        assert!(svc.tenant_context(tenant).is_none());
    }

    #[tokio::test]
    async fn restore_session_revives_the_session_from_the_keyring() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-tenant", "restore-oid");
        mount_token_success(&server, tenant, "restored-token").await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada@contoso.com".into()),
            display_name: None,
        };

        let outcome = svc.restore_session(&context).await.unwrap();

        // The restored session is a real one: the read token is minted and
        // cached, and the tenant is registered for every later command.
        assert_eq!(outcome.tenant.account_oid, oid);
        assert_eq!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .expect("read token cached")
                .token,
            "restored-token"
        );
        assert!(svc.tenant_context(tenant).is_some());
    }

    #[tokio::test]
    async fn restore_session_leaves_no_session_behind_when_the_token_is_dead() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-dead-tenant", "restore-dead-oid");
        mount_token_error(
            &server,
            tenant,
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS70000: refresh token expired"
            }),
        )
        .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: None,
            display_name: None,
        };

        let result = svc.restore_session(&context).await;

        // Revoked overnight: the operator lands on the normal sign-in card, and
        // nothing is registered (a restore registers only what its refresh
        // proved) — a half-live session would let a later command mint tokens
        // nobody signed in for.
        assert!(matches!(result, Err(AuthError::RefreshTokenMissing(_))));
        assert!(svc.tenant_context(tenant).is_none());
        assert_eq!(load_refresh_token(tenant, oid).unwrap(), None);
    }

    #[test]
    fn new_in_cloud_targets_that_clouds_login_and_graph_hosts() {
        let svc = EntraAuthService::new_in_cloud("client", "tenant", CloudEnvironment::UsGov);
        assert_eq!(svc.cloud(), CloudEnvironment::UsGov);
        assert_eq!(svc.auth_root, "https://login.microsoftonline.us");
        assert!(
            svc.default_graph_read_scopes()
                .iter()
                .any(|s| s.starts_with("https://graph.microsoft.us/")),
            "{:?}",
            svc.default_graph_read_scopes()
        );
    }

    #[test]
    fn authorize_url_contains_pkce_and_scopes() {
        let svc = EntraAuthService::new("client-id-xyz", "tenant-id-abc");
        let (challenge, _verifier) = PkceCodeChallenge::new_random_sha256();
        let scope = svc.default_graph_read_scopes().join(" ");
        let url = svc
            .authorize_url(
                "https://login.microsoftonline.com/organizations",
                "http://127.0.0.1:1234",
                "state-xyz",
                "nonce-xyz",
                &challenge,
                &scope,
                "select_account",
                None,
                None,
            )
            .unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("client_id").map(String::as_str),
            Some("client-id-xyz")
        );
        assert_eq!(query.get("state").map(String::as_str), Some("state-xyz"));
        assert_eq!(query.get("nonce").map(String::as_str), Some("nonce-xyz"));
        assert_eq!(
            query.get("prompt").map(String::as_str),
            Some("select_account")
        );
        assert_eq!(
            query.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert!(
            query
                .get("scope")
                .unwrap()
                .contains("https://graph.microsoft.com/Directory.Read.All")
        );
        assert!(!query.get("scope").unwrap().contains("ReadWrite"));
        assert!(query.get("scope").unwrap().contains("offline_access"));
        // No login_hint when none is passed (the sign-in case).
        assert!(!query.contains_key("login_hint"));
        assert!(!query.contains_key("claims"));
    }

    #[test]
    fn authorize_url_carries_consent_prompt_and_login_hint() {
        let svc = EntraAuthService::new("client-id-xyz", "tenant-id-abc");
        let (challenge, _verifier) = PkceCodeChallenge::new_random_sha256();
        let scope =
            EntraAuthService::resource_default_scopes("https://management.azure.com").join(" ");
        let url = svc
            .authorize_url(
                "https://login.microsoftonline.com/tenant-id-abc",
                "http://127.0.0.1:1234",
                "state-xyz",
                "nonce-xyz",
                &challenge,
                &scope,
                "consent",
                Some("admin@contoso.com"),
                None,
            )
            .unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query.get("prompt").map(String::as_str), Some("consent"));
        assert_eq!(
            query.get("login_hint").map(String::as_str),
            Some("admin@contoso.com")
        );
        assert!(
            query
                .get("scope")
                .unwrap()
                .contains("https://management.azure.com/.default")
        );
        assert!(!query.contains_key("claims"));
    }

    #[test]
    fn identity_mismatch_is_rejected_on_both_axes() {
        let tenant = TenantContext {
            tenant_id: "t1".into(),
            account_oid: "o1".into(),
            username: None,
            display_name: None,
        };
        let ok = IdClaims {
            tid: Some("t1".into()),
            oid: Some("o1".into()),
            ..Default::default()
        };
        assert!(ensure_same_identity(&ok, &tenant, "consent").is_ok());

        // Wrong tenant, wrong account, and absent claims must all fail closed.
        let wrong_tenant = IdClaims {
            tid: Some("t2".into()),
            oid: Some("o1".into()),
            ..Default::default()
        };
        assert!(matches!(
            ensure_same_identity(&wrong_tenant, &tenant, "consent"),
            Err(AuthError::Authorization(_))
        ));
        let wrong_account = IdClaims {
            tid: Some("t1".into()),
            oid: Some("o2".into()),
            ..Default::default()
        };
        assert!(matches!(
            ensure_same_identity(&wrong_account, &tenant, "consent"),
            Err(AuthError::Authorization(_))
        ));
        assert!(ensure_same_identity(&IdClaims::default(), &tenant, "consent").is_err());
    }

    fn token_ok(access_token: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": access_token,
            "expires_in": 3600,
            "token_type": "Bearer"
        }))
    }

    fn arm_scopes() -> Vec<String> {
        EntraAuthService::resource_default_scopes("https://management.azure.com")
    }

    fn fresh_token(token: &str, scopes: &[String]) -> AccessToken {
        AccessToken {
            token: token.into(),
            expires_at: Timestamp::now() + SignedDuration::from_secs(3600),
            scopes: scopes.to_vec(),
        }
    }

    // ---- F113: an abandoned browser round trip is `Cancelled` ----

    /// The operator closed the tab: no redirect ever arrives. Paused time
    /// auto-advances past `REDIRECT_WAIT` while the listener waits.
    #[tokio::test(start_paused = true)]
    async fn an_abandoned_browser_sign_in_is_cancelled() {
        let svc = fresh_service(
            "http://localhost".into(),
            "abandoned-tenant",
            Box::new(|_| Ok(())),
        );

        let result = svc.sign_in().await;

        assert!(matches!(result, Err(AuthError::Cancelled)), "{result:?}");
        assert!(svc.known_tenants.lock().is_empty());
    }

    /// The operator's Cancel ends the wait at once, with the same `Cancelled`
    /// the five-minute bound gives, and registers nothing.
    #[tokio::test]
    async fn cancelling_a_waiting_sign_in_ends_it_at_once() {
        let svc = Arc::new(fresh_service(
            "http://localhost".into(),
            "cancelled-tenant",
            Box::new(|_| Ok(())),
        ));
        let flow = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move { svc.sign_in().await }
        });
        // Cancel until the flow has reached its wait and taken the wake.
        let result = loop {
            svc.cancel_interactive();
            if flow.is_finished() {
                break flow.await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };

        assert!(matches!(result, Err(AuthError::Cancelled)), "{result:?}");
        assert!(svc.known_tenants.lock().is_empty());
    }

    // ---- F114: a browser that won't launch hands the link to the app ----

    /// Records every call a browser fallback receives.
    type FallbackLog = Arc<Mutex<Vec<Option<String>>>>;

    #[tokio::test]
    async fn a_browser_that_will_not_launch_hands_the_link_to_the_app_then_withdraws_it() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("fallback-tenant", "fallback-oid");
        let svc = fresh_service(
            server.uri(),
            tenant,
            Box::new(|_| Err(AuthError::Io(std::io::Error::other("no handler")))),
        );
        let nonce_slot = Arc::new(Mutex::new(None));
        // The operator pastes the offered link into a browser by hand.
        let deliver = redirecting_opener(nonce_slot.clone(), Arc::new(AtomicUsize::new(0)));
        let seen: FallbackLog = Arc::default();
        let log = Arc::clone(&seen);
        svc.set_browser_fallback(move |url| {
            log.lock().push(url.map(str::to_owned));
            if let Some(url) = url {
                deliver(url).unwrap();
            }
        });
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce_slot).await;

        svc.sign_in().await.unwrap();

        let seen = seen.lock().clone();
        assert_eq!(seen.len(), 2, "offered once, then withdrawn: {seen:?}");
        assert!(
            seen[1].is_none(),
            "the link is withdrawn when the flow ends"
        );
        let offered = seen[0].as_deref().expect("the authorize URL was offered");
        let query: HashMap<String, String> = url::Url::parse(offered)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert!(query.contains_key("state"));
        assert!(query.contains_key("code_challenge"));
        assert!(query["redirect_uri"].starts_with("http://127.0.0.1:"));
    }

    #[tokio::test]
    async fn a_launched_browser_never_involves_the_fallback() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("launched-tenant", "launched-oid");
        let (svc, nonce, _) = interactive_service(server.uri(), tenant);
        let seen: FallbackLog = Arc::default();
        let log = Arc::clone(&seen);
        svc.set_browser_fallback(move |url| log.lock().push(url.map(str::to_owned)));
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce).await;

        svc.sign_in().await.unwrap();

        assert!(seen.lock().is_empty(), "{:?}", seen.lock());
    }

    /// Nobody opens the link: the wait times out as `Cancelled`, and the link
    /// is withdrawn all the same.
    #[tokio::test(start_paused = true)]
    async fn the_link_is_withdrawn_when_the_flow_is_abandoned() {
        let svc = fresh_service(
            "http://localhost".into(),
            "fallback-abandoned-tenant",
            Box::new(|_| Err(AuthError::Io(std::io::Error::other("no handler")))),
        );
        let seen: FallbackLog = Arc::default();
        let log = Arc::clone(&seen);
        svc.set_browser_fallback(move |url| log.lock().push(url.map(str::to_owned)));

        let result = svc.sign_in().await;

        assert!(matches!(result, Err(AuthError::Cancelled)), "{result:?}");
        let seen = seen.lock().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[0].is_some() && seen[1].is_none(), "{seen:?}");
    }

    // ---- F111: the /token POST rides the shared retry budget ----

    #[tokio::test]
    async fn a_throttled_refresh_is_retried_and_cached() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("retry-429-tenant", "retry-429-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
            .up_to_n_times(1)
            .expect(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_ok("after-throttle"))
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let token = svc
            .access_token_for_scopes(tenant, &arm_scopes())
            .await
            .unwrap();

        assert_eq!(token.token, "after-throttle");
        assert_eq!(
            svc.cache.get(tenant, &arm_scopes(), false).unwrap().token,
            "after-throttle"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_server_error_on_refresh_is_retried() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("retry-503-tenant", "retry-503-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "0"))
            .up_to_n_times(1)
            .expect(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_ok("after-outage"))
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let token = svc
            .access_token_for_scopes(tenant, &arm_scopes())
            .await
            .unwrap();

        assert_eq!(token.token, "after-outage");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_rejection_is_not_retried() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("retry-400-tenant", "retry-400-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "AADSTS7000215: Invalid client secret"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(&result, Err(AuthError::TokenExchange(m)) if m == "invalid_client (AADSTS7000215)"),
            "{result:?}"
        );
        server.verify().await;
    }

    /// An authorization code is single-use: a 5xx after Entra may already have
    /// redeemed it is never replayed.
    #[tokio::test]
    async fn the_code_exchange_is_not_replayed_after_a_server_error() {
        let server = MockServer::start().await;
        let tenant = "retry-code-tenant";
        let (svc, _, _) = interactive_service(server.uri(), tenant);
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(500).insert_header("Retry-After", "0"))
            .expect(1)
            .mount(&server)
            .await;

        let result = svc.sign_in().await;

        assert!(
            matches!(
                &result,
                Err(AuthError::ServiceUnavailable { status: 500, .. })
            ),
            "{result:?}"
        );
        server.verify().await;
    }

    #[test]
    fn only_a_refresh_grant_is_idempotent() {
        assert_eq!(
            retry_class_for(&[("grant_type", "refresh_token")]),
            RetryClass::Idempotent
        );
        assert_eq!(
            retry_class_for(&[("grant_type", "authorization_code")]),
            RetryClass::NonIdempotent
        );
        assert_eq!(retry_class_for(&[]), RetryClass::NonIdempotent);
    }

    // ---- F107: Graph flows mint CAE, and the cache keys on it ----

    #[test]
    fn authorize_url_carries_cae_claims_when_given() {
        let svc = EntraAuthService::new("client-id-xyz", "tenant-id-abc");
        let (challenge, _verifier) = PkceCodeChallenge::new_random_sha256();
        let claims = build_cae_claims(None);
        let url = svc
            .authorize_url(
                "https://login.microsoftonline.com/tenant-id-abc",
                "http://127.0.0.1:1234",
                "state-xyz",
                "nonce-xyz",
                &challenge,
                "openid",
                "login",
                None,
                Some(&claims),
            )
            .unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        let v: serde_json::Value = serde_json::from_str(&query["claims"]).unwrap();
        assert_eq!(v["access_token"]["xms_cc"]["values"][0], "cp1");
    }

    #[tokio::test]
    async fn restore_and_refresh_mint_cae_graph_tokens() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("cae-restore-tenant", "cae-restore-oid");
        // A request without the cp1 claims falls through to a 404 and fails.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains("xms_cc"))
            .respond_with(token_ok("cae-read"))
            .expect(2)
            .mount(&server)
            .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let context = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: None,
            display_name: None,
        };

        svc.restore_session(&context).await.unwrap();
        svc.refresh_session(tenant).await.unwrap();

        let read = svc.default_graph_read_scopes();
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "cae-read"
        );
        assert!(svc.cache.get(tenant, &read, false).is_none());
        server.verify().await;
    }

    #[tokio::test]
    async fn sign_in_requests_a_cae_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("cae-signin-tenant", "cae-signin-oid");
        let (mut svc, nonce, opened) = interactive_service(server.uri(), tenant);
        let url_slot = Arc::new(Mutex::new(None));
        svc.open_browser =
            recording_opener(redirecting_opener(nonce.clone(), opened), url_slot.clone());
        // The code redemption must carry the cp1 claims too.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains("xms_cc"))
            .respond_with(interactive_token_response(tenant, Some(oid), None, nonce))
            .expect(1)
            .mount(&server)
            .await;

        svc.sign_in().await.unwrap();

        let query = recorded_query(&url_slot);
        let v: serde_json::Value = serde_json::from_str(&query["claims"]).unwrap();
        assert_eq!(v["access_token"]["xms_cc"]["values"][0], "cp1");
        let read = svc.default_graph_read_scopes();
        assert!(svc.cache.get(tenant, &read, true).is_some());
        assert!(svc.cache.get(tenant, &read, false).is_none());
        server.verify().await;
    }

    #[tokio::test]
    async fn consent_mints_cae_only_for_a_graph_scope_set() {
        // A non-Graph audience (ARM) stays non-CAE.
        let server = MockServer::start().await;
        let (tenant, oid) = ("cae-consent-arm-tenant", "cae-consent-arm-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let (nonce, url_slot) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        svc.open_browser = recording_opener(
            redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0))),
            url_slot.clone(),
        );
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce).await;

        svc.consent_for_scopes(tenant, &arm_scopes()).await.unwrap();

        assert!(!recorded_query(&url_slot).contains_key("claims"));
        assert_eq!(
            svc.cache.get(tenant, &arm_scopes(), false).unwrap().token,
            "interactive-at"
        );
        assert!(svc.cache.get(tenant, &arm_scopes(), true).is_none());

        // A Graph scope set is minted CAE — the slot `new_cae` reads.
        let server = MockServer::start().await;
        let (tenant, oid) = ("cae-consent-graph-tenant", "cae-consent-graph-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let (nonce, url_slot) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        svc.open_browser = recording_opener(
            redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0))),
            url_slot.clone(),
        );
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains("xms_cc"))
            .respond_with(interactive_token_response(tenant, Some(oid), None, nonce))
            .expect(1)
            .mount(&server)
            .await;
        let write = svc.default_graph_write_scopes();

        svc.consent_for_scopes(tenant, &write).await.unwrap();

        let query = recorded_query(&url_slot);
        assert_eq!(query.get("prompt").map(String::as_str), Some("consent"));
        assert!(query.contains_key("claims"));
        assert!(svc.cache.get(tenant, &write, true).is_some());
        assert!(svc.cache.get(tenant, &write, false).is_none());
        server.verify().await;
    }

    // ---- F108: a Conditional Access step-up is not a dead session ----

    #[tokio::test]
    async fn interaction_required_keeps_the_refresh_token_and_session() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("step-up-tenant", "step-up-oid");
        mount_token_error(
            &server,
            tenant,
            serde_json::json!({
                "error": "interaction_required",
                "error_description": "AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication"
            }),
        )
        .await;
        let svc = signed_in_service(server.uri(), tenant, oid);
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            fresh_token("graph-read", &read),
        );

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(result, Err(AuthError::InteractionRequired(_))),
            "{result:?}"
        );
        // Nothing was purged: the keyring token, the tenant and every other
        // audience's cached token all survive.
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        assert!(svc.known_tenants.lock().get(tenant).is_some());
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "graph-read"
        );
    }

    /// A Conditional Access block for one resource arrives as `invalid_grant`
    /// (AADSTS53003). Classified as a dead token it purged the keyring and the
    /// tenant, and re-authenticating on the Graph read scopes never met an
    /// ARM-scoped policy — so the purge repeated on every ARM call.
    #[tokio::test]
    async fn a_conditional_access_block_keeps_the_refresh_token_and_session() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("ca-block-tenant", "ca-block-oid");
        mount_token_error(
            &server,
            tenant,
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS53003: Access has been blocked by Conditional Access policies. The access policy does not allow token issuance."
            }),
        )
        .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(&result, Err(AuthError::InteractionRequired(m)) if m.contains("AADSTS53003")),
            "{result:?}"
        );
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        assert!(svc.known_tenants.lock().get(tenant).is_some());
    }

    #[tokio::test]
    async fn step_up_for_scopes_seeds_the_resource_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("step-up-ok-tenant", "step-up-ok-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let (nonce, url_slot) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        svc.open_browser = recording_opener(
            redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0))),
            url_slot.clone(),
        );
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce).await;

        svc.step_up_for_scopes(tenant, &arm_scopes()).await.unwrap();

        // `prompt=login` forces the credential plus the resource's CA challenge.
        let query = recorded_query(&url_slot);
        assert_eq!(query.get("prompt").map(String::as_str), Some("login"));
        assert_eq!(
            svc.cache.get(tenant, &arm_scopes(), false).unwrap().token,
            "interactive-at"
        );
        assert_eq!(stored_token(tenant, oid).as_deref(), Some("rt-interactive"));
        assert!(svc.tenant_context(tenant).is_some());
    }

    #[tokio::test]
    async fn step_up_as_a_different_account_is_rejected() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("step-up-id-tenant", "step-up-id-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let nonce = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0)));
        mount_interactive_token(&server, tenant, tenant, Some("someone-else"), None, nonce).await;

        let result = svc.step_up_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(&result, Err(AuthError::Authorization(m)) if m.starts_with("verification")),
            "{result:?}"
        );
        assert!(svc.cache.get(tenant, &arm_scopes(), false).is_none());
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
    }

    // ---- F108 follow-up: the step-up aims at the set that can take it ----

    #[tokio::test]
    async fn a_graph_step_up_runs_on_the_read_scopes_not_the_failed_set() {
        // A Graph write failing `interaction_required` must not step up on the
        // write bundle: an operator who never consented it would get a consent
        // screen instead of the MFA prompt. The read set is always consented.
        let server = MockServer::start().await;
        let (tenant, oid) = ("graph-step-up-tenant", "graph-step-up-oid");
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let (nonce, url_slot) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        svc.open_browser = recording_opener(
            redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0))),
            url_slot.clone(),
        );
        mount_interactive_token(&server, tenant, tenant, Some(oid), None, nonce).await;
        let (read, write) = (
            svc.default_graph_read_scopes(),
            svc.default_graph_write_scopes(),
        );

        svc.step_up_where_required(tenant, &write).await.unwrap();

        let query = recorded_query(&url_slot);
        assert_eq!(query.get("prompt").map(String::as_str), Some("login"));
        let scope = &query["scope"];
        assert!(scope.contains("Directory.Read.All"), "{scope}");
        assert!(!scope.contains("Application.ReadWrite.All"), "{scope}");
        // Seeded in the CAE read slot the Graph read adapter consumes.
        assert!(svc.cache.get(tenant, &read, true).is_some());
        assert!(svc.cache.get(tenant, &write, true).is_none());
    }

    #[tokio::test]
    async fn a_resource_that_needs_no_step_up_opens_no_browser() {
        // A surface names every audience its command touches (the usage query
        // needs Log Analytics AND ARM); the one whose silent acquisition works
        // must cost no browser round trip (`signed_in_service` panics on one).
        let server = MockServer::start().await;
        let (tenant, oid) = ("no-step-up-tenant", "no-step-up-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_ok("arm-silent"))
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        svc.step_up_where_required(tenant, &arm_scopes())
            .await
            .unwrap();

        assert_eq!(
            svc.cache.get(tenant, &arm_scopes(), false).unwrap().token,
            "arm-silent"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_resource_that_needs_a_step_up_gets_one() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("needs-step-up-tenant", "needs-step-up-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains(
                "grant_type=refresh_token",
            ))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "interaction_required",
                "error_description": "AADSTS50076: you must use multi-factor authentication"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let (nonce, opened) = (Arc::new(Mutex::new(None)), Arc::new(AtomicUsize::new(0)));
        svc.open_browser = redirecting_opener(nonce.clone(), opened.clone());
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains(
                "grant_type=authorization_code",
            ))
            .respond_with(interactive_token_response(tenant, Some(oid), None, nonce))
            .expect(1)
            .mount(&server)
            .await;

        svc.step_up_where_required(tenant, &arm_scopes())
            .await
            .unwrap();

        assert_eq!(opened.load(Ordering::SeqCst), 1);
        assert_eq!(
            svc.cache.get(tenant, &arm_scopes(), false).unwrap().token,
            "interactive-at"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_missing_consent_is_not_answered_with_a_step_up() {
        // `prompt=login` can't grant consent: the typed error comes back and
        // no browser opens (`signed_in_service` panics on one).
        let server = MockServer::start().await;
        let (tenant, oid) = ("step-up-consent-tenant", "step-up-consent-oid");
        mount_token_error(
            &server,
            tenant,
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS65001: The user or administrator has not consented"
            }),
        )
        .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.step_up_where_required(tenant, &arm_scopes()).await;

        assert!(
            matches!(result, Err(AuthError::ConsentRequired(_))),
            "{result:?}"
        );
    }

    // ---- X26: a step-up carries the challenge no silent grant could meet ----

    const ACRS: &str = r#"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#;
    const POLIDS: &str =
        r#"{"access_token":{"polids":{"essential":true,"values":["policy-guid"]}}}"#;

    /// Entra's answer to a silent grant that needs the operator, with the
    /// `claims` member set to `claims` (absent when null).
    fn interrupt(claims: serde_json::Value) -> serde_json::Value {
        let mut body = serde_json::json!({
            "error": "interaction_required",
            "error_description": "AADSTS50076: you must use multi-factor authentication"
        });
        if !claims.is_null() {
            body["claims"] = claims;
        }
        body
    }

    /// A signed-in service whose silent grants all get `interrupted` and whose
    /// browser round trips succeed, plus the authorize URL it last opened.
    async fn interrupted_service(
        server: &MockServer,
        tenant: &str,
        oid: &str,
        interrupted: serde_json::Value,
    ) -> (EntraAuthService, Arc<Mutex<Option<String>>>) {
        let mut svc = signed_in_service(server.uri(), tenant, oid);
        let (nonce, url_slot) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        svc.open_browser = recording_opener(
            redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0))),
            url_slot.clone(),
        );
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains(
                "grant_type=refresh_token",
            ))
            .respond_with(ResponseTemplate::new(400).set_body_json(interrupted))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains(
                "grant_type=authorization_code",
            ))
            .respond_with(interactive_token_response(tenant, Some(oid), None, nonce))
            .mount(server)
            .await;
        (svc, url_slot)
    }

    /// A Graph write answered `401 insufficient_claims` with `challenge`, whose
    /// silent re-mint Entra then interrupts.
    async fn challenged_write(svc: &EntraAuthService, tenant: &str, challenge: &str) -> AuthError {
        svc.access_token_for_scopes_cae(
            tenant,
            &svc.default_graph_write_scopes(),
            Some(&URL_SAFE_NO_PAD.encode(challenge)),
        )
        .await
        .expect_err("the silent grant is interrupted")
    }

    /// The `claims` of the last authorize URL, parsed.
    fn authorize_claims(url_slot: &Mutex<Option<String>>) -> serde_json::Value {
        serde_json::from_str(&recorded_query(url_slot)["claims"]).unwrap()
    }

    /// Asserts the next Graph step-up sends exactly what one with no challenge
    /// behind it always has.
    async fn assert_plain_step_up(
        svc: &EntraAuthService,
        tenant: &str,
        url_slot: &Mutex<Option<String>>,
        why: &str,
    ) {
        svc.step_up_where_required(tenant, &svc.default_graph_write_scopes())
            .await
            .unwrap();
        assert_eq!(
            recorded_query(url_slot)["claims"],
            build_cae_claims(None),
            "{why}"
        );
    }

    /// The loop: a Graph write needs an authentication context, the silent
    /// grant cannot meet it, and "Verify identity" ran a sign-in that never
    /// named it, so the retried write was challenged again. The step-up now
    /// asks for what the resource and Entra each named, on the read scopes
    /// though the challenge came from the write set, and once it succeeds the
    /// next one is a plain one again.
    #[tokio::test]
    async fn a_step_up_carries_the_challenge_the_silent_grant_could_not_meet() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-tenant", "unmet-oid");
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(POLIDS.into())).await;

        let error = challenged_write(&svc, tenant, ACRS).await;

        assert!(
            matches!(error, AuthError::InteractionRequired(_)),
            "{error:?}"
        );
        // The error crosses to the UI and the log; the challenge does not.
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains("acrs") && !shown.contains("policy-guid"),
            "{shown}"
        );

        svc.step_up_where_required(tenant, &svc.default_graph_write_scopes())
            .await
            .unwrap();

        let query = recorded_query(&url_slot);
        assert_eq!(query["prompt"], "login");
        assert!(query["scope"].contains("Directory.Read.All"), "{query:?}");
        let merged = serde_json::json!({ "access_token": {
            "acrs": { "essential": true, "value": "c1" },
            "polids": { "essential": true, "values": ["policy-guid"] },
            "xms_cc": { "values": ["cp1"] },
        }});
        assert_eq!(authorize_claims(&url_slot), merged);
        // The code redemption asks for the same.
        let requests = server.received_requests().await.unwrap();
        let redeemed: HashMap<String, String> =
            url::form_urlencoded::parse(&requests.last().unwrap().body)
                .into_owned()
                .collect();
        assert_eq!(redeemed["grant_type"], "authorization_code");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&redeemed["claims"]).unwrap(),
            merged
        );

        assert!(svc.unmet_challenges.lock().is_empty());
        assert_plain_step_up(&svc, tenant, &url_slot, "the challenge was met").await;
    }

    /// Entra's own `claims` are enough, for any audience. A non-Graph one stays
    /// non-CAE: its token is cached where the plain adapters read, so the
    /// challenge must not bring the `cp1` capability with it.
    #[tokio::test]
    async fn a_non_graph_step_up_carries_entras_claims_without_the_cae_capability() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-arm-tenant", "unmet-arm-oid");
        let answered = r#"{"access_token":{"polids":{"essential":true,"values":["policy-guid"]},"xms_cc":{"values":["cp1"]}}}"#;
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(answered.into())).await;

        svc.step_up_where_required(tenant, &arm_scopes())
            .await
            .unwrap();

        assert_eq!(
            authorize_claims(&url_slot),
            serde_json::from_str::<serde_json::Value>(POLIDS).unwrap()
        );
        assert!(svc.cache.get(tenant, &arm_scopes(), false).is_some());
        assert!(svc.cache.get(tenant, &arm_scopes(), true).is_none());
    }

    #[tokio::test]
    async fn a_challenge_rides_only_its_own_audiences_step_up() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-audience-tenant", "unmet-audience-oid");
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(serde_json::Value::Null)).await;
        challenged_write(&svc, tenant, ACRS).await;

        svc.step_up_for_scopes(tenant, &arm_scopes()).await.unwrap();

        assert!(!recorded_query(&url_slot).contains_key("claims"));
        // Nor did that step-up use Graph's challenge up.
        svc.step_up_for_scopes(tenant, &svc.default_graph_read_scopes())
            .await
            .unwrap();
        assert_eq!(
            authorize_claims(&url_slot)["access_token"]["acrs"]["value"],
            "c1"
        );
    }

    /// Consent is not proof: its screen is asked for as it always was, and the
    /// challenge waits for the step-up that can meet it.
    #[tokio::test]
    async fn consent_neither_carries_nor_clears_a_challenge() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-consent-tenant", "unmet-consent-oid");
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(serde_json::Value::Null)).await;
        challenged_write(&svc, tenant, ACRS).await;

        svc.consent_for_scopes(tenant, &svc.default_graph_write_scopes())
            .await
            .unwrap();

        assert_eq!(recorded_query(&url_slot)["claims"], build_cae_claims(None));
        assert_eq!(svc.unmet_challenges.lock().len(), 1);
    }

    /// Runs `flow`, whose browser never comes back, until the operator's Cancel
    /// ends it.
    async fn abandoned<T>(svc: &EntraAuthService, flow: impl Future<Output = T>) -> T {
        let mut flow = std::pin::pin!(flow);
        loop {
            tokio::select! {
                result = &mut flow => return result,
                () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {
                    svc.cancel_interactive();
                }
            }
        }
    }

    /// A challenge the operator cannot meet: Entra shows its block page and
    /// never redirects, so all the app sees is an abandoned browser. Kept, the
    /// challenge went along with every later step-up and re-authentication and
    /// blocked those too, until a sign-out. One browser flow uses it up, and
    /// the challenged command, if it is retried, is given it again.
    #[tokio::test]
    async fn a_challenge_the_operator_cannot_meet_blocks_one_browser_flow_only() {
        for (n, blocked_reauth) in [false, true].into_iter().enumerate() {
            let server = MockServer::start().await;
            let (tenant, oid) = (format!("blocked-{n}-tenant"), format!("blocked-{n}-oid"));
            let (mut svc, url_slot) =
                interrupted_service(&server, &tenant, &oid, interrupt(serde_json::Value::Null))
                    .await;
            let context = svc.tenant_context(&tenant).unwrap();
            let (read, write) = (
                svc.default_graph_read_scopes(),
                svc.default_graph_write_scopes(),
            );
            let working = std::mem::replace(
                &mut svc.open_browser,
                recording_opener(Box::new(|_| Ok(())), url_slot.clone()),
            );
            challenged_write(&svc, &tenant, ACRS).await;

            let blocked = if blocked_reauth {
                abandoned(&svc, svc.reauthenticate(&context))
                    .await
                    .map(|_| ())
            } else {
                abandoned(&svc, svc.step_up_where_required(&tenant, &write)).await
            };

            assert!(matches!(blocked, Err(AuthError::Cancelled)), "{blocked:?}");
            let carried = authorize_claims(&url_slot);
            assert_eq!(carried["access_token"]["acrs"]["value"], "c1");

            // An ordinary interrupt later, with nothing named: both ways back
            // ask for what they always have.
            svc.open_browser = working;
            let ordinary = svc.access_token_for_scopes_cae(&tenant, &read, None).await;
            assert!(
                matches!(ordinary, Err(AuthError::InteractionRequired(_))),
                "{ordinary:?}"
            );
            svc.reauthenticate(&context).await.unwrap();
            assert_eq!(recorded_query(&url_slot)["claims"], build_cae_claims(None));
            assert_plain_step_up(&svc, &tenant, &url_slot, "the challenge was used up").await;

            // The command that needs c1 still gets its step-up.
            challenged_write(&svc, &tenant, ACRS).await;
            svc.step_up_where_required(&tenant, &write).await.unwrap();
            assert_eq!(authorize_claims(&url_slot), carried);
        }
    }

    /// A challenge raised while the browser is open was not in that round trip,
    /// so whether it completes or is abandoned, the next step-up carries it.
    #[tokio::test]
    async fn a_challenge_raised_while_the_browser_is_open_outlives_that_flow() {
        for completes in [false, true] {
            let server = MockServer::start().await;
            let (tenant, oid) = (format!("newer-{completes}-tenant"), "newer-oid");
            let tenant = tenant.as_str();
            let (mut svc, url_slot) =
                interrupted_service(&server, tenant, oid, interrupt(serde_json::Value::Null)).await;
            let working = std::mem::replace(
                &mut svc.open_browser,
                recording_opener(Box::new(|_| Ok(())), url_slot.clone()),
            );
            challenged_write(&svc, tenant, ACRS).await;
            let write = svc.default_graph_write_scopes();
            {
                let mut flow = std::pin::pin!(svc.step_up_where_required(tenant, &write));
                tokio::select! {
                    ended = &mut flow => panic!("the browser is still open: {ended:?}"),
                    () = async {
                        while url_slot.lock().is_none() {
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                        challenged_write(&svc, tenant, &ACRS.replace("c1", "c2")).await;
                    } => {}
                }
                if completes {
                    let opened = url_slot.lock().clone().unwrap();
                    working(&opened).unwrap();
                    flow.await.unwrap();
                } else {
                    abandoned(&svc, flow).await.unwrap_err();
                }
            }
            assert_eq!(
                authorize_claims(&url_slot)["access_token"]["acrs"]["value"],
                "c1"
            );

            svc.open_browser = working;
            svc.step_up_where_required(tenant, &write).await.unwrap();

            assert_eq!(
                authorize_claims(&url_slot)["access_token"]["acrs"]["value"],
                "c2",
                "completes: {completes}"
            );
        }
    }

    /// `reauthenticate` is the Graph read scopes' other step-up ("Refresh
    /// token" falls back to it), so it meets the challenge too.
    #[tokio::test]
    async fn a_live_sessions_reauthentication_meets_the_graph_challenge() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-reauth-tenant", "unmet-reauth-oid");
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(POLIDS.into())).await;
        assert!(svc.refresh_session(tenant).await.is_err());
        let context = svc.tenant_context(tenant).unwrap();

        svc.reauthenticate(&context).await.unwrap();

        let claims = authorize_claims(&url_slot);
        assert_eq!(
            claims["access_token"]["polids"]["values"][0], "policy-guid",
            "{claims}"
        );
        assert!(svc.unmet_challenges.lock().is_empty());
    }

    /// However a session is found dead, the first re-authentication is the
    /// plain one it always was: a challenge that session failed must not stand
    /// between the operator and signing back in.
    #[tokio::test]
    async fn a_dead_session_drops_its_challenges() {
        for case in ["purged", "missing", "replaced-twice", "rejected-code"] {
            let server = MockServer::start().await;
            let (tenant, oid) = (format!("dead-{case}-tenant"), format!("dead-{case}-oid"));
            let (mut svc, url_slot) =
                interrupted_service(&server, &tenant, &oid, interrupt(serde_json::Value::Null))
                    .await;
            challenged_write(&svc, &tenant, ACRS).await;
            let context = svc.tenant_context(&tenant).unwrap();
            if case == "missing" {
                delete_refresh_token(&tenant, &oid).unwrap();
            }
            let dead = MockServer::start().await;
            let (t, o, posts) = (tenant.clone(), oid.clone(), AtomicUsize::new(0));
            Mock::given(method("POST"))
                .respond_with(move |_: &wiremock::Request| {
                    if case == "replaced-twice" {
                        let n = posts.fetch_add(1, Ordering::SeqCst);
                        save_refresh_token(&t, &o, &format!("rt-newer-{n}")).unwrap();
                    }
                    ResponseTemplate::new(400).set_body_json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "AADSTS70008: The code or refresh token has expired"
                    }))
                })
                .mount(&dead)
                .await;
            let live = std::mem::replace(&mut svc.auth_root, dead.uri());

            // Every one of these reaches the UI as `refresh_missing`.
            let result = if case == "rejected-code" {
                svc.consent_for_scopes(&tenant, &arm_scopes()).await
            } else {
                svc.refresh_session(&tenant).await
            };

            assert!(
                matches!(
                    result,
                    Err(AuthError::RefreshTokenMissing(_) | AuthError::InvalidGrant(_))
                ),
                "{case}: {result:?}"
            );
            svc.auth_root = live;
            svc.reauthenticate(&context).await.unwrap();
            assert_eq!(
                recorded_query(&url_slot)["claims"],
                build_cae_claims(None),
                "{case}"
            );
        }
    }

    /// `session_dead` is the only way the service says a session's refresh
    /// token is gone, so a new path to that verdict drops the challenges too.
    #[test]
    fn only_session_dead_declares_a_session_dead() {
        // A Windows checkout has CRLF endings, which `"\n    }\n"` would miss.
        let source = include_str!("mod.rs").replace("\r\n", "\n");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let verdicts: Vec<usize> = production
            .match_indices("AuthError::RefreshTokenMissing(")
            .map(|(at, _)| at)
            .collect();
        let helper = production.find("fn session_dead(").unwrap();
        let end = helper + production[helper..].find("\n    }\n").unwrap();
        assert!(
            matches!(verdicts[..], [only] if (helper..end).contains(&only)),
            "RefreshTokenMissing is constructed outside session_dead"
        );
    }

    /// A grant still in flight when the session was purged leaves nothing for
    /// the re-authentication that follows.
    #[test]
    fn an_interrupt_after_the_purge_remembers_no_challenge() {
        let (tenant, oid) = ("unmet-purged-tenant", "unmet-purged-oid");
        let svc = signed_in_service("http://localhost".into(), tenant, oid);
        let (write, fence) = (svc.default_graph_write_scopes(), svc.session_epoch());
        let interrupted = || svc.remember_challenge(tenant, &write, Some(ACRS), None, fence);

        assert!(interrupted());
        svc.forget_challenges(tenant, fence);
        svc.known_tenants.lock().remove(tenant);
        assert!(!interrupted());
        assert!(svc.unmet_challenges.lock().is_empty());
    }

    /// A challenge belongs to the session it was raised in: a sign-out, a
    /// sign-in or any other move of the epoch ends it, and an interrupt that
    /// lands after the move leaves nothing for the next session.
    #[tokio::test]
    async fn a_challenge_does_not_outlive_its_session() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-epoch-tenant", "unmet-epoch-oid");
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(serde_json::Value::Null)).await;
        let context = svc.tenant_context(tenant).unwrap();
        let write = svc.default_graph_write_scopes();

        // The epoch alone, which also shuts out a grant it overtook: that one
        // must not replace what the new session was challenged for.
        challenged_write(&svc, tenant, ACRS).await;
        let before = svc.session_epoch();
        svc.bump_session_epoch();
        assert_plain_step_up(&svc, tenant, &url_slot, "the epoch moved").await;
        challenged_write(&svc, tenant, &ACRS.replace("c1", "c2")).await;
        assert!(!svc.remember_challenge(tenant, &write, Some(ACRS), None, before));
        svc.step_up_where_required(tenant, &write).await.unwrap();
        assert_eq!(
            authorize_claims(&url_slot)["access_token"]["acrs"]["value"],
            "c2"
        );

        // A sign-in neither carries it nor keeps it.
        challenged_write(&svc, tenant, ACRS).await;
        assert_eq!(svc.unmet_challenges.lock().len(), 1);
        svc.sign_in().await.unwrap();
        assert_eq!(recorded_query(&url_slot)["claims"], build_cae_claims(None));
        assert!(svc.unmet_challenges.lock().is_empty());
        assert_plain_step_up(&svc, tenant, &url_slot, "a new sign-in").await;

        // A sign-out drops it, and a grant it overtook leaves none behind.
        challenged_write(&svc, tenant, ACRS).await;
        let fence = svc.session_epoch();
        svc.sign_out(&context).await.unwrap();
        assert!(svc.unmet_challenges.lock().is_empty());
        assert!(!svc.remember_challenge(tenant, &write, Some(ACRS), None, fence));
        assert!(svc.unmet_challenges.lock().is_empty());
    }

    /// A launch restore has no session to step up in, so its interrupt leaves
    /// nothing for the sign-in card it ends at.
    #[tokio::test]
    async fn an_interrupted_restore_remembers_no_challenge() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("unmet-restore-tenant", "unmet-restore-oid");
        let (svc, _) = interrupted_service(&server, tenant, oid, interrupt(POLIDS.into())).await;
        let context = svc.known_tenants.lock().remove(tenant).unwrap();

        let result = svc.restore_session(&context).await;

        assert!(
            matches!(result, Err(AuthError::InteractionRequired(_))),
            "{:?}",
            result.err()
        );
        assert!(svc.unmet_challenges.lock().is_empty());
    }

    /// `ClaimsChallenge` prints no content, but the `claims` parameter built
    /// from one is a plain string, and the authorize URL holds it: no log line
    /// in the service may hand over either, as an argument or captured inside
    /// the message (`{request_claims}`). This reads names, so a value logged
    /// under a new one is beyond it; rename nothing on its way to a log line.
    #[test]
    fn no_log_line_names_the_claims() {
        const NAMES: [&str; 6] = [
            "claims",
            "request_claims",
            "challenge",
            "answered",
            "sent",
            "auth_url",
        ];
        /// What a macro call is handed: the code of its arguments, up to the
        /// parenthesis that closes it, and whatever its literals capture.
        fn handed(call: &str) -> String {
            let (mut out, mut depth) = (String::new(), 0);
            for (i, part) in call.replace("\\\"", "").split('"').enumerate() {
                if i % 2 == 1 {
                    for capture in part.replace("{{", "").split('{').skip(1) {
                        out.push_str(capture.split('}').next().unwrap_or_default());
                        out.push(' ');
                    }
                    continue;
                }
                for c in part.chars() {
                    depth += i32::from(c == '(') - i32::from(c == ')');
                    out.push(c);
                    if c == ')' && depth == 0 {
                        return out;
                    }
                }
            }
            out
        }
        let named = |call: &str| {
            // The URL's length is safe, and is logged.
            handed(call)
                .replace("auth_url.as_str().len()", "")
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .find(|word| NAMES.contains(word))
                .map(str::to_string)
        };
        for leak in [
            r#"info!(?claims, "asking")"#,
            r#"info!("asking for {request_claims:?}")"#,
            r#"info!(target: "auth", n = f(1), "a \"quoted\" {answered}")"#,
            r#"info!(url = %auth_url, "asking")"#,
        ] {
            assert!(named(leak).is_some(), "the scan misses {leak}");
        }
        assert_eq!(
            named(r#"info!(challenged, "the claims were {{sent}}"); f(claims)"#),
            None
        );

        let mut lines = 0;
        for source in [include_str!("mod.rs"), include_str!("wire.rs")] {
            let production: String = source
                .split("#[cfg(test)]")
                .next()
                .unwrap()
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(|line| [line, "\n"])
                .collect();
            for call in production.split("tracing::").skip(1) {
                lines += 1;
                assert_eq!(
                    named(call),
                    None,
                    "a log line names a claims value: {}",
                    handed(call)
                );
            }
        }
        assert!(lines >= 10, "the scan found only {lines} log lines");
    }

    /// The challenge is whatever the responder sent. One that is no JSON
    /// object, or too long for the authorize URL, is dropped: the interrupt is
    /// classified and the step-up runs exactly as if none had come.
    #[tokio::test]
    async fn an_unusable_challenge_is_dropped_never_an_error() {
        let server = MockServer::start().await;
        let oversized = ACRS.replace("c1", &"c".repeat(4096));
        let unusable = [
            "",
            "not json",
            "[1,2]",
            "{}",
            r#"{"access_token":"c1"}"#,
            oversized.as_str(),
        ];
        // From the resource.
        let (tenant, oid) = ("unusable-tenant", "unusable-oid");
        let (svc, url_slot) =
            interrupted_service(&server, tenant, oid, interrupt(serde_json::Value::Null)).await;
        for challenge in unusable {
            let error = challenged_write(&svc, tenant, challenge).await;
            assert!(
                matches!(error, AuthError::InteractionRequired(_)),
                "{challenge:.40}: {error:?}"
            );
            assert_plain_step_up(&svc, tenant, &url_slot, challenge).await;
        }
        // From Entra, including a `claims` that is not a string at all.
        let answers = unusable.into_iter().map(serde_json::Value::from).chain([
            serde_json::json!(7),
            serde_json::json!({ "access_token": {} }),
        ]);
        for (n, answer) in answers.enumerate() {
            let (tenant, oid) = (format!("unusable-{n}-tenant"), format!("unusable-{n}-oid"));
            let (svc, url_slot) =
                interrupted_service(&server, &tenant, &oid, interrupt(answer.clone())).await;
            let write = svc.default_graph_write_scopes();

            let result = svc.access_token_for_scopes_cae(&tenant, &write, None).await;

            assert!(
                matches!(result, Err(AuthError::InteractionRequired(_))),
                "{answer:.40}: {result:?}"
            );
            assert_plain_step_up(&svc, &tenant, &url_slot, "an unusable answer").await;
        }
    }

    #[tokio::test]
    async fn a_long_retry_after_on_the_token_endpoint_is_terminal() {
        // Honouring minutes of Retry-After would hold the per-scope refresh
        // lock (and every same-key caller) for the whole wait.
        let server = MockServer::start().await;
        let (tenant, oid) = ("long-retry-after-tenant", "long-retry-after-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", (TOKEN_RETRY_AFTER_MAX_SECS + 1).to_string()),
            )
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let started = std::time::Instant::now();
        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(result.is_err(), "{result:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(TOKEN_RETRY_AFTER_MAX_SECS));
        server.verify().await;
    }

    // ---- F115: the single-flight refresh, proven by behaviour ----

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_same_scope_requests_collapse_to_one_token_call() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("single-flight-tenant", "single-flight-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_ok("one-and-only").set_delay(std::time::Duration::from_millis(200)))
            .expect(1)
            .mount(&server)
            .await;
        let svc = Arc::new(signed_in_service(server.uri(), tenant, oid));

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let svc = svc.clone();
            set.spawn(async move {
                svc.access_token_for_scopes("single-flight-tenant", &arm_scopes())
                    .await
                    .map(|t| t.token.clone())
            });
        }
        let mut tokens = Vec::new();
        while let Some(joined) = set.join_next().await {
            tokens.push(joined.unwrap().unwrap());
        }

        assert_eq!(tokens.len(), 8);
        assert!(tokens.iter().all(|t| t == "one-and-only"), "{tokens:?}");
        server.verify().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn different_scope_sets_refresh_independently() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("per-key-tenant", "per-key-oid");
        // Each answer is held for `delay`; the responder records when each
        // request ARRIVED. Serialised behind one lock, the second cannot even
        // be sent until the first is answered, so the arrival gap is at least
        // `delay` by construction — no wall-clock budget to flake on.
        let delay = std::time::Duration::from_secs(2);
        let arrivals = Arc::new(Mutex::new(Vec::<std::time::Instant>::new()));
        let seen = arrivals.clone();
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(move |_: &wiremock::Request| {
                seen.lock().push(std::time::Instant::now());
                token_ok("per-key").set_delay(delay)
            })
            .expect(2)
            .mount(&server)
            .await;
        let svc = Arc::new(signed_in_service(server.uri(), tenant, oid));
        let vault = EntraAuthService::resource_default_scopes("https://vault.azure.net");

        let arm = arm_scopes();
        let (a, b) = tokio::join!(
            svc.access_token_for_scopes(tenant, &arm),
            svc.access_token_for_scopes(tenant, &vault),
        );

        a.unwrap();
        b.unwrap();
        server.verify().await;
        // The per-key locks let the second audience's request reach the
        // endpoint while the first was still held.
        let arrivals = arrivals.lock();
        assert_eq!(arrivals.len(), 2);
        let gap = arrivals[1].duration_since(arrivals[0]);
        assert!(
            gap < delay,
            "second request arrived {gap:?} after the first"
        );
    }

    #[tokio::test]
    async fn a_cae_challenge_bypasses_the_cache_and_sends_claims() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("cae-challenge-tenant", "cae-challenge-oid");
        // The challenge's claims are forwarded (merged with cp1).
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(wiremock::matchers::body_string_contains("claims="))
            .and(wiremock::matchers::body_string_contains("1700000000"))
            .respond_with(token_ok("re-minted"))
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            fresh_token("seeded", &read),
        );
        let challenge = URL_SAFE_NO_PAD
            .encode(r#"{"access_token":{"nbf":{"essential":true,"value":"1700000000"}}}"#);

        let token = svc
            .access_token_for_scopes_cae(tenant, &read, Some(&challenge))
            .await
            .unwrap();

        assert_eq!(token.token, "re-minted");
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "re-minted"
        );
        server.verify().await;
    }

    // ---- Token-edge hardening ----

    #[tokio::test]
    async fn an_absurd_token_lifetime_is_capped_not_a_panic() {
        for (n, expires_in) in [u64::MAX, 9_000_000_000_000].into_iter().enumerate() {
            let server = MockServer::start().await;
            let (tenant, oid) = (format!("ttl-cap-tenant-{n}"), format!("ttl-cap-oid-{n}"));
            Mock::given(method("POST"))
                .and(path(format!("/{tenant}/oauth2/v2.0/token")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "long-lived",
                    "expires_in": expires_in,
                    "token_type": "Bearer"
                })))
                .mount(&server)
                .await;
            let svc = signed_in_service(server.uri(), &tenant, &oid);

            let token = svc
                .access_token_for_scopes(&tenant, &arm_scopes())
                .await
                .unwrap();

            assert!(
                token.expires_at
                    <= Timestamp::now() + SignedDuration::from_secs(MAX_TOKEN_TTL_SECS),
                "expires_in {expires_in} → {:?}",
                token.expires_at
            );
        }
    }

    /// A 307 from `/token` must not replay the POST — refresh token or code +
    /// verifier — to the `Location` host.
    #[tokio::test]
    async fn a_redirect_from_the_token_endpoint_is_not_followed() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("redirect-tenant", "redirect-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("Location", format!("{}/elsewhere", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/elsewhere"))
            .respond_with(token_ok("stolen"))
            .expect(0)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(
                &result,
                Err(AuthError::UnexpectedResponder { status: 307, .. })
            ),
            "{result:?}"
        );
        server.verify().await;
    }

    // ---- V19: a non-Entra responder is named as one, never as Entra ----

    /// A TLS-inspecting proxy's block page at `/token` used to read as
    /// "Entra rejected the token exchange — verify the ids". It is reported as
    /// a foreign responder: status and content-type class only, never the page,
    /// and nothing is purged.
    #[tokio::test]
    async fn a_proxy_block_page_is_an_unexpected_responder() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("proxy-403-tenant", "proxy-403-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(403).set_body_raw(
                "<html><body>Blocked by policy: refresh_token=SECRET</body></html>",
                "text/html; charset=utf-8",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        let err = result.expect_err("a block page is no token");
        assert!(
            matches!(
                err,
                AuthError::UnexpectedResponder {
                    status: 403,
                    content_type_class: "html"
                }
            ),
            "{err:?}"
        );
        assert!(!err.to_string().contains("SECRET"), "{err}");
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        assert!(svc.known_tenants.lock().get(tenant).is_some());
        server.verify().await;
    }

    /// A captive portal answering 200 with a page is not a malformed Entra
    /// token (`serde`) either.
    #[tokio::test]
    async fn a_success_that_is_not_json_is_an_unexpected_responder() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("portal-200-tenant", "portal-200-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("<html>Sign in to Wi-Fi</html>", "text/html"),
            )
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(
                result,
                Err(AuthError::UnexpectedResponder {
                    status: 200,
                    content_type_class: "html"
                })
            ),
            "{result:?}"
        );
    }

    /// Entra's loop detection arrives as `400 invalid_grant` + AADSTS50196
    /// (Microsoft Learn, "Looping clients will be interrupted"). It says the
    /// client asked too often, not that the refresh token died, so it is
    /// `ServiceUnavailable` and the stored token survives — read as a plain
    /// `invalid_grant` it purged a live session.
    #[tokio::test]
    async fn a_request_loop_interrupt_never_purges_the_refresh_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("loop-tenant", "loop-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "AADSTS50196: The server terminated an operation because it encountered a loop while processing a request."
            })))
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(
                &result,
                Err(AuthError::ServiceUnavailable { status: 400, .. })
            ),
            "{result:?}"
        );
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
    }

    /// Entra's own throttle, past the wait the refresh lock allows, is not a
    /// config error (`token_exchange`): it is `ServiceUnavailable`, with the
    /// redacted AAD code, and nothing is purged.
    #[tokio::test]
    async fn a_terminal_throttle_is_service_unavailable() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("throttle-json-tenant", "throttle-json-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", (TOKEN_RETRY_AFTER_MAX_SECS + 1).to_string())
                    .set_body_json(serde_json::json!({
                        "error": "temporarily_unavailable",
                        "error_description": "AADSTS50196: The server terminated an operation because it encountered a client request loop."
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(
                &result,
                Err(AuthError::ServiceUnavailable { status: 429, detail })
                    if detail == "temporarily_unavailable (AADSTS50196)"
            ),
            "{result:?}"
        );
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        server.verify().await;
    }

    #[test]
    fn content_type_classes_are_coarse_metadata() {
        for (header, class) in [
            (None, "untyped"),
            (Some(""), "untyped"),
            (Some("text/html; charset=utf-8"), "html"),
            (Some("TEXT/HTML"), "html"),
            (Some("application/xhtml+xml"), "html"),
            (Some("application/json; charset=utf-8"), "json"),
            (Some("application/problem+json"), "json"),
            (Some("text/plain"), "text"),
            (Some("application/octet-stream"), "other"),
        ] {
            assert_eq!(content_type_class(header), class, "{header:?}");
        }
    }

    /// A body past the cap is refused before parsing — a well-formed token
    /// response, padded, would otherwise succeed.
    #[tokio::test]
    async fn an_oversized_token_response_is_refused_unparsed() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("oversized-tenant", "oversized-oid");
        let body = serde_json::json!({
            "access_token": "padded",
            "expires_in": 3600,
            "token_type": "Bearer",
            "padding": "x".repeat(MAX_TOKEN_RESPONSE_BYTES),
        });
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

        assert!(
            matches!(&result, Err(AuthError::TokenExchange(m)) if m == "token response too large"),
            "{result:?}"
        );
        assert!(svc.cache.get(tenant, &arm_scopes(), false).is_none());
    }

    /// A big block page is still a block page: past the cap, only a JSON
    /// success reads as a broken Entra answer; an error page is named for what
    /// it is, so the operator is not sent to re-check the ids.
    #[tokio::test]
    async fn an_oversized_proxy_page_is_not_a_token_exchange_failure() {
        for (status, expected) in [(403, "unexpected_responder"), (503, "service_unavailable")] {
            let server = MockServer::start().await;
            let tenant = format!("oversized-page-{status}");
            let tenant = tenant.as_str();
            let page = format!("<html>{}</html>", "x".repeat(MAX_TOKEN_RESPONSE_BYTES));
            Mock::given(method("POST"))
                .and(path(format!("/{tenant}/oauth2/v2.0/token")))
                .respond_with(
                    // An oversized body ends the attempt unread, so the 503
                    // is not retried.
                    ResponseTemplate::new(status).set_body_raw(page, "text/html"),
                )
                .mount(&server)
                .await;
            let svc = signed_in_service(server.uri(), tenant, "oversized-page-oid");

            let result = svc.access_token_for_scopes(tenant, &arm_scopes()).await;

            let code = match &result {
                Err(AuthError::UnexpectedResponder {
                    status: 403,
                    content_type_class: "html",
                }) => "unexpected_responder",
                Err(AuthError::ServiceUnavailable { status: 503, .. }) => "service_unavailable",
                _ => "other",
            };
            assert_eq!(code, expected, "{status}: {result:?}");
        }
    }

    /// A keyring that refuses the rotated refresh token on a SILENT refresh
    /// costs nothing: the access token is returned and cached, and the
    /// previous refresh token — still valid — stays stored.
    #[tokio::test]
    async fn a_silent_refresh_survives_a_keyring_that_refuses_the_rotated_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("keyring-hiccup-tenant", "keyring-hiccup-oid");
        let (t, o) = (tenant.to_string(), oid.to_string());
        // Armed in the responder: after the refresh token was loaded, before
        // the rotated one is saved.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(move |_: &wiremock::Request| {
                fail_next_keyring_op(&t, &o, 0);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "after-hiccup",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "refresh_token": "rt-rotated"
                }))
            })
            .mount(&server)
            .await;
        let svc = signed_in_service(server.uri(), tenant, oid);

        let token = svc
            .access_token_for_scopes(tenant, &arm_scopes())
            .await
            .unwrap();

        assert_eq!(token.token, "after-hiccup");
        assert_eq!(
            svc.cache.get(tenant, &arm_scopes(), false).unwrap().token,
            "after-hiccup"
        );
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
        assert!(svc.tenant_context(tenant).is_some());
    }

    /// The refresh's id token for `oid`, as a silent grant returns it.
    fn token_with_id(tenant: &str, oid: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "restored-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "id_token": id_token(tenant, Some(oid), "unused"),
        }))
    }

    #[tokio::test]
    async fn restore_session_takes_the_profile_from_the_refresh_id_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-upn-tenant", "restore-upn-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_with_id(tenant, oid))
            .mount(&server)
            .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        // Remembered before the account was renamed to ada@contoso.com.
        let remembered = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada.old@contoso.com".into()),
            display_name: Some("Ada (old)".into()),
        };

        let outcome = svc.restore_session(&remembered).await.unwrap();

        assert_eq!(outcome.tenant.username.as_deref(), Some("ada@contoso.com"));
        assert_eq!(outcome.tenant.display_name.as_deref(), Some("Ada"));
        assert_eq!(outcome.tenant.account_oid, oid);
        // Every later login_hint / X-AnchorMailbox reads the fresh UPN.
        assert_eq!(
            svc.tenant_context(tenant).unwrap().username.as_deref(),
            Some("ada@contoso.com")
        );
    }

    #[tokio::test]
    async fn restore_session_refuses_a_refresh_for_another_account() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-oid-tenant", "restore-oid-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_with_id(tenant, "someone-else"))
            .mount(&server)
            .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let remembered = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada@contoso.com".into()),
            display_name: None,
        };

        let result = svc.restore_session(&remembered).await;

        assert!(
            matches!(result, Err(AuthError::Authorization(_))),
            "{result:?}"
        );
        // Nothing of the foreign session is kept — nor its refresh token, which
        // would otherwise repeat this refusal on every launch.
        assert!(svc.tenant_context(tenant).is_none());
        assert!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .is_none()
        );
        assert_eq!(stored_token(tenant, oid), None);
    }

    /// `restore_session` deletes the stored refresh token on `Authorization`
    /// from its silent refresh, and the `restore_session` command drops
    /// `last_account` on it: both read it as the identity proof's refusal.
    /// That holds only while no `/token` answer classifies as `Authorization`
    /// — every OAuth error code, with or without an AADSTS code, maps
    /// elsewhere, and the classifier's module constructs no such error.
    #[test]
    fn no_token_endpoint_error_classifies_as_authorization() {
        let errors = [
            "invalid_request",
            "invalid_client",
            "invalid_grant",
            "unauthorized_client",
            "unsupported_grant_type",
            "invalid_scope",
            "access_denied",
            "interaction_required",
            "login_required",
            "consent_required",
            "server_error",
            "temporarily_unavailable",
            "invalid_resource",
            "an_error_entra_adds_later",
            "",
        ];
        let descriptions = [
            None,
            Some("AADSTS50020: User account from another tenant"),
            Some("AADSTS50076: Multi-factor authentication is required"),
            Some("AADSTS53003: Access has been blocked by Conditional Access"),
            Some("AADSTS65001: The user or administrator has not consented"),
            Some("AADSTS70008: The refresh token has expired"),
            Some("AADSTS700016: Application not found in the directory"),
            Some("no code at all"),
        ];
        for error in errors {
            for description in descriptions {
                let body = TokenErrorBody {
                    error: error.into(),
                    error_description: description.map(Into::into),
                    correlation_id: None,
                };
                let classified = classify_token_error(&body);
                assert!(
                    !matches!(classified, AuthError::Authorization(_)),
                    "{error:?} / {description:?} classified as {classified:?}"
                );
            }
        }
        let wire = include_str!("wire.rs");
        let production = wire.split("#[cfg(test)]").next().unwrap();
        assert!(
            !production.contains("AuthError::Authorization"),
            "wire.rs constructs `Authorization`: a `/token` answer could pass for a refused identity"
        );
    }

    /// An id token that does not parse has an unknown identity: refused, like
    /// the interactive flows refuse it — not read as "no id token". The check
    /// runs before anything is stored, so the refresh token the refused grant
    /// rotated is never written over the stored one.
    #[tokio::test]
    async fn restore_session_refuses_a_malformed_id_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-bad-id-tenant", "restore-bad-id-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "restored-token",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "rt-rotated-by-the-refused-grant",
                "id_token": "not-a-jwt",
            })))
            .mount(&server)
            .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let remembered = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada@contoso.com".into()),
            display_name: None,
        };

        let result = svc.restore_session(&remembered).await;

        assert!(
            matches!(result, Err(AuthError::TokenExchange(_))),
            "{result:?}"
        );
        assert!(svc.tenant_context(tenant).is_none());
        assert!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .is_none()
        );
        // Not a proven mismatch, so the stored token is left alone — and the
        // refused grant's rotated one never replaced it.
        assert_eq!(
            stored_token(tenant, oid).as_deref(),
            Some("stored-refresh-token")
        );
    }

    /// Nothing of a restore exists until its refresh proves the remembered
    /// account. It used to register the remembered context before the grant,
    /// so a concurrent acquisition minted — and was served — a token for an
    /// identity the restore went on to refuse, and cached it after the
    /// refusal had swept the tenant.
    #[tokio::test]
    async fn a_restore_in_flight_registers_nothing_and_serves_no_token() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-unproven-tenant", "restore-unproven-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(
                token_with_id(tenant, "someone-else")
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .mount(&server)
            .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let remembered = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada@contoso.com".into()),
            display_name: None,
        };
        let meanwhile = async {
            until_a_token_request_arrives(&server).await;
            let registered = svc.tenant_context(tenant);
            let minted = svc.access_token_for_scopes(tenant, &arm_scopes()).await;
            (registered, minted)
        };

        let (result, (registered, minted)) =
            tokio::join!(svc.restore_session(&remembered), meanwhile);

        assert!(registered.is_none(), "registered unproven: {registered:?}");
        assert!(matches!(minted, Err(AuthError::NotSignedIn)), "{minted:?}");
        assert!(
            matches!(result, Err(AuthError::Authorization(_))),
            "{result:?}"
        );
        assert!(svc.tenant_context(tenant).is_none());
        assert!(svc.cache.get(tenant, &arm_scopes(), false).is_none());
        assert!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .is_none()
        );
        assert_eq!(stored_token(tenant, oid), None);
    }

    /// A restore against a live session returns that session as it is: no
    /// grant, no relabel. It used to register the remembered context over it;
    /// a fresh cached token then passed for proof (a cache hit carries no id
    /// token), so another account's session read as the remembered one — and
    /// with nothing cached, the remembered account's grant failed and
    /// unregistered the live session.
    #[tokio::test]
    async fn restore_session_returns_a_live_session_as_it_is() {
        for cached in [true, false] {
            let server = MockServer::start().await;
            let tenant = format!("restore-live-{cached}");
            let (tenant, live) = (tenant.as_str(), "restore-live-oid");
            Mock::given(method("POST"))
                .respond_with(token_ok("never-minted"))
                .expect(0)
                .mount(&server)
                .await;
            let svc = signed_in_service(server.uri(), tenant, live);
            let read = svc.default_graph_read_scopes();
            if cached {
                svc.cache.put(
                    tenant.to_string(),
                    &read,
                    true,
                    fresh_token("live-read", &read),
                );
            }
            let remembered = TenantContext {
                tenant_id: tenant.into(),
                account_oid: "restore-remembered-oid".into(),
                username: Some("old@contoso.com".into()),
                display_name: None,
            };

            let outcome = svc.restore_session(&remembered).await;

            let outcome = outcome.unwrap_or_else(|e| panic!("cached {cached}: {e:?}"));
            assert_eq!(outcome.tenant.account_oid, live, "cached {cached}");
            assert_eq!(
                svc.tenant_context(tenant).map(|t| t.account_oid).as_deref(),
                Some(live),
                "cached {cached}"
            );
            if cached {
                assert_eq!(
                    svc.cache.get(tenant, &read, true).unwrap().token,
                    "live-read"
                );
            }
            assert_eq!(
                stored_token(tenant, live).as_deref(),
                Some("stored-refresh-token")
            );
            server.verify().await;
        }
    }

    /// A cached token proves nothing (a cache hit carries no id token), so a
    /// restore never takes one: with a straggler's token in the read slot and
    /// nothing registered, it still runs its grant and checks the id token,
    /// and the session is registered with the token that proved it.
    #[tokio::test]
    async fn a_restore_never_takes_a_cached_token_for_proof() {
        let server = MockServer::start().await;
        let (tenant, oid) = ("restore-leftover-tenant", "restore-leftover-oid");
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(token_with_id(tenant, oid))
            .expect(1)
            .mount(&server)
            .await;
        let svc = relaunched_service(server.uri(), tenant, oid);
        let read = svc.default_graph_read_scopes();
        svc.cache.put(
            tenant.to_string(),
            &read,
            true,
            fresh_token("straggler", &read),
        );
        let remembered = TenantContext {
            tenant_id: tenant.into(),
            account_oid: oid.into(),
            username: Some("ada.old@contoso.com".into()),
            display_name: None,
        };

        let outcome = svc.restore_session(&remembered).await.unwrap();

        // The profile comes from the refresh's id token: the grant ran.
        assert_eq!(outcome.tenant.username.as_deref(), Some("ada@contoso.com"));
        assert_eq!(
            svc.cache.get(tenant, &read, true).unwrap().token,
            "restored-token"
        );
        assert!(svc.tenant_context(tenant).is_some());
        server.verify().await;
    }

    /// The interactive flows keep failing on a keyring refusal (only the silent
    /// refresh is best-effort): a session the keyring could not record is
    /// reported while the operator is present.
    #[tokio::test]
    async fn an_interactive_sign_in_still_fails_when_the_keyring_refuses() {
        use wiremock::Respond as _;
        let server = MockServer::start().await;
        let (tenant, oid) = ("signin-keyring-tenant", "signin-keyring-oid");
        let (svc, nonce, _) = interactive_service(server.uri(), tenant);
        let inner = interactive_token_response(tenant, Some(oid), None, nonce);
        let (t, o) = (tenant.to_string(), oid.to_string());
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .respond_with(move |req: &wiremock::Request| {
                fail_next_keyring_op(&t, &o, 0);
                inner.respond(req)
            })
            .mount(&server)
            .await;

        let result = svc.sign_in().await;

        assert!(matches!(result, Err(AuthError::Keyring(_))), "{result:?}");
        assert!(svc.known_tenants.lock().is_empty());
        assert_eq!(stored_token(tenant, oid), None);
    }

    /// The token slots key on the tenant, not the account: a sign-in as B must
    /// not leave A's write token for B's next write.
    #[tokio::test]
    async fn sign_in_as_another_account_drops_the_previous_accounts_tokens() {
        let server = MockServer::start().await;
        let (tenant, oid_a, oid_b) = ("switch-tenant", "switch-oid-a", "switch-oid-b");
        let mut svc = signed_in_service(server.uri(), tenant, oid_a);
        let nonce = Arc::new(Mutex::new(None));
        svc.open_browser = redirecting_opener(nonce.clone(), Arc::new(AtomicUsize::new(0)));
        mount_interactive_token(&server, tenant, tenant, Some(oid_b), None, nonce).await;
        let write = svc.default_graph_write_scopes();
        svc.cache.put(
            tenant.to_string(),
            &write,
            true,
            fresh_token("account-a-write", &write),
        );
        svc.cache.put(
            tenant.to_string(),
            &arm_scopes(),
            false,
            fresh_token("account-a-arm", &arm_scopes()),
        );

        let epoch_before = svc.session_epoch();
        let outcome = svc.sign_in().await.unwrap();

        assert_eq!(outcome.tenant.account_oid, oid_b);
        // The session epoch moved, so anything built for account A (an
        // adapter, a late refresh) is refused from here on.
        assert!(svc.session_epoch() > epoch_before);
        assert!(svc.cache.get(tenant, &write, true).is_none());
        assert!(svc.cache.get(tenant, &arm_scopes(), false).is_none());
        assert_eq!(
            svc.cache
                .get(tenant, &svc.default_graph_read_scopes(), true)
                .unwrap()
                .token,
            "interactive-at"
        );
    }

    #[tokio::test]
    async fn forget_previous_account_never_deletes_the_live_session() {
        let (tenant, live, previous) = ("forget-prev-tenant", "forget-live-oid", "forget-prev-oid");
        let svc = signed_in_service("http://localhost".into(), tenant, live);
        save_refresh_token(tenant, previous, "previous-refresh-token").unwrap();

        svc.forget_previous_account(tenant, live).await.unwrap();
        svc.forget_previous_account(tenant, previous).await.unwrap();

        assert_eq!(
            stored_token(tenant, live).as_deref(),
            Some("stored-refresh-token")
        );
        assert_eq!(stored_token(tenant, previous), None);
    }
}
