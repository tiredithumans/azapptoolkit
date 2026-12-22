//! Small shared helpers that don't belong to a single component.

use std::collections::HashSet;
use std::hash::Hash;

use azapptoolkit_core::audit::{CredentialStatus, EXPIRY_WARNING_DAYS};
use jiff::Timestamp;
use jiff::civil::Date;
use leptos::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::components::ui::BadgeTone;

/// Keep-alive wrapper for a tab/view: the body mounts on first visit (tracked in
/// `visited`) and thereafter stays in the DOM, toggled via `display` so its
/// state (scroll, inputs, loaded resources) survives switching away and back.
/// Generic over the key `K` so it serves both the shell's `ActiveView` nav and a
/// detail pane's string-keyed sub-tabs (`target` takes anything `Into<K>`, e.g.
/// a `&'static str` for a `String` key).
///
/// The body is erased to `AnyView` **here**, not at the call sites. A detail
/// pane mounts eight to ten tabs through this, and Leptos view types are deeply
/// nested tuples: carrying them through the `Show`/`div` wrapper concretely made
/// every instantiation a distinct, enormous type and crashed `rust-lld` with a
/// SIGBUS while linking the wasm binary (an LLVM crash, not a diagnosable
/// error). Erasing once collapses the wrapper's type to the same shape for every
/// tab, which is what the `match`-with-`.into_any()`-arms these calls replaced
/// was doing implicitly. Don't "optimize" this boxing away.
pub fn keep_alive<K, F, V>(
    active: RwSignal<K>,
    visited: RwSignal<HashSet<K>>,
    target: impl Into<K>,
    body: F,
) -> impl IntoView
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    F: Fn() -> V + Send + Sync + 'static,
    V: IntoView + Send + 'static,
{
    let target = target.into();
    let key = target.clone();
    view! {
        <Show when=move || visited.with(|s| s.contains(&key)) fallback=|| ()>
            {
                // Clone per render so the inner `style:display` closure owns its
                // own key — the Show children fn must stay `Fn`, not move the
                // captured `target` out (matters when K isn't `Copy`, e.g. String).
                let target = target.clone();
                view! {
                    <div style:display=move || {
                        if active.with(|a| *a == target) { "contents" } else { "none" }
                    }>{body().into_any()}</div>
                }
            }
        </Show>
    }
}

/// Takes keyboard focus off the focused element when it sits inside `scope`
/// (anywhere in the document for `None`). Call it **before** the write that
/// disposes that subtree — closing a dialog, closing an open item, a tenant
/// switch, a tab rebuild.
///
/// Chromium fires `blur` synchronously while it removes a focused element, and
/// by then the reactive owner is already cleaned up, so a blur handler that
/// reads what its component owns panics the webview. Thaw's `Input` /
/// `Textarea` did (Escape on a dialog with the caret in a field, or
/// Cmd/Ctrl-W on a pane with one focused); `ui::Input` and `ui::Textarea` have
/// no such handler, but a view's own `on:blur` still can.
/// Blurring first runs that handler while everything it reads is still alive,
/// and the removal that follows has no focused element left to blur.
pub fn blur_focus_within(scope: Option<&web_sys::Element>) {
    use wasm_bindgen::JsCast;
    let Some(active) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
    else {
        return;
    };
    if scope.is_some_and(|scope| !scope.contains(Some(&active))) {
        return;
    }
    if let Ok(el) = active.dyn_into::<web_sys::HtmlElement>() {
        let _ = el.blur();
    }
}

/// [`blur_focus_within`] for the first element matching `selector` — for a
/// caller in the state layer that holds no `NodeRef` (the open-items working
/// set). A no-op when nothing matches.
pub fn blur_focus_within_selector(selector: &str) {
    if let Some(scope) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.query_selector(selector).ok().flatten())
    {
        blur_focus_within(Some(&scope));
    }
}

/// Whether this is an Apple platform, where the accelerator key is ⌘ rather
/// than Ctrl. Read from the webview's own `navigator` (WKWebView on macOS
/// reports "MacIntel"), so it needs no backend round trip.
pub fn is_apple_platform() -> bool {
    web_sys::window()
        .map(|w| w.navigator())
        .and_then(|n| n.platform().ok())
        .is_some_and(|p| is_apple_platform_name(&p))
}

/// [`is_apple_platform`]'s test on a `navigator.platform` value.
fn is_apple_platform_name(platform: &str) -> bool {
    let p = platform.to_ascii_lowercase();
    p.starts_with("mac") || p.starts_with("iphone") || p.starts_with("ipad")
}

/// A shortcut as this platform writes it: `⌘K` on a Mac, `Ctrl+K` elsewhere.
/// The app used to print "Ctrl/Cmd+K" everywhere and leave the reader to pick.
pub fn accel(key: &str) -> String {
    accel_on(is_apple_platform(), key)
}

/// [`accel`] for a known platform (the unit-testable half).
pub fn accel_on(apple: bool, key: &str) -> String {
    if apple {
        format!("⌘{key}")
    } else {
        format!("Ctrl+{key}")
    }
}

/// The accelerator-click gesture in this platform's words: `⌘-click` /
/// `Ctrl-click`.
pub fn accel_click() -> &'static str {
    if is_apple_platform() {
        "⌘-click"
    } else {
        "Ctrl-click"
    }
}

/// Reads a `localStorage` value by key, returning `None` when the key is
/// absent or the storage API is unavailable. Shared by the credential
/// rotate-vault prefill (`credentials_tab`) and the saved-views persistence
/// (`saved_views`), where it had been independently redefined byte-for-byte.
pub fn ls_get(key: &str) -> Option<String> {
    web_sys::window()?
        .local_storage()
        .ok()
        .flatten()?
        .get_item(key)
        .ok()
        .flatten()
}

/// Writes a `localStorage` value (fire-and-forget; a storage failure is
/// silently ignored). Paired with [`ls_get`].
pub fn ls_set(key: &str, value: &str) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(key, value);
    }
}

/// Writes `value` to the system clipboard and reports whether it landed.
///
/// `writeText` can reject (the webview lost focus, clipboard permission denied),
/// so a caller that shows "Copied" — above all on a one-time reveal, whose value
/// is gone once the dialog closes — must honour this result rather than assume
/// success. `false` also when there is no window.
pub async fn write_clipboard(value: &str) -> bool {
    let Some(win) = web_sys::window() else {
        return false;
    };
    let promise = win.navigator().clipboard().write_text(value);
    JsFuture::from(promise).await.is_ok()
}

/// The standard "no tenant selected" IPC error. Views guard on the active
/// tenant before invoking a command; centralizing this keeps the code + message
/// identical everywhere (it had been independently redefined in 7 files).
pub fn no_tenant() -> azapptoolkit_dto::UiError {
    azapptoolkit_dto::UiError {
        code: "no_tenant".into(),
        message: "tenant missing".into(),
        retryable: false,
    }
}

/// Converts raw certificate file bytes into the text payload
/// `add_certificate_credential` accepts. Three file shapes exist in the wild:
/// PEM text and bare-base64 text pass through unchanged (the backend's
/// normalizer already handles both), while binary DER (`.cer`/`.crt` exported
/// as DER — never valid UTF-8 in practice, the second byte is a bare
/// continuation byte) is base64-encoded. Double-encoding a base64 text file
/// would make Graph see text bytes instead of the certificate.
pub fn cert_payload_from_bytes(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let is_bare_base64 = |text: &str| {
        let stripped: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        !stripped.is_empty() && STANDARD.decode(&stripped).is_ok()
    };
    match std::str::from_utf8(bytes) {
        Ok(text) if text.contains("-----BEGIN") || is_bare_base64(text) => text.to_string(),
        _ => STANDARD.encode(bytes),
    }
}

/// Renders Graph's `customKeyIdentifier` as the uppercase hex string the portal
/// shows in its Thumbprint column.
///
/// One definition only: [`azapptoolkit_core::thumbprint::canonical`], shared
/// with the backend. Decoding it here by hand is what made a hand-uploaded
/// certificate — whose identifier is already hex, and whose 40 hex characters
/// are *also* valid base64 — render 60 characters of garbage instead of its
/// thumbprint.
pub fn thumbprint_hex(custom_key_identifier: &str) -> Option<String> {
    azapptoolkit_core::thumbprint::canonical(custom_key_identifier)
}

/// Splits a free-text box into trimmed, non-empty entries, accepting newline-,
/// comma-, or semicolon-separated input. Shared by every scope form (Exchange
/// mail-enabled group lists, SharePoint site URLs) and the audit's scoping
/// remediations, which all let an admin paste a list however they like.
pub fn parse_lines(raw: &str) -> Vec<String> {
    raw.split(['\n', ',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// A timestamp rendered for display: the relative phrase a surface shows and
/// the exact UTC stamp it hovers. Paired because a relative phrase alone is
/// unciteable — an operator writing a change ticket needs the absolute time —
/// and an absolute stamp alone is the thing nobody does the arithmetic on.
pub struct TimeAgo {
    pub relative: String,
    pub exact: String,
}

/// Renders `then` as a short "how long ago" phrase relative to `now`.
///
/// Deliberately coarse: the question a posture surface answers is "are these
/// numbers current?", not "how many seconds old are they?", so the buckets
/// stop at days and a sub-minute age reads "just now". A `then` in the future
/// (clock skew across a suspend/resume, or a machine whose clock drifted)
/// reads "just now" as well rather than "in 3 minutes" — the phrase describes
/// something that already happened.
pub fn relative_time(now: Timestamp, then: Timestamp) -> String {
    let secs = now.duration_since(then).as_secs();
    if secs < 60 {
        return "just now".to_string();
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins} min ago");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours} hour{} ago", plural(hours));
    }
    let days = hours / 24;
    format!("{days} day{} ago", plural(days))
}

/// `""` for exactly one, `"s"` otherwise — the regular English plural suffix,
/// so a count line reads "1 app" / "3 apps" and never the ticket-unfriendly
/// "app(s)". Generic over the integer types the DTOs carry.
pub fn plural<N: PartialEq + From<u8>>(n: N) -> &'static str {
    if n == N::from(1) { "" } else { "s" }
}

/// `"{n} {one}"` or `"{n} {many}"`: a count with its agreeing noun, for
/// irregular plurals (mailbox/mailboxes, identity/identities) and for a phrase
/// whose verb must agree too (`count_noun(n, "app was", "apps were")`).
pub fn count_noun<N: std::fmt::Display + PartialEq + From<u8>>(
    n: N,
    one: &str,
    many: &str,
) -> String {
    let noun = if n == N::from(1) { one } else { many };
    format!("{n} {noun}")
}

/// Parses an RFC3339 timestamp into its display pair — for the RFC3339
/// `String` stamps the DTO crate carries where a bad value must degrade only
/// its own field (see the `azapptoolkit-dto` crate doc; `Timestamp`
/// fields arrive already parsed). `None` when the string isn't a timestamp —
/// the caller renders nothing at all, because a stamp we can't read is a bug
/// on our side, not a state an operator can act on.
pub fn time_ago(rfc3339: &str) -> Option<TimeAgo> {
    let then = str::parse::<Timestamp>(rfc3339).ok()?;
    Some(TimeAgo {
        relative: relative_time(Timestamp::now(), then),
        exact: fmt_datetime(then),
    })
}

/// Display-only "critical" expiry tier (the legacy `Constants.ps1:203` 7-day
/// tier), defined beside the credential rows it applies to so Home's
/// "≤ 7 days" count (reduced in the backend) and the Credentials tab's chip
/// use one value.
pub use azapptoolkit_dto::credentials::EXPIRY_CRITICAL_DAYS;

/// Whole days until `end`, **floored** (`div_euclid`) — the rule the SSO
/// certificate backend uses (`commands/sso/mod.rs` "Floored, not truncated";
/// `auth-and-consent.md`). A credential that lapsed 12 hours ago is `-1`, never
/// a `0` indistinguishable from "expires today".
///
/// Not for the audit's whole-day `is_expired` surfaces (the Credentials
/// dashboard, the app-registration Credentials tab), which truncate on purpose
/// so their counts match what the removal sweeps delete.
pub fn floored_days_until(end: Timestamp, now: Timestamp) -> i64 {
    end.duration_since(now).as_secs().div_euclid(86_400)
}

/// The one expiry phrase, for a **floored** day count: "12d left" / "0d left" /
/// "Expired" / "Expired 3d ago". The past magnitude is whole days elapsed
/// (`-days - 1`), truncated like [`relative_time`], so it never claims a
/// credential died earlier than it did.
pub fn expiry_label(days: i64) -> String {
    if days >= 0 {
        return format!("{days}d left");
    }
    match -days - 1 {
        0 => "Expired".to_string(),
        k => format!("Expired {k}d ago"),
    }
}

/// Badge tone (`Danger` / `Warning` / `Ok`) for a floored day count.
pub fn expiry_tone(days: i64) -> BadgeTone {
    if days <= EXPIRY_CRITICAL_DAYS {
        BadgeTone::Danger
    } else if days <= EXPIRY_WARNING_DAYS {
        BadgeTone::Warning
    } else {
        BadgeTone::Ok
    }
}

/// Date-only display (`YYYY-MM-DD`) — the app's one day format.
pub fn fmt_day(d: Timestamp) -> String {
    utc_date(d).to_string()
}

/// The UTC calendar day `t` falls on — the day every date-only surface shows.
pub fn utc_date(t: Timestamp) -> Date {
    jiff::tz::Offset::UTC.to_datetime(t).date()
}

/// Midnight UTC at the start of `d`. `None` only past jiff's supported range.
pub fn utc_midnight(d: Date) -> Option<Timestamp> {
    jiff::tz::Offset::UTC
        .to_timestamp(d.to_datetime(jiff::civil::Time::midnight()))
        .ok()
}

/// [`fmt_day`], or "—" when there is no date.
pub fn fmt_date(d: Option<Timestamp>) -> String {
    d.map(fmt_day).unwrap_or_else(|| "—".to_string())
}

/// Absolute timestamp display — `%Y-%m-%d %H:%M UTC` (a last sign-in, an
/// activity row, [`time_ago`]'s exact stamp).
pub fn fmt_datetime(d: Timestamp) -> String {
    d.strftime("%Y-%m-%d %H:%M UTC").to_string()
}

/// Inclusive `[after, before]` creation-date filter shared by the App
/// Registration and Enterprise Application lists. Both bounds are day-granular
/// and optional — an unset date picker leaves that side open, and with both
/// unset every row passes. When either bound is set, a row whose creation
/// timestamp is missing is excluded (it can't be placed in the window). An
/// inverted range (`after` later than `before`) matches nothing.
pub fn created_in_range(
    created: Option<Timestamp>,
    after: Option<Date>,
    before: Option<Date>,
) -> bool {
    let Some(day) = created.map(utc_date) else {
        // Unknown creation date: keep it only while neither bound is active.
        return after.is_none() && before.is_none();
    };
    after.is_none_or(|a| day >= a) && before.is_none_or(|b| day <= b)
}

/// The expiry boards' banner: what has expired, what is about to, and only the
/// halves that are not zero. `None` when both are.
pub fn expiry_sentence(
    expired: usize,
    soon: usize,
    (one, many): (&str, &str),
    when: &str,
) -> Option<String> {
    let verb = if soon == 1 { "expires" } else { "expire" };
    match (expired, soon) {
        (0, 0) => None,
        (0, _) => Some(format!("{} {verb} {when}.", count_noun(soon, one, many))),
        (_, 0) => Some(format!(
            "{} already expired.",
            count_noun(expired, one, many)
        )),
        _ => Some(format!(
            "{} already expired; {soon} {verb} {when}.",
            count_noun(expired, one, many)
        )),
    }
}

#[cfg(test)]
mod tests {
    /// A zero half is left out, not announced.
    #[test]
    fn expiry_sentence_names_only_what_is_there() {
        let say = |expired, soon| super::expiry_sentence(expired, soon, ("cert", "certs"), "soon");
        assert_eq!(say(0, 0), None);
        assert_eq!(say(0, 1).as_deref(), Some("1 cert expires soon."));
        assert_eq!(say(0, 2).as_deref(), Some("2 certs expire soon."));
        assert_eq!(say(1, 0).as_deref(), Some("1 cert already expired."));
        assert_eq!(
            say(2, 1).as_deref(),
            Some("2 certs already expired; 1 expires soon.")
        );
    }

    use jiff::SignedDuration;
    /// The accelerator is written the way the platform writes it, and the
    /// platform is read from `navigator.platform`'s own values.
    #[test]
    fn a_shortcut_is_written_in_the_platforms_notation() {
        assert_eq!(super::accel_on(true, "K"), "⌘K");
        assert_eq!(super::accel_on(false, "K"), "Ctrl+K");
        for mac in ["MacIntel", "MacARM", "iPhone", "iPad"] {
            assert!(super::is_apple_platform_name(mac), "{mac}");
        }
        for other in ["Win32", "Linux x86_64", ""] {
            assert!(!super::is_apple_platform_name(other), "{other}");
        }
    }

    use super::*;

    #[test]
    fn plural_drops_the_suffix_only_for_exactly_one() {
        assert_eq!(plural(0usize), "s");
        assert_eq!(plural(1usize), "");
        assert_eq!(plural(2usize), "s");
        assert_eq!(plural(0i64), "s");
        assert_eq!(plural(1i64), "");
        assert_eq!(plural(2i64), "s");
        assert_eq!(plural(0u32), "s");
        assert_eq!(plural(1u32), "");
        assert_eq!(plural(2u32), "s");
    }

    #[test]
    fn count_noun_pairs_the_count_with_its_agreeing_noun() {
        assert_eq!(count_noun(1usize, "identity", "identities"), "1 identity");
        assert_eq!(count_noun(4u32, "identity", "identities"), "4 identities");
        assert_eq!(count_noun(0i64, "app", "apps"), "0 apps");
        assert_eq!(count_noun(1usize, "app was", "apps were"), "1 app was");
    }

    #[test]
    fn parse_lines_splits_on_newline_comma_semicolon_and_trims() {
        assert_eq!(parse_lines("group1\ngroup2"), ["group1", "group2"]);
        assert_eq!(parse_lines("a, b; c"), ["a", "b", "c"]);
        assert_eq!(parse_lines("  spaces  \n  trim  "), ["spaces", "trim"]);
    }

    #[test]
    fn parse_lines_drops_empty_fields() {
        assert!(parse_lines("").is_empty());
        assert!(parse_lines("\n\n,;").is_empty());
        assert_eq!(parse_lines("a,,,b"), ["a", "b"]);
    }

    #[test]
    fn cert_payload_passes_pem_text_through() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAAAAA==\n-----END CERTIFICATE-----\n";
        assert_eq!(cert_payload_from_bytes(pem.as_bytes()), pem);
    }

    #[test]
    fn cert_payload_base64_encodes_binary_der() {
        // 0x30 = ASN.1 SEQUENCE — the first byte of any real DER certificate.
        let der = [0x30u8, 0x82, 0x01, 0x0a, 0x00, 0xff];
        assert_eq!(cert_payload_from_bytes(&der), "MIIBCgD/");
    }

    #[test]
    fn cert_payload_passes_bare_base64_text_through() {
        // A .pem/.cer holding bare base64 (no armour) must NOT be re-encoded —
        // Graph would otherwise see the text bytes instead of the certificate.
        assert_eq!(cert_payload_from_bytes(b"MIIBCgD/\n"), "MIIBCgD/\n");
    }

    #[test]
    fn cert_payload_encodes_non_base64_text_as_binary() {
        // Text that is neither PEM nor base64 falls through to the binary
        // path; the backend's decode then rejects it loudly either way.
        let payload = cert_payload_from_bytes(b"not a certificate!");
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        assert_eq!(STANDARD.decode(payload).unwrap(), b"not a certificate!");
    }

    #[test]
    fn thumbprint_hex_renders_uppercase_pairs() {
        // base64 of bytes [0xAB, 0xCD, 0x01]
        assert_eq!(thumbprint_hex("q80B").as_deref(), Some("ABCD01"));
        assert!(thumbprint_hex("!!notbase64!!").is_none());
        // An already-hex identifier passes through instead of being decoded as
        // base64 (which it also is) into 60 characters of garbage.
        assert_eq!(
            thumbprint_hex("0f7a2c9b1e4d6a8f3b5c2e1d9a4f6b8c0e2d4a6f").as_deref(),
            Some("0F7A2C9B1E4D6A8F3B5C2E1D9A4F6B8C0E2D4A6F"),
        );
    }

    #[test]
    fn created_in_range_bounds_are_inclusive_and_optional() {
        let at = |y, m, d| {
            utc_midnight(Date::new(y, m, d).ok()?).map(|t| t + SignedDuration::from_hours(12))
        };
        let on = |y, m, d| Date::new(y, m, d).ok();
        let created = at(2024, 6, 15);

        // No bounds → always included (even a missing creation date).
        assert!(created_in_range(created, None, None));
        assert!(created_in_range(None, None, None));

        // Lower bound is inclusive.
        assert!(created_in_range(created, on(2024, 6, 15), None));
        assert!(created_in_range(created, on(2024, 6, 14), None));
        assert!(!created_in_range(created, on(2024, 6, 16), None));

        // Upper bound is inclusive.
        assert!(created_in_range(created, None, on(2024, 6, 15)));
        assert!(created_in_range(created, None, on(2024, 6, 16)));
        assert!(!created_in_range(created, None, on(2024, 6, 14)));

        // Closed window.
        assert!(created_in_range(created, on(2024, 6, 1), on(2024, 6, 30)));
        assert!(!created_in_range(created, on(2024, 7, 1), on(2024, 7, 31)));

        // Inverted range (after later than before) matches nothing.
        assert!(!created_in_range(created, on(2024, 6, 20), on(2024, 6, 10)));

        // A missing creation date is excluded once any bound is active.
        assert!(!created_in_range(None, on(2024, 1, 1), None));
        assert!(!created_in_range(None, None, on(2024, 12, 31)));
    }

    #[test]
    fn relative_time_buckets_by_minutes_hours_then_days() {
        let now = "2026-09-02T12:00:00Z".parse::<Timestamp>().unwrap();
        let ago = |d: SignedDuration| relative_time(now, now - d);

        assert_eq!(ago(SignedDuration::from_secs(0)), "just now");
        assert_eq!(ago(SignedDuration::from_secs(59)), "just now");
        assert_eq!(ago(SignedDuration::from_mins(1)), "1 min ago");
        assert_eq!(ago(SignedDuration::from_mins(12)), "12 min ago");
        assert_eq!(ago(SignedDuration::from_mins(59)), "59 min ago");
        assert_eq!(ago(SignedDuration::from_hours(1)), "1 hour ago");
        assert_eq!(ago(SignedDuration::from_hours(3)), "3 hours ago");
        assert_eq!(ago(SignedDuration::from_hours(23)), "23 hours ago");
        assert_eq!(ago(SignedDuration::from_hours(24)), "1 day ago");
        assert_eq!(ago(SignedDuration::from_hours(9 * 24)), "9 days ago");
        // Truncation, never rounding up: 89 minutes is "1 hour ago", so the
        // phrase can never claim a scan is fresher than it is.
        assert_eq!(ago(SignedDuration::from_mins(89)), "1 hour ago");
    }

    #[test]
    fn a_future_timestamp_reads_as_just_now() {
        // Clock skew (a suspended laptop, a drifted VM) must not produce
        // "-3 min ago" on a security surface.
        let now = "2026-09-02T12:00:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(
            relative_time(now, now + SignedDuration::from_hours(2)),
            "just now"
        );
    }

    #[test]
    fn time_ago_parses_rfc3339_and_pairs_it_with_the_exact_stamp() {
        let t = time_ago("2026-09-02T09:30:00+00:00").expect("valid RFC3339");
        assert_eq!(t.exact, "2026-09-02 09:30 UTC");
        assert!(t.relative.ends_with("ago") || t.relative == "just now");
        // A non-UTC offset is normalized to UTC rather than displayed as-is.
        let offset = time_ago("2026-09-02T11:30:00+02:00").expect("valid RFC3339");
        assert_eq!(offset.exact, "2026-09-02 09:30 UTC");
        // Unparseable input renders nothing at all.
        assert!(time_ago("not a timestamp").is_none());
    }

    #[test]
    fn floored_days_until_floors_rather_than_truncates() {
        let now = "2026-09-02T12:00:00Z".parse::<Timestamp>().unwrap();
        let d = |delta: SignedDuration| floored_days_until(now + delta, now);
        // The regression: lapsed 12h ago is -1, not a truncated 0 ("0d left").
        assert_eq!(d(-SignedDuration::from_hours(12)), -1);
        assert_eq!(d(SignedDuration::from_hours(12)), 0);
        assert_eq!(d(-SignedDuration::from_hours(24)), -1);
        assert_eq!(
            d(-SignedDuration::from_hours(24) - SignedDuration::from_secs(1)),
            -2
        );
        assert_eq!(d(SignedDuration::from_hours(7 * 24)), 7);
        assert_eq!(
            d(SignedDuration::from_hours(7 * 24) - SignedDuration::from_secs(1)),
            6
        );
    }

    #[test]
    fn expiry_label_one_vocabulary() {
        assert_eq!(expiry_label(12), "12d left");
        assert_eq!(expiry_label(0), "0d left");
        assert_eq!(expiry_label(1), "1d left");
        assert_eq!(expiry_label(-1), "Expired");
        assert_eq!(expiry_label(-2), "Expired 1d ago");
        assert_eq!(expiry_label(-4), "Expired 3d ago");
        // An end 12h in the past renders "Expired", never "0d left".
        let now = "2026-09-02T12:00:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(
            expiry_label(floored_days_until(
                now - SignedDuration::from_hours(12),
                now
            )),
            "Expired"
        );
    }

    #[test]
    fn expiry_tone_thresholds() {
        assert_eq!(expiry_tone(-1), BadgeTone::Danger);
        assert_eq!(expiry_tone(7), BadgeTone::Danger);
        assert_eq!(expiry_tone(8), BadgeTone::Warning);
        assert_eq!(expiry_tone(30), BadgeTone::Warning);
        assert_eq!(expiry_tone(31), BadgeTone::Ok);
    }

    #[test]
    fn fmt_helpers() {
        let t = "2026-09-02T09:30:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(fmt_date(None), "—");
        assert_eq!(fmt_date(Some(t)), "2026-09-02");
        assert_eq!(fmt_day(t), "2026-09-02");
        assert_eq!(fmt_datetime(t), "2026-09-02 09:30 UTC");
    }
}

/// Case-insensitive substring test that allocates **nothing** for the common
/// (ASCII) case.
///
/// `needle_lower` must already be lowercased — every caller lowercases the query
/// once per keystroke. The haystack, though, is a different row on every call:
/// `haystack.to_lowercase().contains(needle)` allocated one `String` per row per
/// filter pass, so a settled keystroke over a 10 000-row tenant list allocated
/// tens of thousands of times.
///
/// For an all-ASCII haystack, ASCII-insensitive matching is *identical* to full
/// Unicode lowercasing, so the fast path is exact rather than an approximation.
/// A haystack containing non-ASCII falls back to the allocating form, which
/// keeps locale-correct behaviour (Turkish dotted I, Greek final sigma, …) for
/// the names that actually need it.
pub fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() {
        if !needle_lower.is_ascii() {
            // A non-ASCII needle cannot occur in an ASCII haystack.
            return false;
        }
        let (hay, needle) = (haystack.as_bytes(), needle_lower.as_bytes());
        if needle.len() > hay.len() {
            return false;
        }
        return hay
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle));
    }
    haystack.to_lowercase().contains(needle_lower)
}

#[cfg(test)]
mod contains_ignore_case_tests {
    use super::contains_ignore_case;

    #[test]
    fn matches_case_insensitively_and_anywhere() {
        assert!(contains_ignore_case("Contoso CRM", "crm"));
        assert!(contains_ignore_case("Contoso CRM", "contoso"));
        assert!(contains_ignore_case("Contoso CRM", "oso c"));
        assert!(!contains_ignore_case("Contoso CRM", "fabrikam"));
    }

    #[test]
    fn an_empty_needle_matches_everything() {
        assert!(contains_ignore_case("", ""));
        assert!(contains_ignore_case("anything", ""));
    }

    #[test]
    fn a_needle_longer_than_the_haystack_cannot_match() {
        assert!(!contains_ignore_case("ab", "abc"));
    }

    /// The ASCII fast path must not change results for non-ASCII names — the
    /// fallback has to agree with the allocating form it replaces.
    #[test]
    fn non_ascii_haystacks_still_match_case_insensitively() {
        assert!(contains_ignore_case("Ünternehmen Größe", "größe"));
        assert!(contains_ignore_case("ΑΘΗΝΑ", "αθηνα"));
        assert_eq!(
            contains_ignore_case("Ünternehmen", "ünter"),
            "Ünternehmen".to_lowercase().contains("ünter"),
        );
    }

    /// A non-ASCII needle against an ASCII haystack takes the early-out; it must
    /// agree with the allocating form (which also cannot match).
    #[test]
    fn a_non_ascii_needle_never_matches_an_ascii_haystack() {
        assert!(!contains_ignore_case("Contoso", "ü"));
        assert_eq!(
            contains_ignore_case("Contoso", "ü"),
            "Contoso".to_lowercase().contains("ü"),
        );
    }
}

/// The badge for a credential's expiry status, shared by the credential-expiry
/// and SSO-certificate boards so the two read identically at a glance. `unknown`
/// is the one word they differ on: a credential with no end date is "No
/// expiry", a certificate whose expiry could not be read is "Unknown" — never
/// "Active", since an unread expiry is not evidence of health.
pub fn credential_status_badge(
    status: CredentialStatus,
    days: Option<i64>,
    unknown: &str,
) -> (String, BadgeTone) {
    match status {
        CredentialStatus::Expired => ("Expired".to_string(), BadgeTone::Danger),
        CredentialStatus::ExpiringSoon => {
            let tone = match days {
                Some(d) if d <= EXPIRY_CRITICAL_DAYS => BadgeTone::Danger,
                _ => BadgeTone::Warning,
            };
            let label = days
                .map(|d| format!("{d}d left"))
                .unwrap_or_else(|| "Expiring".to_string());
            (label, tone)
        }
        CredentialStatus::Active => {
            let label = days
                .map(|d| format!("{d}d left"))
                .unwrap_or_else(|| "Active".to_string());
            (label, BadgeTone::Ok)
        }
        CredentialStatus::Unknown => (unknown.to_string(), BadgeTone::Unknown),
    }
}

#[cfg(test)]
mod credential_status_badge_tests {
    use azapptoolkit_core::audit::CredentialStatus;

    use super::{EXPIRY_CRITICAL_DAYS, credential_status_badge};
    use crate::components::ui::BadgeTone;

    #[test]
    fn every_status_maps_to_its_label_and_tone() {
        let badge = |s, d| credential_status_badge(s, d, "No expiry");
        assert_eq!(
            badge(CredentialStatus::Expired, Some(-3)),
            ("Expired".to_string(), BadgeTone::Danger)
        );
        assert_eq!(
            badge(CredentialStatus::ExpiringSoon, Some(EXPIRY_CRITICAL_DAYS)),
            (format!("{EXPIRY_CRITICAL_DAYS}d left"), BadgeTone::Danger),
            "at the critical threshold the tone is Danger"
        );
        assert_eq!(
            badge(
                CredentialStatus::ExpiringSoon,
                Some(EXPIRY_CRITICAL_DAYS + 1)
            ),
            (
                format!("{}d left", EXPIRY_CRITICAL_DAYS + 1),
                BadgeTone::Warning
            )
        );
        assert_eq!(
            badge(CredentialStatus::ExpiringSoon, None),
            ("Expiring".to_string(), BadgeTone::Warning)
        );
        assert_eq!(
            badge(CredentialStatus::Active, Some(40)),
            ("40d left".to_string(), BadgeTone::Ok)
        );
        assert_eq!(
            badge(CredentialStatus::Active, None),
            ("Active".to_string(), BadgeTone::Ok)
        );
        assert_eq!(
            badge(CredentialStatus::Unknown, None),
            ("No expiry".to_string(), BadgeTone::Unknown),
            "Unknown is the caller's word"
        );
        assert_eq!(
            credential_status_badge(CredentialStatus::Unknown, Some(3), "Unknown").0,
            "Unknown",
            "and never Active, whatever the day count says"
        );
    }
}
