//! Credentials tab. Lists secrets + certificates for an app, lets you add /
//! remove / sweep expired.

use std::collections::HashMap;
use std::sync::Arc;

use azapptoolkit_core::audit::{EXPIRY_WARNING_DAYS as WARN_DAYS, credential_over_cap, is_expired};
use azapptoolkit_core::models::PasswordCredential;
use azapptoolkit_dto::credentials::{
    CredentialUsageDto, DEFAULT_CERT_LIFETIME_DAYS, DEFAULT_SECRET_LIFETIME_DAYS,
    MAX_CERT_LIFETIME_DAYS as MAX_CERT_VALIDITY_DAYS, MAX_SECRET_LIFETIME_DAYS,
};
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use leptos::prelude::*;

use crate::bindings::applications::{
    self, AddPasswordInput, ApplicationDetail, GenerateCertificateInput,
    GeneratedCertificateResult, RemoveExpiredResult,
};
use crate::bindings::credentials;
use crate::bindings::keyvault::{self, RotateCredentialInput, RotateCredentialResult};
use crate::components::modal_shell::ModalShell;
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, Callout, CopyIconButton, CopyableId, DataTable,
    DateInput, Field, FormError, Input, Select, Spinner,
};
use crate::components::vault_picker::VaultPicker;
use crate::hooks::one_time::{Minted, use_one_time_value};
use crate::hooks::use_command::use_command;
use crate::state::use_session;
use crate::util::{
    EXPIRY_CRITICAL_DAYS as CRITICAL_DAYS, count_noun, fmt_date, ls_get, ls_set, utc_date,
    utc_midnight, write_clipboard,
};
use crate::views::dialogs::confirm_dialog::ConfirmDialog;
use crate::views::dialogs::secret_reveal_dialog::SecretRevealDialog;
use crate::views::dialogs::upload_certificate_dialog::UploadCertificateDialog;
use crate::views::tabs::federated_tab::FederatedTab;

/// Truncates like `core::audit::is_expired`, so `expired_count` equals what
/// Remove-expired deletes — deliberately not `util::floored_days_until`.
fn days_until(end: Option<Timestamp>) -> Option<i64> {
    let end = end?;
    let now = Timestamp::now();
    Some(end.duration_since(now).as_hours() / 24)
}

/// Last-used lookup for the two credential tables: `(app_id, key_id)` → the
/// newest recorded use; `Some(None)` = tracked-but-never-used; **no entry =
/// unknown**. An unavailable report (or a failed read) yields an empty map —
/// every cell then renders "—", which is the honest answer: absence from the
/// beta `appCredentialSignInActivities` report is never evidence of no use,
/// which is why an unknown credential is never flagged by the audit's
/// unused-credential rule either. The newest-wins fold is re-applied here
/// (rather than trusted across the wire) because one credential can appear
/// under both the `application` and `servicePrincipal` origins.
fn usage_lookup(
    usage: Option<&CredentialUsageDto>,
) -> HashMap<(String, String), Option<Timestamp>> {
    let Some(dto) = usage.filter(|u| u.available) else {
        return HashMap::new();
    };
    let mut map: HashMap<(String, String), Option<Timestamp>> = HashMap::new();
    for r in &dto.rows {
        let entry = map
            .entry((r.app_id.clone(), r.key_id.clone()))
            .or_insert(None);
        if let Some(dt) = r.last_used
            && entry.is_none_or(|prev| dt > prev)
        {
            *entry = Some(dt);
        }
    }
    map
}

/// The Last-used cell: dated → the day; tracked with no date → "No use
/// recorded"; unknown → "—". Three states because "we don't know" and "never
/// used" are different facts.
fn last_used_text(
    map: &HashMap<(String, String), Option<Timestamp>>,
    app_id: &str,
    key_id: &str,
) -> String {
    match map.get(&(app_id.to_string(), key_id.to_string())) {
        Some(Some(d)) => fmt_date(Some(*d)),
        Some(None) => "No use recorded".into(),
        None => "—".into(),
    }
}

fn status_label(days: Option<i64>) -> (&'static str, BadgeTone) {
    match days {
        None => ("Unknown", BadgeTone::Unknown),
        Some(d) if d < 0 => ("Expired", BadgeTone::Danger),
        Some(d) if d <= CRITICAL_DAYS => ("Critical", BadgeTone::Danger),
        Some(d) if d <= WARN_DAYS => ("Warning", BadgeTone::Warning),
        Some(_) => ("OK", BadgeTone::Ok),
    }
}

/// The days-until-expiry status badge, shared by the secrets and certificates
/// tables (the days-remaining text and the urgency tone come from the same
/// `status_label` thresholds).
fn status_badge(days: Option<i64>) -> impl IntoView {
    let (status, tone) = status_label(days);
    let label = match days {
        None => status.to_string(),
        Some(d) if d < 0 => "Expired".into(),
        Some(d) => format!("{d}d left"),
    };
    view! { <Badge label=label tone=tone /> }
}

/// A credential Remove button shared by the secrets and certificates tables:
/// shows a spinner while *this* key is being removed (the in-flight `removing`
/// signal) and stages `key_id` into `pending` for the confirm dialog.
/// `subject` names the row ("secret Build agent") in the button's accessible
/// name, which also survives the label being swapped for the spinner.
fn remove_button(
    removing: RwSignal<Option<String>>,
    pending: RwSignal<Option<String>>,
    key_id: String,
    subject: String,
) -> impl IntoView {
    let key_disabled = key_id.clone();
    let key_click = key_id.clone();
    let key_label = key_id;
    view! {
        <Button
            class="button--danger"
            appearance=Signal::derive(|| ButtonAppearance::Subtle)
            attr:aria-label=format!("Remove {subject}")
            disabled=Signal::derive(move || {
                removing.with(|r| r.as_deref() == Some(key_disabled.as_str()))
            })
            on_click=Box::new(move |_| pending.set(Some(key_click.clone())))
        >
            {move || {
                if removing.with(|r| r.as_deref() == Some(key_label.as_str())) {
                    view! { <Spinner /> }.into_any()
                } else {
                    view! { "Remove" }.into_any()
                }
            }}
        </Button>
    }
}

/// The row a credential's Remove button names: its description, or its key id
/// when it has none (e.g. "secret Build agent", "certificate 5f0c…").
fn credential_subject(kind: &str, display_name: Option<&str>, key_id: &str) -> String {
    let name = display_name
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(key_id);
    format!("{kind} {name}")
}

/// `localStorage` key for the last Key Vault a rotation wrote to, scoped per
/// tenant so a remembered vault never leaks across tenants (the same
/// scoping `SavedViews` uses).
fn last_vault_key(tenant_id: &str) -> String {
    format!("azapptoolkit:lastvault:{tenant_id}")
}

/// What a finished rotation did, for its toast. Any warnings follow in full
/// (e.g. "failed to remove {key_id}: {reason}"), not just a count: there is no
/// log viewer in the UI, so "see the log" pointed nowhere.
fn rotation_summary(r: &RotateCredentialResult) -> String {
    let done = format!(
        "Rotated into Key Vault \u{201c}{}\u{201d} as secret \u{201c}{}\u{201d}; new credential created, {} old removed.",
        r.vault_name,
        r.secret_name,
        r.removed_key_ids.len(),
    );
    if r.warnings.is_empty() {
        return done;
    }
    format!(
        "{done} {}: {}",
        count_noun(r.warnings.len(), "warning", "warnings"),
        r.warnings.join("; "),
    )
}

/// The portal's "Expires" presets for a new client secret: label + lifetime in
/// days, with "Custom" (start/end pickers) as the escape hatch. The keys are
/// the dropdown's values, so they stay literal; the first is the recommended
/// default and the longest is the hard cap, both pinned to the dto constants
/// by `presets_map_to_lifetime_days`.
const EXPIRES_PRESETS: &[(&str, &str)] = &[
    ("180", "Recommended: 180 days (6 months)"),
    ("90", "90 days (3 months)"),
    ("365", "365 days (12 months)"),
    ("545", "545 days (18 months)"),
    ("730", "730 days (24 months)"),
    ("custom", "Custom"),
];

const CUSTOM_PRESET: &str = "custom";

/// What the Expires dropdown starts on: the recommended lifetime, or the longest
/// preset the app's policy allows when that is shorter. A cap below every preset
/// starts on Custom (the caller sets its end date). Only a starting value: every
/// option stays on offer, and one over the cap is warned about, never blocked.
fn starting_preset(cap: Option<i64>) -> &'static str {
    let recommended = i64::from(DEFAULT_SECRET_LIFETIME_DAYS);
    let limit = cap.map_or(recommended, |cap| cap.min(recommended));
    EXPIRES_PRESETS
        .iter()
        .filter_map(|(value, _)| Some((value.parse::<i64>().ok()?, *value)))
        .filter(|(days, _)| *days <= limit)
        .max_by_key(|(days, _)| *days)
        .map_or(CUSTOM_PRESET, |(_, value)| value)
}

/// The rotate dialog's starting lifetime in days, by the same rule.
fn starting_days(cap: Option<i64>) -> i64 {
    let recommended = i64::from(DEFAULT_SECRET_LIFETIME_DAYS);
    cap.map_or(recommended, |cap| cap.min(recommended))
}

/// The warning under a lifetime the app's policy would refuse, or `None` when it
/// fits or no cap is known.
fn over_cap_warning(chosen: i64, cap: Option<i64>) -> Option<String> {
    let cap = cap.filter(|cap| chosen > *cap)?;
    Some(format!(
        "A {chosen}-day secret exceeds the {cap}-day secret-lifetime policy on this app; the add \
         would be rejected. Pick a shorter expiry, or a certificate instead."
    ))
}

/// Parses a typed lifetime in whole days, rejecting anything outside
/// `min..=max` instead of coercing it. The rotate and generate-certificate
/// dialogs used to turn garbage into a default (180/365) and clamp an
/// over-long value to the cap, so the credential minted was not the one the
/// operator asked for — and nothing said so.
fn parse_days(raw: &str, min: u32, max: u32) -> Result<u32, String> {
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|d| (min..=max).contains(d))
        .ok_or_else(|| format!("Enter a whole number of days between {min} and {max}."))
}

/// `AddPasswordInput`'s `(lifetime_days, start_date_time, end_date_time)`.
type ExpiryFields = (Option<u32>, Option<Timestamp>, Option<Timestamp>);

/// Resolves the Expires controls into `AddPasswordInput`'s
/// `(lifetime_days, start_date_time, end_date_time)`. Mirrors the backend's
/// validation (end after start, 24-month cap) for friendlier, pre-submit
/// errors; dates resolve to midnight UTC, like the portal.
fn resolve_expiry_fields(
    preset: &str,
    start: Option<Date>,
    end: Option<Date>,
    today: Date,
) -> Result<ExpiryFields, String> {
    if preset != CUSTOM_PRESET {
        let days = preset
            .parse::<u32>()
            .map_err(|_| "Choose an expiry option.".to_string())?;
        return Ok((Some(days), None, None));
    }
    let end = end.ok_or_else(|| "Choose an end date.".to_string())?;
    let effective_start = start.unwrap_or(today);
    if end <= effective_start {
        return Err("End date must be after the start date.".to_string());
    }
    if end.duration_since(effective_start).as_hours() / 24 > i64::from(MAX_SECRET_LIFETIME_DAYS) {
        return Err("Secret lifetime cannot exceed 24 months.".to_string());
    }
    // Midnight construction never fails on a valid Date, so to_utc is
    // total in practice.
    Ok((None, start.and_then(utc_midnight), utc_midnight(end)))
}

/// Derives a valid Key Vault secret name from an app's display name. Vault
/// secret names allow only `[0-9a-zA-Z-]`, so the raw display name (spaces,
/// punctuation) can't be used directly; everything else is stripped, falling
/// back to a safe default when nothing usable remains.
fn sanitize_secret_name(name: &str) -> String {
    // Disallowed characters become a SEPARATOR, not nothing.
    //
    // They used to be dropped, which silently merged distinct names: "a.b" and
    // "ab" produced the same secret, and a rotate or add-secret then wrote a new
    // VERSION under a name another app already owned — so code trusting "latest
    // version at that name" for app A could receive app B's credential material.
    // Runs are collapsed and the ends trimmed so the result never carries a
    // doubled or leading hyphen Key Vault would reject.
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let cleaned = out.trim_matches('-');
    if cleaned.is_empty() {
        // A wholly non-Latin display name reduces to nothing, and every such app
        // used to land on the bare literal — so they all collided with each
        // other. Discriminate by a stable digest of the ORIGINAL name, which is
        // the only distinguishing input left at this point.
        if name.trim().is_empty() {
            "client-secret".to_string()
        } else {
            format!("client-secret-{:08x}", stable_digest(name))
        }
    } else {
        cleaned.to_string()
    }
}

/// FNV-1a, written out rather than taken from `DefaultHasher`.
///
/// This digest ends up in a Key Vault secret NAME, so it has to reproduce
/// across processes and across toolchain upgrades — `DefaultHasher`'s algorithm
/// carries no such guarantee, and a name that shifted under the app would
/// orphan every previously written version.
fn stable_digest(s: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in s.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Graph's key type in the space a column has; the raw value stays on hover.
fn key_type_label(raw: Option<&str>) -> String {
    match raw {
        Some("AsymmetricX509Cert") => "X.509".to_string(),
        Some(other) => other.to_string(),
        None => "—".to_string(),
    }
}

#[component]
pub fn CredentialsTab(
    #[prop(into)] detail: Signal<Arc<ApplicationDetail>>,
    #[prop(into)] on_changed: Callback<()>,
) -> impl IntoView {
    let session = use_session();
    let object_id = Signal::derive(move || detail.with(|d| d.application.id.clone()));
    let app_id = Signal::derive(move || detail.with(|d| d.application.app_id.clone()));
    let secrets =
        Signal::derive(move || detail.with(|d| d.application.password_credentials.clone()));
    let certs = Signal::derive(move || detail.with(|d| d.application.key_credentials.clone()));

    // Tenant-wide per-credential last-used map (beta `appCredentialSignInActivities`,
    // Global cloud only; read-through cached in the backend). Keyed on the
    // active tenant — the data is tenant-wide; the tables below join it by
    // `(app_id, key_id)` at render time, so a re-read or a different app can
    // never paint a stale map's dates onto this app's rows. `Err` /
    // `available: false` is not an error state here: the column's "—" is
    // honest for unknown.
    let usage = LocalResource::new(move || {
        let tenant = session.active_tenant.get();
        let app_id = app_id.get();
        async move {
            match tenant {
                Some(t) => credentials::list_credential_usage(&t.tenant_id, &app_id).await,
                None => Ok(CredentialUsageDto {
                    available: false,
                    rows: Vec::new(),
                }),
            }
        }
    });

    // This app's secret-lifetime policy context (tenant default + any override
    // assigned to it), decided backend-side by the same precedence the audit
    // scorer uses: an override REPLACES the default, ≥2 overrides means no
    // verdict, and a grandfathered app gets no cap. `available: false` / a
    // failed read is *unknown*, not "no cap" — the tab then renders nothing,
    // the same never-flag-on-unknown contract as the Last-used column.
    // Keyed on this app's object id; all three reads are read-through cached
    // in the backend, so a detail reload costs no second policy round trip.
    let policy = LocalResource::new(move || {
        let tenant = session.active_tenant.get();
        let object = object_id.get();
        async move {
            match tenant {
                Some(t) => credentials::get_app_credential_policy(&t.tenant_id, &object).await,
                None => Ok(azapptoolkit_dto::credentials::AppCredentialPolicyDto::default()),
            }
        }
    });

    // Resolved policy: `(effective cap, assigned override names, key ids of
    // VALID secrets provably over it)` — `None` while loading or when the
    // policy is unknown/enforces nothing. The over-cap set is folded with
    // `credential_over_cap`, the one predicate the audit's lifetime advisory
    // uses, so the tab's markers and the audit's advice can never name
    // different secrets for one app.
    let policy_ctx = Signal::derive(move || -> Option<(i64, Vec<String>, Vec<String>)> {
        let pol = policy.get().and_then(|r| r.ok()).filter(|p| p.available)?;
        let cap = pol.effective_cap_days.filter(|c| *c > 0)?;
        let created = detail.with(|d| d.application.created_date_time);
        let now = Timestamp::now();
        let over = secrets.with(|list| {
            list.iter()
                .filter(|c| !is_expired(c.end_date_time, now))
                .filter(|c| {
                    credential_over_cap(c.end_date_time, c.start_date_time.or(created), cap)
                })
                .map(|c| c.key_id.clone())
                .collect::<Vec<String>>()
        });
        Some((cap, pol.custom_policy_names.clone(), over))
    });

    let add_open = RwSignal::new(false);
    let display_name = RwSignal::new("client-secret".to_string());
    let expires_preset = RwSignal::new("180".to_string());
    let today = utc_date(Timestamp::now());
    let custom_start: RwSignal<Option<Date>> = RwSignal::new(Some(today));
    let custom_end: RwSignal<Option<Date>> = RwSignal::new(Some(
        today + SignedDuration::from_hours((i64::from(DEFAULT_SECRET_LIFETIME_DAYS)) * 24),
    ));
    // One inline `error` signal shared by every credential mutation (rendered
    // once below). Each command keeps its own `bool` busy guard, so it gets a
    // dedicated `use_command` handle whose errors route into this shared signal
    // via `run_with` + `fail_into` (the recovery lever, then the text). The
    // per-row Removes also track WHICH key is in flight (`removing` /
    // `removing_cert`, for the row's spinner) beside their handle's busy.
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    // The two calls whose reply carries a value Entra returns once. Each holds
    // this tab from the call until its reveal is dismissed (`hooks::one_time`).
    let new_secret = use_one_time_value::<PasswordCredential>();
    let new_cert = use_one_time_value::<GeneratedCertificateResult>();
    let cmd_remove_secret = use_command();
    let removing: RwSignal<Option<String>> = RwSignal::new(None);
    let cert_open = RwSignal::new(false);
    let cmd_remove_cert = use_command();
    let removing_cert: RwSignal<Option<String>> = RwSignal::new(None);
    let cmd_expire = use_command();
    let pending_secret: RwSignal<Option<String>> = RwSignal::new(None);
    let pending_cert: RwSignal<Option<String>> = RwSignal::new(None);
    // Name the exact credential a Remove will destroy. An app with six secrets
    // rendered six identical "Remove this client secret?" dialogs, so the
    // operator had to trust that the button they clicked was the row they meant.
    // Falls back to the key id, which is always present and is what the row
    // shows anyway.
    let pending_secret_label = Signal::derive(move || {
        pending_secret
            .with(|p| {
                p.as_ref().map(|id| {
                    secrets.with(|list| {
                        list.iter()
                            .find(|s| &s.key_id == id)
                            .and_then(|s| s.display_name.clone())
                            .unwrap_or_else(|| id.clone())
                    })
                })
            })
            .unwrap_or_default()
    });
    let pending_cert_label = Signal::derive(move || {
        pending_cert
            .with(|p| {
                p.as_ref().map(|id| {
                    certs.with(|list| {
                        list.iter()
                            .find(|c| &c.key_id == id)
                            .and_then(|c| c.display_name.clone())
                            .unwrap_or_else(|| id.clone())
                    })
                })
            })
            .unwrap_or_default()
    });
    let pending_expired = RwSignal::new(false);
    // "Rotate & remove" deletes EVERY existing client secret, active ones
    // included, so it is confirm-gated like the per-row Remove and the expired
    // sweep. `existing_count` reads the same `secrets` list `do_rotate` builds
    // `remove_key_ids` from, so the count confirmed is the set removed.
    let pending_rotate_remove = RwSignal::new(false);
    let existing_count = Signal::derive(move || secrets.with(Vec::len));

    let rotate_open = RwSignal::new(false);
    let rotate_vault = RwSignal::new(String::new());
    let rotate_secret_name = RwSignal::new(String::new());
    let rotate_lifetime = RwSignal::new(DEFAULT_SECRET_LIFETIME_DAYS.to_string());
    let cap_days = Signal::derive(move || policy_ctx.get().map(|(cap, _, _)| cap));
    // Start both dialogs at a lifetime the app's policy accepts. Runs when the
    // policy lands (or changes), and leaves a value the operator already moved.
    Effect::new(move |last: Option<Option<i64>>| {
        let cap = cap_days.get();
        let last = last.flatten();
        if cap != last {
            if expires_preset.get_untracked() == starting_preset(last) {
                expires_preset.set(starting_preset(cap).to_string());
                custom_end.set(Some(
                    today + SignedDuration::from_hours(starting_days(cap) * 24),
                ));
            }
            if rotate_lifetime.get_untracked() == starting_days(last).to_string() {
                rotate_lifetime.set(starting_days(cap).to_string());
            }
        }
        cap
    });
    let cmd_rotate = use_command();

    let app_name = Signal::derive(move || detail.with(|d| d.application.display_name.clone()));
    // Opens the rotate dialog and prefills empty fields (never clobbering an
    // in-progress edit). Vault precedence: this app's remembered binding → the
    // tenant default vault → the last vault used in this tenant. Secret name:
    // the binding's remembered name → a Key-Vault-safe name from the app name.
    // Shared by the section header button and the per-row "Rotate" shortcut.
    let open_rotate = move || {
        error.set(None);
        rotate_open.set(true);
        // The tab mounts only inside the authed shell, so a tenant is always
        // active here; the dialog simply opens unseeded if that ever changes.
        let Some(tid) = session.active_tenant.get().map(|t| t.tenant_id) else {
            return;
        };
        let app = app_id.get_untracked();
        let app_name_val = app_name.get_untracked();
        leptos::task::spawn_local(async move {
            let d = crate::bindings::defaults::get_tenant_defaults(&tid).await;

            // Vault: this app's remembered binding → tenant default → last-used.
            let mut vault: Option<String> = None;
            let mut secret: Option<String> = None;
            if !app.is_empty()
                && let Some(b) = d.app_vaults.get(&app)
            {
                vault = Some(b.vault_name.clone());
                secret = b.secret_name.clone();
            } else if let Some(dv) = &d.default_vault {
                vault = Some(dv.clone());
            }
            if vault.is_none() {
                vault = ls_get(&last_vault_key(&tid));
            }

            // Secret name: the binding's remembered name → the tenant secret-name
            // pattern (default `secret-<appId>`) → a Key-Vault-safe app name.
            let secret_default = if app.is_empty() {
                sanitize_secret_name(&app_name_val)
            } else {
                sanitize_secret_name(&d.secret_name_for(&app))
            };

            // The pane can close (or the tab be rebuilt by another credential
            // mutation landing) before this read returns, and reading a
            // disposed signal panics the window; another tenant's defaults
            // are not this one's.
            if rotate_vault.is_disposed() || !session.is_active_tenant(&tid) {
                return;
            }
            if rotate_vault
                .try_get_untracked()
                .is_some_and(|v| v.trim().is_empty())
                && let Some(v) = vault
            {
                rotate_vault.set(v);
            }
            if rotate_secret_name
                .try_get_untracked()
                .is_some_and(|v| v.trim().is_empty())
            {
                rotate_secret_name.set(secret.unwrap_or(secret_default));
            }
        });
    };

    let gencert_open = RwSignal::new(false);
    // A starting value for the form, so read once (untracked): the pane's
    // detail is a live signal now, and a reload must not retype the field.
    let gencert_subject =
        RwSignal::new(detail.with_untracked(|d| d.application.display_name.clone()));
    let gencert_validity = RwSignal::new(DEFAULT_CERT_LIFETIME_DAYS.to_string());
    // Reported inside the reveal, not through the shared `error` banner (which
    // renders in the tab body, behind the modal backdrop) and not through a
    // toast (whose stacking above a modal is not something to bet a one-time
    // private key on). The modal is what is on screen; the answer belongs in it.
    let pfx_saving = RwSignal::new(false);
    let pfx_saved: RwSignal<Option<String>> = RwSignal::new(None);
    let pfx_error: RwSignal<Option<String>> = RwSignal::new(None);
    // `None` until "Copy private key" is tried; then whether the clipboard
    // actually took it (a rejected write used to give no feedback at all).
    let pk_copy: RwSignal<Option<bool>> = RwSignal::new(None);

    let expired_count = Signal::derive(move || {
        secrets.with(|list| {
            list.iter()
                .filter(|s| matches!(days_until(s.end_date_time), Some(d) if d < 0))
                .count()
        })
    });

    let create_secret = move |_| {
        // Pre-submit validation mirrors the backend; on failure surface the
        // message in the shared `error` signal and don't dispatch the command.
        error.set(None);
        let id = object_id.get();
        let dn = display_name.get();
        let (lifetime_days, start_date_time, end_date_time) = match resolve_expiry_fields(
            &expires_preset.get(),
            custom_start.get(),
            custom_end.get(),
            utc_date(Timestamp::now()),
        ) {
            Ok(fields) => fields,
            Err(msg) => {
                error.set(Some(msg));
                return;
            }
        };
        let on_changed_cb = on_changed;
        new_secret.mint(
            Minted::client_secret(dn.trim(), app_name.get_untracked()),
            move |cred: PasswordCredential| {
                add_open.set(false);
                // Defer the detail reload until the reveal is dismissed: this
                // tab is what a reload it asked for rebuilds, and the value is
                // on screen in it. (A reload something else asked for keeps the
                // tab while `new_secret` holds it.)
                if cred.secret_text.is_some() {
                    new_secret.show(cred);
                } else {
                    on_changed_cb.try_run(());
                }
            },
            {
                // A secret Graph may have minted despite the error: reload to
                // show it (see the rotate handler), the error on a toast.
                let fail = new_secret.fail_into(error);
                move |e: azapptoolkit_dto::UiError| {
                    if e.names_leftover_secret() {
                        add_open.set(false);
                        session.toast_error(e.message, None);
                        on_changed_cb.try_run(());
                        return;
                    }
                    fail(e);
                }
            },
            move |tenant_id| {
                let input = AddPasswordInput {
                    display_name: dn.trim().to_string(),
                    lifetime_days,
                    start_date_time,
                    end_date_time,
                };
                async move { applications::add_password(&tenant_id, &id, &input).await }
            },
        );
    };

    let remove_secret = move |key_id: String| {
        if removing.get().is_some() {
            return;
        }
        removing.set(Some(key_id.clone()));
        error.set(None);
        let id = object_id.get();
        let on_changed_cb = on_changed;
        let fail = cmd_remove_secret.fail_into(error);
        cmd_remove_secret.run_with(
            move |()| {
                removing.set(None);
                session.toast_success("Secret removed.");
                on_changed_cb.try_run(());
            },
            move |e| {
                removing.set(None);
                fail(e);
            },
            move |tenant_id| async move {
                applications::remove_password(&tenant_id, &id, &key_id).await
            },
        );
    };

    let remove_cert = move |key_id: String| {
        if removing_cert.get().is_some() {
            return;
        }
        removing_cert.set(Some(key_id.clone()));
        error.set(None);
        let id = object_id.get();
        let on_changed_cb = on_changed;
        let fail = cmd_remove_cert.fail_into(error);
        cmd_remove_cert.run_with(
            move |()| {
                removing_cert.set(None);
                session.toast_success("Certificate removed.");
                on_changed_cb.try_run(());
            },
            move |e| {
                removing_cert.set(None);
                fail(e);
            },
            move |tenant_id| async move {
                applications::remove_certificate_credential(&tenant_id, &id, &key_id).await
            },
        );
    };

    let remove_expired = move |_| {
        error.set(None);
        let id = object_id.get();
        let on_changed_cb = on_changed;
        cmd_expire.run_with(
            move |r: RemoveExpiredResult| {
                // The confirmation goes on the session toast stack, like
                // `remove_secret`/`remove_cert` above — NOT into a local signal.
                // `on_changed` re-runs the resource this subtree is built from,
                // so anything held here is unmounted before it can be read; the
                // toast host lives at the shell root and survives. A partial
                // failure rides an error toast, which lingers longer.
                //
                // A re-auth-fatal failure means the backend stopped the sweep
                // on a dead session: offer Re-authenticate instead of leaving
                // the operator with a count and no way forward.
                if let Some(f) = r.failures.iter().find(|f| f.is_reauth_fatal()) {
                    session.report_if_session_dead(&azapptoolkit_dto::UiError::new(
                        f.code.clone(),
                        f.message.clone(),
                        false,
                    ));
                }
                let removed =
                    count_noun(r.removed_key_ids.len(), "expired secret", "expired secrets");
                if r.failures.is_empty() {
                    session.toast_success(format!("Removed {removed}."));
                } else {
                    session.toast_error(
                        format!(
                            "Removed {removed}; {} could not be removed.",
                            r.failures.len(),
                        ),
                        None,
                    );
                }
                on_changed_cb.try_run(());
            },
            cmd_expire.fail_into(error),
            move |tenant_id| async move {
                applications::remove_expired_passwords(&tenant_id, &id).await
            },
        );
    };

    // The rotate dialog's pre-dispatch validation: `(vault, secret name,
    // lifetime days)`, or the reason in the shared `error` signal and `None`.
    // Shared by `do_rotate` and the "Rotate & remove" button, which validates
    // before opening its confirm so the confirm never sits over a bad form.
    let rotate_inputs = move || -> Option<(String, String, u32)> {
        let vault = rotate_vault.get().trim().to_string();
        let secret_name = rotate_secret_name.get().trim().to_string();
        if vault.is_empty() || secret_name.is_empty() {
            error.set(Some("Vault name and secret name are required.".into()));
            return None;
        }
        match parse_days(&rotate_lifetime.get(), 1, MAX_SECRET_LIFETIME_DAYS) {
            Ok(days) => Some((vault, secret_name, days)),
            Err(msg) => {
                error.set(Some(msg));
                None
            }
        }
    };

    let do_rotate = move |remove_existing: bool| {
        error.set(None);
        let id = object_id.get();
        let app = app_id.get();
        let rotated_app = app_name.get_untracked();
        let Some((vault, secret_name, days)) = rotate_inputs() else {
            return;
        };
        let remove_key_ids: Vec<String> = if remove_existing {
            secrets.with(|list| list.iter().map(|s| s.key_id.clone()).collect())
        } else {
            Vec::new()
        };
        let on_changed_cb = on_changed;
        cmd_rotate.run_with(
            move |r: RotateCredentialResult| {
                rotate_open.set(false);
                // Remember the vault (tenant-scoped) so the next rotation in
                // this tenant prefills it.
                if let Some(t) = session.active_tenant.get_untracked() {
                    ls_set(&last_vault_key(&t.tenant_id), &r.vault_name);
                }
                // Same reason as `remove_expired`: `on_changed` unmounts this
                // subtree, so the confirmation has to outlive it on the session
                // toast stack. Warnings ride an error toast so they linger.
                if r.warnings.is_empty() {
                    session.toast_success(rotation_summary(&r));
                } else {
                    session.toast_error(rotation_summary(&r), None);
                }
                on_changed_cb.try_run(());
            },
            {
                // A rotation writes on two planes — the Graph secret and the
                // Key Vault version — and neither a `consent_required` nor an
                // `interaction_required` says which, so offer the Key Vault
                // grant or step-up beside the Graph one the handle raises; the
                // one that applies is the one that helps.
                let fail = cmd_rotate.fail_into(error);
                move |e: azapptoolkit_dto::UiError| {
                    if e.is_consent_required() {
                        session.report_consent_required(&e, "keyvault");
                    } else if e.is_interaction_required() {
                        session.report_interaction_required(&e, "keyvault");
                    }
                    if e.names_leftover_secret() {
                        // The app's credentials may have changed although the
                        // rotation failed (the backend busted their cache), so
                        // reload to show the leftover. As on success,
                        // `on_changed` unmounts this subtree, so the error
                        // rides a session toast instead of the dialog.
                        rotate_open.set(false);
                        session.toast_error(e.message, None);
                        on_changed_cb.try_run(());
                        return;
                    }
                    fail(e);
                }
            },
            move |tenant_id| {
                let input = RotateCredentialInput {
                    object_id: id,
                    app_id: (!app.is_empty()).then_some(app),
                    vault_name: vault,
                    secret_name,
                    lifetime_days: Some(days),
                    remove_key_ids,
                };
                async move {
                    let reply = keyvault::rotate_app_credential(&tenant_id, &input).await;
                    // The success handler is dropped once this tab is closed or
                    // rebuilt, and a warning is most often an old secret that
                    // is still live, so say it from here, naming the app.
                    if cmd_rotate.busy.is_disposed()
                        && session.is_active_tenant(&tenant_id)
                        && let Ok(r) = &reply
                        && !r.warnings.is_empty()
                    {
                        session
                            .toast_error(format!("{rotated_app}: {}", rotation_summary(r)), None);
                    }
                    reply
                }
            },
        );
    };

    let do_generate_cert = move |_| {
        error.set(None);
        let id = object_id.get();
        let subject = gencert_subject.get().trim().to_string();
        // Required-field validation runs before dispatch (was inside the spawn);
        // surface it in the shared `error` signal and don't dispatch.
        if subject.is_empty() {
            error.set(Some("Subject (common name) is required.".into()));
            return;
        }
        let days = match parse_days(&gencert_validity.get(), 1, MAX_CERT_VALIDITY_DAYS) {
            Ok(d) => d,
            Err(msg) => {
                error.set(Some(msg));
                return;
            }
        };
        new_cert.mint(
            Minted::certificate(subject.clone(), app_name.get_untracked()),
            move |r| {
                gencert_open.set(false);
                // Defer the detail reload until the reveal is dismissed — same
                // reason as `create_secret` above. Asking for it here once tore
                // the modal down before it painted: the operator saw the dialog
                // promise a one-time private key and then never got one.
                new_cert.show(r);
            },
            new_cert.fail_into(error),
            move |tenant_id| {
                let input = GenerateCertificateInput {
                    object_id: id,
                    subject,
                    validity_days: Some(days),
                };
                async move {
                    applications::generate_self_signed_certificate(&tenant_id, &input).await
                }
            },
        );
    };

    // Dismissing the reveal is what releases the deferred reload: the public
    // half of the new certificate is already on the app, so the list behind the
    // modal is stale until this runs.
    let dismiss_gencert = Callback::new(move |()| {
        new_cert.dismiss();
        pfx_saved.set(None);
        pfx_error.set(None);
        pk_copy.set(None);
        on_changed.run(());
    });

    view! {
        <div class="credentials-tab detail-sections">
            {move || {
                // One notice for the whole tab, not one per table: the column
                // is degraded everywhere at once or nowhere. `None` (still
                // loading) must NOT claim the report is unavailable.
                let unavailable = match usage.get() {
                    Some(Err(_)) => true,
                    Some(Ok(u)) => !u.available,
                    None => false,
                };
                unavailable.then(|| {
                    view! {
                        <Callout tone="info">
                            "Last-used data is unavailable — the credential sign-in report needs \
                             AuditLog.Read.All consent and is served in the Global cloud only. \
                             A \u{2014} cell means unknown, not unused."
                        </Callout>
                    }
                })
            }}
            <section class="detail-stack">
                <header class="row-between">
                    <strong>{move || format!("Secrets ({})", secrets.with(Vec::len))}</strong>
                    <div class="actions-row">
                        {move || {
                            let count = expired_count.get();
                            (count > 0)
                                .then(|| {
                                    view! {
                                        <Button
                                            class="button--danger"
                                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                            disabled=Signal::derive(move || cmd_expire.busy.get())
                                            on_click=Box::new(move |_| pending_expired.set(true))
                                        >
                                            {move || {
                                                if cmd_expire.busy.get() {
                                                    view! {
                                                        <Spinner />
                                                    }
                                                        .into_any()
                                                } else {
                                                    format!("Remove {count} expired").into_any()
                                                }
                                            }}
                                        </Button>
                                    }
                                })
                        }}
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                            on_click=Box::new(move |_| open_rotate())
                        >
                            "Rotate into Key Vault…"
                        </Button>
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| {
                                error.set(None);
                                add_open.set(true);
                            })
                        >
                            "+ New secret"
                        </Button>
                    </div>
                </header>
                {move || {
                    // Only a KNOWN cap earns a notice. An unread policy and a
                    // tenant that enforces no lifetime cap both render
                    // NOTHING: "no cap enforced" on evidence that only shows
                    // "couldn't read" is the flag-on-unknown trap this tab's
                    // Last-used column already refuses, and a permanent notice
                    // on every healthy tenant trains operators to ignore it.
                    let (cap, names, over) = policy_ctx.get()?;
                    let mut text =
                        format!("App-management policy caps secret lifetimes at {cap} days");
                    if !names.is_empty() {
                        text = format!("{text} (assigned policy: {})", names.join(", "));
                    }
                    text.push('.');
                    let warn = !over.is_empty();
                    if warn {
                        text = format!(
                            "{text} Secrets over the cap are marked \u{201c}Over cap\u{201d} below \
                             \u{2014} shorten or rotate them."
                        );
                    }
                    Some(view! {
                        <Callout tone={if warn { "warn" } else { "info" }}>{text}</Callout>
                    })
                }}
                {move || {
                    // Rebuilt when the last-used map resolves: the table paints
                    // during the read with "—" cells, then repopulates.
                    let map =
                        usage_lookup(usage.get().as_ref().and_then(|r| r.as_ref().ok()));
                    let app = app_id.get();
                    let (cap, over) = match policy_ctx.get() {
                        Some((cap, _, over)) => (Some(cap), over),
                        None => (None, Vec::new()),
                    };
                    view! {
                        <DataTable
                            headers=vec![
                                "Description",
                                "Hint",
                                "Secret ID",
                                "Expires",
                                "Last used",
                                "Status",
                                "",
                            ]
                            rows=secrets.get()
                            empty_message="No secrets."
                            row=move |s| {
                                let days = days_until(s.end_date_time);
                                let last_used = last_used_text(&map, &app, &s.key_id);
                                // Offer the rotate shortcut on secrets that are
                                // expiring soon or already expired — where rotation
                                // is the relevant action.
                                let near_expiry = matches!(days, Some(d) if d <= WARN_DAYS);
                                // The expiry badge answers "is it expiring?";
                                // this one answers "is it even legal?" — a
                                // 430-day secret on a 90-day-cap tenant reads
                                // "OK" to the first and must not hide the
                                // second. The over-cap set is folded once
                                // (policy_ctx) with `credential_over_cap`, the
                                // one predicate the audit's lifetime advisory
                                // uses, and expired secrets are absent: they
                                // already carry their own louder signal.
                                let over_cap = over.contains(&s.key_id);
                                view! {
                                    <tr>
                                        <td>{s.display_name.clone().unwrap_or_else(|| "—".into())}</td>
                                        <td class="mono">
                                            {s.hint
                                                .clone()
                                                .map(|h| format!("{h}********"))
                                                .unwrap_or_else(|| "—".into())}
                                        </td>
                                        <td>
                                            <CopyableId value=s.key_id.clone() label="secret ID" />
                                        </td>
                                        <td class="nowrap">
                                            {fmt_date(s.end_date_time)}
                                        </td>
                                        <td class="nowrap">{last_used}</td>
                                        <td>
                                            <span class="row-meta">
                                                {status_badge(days)}
                                                {over_cap
                                                    .then(move || {
                                                        view! {
                                                            <Badge
                                                                label="Over cap"
                                                                tone=BadgeTone::Warning
                                                                title=cap.map_or(String::new(), |cap| format!(
                                                                    "Longer than the {cap}-day secret-lifetime policy on this app"
                                                                ))
                                                            />
                                                        }
                                                    })}
                                            </span>
                                        </td>
                                        <td class="cell-mid">
                                            <div class="cell-actions">
                                                {near_expiry
                                                    .then(|| {
                                                        view! {
                                                            <Button
                                                                appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                                                on_click=Box::new(move |_| open_rotate())
                                                            >
                                                                "Rotate"
                                                            </Button>
                                                        }
                                                    })}
                                                {remove_button(
                                                    removing,
                                                    pending_secret,
                                                    s.key_id.clone(),
                                                    credential_subject("secret", s.display_name.as_deref(), &s.key_id),
                                                )}
                                            </div>
                                        </td>
                                    </tr>
                                }
                                    .into_any()
                            }
                        />
                    }
                }}
            </section>
            <section class="detail-stack">
                <header class="row-between">
                    <strong>{move || format!("Certificates ({})", certs.with(Vec::len))}</strong>
                    <div class="actions-row">
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                            on_click=Box::new(move |_| {
                                error.set(None);
                                gencert_open.set(true);
                            })
                        >
                            "Generate certificate…"
                        </Button>
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| cert_open.set(true))
                        >
                            "+ Upload certificate"
                        </Button>
                    </div>
                </header>
                {move || {
                    let map =
                        usage_lookup(usage.get().as_ref().and_then(|r| r.as_ref().ok()));
                    let app = app_id.get();
                    view! {
                        <DataTable
                            headers=vec![
                                "Name",
                                "Thumbprint",
                                "Key ID",
                                "Usage",
                                "Type",
                                "Expires",
                                "Last used",
                                "Status",
                                "",
                            ]
                            rows=certs.get()
                            empty_message="No certificates."
                            row=move |c| {
                                let days = days_until(c.end_date_time);
                                let last_used = last_used_text(&map, &app, &c.key_id);
                                let thumbprint = c
                                    .custom_key_identifier
                                    .as_deref()
                                    .and_then(crate::util::thumbprint_hex);
                                view! {
                                    <tr>
                                        <td>{c.display_name.clone().unwrap_or_else(|| "—".into())}</td>
                                        <td>
                                            {match thumbprint {
                                                Some(tp) => view! {
                                                    <CopyableId value=tp label="thumbprint" />
                                                }
                                                    .into_any(),
                                                None => view! { "—" }.into_any(),
                                            }}
                                        </td>
                                        <td>
                                            <CopyableId value=c.key_id.clone() label="key ID" />
                                        </td>
                                        <td>{c.usage.clone().unwrap_or_else(|| "—".into())}</td>
                                        <td title=c.r#type.clone()>{key_type_label(c.r#type.as_deref())}</td>
                                        <td class="nowrap">
                                            {fmt_date(c.end_date_time)}
                                        </td>
                                        <td>{last_used}</td>
                                        <td>{status_badge(days)}</td>
                                        <td class="cell-mid">
                                            {remove_button(
                                                removing_cert,
                                                pending_cert,
                                                c.key_id.clone(),
                                                credential_subject("certificate", c.display_name.as_deref(), &c.key_id),
                                            )}
                                        </td>
                                    </tr>
                                }
                                    .into_any()
                            }
                        />
                    }
                }}
            </section>
            // Federated credentials are this app's third credential type
            // (secret-less workload identity federation), so they live alongside
            // secrets and certificates rather than in a separate tab. The section
            // keeps its own fetch/reload — federated creds aren't part of
            // ApplicationDetail.
            <section class="detail-stack">
                <FederatedTab detail=detail />
            </section>
            <UploadCertificateDialog
                open=Signal::derive(move || cert_open.get())
                object_id=Signal::derive(move || object_id.get())
                on_close=Callback::new(move |()| cert_open.set(false))
                on_uploaded=on_changed
            />
            // The tab-body banner, for failures raised OUTSIDE a modal (inline
            // delete/remove). A modal keeps its own copy: this one renders behind
            // the backdrop, where it is invisible to someone who just watched an
            // action do nothing.
            {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}
            <ModalShell
                open=Signal::derive(move || add_open.get())
                title="New client secret"
                busy=Signal::derive(move || new_secret.busy.get())
                on_close=Callback::new(move |()| add_open.set(false))
            >
                // Failures from this dialog's action land here, not only in the
                // tab body behind the backdrop. Without it a failed generate left
                // the dialog open, no key shown, and the reason hidden — which
                // reads as "the app silently did nothing".
                {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}
                <span class="ui-text hint">
                    "Consider a certificate or federated identity credential instead — \
                     they're more secure than client secrets, which shouldn't be used in production."
                </span>
                <Field label="Description">
                    <Input value=display_name />
                </Field>
                <Field label="Expires">
                    <Select value=expires_preset label="Expires">
                        {EXPIRES_PRESETS
                            .iter()
                            .map(|(value, label)| {
                                view! { <option value=*value>{*label}</option> }
                            })
                            .collect_view()}
                    </Select>
                </Field>
                {move || {
                    // F260, the other half: say what the request will be
                    // BEFORE it is sent, so a policy-driven rejection is not
                    // an opaque 400 after the operator already chose a
                    // lifetime. Warn, never clamp or block — the tenant
                    // policy decides whether the add lands, and only Graph
                    // gets the final answer.
                    let cap = cap_days.get();
                    let chosen = match expires_preset.get().as_str() {
                        CUSTOM_PRESET => {
                            let end = custom_end.get()?;
                            let start = custom_start.get().unwrap_or(today);
                            end.duration_since(start).as_hours() / 24
                        }
                        p => p.parse::<i64>().ok()?,
                    };
                    over_cap_warning(chosen, cap)
                        .map(|w| view! { <Callout tone="warn" role="alert">{w}</Callout> })
                }}
                <Show
                    when=move || expires_preset.get() == CUSTOM_PRESET
                    fallback=|| view! { <></> }
                >
                    <Field label="Start date">
                        <DateInput value=custom_start label="Start date" />
                    </Field>
                    <Field label="End date">
                        <DateInput value=custom_end label="End date" />
                    </Field>
                    <span class="ui-text hint">
                        "Maximum 24 months; Microsoft recommends less than 12 months."
                    </span>
                </Show>
                <div class="actions-row">
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                        on_click=Box::new(move |_| add_open.set(false))
                        disabled=Signal::derive(move || new_secret.busy.get())
                    >
                        "Cancel"
                    </Button>
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                        on_click=Box::new(create_secret)
                        disabled=Signal::derive(move || new_secret.busy.get())
                    >
                        {move || {
                            if new_secret.busy.get() {
                                view! { <Spinner /> }
                                    .into_any()
                            } else {
                                view! { "Create" }.into_any()
                            }
                        }}
                    </Button>
                </div>
            </ModalShell>
            {move || {
                new_secret
                    .get()
                    .and_then(|cred| cred.secret_text)
                    .map(|secret| {
                        view! {
                            <SecretRevealDialog
                                secret_text=secret
                                on_close=Callback::new(move |()| {
                                    new_secret.dismiss();
                                    on_changed.run(());
                                })
                            />
                        }
                    })
            }}
            <ModalShell
                open=Signal::derive(move || gencert_open.get())
                title="Generate self-signed certificate"
                busy=Signal::derive(move || new_cert.busy.get())
                on_close=Callback::new(move |()| gencert_open.set(false))
            >
                // Failures from this dialog's action land here, not only in the
                // tab body behind the backdrop. Without it a failed generate left
                // the dialog open, no key shown, and the reason hidden — which
                // reads as "the app silently did nothing".
                {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}
                <span class="ui-text">
                    "Creates an RSA-2048 certificate, adds the public part to this app as a verify-only credential, and shows the private key once — as PEM text, and as a password-protected .pfx you can save. Use either to authenticate the app (client assertion)."
                </span>
                <Field label="Subject (common name)">
                    <Input value=gencert_subject />
                </Field>
                <Field label="Valid for (days)">
                    <Input value=gencert_validity />
                </Field>
                <div class="actions-row">
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                        on_click=Box::new(move |_| gencert_open.set(false))
                        disabled=Signal::derive(move || new_cert.busy.get())
                    >
                        "Cancel"
                    </Button>
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                        on_click=Box::new(do_generate_cert)
                        disabled=Signal::derive(move || new_cert.busy.get())
                    >
                        {move || {
                            if new_cert.busy.get() {
                                view! { <Spinner /> }
                                    .into_any()
                            } else {
                                view! { "Generate" }.into_any()
                            }
                        }}
                    </Button>
                </div>
            </ModalShell>
            <ModalShell
                open=Signal::derive(move || new_cert.is_shown())
                title="Certificate generated"
                on_close=dismiss_gencert
                wide=true
                // Dismissing releases the deferred reload, which unmounts the
                // reveal and the one-time private key with it — so a reflex
                // Escape must not do it. Only Done closes this modal.
                close_on_escape=false
            >
            {move || {
                new_cert
                    .get()
                    .map(|r| {
                        let pk = r.private_key_pem.clone();
                        let copy_pk = move |_| {
                            let value = pk.clone();
                            pk_copy.set(None);
                            leptos::task::spawn_local(async move {
                                pk_copy.set(Some(write_clipboard(&value).await));
                            });
                        };
                        let pfx = r.pfx_base64.clone();
                        // The CN the operator typed, so the file is named
                        // after the certificate rather than its digest. The
                        // backend sanitizes it and appends a timestamp.
                        let pfx_subject = gencert_subject.get_untracked();
                        let save_pfx = move |_| {
                            if pfx_saving.get_untracked() {
                                return;
                            }
                            pfx_error.set(None);
                            pfx_saved.set(None);
                            pfx_saving.set(true);
                            let (pfx, subject) = (pfx.clone(), pfx_subject.clone());
                            leptos::task::spawn_local(async move {
                                // Never touches `on_changed`: releasing the
                                // deferred reload here would unmount this very
                                // modal and take the one-time key with it.
                                match applications::save_generated_certificate_pfx(
                                        &pfx,
                                        &subject,
                                    )
                                    .await
                                {
                                    Ok(Some(path)) => pfx_saved.set(Some(path)),
                                    Ok(None) => {}
                                    Err(e) => {
                                        pfx_error
                                            .set(Some(format!("Couldn't save the .pfx: {}", e.message)));
                                    }
                                }
                                pfx_saving.set(false);
                            });
                        };
                        view! {
                            <span class="ui-text">
                                "Copy the private key or save the .pfx now — neither is stored, and neither can be retrieved again. The public certificate has already been added to the application."
                            </span>
                            <span class="ui-text mono">{format!("Thumbprint (SHA-1): {}", r.thumbprint)}</span>
                            <span class="ui-text mono">{format!("SHA-256: {}", r.thumbprint_sha256)}</span>
                            <span class="ui-text mono">{format!("Expires: {}", r.expires)}</span>
                            <strong>".pfx password"</strong>
                            <CopyableId
                                value=r.pfx_password.clone()
                                label="PFX password"
                                full=true
                            />
                            <span class="ui-text">
                                "The .pfx holds this certificate and its private key, encrypted with the password above — import it with Import-PfxCertificate on Windows, then delete the file. Save both together: neither half is any use alone. Windows Server 2016 and older cannot read AES-256 .pfx files; use the PEM below there."
                            </span>
                            <span class="copyable-id">
                                <strong>"Private key (PKCS#8 PEM)"</strong>
                                <CopyIconButton
                                    value=Signal::stored(r.private_key_pem.clone())
                                    aria_label="Copy private key PEM"
                                />
                            </span>
                            <pre class="secret-reveal">{r.private_key_pem.clone()}</pre>
                            <span class="copyable-id">
                                <strong>"Certificate (PEM)"</strong>
                                <CopyIconButton
                                    value=Signal::stored(r.certificate_pem.clone())
                                    aria_label="Copy certificate PEM"
                                />
                            </span>
                            <pre class="secret-reveal">{r.certificate_pem.clone()}</pre>
                            {move || {
                                pfx_saved
                                    .get()
                                    .map(|path| {
                                        view! {
                                            <Callout tone="ok">
                                                {format!("Saved {path}")}
                                            </Callout>
                                        }
                                    })
                            }}
                            {move || {
                                pfx_error
                                    .get()
                                    .map(|e| view! { <FormError>{e}</FormError> })
                            }}
                            {move || {
                                (pk_copy.get() == Some(false))
                                    .then(|| {
                                        view! {
                                            <Callout tone="warn" role="alert">
                                                "Couldn't copy the private key. Select it above and copy it manually, or save the .pfx."
                                            </Callout>
                                        }
                                    })
                            }}
                            <div class="actions-row">
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                    on_click=Box::new(copy_pk)
                                >
                                    {move || {
                                        if pk_copy.get() == Some(true) {
                                            "Copied"
                                        } else {
                                            "Copy private key"
                                        }
                                    }}
                                </Button>
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                    disabled=Signal::derive(move || pfx_saving.get())
                                    on_click=Box::new(save_pfx)
                                >
                                    "Save .pfx…"
                                </Button>
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                                    on_click=Box::new(move |_| dismiss_gencert.run(()))
                                >
                                    "Done"
                                </Button>
                            </div>
                        }
                    })
            }}
            </ModalShell>
            <ModalShell
                open=Signal::derive(move || rotate_open.get())
                title="Rotate secret into Key Vault"
                // `busy` only gates Escape here. While the "Rotate & remove"
                // confirm is stacked on top, one Escape reaches both modals'
                // window listeners; this one is registered first (it is built
                // earlier in this view), sees the pending confirm and stays
                // open, and the confirm's own listener then closes just the
                // confirm. Relies on that declaration order.
                busy=Signal::derive(move || cmd_rotate.busy.get() || pending_rotate_remove.get())
                on_close=Callback::new(move |()| rotate_open.set(false))
            >
                // Failures from this dialog's action land here, not only in the
                // tab body behind the backdrop. Without it a failed generate left
                // the dialog open, no key shown, and the reason hidden — which
                // reads as "the app silently did nothing".
                {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}
                <span class="ui-text">
                    "Mints a new client secret, stores it as a new version of the vault secret below, and, with Rotate & remove, deletes every existing client secret on the app. The value is written only to Key Vault — it is never shown here."
                </span>
                <Field label="Key Vault name">
                    <VaultPicker value=rotate_vault />
                </Field>
                <Field label="Secret name">
                    <Input value=rotate_secret_name />
                </Field>
                <Field label="New secret expires in (days)">
                    <Input value=rotate_lifetime />
                </Field>
                {move || {
                    let chosen = rotate_lifetime.get().trim().parse::<i64>().ok()?;
                    over_cap_warning(chosen, cap_days.get())
                        .map(|w| view! { <Callout tone="warn" role="alert">{w}</Callout> })
                }}
                <div class="actions-row">
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                        on_click=Box::new(move |_| rotate_open.set(false))
                        disabled=Signal::derive(move || cmd_rotate.busy.get())
                    >
                        "Cancel"
                    </Button>
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                        on_click=Box::new(move |_| do_rotate(false))
                        disabled=Signal::derive(move || cmd_rotate.busy.get())
                    >
                        "Rotate (keep old)"
                    </Button>
                    // Removes EVERY existing secret, active ones included, so it
                    // names the count and goes through a confirm (below) rather
                    // than dispatching on one click. Disabled with nothing to
                    // remove — "Rotate (keep old)" is the same action then.
                    <Button
                        class="button--danger"
                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                        on_click=Box::new(move |_| {
                            error.set(None);
                            if rotate_inputs().is_some() {
                                pending_rotate_remove.set(true);
                            }
                        })
                        disabled=Signal::derive(move || {
                            cmd_rotate.busy.get() || existing_count.get() == 0
                        })
                    >
                        {move || {
                            if cmd_rotate.busy.get() {
                                view! { <Spinner /> }
                                    .into_any()
                            } else {
                                format!("Rotate & remove {} existing", existing_count.get())
                                    .into_any()
                            }
                        }}
                    </Button>
                </div>
            </ModalShell>
            <ConfirmDialog
                open=Signal::derive(move || pending_secret.with(|p| p.is_some()))
                title="Remove this client secret?"
                body="Any caller still using this secret will start getting 401s immediately. This cannot be undone."
                subject=pending_secret_label
                confirm_label="Remove"
                busy=Signal::derive(move || removing.with(|r| r.is_some()))
                on_confirm=Callback::new(move |()| {
                    if let Some(id) = pending_secret.get() {
                        pending_secret.set(None);
                        remove_secret(id);
                    }
                })
                on_close=Callback::new(move |()| pending_secret.set(None))
            />
            <ConfirmDialog
                open=Signal::derive(move || pending_cert.with(|p| p.is_some()))
                title="Remove this certificate?"
                body="Any caller still using this certificate will fail to authenticate immediately. This cannot be undone."
                subject=pending_cert_label
                confirm_label="Remove"
                busy=Signal::derive(move || removing_cert.with(|r| r.is_some()))
                on_confirm=Callback::new(move |()| {
                    if let Some(id) = pending_cert.get() {
                        pending_cert.set(None);
                        remove_cert(id);
                    }
                })
                on_close=Callback::new(move |()| pending_cert.set(None))
            />
            <ConfirmDialog
                open=Signal::derive(move || pending_expired.get())
                title="Remove all expired secrets?"
                body="Sweeps every expired client secret from this application. Active secrets are not touched."
                // Not a per-row dialog, but "this application" is ambiguous with
                // several detail windows open behind the modal — so it names the
                // one it will sweep.
                subject=Signal::derive(move || detail.with(|d| d.application.display_name.clone()))
                confirm_label="Remove expired"
                busy=Signal::derive(move || cmd_expire.busy.get())
                on_confirm=Callback::new(move |()| {
                    pending_expired.set(false);
                    remove_expired(());
                })
                on_close=Callback::new(move |()| pending_expired.set(false))
            />
            // Must stay AFTER the rotate `ModalShell`: see the Escape note on
            // that modal's `busy`.
            <ConfirmDialog
                open=Signal::derive(move || pending_rotate_remove.get())
                title="Remove every existing client secret?"
                body="The new secret is created and stored in Key Vault first. Then every existing client secret on this application is removed, including ones that have not expired. Any caller still using one of them will start getting 401s immediately. This cannot be undone."
                subject=Signal::derive(move || {
                    format!(
                        "{} \u{2014} {}",
                        app_name.get(),
                        count_noun(existing_count.get(), "existing secret", "existing secrets"),
                    )
                })
                confirm_label="Rotate & remove"
                busy=Signal::derive(move || cmd_rotate.busy.get())
                on_confirm=Callback::new(move |()| {
                    pending_rotate_remove.set(false);
                    do_rotate(true);
                })
                on_close=Callback::new(move |()| pending_rotate_remove.set(false))
            />
        </div>
    }
}

#[cfg(test)]
mod tests;
