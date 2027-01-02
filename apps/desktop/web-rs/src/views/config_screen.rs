//! Client / tenant ID configuration — two surfaces over one form.
//!
//! [`ConfigScreen`] is the first-run screen, shown (instead of the sign-in
//! screen) when the app has no usable client / tenant IDs — e.g. a freshly
//! downloaded release that hasn't been pointed at an Entra app registration
//! yet. It mirrors `sign_in.rs`'s layout.
//!
//! [`AuthConfigForm`] is the form itself, extracted because Settings → Tenant
//! connection mounts the same fields to **re**-point an install that is already
//! configured. That second surface is not a convenience: a well-formed but
//! wrong tenant GUID passes the first-run gate and then fails every sign-in
//! identically, and until it existed the only way out was hand-editing
//! `settings.json`. Both paths persist through `set_auth_config` and relaunch,
//! since `AppState` resolves the IDs once at startup.

use leptos::prelude::*;

use crate::bindings::config;
use crate::components::support_paths::SupportPathsBlock;
use crate::components::ui::{Button, ButtonAppearance, Callout, Card, Field, Input, Spinner};
use crate::views::dialogs::confirm_dialog::ConfirmDialog;

/// The startup warning for a `settings.json` that exists but could not be read
/// (`AuthConfigStatus::settings_error`): the backend's sentence names the file
/// and where it broke, and the paths below it let the operator open it. Shared
/// by the config screen and the sign-in card, the two surfaces in front of
/// Settings.
#[component]
pub fn SettingsErrorCallout(message: String) -> impl IntoView {
    view! {
        <Callout tone="warn" role="alert" class="settings-error">
            <span class="ui-text">{message}</span>
            <SupportPathsBlock />
        </Callout>
    }
}

#[component]
pub fn ConfigScreen(
    /// Currently resolved IDs, empty on a fresh install. Prefilled rather than
    /// blank because this screen is reachable a second time (the sign-in card's
    /// "Change" link), where the operator is fixing one wrong character in an
    /// otherwise correct pair — not typing both from scratch.
    client_id: String,
    tenant_id: String,
    /// `AuthConfigStatus::settings_error`: a `settings.json` the app could not
    /// read at startup. Saving would be refused over it, so it is named before
    /// the operator types anything.
    #[prop(optional_no_strip)]
    settings_error: Option<String>,
) -> impl IntoView {
    let client_id = RwSignal::new(client_id);
    let tenant_id = RwSignal::new(tenant_id);
    // The callout already shows the paths; the form's error area would repeat
    // them.
    let paths_on_error = settings_error.is_none();

    view! {
        <main class="signin-shell">
            <Card elevation=4 class="signin-card".to_string()>
                <div class="signin-card__brand">
                    <span class="shell__brand-mark">"a"</span>
                    <span>"azapptoolkit"</span>
                </div>
                <h1 class="signin-card__title">"Configure your tenant"</h1>
                <span class="ui-text">
                    "Point azapptoolkit at the single-tenant app registration you created in \
                     Entra ID. These IDs are stored locally in settings.json and used to sign \
                     you in — see the README's first-run configuration section for how to create \
                     the registration."
                </span>
                {settings_error.map(|message| view! { <SettingsErrorCallout message=message /> })}
                <AuthConfigForm
                    client_id=client_id
                    tenant_id=tenant_id
                    support_paths_on_error=paths_on_error
                />
            </Card>
        </main>
    }
}

/// The client / tenant ID fields, their validation, and the save → relaunch it
/// takes for either to take effect.
///
/// The caller owns both signals (same contract as `ConfirmDialog`'s `open`) so
/// the Settings tab can hold them at editor scope and keep half-typed edits
/// across a tab switch, exactly as every other field on that page does.
#[component]
pub fn AuthConfigForm(
    client_id: RwSignal<String>,
    tenant_id: RwSignal<String>,
    /// Confirm before relaunching. Off on first run — there is no session to
    /// interrupt and the extra click is friction on the very first screen. On
    /// from Settings, where a restart drops a signed-in session and everything
    /// open in the workspace with it.
    #[prop(default = false)]
    confirm_restart: bool,
    /// Show the log folder and settings file under a save error. On for the
    /// first-run screen, which has no Settings page to find them on.
    #[prop(default = false)]
    support_paths_on_error: bool,
) -> impl IntoView {
    let busy = RwSignal::new(false);
    let confirming = RwSignal::new(false);
    // (message, hint) — the backend message paired with the recovery step its
    // code maps to, rendered as two lines. Same shape and the same two classes
    // as `sign_in.rs`'s error, because to the operator this is the same card
    // failing for a neighbouring reason.
    let error: RwSignal<Option<(String, &'static str)>> = RwSignal::new(None);

    let save = move || {
        busy.set(true);
        error.set(None);
        let cid = client_id.get_untracked().trim().to_string();
        let tid = tenant_id.get_untracked().trim().to_string();
        leptos::task::spawn_local(async move {
            match config::set_auth_config(cid, tid).await {
                // Saved — relaunch so AppState re-resolves the IDs from
                // settings.json. `restart_app` diverges, so nothing after runs.
                Ok(()) => config::restart_app().await,
                Err(e) => {
                    // Close the confirmation on the way out: the shape errors
                    // this returns are fixed in the fields behind it, not in
                    // the dialog.
                    confirming.set(false);
                    let hint = config_error_hint(&e.code, e.retryable);
                    error.set(Some((e.message, hint)));
                    busy.set(false);
                }
            }
        });
    };

    let on_submit = move |_| {
        if busy.get() {
            return;
        }
        if client_id.get().trim().is_empty() || tenant_id.get().trim().is_empty() {
            error.set(Some((
                "Enter both the Application (client) ID and Directory (tenant) ID.".into(),
                "Both are on the app registration's Overview page in the Entra portal.",
            )));
            return;
        }
        if confirm_restart {
            confirming.set(true);
        } else {
            save();
        }
    };

    view! {
        <Field label="Application (client) ID">
            <Input value=client_id placeholder="00000000-0000-0000-0000-000000000000" />
        </Field>
        <Field label="Directory (tenant) ID">
            <Input value=tenant_id placeholder="00000000-0000-0000-0000-000000000000" />
        </Field>
        <Button
            class="auth-config__save"
            appearance=Signal::derive(|| ButtonAppearance::Primary)
            on_click=Box::new(on_submit)
            disabled=Signal::derive(move || busy.get())
        >
            {move || {
                if busy.get() {
                    view! { <Spinner /> }.into_any()
                } else {
                    view! { "Save & restart" }.into_any()
                }
            }}
        </Button>
        {move || {
            error
                .get()
                .map(|(msg, hint)| {
                    view! {
                        <span class="ui-text signin-error">{msg}</span>
                        <span class="ui-text signin-hint">{hint}</span>
                        {support_paths_on_error.then(|| view! { <SupportPathsBlock /> })}
                    }
                })
        }}
        {confirm_restart
            .then(|| {
                view! {
                    <ConfirmDialog
                        open=confirming
                        title="Restart and sign in?"
                        body="Saving these IDs relaunches azapptoolkit and signs you in to:"
                        subject=Signal::derive(move || tenant_id.get().trim().to_string())
                        confirm_label="Save & restart"
                        busy=busy
                        on_confirm=Callback::new(move |()| save())
                        on_close=Callback::new(move |()| confirming.set(false))
                    />
                }
            })}
    }
}

/// One actionable recovery step per `UiError.code` from `set_auth_config`.
/// `settings_unreadable` covers two causes the backend marks apart by
/// `retryable`: damaged JSON (fix or move it) and a file that couldn't be read
/// at all (its permissions, or a program holding it, which can clear).
fn config_error_hint(code: &str, retryable: bool) -> &'static str {
    match code {
        "invalid_client_id" => {
            "The Application (client) ID must be a GUID — copy it from the app \
             registration's Overview page in the Entra portal."
        }
        "invalid_tenant_id" => {
            "The Directory (tenant) ID must be a GUID — copy it from the registration's \
             Overview page. A domain like contoso.onmicrosoft.com isn't accepted."
        }
        "settings_unreadable" if retryable => {
            "settings.json couldn't be read — check its permissions or whether another \
             program (an antivirus scan, a sync client) has it open, then retry."
        }
        "settings_unreadable" => {
            "settings.json is damaged — fix the JSON or move it aside, then retry. Nothing \
             was written over it."
        }
        "io" => {
            "Couldn't write settings.json — check that the app's config folder is \
             writable (not blocked by permissions or disk space), then retry."
        }
        _ => "Double-check the IDs and try again.",
    }
}

#[cfg(test)]
mod tests {
    use super::config_error_hint;

    /// A damaged file and an unreadable one need different fixes, and neither
    /// is the folder's permissions (the generic `io` hint).
    #[test]
    fn a_settings_file_that_cannot_be_used_gets_the_hint_for_its_cause() {
        let damaged = config_error_hint("settings_unreadable", false);
        assert!(
            damaged.contains("fix the JSON or move it aside"),
            "{damaged}"
        );
        let unreadable = config_error_hint("settings_unreadable", true);
        assert!(unreadable.contains("check its permissions"), "{unreadable}");
        assert!(!unreadable.contains("fix the JSON"), "{unreadable}");
        assert!(config_error_hint("io", true).contains("config folder is writable"));
    }
}
