//! Banner shown when effective mailbox scoping (the held-permissions "Scope"
//! column) couldn't be resolved — a genuine 403 / consent gap, e.g. the
//! signed-in user holds the Entra Exchange-administrator role but lacks the
//! effective EXO "Role Management" RBAC role, or `Exchange.ManageAsApp` isn't
//! consented. Offers "Grant consent & retry" when the failure is
//! `consent_required`, "Verify identity & retry" when it is
//! `interaction_required` (an Exchange MFA policy), plus a plain Retry. A dead
//! session (`refresh_missing` / `not_signed_in`) or a rejected token gets the
//! session's own lever instead — the Re-authenticate / Refresh token toast —
//! and keeps the Retry for once that lever has run (nothing else re-runs the
//! lookup after a re-authentication).
//! Shared by the app-registration, managed-identity and enterprise-app
//! permission views so the affordance stays identical.

use azapptoolkit_dto::UiError;
use leptos::prelude::*;
use thaw::{Button, ButtonAppearance};

use crate::bindings::auth;
use crate::components::ui::{Callout, FormError};
use crate::components::verify_identity_button::{VERIFY_IDENTITY_MESSAGE, VerifyIdentityButton};
use crate::hooks::use_command::use_command;
use crate::state::use_session;

/// The banner's text for a dead session: the lever is the toast, then the
/// banner's own Retry re-runs the scope lookup.
const SESSION_EXPIRED: &str =
    "your session has expired. Re-authenticate from the notice, then select Retry.";

/// The banner's default subject: the held-permissions "Scope" column.
pub const SCOPE_COLUMN: &str = "Mailbox scoping (Scope column)";

#[component]
pub fn ScopeUnavailableBanner(
    /// The resolution error that drives the banner.
    error: UiError,
    /// Re-run the scope resolution (the caller bumps its reload). Invoked after a
    /// successful consent grant and by the explicit Retry button.
    #[prop(into)]
    on_retry: Callback<()>,
    /// What couldn't be read, leading the banner's sentence. Defaults to the
    /// Scope column; the bare-SP Permissions tabs pass "Exchange RBAC roles"
    /// when the role-assignment read is what failed.
    #[prop(default = SCOPE_COLUMN)]
    subject: &'static str,
) -> impl IntoView {
    // The feature key is stated once: it is both what this banner's button
    // consents and what `cmd.run`'s own recovery toast would offer.
    let cmd = use_command().with_consent_feature("exchange");
    let needs_consent = error.is_consent_required();
    // A Conditional Access step-up for Exchange (`interaction_required`): our
    // wording, not the AADSTS text, and the Exchange step-up as its lever.
    let needs_step_up = error.is_interaction_required();
    // A dead session or a rejected token needs the session's lever, which no
    // inline button here can offer: raise it once per mount (the toast dedupes
    // by key, so a pane re-rendering the banner stacks nothing) — and never
    // while signed out, when it would surface at the next sign-in.
    let session = use_session();
    if session.active_tenant.with_untracked(Option::is_some) {
        session.report_if_session_lost(&error);
    }
    let message = if needs_step_up {
        VERIFY_IDENTITY_MESSAGE.to_string()
    } else if error.is_reauth_fatal() {
        SESSION_EXPIRED.to_string()
    } else {
        error.message.clone()
    };

    let on_consent = move |_| {
        cmd.run(
            move |()| on_retry.run(()),
            move |tenant_id| async move {
                auth::request_scope_consent(&tenant_id, cmd.consent_feature).await
            },
        );
    };
    let on_retry_click = move |_| on_retry.run(());

    view! {
        // `role="status"` so the banner — inserted after an async scope
        // resolution fails — is announced to assistive tech, not silently shown.
        <Callout tone="warn" role="status">
            <span class="ui-text">
                {format!("{subject} unavailable — {message}")}
            </span>
            <div class="actions-row">
                {needs_consent
                    .then(|| {
                        view! {
                            <Button
                                appearance=Signal::derive(|| ButtonAppearance::Primary)
                                on_click=Box::new(on_consent)
                                disabled=Signal::derive(move || cmd.busy.get())
                            >
                                "Grant consent & retry"
                            </Button>
                        }
                    })}
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                    on_click=Box::new(on_retry_click)
                >
                    "Retry"
                </Button>
            </div>
            {needs_step_up
                .then(|| {
                    view! { <VerifyIdentityButton features=&["exchange"] on_verified=on_retry /> }
                })}
            {move || {
                cmd.error.get().map(|m| view! { <FormError>{m}</FormError> })
            }}
        </Callout>
    }
}
