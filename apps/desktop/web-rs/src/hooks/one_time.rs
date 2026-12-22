//! The one way to create a credential whose value Entra returns once.
//!
//! A client secret's text and a generated certificate's private key exist only
//! in the reply to the call that created them. If the view waiting for that
//! reply is rebuilt or closed, the value is gone while the credential stays
//! live in Entra, usable by nobody and visible to nobody. So from the moment the
//! call starts until the operator dismisses the value, [`use_one_time_value`]
//! reports its view as holding something ([`Unsaved::OneTimeValue`]):
//!
//! - a detail pane reload keeps the tab, whoever asked for it
//!   (`pane_tabs::PaneTabs::land`), and closing the item asks first;
//! - a dialog the shell mounts under one page stays up when that page is left
//!   ([`HostHolds`]), and the update dialog warns before a restart;
//! - a reply that lands after its view is gone anyway, on the same tenant,
//!   raises a toast naming the app and the credential to remove
//!   (`CommandState::land` rightly says nothing about any other success). After
//!   a tenant switch or a sign-out nothing lands, as for every command.
//!
//! The value lives in the view's own signal and nowhere else: never in a toast,
//! a log, the `Session` or the parked workspace. `tests/one_time_values.rs`
//! fails on a binding that returns such a value and is called outside
//! [`OneTimeValue::mint`].

use std::collections::HashSet;

use azapptoolkit_core::models::PasswordCredential;
use azapptoolkit_dto::UiError;
use azapptoolkit_dto::applications::GeneratedCertificateResult;
use azapptoolkit_dto::sso::OidcSsoSummary;
use leptos::prelude::*;

use crate::hooks::use_command::{CommandState, use_command};
use crate::state::{Session, Unsaved, use_session};

/// The holds inside one dialog the shell mounts, provided by
/// `views::shell::tool_dialog`. That dialog stays up on its own holds alone: a
/// secret on screen in a pane is no reason to keep an unrelated dialog.
#[derive(Debug, Clone, Copy)]
pub struct HostHolds(pub RwSignal<HashSet<u64>>);

/// A reply that can carry a value Entra returns only once.
pub trait ReturnedOnce {
    /// Whether this reply does carry one (a create that asked for no secret
    /// returns none).
    fn has_one_time_value(&self) -> bool;
}

impl ReturnedOnce for PasswordCredential {
    fn has_one_time_value(&self) -> bool {
        self.secret_text.is_some()
    }
}

impl ReturnedOnce for GeneratedCertificateResult {
    fn has_one_time_value(&self) -> bool {
        true
    }
}

impl ReturnedOnce for OidcSsoSummary {
    fn has_one_time_value(&self) -> bool {
        self.client_secret.is_some()
    }
}

/// What a call creates and on which app, for the toast that has to speak for it
/// once its view is gone. Built before the call from what the operator typed, so
/// no part of the reply can reach that toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    /// "client secret" or "certificate".
    what: &'static str,
    /// The part of it that is lost: "value" or "private key".
    lost: &'static str,
    credential: String,
    app: String,
}

impl Minted {
    /// A client secret called `name` (blank when the operator named none).
    pub fn client_secret(name: impl Into<String>, app: impl Into<String>) -> Self {
        Self {
            what: "client secret",
            lost: "value",
            credential: name.into(),
            app: app.into(),
        }
    }

    /// A certificate generated for `subject`.
    pub fn certificate(subject: impl Into<String>, app: impl Into<String>) -> Self {
        Self {
            what: "certificate",
            lost: "private key",
            credential: subject.into(),
            app: app.into(),
        }
    }

    fn lost_message(&self) -> String {
        let Self {
            what,
            lost,
            credential,
            app,
        } = self;
        let named = match credential.trim() {
            "" => String::new(),
            name => format!(" \"{name}\""),
        };
        format!(
            "The new {what}{named} on {app} was created after its view closed, so its {lost} \
             can't be shown. Remove that {what} on the app registration's Credentials tab and \
             create another."
        )
    }
}

/// A call that returns a one-time value, and the value while it is on screen.
/// See the module doc; made by [`use_one_time_value`].
pub struct OneTimeValue<T: 'static> {
    /// True while the call is in flight.
    pub busy: RwSignal<bool>,
    cmd: CommandState,
    shown: RwSignal<Option<T>>,
    session: Session,
}

// By hand: a derive would ask for `T: Copy`, and only the handles are copied.
impl<T: 'static> Clone for OneTimeValue<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: 'static> Copy for OneTimeValue<T> {}

impl<T: ReturnedOnce + Clone + Send + Sync + 'static> OneTimeValue<T> {
    /// Run `op`, a call whose reply can carry a one-time value: `on_ok` puts it
    /// on screen with [`show`](Self::show). The runner is
    /// `CommandState::run_with`, plus a word for a reply nobody is left to read.
    pub fn mint<Fut>(
        self,
        minted: Minted,
        on_ok: impl FnOnce(T) + 'static,
        on_err: impl FnOnce(UiError) + 'static,
        op: impl FnOnce(String) -> Fut + 'static,
    ) where
        Fut: Future<Output = Result<T, UiError>> + 'static,
    {
        self.cmd
            .run_with(on_ok, on_err, move |tenant_id| async move {
                let reply = op(tenant_id.clone()).await;
                self.report_if_lost(&tenant_id, &reply, &minted);
                reply
            });
    }

    /// The toast for a value that arrived after its view was disposed, on the
    /// tenant it was created in. Synchronous so it is testable without spawning.
    fn report_if_lost(self, started_for: &str, reply: &Result<T, UiError>, minted: &Minted) {
        if self.busy.is_disposed()
            && self.session.is_active_tenant(started_for)
            && reply.as_ref().is_ok_and(T::has_one_time_value)
        {
            // An error toast, not an info one: it stays until dismissed.
            self.session.toast_error(minted.lost_message(), None);
        }
    }

    /// Put `value` on screen; the view is held until [`dismiss`](Self::dismiss).
    pub fn show(self, value: T) {
        self.shown.set(Some(value));
    }

    /// The operator is done with the value: drop it and release the view.
    pub fn dismiss(self) {
        self.shown.set(None);
    }

    /// The value on screen, if any (tracked).
    pub fn get(self) -> Option<T> {
        self.shown.get()
    }

    /// The value on screen, read without tracking.
    pub fn get_untracked(self) -> Option<T> {
        self.shown.get_untracked()
    }

    /// Whether a value is on screen (tracked).
    pub fn is_shown(self) -> bool {
        self.shown.with(Option::is_some)
    }

    /// Whether the view would lose a one-time value if it went now (tracked).
    fn is_held(self) -> bool {
        self.busy.get()
            || self
                .shown
                .with(|v| v.as_ref().is_some_and(T::has_one_time_value))
    }

    /// `CommandState::fail_into` for this call.
    pub fn fail_into(self, sink: RwSignal<Option<String>>) -> impl FnOnce(UiError) + 'static {
        self.cmd.fail_into(sink)
    }
}

/// The bare handle, without the reports that hold its view: those are effects,
/// which the native unit tests have no executor for.
fn handle<T: Send + Sync + 'static>() -> OneTimeValue<T> {
    let cmd = use_command();
    OneTimeValue {
        busy: cmd.busy,
        cmd,
        shown: RwSignal::new(None),
        session: use_session(),
    }
}

/// Create the handle for one credential-creating call. Call once per component
/// during setup, as `use_command`.
pub fn use_one_time_value<T: ReturnedOnce + Clone + Send + Sync + 'static>() -> OneTimeValue<T> {
    let this = handle();
    super::report_unsaved(Unsaved::OneTimeValue, move || this.is_held());
    // And for the whole app, since a dialog the shell mounts is in no item, and
    // for that dialog, if this is in one.
    let id = super::next_marker();
    let sets = [
        Some(this.session.tenant_ui.one_time_holds),
        use_context::<HostHolds>().map(|HostHolds(own)| own),
    ];
    let report = move |held: bool| {
        for holds in sets.into_iter().flatten() {
            if holds.try_with_untracked(|h| h.contains(&id)) == Some(!held) {
                holds.update(|h| {
                    if held {
                        h.insert(id);
                    } else {
                        h.remove(&id);
                    }
                });
            }
        }
    };
    Effect::new(move |_| report(this.is_held()));
    on_cleanup(move || report(false));
    this
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::provide_session;

    const VALUE: &str = "S3CR3T-VALUE";

    fn tenant(id: &str) -> crate::bindings::TenantContext {
        crate::bindings::TenantContext {
            tenant_id: id.to_string(),
            account_oid: "00000000-0000-0000-0000-000000000001".to_string(),
            username: None,
            display_name: None,
        }
    }

    fn secret(text: Option<&str>) -> PasswordCredential {
        PasswordCredential {
            key_id: "key-1".into(),
            secret_text: text.map(str::to_string),
            ..Default::default()
        }
    }

    /// The toasts raised by `reply` landing for tenant-a, after `before` ran on
    /// the session and the pane's owner.
    fn landed(
        reply: &Result<PasswordCredential, UiError>,
        before: impl FnOnce(Session, &Owner),
    ) -> Vec<(bool, String)> {
        Owner::new().with(|| {
            provide_session();
            let session = use_session();
            session.set_active_tenant(Some(tenant("tenant-a")));
            let pane = Owner::new();
            let lost = pane.with(handle::<PasswordCredential>);
            before(session, &pane);
            lost.report_if_lost(
                "tenant-a",
                reply,
                &Minted::client_secret("deploy", "Contoso CRM"),
            );
            session.toasts.with_untracked(|list| {
                list.iter()
                    .map(|t| (t.is_sticky(), t.message.clone()))
                    .collect()
            })
        })
    }

    #[test]
    fn a_secret_that_lands_after_its_view_closed_names_the_credential_to_remove() {
        let toasts = landed(&Ok(secret(Some(VALUE))), |_, pane| pane.cleanup());
        let [(sticky, message)] = toasts.as_slice() else {
            panic!("exactly one toast: {toasts:?}");
        };
        assert!(sticky, "it must not expire unread");
        for needle in ["Contoso CRM", "\"deploy\"", "Remove", "create another"] {
            assert!(message.contains(needle), "`{needle}` missing: {message}");
        }
        assert!(!message.contains(VALUE), "the value leaked: {message}");
    }

    #[test]
    fn a_secret_that_lands_in_its_view_raises_nothing() {
        assert!(landed(&Ok(secret(Some(VALUE))), |_, _| {}).is_empty());
    }

    #[test]
    fn nothing_lands_after_a_tenant_switch_or_sign_out() {
        for next in [Some(tenant("tenant-b")), None] {
            let toasts = landed(&Ok(secret(Some(VALUE))), |session, pane| {
                pane.cleanup();
                session.set_active_tenant(next);
            });
            assert!(toasts.is_empty(), "{toasts:?}");
        }
    }

    #[test]
    fn a_reply_with_no_value_or_a_failure_lost_nothing() {
        // The failure itself is `CommandState::land`'s to report.
        for reply in [
            Ok(secret(None)),
            Err(UiError::new("forbidden", "no", false)),
        ] {
            assert!(landed(&reply, |_, pane| pane.cleanup()).is_empty());
        }
    }

    #[test]
    fn the_words_fit_a_certificate_and_an_unnamed_secret() {
        let cert = Minted::certificate("CN=deploy", "Contoso CRM").lost_message();
        assert!(
            cert.contains("private key can't be shown") && cert.contains("Remove that certificate"),
            "{cert}"
        );
        let unnamed = Minted::client_secret("  ", "Contoso CRM").lost_message();
        assert!(
            unnamed.starts_with("The new client secret on Contoso CRM"),
            "{unnamed}"
        );
    }
}
