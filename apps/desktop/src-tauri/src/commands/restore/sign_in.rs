//! Apps the source had disabled sign-in for, and whether this run has
//! disabled each one here.
//!
//! A service principal is created enabled. So an app the source had switched
//! off (this tool's own "Disable sign-in" fix included) can sign in from the
//! moment Pass 1 creates it until something disables it. Pass 1 does that as
//! soon as the service principal exists, and until it has worked the app gets
//! nothing it could sign in or act with: no secret, federated credential,
//! owner, admin consent or group membership. It was once Pass 4's first step,
//! so a run that stopped between Pass 2 and Pass 4 left such an app enabled,
//! with fresh secrets and its consent, and the report did not say so.

use std::collections::{HashMap, HashSet};

use azapptoolkit_graph::{GraphClient, GraphError};

use crate::commands::dispatch::SessionDead;
use crate::commands::sso::with_replication_retry;
use crate::dto::backup::{ManualItem, RestoreReport, TenantBackup};

/// Where one app's sign-in stands in this run.
#[derive(Debug)]
enum State {
    /// Pass 1 has not come to it. Every app starts here, so a path that
    /// forgets to disable one withholds from it rather than leaving it live.
    NotReached,
    /// Pass 1 took no app for it (the adoption was refused, or the create
    /// failed); its own report entry says why.
    NotRestored,
    /// Graph accepted `accountEnabled: false`.
    Disabled,
    /// Pass 1 could not disable it, and why.
    Failed(String),
    /// Pass 1 could not disable it (why), and Pass 4 since has.
    DisabledLate(String),
}

/// Every app registration in the backup whose enterprise app had sign-in
/// disabled, and where it stands.
pub(super) struct SourceDisabled {
    /// By lowercased source appId.
    apps: HashMap<String, State>,
}

impl SourceDisabled {
    /// Reads them off the enterprise apps Pass 4 replays: a non-foreign one
    /// with an app registration in this backup.
    pub(super) fn from_backup(backup: &TenantBackup) -> Self {
        let registered: HashSet<String> = backup
            .app_registrations
            .iter()
            .map(|a| key(&a.source_app_id))
            .collect();
        let apps = backup
            .enterprise_apps
            .iter()
            .filter(|e| e.account_enabled == Some(false) && !e.is_foreign_tenant)
            .map(|e| key(&e.source_app_id))
            .filter(|id| registered.contains(id))
            .map(|id| (id, State::NotReached))
            .collect();
        Self { apps }
    }

    /// Whether the source had this app's sign-in disabled.
    pub(super) fn contains(&self, source_app_id: &str) -> bool {
        self.apps.contains_key(&key(source_app_id))
    }

    /// Whether this app must get nothing it could sign in or act with: the
    /// source had its sign-in disabled, and this run has not disabled it here.
    pub(super) fn holds(&self, source_app_id: &str) -> bool {
        self.apps
            .get(&key(source_app_id))
            .is_some_and(|s| !matches!(s, State::Disabled | State::DisabledLate(_)))
    }

    /// Disables the app Pass 1 just created or adopted, on its service
    /// principal `sp` (or why it has none). Does nothing for an app the source
    /// had enabled. A failure is noted on `session` and kept, with its reason,
    /// for [`Self::report`].
    ///
    /// No list cache is busted here: an app reaches this only once Pass 1 has
    /// created or adopted it, and either one makes `restore_tenant` drop the
    /// list tier, which holds the service-principal index `accountEnabled` is
    /// read from.
    pub(super) async fn disable(
        &mut self,
        client: &GraphClient,
        session: &SessionDead,
        source_app_id: &str,
        sp: Result<&str, String>,
    ) {
        let Some(state) = self.apps.get_mut(&key(source_app_id)) else {
            return;
        };
        *state = match sp {
            Ok(sp_id) => match disable_sign_in(client, sp_id).await {
                Ok(()) => State::Disabled,
                Err(e) => {
                    session.note_code(e.ui_code());
                    State::Failed(e.to_string())
                }
            },
            Err(why) => State::Failed(why),
        };
    }

    /// Pass 4's second try at an app Pass 1 could not disable. Does nothing
    /// for any other. Returns the warning when it fails again.
    pub(super) async fn retry(
        &mut self,
        client: &GraphClient,
        session: &SessionDead,
        source_app_id: &str,
        sp_id: &str,
    ) -> Option<String> {
        let state = self.apps.get_mut(&key(source_app_id))?;
        let first = match state {
            State::Failed(why) => why.clone(),
            State::NotReached => "it was not tried".into(),
            State::NotRestored | State::Disabled | State::DisabledLate(_) => return None,
        };
        match disable_sign_in(client, sp_id).await {
            Ok(()) => {
                *state = State::DisabledLate(first);
                None
            }
            Err(e) => {
                session.note_code(e.ui_code());
                let warning = format!("disable sign-in: {e}");
                *state = State::Failed(e.to_string());
                Some(warning)
            }
        }
    }

    /// Records that Pass 1 took no app for this one, and returns what its own
    /// runbook item has to add when the source had its sign-in disabled.
    pub(super) fn not_restored(&mut self, source_app_id: &str) -> &'static str {
        match self.apps.get_mut(&key(source_app_id)) {
            Some(state) => {
                *state = State::NotRestored;
                " Sign-in was disabled for this app in the source, and this run did not disable it \
                 here: if the app exists in this tenant, disable its sign-in."
            }
            None => "",
        }
    }

    /// One runbook item per app this run has not proved disabled, finished or
    /// stopped early, and per app that went without its access because
    /// disabling it failed at first. In the backup's order.
    pub(super) fn report(&self, backup: &TenantBackup, report: &mut RestoreReport) {
        for app in &backup.app_registrations {
            let Some(state) = self.apps.get(&key(&app.source_app_id)) else {
                continue;
            };
            let reason = match state {
                State::Disabled | State::NotRestored => continue,
                State::NotReached => "Sign-in was disabled for this app in the source, but the \
                     restore stopped before disabling it here. If an earlier run already created \
                     it, it may be ENABLED in this tenant: run the restore again with the same \
                     backup, or disable sign-in from the enterprise app's Overview tab."
                    .to_string(),
                State::Failed(why) => format!(
                    "Sign-in was disabled for this app in the source, but disabling it here \
                     failed ({why}). Treat it as ENABLED in this tenant: disable sign-in from the \
                     enterprise app's Overview tab. This run gave it no new secrets, federated \
                     credentials, owners, group memberships or admin consent. Run the restore \
                     again with the same backup to finish it."
                ),
                State::DisabledLate(why) => format!(
                    "Sign-in was disabled for this app in the source. Disabling it here failed at \
                     first ({why}), so this run gave it no new secrets, federated credentials, \
                     owners or admin consent. It is disabled now: run the restore again with the \
                     same backup to finish it."
                ),
            };
            report.manual_items.push(ManualItem {
                display_name: app.display_name.clone(),
                reason,
            });
        }
    }
}

/// Source appIds are matched ignoring case: a file that spells one two ways
/// must not leave the app enabled.
fn key(source_app_id: &str) -> String {
    source_app_id.to_ascii_lowercase()
}

/// `accountEnabled: false` on `sp_id`. Pass 1 calls this moments after the
/// create, so a "not found" is waited out as replication lag.
async fn disable_sign_in(client: &GraphClient, sp_id: &str) -> Result<(), GraphError> {
    let body = serde_json::json!({ "accountEnabled": false });
    with_replication_retry(|| client.patch_service_principal(sp_id, &body)).await
}
