//! Streamed Tauri events emitted by long-running backend operations. Each
//! helper returns a `futures_util::Stream` of payload values; the stream
//! auto-cleans its underlying listener when dropped.

use azapptoolkit_dto::events as names;
use futures_util::Stream;

use super::tauri_bridge::listen;

use super::audit::AuditProgress;
use super::bulk::BulkProgress;
use super::keyvault_rbac::KeyVaultSweepProgress;
use super::permission_tester::MailboxProbeProgress;
use super::sharepoint::SiteSweepProgress;
use super::updater::UpdateProgress;

/// Subscribes to `audit-progress`. Yields the payload directly (the bridge
/// unwraps Tauri's event envelope, since callers don't care about the listener
/// id or event name).
pub async fn audit_progress() -> Result<impl Stream<Item = AuditProgress>, JsErrString> {
    let stream = listen::<AuditProgress>(names::AUDIT_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

pub async fn bulk_progress() -> Result<impl Stream<Item = BulkProgress>, JsErrString> {
    let stream = listen::<BulkProgress>(names::BULK_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

/// Subscribes to `backup-progress`. The DR backup fan-out reuses the
/// [`BulkProgress`] shape but on its own channel, so a backup's progress can't
/// be confused with a concurrent bulk run's.
pub async fn backup_progress() -> Result<impl Stream<Item = BulkProgress>, JsErrString> {
    let stream = listen::<BulkProgress>(names::BACKUP_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

/// Subscribes to `restore-progress` (the DR restore fan-out, [`BulkProgress`]
/// shape on its own channel).
pub async fn restore_progress() -> Result<impl Stream<Item = BulkProgress>, JsErrString> {
    let stream = listen::<BulkProgress>(names::RESTORE_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

pub async fn site_sweep_progress() -> Result<impl Stream<Item = SiteSweepProgress>, JsErrString> {
    let stream = listen::<SiteSweepProgress>(names::SITE_SWEEP_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

pub async fn keyvault_sweep_progress()
-> Result<impl Stream<Item = KeyVaultSweepProgress>, JsErrString> {
    let stream = listen::<KeyVaultSweepProgress>(names::KEYVAULT_SWEEP_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

pub async fn mailbox_probe_progress()
-> Result<impl Stream<Item = MailboxProbeProgress>, JsErrString> {
    let stream = listen::<MailboxProbeProgress>(names::MAILBOX_PROBE_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

/// Subscribes to `updater-progress` (download byte progress while an update
/// installs).
pub async fn updater_progress() -> Result<impl Stream<Item = UpdateProgress>, JsErrString> {
    let stream = listen::<UpdateProgress>(names::UPDATER_PROGRESS)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

/// Subscribes to `auth-browser-fallback`: `Some(authorize_url)` while an
/// interactive sign-in / consent / step-up flow is waiting on a browser the
/// backend couldn't open, `None` once that flow ended (however it ended). The
/// URL is single-use and only redeemable through this process's loopback
/// listener.
pub async fn auth_browser_fallback() -> Result<impl Stream<Item = Option<String>>, JsErrString> {
    let stream = listen::<Option<String>>(names::AUTH_BROWSER_FALLBACK)
        .await
        .map_err(|e| JsErrString(format!("{e:?}")))?;
    Ok(stream)
}

/// Why a subscription failed, as text: the bridge reports a raw JS value,
/// which is neither `Clone` nor `PartialEq`, so its `Debug` form is captured
/// at the point of failure for callers to display.
#[derive(Debug, Clone)]
pub struct JsErrString(pub String);
