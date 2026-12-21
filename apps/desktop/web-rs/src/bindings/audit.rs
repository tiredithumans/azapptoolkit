//! Audit IPC bindings: run, cancel, cached read (whole run, or the Home
//! card's counts-only summary), CSV export. Streamed
//! progress events live in `bindings::events::audit_progress`.

use super::ipc::{invoke, invoke_result};
use azapptoolkit_core::audit::AuditItem;
use azapptoolkit_dto::UiError;
use serde::Serialize;

use crate::bindings::TenantArg;
pub use azapptoolkit_dto::audit::{
    AuditCoverageGap, AuditExportCoverage, AuditProgress, AuditRunResult, CachedAuditSummary,
    DIRECTORY_ROLES_UNREAD, MAILBOX_SCOPING_UNRESOLVED, risky_principals_unmatched,
};

/// Runs a full security audit. Exchange mailbox-scoping is resolved as part of
/// every run (best-effort — it degrades to unscoped scoring when the signed-in
/// user lacks Exchange-admin rights).
pub async fn run_audit(tenant_id: &str) -> Result<AuditRunResult, UiError> {
    invoke_result("run_audit", TenantArg { tenant_id }).await
}

pub async fn cancel_audit() {
    invoke::<()>("cancel_audit", ()).await
}

/// The last completed run, if one is cached. `Ok(None)` means none is (or the
/// tenant has no session); the command is async on the backend, so it is
/// bound fallible like every other async command.
pub async fn get_cached_audit(tenant_id: &str) -> Result<Option<AuditRunResult>, UiError> {
    invoke_result("get_cached_audit", TenantArg { tenant_id }).await
}

/// The cached run reduced to the Home posture card's counts — never the items.
pub async fn get_cached_audit_summary(
    tenant_id: &str,
) -> Result<Option<CachedAuditSummary>, UiError> {
    invoke_result("get_cached_audit_summary", TenantArg { tenant_id }).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SaveArgs<'a> {
    tenant_id: &'a str,
    items: Option<&'a [AuditItem]>,
    coverage: AuditExportCoverage,
    format: &'a str,
}

/// Opens an OS save dialog and writes the audit in `format` (`csv`, `json`, or
/// `html`). Returns the chosen path on success, `None` if the user cancelled.
/// Exports by reference: pass `items: None` and the backend serves its own
/// cached run (no multi-MB IPC round trip); pass `Some` for any run the
/// backend did not cache — cancelled, truncated or degraded.
///
/// `coverage` is the run's caveats ([`AuditRunResult::coverage`]) — small
/// enough to always send, and what makes the exported file say what the scan
/// did not cover. The backend reads it only alongside explicit `items`; a
/// cached run describes itself.
pub async fn save_audit_to_file(
    tenant_id: &str,
    items: Option<&[AuditItem]>,
    coverage: AuditExportCoverage,
    format: &str,
) -> Result<Option<String>, UiError> {
    invoke_result(
        "save_audit_to_file",
        SaveArgs {
            tenant_id,
            items,
            coverage,
            format,
        },
    )
    .await
}
