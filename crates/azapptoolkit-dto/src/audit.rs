//! Audit IPC DTOs.

use std::collections::BTreeMap;

use azapptoolkit_core::audit::{
    AuditItem, POSTURE_FINDING_KEYS, PostureCounts, RiskLevel, UNCOUNTED_FINDING_KEYS,
    finding_worst, posture_counts,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditProgress {
    pub done: usize,
    pub total: usize,
    pub current_app: Option<String>,
    pub in_flight_cap: usize,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRunResult {
    pub tenant_id: String,
    pub total_apps: usize,
    pub items: Vec<AuditItem>,
    pub cancelled: bool,
    /// Whether the sign-in activity report was available this run (needs
    /// `AuditLog.Read.All` + Entra ID P1/P2). Drives the "Unused" tab's empty
    /// state: when `false`, no app could be flagged unused.
    #[serde(default)]
    pub sign_in_report_available: bool,
    /// `true` when the sign-in report was unavailable specifically because
    /// `AuditLog.Read.All` is not yet consented — the view shows a "Grant consent"
    /// button (`request_scope_consent(tenant_id, "audit_log")`) so the user can
    /// enable unused-app detection and re-run. Distinct from a license/P1-P2 gap.
    #[serde(default)]
    pub sign_in_consent_required: bool,
    /// Whether the tenant's app-management policies were readable this run
    /// (`Policy.Read.All`, the default policy + per-app override pair). When
    /// `false`, no credential-lifetime advisory could be made. Deliberately
    /// NOT a [`Self::degraded`] gap, like an unavailable sign-in report: the advisory adds
    /// operator context, it never hides a finding, and a tenant without the
    /// policy feature (or its consent) must not read as permanently degraded.
    #[serde(default)]
    pub credential_policy_available: bool,
    /// The tenant's DEFAULT app-management policy secret cap in days, when one
    /// is enforced (date gates ignored — this is the tenant posture number;
    /// per-app coverage is decided per audit row). `None` = policy unavailable,
    /// disabled, or enforcing no lifetime limit.
    #[serde(default)]
    pub credential_policy_max_days: Option<i64>,
    /// `true` when the tenant holds more app registrations than one run scores
    /// (`MAX_APPS_PER_RUN`), so this scan covered an arbitrary prefix of them.
    ///
    /// A semantic sibling of [`Self::cancelled`] — both mean "an incomplete
    /// view", so neither is cached and neither may be presented as an
    /// all-clear — kept separate because the remedy differs: a cancelled run is
    /// re-runnable as-is, a truncated one needs the tenant narrowed or the cap
    /// raised. `#[serde(default)]` so runs cached before this field
    /// deserialize as untruncated.
    #[serde(default)]
    pub truncated: bool,
    /// Reads that FAILED this run, each disabling a piece of the analysis.
    /// Empty on a fully-covered run.
    ///
    /// Third sibling of [`Self::cancelled`] and [`Self::truncated`], and the
    /// one that was missing: those two mean "we did not look at every app",
    /// this mostly means "we looked, but with part of the analysis switched
    /// off" — with [`AuditCoverageGap::PerPrincipalScoring`] the exception that
    /// also covers individual apps dropped mid-run. Each prefetch was
    /// best-effort by design (a failure logged at `info!`, an empty map
    /// returned) — correct for availability, wrong for reporting: an empty map
    /// is indistinguishable from "the tenant has none of these", so the run
    /// scored LOWER risk than the truth and presented a clean, complete scan.
    ///
    /// Like its siblings, a run with gaps is not cached: a cached partial
    /// analysis is indistinguishable from a full one on the next read.
    #[serde(default)]
    pub degraded: Vec<AuditCoverageGap>,
    /// When the run finished, RFC3339 UTC; `None` only for a run recorded
    /// before this field existed.
    ///
    /// **Stamped by the runner and stored WITH the items** in the
    /// `CacheKind::Audit` entry, so a cache hit reports the original run time
    /// rather than the moment it was read back. Without it nothing on the
    /// Security workbench or the Home posture card said how old the numbers
    /// were — with the 60-minute in-process TTL the counts could be an hour
    /// stale, and the "no audit" copy claimed none had ever been run when the
    /// truth was that this session had not.
    #[serde(default)]
    pub completed_at: Option<String>,
    /// `false` when some mail permission could not be checked against
    /// Exchange mailbox scoping this run — no Exchange client, the legacy
    /// Application Access Policy list unreadable, or an app left unprobed
    /// (the breaker tripped or its probe failed). Those permissions were
    /// scored at org-wide weight, so some "Org-wide mailbox access" findings
    /// may already be confined to specific mailboxes by Exchange RBAC or an
    /// AAP.
    ///
    /// Deliberately NOT a [`Self::degraded`] gap: the degrade over-reports and
    /// never under-reports, so the run stays cacheable — the same call as an
    /// *unavailable* sign-in report. It still has to be *said*, on the org-wide
    /// mailbox group and in every export ([`MAILBOX_SCOPING_UNRESOLVED`]).
    /// Defaults to `true` so a run cached before the field existed reads as
    /// it was presented then.
    #[serde(default = "default_true")]
    pub mailbox_scoping_resolved: bool,
    /// How many principals Identity Protection reports that this run could not
    /// put on a row: they match none of the service principals and app
    /// registrations it read, or carry a risk state this version doesn't know.
    ///
    /// Not a [`Self::degraded`] gap: a principal deleted while flagged can stay
    /// in the report, and a gap would then mark every run of that tenant
    /// incomplete for good. But it is a flag with no finding to show for it, so
    /// above 0 it is said on the strip, on Home and in every export, and no
    /// surface may call the run an all-clear ([`risky_principals_unmatched`]).
    /// Defaults to 0 for a run recorded before the field existed.
    #[serde(default)]
    pub unmatched_risky_principals: usize,
    /// `true` when Microsoft Graph refused this run's read of the directory
    /// role assignments, so Rules 27 and 29 checked nobody: an application that is a
    /// Global Administrator may read clean, or be missing.
    ///
    /// Not a [`Self::degraded`] gap (Rule 26's call: the operator's account
    /// can't read them, so a re-run changes nothing and the run stays
    /// cacheable), but unlike [`Self::mailbox_scoping_resolved`] it hides a
    /// finding. So [`AuditExportCoverage::is_complete`] counts it, and every
    /// surface says it ([`DIRECTORY_ROLES_UNREAD`]).
    #[serde(default)]
    pub directory_roles_unavailable: bool,
}

fn default_true() -> bool {
    true
}

/// The one sentence for [`AuditRunResult::unmatched_risky_principals`], shared
/// by the posture strip, Home and the export so they can't drift apart. `None`
/// when there is nothing to say.
pub fn risky_principals_unmatched(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some(
            "Identity Protection flags 1 principal this audit couldn't match. Check it in the \
             Entra admin center."
                .to_string(),
        ),
        n => Some(format!(
            "Identity Protection flags {n} principals this audit couldn't match. Check them in \
             the Entra admin center."
        )),
    }
}

/// The one sentence the export's coverage notes and the workbench's org-wide
/// mailbox Callout both use when [`AuditRunResult::mailbox_scoping_resolved`]
/// is `false` — defined once so the file and the screen can't drift apart.
pub const MAILBOX_SCOPING_UNRESOLVED: &str = "Mailbox scoping could not be resolved for this run — some applications listed with org-wide mailbox access may already be confined to specific mailboxes through Exchange RBAC or an application access policy. Sign in as an Exchange administrator and re-run to refine.";

/// The one sentence the export, the workbench and the Home card use when
/// [`AuditRunResult::directory_roles_unavailable`] is set.
pub const DIRECTORY_ROLES_UNREAD: &str = "This run could not read the tenant's admin role assignments, so it did not check which applications hold an admin role. One that is a Global Administrator may look clean here. Sign in with an account that can read them, such as a Global Reader, and re-run.";

/// One run's coverage caveats, minus its items — what an export needs in order
/// to say what the scan did *not* cover.
///
/// The workbench qualifies a cancelled, truncated or degraded run everywhere,
/// but the exported file is the artifact that leaves the app and reaches an
/// auditor, and it carried none of it: `save_audit_to_file` received a bare
/// `Vec<AuditItem>` while every caveat stayed behind on [`AuditRunResult`]. A
/// **cancelled** run is specifically the one that ships its items to the
/// exporter (it is never cached) — the case with the most to disclose
/// disclosed nothing.
///
/// A separate struct rather than the whole [`AuditRunResult`] so the
/// by-reference export path keeps the multi-MB item vector off the IPC bridge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditExportCoverage {
    /// Principals the run SET OUT to score — the denominator a partial run
    /// needs (the numerator is the exported item count).
    pub total_apps: usize,
    pub cancelled: bool,
    pub truncated: bool,
    pub degraded: Vec<AuditCoverageGap>,
    pub sign_in_report_available: bool,
    /// RFC3339 UTC, from [`AuditRunResult::completed_at`].
    pub completed_at: Option<String>,
    /// From [`AuditRunResult::mailbox_scoping_resolved`]; a caveat, not a
    /// completeness gap — [`Self::is_complete`] deliberately ignores it.
    #[serde(default = "default_true")]
    pub mailbox_scoping_resolved: bool,
    /// From [`AuditRunResult::unmatched_risky_principals`]; a caveat like the
    /// one above, ignored by [`Self::is_complete`]. A complete run with a count
    /// here is still not an all-clear: ask [`Self::is_all_clear`].
    #[serde(default)]
    pub unmatched_risky_principals: usize,
    /// From [`AuditRunResult::directory_roles_unavailable`]; it hides a
    /// finding, so [`Self::is_complete`] counts it.
    #[serde(default)]
    pub directory_roles_unavailable: bool,
}

/// A clean run's coverage: nothing cancelled, truncated or degraded, mailbox
/// scoping resolved and no risky principal left unmatched — so `Default` still
/// means "no caveats".
impl Default for AuditExportCoverage {
    fn default() -> Self {
        Self {
            total_apps: 0,
            cancelled: false,
            truncated: false,
            degraded: Vec::new(),
            sign_in_report_available: false,
            completed_at: None,
            mailbox_scoping_resolved: true,
            unmatched_risky_principals: 0,
            directory_roles_unavailable: false,
        }
    }
}

/// What the Home dashboard's Security Posture card needs from the cached run:
/// counts, never items.
///
/// The cached run is up to 10 000 [`AuditItem`]s — several to tens of MB of
/// JSON. Home used to receive all of it over IPC on every audit reload (while
/// the Security tab held a second copy) only to reduce it to a dozen numbers;
/// the backend now reduces it with the same [`posture_counts`] core the
/// Security strip runs over its own copy, so the two surfaces share one count
/// source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedAuditSummary {
    /// The stamp the RUN wrote (RFC3339 UTC), never the read time — see
    /// [`AuditRunResult::completed_at`]. `Option` to mirror it.
    pub completed_at: Option<String>,
    pub posture: PostureCounts,
    /// Worst member risk level per non-empty finding, keyed by the finding key
    /// ([`POSTURE_FINDING_KEYS`] and [`UNCOUNTED_FINDING_KEYS`]) — what ranks
    /// the card's "Top findings" and colours their tone dots, as the Findings
    /// pane does, and how the card knows what it leaves out.
    pub worst: BTreeMap<String, RiskLevel>,
    /// The cached run's app-management policy availability, mirrored from
    /// [`AuditRunResult::credential_policy_available`] so the Home posture
    /// line survives a cache read instead of quietly disappearing on it.
    #[serde(default)]
    pub credential_policy_available: bool,
    /// Mirrors [`AuditRunResult::credential_policy_max_days`] — the tenant's
    /// default-policy secret cap in days, when one is enforced.
    #[serde(default)]
    pub credential_policy_max_days: Option<i64>,
    /// Mirrors [`AuditRunResult::unmatched_risky_principals`]: the counts above
    /// can't show these principals, so the card must not call the tenant
    /// healthy on them alone.
    #[serde(default)]
    pub unmatched_risky_principals: usize,
    /// Mirrors [`AuditRunResult::directory_roles_unavailable`], set by the
    /// backend after [`Self::from_items`]: the card must not call a tenant
    /// healthy when the run never looked for admin roles.
    #[serde(default)]
    pub directory_roles_unavailable: bool,
}

impl CachedAuditSummary {
    pub fn from_items(
        items: &[AuditItem],
        completed_at: Option<String>,
        credential_policy_available: bool,
        credential_policy_max_days: Option<i64>,
        unmatched_risky_principals: usize,
    ) -> Self {
        let worst = POSTURE_FINDING_KEYS
            .iter()
            .chain(&UNCOUNTED_FINDING_KEYS)
            .filter_map(|&key| finding_worst(items, key).map(|w| (key.to_string(), w)))
            .collect();
        Self {
            completed_at,
            posture: posture_counts(items),
            worst,
            credential_policy_available,
            credential_policy_max_days,
            unmatched_risky_principals,
            directory_roles_unavailable: false,
        }
    }

    /// `(count, worst)` for a finding key; `None` for a key the posture counts
    /// don't cover. An empty finding reads `(0, Low)`.
    pub fn finding_tally(&self, key: &str) -> Option<(usize, RiskLevel)> {
        let count = self.posture.finding(key)?;
        let worst = self.worst.get(key).copied().unwrap_or(RiskLevel::Low);
        Some((count, worst))
    }
}

impl AuditRunResult {
    /// This run's caveats, for the exporter. Derived rather than restated so a
    /// new coverage signal on the run reaches the export by editing one place.
    pub fn coverage(&self) -> AuditExportCoverage {
        AuditExportCoverage {
            total_apps: self.total_apps,
            cancelled: self.cancelled,
            truncated: self.truncated,
            degraded: self.degraded.clone(),
            sign_in_report_available: self.sign_in_report_available,
            completed_at: self.completed_at.clone(),
            mailbox_scoping_resolved: self.mailbox_scoping_resolved,
            unmatched_risky_principals: self.unmatched_risky_principals,
            directory_roles_unavailable: self.directory_roles_unavailable,
        }
    }
}

impl AuditExportCoverage {
    /// `true` when the run reached every principal with its whole analysis
    /// intact — the only shape that may be presented as a complete scan.
    /// [`Self::is_cached`] plus the one unavailable read that hides a finding,
    /// [`Self::directory_roles_unavailable`]: those are what separates "clean"
    /// from "unexamined".
    pub fn is_complete(&self) -> bool {
        self.is_cached() && !self.directory_roles_unavailable
    }

    /// Whether the backend kept this run: the same conjunction as the runner's
    /// cache guard (`run_is_cacheable`). An uncached run is the one an export
    /// has to send back with its items.
    pub fn is_cached(&self) -> bool {
        !self.cancelled && !self.truncated && self.degraded.is_empty()
    }

    /// `true` when a run with no findings may be shown as "nothing to fix": it
    /// is complete, and no principal Identity Protection flags went unmatched.
    pub fn is_all_clear(&self) -> bool {
        self.is_complete() && self.unmatched_risky_principals == 0
    }
}

/// A read that failed, and what the audit could no longer do. Tenant-wide for
/// every variant except [`AuditCoverageGap::PerPrincipalScoring`].
///
/// Serialized as a plain string so the field can gain variants without a
/// wire-format change; unknown variants deserialize as
/// [`AuditCoverageGap::Other`] rather than failing a cached run's read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditCoverageGap {
    /// The tenant-wide `appRoleAssignedTo` read on the Microsoft Graph SP.
    ///
    /// The most consequential of the three: its result drives BOTH the
    /// org-wide vs scoped mailbox reconciliation — without it `orgwide_granted`
    /// is empty, so a `Scoped` verdict is never defeated and an un-stripped
    /// org-wide grant scores at the reduced scoped weight — AND the SP-only
    /// scoring phase, which then finds only the enterprise apps, managed
    /// identities and orphaned service principals something else admits (an
    /// Office 365 role, delegated consent, a risk flag, an expiry tag) and
    /// scores those without their Graph roles — AND the granted-but-undeclared
    /// merge, so an app's Graph roles granted outside its manifest go unscored.
    GraphAppRoleAssignments,
    /// The tenant-wide `appRoleAssignedTo` read on the legacy Office 365
    /// Exchange Online SP, which finds org-wide EWS `full_access_as_app`
    /// grants. Such a grant reaches every mailbox and defeats any RBAC mailbox
    /// scope on the same principal, so without it a scoped verdict can be
    /// reported for a principal that in fact has full mailbox access.
    EwsFullAccessGrants,
    /// One or more individual principals could not be scored, and were dropped
    /// from the result.
    ///
    /// Unlike its siblings this is a per-app read: a transient scoring failure
    /// (or a task that panicked) was logged at `warn!` and the app silently
    /// omitted from `items`, while `total_apps` still counted it — the run
    /// reported cancelled=false, truncated=false, degraded=[], a *complete*
    /// scan missing exactly the apps that hit trouble, and cached itself as
    /// authoritative. Those apps are disproportionately the interesting ones: a
    /// scoring failure usually means a Graph or Exchange probe failed on that
    /// specific principal.
    PerPrincipalScoring,
    /// A resource's permission index could not be resolved, so the permissions
    /// declared against it were skipped.
    ///
    /// Quieter than [`AuditCoverageGap::PerPrincipalScoring`] and worse to
    /// miss: the affected apps are still in `items`, scored and shown — with
    /// an empty permission set, so they read as holding nothing rather than
    /// as unexamined. A failed resolve is memoized for the run, so one
    /// transient failure on the Microsoft Graph resource silently emptied the
    /// permissions of every app in the tenant while the run reported itself
    /// complete and cached itself as authoritative. Grants on such a resource
    /// are still scored, but never labelled "not in the manifest" (the
    /// declarations were what failed to resolve).
    PermissionResolution,
    /// The tenant-wide service-principal index read that supplies the candidate
    /// pool for the SP-only scoring phase.
    ///
    /// Its failure costs more than
    /// [`AuditCoverageGap::GraphAppRoleAssignments`]'s — no enterprise apps,
    /// managed identities or orphaned service principals are scored at all —
    /// and for a long time it had no gap of its own: the error was logged at
    /// `info!`, an empty vec was returned, and the run reported itself complete
    /// and cached itself as authoritative. An operator could not tell "no
    /// SP-only findings" from "never looked".
    ServicePrincipalIndex,
    /// The Identity Protection risky-service-principal report could not be
    /// read even though the tenant looked entitled to it, or its token could
    /// not be had because the sign-in service never answered (a genuine request
    /// failure — an un-consented or unlicensed tenant reports the feature as
    /// *unavailable* instead, which is not a gap).
    ///
    /// The report is the audit's compromised-principal signal: without it, a
    /// service principal Identity Protection flags `confirmedCompromised` is
    /// scored and shown as if no vendor flagged it.
    RiskyServicePrincipals,
    /// The tenant-wide `appRoleAssignedTo` read on the legacy Office 365
    /// SharePoint Online SP. That resource is not Microsoft Graph, so its
    /// `Sites.*` / `User.*` roles are in no other matrix: without this read a
    /// service principal holding only SharePoint Online roles is not scored at
    /// all, and an app holding them undeclared is scored below its reach.
    SharePointOnlineGrants,
    /// The tenant-wide `oauth2PermissionGrants` read. Without it no principal
    /// carries the admin-consent flag (Rule 3), SP-only rows lose their
    /// delegated scopes, a service principal holding only delegated consent is
    /// not scored at all, and Rule 13 falls back to declared scopes — the run
    /// under-reports delegated risk while looking complete. It used to log at
    /// `info!` and return empty, so the run was cached as authoritative.
    DelegatedConsentGrants,
    /// The service-principal sign-in activity report could not be read
    /// because of a transient failure — the report throttled, failing (5xx)
    /// or unreachable after the retry budget, or the token endpoint
    /// unreachable, busy or answered by a proxy instead of Entra ID — on a
    /// tenant that can otherwise read it.
    ///
    /// Not the *unavailable* case — no consent, no P1/P2 license or no
    /// reporting role — which only switches unused-app detection off, like
    /// [`AuditCoverageGap::RiskyServicePrincipals`]'s split: most tenants are
    /// not entitled, and a permanent banner would train operators to ignore
    /// it. A transient failure means the detection silently stopped working
    /// for this run, so an unused app reads as not flagged.
    SignInActivity,
    /// The tenant's Conditional Access policies could not be read just now
    /// (throttled, failing or unreachable) on a tenant and operator that CAN
    /// read them, so the "no built-in scoping" checklist shows every network
    /// lock as unknown. A tenant without the license, or an operator without
    /// a role that reads policies, is "unavailable" instead — never this gap.
    ConditionalAccess,
    /// The directory role assignments could not be read just now (throttled,
    /// failing or unreachable), so Rule 27 couldn't see which apps hold a
    /// tenant-wide admin role (one holding nothing else is not listed at all),
    /// nor Rules 26 and 29 which are limited to an admin unit. A refusal (403) is
    /// "unavailable" instead, never this gap: see
    /// [`AuditRunResult::directory_roles_unavailable`].
    DirectoryRoles,
    /// The tenant-wide read of the credentials added directly to service
    /// principals failed, stopped at its row cap, or returned a principal
    /// without its credential collections. Rule 28 then judged only
    /// the rows it got: a second way to sign in may be hidden, and a service
    /// principal holding nothing else is not listed. Any failure is this gap,
    /// a refusal included: the sign-in scope always covers the read.
    ServicePrincipalCredentials,
    /// A gap recorded by a newer build than the one reading it back.
    #[serde(other)]
    Other,
}

impl AuditCoverageGap {
    /// One sentence naming what this run could not determine — written for an
    /// operator deciding whether to trust the result, not for a log.
    pub fn description(self) -> &'static str {
        match self {
            AuditCoverageGap::GraphAppRoleAssignments => {
                "Tenant-wide Microsoft Graph app-role assignments could not be read. \
                 Enterprise applications, managed identities and orphaned service principals \
                 were not scored, or were scored without their Microsoft Graph permissions. \
                 Microsoft Graph permissions granted to an application but missing from its \
                 manifest were not found, and mailbox permissions could not be checked for an \
                 un-stripped org-wide grant."
            }
            AuditCoverageGap::ServicePrincipalIndex => {
                "The tenant's service-principal list could not be read in full (the read \
                 failed, the tenant has more service principals than the list holds, or one \
                 added just now was not in it yet), so some or all enterprise applications, \
                 managed identities and orphaned service principals were not scored. App \
                 registrations were still covered."
            }
            AuditCoverageGap::EwsFullAccessGrants => {
                "Office 365 Exchange Online permission grants could not be read, so an \
                 application shown as scoped to specific mailboxes may still reach every mailbox, \
                 and service principals holding only Exchange Online roles were not scored."
            }
            AuditCoverageGap::SharePointOnlineGrants => {
                "Office 365 SharePoint Online permission grants could not be read, so service \
                 principals holding only SharePoint Online roles were not scored, and \
                 applications may hold SharePoint access this run does not show."
            }
            AuditCoverageGap::DelegatedConsentGrants => {
                "The tenant's delegated permission grants could not be read, so admin-consented \
                 delegated permissions were not flagged, and service principals holding only \
                 those were not scored."
            }
            AuditCoverageGap::PerPrincipalScoring => {
                "Some applications could not be scored and are missing from these results, \
                 so a risk this run does not show may simply not have been looked at."
            }
            AuditCoverageGap::PermissionResolution => {
                "The permissions an application programming interface defines could not be \
                 read, so applications holding those permissions were scored as though they \
                 held none — they may look clean here while holding high-risk access — and \
                 whether their granted permissions are missing from the manifest could not be \
                 checked."
            }
            AuditCoverageGap::RiskyServicePrincipals => {
                "The Identity Protection risky-service-principal report could not be read, so \
                 this run did not check for compromised or risky service principals — one may \
                 be flagged in Identity Protection while reading clean here."
            }
            AuditCoverageGap::SignInActivity => {
                "The sign-in activity report could not be read just now (Microsoft Graph was \
                 throttling, failing or unreachable), so this run did not check for unused \
                 applications — re-run to include them."
            }
            AuditCoverageGap::ConditionalAccess => {
                "The tenant's Conditional Access policies could not be read just now (Microsoft \
                 Graph was throttling, failing or unreachable), so this run could not check \
                 whether apps holding unnarrowable permissions are locked to named networks — \
                 re-run to include it."
            }
            AuditCoverageGap::DirectoryRoles => {
                "The tenant's directory role assignments could not be read just now (Microsoft \
                 Graph was throttling, failing or unreachable), so this run could not see which \
                 applications hold an admin role. One that is a Global Administrator may look \
                 clean here or be missing. Re-run to include them."
            }
            AuditCoverageGap::ServicePrincipalCredentials => {
                "Not every service principal could be checked for credentials added directly to \
                 it (the read failed or left some out, or the tenant has more service principals \
                 than one run reads), so a hidden secret or certificate may be missing here."
            }
            AuditCoverageGap::Other => {
                "Part of this run's tenant-wide analysis could not be completed."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_carries_counts_worst_and_the_runs_own_stamp() {
        use azapptoolkit_core::audit::{AuditPrincipalKind, CredentialStatus};
        let item = |level, status, unused| AuditItem {
            application_name: "App".into(),
            app_id: "app-1".into(),
            object_id: "obj-1".into(),
            created_date: None,
            publisher: None,
            sign_in_audience: None,
            risk_score: 0,
            risk_level: level,
            issues: vec![],
            recommendations: vec![],
            remediations: vec![],
            credential_status: status,
            permission_count: 0,
            service_principal_enabled: None,
            days_since_created: None,
            certificates: vec![],
            secrets: vec![],
            last_sign_in: None,
            unused,
            sign_in_report_available: false,
            principal_kind: AuditPrincipalKind::Application,
            app_owner_organization_id: None,
            sp_risk_state: None,
            sp_risk_level: None,
            unscopable_grants: Vec::new(),
            expired_grants: Vec::new(),
        };
        let items = [
            item(RiskLevel::High, CredentialStatus::Expired, false),
            item(RiskLevel::Low, CredentialStatus::Expired, false),
            item(RiskLevel::Medium, CredentialStatus::Active, false),
        ];
        let s = CachedAuditSummary::from_items(
            &items,
            Some("2026-01-01T00:00:00Z".into()),
            true,
            Some(90),
            2,
        );
        assert_eq!(s.completed_at.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(s.posture, posture_counts(&items));
        assert_eq!(s.finding_tally("expired"), Some((2, RiskLevel::High)));
        // An empty finding is a zero tally, not a missing one.
        assert_eq!(s.finding_tally("unused"), Some((0, RiskLevel::Low)));
        assert!(!s.worst.contains_key("unused"));
        assert_eq!(s.finding_tally("redundant_perms"), None);
        // Survives the IPC round trip.
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(
            serde_json::from_str::<CachedAuditSummary>(&json).unwrap(),
            s
        );
    }

    #[test]
    fn coverage_gaps_round_trip_and_unknown_variants_degrade_to_other() {
        // The enum is serialized as a plain camelCase string so a new variant
        // is not a wire-format change: an older build reading a newer build's
        // cached run must land on `Other` (which still reads as "part of this
        // run could not be completed") rather than failing the whole read and
        // losing the result.
        for gap in [
            AuditCoverageGap::GraphAppRoleAssignments,
            AuditCoverageGap::ServicePrincipalIndex,
            AuditCoverageGap::EwsFullAccessGrants,
            AuditCoverageGap::PerPrincipalScoring,
            AuditCoverageGap::PermissionResolution,
            AuditCoverageGap::RiskyServicePrincipals,
            AuditCoverageGap::SharePointOnlineGrants,
            AuditCoverageGap::DelegatedConsentGrants,
            AuditCoverageGap::SignInActivity,
            AuditCoverageGap::ConditionalAccess,
            AuditCoverageGap::DirectoryRoles,
            AuditCoverageGap::ServicePrincipalCredentials,
            AuditCoverageGap::Other,
        ] {
            let json = serde_json::to_string(&gap).expect("serialize");
            assert_eq!(
                serde_json::from_str::<AuditCoverageGap>(&json).expect("round trip"),
                gap
            );
            assert!(
                !gap.description().trim().is_empty(),
                "{gap:?} needs an operator-facing description"
            );
            // A multi-line literal missing its `\` continuation keeps the
            // newline's indentation — a run of spaces the UI (`pre-wrap`) and
            // the CSV export both show verbatim.
            assert!(
                !gap.description().contains("  ") && !gap.description().contains('\n'),
                "{gap:?}'s description carries a whitespace run: {:?}",
                gap.description()
            );
        }
        assert_eq!(
            serde_json::to_string(&AuditCoverageGap::PerPrincipalScoring).unwrap(),
            "\"perPrincipalScoring\""
        );
        assert_eq!(
            serde_json::from_str::<AuditCoverageGap>("\"somethingFromANewerBuild\"").unwrap(),
            AuditCoverageGap::Other
        );
    }

    fn run() -> AuditRunResult {
        AuditRunResult {
            tenant_id: "t1".into(),
            total_apps: 12,
            items: Vec::new(),
            cancelled: false,
            sign_in_report_available: true,
            sign_in_consent_required: false,
            credential_policy_available: false,
            credential_policy_max_days: None,
            truncated: false,
            degraded: Vec::new(),
            completed_at: Some("2026-09-02T10:00:00+00:00".into()),
            mailbox_scoping_resolved: true,
            unmatched_risky_principals: 0,
            directory_roles_unavailable: false,
        }
    }

    /// The export's honesty rests on `coverage()` carrying every caveat off the
    /// run. A field added to [`AuditRunResult`] and forgotten here reaches the
    /// exported file as silence.
    #[test]
    fn coverage_carries_every_caveat_off_the_run() {
        let mut r = run();
        r.cancelled = true;
        r.truncated = true;
        r.degraded = vec![AuditCoverageGap::PerPrincipalScoring];
        r.mailbox_scoping_resolved = false;
        r.unmatched_risky_principals = 3;
        r.directory_roles_unavailable = true;

        let c = r.coverage();
        assert!(!c.mailbox_scoping_resolved);
        assert_eq!(c.unmatched_risky_principals, 3);
        assert!(c.directory_roles_unavailable);
        assert_eq!(c.total_apps, 12);
        assert!(c.cancelled);
        assert!(c.truncated);
        assert_eq!(c.degraded, vec![AuditCoverageGap::PerPrincipalScoring]);
        assert!(c.sign_in_report_available);
        assert_eq!(c.completed_at.as_deref(), Some("2026-09-02T10:00:00+00:00"));
    }

    /// Each of these flags alone is enough to disqualify a run from reading
    /// as complete — the failure mode is one of them being dropped from the
    /// conjunction, which a single-case test would miss.
    #[test]
    fn only_a_complete_undegraded_run_reads_as_complete() {
        assert!(run().coverage().is_complete());
        for mutate in [
            (|c: &mut AuditExportCoverage| c.cancelled = true) as fn(&mut AuditExportCoverage),
            |c: &mut AuditExportCoverage| c.truncated = true,
            |c: &mut AuditExportCoverage| c.degraded = vec![AuditCoverageGap::EwsFullAccessGrants],
            // Unavailable, not degraded, but a Global Administrator is hidden.
            |c: &mut AuditExportCoverage| c.directory_roles_unavailable = true,
        ] {
            let mut c = run().coverage();
            mutate(&mut c);
            assert!(!c.is_complete(), "{c:?} must not read as a complete scan");
        }
        // A refused role read leaves the run in the cache: re-running with the
        // same account changes nothing.
        let mut c = run().coverage();
        c.directory_roles_unavailable = true;
        assert!(c.is_cached());
        // Unresolved mailbox scoping is a caveat, not a gap: the degrade
        // over-reports, so the run stays complete (and cacheable).
        let mut c = run().coverage();
        c.mailbox_scoping_resolved = false;
        assert!(c.is_complete());
        // `Default` is a clean run's coverage.
        assert!(AuditExportCoverage::default().mailbox_scoping_resolved);
        assert!(AuditExportCoverage::default().is_all_clear());
    }

    /// A flagged principal with no row is not a gap (the run stays complete and
    /// cacheable), but a run holding one is never an all-clear. Nor is an
    /// incomplete run, whatever the count says.
    #[test]
    fn an_unmatched_risky_principal_keeps_a_run_complete_but_not_all_clear() {
        let mut c = run().coverage();
        assert!(c.is_all_clear());
        c.unmatched_risky_principals = 1;
        assert!(c.is_complete());
        assert!(!c.is_all_clear());

        let mut partial = run().coverage();
        partial.truncated = true;
        assert!(!partial.is_all_clear());
    }

    #[test]
    fn the_unmatched_risky_sentence_agrees_with_its_count() {
        assert_eq!(risky_principals_unmatched(0), None);
        assert_eq!(
            risky_principals_unmatched(1).as_deref(),
            Some(
                "Identity Protection flags 1 principal this audit couldn't match. Check it in \
                 the Entra admin center."
            )
        );
        assert_eq!(
            risky_principals_unmatched(12).as_deref(),
            Some(
                "Identity Protection flags 12 principals this audit couldn't match. Check them \
                 in the Entra admin center."
            )
        );
    }

    /// Additive like `completed_at`: whatever was written before the count
    /// existed still loads, and reads as nothing unmatched.
    #[test]
    fn records_from_before_the_unmatched_count_still_load() {
        fn without_the_count<T: Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
            let mut json = serde_json::to_value(value).unwrap();
            json.as_object_mut()
                .unwrap()
                .remove("unmatched_risky_principals")
                .expect("the count is on the wire");
            serde_json::from_value(json).expect("a record without the count")
        }
        let mut r = run();
        r.unmatched_risky_principals = 4;
        assert_eq!(without_the_count(&r).unmatched_risky_principals, 0);
        assert_eq!(
            without_the_count(&r.coverage()).unmatched_risky_principals,
            0
        );
        let summary = CachedAuditSummary::from_items(&[], None, false, None, 4);
        assert_eq!(without_the_count(&summary).unmatched_risky_principals, 0);
    }

    /// `completed_at` is additive: a run cached (or exported) by a build from
    /// before the field existed must still deserialize, reporting an unknown
    /// run time rather than failing the read.
    #[test]
    fn a_run_without_a_timestamp_still_deserializes() {
        let json = r#"{"tenant_id":"t1","total_apps":0,"items":[],"cancelled":false}"#;
        let back: AuditRunResult = serde_json::from_str(json).expect("pre-field run");
        assert_eq!(back.completed_at, None);
        // A run cached before the flags existed reads as it was shown then.
        assert!(back.mailbox_scoping_resolved);
        assert!(!back.directory_roles_unavailable);
    }
}
