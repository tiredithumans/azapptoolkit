//! The audit's serde types — most cross the Tauri IPC boundary as-is
//! (see the boundary note on [`AuditItem`]) — plus the stable [`issue`]
//! markers the UI facets key off.

use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{KeyCredential, PasswordCredential};

use super::*;

/// Declaration order IS severity order (`Low < Medium < High < Critical`), so
/// the derived `Ord` ranks a finding by its worst member — the Findings pane's
/// group ranking and the Home card's summary both take a `max` over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: u32) -> Self {
        if score >= RISK_CRITICAL {
            RiskLevel::Critical
        } else if score >= RISK_HIGH {
            RiskLevel::High
        } else if score >= RISK_MEDIUM {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialStatus {
    Active,
    ExpiringSoon,
    Expired,
    Unknown,
}

impl CredentialStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialStatus::Active => "Active",
            CredentialStatus::ExpiringSoon => "Expiring Soon",
            CredentialStatus::Expired => "Expired",
            CredentialStatus::Unknown => "Unknown",
        }
    }

    /// The whole-day expiry bucketing shared by the audit and the SSO
    /// certificate board: no end date is `Unknown`, a negative day count is
    /// `Expired`, up to [`EXPIRY_WARNING_DAYS`] is `ExpiringSoon`.
    ///
    /// `days` must be the truncating `end.duration_since(now).as_hours() / 24`, so this agrees
    /// with [`is_expired`](super::is_expired): `Expired` exactly when that
    /// returns true, and a credential that lapsed under a day ago is still
    /// `ExpiringSoon`.
    pub fn from_days_to_expiry(days: Option<i64>) -> Self {
        match days {
            None => CredentialStatus::Unknown,
            Some(d) if d < 0 => CredentialStatus::Expired,
            Some(d) if d <= EXPIRY_WARNING_DAYS => CredentialStatus::ExpiringSoon,
            Some(_) => CredentialStatus::Active,
        }
    }
}

/// Credential-expiry lens for the App Registrations **list** rows, computed
/// backend-side so the credential arrays themselves never cross IPC. Distinct
/// from [`CredentialStatus`] (the audit lens): the list adds an explicit
/// `None` bucket for credential-less apps, and any credential valid beyond
/// [`EXPIRY_WARNING_DAYS`] reads as `Active` even alongside an expired sibling
/// — an inventory lens, not a risk lens. Serialized lowercase to match the
/// list's filter-chip facet values exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListCredentialStatus {
    Active,
    Expiring,
    Expired,
    None,
}

impl ListCredentialStatus {
    /// The filter-chip facet value this status answers to.
    pub fn as_facet(&self) -> &'static str {
        match self {
            ListCredentialStatus::Active => "active",
            ListCredentialStatus::Expiring => "expiring",
            ListCredentialStatus::Expired => "expired",
            ListCredentialStatus::None => "none",
        }
    }

    /// Classifies a principal's secret + certificate expiries at `now`
    /// (injectable so the time-based classification is unit-testable).
    /// A credential without an end date never expires, so it counts as
    /// `Active` — it used to be skipped, and an app holding only
    /// never-expiring secrets then read `None` ("no credentials"), hiding
    /// exactly the credential an operator most needs to find.
    pub fn classify(
        passwords: &[PasswordCredential],
        certs: &[KeyCredential],
        now: Timestamp,
    ) -> Self {
        let mut has_any = false;
        let mut any_active = false;
        let mut any_expiring = false;

        for end in passwords
            .iter()
            .map(|c| c.end_date_time)
            .chain(certs.iter().map(|c| c.end_date_time))
        {
            has_any = true;
            let Some(end) = end else {
                // Valid indefinitely.
                any_active = true;
                continue;
            };
            let days = end.duration_since(now).as_hours() / 24;
            if days > EXPIRY_WARNING_DAYS {
                any_active = true;
            } else if (0..=EXPIRY_WARNING_DAYS).contains(&days) {
                any_expiring = true;
            }
        }

        if !has_any {
            ListCredentialStatus::None
        } else if any_active {
            ListCredentialStatus::Active
        } else if any_expiring {
            ListCredentialStatus::Expiring
        } else {
            ListCredentialStatus::Expired
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialKind {
    Secret,
    Certificate,
}

impl CredentialKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialKind::Secret => "Secret",
            CredentialKind::Certificate => "Certificate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub name: String,
    pub kind: CredentialKind,
    pub start_date_time: Option<Timestamp>,
    pub end_date_time: Option<Timestamp>,
    pub days_to_expiry: Option<i64>,
    pub status: CredentialStatus,
}

/// How a mail permission's access is confined to specific mailboxes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeMechanism {
    /// Exchange RBAC for Applications (a management scope + scoped role
    /// assignment) — the recommended, current model. The default.
    #[default]
    Rbac,
    /// A legacy Application Access Policy (`New-ApplicationAccessPolicy`). Still
    /// effective, but legacy (deprecation to be announced) — surfaced so it can be migrated to RBAC.
    LegacyApplicationAccessPolicy,
}

/// Effective Exchange-mailbox scoping verdict for a single Graph mail/calendar/
/// contacts application permission. Only that permission family is scopable via
/// Exchange RBAC for Applications; everything else is org-wide by nature.
///
/// The verdict is *effective*, not declared: it must account for the union of
/// the org-wide Entra app-role grant and any Exchange RBAC role assignment.
/// `Test-ServicePrincipalAuthorization` reports only the Exchange RBAC layer;
/// the Entra-grant half is reconciled separately (`held_orgwide_mail_grants` +
/// `reconcile_orgwide_grant` in `commands::exchange`), so a scoped RBAC
/// verdict coexisting with an un-stripped org-wide grant resolves to
/// `OrgWide`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MailPermissionScope {
    /// Not an Exchange-scopable mail permission — scoping does not apply.
    NotScopable,
    /// Scopable, but effective access reaches every mailbox in the tenant (no
    /// confining Exchange RBAC scope, or an org-wide grant wins the union).
    OrgWide,
    /// Confined to specific mailboxes — either via an Exchange management scope
    /// (RBAC for Applications) or a legacy Application Access Policy (the
    /// `mechanism` field distinguishes the two).
    Scoped {
        /// The Exchange management scope name (by default `app_scope_<app-id>`
        /// — see `TenantDefaults::scope_name_for`), or the legacy policy's
        /// scope group.
        scope_name: Option<String>,
        /// The scope's OPATH recipient filter, when resolved (display only).
        recipient_filter: Option<String>,
        /// Number of `MemberOfGroup` clauses in the filter, when resolved.
        group_count: Option<u32>,
        /// Which scoping model confines the access — RBAC for Applications (the
        /// recommended model) or a legacy Application Access Policy.
        #[serde(default)]
        mechanism: ScopeMechanism,
    },
    /// Could not be determined — Exchange unavailable / caller is not an
    /// Exchange admin / `Exchange.Manage` not consented / the call failed.
    /// Scored as `OrgWide` (never *under*-report risk) but labeled "unknown".
    Unknown,
}

/// One application permission **together with the resource that exposes it**.
///
/// The resource is load-bearing, not decoration: mailbox permissions live on
/// *two* resources, and Microsoft Graph and the legacy Office 365 Exchange
/// Online resource both expose an identically named `Mail.Read` /
/// `Mail.ReadWrite` / `Mail.Send` / `Contacts.*`. Only Graph's are confinable by
/// RBAC for Applications, so a permission carried as a bare value cannot be
/// classified correctly — keying a scope verdict on the value alone lets a
/// scoped Graph permission lend its verdict to an unscopable legacy namesake.
///
/// See [`crate::scoping`] for the resource-aware predicates this pairs with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePermission {
    /// The resource's *application* id (the stable well-known GUID), or `None`
    /// when the caller could not resolve it. `None` is scored conservatively —
    /// never treated as scoped — so an unresolvable resource can only
    /// *over*-report risk, never under-report it.
    pub resource_app_id: Option<String>,
    /// The permission value, e.g. `Mail.Read` or `full_access_as_app`.
    pub value: String,
}

impl ResourcePermission {
    /// A Microsoft Graph application permission — the common case.
    pub fn graph(value: impl Into<String>) -> Self {
        Self {
            resource_app_id: Some(crate::scoping::MICROSOFT_GRAPH_APP_ID.to_string()),
            value: value.into(),
        }
    }

    /// A permission on the legacy **Office 365 Exchange Online** resource — the
    /// EWS `full_access_as_app` scope and the retired Outlook REST `Mail.*`
    /// family.
    pub fn exchange_online(value: impl Into<String>) -> Self {
        Self {
            resource_app_id: Some(crate::scoping::OFFICE365_EXCHANGE_ONLINE_APP_ID.to_string()),
            value: value.into(),
        }
    }

    /// A permission on `resource_app_id`.
    pub fn on(resource_app_id: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            resource_app_id: Some(resource_app_id.into()),
            value: value.into(),
        }
    }
}

/// One directory role a principal holds (Rules 26, 27 and 29): its template id, and
/// the admin unit it is limited to — `(id, name)`, or `None` for tenant scope.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HeldDirectoryRole {
    pub role_template_id: String,
    pub admin_unit: Option<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppPermissions {
    /// Role-type entries on the app's `requiredResourceAccess` (or, for an
    /// SP-only row, the roles it has been *granted*), each paired with the
    /// resource that exposes it. Resolved live from the resource's service principal.
    pub app_role_grants: Vec<ResourcePermission>,
    /// Values of Scope-type entries.
    pub scope_values: Vec<String>,
    /// True if at least one `oauth2PermissionGrants` row has
    /// `consentType=AllPrincipals` (admin-consented delegated permission).
    pub has_admin_consent: bool,
    /// Delegated scope values this app's service principal holds under an
    /// AllPrincipals (tenant-wide admin-consent) grant — the per-scope consent
    /// state Rule 13 needs on an app row, whose `scope_values` are merely
    /// DECLARED. `None` = unknown (the tenant-wide grants read failed or was not
    /// resolved): Rule 13 falls back to the declared scopes, over-reporting
    /// rather than hiding. `Some(vec![])` = read, nothing admin-consented.
    /// Ignored by `score_service_principal`, whose `scope_values` already ARE
    /// that set.
    #[serde(default)]
    pub admin_consented_scopes: Option<Vec<String>>,
    /// Effective Exchange-mailbox scoping per scopable mail permission `value`.
    /// Empty (the default) means scoping was not resolved — every mail
    /// permission is then scored at its full org-wide weight, i.e. exactly the
    /// behavior before scope-awareness was added (e.g. the signed-in user lacks
    /// the Exchange-admin rights the per-app RBAC probe needs).
    ///
    /// Keyed by value alone, which is unambiguous **only because** every read
    /// goes through `AppPermissions::is_scoped`, which gates on the grant's own
    /// resource first: the two mailbox resources share no *scopable* value names
    /// (`full_access_as_app` exists only on Office 365 Exchange Online, the mail
    /// family maps only on Graph). Read this map directly and that guarantee is
    /// gone.
    #[serde(default)]
    pub mail_scopes: HashMap<String, MailPermissionScope>,
    /// App roles GRANTED to an application's service principal (live
    /// `appRoleAssignments`) that its `requiredResourceAccess` does not
    /// declare, each with its resource. The caller merges them into
    /// [`Self::app_role_grants`] too, so the risk rules score real reach rather
    /// than the manifest's claim; this list only drives the advisory naming
    /// them (an undeclared grant is invisible on the portal's API-permissions
    /// blade — a classic persistence trick). Empty on SP-only rows, whose
    /// grants ARE their only permission source.
    #[serde(default)]
    pub undeclared_grants: Vec<ResourcePermission>,
    /// The principal's direct, active Microsoft Entra directory roles, from
    /// the run's one tenant-wide read (Rules 26, 27 and 29). `None` = unreadable: no
    /// admin-unit limit is ever inferred from it, and it is never "no roles".
    #[serde(default)]
    pub directory_roles: Option<Vec<HeldDirectoryRole>>,
}

impl AppPermissions {
    /// The same permissions with duplicate grants collapsed, keyed on
    /// **`(resource, value)`** — the pair that actually authorizes something.
    ///
    /// The risk rules multiply their point constants by the *length* of the
    /// matching grant vector, so a permission listed twice scored twice. An
    /// app's `requiredResourceAccess` can legitimately carry the same
    /// `resourceAppId` in more than one block, and nothing between Graph and the
    /// scorer collapsed them, so a manifest quirk could push an app across the
    /// 25 / 15 / 8 risk-level thresholds operators rank by — two tenants with
    /// identical effective access could score differently.
    ///
    /// Keyed on the pair and not the value: `Mail.Read` on Microsoft Graph and
    /// `Mail.Read` on Office 365 Exchange Online are different permissions with
    /// different reach, and only Graph's is confinable. Collapsing those two
    /// would under-count real access, which is the mirror-image mistake.
    ///
    /// Applied by [`score_application`] and [`score_service_principal`] rather
    /// than by their callers, so no future caller can forget it.
    ///
    /// [`score_application`]: crate::audit::score_application
    /// [`score_service_principal`]: crate::audit::score_service_principal
    #[must_use]
    pub fn deduped(&self) -> Self {
        // Borrowed keys, as in `redundant_app_permissions`: only the kept
        // grants and scopes are cloned, never the set keys.
        let mut seen: HashSet<(Option<&str>, &str)> =
            HashSet::with_capacity(self.app_role_grants.len());
        let app_role_grants = self
            .app_role_grants
            .iter()
            .filter(|g| seen.insert((g.resource_app_id.as_deref(), g.value.as_str())))
            .cloned()
            .collect();
        // Delegated scopes carry no resource here, so the value alone is the key.
        let mut seen_scopes: HashSet<&str> = HashSet::with_capacity(self.scope_values.len());
        let scope_values = self
            .scope_values
            .iter()
            .filter(|v| seen_scopes.insert(v.as_str()))
            .cloned()
            .collect();
        Self {
            app_role_grants,
            scope_values,
            has_admin_consent: self.has_admin_consent,
            admin_consented_scopes: self.admin_consented_scopes.clone(),
            mail_scopes: self.mail_scopes.clone(),
            undeclared_grants: self.undeclared_grants.clone(),
            directory_roles: self.directory_roles.clone(),
        }
    }

    /// The same permissions with [`Self::undeclared_grants`] taken back out of
    /// `app_role_grants` — what the MANIFEST declares. The rules whose Fix or
    /// advice acts on the manifest (Rules 11/12 and their Scope Fixes, Rule 18's
    /// Remove-redundant, the downgrade pointers) read this view: every one of
    /// those handlers re-plans from `requiredResourceAccess`, so a finding built
    /// on an undeclared grant offered a Fix that could only no-op ("Removed 0")
    /// or refuse (`no_scopable_permission`) — or, scoping the declared half,
    /// report success while the undeclared org-wide grant kept its reach. The
    /// undeclared grants still score (Rules 1/2 read the full set) and Rule 23
    /// names them with revoke-or-declare advice. Keys compare the resource
    /// case-insensitively, as `merge_granted_roles` does.
    #[must_use]
    pub(super) fn declared_view(&self) -> Self {
        if self.undeclared_grants.is_empty() {
            return self.clone();
        }
        let key = |g: &ResourcePermission| {
            (
                g.resource_app_id.as_deref().map(str::to_ascii_lowercase),
                g.value.clone(),
            )
        };
        let undeclared: HashSet<(Option<String>, String)> =
            self.undeclared_grants.iter().map(key).collect();
        Self {
            app_role_grants: self
                .app_role_grants
                .iter()
                .filter(|g| !undeclared.contains(&key(g)))
                .cloned()
                .collect(),
            ..self.clone()
        }
    }

    /// True when **every** grant carrying `value` is confirmed scoped.
    ///
    /// For the rules that reason about a permission by name (redundancy) but
    /// whose answer must hold across both mailbox resources: a `Mail.ReadWrite`
    /// scoped on Microsoft Graph while an unscopable legacy namesake survives is
    /// *not* confined, so a narrower permission it would otherwise subsume is
    /// still genuinely redundant. `false` for a value the app doesn't hold.
    pub(super) fn value_fully_scoped(&self, value: &str) -> bool {
        let mut held = false;
        for grant in self.app_role_grants.iter().filter(|g| g.value == value) {
            held = true;
            if !self.is_scoped(grant) {
                return false;
            }
        }
        held
    }

    /// True when `grant` is a mail permission that has been *confirmed* scoped
    /// to specific mailboxes — via Exchange RBAC for Applications or a legacy
    /// Application Access Policy — so it earns the reduced weight.
    /// `OrgWide`/`Unknown`/absent all return false (full weight).
    ///
    /// **Gated on the grant's own resource first.** Office 365 Exchange Online
    /// exposes its own `Mail.*` appRoles (retired Outlook REST) that RBAC for
    /// Applications cannot confine; without this gate a scoped Graph `Mail.Read`
    /// would lend its verdict to the unscopable legacy namesake, dropping a
    /// genuinely org-wide grant out of the mailbox findings and scoring it at the
    /// reduced scoped weight.
    pub(super) fn is_scoped(&self, grant: &ResourcePermission) -> bool {
        self.scope_mechanism(grant).is_some()
    }

    /// **Which** mechanism confines `grant`, or `None` when it isn't confirmed
    /// scoped at all — the single read of `mail_scopes`, so the resource gate
    /// above can't be bypassed by a caller that only wants the mechanism.
    ///
    /// Rule 11 splits its scoped bucket on this: RBAC for Applications is the
    /// healthy end state, while a legacy Application Access Policy genuinely
    /// confines the access *today* (so it keeps the reduced scoped weight) but
    /// is a legacy mechanism the audit surfaces for migration.
    pub(super) fn scope_mechanism(&self, grant: &ResourcePermission) -> Option<ScopeMechanism> {
        if !crate::scoping::is_scopable_exchange_resource_permission(
            grant.resource_app_id.as_deref(),
            &grant.value,
        ) {
            return None;
        }
        match self.mail_scopes.get(&grant.value) {
            Some(MailPermissionScope::Scoped { mechanism, .. }) => Some(*mechanism),
            _ => None,
        }
    }
}

/// A machine-actionable remediation a finding suggests — the structured
/// counterpart to the free-text `recommendations`. Drives the audit view's
/// one-click "Fix" buttons. Only findings whose fix maps to a safe, existing
/// mutation get one; everything else stays advisory text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationKind {
    /// Remove every *expired* secret/certificate on the app registration.
    /// Safe: an expired credential can't authenticate, so removing it can't
    /// break a working sign-in. The backend re-resolves the live expired set
    /// before acting — the snapshot here is advisory.
    RemoveExpiredCredentials,
    /// Confine org-wide mailbox permissions (Rule 11) to specific groups via
    /// Exchange RBAC for Applications. The "Fix" opens a guided group picker;
    /// the backend delegates to the same grant-before-strip scoping core, so the
    /// app is never left with no mailbox access. Needs admin-supplied groups.
    ScopeMailboxAccess,
    /// Convert org-wide `Sites.*` permissions (Rule 12) to the `Sites.Selected`
    /// model on admin-supplied site URLs. The backend delegates to the shared
    /// convert-to-selected core (grant per-site access before stripping the
    /// broad grant). Needs admin-supplied site URLs (Graph has no reverse
    /// appId→sites lookup).
    ScopeSharePointAccess,
    /// Remove *redundant* application permissions (Rule 18) — narrower
    /// permissions whose access a broader held permission already fully covers
    /// (e.g. `Mail.Read` alongside `Mail.ReadWrite`). Safe: Graph authorizes
    /// app-only calls by the union of granted roles, so the broader role keeps
    /// authorizing every call the narrower one did. The backend re-resolves the
    /// live manifest + grants and removes a narrower permission's grant only
    /// while a covering broader grant is still present.
    RemoveRedundantPermissions,
    /// Add an owner to an app with the Rule-14 ownership gap (no owners, or a
    /// single owner). Safe: purely additive — granting ownership can't break a
    /// working sign-in or revoke access. The "Fix" opens a guided user picker;
    /// the existing add-owner mutation does the write.
    AddOwner,
    /// Migrate mailbox access confined by a **legacy Application Access
    /// Policy** to Exchange RBAC for Applications. Safe because the migration
    /// itself is guarded and fail-closed: it re-reads the live policies, folds
    /// every `RestrictAccess` policy on the app into ONE management scope over
    /// the union of their groups, grants the scoped Exchange roles *before*
    /// stripping the org-wide Entra consent, and deletes a policy only once
    /// every grant it was confining has actually been re-scoped — so an
    /// interrupted or partial run never widens the app's reach.
    ///
    /// The only remediation with **no dedicated `commands/remediation.rs`
    /// handler** besides [`Self::AddOwner`]: the modal drives the existing
    /// `migrate_application_access_policies` command (scoped to this one app),
    /// which already re-resolves every input live. A wrapper would add a second
    /// entry point to the same guarded flow and nothing else.
    MigrateApplicationAccessPolicy,
    /// Disable sign-in by setting `accountEnabled: false` on the service
    /// principal, for an *unused* app (no sign-in past [`UNUSED_APP_DAYS`]) or a
    /// principal Identity Protection flags as risky, managed identities excepted.
    /// Safe because it is reversible — re-enable any time from the enterprise
    /// app's Overview. Attached by two runner post-passes, not
    /// `score_application`: both reports are fetched separately.
    DisableSignIn,
    /// Revoke the grants whose expiry date has passed (Rule 25) and, on an app
    /// registration, remove them from its API permissions. Safe because the
    /// operator set the date to end the access; the handler re-reads the tags
    /// and the held assignments live and revokes only what is still held and
    /// still past its date. `targets` carries the permission names for the
    /// confirm.
    RevokeExpiredGrants,
    /// Limit a tenant-wide directory write to an admin unit (Rule 26): assign
    /// the matching admin role at the unit's scope, ensure tenant-wide read,
    /// then remove the tenant-wide permission. Opens a dialog that picks or
    /// creates the unit; `targets` carries the permission values.
    ScopeDirectoryWrite,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemediationAction {
    pub kind: RemediationKind,
    /// Button label, e.g. "Remove 2 expired credentials".
    pub label: String,
    /// In-row preview of what will be affected (e.g. the credential names),
    /// shown beside the button because the confirm dialog body is static.
    pub detail: String,
    /// The specific permission `value`s the fix targets — passed to the scoping
    /// command (e.g. which mail permissions to confine). Empty for fixes that
    /// re-resolve their own target set live (remove-expired-credentials).
    #[serde(default)]
    pub targets: Vec<String>,
}

/// What kind of principal an [`AuditItem`] row scores — an application
/// registration (with its local manifest + credentials) or a service principal
/// with **no local application object** (a foreign-tenant enterprise app, a
/// managed identity, or an orphaned SP whose app registration was deleted).
/// Drives the audit view's routing: SP rows open the enterprise/MI detail and
/// their Fix buttons call the SP-only scoping commands; app-registration bulk
/// actions must never receive an SP row's `object_id`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPrincipalKind {
    /// A local application registration; `object_id` is the application
    /// object id. The default, so pre-existing cached runs deserialize as-is.
    #[default]
    Application,
    /// A service principal with no local application; `object_id` is the SP
    /// object id.
    ServicePrincipal,
    /// A managed identity (also SP-only, but opens the MI detail).
    ManagedIdentity,
}

impl AuditPrincipalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditPrincipalKind::Application => "Application",
            AuditPrincipalKind::ServicePrincipal => "ServicePrincipal",
            AuditPrincipalKind::ManagedIdentity => "ManagedIdentity",
        }
    }
}

/// One scored application — the audit's output row.
///
/// **Boundary note:** unlike most command payloads, `AuditItem` does not get a
/// DTO — it is serialized across the Tauri IPC bridge *as-is* (the WASM
/// frontend deserializes this same type), embedded in
/// `azapptoolkit_dto::audit::AuditRunResult`, and written verbatim into the
/// JSON export. Renaming a field here is therefore a wire-format change.
///
/// Field names are snake_case (no `rename_all` on this struct). Enum *values*
/// are not uniform, and each must stay as it is: `RemediationKind` and
/// `AuditPrincipalKind` serialize snake_case (`rename_all`), while `RiskLevel`,
/// `CredentialStatus` and `CredentialKind` (inside `CredentialSummary`)
/// serialize their PascalCase variant names (`"Critical"`, `"ExpiringSoon"`,
/// `"Certificate"`). Cached runs and JSON-export consumers already hold those
/// spellings, so normalizing either set is a breaking wire change. Pinned by
/// `tests::audit_item_enum_wire_spellings_are_pinned`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditItem {
    pub application_name: String,
    pub app_id: String,
    pub object_id: String,
    pub created_date: Option<Timestamp>,
    pub publisher: Option<String>,
    pub sign_in_audience: Option<String>,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub issues: Vec<String>,
    pub recommendations: Vec<String>,
    /// Structured one-click fixes derived from the findings (see
    /// [`RemediationAction`]). Empty when nothing is safely auto-remediable.
    pub remediations: Vec<RemediationAction>,
    pub credential_status: CredentialStatus,
    pub permission_count: u32,
    pub service_principal_enabled: Option<bool>,
    pub days_since_created: Option<i64>,
    pub certificates: Vec<CredentialSummary>,
    pub secrets: Vec<CredentialSummary>,
    /// Last observed interactive/app sign-in for this app's service principal,
    /// from the sign-in activity report. `None` = no sign-in recorded *or* the
    /// report was unavailable — disambiguate with [`Self::sign_in_report_available`].
    /// Set by the audit runner after [`score_application`]; defaults to `None`.
    #[serde(default)]
    pub last_sign_in: Option<Timestamp>,
    /// `true` when the app is flagged unused (no sign-in past [`UNUSED_APP_DAYS`]),
    /// the structured equivalent of the free-text unused advisory. Drives the
    /// audit view's "Unused" facet without parsing issue text.
    #[serde(default)]
    pub unused: bool,
    /// Whether the sign-in activity report was available for this run (needs
    /// `AuditLog.Read.All` + Entra ID P1/P2). When `false`, [`Self::last_sign_in`]
    /// /[`Self::unused`] carry no signal and the UI shows a "report unavailable"
    /// state instead of a blank Unused tab.
    #[serde(default)]
    pub sign_in_report_available: bool,
    /// Which kind of principal this row scores (see [`AuditPrincipalKind`]).
    /// Defaults to `Application` so cached runs from before the field existed
    /// deserialize unchanged.
    #[serde(default)]
    pub principal_kind: AuditPrincipalKind,
    /// Home tenant of the owning application, on SP-only rows (a foreign
    /// enterprise app's tenant; this tenant for an orphaned local SP). `None` on
    /// application rows, which live in this tenant, and on cached runs from
    /// before the field existed. Kept out of `publisher`, which is the app's
    /// verified publisher domain.
    #[serde(default)]
    pub app_owner_organization_id: Option<String>,
    /// The Identity Protection **risky-service-principal report's** `riskState`
    /// for this row's principal (`confirmedCompromised` / `atRisk`), set by the
    /// audit runner after [`super::scoring::score_application`] — `None` when
    /// the report didn't flag it *or* the report was unavailable (the run's
    /// `RiskyServicePrincipals` coverage gap says which). The vendor flag; do
    /// not confuse with [`Self::risk_level`], this app's computed level.
    #[serde(default)]
    pub sp_risk_state: Option<String>,
    /// The report's `riskLevel` (`low`/`medium`/`high`, or `hidden` when
    /// Microsoft withholds it) for the same flag.
    #[serde(default)]
    pub sp_risk_level: Option<String>,
    /// Rule 24: the held Microsoft Graph application permissions Microsoft
    /// offers no way to narrow, each with its Conditional Access network-lock
    /// verdict (filled by the audit runner). Empty on a clean row and on
    /// cached runs from before the field existed.
    #[serde(default)]
    pub unscopable_grants: Vec<super::UnscopableGrant>,
    /// Rule 25: the grants whose expiry date has passed. Filled by the
    /// runner's expiry pass; the Fix revokes exactly these (re-checked live).
    #[serde(default)]
    pub expired_grants: Vec<super::ExpiredGrant>,
}

/// Stable markers the UI keys audit facets/home cards off. The scorer emits
/// issues that **start with** these (or, for [`issue::SCOPED_VIA_RBAC`],
/// *contain* it); the frontend matches the same constants instead of repeating
/// the literals, so a wording change can't silently zero a facet. The
/// `emitted_issue_markers_are_stable` test asserts the scorer still emits each
/// finding marker (the Security workbench groups them through web-rs
/// `filter::issue_marker`), tying these constants to `score_application`'s
/// output.
pub mod issue {
    pub const HIGH_RISK_APP_PERMS: &str = "High-risk application permissions:";
    pub const HIGH_RISK_DELEGATED_PERMS: &str = "High-risk delegated permissions:";
    pub const ORG_WIDE_MAILBOX: &str = "Organization-wide mailbox access";
    /// Org-wide mailbox reach that RBAC for Applications **cannot** confine:
    /// the legacy Office 365 Exchange Online `Mail.*` / `Calendars.*` /
    /// `Contacts.*` / `MailboxSettings.*` appRoles (retired Outlook REST).
    /// Distinct from [`ORG_WIDE_MAILBOX`] because the fix differs — these carry
    /// no `ScopeMailboxAccess` remediation, since removing the grant is the only
    /// remedy. See `is_unscopable_legacy_exchange_permission`.
    pub const UNSCOPABLE_LEGACY_MAILBOX: &str = "Unscopable legacy Exchange mailbox access";
    /// Org-wide mailbox reach that RBAC for Applications cannot confine for a
    /// reason *other* than the legacy-resource one: the permission has no
    /// supported Exchange application role (a `Mail.*` / `MailboxSettings.*`
    /// name outside the mapped set), or its resource could not be resolved at
    /// all. Distinct from [`ORG_WIDE_MAILBOX`] because it carries **no**
    /// `ScopeMailboxAccess` remediation — offering one would hand the operator
    /// a Fix that `is_scopable_exchange_resource_permission` guarantees the
    /// handler can never apply — and distinct from
    /// [`UNSCOPABLE_LEGACY_MAILBOX`] because "remove the legacy grant" is the
    /// wrong advice for a permission that may be entirely legitimate.
    pub const UNCONFINABLE_MAILBOX: &str = "Org-wide mailbox access that RBAC cannot confine";
    /// Substring shared by every "…scoped via RBAC for Applications…" advisory.
    pub const SCOPED_VIA_RBAC: &str = "scoped via RBAC for Applications";
    /// Mailbox access that IS confined today, but by a legacy
    /// Application Access Policy rather than RBAC for Applications. A prefix
    /// marker like its siblings, and deliberately worded so it does **not**
    /// contain [`SCOPED_VIA_RBAC`] — that substring would also pull the row
    /// into the healthy "Mailbox access scoped" group, hiding the finding
    /// behind a positive signal. Carries the
    /// [`super::RemediationKind::MigrateApplicationAccessPolicy`] fix.
    pub const LEGACY_MAILBOX_POLICY: &str =
        "Mailbox access confined by a legacy Application Access Policy";
    pub const ORG_WIDE_SHAREPOINT: &str = "Organization-wide SharePoint access";
    /// Org-wide `Sites.*` on **Office 365 SharePoint Online** rather than
    /// Microsoft Graph. The SharePoint sibling of [`UNCONFINABLE_MAILBOX`], and
    /// distinct from [`ORG_WIDE_SHAREPOINT`] for the same reason: it carries no
    /// [`super::RemediationKind::ScopeSharePointAccess`] fix, because
    /// `convert_site_access_to_selected` grants and strips on the Graph resource
    /// only and would leave this grant org-wide while reporting it confined.
    pub const UNCONFINABLE_SHAREPOINT: &str =
        "Org-wide SharePoint access that Sites.Selected cannot confine";
    pub const SCOPED_SHAREPOINT: &str = "SharePoint access scoped to selected sites";
    /// Org-wide reach over **file** content across every site collection and
    /// every user's OneDrive (`Files.Read.All` / `Files.ReadWrite.All` on
    /// Microsoft Graph). Files sibling of [`ORG_WIDE_SHAREPOINT`], with its own
    /// finding: no auto-conversion exists (the item wizard scopes only the
    /// `Files.SelectedOperations.Selected` end state), so this marker carries
    /// **no** remediation — it points at the scoped model, removal stays
    /// admin-judged.
    pub const ORG_WIDE_FILES: &str = "Org-wide Files access";
    pub const NO_OWNERS: &str = "No owners assigned";
    pub const SINGLE_OWNER: &str = "Single owner";
    pub const INSTANCE_LOCK_DISABLED: &str = "App instance property lock is not fully enabled";
    pub const PUBLIC_CLIENT_CREDENTIALS: &str =
        "Public client flows are enabled and credentials are present";
    pub const PREFER_CERT_OVER_SECRET: &str = "Uses client secret(s)";
    /// Still-valid credential(s) with no sign-in activity for over
    /// `UNUSED_CREDENTIAL_DAYS`. Advisory marker emitted by the audit
    /// runner's credential-usage post-pass, not by the scorer itself —
    /// credentials absent from the beta report stay unflagged (`Unknown`).
    /// Carries **no** remediation: removal stays admin-judged.
    pub const UNUSED_CREDENTIAL: &str = "Unused credential(s):";
    pub const REDUNDANT_APP_PERMS: &str = "Redundant application permissions:";
    /// App roles granted to the application's service principal that its
    /// manifest does not declare. Advisory (the grants themselves are scored
    /// by Rules 1/2): an undeclared grant never shows on the API-permissions
    /// blade, so it is how privilege is hidden. No remediation — revoking a
    /// grant someone made deliberately is admin-judged.
    pub const GRANTED_NOT_DECLARED: &str = "Granted application permissions not in the manifest:";
    /// Microsoft disabled the principal for a Services Agreement violation
    /// (`disabledByMicrosoftStatus`). The finding group keeps its rows
    /// admin-judged (delete/disable is not a safe one-click fix), so this
    /// marker carries **no** remediation.
    pub const DISABLED_BY_MICROSOFT: &str = "Disabled by Microsoft";
    /// Identity Protection's risky-service-principal report flags this
    /// principal `confirmedCompromised` or `atRisk`. Carries the
    /// [`super::RemediationKind::DisableSignIn`] fix when the SP is still
    /// enabled (disabling it stops token issuance, reversibly) and is not a
    /// managed identity, which can't be disabled like an app.
    pub const RISKY_SERVICE_PRINCIPAL: &str = "Risky service principal";
    /// Sign-in audience reaches beyond this directory (multi-tenant, or
    /// multi-tenant + personal Microsoft accounts).
    pub const MULTITENANT_AUDIENCE: &str = "Sign-in audience reaches outside this tenant";
    pub const UNVERIFIED_PUBLISHER: &str = "No verified publisher";
    /// Rule 24 (advisory, no score): held Microsoft Graph application
    /// permissions Microsoft offers no way to narrow, so each reaches the
    /// whole tenant. The structured list is `AuditItem::unscopable_grants`.
    /// No remediation — removing a permission is admin-judged.
    pub const UNSCOPABLE_PRIVILEGED: &str = "No built-in scoping:";
    /// Rule 25 (advisory, no score, a runner post-pass): grants whose expiry
    /// tag (`audit::grant_expiry`) has passed. Fires on the tag alone; the
    /// [`super::RemediationKind::RevokeExpiredGrants`] Fix re-checks live.
    pub const GRANT_EXPIRED: &str = "Grants past their expiry:";
    /// Rule 25 (advisory): expiry tags of our family that can't be read (a
    /// mistyped date, a bad id, an unknown version), so no grant expires by
    /// them. The operator sets the date again; no Fix.
    pub const UNREADABLE_GRANT_EXPIRY: &str = "Unreadable grant-expiry tags:";
    /// Rule 26 (advisory, net-new): tenant-wide `User`/`Group`/
    /// `Device.ReadWrite.All` that admin-unit scoping can limit. Weighted by
    /// Rules 1/2 already; carries [`super::RemediationKind::ScopeDirectoryWrite`].
    pub const ORG_WIDE_DIRECTORY_WRITE: &str = "Organization-wide directory write:";
    /// Rule 26's healthy note: the matching admin role held at admin-unit
    /// scope, the tenant-wide permission gone, no covering tenant-scope role.
    /// Scored at the reduced scoped weight.
    pub const SCOPED_DIRECTORY_WRITE: &str = "Directory writes limited to admin units:";
    /// Rule 27 (net-new): privileged Microsoft Entra roles held across the
    /// whole tenant (`audit::PRIVILEGED_DIRECTORY_ROLES`). No remediation:
    /// removing a role is admin-judged.
    pub const PRIVILEGED_DIRECTORY_ROLES: &str = "Tenant-wide admin roles:";
    /// Rule 29 (net-new): privileged Microsoft Entra roles held over
    /// administrative units only, less those Rule 26's healthy note names. No
    /// remediation: removing a role is admin-judged. Never a healthy note: the
    /// audit doesn't read who is in the unit.
    pub const UNIT_LIMITED_ADMIN_ROLES: &str = "Admin roles limited to an admin unit:";
    /// Rule 28 (net-new): active credentials added to the service principal
    /// itself (`audit::direct_sp_credentials`). No remediation: whether
    /// something still signs in with one is the admin's call.
    pub const DIRECT_SP_CREDENTIALS: &str = "Credentials added directly to the service principal:";
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::{SignedDuration, Timestamp};

    #[test]
    fn risk_level_orders_by_severity() {
        use RiskLevel::*;
        assert!(Low < Medium && Medium < High && High < Critical);
    }

    fn now() -> Timestamp {
        "2026-04-22T12:00:00Z".parse::<Timestamp>().unwrap()
    }

    #[test]
    fn list_credential_status_classifies_by_expiry_window() {
        let now = now();
        let secret = |days: i64| PasswordCredential {
            end_date_time: Some(now + SignedDuration::from_hours(days * 24)),
            ..Default::default()
        };
        let classify = |p: &[PasswordCredential], c: &[KeyCredential]| {
            ListCredentialStatus::classify(p, c, now)
        };
        assert_eq!(classify(&[], &[]), ListCredentialStatus::None);
        assert_eq!(classify(&[secret(60)], &[]), ListCredentialStatus::Active);
        assert_eq!(classify(&[secret(7)], &[]), ListCredentialStatus::Expiring);
        assert_eq!(classify(&[secret(-1)], &[]), ListCredentialStatus::Expired);
        // Any credential valid for >30d wins, even alongside an expired one.
        assert_eq!(
            classify(&[secret(60), secret(-1)], &[]),
            ListCredentialStatus::Active
        );
        // A cert counts the same as a secret.
        let cert = KeyCredential {
            end_date_time: Some(now + SignedDuration::from_hours(10 * 24)),
            ..Default::default()
        };
        assert_eq!(classify(&[], &[cert]), ListCredentialStatus::Expiring);
        // No end date = valid indefinitely: never the 'none' facet, and it
        // outranks an expired sibling like any long-valid credential.
        let never = PasswordCredential {
            end_date_time: None,
            ..Default::default()
        };
        assert_eq!(
            classify(std::slice::from_ref(&never), &[]),
            ListCredentialStatus::Active
        );
        assert_eq!(
            classify(&[never, secret(-1)], &[]),
            ListCredentialStatus::Active
        );
        let never_cert = KeyCredential {
            end_date_time: None,
            ..Default::default()
        };
        assert_eq!(classify(&[], &[never_cert]), ListCredentialStatus::Active);
        // Lowercase serde + facet strings line up with the filter chips.
        assert_eq!(
            serde_json::to_string(&ListCredentialStatus::Expiring).unwrap(),
            "\"expiring\""
        );
        assert_eq!(ListCredentialStatus::Expiring.as_facet(), "expiring");
    }

    #[test]
    fn level_thresholds_match_ps() {
        assert_eq!(RiskLevel::from_score(0), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(7), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(8), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(14), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(15), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(24), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(25), RiskLevel::Critical);
        assert_eq!(RiskLevel::from_score(999), RiskLevel::Critical);
    }

    #[test]
    fn audit_item_enum_wire_spellings_are_pinned() {
        // Two casings share the AuditItem payload on purpose; cached runs and
        // JSON-export consumers hold both. See the boundary note on AuditItem.
        fn json<T: Serialize>(v: &T) -> String {
            serde_json::to_string(v).unwrap()
        }
        assert_eq!(json(&RiskLevel::Critical), "\"Critical\"");
        assert_eq!(json(&CredentialStatus::ExpiringSoon), "\"ExpiringSoon\"");
        assert_eq!(json(&CredentialKind::Certificate), "\"Certificate\"");
        assert_eq!(
            json(&RemediationKind::RemoveRedundantPermissions),
            "\"remove_redundant_permissions\""
        );
        assert_eq!(
            json(&AuditPrincipalKind::ManagedIdentity),
            "\"managed_identity\""
        );
        assert_eq!(
            json(&crate::audit::UnmanagedMechanism::ResourceSpecificConsent),
            "\"resource_specific_consent\""
        );
        assert_eq!(
            json(&crate::conditional_access::NetworkLock::ReportOnly),
            "{\"state\":\"report_only\"}"
        );
        assert_eq!(
            serde_json::from_str::<CredentialStatus>("\"ExpiringSoon\"").unwrap(),
            CredentialStatus::ExpiringSoon
        );
    }

    /// A grant serialized before usage existed carries no `last_used`.
    #[test]
    fn unscopable_grant_without_last_used_deserializes() {
        let g: crate::audit::UnscopableGrant = serde_json::from_value(serde_json::json!({
            "permission": { "resource_app_id": crate::scoping::MICROSOFT_GRAPH_APP_ID, "value": "CallRecords.Read.All" },
            "risk": "Medium",
            "microsoft_mechanism": null
        }))
        .unwrap();
        assert_eq!(g.last_used, crate::audit::GrantUsage::default());
    }

    /// A run cached before Rule 24 existed carries no `unscopable_grants`; it
    /// must still load (and show no checklist).
    #[test]
    fn audit_item_without_unscopable_grants_deserializes() {
        let item = crate::audit::score_application(
            &crate::models::Application::default(),
            None,
            &AppPermissions::default(),
            now(),
        );
        let mut v = serde_json::to_value(&item).unwrap();
        assert!(
            v.as_object_mut()
                .unwrap()
                .remove("unscopable_grants")
                .is_some()
        );
        let back: AuditItem = serde_json::from_value(v).unwrap();
        assert!(back.unscopable_grants.is_empty());
    }

    #[test]
    fn credential_status_from_days_to_expiry_buckets() {
        use CredentialStatus::*;
        assert_eq!(CredentialStatus::from_days_to_expiry(None), Unknown);
        assert_eq!(CredentialStatus::from_days_to_expiry(Some(-1)), Expired);
        assert_eq!(CredentialStatus::from_days_to_expiry(Some(0)), ExpiringSoon);
        assert_eq!(
            CredentialStatus::from_days_to_expiry(Some(EXPIRY_WARNING_DAYS)),
            ExpiringSoon
        );
        assert_eq!(
            CredentialStatus::from_days_to_expiry(Some(EXPIRY_WARNING_DAYS + 1)),
            Active
        );
    }

    #[test]
    fn deduped_keeps_first_occurrence_and_distinct_resources() {
        let exo = ResourcePermission {
            resource_app_id: Some(crate::scoping::OFFICE365_EXCHANGE_ONLINE_APP_ID.to_string()),
            value: "Mail.Read".to_string(),
        };
        let unresolved = ResourcePermission {
            resource_app_id: None,
            value: "X".to_string(),
        };
        let perms = AppPermissions {
            app_role_grants: vec![
                ResourcePermission::graph("Mail.Read"),
                exo.clone(),
                ResourcePermission::graph("Mail.Read"),
                unresolved.clone(),
                unresolved.clone(),
            ],
            scope_values: vec!["b".into(), "a".into(), "b".into()],
            ..Default::default()
        };
        let d = perms.deduped();
        // The same value on two resources is two grants; exact repeats collapse.
        assert_eq!(
            d.app_role_grants,
            vec![ResourcePermission::graph("Mail.Read"), exo, unresolved]
        );
        assert_eq!(d.scope_values, vec!["b".to_string(), "a".to_string()]);
    }
}
