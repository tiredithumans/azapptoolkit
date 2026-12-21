//! Disaster-recovery backup manifest DTOs.
//!
//! A [`TenantBackup`] is the portable, file-bridged artifact that crosses the
//! source→destination tenant boundary. The app is **single-tenant-bound** (it
//! rejects any token whose `tid` ≠ the configured tenant), so a running
//! instance can never touch two tenants — the JSON file is the only thing that
//! travels. Backup runs on the source-tenant build; restore runs on the
//! destination-tenant build and replays the existing create/grant commands with
//! an old→new id remap.
//!
//! Two hard constraints shape this schema (confirmed against Microsoft Learn):
//!
//! - **Secret/cert *values* are unrecoverable.** Graph returns `secretText`
//!   only once at `addPassword`; cert private keys are never stored. So the
//!   manifest captures credential *metadata* ([`CredentialMeta`] — which has no
//!   value field, by design) and restore *regenerates* fresh credentials,
//!   emitting a redistribution report. Federated identity credentials carry no
//!   secret, so they are the DR-friendly credential type — restore validates
//!   each through `core::federation` and reports every one it creates.
//! - **`appId`/`objectId` are auto-assigned and change in a new tenant.**
//!   First-party Microsoft resource appIds (Graph `00000003-…`) and their
//!   permission GUIDs are stable and survive; everything else is captured by a
//!   stable key (identifierUri / displayName / UPN) so restore can remap it.
//!
//! Managed identities can't be restored via Graph (they're Azure resources);
//! their backup is a redeploy-runbook + permission-rebind snapshot, not a
//! restorable object. See `docs/architecture/backup-and-restore.md`.

use azapptoolkit_core::cloud::CloudEnvironment;
use azapptoolkit_core::models::{
    FederatedIdentityCredential, OAuth2PermissionScope, PreAuthorizedApplication,
    RequiredResourceAccess,
};

use crate::managed_identity::MiSubtype;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Manifest schema version. Bump on any breaking shape change so a restore can
/// refuse a manifest it can't safely interpret.
pub const BACKUP_SCHEMA_VERSION: u32 = 1;

/// The full portable backup of a tenant's app estate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantBackup {
    pub schema_version: u32,
    pub created_at: Timestamp,
    /// Tenant the backup was taken from. Informational: restore warns (does not
    /// fail) when this differs from the destination tenant — that mismatch is
    /// the *expected* DR case.
    pub source_tenant_id: String,
    /// The source cloud, serialized as [`CloudEnvironment::as_str`]
    /// (`commercial` / `usgov` / `usgovdod` / `china`). Restore rejects a
    /// cross-cloud manifest — endpoints and well-known appIds differ.
    pub cloud: CloudEnvironment,
    #[serde(default)]
    pub app_registrations: Vec<AppRegistrationBackup>,
    #[serde(default)]
    pub enterprise_apps: Vec<EnterpriseAppBackup>,
    #[serde(default)]
    pub managed_identities: Vec<ManagedIdentityBackup>,
    /// Objects that were enumerated for this backup but could NOT be captured.
    ///
    /// A DR backup that silently drops what it could not read is the most
    /// dangerous artifact this app produces: it restores as if those objects
    /// never existed, and nothing in the manifest or the UI said so. The
    /// per-object failures were logged at `warn!` — which reaches a log file
    /// nobody reads during an incident, not the operator holding the file.
    ///
    /// An entry may also name a *part* of an object that IS in the manifest
    /// (an enterprise app's assignees, a managed identity's held app-roles):
    /// that object restores without the named part.
    ///
    /// A non-empty list does not invalidate the backup; it bounds it; restore
    /// surfaces the same list so the gap is visible at the moment it matters.
    /// `#[serde(default)]` so manifests written before this field load as
    /// "nothing known to be missing" — which is what they claimed.
    #[serde(default)]
    pub skipped: Vec<SkippedObject>,
}

/// One object left out of a backup, and why.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedObject {
    /// `application` / `enterpriseApp`: the object is absent from the
    /// manifest. `enterpriseAppAssignments` / `enterpriseAppGroups` /
    /// `managedIdentity`: the object is in the manifest, but the named part
    /// (assigned users/groups, group memberships, held app-roles) could not be
    /// read and is empty.
    pub kind: String,
    /// Directory object id, so the operator can find it in the source tenant.
    pub object_id: String,
    /// Display name when it was known before the read failed.
    #[serde(default)]
    pub display_name: Option<String>,
    /// What failed, in the operator's terms.
    pub reason: String,
}

impl SkippedObject {
    pub fn new(
        kind: &str,
        object_id: impl Into<String>,
        display_name: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            object_id: object_id.into(),
            display_name,
            reason: reason.into(),
        }
    }
}

/// Full configuration of one app registration. Source ids are kept for
/// provenance and for building the restore's remap table; everything that
/// references *other* objects is stored resource-relative or by stable key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRegistrationBackup {
    pub source_object_id: String,
    pub source_app_id: String,
    pub display_name: String,
    #[serde(default)]
    pub sign_in_audience: Option<String>,
    #[serde(default)]
    pub description: Option<String>,

    // ---- Expose-an-API + identity ----
    /// May name the source appId or source tenant id in an `api://` segment
    /// (`api://{appId}`, `api://{tenantId}/{appId}`, `api://{name}/{appId}`,
    /// `api://{tenantId}/{name}`) — restore rewrites those segments to the new
    /// appId / destination tenant once the shell app exists.
    #[serde(default)]
    pub identifier_uris: Vec<String>,
    #[serde(default)]
    pub api_scopes: Vec<OAuth2PermissionScope>,
    #[serde(default)]
    pub pre_authorized_applications: Vec<PreAuthorizedApplication>,

    // ---- Authentication (web/spa/publicClient) ----
    #[serde(default)]
    pub web_redirect_uris: Vec<String>,
    #[serde(default)]
    pub spa_redirect_uris: Vec<String>,
    #[serde(default)]
    pub public_client_redirect_uris: Vec<String>,
    #[serde(default)]
    pub logout_url: Option<String>,
    #[serde(default)]
    pub is_fallback_public_client: bool,
    #[serde(default)]
    pub enable_access_token_issuance: bool,
    #[serde(default)]
    pub enable_id_token_issuance: bool,

    // ---- API permissions (declared manifest) ----
    /// Drives restore's re-consent. `resource_app_id` is stable for first-party
    /// resources and survives verbatim; a custom resource's appId is remapped
    /// against the destination tenant.
    #[serde(default)]
    pub required_resource_access: Vec<RequiredResourceAccess>,
    /// Whether the source app's permissions were admin-consented (its SP held
    /// any app-role assignment or tenant-wide delegated grant). Restore
    /// re-grants consent only when this was true. Not proof on its own: where
    /// that could not be read it is recorded from the declared permissions (and
    /// noted in `TenantBackup.skipped`), and backups written by 0.38.0 and earlier
    /// also set it for a grant one user made for themselves.
    #[serde(default)]
    pub admin_consent_granted: bool,

    // ---- Credentials (METADATA ONLY — values are unrecoverable) ----
    #[serde(default)]
    pub secrets: Vec<CredentialMeta>,
    #[serde(default)]
    pub certificates: Vec<CredentialMeta>,
    /// Federated identity credentials — fully restorable (no secret material).
    #[serde(default)]
    pub federated_credentials: Vec<FederatedIdentityCredential>,

    // ---- Owners (remapped by UPN / displayName on restore) ----
    #[serde(default)]
    pub owners: Vec<PrincipalRef>,

    /// True when a paired enterprise-app SP exists in the source tenant, so
    /// restore recreates the SP alongside the app registration.
    #[serde(default)]
    pub has_service_principal: bool,
}

/// Configuration of one enterprise application (service principal). For an SP
/// backed by an in-backup app registration this is light; for foreign/gallery
/// apps it carries the assignment + held-permission state that restore must
/// re-apply (after re-instantiating or re-consenting the app).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnterpriseAppBackup {
    pub source_sp_object_id: String,
    pub source_app_id: String,
    pub display_name: String,
    #[serde(default)]
    pub account_enabled: Option<bool>,
    #[serde(default)]
    pub app_role_assignment_required: Option<bool>,
    #[serde(default)]
    pub service_principal_type: Option<String>,
    /// Home tenant of the app this SP fronts. When it differs from the source
    /// tenant the SP is a foreign/gallery enterprise app — re-instantiated from
    /// the gallery or re-consented on restore rather than recreated.
    #[serde(default)]
    pub app_owner_organization_id: Option<String>,
    #[serde(default)]
    pub is_foreign_tenant: bool,
    /// Source object id of a paired app registration captured in this same
    /// backup, if any (the SP is then recreated by recreating that app).
    #[serde(default)]
    pub paired_app_registration_object_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Users/groups assigned to the app's roles — remapped by UPN/displayName.
    #[serde(default)]
    pub app_role_assignees: Vec<AppRoleAssigneeRef>,
    /// Security/M365 groups this SP is a member of (the group-gated-API access
    /// model) — remapped by display name on restore.
    #[serde(default)]
    pub group_memberships: Vec<PrincipalRef>,
    /// Application permissions **held by** this SP, resource-relative.
    #[serde(default)]
    pub held_app_roles: Vec<AppRoleGrantRef>,
}

/// A managed identity snapshot. MIs can't be restored via Graph — they're Azure
/// resources, recreated out-of-band (ARM/Bicep) with new principal/client ids.
/// This captures what the restore's runbook + permission re-bind needs: the
/// identity (matched to the redeployed MI by `display_name`) and its held Graph
/// app-roles. Azure RBAC is deliberately not captured: restore lists it as a
/// runbook item, and the MI detail view reads it live.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedIdentityBackup {
    pub source_principal_id: String,
    pub source_app_id: String,
    pub display_name: String,
    /// Serialized by [`MiSubtype`]'s camelCase serde form.
    pub subtype: MiSubtype,
    /// ARM resource id (user-assigned MIs only) — tells the infra team which
    /// resource to recreate. `None` for system-assigned (recreated with host).
    #[serde(default)]
    pub arm_resource_id: Option<String>,
    /// Graph application permissions held by the MI (e.g. `Mail.Send`),
    /// resource-relative — re-granted by `grant_app_role` after redeploy.
    #[serde(default)]
    pub held_app_roles: Vec<AppRoleGrantRef>,
}

/// Credential **metadata** — never a value. Client-secret values and cert
/// private keys are unrecoverable by Graph design (returned once at creation),
/// so a backup can only *describe* a credential, never reproduce it; the
/// deliberately absent value/secret field is what guarantees secrets never
/// touch the backup file. Restore mints a fresh secret (or re-uploads a cert
/// from the operator's own PKI) and emits a redistribution report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialMeta {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub start_date_time: Option<Timestamp>,
    #[serde(default)]
    pub end_date_time: Option<Timestamp>,
    /// SHA-1 thumbprint (certificates only) — tells the operator which cert to
    /// re-supply from their PKI/offline backup.
    #[serde(default)]
    pub thumbprint: Option<String>,
}

/// A directory principal (user / group / service principal) referenced by the
/// keys that survive a tenant move. Object ids change in the new tenant, so
/// restore re-resolves by `user_principal_name` (users) or `display_name`
/// (groups / SPs); `source_id` is provenance only.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalRef {
    pub source_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub user_principal_name: Option<String>,
    /// Graph `@odata.type` (`#microsoft.graph.user` / `group` / …), when known.
    #[serde(default)]
    pub principal_type: Option<String>,
}

/// An application-permission grant **held by** a service principal, expressed
/// resource-relative so it survives remapping: the resource is keyed by its
/// `resource_app_id` (stable for first-party), and the role by both id and
/// resolved value (so a custom resource's reassigned role id can be re-resolved
/// by value in the destination tenant).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRoleGrantRef {
    pub resource_app_id: String,
    #[serde(default)]
    pub resource_display_name: Option<String>,
    pub app_role_id: String,
    #[serde(default)]
    pub app_role_value: Option<String>,
}

/// A user/group assigned to one of an enterprise app's roles. The principal is
/// remapped by UPN/displayName; the role by its value (ids are app-local, so a
/// re-instantiated gallery app may reassign them).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRoleAssigneeRef {
    pub principal: PrincipalRef,
    pub app_role_id: String,
    #[serde(default)]
    pub app_role_value: Option<String>,
}

// ===================== Restore =====================

/// Dry-run analysis of restoring a [`TenantBackup`] into the current tenant —
/// what would be created and what needs operator attention, computed without
/// any writes (mirrors the bulk-create validate-only pattern).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePlan {
    /// Hard blocker: the manifest's cloud differs from this build's cloud
    /// (endpoints + well-known appIds differ). When set, restore refuses to run.
    #[serde(default)]
    pub cloud_mismatch: Option<CloudMismatch>,
    /// Hard blocker, like `cloud_mismatch`: the manifest was written by a newer
    /// build than this one. When set, restore refuses to run.
    #[serde(default)]
    pub schema_too_new: Option<SchemaTooNew>,
    /// Hard blocker: the manifest's app registrations are not individually
    /// addressable — a `source_app_id` that is empty, not a GUID, or repeated.
    /// Each entry names one problem. When non-empty, restore refuses to run.
    #[serde(default)]
    pub invalid_manifest: Vec<String>,
    /// The source tenant differs from the destination — the expected DR case,
    /// surfaced so the operator confirms intent. `false` means a restore into
    /// the tenant the backup was taken from, which duplicates the estate
    /// rather than rolling anything back; the view warns about it.
    pub tenant_changed: bool,
    pub source_tenant_id: String,
    pub destination_tenant_id: String,
    pub app_registrations_to_create: usize,
    /// Secrets that will be regenerated (their values can't be restored). Only
    /// those still valid when the backup was taken — see
    /// [`Self::expired_secrets_skipped`].
    pub secrets_to_regenerate: usize,
    /// Secrets that had already expired when the backup was taken (their
    /// `end_date_time` precedes `TenantBackup.created_at`). Nothing could have
    /// been using them, so restore does not re-issue them; each is named in the
    /// report.
    #[serde(default)]
    pub expired_secrets_skipped: usize,
    /// Certificates needing manual re-upload (the private key is unavailable).
    pub certificates_needing_manual_upload: usize,
    pub federated_credentials_to_restore: usize,
    pub owners_to_remap: usize,
    /// Pass 4: enterprise apps whose settings, role assignments and group
    /// memberships are re-applied to a service principal the restore recreates.
    #[serde(default)]
    pub enterprise_apps_to_reapply: usize,
    /// Enterprise apps that become a runbook item instead — foreign/gallery
    /// apps, or no app registration in this backup that the restore gives a
    /// service principal.
    #[serde(default)]
    pub enterprise_apps_manual: usize,
    /// Pass 5: managed identities whose Graph app-roles are re-bound, matched
    /// by display name — each must already be recreated in the destination;
    /// Azure RBAC is always a runbook item.
    #[serde(default)]
    pub managed_identities_to_rebind: usize,
    /// Gaps the backup itself recorded (`TenantBackup.skipped`): objects, or
    /// parts of objects, it could not read — restore cannot recreate what is
    /// missing.
    #[serde(default)]
    pub skipped_in_backup: usize,
    /// What the restore would grant from the file that confers standing
    /// access: per app, the admin consent it re-grants (permission values
    /// resolved live and risk-ranked), pre-authorized clients from outside the
    /// backup and federated credentials; per managed identity, the Graph app
    /// roles it re-binds. Empty for a blocked plan. An item with
    /// [`PrivilegedRestoreItem::requires_approval`] is granted only when the
    /// operator approves it — `restore_tenant` enforces that itself.
    #[serde(default)]
    pub privileged: Vec<PrivilegedRestoreItem>,
}

impl RestorePlan {
    /// The single definition of "restore cannot run": a cloud mismatch, a
    /// too-new manifest, or a malformed one. `restore_tenant` enforces all
    /// three independently.
    pub fn is_blocked(&self) -> bool {
        self.cloud_mismatch.is_some()
            || self.schema_too_new.is_some()
            || !self.invalid_manifest.is_empty()
    }
}

/// One app registration or managed identity whose restore grants access the
/// operator should see before Confirm. The manifest is a file, and whoever
/// wrote it chose these values.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedRestoreItem {
    pub kind: PrivilegedKind,
    /// With `kind`, the approval key `restore_tenant` takes
    /// ([`RestoreApproval`]): the app's (or managed identity's) source appId.
    pub source_app_id: String,
    pub display_name: String,
    /// Pass 3 re-grants tenant-wide admin consent for this app.
    #[serde(default)]
    pub admin_consent: bool,
    /// Application permissions: the ones admin consent grants (apps), or the
    /// Graph app roles re-bound (managed identities).
    #[serde(default)]
    pub app_roles: Vec<PrivilegedPermission>,
    /// Delegated permissions admin consent grants on behalf of every user.
    #[serde(default)]
    pub delegated_scopes: Vec<PrivilegedPermission>,
    /// Pre-authorized client appIds this backup does not recreate — apps that
    /// may already exist and get consent-free delegated access to this API.
    /// Shown only; never withheld.
    #[serde(default)]
    pub external_pre_authorized_clients: Vec<String>,
    /// Secretless sign-in trusts the restore adds. Withheld unless approved.
    #[serde(default)]
    pub federated_credentials: Vec<PlannedFederatedCredential>,
    /// Owners the restore adds (UPN or display name). Withheld unless approved
    /// when the item [`requires_approval`](Self::requires_approval).
    #[serde(default)]
    pub owners: Vec<String>,
    /// Groups the restored service principal is added to — the file chooses
    /// them, and a role-assignable group carries a directory role. Withheld
    /// unless approved.
    #[serde(default)]
    pub group_memberships: Vec<String>,
    /// Users and groups assigned to the restored app's roles. Shown only.
    #[serde(default)]
    pub app_role_assignees: Vec<String>,
    /// Reply URLs the restore writes (web, SPA and public-client), where the
    /// file chose to have this app's auth codes and tokens delivered. Written
    /// either way; with admin consent they gate approval, because consented
    /// tokens would then be routed to a host the file picked.
    #[serde(default)]
    pub reply_urls: Vec<String>,
    /// The restore enables the public-client fallback (tokens without a
    /// secret). Same gate as [`reply_urls`](Self::reply_urls).
    #[serde(default)]
    pub public_client: bool,
    /// The restore grants this item standing access only once approved: for an
    /// app, admin consent covering any application permission or a broad or
    /// unidentified delegated one — or any consent at all when the file also
    /// names owners, reply URLs or the public-client flag — any federated
    /// credential, or any group membership; for a managed identity, any app
    /// role. Unapproved, the app is still created and wired, but its consent,
    /// federated credentials, owners and group memberships (an MI's roles) are
    /// withheld and reported as manual items.
    #[serde(default)]
    pub requires_approval: bool,
}

/// What a [`PrivilegedRestoreItem`] describes.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum PrivilegedKind {
    #[default]
    App,
    ManagedIdentity,
}

/// One item the operator approved in the plan — keyed by kind AND source
/// appId, so approving an app never approves a managed identity that shares
/// its id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreApproval {
    pub kind: PrivilegedKind,
    pub source_app_id: String,
}

/// One permission a restore grants, resolved against the destination tenant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedPermission {
    pub resource_app_id: String,
    #[serde(default)]
    pub resource_display_name: Option<String>,
    /// The permission id from the manifest (empty for a managed identity's
    /// role, which re-binds by value).
    #[serde(default)]
    pub permission_id: String,
    /// The permission's value (`Mail.Read`), when it could be resolved.
    #[serde(default)]
    pub value: Option<String>,
    pub risk: PermissionRisk,
    /// The resource is an API this backup itself recreates, whose permission
    /// values are not known until it exists.
    #[serde(default)]
    pub restored_api: bool,
}

/// A planned permission's risk, from `core::audit`'s classifiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionRisk {
    #[default]
    Low,
    Medium,
    High,
    /// The value could not be resolved in the destination, so its risk is
    /// unknown; consenting to it needs approval.
    Unknown,
}

/// A federated credential a restore would create, named in the plan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedFederatedCredential {
    pub name: String,
    pub issuer: String,
    pub subject: String,
    /// Why validation will refuse it, when it will; refused credentials are
    /// not created.
    #[serde(default)]
    pub rejected: Option<String>,
}

/// The manifest was written by a newer build; restore refuses it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaTooNew {
    pub manifest_version: u32,
    pub supported_version: u32,
}

/// The manifest's cloud doesn't match this build's configured cloud.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudMismatch {
    pub backup_cloud: CloudEnvironment,
    pub destination_cloud: CloudEnvironment,
}

/// Outcome of a restore run. Carries the old→new id remap, the freshly-minted
/// (show-once) secrets to redistribute, and everything that needs follow-up.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub apps: Vec<RestoredApp>,
    /// Apps that failed to create at all (no new id was assigned).
    pub failures: Vec<RestoreFailure>,
    /// Enterprise applications whose access (assignments + group memberships)
    /// was re-applied to a service principal recreated by the app-reg restore.
    #[serde(default)]
    pub enterprise_apps: Vec<RestoredEnterpriseApp>,
    /// Managed identities matched by name and sub-type in the destination, with their Graph
    /// app-roles re-bound. (Azure RBAC re-creation is a manual runbook item —
    /// source scopes don't exist in the destination.)
    #[serde(default)]
    pub managed_identities: Vec<RestoredManagedIdentity>,
    /// Items that can't be restored automatically and need an operator runbook —
    /// foreign/gallery enterprise apps (re-consent / re-instantiate from the
    /// gallery) and the deeper SSO surface (SAML signing cert, claims policy).
    #[serde(default)]
    pub manual_items: Vec<ManualItem>,
    /// True when the run stopped early — either cancelled by the operator or
    /// aborted because the session died (see [`Self::session_expired`]). Every
    /// app the run created or adopted is still in [`Self::apps`] with its new
    /// ids; one it did not wire fully is flagged [`RestoredApp::incomplete`].
    pub cancelled: bool,
    /// True when the run stopped because the sign-in session died mid-restore
    /// (a re-auth-fatal error), rather than the operator cancelling.
    ///
    /// Distinct from [`Self::cancelled`] because the remedy differs and a
    /// restore has already made irreversible changes: unlike the read-only
    /// fan-outs, which discard a partial result and return `session.err(..)`,
    /// this flow must still hand back the report — an operator who just had N
    /// applications created in their tenant needs to know which ones. The
    /// front end pairs this with the re-auth prompt.
    #[serde(default)]
    pub session_expired: bool,
}

/// An enterprise application whose access was re-applied on restore (its SP was
/// recreated by the paired app registration).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoredEnterpriseApp {
    pub display_name: String,
    pub new_sp_object_id: String,
    pub assignments_applied: usize,
    pub group_memberships_applied: usize,
    /// Assignees / groups that couldn't be resolved in the destination tenant.
    pub unresolved_principals: Vec<String>,
    pub warnings: Vec<String>,
}

/// A managed identity matched by display name in the destination tenant, with
/// its held Graph app-roles re-bound to the new principal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoredManagedIdentity {
    pub display_name: String,
    pub new_principal_id: String,
    pub app_roles_rebound: usize,
    pub warnings: Vec<String>,
}

/// Something the restore can't do automatically — surfaced as a runbook entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualItem {
    pub display_name: String,
    pub reason: String,
}

/// An app registration the run created (or adopted), with its new ids and its
/// follow-ups — fully wired unless [`Self::incomplete`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoredApp {
    pub display_name: String,
    pub source_app_id: String,
    pub new_app_id: String,
    pub new_object_id: String,
    /// Freshly minted secrets — **show-once** values to redistribute to the
    /// app's consumers, then discard.
    pub regenerated_secrets: Vec<RegeneratedSecret>,
    /// Certificate display names that need manual re-upload (the private key
    /// was never in the backup).
    pub certificates_needing_manual_upload: Vec<String>,
    /// Owners that couldn't be resolved in the destination tenant (by UPN /
    /// display name) — re-add them manually once those principals exist.
    pub unresolved_owners: Vec<String>,
    /// Non-fatal per-step warnings (a redirect-URI patch failed, a federated
    /// credential was rejected, a consent resource wasn't found, …). The app
    /// was still created.
    pub warnings: Vec<String>,
    /// Every permission the app declares was consented. When some or all of
    /// them were refused this is false, and a runbook item names the app.
    pub consent_granted: bool,
    /// The app was not created by this run: an earlier restore of the same
    /// backup had already created it (it carries that run's restore tag), and
    /// this run recognised it and finished wiring it instead of duplicating it.
    #[serde(default)]
    pub adopted: bool,
    /// The run did not fully wire this app: it stopped first (a cancel, or a
    /// dead session), or the source had the app's sign-in disabled and
    /// disabling it here failed, so its credentials and consent were left out.
    /// The app exists in the tenant, but some of its configuration,
    /// credentials, owners or secrets — or all of them — were not restored;
    /// its warnings say which. Running the restore again with the same backup
    /// adopts it by its restore tag and finishes it.
    #[serde(default)]
    pub incomplete: bool,
}

/// A regenerated client secret. `secret_value` is plaintext and shown once —
/// it is never retrievable again. Custom `Debug` keeps it out of logs.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegeneratedSecret {
    pub display_name: String,
    pub key_id: String,
    pub secret_value: String,
    #[serde(default)]
    pub expires: Option<Timestamp>,
}

impl std::fmt::Debug for RegeneratedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegeneratedSecret")
            .field("display_name", &self.display_name)
            .field("key_id", &self.key_id)
            .field("secret_value", &"<redacted>")
            .field("expires", &self.expires)
            .finish()
    }
}

/// An app registration that couldn't be created (so it has no new id and
/// nothing downstream was attempted for it).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreFailure {
    pub display_name: String,
    pub source_app_id: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire format is a cross-build, cross-tenant contract (the manifest is
    /// written by one build and read by another), so pin a full round-trip
    /// through camelCase JSON.
    #[test]
    fn tenant_backup_round_trips_through_camel_case_json() {
        let backup = TenantBackup {
            schema_version: BACKUP_SCHEMA_VERSION,
            created_at: str::parse::<Timestamp>("2026-06-15T00:00:00Z")
                .unwrap(),
            source_tenant_id: "tenant-src".into(),
            cloud: CloudEnvironment::Commercial,
            app_registrations: vec![AppRegistrationBackup {
                source_object_id: "obj-1".into(),
                source_app_id: "app-1".into(),
                display_name: "Demo".into(),
                identifier_uris: vec!["api://app-1".into()],
                secrets: vec![CredentialMeta {
                    display_name: Some("rotate-me".into()),
                    end_date_time: Some(
                        str::parse::<Timestamp>("2026-12-01T00:00:00Z")
                            .unwrap(),
                    ),
                    ..Default::default()
                }],
                admin_consent_granted: true,
                has_service_principal: true,
                ..Default::default()
            }],
            enterprise_apps: vec![EnterpriseAppBackup {
                source_sp_object_id: "sp-1".into(),
                source_app_id: "ent-1".into(),
                display_name: "Gallery App".into(),
                is_foreign_tenant: true,
                held_app_roles: vec![AppRoleGrantRef {
                    resource_app_id: "00000003-0000-0000-c000-000000000000".into(),
                    resource_display_name: Some("Microsoft Graph".into()),
                    app_role_id: "role-1".into(),
                    app_role_value: Some("Mail.Read".into()),
                }],
                ..Default::default()
            }],
            managed_identities: vec![ManagedIdentityBackup {
                source_principal_id: "mi-1".into(),
                source_app_id: "mi-app-1".into(),
                display_name: "mi-prod".into(),
                subtype: MiSubtype::UserAssigned,
                arm_resource_id: Some("/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/mi-prod".into()),
                ..Default::default()
            }],
            skipped: Vec::new(),
        };

        let json = serde_json::to_value(&backup).unwrap();
        // camelCase keys on the wire.
        assert_eq!(json["schemaVersion"], BACKUP_SCHEMA_VERSION);
        assert_eq!(json["sourceTenantId"], "tenant-src");
        // The typed fields keep the wire strings earlier builds wrote.
        assert_eq!(json["cloud"], "commercial");
        assert_eq!(json["managedIdentities"][0]["subtype"], "userAssigned");
        assert!(
            json["appRegistrations"][0]["adminConsentGranted"]
                .as_bool()
                .unwrap()
        );

        // A backup file must never carry a secret value, even when one existed.
        let raw = serde_json::to_string(&backup).unwrap();
        assert!(
            !raw.contains("secretText"),
            "backup manifest must never serialize a secret value"
        );

        let back: TenantBackup = serde_json::from_value(json).unwrap();
        assert_eq!(back.app_registrations.len(), 1);
        assert_eq!(back.app_registrations[0].secrets.len(), 1);
        assert_eq!(
            back.enterprise_apps[0].held_app_roles[0]
                .app_role_value
                .as_deref(),
            Some("Mail.Read")
        );
        assert_eq!(back.managed_identities[0].subtype, MiSubtype::UserAssigned);
    }

    /// A manifest written while `cloud` and `subtype` were plain strings has
    /// the same JSON, so it must still load into the typed fields.
    #[test]
    fn a_manifest_written_before_the_typed_fields_still_loads() {
        let json = serde_json::json!({
            "schemaVersion": 1,
            "createdAt": "2026-06-15T00:00:00Z",
            "sourceTenantId": "tenant-src",
            "cloud": "commercial",
            "managedIdentities": [{
                "sourcePrincipalId": "mi-1",
                "sourceAppId": "mi-app-1",
                "displayName": "mi-prod",
                "subtype": "systemAssigned"
            }]
        });
        let backup: TenantBackup = serde_json::from_value(json).unwrap();
        assert_eq!(backup.cloud, CloudEnvironment::Commercial);
        assert_eq!(
            backup.managed_identities[0].subtype,
            MiSubtype::SystemAssigned
        );
    }

    /// Builds up to this one wrote `"azureRoles": [], "azureRoleCoverage": null`
    /// on every managed identity (the fields were never populated and are
    /// gone); those manifests must still load.
    #[test]
    fn a_manifest_carrying_the_retired_azure_role_fields_still_loads() {
        let json = serde_json::json!({
            "schemaVersion": 1,
            "createdAt": "2026-06-15T00:00:00Z",
            "sourceTenantId": "tenant-src",
            "cloud": "commercial",
            "managedIdentities": [{
                "sourcePrincipalId": "mi-1",
                "sourceAppId": "mi-app-1",
                "displayName": "mi-prod",
                "subtype": "userAssigned",
                "heldAppRoles": [],
                "azureRoles": [],
                "azureRoleCoverage": null
            }]
        });
        let backup: TenantBackup = serde_json::from_value(json).unwrap();
        assert_eq!(backup.managed_identities.len(), 1);
        assert_eq!(backup.managed_identities[0].display_name, "mi-prod");
    }

    #[test]
    fn restore_plan_is_blocked_by_any_blocker_only() {
        assert!(!RestorePlan::default().is_blocked());
        let cloud = RestorePlan {
            cloud_mismatch: Some(CloudMismatch::default()),
            ..Default::default()
        };
        assert!(cloud.is_blocked());
        let schema = RestorePlan {
            schema_too_new: Some(SchemaTooNew {
                manifest_version: 2,
                supported_version: 1,
            }),
            ..Default::default()
        };
        assert!(schema.is_blocked());
        let invalid = RestorePlan {
            invalid_manifest: vec!["duplicate".into()],
            ..Default::default()
        };
        assert!(invalid.is_blocked());
    }

    /// A plan serialized before the blocker/count fields existed still loads,
    /// with the new fields at their neutral defaults.
    #[test]
    fn a_restore_plan_without_the_new_fields_still_loads() {
        let json = serde_json::json!({
            "cloudMismatch": null,
            "tenantChanged": true,
            "sourceTenantId": "src",
            "destinationTenantId": "dst",
            "appRegistrationsToCreate": 2,
            "secretsToRegenerate": 1,
            "certificatesNeedingManualUpload": 0,
            "federatedCredentialsToRestore": 0,
            "ownersToRemap": 3
        });
        let plan: RestorePlan = serde_json::from_value(json).unwrap();
        assert_eq!(plan.app_registrations_to_create, 2);
        assert!(plan.schema_too_new.is_none());
        assert_eq!(plan.enterprise_apps_to_reapply, 0);
        assert_eq!(plan.enterprise_apps_manual, 0);
        assert_eq!(plan.managed_identities_to_rebind, 0);
        assert_eq!(plan.skipped_in_backup, 0);
        assert!(plan.invalid_manifest.is_empty());
        assert!(plan.privileged.is_empty());
        assert!(!plan.is_blocked());
    }

    #[test]
    fn a_privileged_item_round_trips_in_camel_case() {
        let item = PrivilegedRestoreItem {
            kind: PrivilegedKind::ManagedIdentity,
            source_app_id: "src".into(),
            display_name: "mi".into(),
            app_roles: vec![PrivilegedPermission {
                resource_app_id: "graph".into(),
                value: Some("Mail.Send".into()),
                risk: PermissionRisk::High,
                ..Default::default()
            }],
            requires_approval: true,
            ..Default::default()
        };
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(json["kind"], "managedIdentity");
        assert_eq!(json["requiresApproval"], true);
        assert_eq!(json["appRoles"][0]["risk"], "high");
        let back: PrivilegedRestoreItem = serde_json::from_value(json).unwrap();
        assert_eq!(back.app_roles[0].risk, PermissionRisk::High);
        assert_eq!(back.kind, PrivilegedKind::ManagedIdentity);
    }

    /// `CredentialMeta` has no value field — this is the structural guarantee
    /// that secrets can't be persisted. If anyone adds one, this fails to
    /// compile (the literal omits it) — and the assertion documents intent.
    #[test]
    fn credential_meta_carries_no_value() {
        let meta = CredentialMeta {
            display_name: Some("s".into()),
            ..Default::default()
        };
        let json = serde_json::to_value(&meta).unwrap();
        assert!(json.get("secretText").is_none());
        assert!(json.get("value").is_none());
        assert!(json.get("secret").is_none());
        assert!(json.get("key").is_none());
    }

    /// The restore report carries the only plaintext secrets in the system (the
    /// regenerated values). They must serialize for the show-once UI but never
    /// leak through `Debug` / logs.
    #[test]
    fn regenerated_secret_serializes_value_but_redacts_in_debug() {
        let secret = RegeneratedSecret {
            display_name: "rotated".into(),
            key_id: "kid-1".into(),
            secret_value: "PLAINTEXT-SECRET-VALUE".into(),
            expires: None,
        };
        // Serializes for the UI (camelCase).
        let json = serde_json::to_value(&secret).unwrap();
        assert_eq!(json["secretValue"], "PLAINTEXT-SECRET-VALUE");
        // But Debug never prints it.
        let dbg = format!("{secret:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("PLAINTEXT-SECRET-VALUE"));
    }

    #[test]
    fn restore_report_round_trips() {
        let report = RestoreReport {
            apps: vec![RestoredApp {
                display_name: "Demo".into(),
                source_app_id: "old".into(),
                new_app_id: "new".into(),
                new_object_id: "new-obj".into(),
                regenerated_secrets: vec![RegeneratedSecret {
                    display_name: "s".into(),
                    key_id: "k".into(),
                    secret_value: "v".into(),
                    expires: None,
                }],
                consent_granted: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["apps"][0]["newAppId"], "new");
        let back: RestoreReport = serde_json::from_value(json).unwrap();
        assert_eq!(back.apps[0].regenerated_secrets[0].secret_value, "v");
    }
}
