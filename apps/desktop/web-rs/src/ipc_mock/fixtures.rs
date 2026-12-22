//! Typed fixture builders for the mock IPC bridge (the GUI test harness and the
//! GitHub Pages demo). Built from the shared DTO types (not hand-written JSON),
//! so they can't drift from the wire format the bindings deserialize — the same
//! JSON round-trip the real IPC uses (`serde_json` → `JSON.parse` → the bridge's
//! `JSON.stringify` + `serde_json`) validates them.

use azapptoolkit_core::audit::{
    AuditItem, AuditPrincipalKind, CredentialKind, CredentialStatus, ListCredentialStatus,
    MailPermissionScope, RemediationAction, RemediationKind, RiskLevel, ScopeMechanism,
    disable_sign_in_remediation, issue,
};
use azapptoolkit_core::identity::{SignInOutcome, TenantContext};
use azapptoolkit_core::models::{
    AppRole, Application, DirectoryObject, KeyCredential, Organization, PasswordCredential,
};
use azapptoolkit_dto::UiError;
use azapptoolkit_dto::applications::{
    ApplicationAuthenticationDto, ApplicationDetail, ApplicationListRowDto, DeletedAppDto,
    DeletedAppsDto, FederatedCredentialDto,
};
use azapptoolkit_dto::audit::AuditRunResult;
use azapptoolkit_dto::bulk::{BulkProgress, BulkStageCertOutcome, BulkStageCertResult};
use azapptoolkit_dto::config::{AuthConfigStatus, ConfigSource};
use azapptoolkit_dto::consent::{AppPermissionGrantDto, OAuth2GrantDto, TenantConsentPostureDto};
use azapptoolkit_dto::credentials::{CredentialRowDto, CredentialUsageDto};
use azapptoolkit_dto::diagnostics::{CacheStatsDto, SupportPaths};
use azapptoolkit_dto::enterprise_application::{
    AppAssignmentDto, AppRoleTargetKind, AppRolesView, ApplicationTemplateDto,
    EnterpriseApplicationDetail, EnterpriseApplicationDto, GalleryAppSummary,
    GallerySearchResultsDto, GroupMembershipDto, ProvisioningJobDto,
};
use azapptoolkit_dto::exchange::{ExchangeAccessResult, MailScopeEntry};
use azapptoolkit_dto::keyvault::{KeyVaultSweepProgress, KvSecretItemDto, KvSecretValueDto};
use azapptoolkit_dto::managed_identity::{
    AppRoleGrantDto, AzureRoleDto, AzureRolesResult, ManagedIdentityDto, MiSubtype,
};
use azapptoolkit_dto::permission_tester::{AccessVerdict, MailboxProbeProgress};
use azapptoolkit_dto::permissions::{
    CatalogResourceSummary, PermissionKind, ResolvedPermission, ResourcePermissions, RoleEntry,
};
use azapptoolkit_dto::readiness::{ReadinessItem, ReadinessReport, Verdict};
use azapptoolkit_dto::sharepoint::SiteSweepProgress;
use azapptoolkit_dto::sso::{
    CertStatus, MetadataProbeDto, RolloverPhase, SamlSsoSummary, SigningCertDto,
    SigningCertRolloverDto, SsoCertResult, SsoCertificateRowDto, SsoConfigDto, SsoSummary,
};
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};

/// A `UiError` with the given code and message (the error-path mock payload).
pub fn ui_error(code: &str, message: &str) -> UiError {
    UiError {
        code: code.to_string(),
        message: message.to_string(),
        retryable: false,
    }
}

/// The message the backend sends when a request stays throttled after its
/// retries (`GraphError::Throttled { retry_after_secs: Some(30) }` through
/// `UiError::from`). Pinned to the real Display by
/// `repo_invariants/ipc.rs::the_throttled_gui_fixture_is_the_backend_message`,
/// so the GUI tests render what an operator actually reads — kept on one line
/// so that pin can find the literal.
pub const THROTTLED_MESSAGE: &str =
    "throttled (429): the service is limiting requests. Wait 30 seconds, then try again.";

/// The throttled `UiError` exactly as the backend sends it: code `throttled`,
/// [`THROTTLED_MESSAGE`], retryable.
pub fn throttled_error() -> UiError {
    UiError {
        code: "throttled".to_string(),
        message: THROTTLED_MESSAGE.to_string(),
        retryable: true,
    }
}

/// A single App Registrations list row with sensible defaults; `id`/`display_name`
/// are the fields the list and its filter key off.
pub fn app_row(id: &str, display_name: &str) -> ApplicationListRowDto {
    ApplicationListRowDto {
        id: id.to_string(),
        app_id: format!("{id}-appid"),
        display_name: display_name.to_string(),
        sign_in_audience: Some("AzureADMyOrg".to_string()),
        publisher_domain: None,
        created_date_time: None,
        password_credential_count: 0,
        key_credential_count: 0,
        soonest_credential_expiry: None,
        credential_status: ListCredentialStatus::None,
        paired_service_principal_id: None,
    }
}

/// A list of App Registration rows from display names (object ids are derived).
pub fn apps(display_names: &[&str]) -> Vec<ApplicationListRowDto> {
    display_names
        .iter()
        .enumerate()
        .map(|(i, name)| app_row(&format!("obj-{i}"), name))
        .collect()
}

/// An empty App Registrations result (drives the empty state). Typed so callers
/// don't have to name the DTO.
pub fn no_apps() -> Vec<ApplicationListRowDto> {
    Vec::new()
}

/// A "configured" auth-config status (client/tenant IDs already set), so the
/// app shell proceeds past the first-run config screen.
pub fn configured() -> AuthConfigStatus {
    configured_from(ConfigSource::Settings)
}

/// [`configured`] with both IDs supplied by `source` — drives the Tenant
/// connection tab's "an env var / the build decides this" note.
pub fn configured_from(source: ConfigSource) -> AuthConfigStatus {
    AuthConfigStatus {
        configured: true,
        client_id: "11111111-1111-1111-1111-111111111111".to_string(),
        tenant_id: "22222222-2222-2222-2222-222222222222".to_string(),
        client_id_source: source,
        tenant_id_source: source,
        cloud: "Commercial (global)".to_string(),
        cloud_warning: None,
        settings_error: None,
    }
}

/// The signed-in tenant's organization (its display name shows in the nav user
/// block).
pub fn organization(display_name: &str) -> Organization {
    Organization {
        id: "22222222-2222-2222-2222-222222222222".to_string(),
        display_name: display_name.to_string(),
        verified_domains: Vec::new(),
    }
}

/// Wraps a tenant in the `sign_in` / `reauthenticate` return shape.
pub fn sign_in_outcome(tenant: TenantContext) -> SignInOutcome {
    SignInOutcome { tenant }
}

// ---------------- Enterprise applications ----------------

/// One Enterprise Application (service principal) list row.
pub fn enterprise_app(id: &str, display_name: &str) -> EnterpriseApplicationDto {
    EnterpriseApplicationDto {
        id: id.to_string(),
        app_id: format!("{id}-appid"),
        display_name: display_name.to_string(),
        account_enabled: Some(true),
        app_role_assignment_required: None,
        service_principal_type: Some("Application".to_string()),
        app_owner_organization_id: None,
        is_foreign_tenant: false,
        paired_app_registration_id: None,
        password_credentials: Vec::new(),
        key_credentials: Vec::new(),
        app_roles: Vec::new(),
        oauth2_permission_scopes: Vec::new(),
        created_date_time: None,
        tags: Vec::new(),
        disabled_by_microsoft_status: None,
        notes: None,
    }
}

pub fn enterprise_apps(display_names: &[&str]) -> Vec<EnterpriseApplicationDto> {
    display_names
        .iter()
        .enumerate()
        .map(|(i, name)| enterprise_app(&format!("sp-{i}"), name))
        .collect()
}

/// An Enterprise Application detail payload (service principal + owners).
pub fn enterprise_application_detail(id: &str, display_name: &str) -> EnterpriseApplicationDetail {
    EnterpriseApplicationDetail {
        service_principal: enterprise_app(id, display_name),
        owners: Vec::new(),
    }
}

// ---------------- Managed identities ----------------

pub fn managed_identity(id: &str, display_name: &str) -> ManagedIdentityDto {
    ManagedIdentityDto {
        id: id.to_string(),
        app_id: format!("{id}-appid"),
        display_name: display_name.to_string(),
        account_enabled: Some(true),
        mi_subtype: MiSubtype::UserAssigned,
    }
}

pub fn managed_identities(display_names: &[&str]) -> Vec<ManagedIdentityDto> {
    display_names
        .iter()
        .enumerate()
        .map(|(i, name)| managed_identity(&format!("mi-{i}"), name))
        .collect()
}

// ---------------- Readiness ----------------

/// A readiness report with one "have" item and one "missing" item, enough to
/// render the checklist and a remediation hint.
pub fn readiness_report() -> ReadinessReport {
    ReadinessReport {
        items: vec![
            ReadinessItem {
                key: "manage_apps".to_string(),
                plane: "entra".to_string(),
                plane_label: "Microsoft Entra".to_string(),
                label: "Manage app registrations".to_string(),
                description: "Create, update, and delete app registrations.".to_string(),
                role_verdict: Verdict::Have,
                role_detail: "Application Administrator".to_string(),
                scope_verdict: Verdict::Have,
                scope_detail: "Tenant-wide".to_string(),
                remediation: String::new(),
            },
            ReadinessItem {
                key: "key_vault".to_string(),
                plane: "azure".to_string(),
                plane_label: "Azure RBAC".to_string(),
                label: "Read Key Vault secrets".to_string(),
                description: "Browse and reveal Key Vault secrets.".to_string(),
                role_verdict: Verdict::Missing,
                role_detail: "Key Vault Secrets User not assigned".to_string(),
                scope_verdict: Verdict::Unknown,
                scope_detail: "Not evaluated".to_string(),
                remediation: "Assign the Key Vault Secrets User role.".to_string(),
            },
        ],
        directory_roles_indeterminate: false,
        directory_roles_error: None,
        pim_activation_url: Some(
            "https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/ActivationMenuBlade/~/aadmigratedroles"
                .to_string(),
        ),
    }
}

// ---------------- Application detail ----------------

/// A minimal but valid `ApplicationDetail`. `Application` derives `Default`, so
/// only the identifying fields are set; no service principal / owners / grants.
pub fn application_detail(object_id: &str, app_id: &str, display_name: &str) -> ApplicationDetail {
    ApplicationDetail {
        application: Application {
            id: object_id.to_string(),
            app_id: app_id.to_string(),
            display_name: display_name.to_string(),
            sign_in_audience: Some("AzureADMyOrg".to_string()),
            description: Some("Sample application shown in the live demo.".to_string()),
            ..Default::default()
        },
        service_principal: None,
        owners: Vec::new(),
        app_role_assignments: Vec::new(),
        oauth2_permission_grants: Vec::new(),
        resolved_permissions: Vec::new(),
        resolution_degraded: false,
    }
}

/// Authentication-tab settings (per-platform reply URLs + flow toggles). Both
/// commands are `invoke_result`, so nothing forced a fixture before — but the
/// GUI tests need the load to succeed (`reset()` restores `LoudReject`) and the
/// demo renders this tab.
pub fn application_authentication(
    web: &[&str],
    spa: &[&str],
    public_client: &[&str],
) -> ApplicationAuthenticationDto {
    ApplicationAuthenticationDto {
        web_redirect_uris: web.iter().map(|s| s.to_string()).collect(),
        spa_redirect_uris: spa.iter().map(|s| s.to_string()).collect(),
        public_client_redirect_uris: public_client.iter().map(|s| s.to_string()).collect(),
        logout_url: None,
        is_fallback_public_client: false,
        enable_access_token_issuance: false,
        enable_id_token_issuance: false,
    }
}

/// A GitHub Actions federated credential on an application. `subject: None`
/// is a flexible (claims-matching expression) credential, which has no subject.
pub fn federated_credential(name: &str, subject: Option<&str>) -> FederatedCredentialDto {
    FederatedCredentialDto {
        id: format!("fic-{name}"),
        name: name.to_string(),
        issuer: "https://token.actions.githubusercontent.com".to_string(),
        subject: subject.map(str::to_string),
        description: None,
        audiences: vec!["api://AzureADTokenExchange".to_string()],
    }
}

/// A SAML-configured enterprise app's SSO tab: identifiers, reply URLs, logout,
/// signing cert and notification recipients. Enough list-shaped fields to show
/// the SSO tab's editors doing real work in the demo. Carries the app-owner
/// summary and the (staged) rollover state the one read projects, as the real
/// `get_sso_config` does.
pub fn sso_config(object_id: &str, app_id: &str) -> SsoConfigDto {
    SsoConfigDto {
        object_id: object_id.to_string(),
        service_principal_id: object_id.to_string(),
        app_id: app_id.to_string(),
        sso_mode: Some("saml".to_string()),
        entity_id: Some("https://saml.contoso.com/sp".to_string()),
        identifier_uris: vec![
            "https://saml.contoso.com/sp".to_string(),
            "urn:contoso:saml:sp".to_string(),
        ],
        reply_urls: vec![
            "https://saml.contoso.com/acs".to_string(),
            "https://eu.saml.contoso.com/acs".to_string(),
        ],
        logout_url: Some("https://saml.contoso.com/slo".to_string()),
        redirect_uris: Vec::new(),
        spa_redirect_uris: Vec::new(),
        signing_cert_thumbprint: Some("A1B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
        signing_cert_expiry: Some(active_sso_cert_expiry_day()),
        notification_emails: vec!["identity-team@contoso.com".to_string()],
        claims_policy: None,
        claims_policy_id: None,
        claims_read_failed: false,
        claims_view: Some(default_claims_view()),
        // The demo app's posture is the healthy one: verification on, no weak
        // algorithms. The alert shapes are exercised by the gui tests, which
        // mutate this fixture — the demo shows what a live tenant typically
        // looks like, not its worst case.
        signed_requests_required: Some(true),
        allowed_weak_signature_algorithms: None,
        summary: Some(SsoSummary::Saml(saml_sso_summary(object_id, app_id))),
        rollover: Some(signing_cert_rollover(object_id, app_id)),
    }
}

/// An uncustomized SAML app's "Attributes & claims", as `get_sso_config`
/// projects it: Entra's default Name ID and additional claims, plus a security
/// group claim, so the demo shows both tables doing real work.
pub fn default_claims_view() -> azapptoolkit_dto::sso::ClaimsViewDto {
    use azapptoolkit_dto::sso::{
        ClaimRowDto, ClaimsSource, ClaimsViewDto, DEFAULT_NAME_ID_ATTRIBUTE,
        DEFAULT_NAME_ID_FORMAT, DEFAULT_SAML_CLAIMS,
    };
    let saml = || vec!["SAML".to_string()];
    let mut additional: Vec<ClaimRowDto> = DEFAULT_SAML_CLAIMS
        .iter()
        .map(|&(_, uri, attribute)| ClaimRowDto {
            name: uri.to_string(),
            token_types: saml(),
            value: format!("user.{attribute}"),
            detail: None,
        })
        .collect();
    additional.push(ClaimRowDto {
        name: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups".to_string(),
        token_types: saml(),
        value: "user.groups [SecurityGroup]".to_string(),
        detail: None,
    });
    ClaimsViewDto {
        source: ClaimsSource::Default,
        mapping_policy_name: None,
        portal_policy_overridden: false,
        portal_policy_unreadable: false,
        required: ClaimRowDto {
            name: "Unique User Identifier (Name ID)".to_string(),
            token_types: saml(),
            value: format!("user.{DEFAULT_NAME_ID_ATTRIBUTE}"),
            detail: Some(format!("[nameid-format:{DEFAULT_NAME_ID_FORMAT}]")),
        },
        additional,
    }
}

/// Days from today until the demo SAML app's ACTIVE signing certificate
/// expires. One offset behind every place that states it — the rollover's
/// active cert and activation deadline, the SSO tab's expiry, the owner
/// summary, and the board's "Contoso SSO Portal" row — so they agree with each
/// other and never age into the past.
const ACTIVE_SSO_CERT_END_DAYS: i64 = 215;

/// Days from today until the staged replacement certificate expires.
const STAGED_SSO_CERT_END_DAYS: i64 = 1000;

/// The active SSO certificate's expiry as the date-only string the SSO tab and
/// owner summary carry (`YYYY-MM-DD`).
fn active_sso_cert_expiry_day() -> String {
    crate::util::utc_date(
        days_from_now(ACTIVE_SSO_CERT_END_DAYS).expect("midnight always exists in UTC"),
    )
    .to_string()
}

/// A signing certificate for [`signing_cert_rollover`], dated relative to
/// today with `days_to_expiry` derived from its end date.
fn signing_cert(
    key_id: &str,
    thumbprint: &str,
    display_name: &str,
    (start_days, end_days): (i64, i64),
    is_active: bool,
    status: CertStatus,
) -> SigningCertDto {
    SigningCertDto {
        key_id: key_id.to_string(),
        thumbprint: thumbprint.to_string(),
        display_name: Some(display_name.to_string()),
        start_date_time: Some(rfc3339_days_from_now(start_days)),
        end_date_time: Some(rfc3339_days_from_now(end_days)),
        is_active,
        days_to_expiry: days_from_now(end_days).map(days_until),
        status,
    }
}

/// A signing-certificate rollover caught mid-flight: the active certificate
/// expiring in months, a staged replacement already published in federation
/// metadata, and the activation deadline that comes with it. Shows the panel in
/// the one state worth demonstrating — the other three phases are quiet.
///
/// Dated relative to today (see [`ACTIVE_SSO_CERT_END_DAYS`]): the deadline is
/// the active certificate's expiry, and a fixed one would eventually render a
/// "deadline" that has already passed.
pub fn signing_cert_rollover(service_principal_id: &str, app_id: &str) -> SigningCertRolloverDto {
    SigningCertRolloverDto {
        service_principal_id: service_principal_id.to_string(),
        app_id: app_id.to_string(),
        federation_metadata_url:
            "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/federationmetadata/2007-06/federationmetadata.xml?appid=app-demo"
                .to_string(),
        certs: vec![
            signing_cert(
                "key-staged",
                "FE09D8C7B6A5948372615F4E3D2C1B0A98765432",
                "CN=Contoso SSO 2029",
                (-10, STAGED_SSO_CERT_END_DAYS),
                false,
                CertStatus::Staged,
            ),
            signing_cert(
                "key-active",
                "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678",
                "CN=Contoso SSO",
                (-880, ACTIVE_SSO_CERT_END_DAYS),
                true,
                CertStatus::Active,
            ),
        ],
        active_thumbprint: Some("A1B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
        staged_thumbprint: Some("FE09D8C7B6A5948372615F4E3D2C1B0A98765432".to_string()),
        phase: RolloverPhase::Staged,
        auto_promote_deadline: Some(rfc3339_days_from_now(ACTIVE_SSO_CERT_END_DAYS)),
    }
}

/// The tenant-wide SSO certificate expiry board, showing the three states that
/// make the view worth opening: one expiring with a replacement already staged
/// (a click away), one expiring with nothing prepared AND nobody on the expiry
/// notifications — the shape that becomes an outage — and one healthy.
///
/// Expiries are relative to today with `days_to_expiry` derived from them, so
/// the date and the "days left" beside it always agree. The statuses stay
/// hand-set: the board's work queue keys off them.
pub fn sso_certificate_rows() -> Vec<SsoCertificateRowDto> {
    let end = |days: i64| Some(rfc3339_days_from_now(days));
    let left = |days: i64| days_from_now(days).map(days_until);
    vec![
        SsoCertificateRowDto {
            service_principal_id: "sp-payroll".to_string(),
            app_id: "app-payroll".to_string(),
            display_name: "Contoso Payroll".to_string(),
            thumbprint: Some("11B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
            end_date_time: end(15),
            days_to_expiry: left(15),
            status: CredentialStatus::ExpiringSoon,
            phase: RolloverPhase::Unconfigured,
            has_staged_replacement: false,
            notification_emails_configured: false,
        },
        SsoCertificateRowDto {
            service_principal_id: "sp-demo".to_string(),
            app_id: "app-demo".to_string(),
            display_name: "Contoso SSO Portal".to_string(),
            thumbprint: Some("A1B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
            end_date_time: end(ACTIVE_SSO_CERT_END_DAYS),
            days_to_expiry: left(ACTIVE_SSO_CERT_END_DAYS),
            status: CredentialStatus::Active,
            phase: RolloverPhase::Staged,
            has_staged_replacement: true,
            notification_emails_configured: true,
        },
        SsoCertificateRowDto {
            service_principal_id: "sp-expenses".to_string(),
            app_id: "app-expenses".to_string(),
            display_name: "Contoso Expenses".to_string(),
            thumbprint: Some("77B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
            end_date_time: end(551),
            days_to_expiry: left(551),
            status: CredentialStatus::Active,
            phase: RolloverPhase::Steady,
            has_staged_replacement: false,
            notification_emails_configured: true,
        },
    ]
}

/// A freshly staged certificate, as `stage_saml_signing_certificate` returns
/// it — public certificate included, since Graph hands that back exactly once.
pub fn staged_cert_result() -> SsoCertResult {
    SsoCertResult {
        thumbprint: "FE09D8C7B6A5948372615F4E3D2C1B0A98765432".to_string(),
        base64: Some("MIIC-demo-newly-staged-certificate-body".to_string()),
        expiry: Some(rfc3339_days_from_now(STAGED_SSO_CERT_END_DAYS)),
    }
}

/// A **steady** rollover: one valid active certificate, nothing staged. The
/// state most apps sit in, and the one where the panel must offer no activate
/// or revert action.
pub fn signing_cert_rollover_steady(
    service_principal_id: &str,
    app_id: &str,
) -> SigningCertRolloverDto {
    let mut roll = signing_cert_rollover(service_principal_id, app_id);
    roll.certs.retain(|c| c.is_active);
    roll.staged_thumbprint = None;
    roll.phase = RolloverPhase::Steady;
    // Nothing staged ⇒ no deadline: Entra only auto-promotes when there IS a
    // valid replacement waiting.
    roll.auto_promote_deadline = None;
    roll
}

/// A bulk staging run over the demo's work queue: one staged, one skipped
/// because it was already prepared. Shows both halves of the summary line.
pub fn bulk_stage_cert_result() -> BulkStageCertResult {
    BulkStageCertResult {
        outcomes: vec![
            BulkStageCertOutcome {
                object_id: "sp-payroll".to_string(),
                thumbprint: Some("22B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
                skipped: false,
                error: None,
            },
            BulkStageCertOutcome {
                object_id: "sp-demo".to_string(),
                thumbprint: None,
                skipped: true,
                error: None,
            },
        ],
        cancelled: false,
    }
}

/// A federation-metadata probe that found both certificates published — the
/// precondition for an app that polls metadata to roll over on its own.
pub fn metadata_probe() -> MetadataProbeDto {
    MetadataProbeDto {
        // Just now, like the button press it answers.
        fetched_at: (Timestamp::now() - SignedDuration::from_mins(5))
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
        signing_key_count: 2,
        published_certs: vec![
            "MIIC-demo-active-certificate-body".to_string(),
            "MIIC-demo-staged-certificate-body".to_string(),
        ],
        http_status: Some(200),
        error: None,
    }
}

/// The app-owner SAML summary the SSO tab renders under "Details for the
/// application owner". Deliberately carries no `signing_cert_base64`: the
/// public certificate is returned only right after creation or rotation, so an
/// existing app's summary never has one.
pub fn saml_sso_summary(object_id: &str, app_id: &str) -> SamlSsoSummary {
    SamlSsoSummary {
        object_id: object_id.to_string(),
        service_principal_id: object_id.to_string(),
        app_id: app_id.to_string(),
        entity_id_issuer: "https://sts.windows.net/00000000-0000-0000-0000-000000000000/"
            .to_string(),
        login_url: "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/saml2"
            .to_string(),
        logout_url: "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/saml2"
            .to_string(),
        federation_metadata_url:
            "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/federationmetadata/2007-06/federationmetadata.xml?appid=app-demo"
                .to_string(),
        sp_entity_id: "https://saml.contoso.com/sp".to_string(),
        reply_url: "https://saml.contoso.com/acs".to_string(),
        signing_cert_base64: None,
        signing_cert_thumbprint: Some("A1B2C3D4E5F60718293A4B5C6D7E8F9012345678".to_string()),
        signing_cert_expiry: Some(active_sso_cert_expiry_day()),
        claims_policy_id: None,
        warnings: Vec::new(),
    }
}

/// [`saml_sso_summary`] as `create_saml_sso_application` returns it when a
/// best-effort step (here: the custom claims) did not land — the app exists,
/// but the summary must not read as a clean success.
pub fn saml_sso_summary_partial(object_id: &str, app_id: &str) -> SamlSsoSummary {
    SamlSsoSummary {
        warnings: vec![
            "Custom claims were not applied: Insufficient privileges to complete the operation. \
             Open the app's SSO tab and select Save claims to retry."
                .into(),
        ],
        ..saml_sso_summary(object_id, app_id)
    }
}

// ---------------- Security audit ----------------

/// One audit row at `risk` carrying the given free-text `issues` (the home tiles
/// and audit facets key off issue prefixes from [`issue`]). Other fields take
/// benign defaults; callers mutate `credential_status` / `unused` as needed.
pub fn audit_item(name: &str, risk: RiskLevel, issues: &[String]) -> AuditItem {
    let risk_score = match risk {
        RiskLevel::Critical => 92,
        RiskLevel::High => 71,
        RiskLevel::Medium => 44,
        RiskLevel::Low => 12,
    };
    AuditItem {
        application_name: name.to_string(),
        app_id: format!("{name}-appid"),
        object_id: format!("obj-{name}"),
        created_date: None,
        publisher: None,
        sign_in_audience: Some("AzureADMyOrg".to_string()),
        risk_score,
        risk_level: risk,
        issues: issues.to_vec(),
        recommendations: Vec::new(),
        remediations: Vec::new(),
        credential_status: CredentialStatus::Active,
        permission_count: 3,
        service_principal_enabled: Some(true),
        days_since_created: Some(180),
        certificates: Vec::new(),
        secrets: Vec::new(),
        last_sign_in: None,
        unused: false,
        sign_in_report_available: true,
        principal_kind: AuditPrincipalKind::Application,
        app_owner_organization_id: None,
        sp_risk_state: None,
        sp_risk_level: None,
        unscopable_grants: Vec::new(),
        expired_grants: Vec::new(),
    }
}

/// A populated cached audit run spanning every severity + every finding group
/// the Security workbench renders (expired, org-wide mailbox/SharePoint,
/// redundant, ownership, unused, over-privileged, high-risk delegated,
/// SP-only, legacy Exchange Online grants, org-wide reach the toolkit can't
/// confine, and the scoped/healthy counterparts), so the Home posture tile and
/// every findings group light up. Per-row Fix remediations are attached where
/// the finding has one (the mutations stay unmocked in the demo and degrade to
/// the demo-unsupported toast).
///
/// The permission, credential and site names each finding cites match what the
/// demo catalog (`demo::catalog`) gives the same app, so a visitor who opens
/// the finding sees the thing it names. The ids are this module's synthetic
/// `obj-<name>`; the demo re-keys them onto its catalog ids.
pub fn audit_run_result() -> AuditRunResult {
    let mut over_privileged = audit_item(
        "Contoso CRM",
        RiskLevel::Critical,
        &[format!(
            "{} Application.ReadWrite.All",
            issue::HIGH_RISK_APP_PERMS
        )],
    );
    over_privileged.credential_status = CredentialStatus::Expired;
    over_privileged.remediations = vec![RemediationAction {
        kind: RemediationKind::RemoveExpiredCredentials,
        label: "Remove 1 expired credential".to_string(),
        detail: "Removes: crm-legacy-secret".to_string(),
        targets: Vec::new(),
    }];

    let mut mailbox = audit_item(
        "Fabrikam Mail Sync",
        RiskLevel::High,
        &[issue::ORG_WIDE_MAILBOX.to_string()],
    );
    mailbox.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeMailboxAccess,
        label: "Scope 1 mailbox permission to specific mailboxes".to_string(),
        detail: "Confines via Exchange RBAC: Mail.ReadWrite".to_string(),
        targets: vec!["Mail.ReadWrite".to_string()],
    }];
    let mut sharepoint = audit_item(
        "Northwind SharePoint Bot",
        RiskLevel::High,
        &[issue::ORG_WIDE_SHAREPOINT.to_string()],
    );
    sharepoint.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeSharePointAccess,
        label: "Restrict 1 SharePoint permission to selected sites".to_string(),
        detail: "Converts to Sites.Selected: Sites.FullControl.All".to_string(),
        targets: vec!["Sites.FullControl.All".to_string()],
    }];
    let mut redundant = audit_item(
        "Trey Research Sync",
        RiskLevel::Medium,
        &[format!(
            "{} Mail.Read (covered by Mail.ReadWrite)",
            issue::REDUNDANT_APP_PERMS
        )],
    );
    redundant.remediations = vec![RemediationAction {
        kind: RemediationKind::RemoveRedundantPermissions,
        label: "Remove 1 redundant permission".to_string(),
        detail: "Removes: Mail.Read".to_string(),
        targets: vec!["Mail.Read".to_string()],
    }];
    let delegated = audit_item(
        "Woodgrove Portal",
        RiskLevel::Medium,
        &[format!(
            "{} Directory.AccessAsUser.All",
            issue::HIGH_RISK_DELEGATED_PERMS
        )],
    );
    // A foreign-tenant enterprise app (no local app registration) — exercises
    // the no_local_app group, its non-selectable rows, and the SP-only scope
    // Fix routing.
    let mut foreign_sp = audit_item(
        "Fourth Coffee Connector",
        RiskLevel::High,
        &[
            format!("{} Mail.Read", issue::ORG_WIDE_MAILBOX),
            format!("{} User Administrator", issue::PRIVILEGED_DIRECTORY_ROLES),
            format!(
                "{} Helpdesk Administrator (Finance)",
                issue::UNIT_LIMITED_ADMIN_ROLES
            ),
        ],
    );
    foreign_sp.principal_kind = AuditPrincipalKind::ServicePrincipal;
    foreign_sp.remediations = vec![RemediationAction {
        kind: RemediationKind::ScopeMailboxAccess,
        label: "Scope 1 mailbox permission to specific mailboxes".to_string(),
        detail: "Confines via Exchange RBAC: Mail.Read".to_string(),
        targets: vec!["Mail.Read".to_string()],
    }];

    let mut no_owners = audit_item(
        "Adventure Works API",
        RiskLevel::Medium,
        &[issue::NO_OWNERS.to_string()],
    );
    no_owners.unused = true;
    // The ownership + unused fixes light up in the demo (the mutations they
    // invoke stay unmocked and degrade to the demo-unsupported toast).
    no_owners.remediations = vec![
        RemediationAction {
            kind: RemediationKind::AddOwner,
            label: "Add an owner".to_string(),
            detail: "No owners assigned — ownership/accountability gap".to_string(),
            targets: Vec::new(),
        },
        disable_sign_in_remediation(),
    ];

    let mut single_owner = audit_item(
        "Tailspin Reporting",
        RiskLevel::Medium,
        &[issue::SINGLE_OWNER.to_string()],
    );
    single_owner.remediations = vec![RemediationAction {
        kind: RemediationKind::AddOwner,
        label: "Add a second owner".to_string(),
        detail: "Single owner — vulnerable to owner departure".to_string(),
        targets: Vec::new(),
    }];
    let second_over = audit_item(
        "Wingtip Toys Connector",
        RiskLevel::Medium,
        &[
            format!("{} Directory.ReadWrite.All", issue::HIGH_RISK_APP_PERMS),
            format!(
                "{} secret \"wingtip-sync\" with key ID 7c1f5f0e-3b52-4a0e-9d52-2f1b8f0c6a41 (no expiry)",
                issue::DIRECT_SP_CREDENTIALS
            ),
        ],
    );
    // Scoped (well-configured) counterparts to the org-wide findings above —
    // demonstrate mailbox access confined via Exchange RBAC and SharePoint
    // confined to selected sites. The `issues` strings carry the
    // `SCOPED_VIA_RBAC` / `SCOPED_SHAREPOINT` markers the audit facets key off.
    let scoped_mailbox = audit_item(
        "Margie's Travel Portal",
        RiskLevel::Low,
        &["Mailbox access scoped via RBAC for Applications: Mail.Read".to_string()],
    );
    let scoped_sharepoint = audit_item(
        "Alpine Ski House Booking",
        RiskLevel::Low,
        &["SharePoint access scoped to selected sites: Sites.Selected".to_string()],
    );

    // Confined — but by the deprecated Application Access Policy, so it lands in
    // the legacy-scoping finding (NOT the healthy scoped group) and carries the
    // migrate-to-RBAC fix.
    let mut legacy_scoped = audit_item(
        "Coho Winery Mailer",
        RiskLevel::Medium,
        &[format!("{}: Mail.Read", issue::LEGACY_MAILBOX_POLICY)],
    );
    legacy_scoped.remediations = vec![RemediationAction {
        kind: RemediationKind::MigrateApplicationAccessPolicy,
        label: "Migrate to RBAC for Applications".to_string(),
        detail: "Replaces the legacy policy confining 1 permission: Mail.Read".to_string(),
        targets: vec!["Mail.Read".to_string()],
    }];

    // Org-wide reach the toolkit can't confine — advisory findings with no
    // Fix: a legacy Office 365 Exchange Online mail grant (advice: remove it)
    // and Sites.* on Office 365 SharePoint Online (advice: review / re-declare
    // on Microsoft Graph).
    let legacy_exo = audit_item(
        "Lamna Mail Reader",
        RiskLevel::Medium,
        &[format!("{}: Mail.Read", issue::UNSCOPABLE_LEGACY_MAILBOX)],
    );
    let unconfinable_spo = audit_item(
        "Relecloud Records Archive",
        RiskLevel::High,
        &[format!(
            "{}: Sites.Read.All",
            issue::UNCONFINABLE_SHAREPOINT
        )],
    );

    let clean_a = audit_item("Proseware Sync", RiskLevel::Low, &[]);
    let clean_b = audit_item("Litware Analytics", RiskLevel::Low, &[]);

    AuditRunResult {
        tenant_id: "demo-tenant".to_string(),
        total_apps: 16,
        items: vec![
            over_privileged,
            mailbox,
            sharepoint,
            redundant,
            delegated,
            foreign_sp,
            no_owners,
            single_owner,
            second_over,
            legacy_scoped,
            legacy_exo,
            unconfinable_spo,
            scoped_mailbox,
            scoped_sharepoint,
            clean_a,
            clean_b,
        ],
        cancelled: false,
        sign_in_report_available: true,
        sign_in_consent_required: false,
        // The shared fixture states "policy unknown" — the Pages demo opts
        // into a visible 90-day cap (demo::audit_run), and tests opt into
        // whatever their assertions need.
        credential_policy_available: false,
        credential_policy_max_days: None,
        truncated: false,
        // The demo tenant is a fully-covered run — the coverage-gap banner is a
        // real-failure surface, and showing it here would misrepresent the
        // findings below it as incomplete.
        degraded: Vec::new(),
        // Relative to "now" rather than a fixed date, so the demo renders a
        // plausible "Scanned 12 min ago" forever instead of aging into
        // "Scanned 400 days ago" the year after it was written.
        completed_at: Some((Timestamp::now() - SignedDuration::from_mins(12)).to_string()),
        // Fully covered, like the rest of the demo run.
        mailbox_scoping_resolved: true,
        unmatched_risky_principals: 0,
        directory_roles_unavailable: false,
    }
}

// ---------------- Credential expiry ----------------

pub fn credential_row(
    app: &str,
    name: &str,
    kind: CredentialKind,
    days_to_expiry: Option<i64>,
    status: CredentialStatus,
) -> CredentialRowDto {
    CredentialRowDto {
        app_object_id: format!("obj-{app}"),
        app_id: format!("{app}-appid"),
        app_display_name: app.to_string(),
        credential_name: name.to_string(),
        kind,
        start_date_time: None,
        end_date_time: None,
        days_to_expiry,
        status,
    }
}

/// A credential-expiry list spanning expired / ≤7-day / ≤30-day / healthy, so the
/// Home Credential-Health tile shows non-zero counts in each bucket.
pub fn credential_expirations() -> Vec<CredentialRowDto> {
    vec![
        credential_row(
            "Contoso CRM",
            "client-secret",
            CredentialKind::Secret,
            Some(-12),
            CredentialStatus::Expired,
        ),
        credential_row(
            "Fabrikam Mail Sync",
            "rotation-key",
            CredentialKind::Secret,
            Some(3),
            CredentialStatus::ExpiringSoon,
        ),
        credential_row(
            "Tailspin Reporting",
            "signing-cert-2024",
            CredentialKind::Certificate,
            Some(21),
            CredentialStatus::ExpiringSoon,
        ),
        credential_row(
            "Wingtip Toys Connector",
            "legacy-secret",
            CredentialKind::Secret,
            Some(190),
            CredentialStatus::Active,
        ),
    ]
}

/// A tenant-wide last-used answer where the report read fine but holds no
/// rows: the Credentials tab renders every Last-used cell as the unknown "—".
/// Tests that mount the tab to exercise something else pin the healthy path
/// (report available) so the column must not read as degraded — an unmocked
/// command would reject instead, and the tab would show its "unavailable"
/// notice instead.
pub fn credential_usage_empty() -> CredentialUsageDto {
    CredentialUsageDto {
        available: true,
        rows: Vec::new(),
    }
}

/// The Credentials tab's secret-lifetime policy answer for tests that mount
/// the tab to exercise something else: policy **unknown** (the honest default
/// — no `Policy.Read.All`), which renders no Callout and no markers, exactly
/// as the real tab degrades. Tests stay on the silent path instead of
/// accidentally pinning the policy surface.
pub fn credential_policy_unknown() -> azapptoolkit_dto::credentials::AppCredentialPolicyDto {
    azapptoolkit_dto::credentials::AppCredentialPolicyDto::default()
}

/// A readable policy capping this app's secrets at `cap_days`, optionally
/// naming the assigned override(s) (what the Callout must name).
pub fn credential_policy_cap(
    cap_days: i64,
    names: &[&str],
) -> azapptoolkit_dto::credentials::AppCredentialPolicyDto {
    azapptoolkit_dto::credentials::AppCredentialPolicyDto {
        available: true,
        effective_cap_days: Some(cap_days),
        custom_policy_names: names.iter().map(|n| n.to_string()).collect(),
    }
}

// ---------------- Key Vault ----------------

pub fn kv_secret_item(name: &str) -> KvSecretItemDto {
    KvSecretItemDto {
        name: name.to_string(),
        id: format!("https://myvault.vault.azure.net/secrets/{name}"),
        enabled: Some(true),
        expires: None,
        content_type: None,
        managed: None,
    }
}

/// A certificate-backed secret entry (Key Vault's `managed: true`) — listed
/// like a secret but not a writable one; the browser badges it.
pub fn kv_managed_secret_item(name: &str) -> KvSecretItemDto {
    KvSecretItemDto {
        managed: Some(true),
        ..kv_secret_item(name)
    }
}

pub fn kv_secrets(names: &[&str]) -> Vec<KvSecretItemDto> {
    names.iter().map(|n| kv_secret_item(n)).collect()
}

pub fn kv_secret_value(name: &str, value: &str) -> KvSecretValueDto {
    KvSecretValueDto {
        name: name.to_string(),
        value: value.to_string(),
        content_type: None,
        expires: None,
    }
}

// ---------------- Diagnostics ----------------

/// Plausible cache hit/miss counters + TTL config for the Cache diagnostics
/// dialog (an infallible `invoke`, so it must resolve in the demo).
pub fn cache_stats() -> CacheStatsDto {
    CacheStatsDto {
        service_principal_hits: 128,
        service_principal_misses: 12,
        permissions_hits: 64,
        permissions_misses: 8,
        audit_hits: 4,
        audit_misses: 1,
        lists_hits: 32,
        lists_misses: 5,
        enabled: true,
        service_principal_ttl_secs: 300,
        permissions_ttl_secs: 3600,
        audit_ttl_secs: 600,
        lists_ttl_secs: 120,
        max_cache_size: 512,
    }
}

/// Where a (Windows) install keeps its logs and settings file — the Settings
/// tab, config screen, sign-in card and update splash show these.
pub fn support_paths() -> SupportPaths {
    SupportPaths {
        log_dir: r"C:\Users\alex\AppData\Local\azapptoolkit\logs".to_string(),
        settings_file: r"C:\Users\alex\AppData\Roaming\azapptoolkit\settings.json".to_string(),
    }
}

// ---------------- Progress payloads (streamed events) ----------------

pub fn bulk_progress(done: usize, total: usize) -> BulkProgress {
    BulkProgress {
        done,
        total,
        current_app: None,
        cancelled: false,
        in_flight_cap: None,
    }
}

/// A backup-progress event carrying the adaptive concurrency cap — drives the DR
/// view's progress bar and (when the cap drops below its peak) its back-off notice.
pub fn backup_progress(done: usize, total: usize, in_flight_cap: usize) -> BulkProgress {
    BulkProgress {
        done,
        total,
        current_app: None,
        cancelled: false,
        in_flight_cap: Some(in_flight_cap),
    }
}

/// One `Sites.Selected` grant as the tenant site sweep records it: `app_id`'s
/// access to the `site` collection with `roles`. The demo builds its sweep
/// from these and projects each app's slice with `AppSiteAccessDto::from_sweep`
/// — the backend's single projection — rather than hand-building the slice.
pub fn site_grant_row(
    app_id: &str,
    app_display_name: &str,
    site: &str,
    roles: &[&str],
) -> azapptoolkit_dto::sharepoint::SiteAppGrantRow {
    azapptoolkit_dto::sharepoint::SiteAppGrantRow {
        site_id: format!("contoso.sharepoint.com,{}", guid(site)),
        site_display_name: Some(site.to_string()),
        site_url: Some(format!("https://contoso.sharepoint.com/sites/{site}")),
        permission_id: guid(&format!("{app_id}:{site}")),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        app_id: Some(app_id.to_string()),
        app_display_name: Some(app_display_name.to_string()),
    }
}

/// A complete (nothing failed, cancelled or truncated) tenant site sweep over
/// `total_sites` sites that found `rows`.
pub fn site_sweep(
    tenant_id: &str,
    total_sites: usize,
    rows: Vec<azapptoolkit_dto::sharepoint::SiteAppGrantRow>,
) -> azapptoolkit_dto::sharepoint::SiteSweepResult {
    azapptoolkit_dto::sharepoint::SiteSweepResult {
        tenant_id: tenant_id.to_string(),
        total_sites,
        sites_scanned: total_sites,
        sites_failed: 0,
        rows,
        cancelled: false,
        truncated: false,
    }
}

/// A resolved SharePoint resource for the demo's "Grant access" wizard.
///
/// Classifies from the URL's own shape so the demo shows the real distinction:
/// a bare site resolves as a site (which a `Files.*` scope must reject), one
/// segment below it as a library, deeper as a folder. A path ending in a
/// file extension resolves as a file.
pub fn sharepoint_resource_ref(url: &str) -> azapptoolkit_dto::sharepoint::SharePointResourceRef {
    use azapptoolkit_core::scoping::SelectedScopeLevel;
    use azapptoolkit_dto::sharepoint::SharePointResourceRef;

    let path = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split(['?', '#'])
        .next()
        .unwrap_or(url);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // host / "sites" / <name> is the site collection; anything after it is
    // library, then folders, then possibly a file.
    let below: Vec<&str> = segs.iter().skip(3).copied().collect();
    let last = below.last().copied().unwrap_or_default();
    let looks_like_file = last.contains('.') && !last.ends_with('/');
    let level = match below.len() {
        0 => SelectedScopeLevel::Site,
        1 => SelectedScopeLevel::List,
        _ => SelectedScopeLevel::File,
    };
    let site_name = segs.get(2).copied().unwrap_or("Finance").to_string();
    let display_path = std::iter::once(site_name.as_str())
        .chain(below.iter().copied())
        .collect::<Vec<_>>()
        .join(" / ")
        .replace("%20", " ");

    SharePointResourceRef {
        level,
        site_id: format!("contoso.sharepoint.com,{}", guid(&site_name)),
        site_url: Some(format!("https://contoso.sharepoint.com/sites/{site_name}")),
        site_name: Some(site_name),
        list_id: (level != SelectedScopeLevel::Site)
            .then(|| guid(below.first().unwrap_or(&"Documents"))),
        list_name: below.first().map(|l| l.replace("%20", " ")),
        item_id: (level == SelectedScopeLevel::File).then(|| guid(last)),
        drive_id: (level != SelectedScopeLevel::Site).then(|| guid("drive")),
        is_folder: level == SelectedScopeLevel::File && !looks_like_file,
        display_path,
        input_url: url.to_string(),
    }
}

pub fn site_sweep_progress(done: usize, total: usize) -> SiteSweepProgress {
    SiteSweepProgress {
        done,
        total,
        current_site: None,
        cancelled: false,
    }
}

pub fn keyvault_sweep_progress(done: usize, total: usize) -> KeyVaultSweepProgress {
    KeyVaultSweepProgress {
        done,
        total,
        current_vault: None,
        cancelled: false,
    }
}

pub fn mailbox_probe_progress(done: usize, total: usize) -> MailboxProbeProgress {
    MailboxProbeProgress {
        done,
        total,
        current_app: None,
        cancelled: false,
    }
}

// ---------------- App-registration detail tabs & resource lookups ----------------

/// An app registration's "Expose an API" state: the `api://<appId>` identifier
/// and one enabled, user-consentable delegated scope per value in `scopes`.
pub fn expose_api(app_id: &str, scopes: &[&str]) -> azapptoolkit_dto::expose_api::ExposeApiDto {
    use azapptoolkit_core::models::OAuth2PermissionScope;
    azapptoolkit_dto::expose_api::ExposeApiDto {
        identifier_uris: vec![format!("api://{app_id}")],
        scopes: scopes
            .iter()
            .map(|value| OAuth2PermissionScope {
                id: guid(&format!("{app_id}:scope:{value}")),
                value: (*value).to_string(),
                admin_consent_display_name: Some(format!("{value} (admin)")),
                admin_consent_description: Some(format!(
                    "Allows the app to call this API as the signed-in user ({value})."
                )),
                user_consent_display_name: None,
                user_consent_description: None,
                r#type: Some("User".to_string()),
                is_enabled: Some(true),
            })
            .collect(),
        pre_authorized_applications: Vec::new(),
        client_display_names: Default::default(),
    }
}

/// One Conditional Access policy as the Conditional Access tab lists it.
pub fn conditional_access_policy(
    display_name: &str,
    state: &str,
    applies_reason: &str,
    grant_controls: &[&str],
) -> azapptoolkit_dto::conditional_access::ConditionalAccessPolicyDto {
    azapptoolkit_dto::conditional_access::ConditionalAccessPolicyDto {
        id: guid(&format!("ca:{display_name}")),
        display_name: display_name.to_string(),
        state: state.to_string(),
        applies_reason: applies_reason.to_string(),
        workload_clients: false,
        filter_may_exempt: false,
        grant_controls: grant_controls.iter().map(|c| c.to_string()).collect(),
        grant_operator: Some("OR".to_string()),
    }
}

/// One client-axis (workload-identity) policy for the demo: it gates this
/// app's service principal signing in *elsewhere*, which is the case the
/// resource-only view used to drop.
pub fn conditional_access_policy_wi(
    display_name: &str,
    state: &str,
    applies_reason: &str,
    grant_controls: &[&str],
) -> azapptoolkit_dto::conditional_access::ConditionalAccessPolicyDto {
    azapptoolkit_dto::conditional_access::ConditionalAccessPolicyDto {
        workload_clients: true,
        ..conditional_access_policy(display_name, state, applies_reason, grant_controls)
    }
}

/// The tenant's sample Conditional Access policies: an enforced MFA baseline,
/// a legacy-auth block, a report-only policy that only *may* apply, and a
/// workload-identity client-axis block.
pub fn conditional_access_policies()
-> Vec<azapptoolkit_dto::conditional_access::ConditionalAccessPolicyDto> {
    vec![
        conditional_access_policy("Require MFA for all users", "enabled", "all", &["mfa"]),
        conditional_access_policy("Block legacy authentication", "enabled", "all", &["block"]),
        conditional_access_policy_wi(
            "Block workload-identity sign-ins to storage",
            "enabled",
            "sp",
            &["block"],
        ),
        conditional_access_policy(
            "Admin portals need a compliant device",
            "enabledForReportingButNotEnforced",
            "adminPortals",
            &["compliantDevice"],
        ),
    ]
}

/// One directory-audit entry for the Activity tab, `days_ago` days back.
pub fn activity_log_item(
    activity: &str,
    days_ago: i64,
    initiated_by: &str,
    modified: &[(&str, Option<&str>, Option<&str>)],
) -> azapptoolkit_dto::activity::ActivityLogItem {
    use azapptoolkit_dto::activity::{ActivityLogItem, ModifiedPropertyDto};
    ActivityLogItem {
        id: guid(&format!("audit:{activity}:{days_ago}")),
        activity: activity.to_string(),
        activity_date_time: Some(Timestamp::now() - SignedDuration::from_hours(days_ago * 24)),
        category: Some("ApplicationManagement".to_string()),
        result: Some("success".to_string()),
        result_reason: None,
        initiated_by: initiated_by.to_string(),
        target_summary: "This application".to_string(),
        modified_properties: modified
            .iter()
            .map(|(name, old, new)| ModifiedPropertyDto {
                name: (*name).to_string(),
                old_value: old.map(str::to_string),
                new_value: new.map(str::to_string),
            })
            .collect(),
    }
}

/// Recent directory changes for the Activity tab.
pub fn directory_audits() -> Vec<azapptoolkit_dto::activity::ActivityLogItem> {
    vec![
        activity_log_item(
            "Update application – Certificates and secrets management",
            2,
            "alex.johnson@contoso.onmicrosoft.com",
            &[("KeyDescription", None, Some("[\"prod-secret\"]"))],
        ),
        activity_log_item(
            "Add owner to application",
            9,
            "admin@contoso.onmicrosoft.com",
            &[],
        ),
        activity_log_item(
            "Update application",
            23,
            "sam.patel@contoso.onmicrosoft.com",
            &[("Notes", Some("\"\""), Some("\"Rotate quarterly\""))],
        ),
    ]
}

/// A readable sign-in report whose latest entry for the app is `last`
/// (`None` = the report holds no sign-in for it — the "unused" signal).
pub fn sign_in_activity(last: Option<Timestamp>) -> azapptoolkit_dto::activity::SignInActivityDto {
    azapptoolkit_dto::activity::SignInActivityDto {
        available: true,
        consent_required: false,
        last_sign_in_date_time: last,
        message: None,
    }
}

/// The granted-vs-used Graph activity summary for `app_id` over `days`, from a
/// sample Log Analytics workspace: a few small call patterns, recently seen.
pub fn graph_usage(app_id: &str, days: u32) -> azapptoolkit_dto::usage::GraphUsageResult {
    use azapptoolkit_dto::usage::{GraphUsageResult, GraphUsageRow};
    let row = |method: &str, path: &str, count: u64, hours_ago: i64| GraphUsageRow {
        method: method.to_string(),
        path: path.to_string(),
        count,
        last_seen: Some(
            (Timestamp::now() - SignedDuration::from_hours(hours_ago))
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        ),
    };
    GraphUsageResult {
        app_id: app_id.to_string(),
        days,
        workspace_name: "law-contoso-prod".to_string(),
        rows: vec![
            row("GET", "/v1.0/users", 412, 3),
            row("GET", "/v1.0/users/{id}", 1_870, 1),
            row("GET", "/v1.0/groups/{id}/members", 96, 26),
        ],
        truncated: false,
    }
}

/// An Exchange management-role assignment granting `role` confined to the
/// management scope `scope_name` (the RBAC-for-Applications pair).
pub fn exchange_role_assignment(
    role: &str,
    scope_name: &str,
) -> azapptoolkit_dto::exchange::ExchangeRoleAssignmentDto {
    let name = format!("{role}-{scope_name}");
    azapptoolkit_dto::exchange::ExchangeRoleAssignmentDto {
        identity: Some(name.clone()),
        name: Some(name),
        role: Some(role.to_string()),
        custom_resource_scope: Some(scope_name.to_string()),
        recipient_write_scope: None,
        custom_recipient_write_scope: None,
        recipient_administrative_unit_scope: None,
    }
}

/// The toolkit-managed Exchange scope group named `group_name`: created with
/// `members` (display names; mailboxes are derived), or not created yet.
pub fn exchange_scope_group(
    group_name: &str,
    exists: bool,
    members: &[&str],
) -> azapptoolkit_dto::exchange::ExchangeScopeGroupDto {
    use azapptoolkit_dto::exchange::{ExchangeGroupMemberDto, ExchangeScopeGroupDto};
    ExchangeScopeGroupDto {
        group_name: group_name.to_string(),
        exists,
        primary_smtp_address: exists.then(|| format!("{group_name}@contoso.onmicrosoft.com")),
        distinguished_name: exists.then(|| {
            format!("CN={group_name},OU=contoso.onmicrosoft.com,OU=Microsoft Exchange Hosted Organizations,DC=EURPR01A001,DC=prod,DC=outlook,DC=com")
        }),
        members: members
            .iter()
            .map(|name| ExchangeGroupMemberDto {
                display_name: Some((*name).to_string()),
                primary_smtp_address: Some(format!(
                    "{}@contoso.com",
                    name.to_lowercase().replace(' ', ".")
                )),
                recipient_type: Some("UserMailbox".to_string()),
            })
            .collect(),
    }
}

/// One Azure RBAC role assignment on a Key Vault, as the tenant sweep records
/// it. `inherited` = made on an ancestor (here, the vault's resource group).
pub fn key_vault_access_row(
    vault: &str,
    role_name: &str,
    principal_display_name: &str,
    principal_id: &str,
    high_privilege: bool,
    inherited: bool,
) -> azapptoolkit_dto::keyvault::KeyVaultAccessRow {
    let vault_id = format!(
        "/subscriptions/{}/resourceGroups/rg-prod/providers/Microsoft.KeyVault/vaults/{vault}",
        guid("sub")
    );
    let scope = if inherited {
        format!("/subscriptions/{}/resourceGroups/rg-prod", guid("sub"))
    } else {
        vault_id.clone()
    };
    azapptoolkit_dto::keyvault::KeyVaultAccessRow {
        vault_id,
        vault_name: Some(vault.to_string()),
        scope,
        role_name: role_name.to_string(),
        principal_id: principal_id.to_string(),
        principal_type: Some("ServicePrincipal".to_string()),
        principal_display_name: Some(principal_display_name.to_string()),
        high_privilege,
        inherited,
    }
}

/// A complete Key Vault sweep over `vaults` that found `rows`.
pub fn key_vault_access(
    tenant_id: &str,
    vaults: usize,
    rows: Vec<azapptoolkit_dto::keyvault::KeyVaultAccessRow>,
) -> azapptoolkit_dto::keyvault::KeyVaultSweepResult {
    azapptoolkit_dto::keyvault::KeyVaultSweepResult {
        tenant_id: tenant_id.to_string(),
        total_vaults: vaults,
        vaults_scanned: vaults,
        vaults_failed: 0,
        vaults_access_policy_mode: 0,
        rows,
        cancelled: false,
    }
}

/// One principal's verdict against a probed mailbox (the mailbox reverse
/// lookup).
pub fn mailbox_reacher_row(
    app_id: &str,
    object_id: &str,
    display_name: &str,
    held_permissions: &[&str],
    verdict: AccessVerdict,
    roles: &[&str],
) -> azapptoolkit_dto::permission_tester::MailboxReacherRow {
    azapptoolkit_dto::permission_tester::MailboxReacherRow {
        app_id: app_id.to_string(),
        principal_id: guid(&format!("{display_name}:sp")),
        display_name: Some(display_name.to_string()),
        held_permissions: held_permissions.iter().map(|p| p.to_string()).collect(),
        verdict,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        detail: None,
        principal_kind: AuditPrincipalKind::Application,
        object_id: object_id.to_string(),
    }
}

/// A `global_search` result carrying only `app_registrations` hits (synthetic
/// ids/appIds), with no enterprise/MI hits — for the top-bar search dropdown.
///
/// Every match fits on screen here: the per-kind total equals the row count and
/// the corpus is whole, so the dropdown renders no "N of M" footer and no
/// index-cap notice. Both of those need a *capped* result to show up, which is
/// what `global_search_capped` below builds. `tests/gui/global_search.rs`
/// asserts that absence against this fixture.
pub fn global_search_apps(display_names: &[&str]) -> azapptoolkit_dto::search::GlobalSearchResults {
    azapptoolkit_dto::search::GlobalSearchResults {
        query: String::new(),
        looked_up_as_guid: false,
        app_registrations: display_names
            .iter()
            .enumerate()
            .map(|(i, n)| azapptoolkit_dto::search::SearchHit {
                id: format!("obj-{i}"),
                app_id: Some(format!("app-{i}")),
                display_name: (*n).to_string(),
            })
            .collect(),
        enterprise_apps: Vec::new(),
        managed_identities: Vec::new(),
        app_registrations_total: display_names.len(),
        enterprise_apps_total: 0,
        managed_identities_total: 0,
        corpus_truncated: false,
        corpus_cap: 10_000,
        lookup_degraded: false,
    }
}

/// [`global_search_apps`] on a tenant the search could not fully see: the
/// app-registration bucket matched `total` rows but only these are returned,
/// and the service-principal index behind the corpus truncated.
///
/// The two states a dropdown can only render dishonestly without them — a capped
/// group presented as the whole answer, and a result set filtered from a partial
/// directory — so they get a fixture rather than being reachable only against a
/// >10 000-principal tenant.
///
/// Rendered by
/// `gui::global_search::a_capped_result_renders_the_group_footer_and_the_cap_notice`.
pub fn global_search_capped(
    display_names: &[&str],
    total: usize,
) -> azapptoolkit_dto::search::GlobalSearchResults {
    azapptoolkit_dto::search::GlobalSearchResults {
        app_registrations_total: total,
        corpus_truncated: true,
        ..global_search_apps(display_names)
    }
}

/// A GUID search whose exact lookups did not all answer (throttled, forbidden,
/// a network error): every bucket is empty, yet that is NOT "no such object".
/// Rendered by
/// `gui::global_search::a_failed_guid_lookup_warns_instead_of_reading_as_no_match`.
pub fn global_search_lookup_degraded() -> azapptoolkit_dto::search::GlobalSearchResults {
    azapptoolkit_dto::search::GlobalSearchResults {
        looked_up_as_guid: true,
        lookup_degraded: true,
        ..global_search_apps(&[])
    }
}

// ---------------- Permission picker (catalog) ----------------

/// Microsoft Graph's well-known first-party appId — the picker's default
/// resource, and the one most mail/`Sites.*` permissions live on.
pub const MICROSOFT_GRAPH_APP_ID: &str = "00000003-0000-0000-c000-000000000000";

/// The legacy **Office 365 Exchange Online** appId — the other resource Exchange
/// scoping covers, via its EWS `full_access_as_app` scope.
pub const OFFICE365_EXCHANGE_ONLINE_APP_ID: &str = "00000002-0000-0ff1-ce00-000000000000";

/// The Microsoft Graph entry for the picker's resource dropdown.
pub fn graph_resource_summary() -> CatalogResourceSummary {
    CatalogResourceSummary {
        app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
        display_name: "Microsoft Graph".to_string(),
        role_count: 1,
        scope_count: 0,
    }
}

/// A `ResourcePermissions` for Microsoft Graph exposing the given application
/// permissions (app roles) by value — each with
/// `allowed_member_types = ["Application"]` so the managed-identity picker
/// (`ApplicationOnly`) keeps them.
pub fn graph_resource_permissions(role_values: &[&str]) -> ResourcePermissions {
    ResourcePermissions {
        app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
        display_name: "Microsoft Graph".to_string(),
        app_roles: role_values
            .iter()
            .map(|v| RoleEntry {
                id: format!("{v}-role-id"),
                value: (*v).to_string(),
                display_name: format!("{v} (application)"),
                description: None,
                allowed_member_types: vec!["Application".to_string()],
            })
            .collect(),
        oauth2_permission_scopes: Vec::new(),
        source: "demo".to_string(),
    }
}

/// A tenant-owned resource (the org's own app registration) that exposes
/// Application app roles — the picker's "Tenant app registrations" group, used
/// by the managed-identity / app-registration grant flow. Stable synthetic
/// appId so `list_resource_permissions` can be keyed to it.
pub fn tenant_app_role_resource() -> CatalogResourceSummary {
    CatalogResourceSummary {
        app_id: guid("contoso-orders-api"),
        display_name: "Contoso Orders API".to_string(),
        role_count: 2,
        scope_count: 0,
    }
}

/// The app roles [`tenant_app_role_resource`] exposes, as `ResourcePermissions`
/// (each an Application role so the `ApplicationOnly` picker keeps them). Keyed
/// off the same appId so selecting the tenant app shows its own roles, not
/// Graph's.
pub fn tenant_app_role_permissions() -> ResourcePermissions {
    ResourcePermissions {
        app_id: guid("contoso-orders-api"),
        display_name: "Contoso Orders API".to_string(),
        app_roles: ["Orders.Read.All", "Orders.ReadWrite.All"]
            .iter()
            .map(|v| RoleEntry {
                id: format!("{v}-role-id"),
                value: (*v).to_string(),
                display_name: format!("{v} (application)"),
                description: None,
                allowed_member_types: vec!["Application".to_string()],
            })
            .collect(),
        oauth2_permission_scopes: Vec::new(),
        source: "demo".to_string(),
    }
}

/// A clean `GrantResult` (no failures) — the outcome of an org-wide
/// `grant_single_permission`.
pub fn grant_result() -> azapptoolkit_dto::permissions::GrantResult {
    azapptoolkit_dto::permissions::GrantResult {
        client_service_principal_id: "client-sp".to_string(),
        role_assignments_created: Vec::new(),
        role_assignments_skipped: Vec::new(),
        scope_grants_upserted: Vec::new(),
        failures: Vec::new(),
    }
}

/// A successful `ExchangeAccessResult` — the outcome the inline scope panel
/// reports after confining a mail permission to a group (one role assigned,
/// one org-wide grant removed).
pub fn exchange_access_result() -> ExchangeAccessResult {
    ExchangeAccessResult {
        app_id: "mi-0-appid".to_string(),
        service_principal_object_id: Some("mi-0".to_string()),
        scope_name: "azapptoolkit_mi-0-appid".to_string(),
        scope_filter: "MemberOfGroup -eq 'azapptoolkit_mi-0-appid'".to_string(),
        groups: Vec::new(),
        roles_assigned: vec!["Application Mail.Read".to_string()],
        roles_skipped: Vec::new(),
        removed_entra_grants: vec!["Mail.Read".to_string()],
        warnings: Vec::new(),
        expiries_ended: 0,
    }
}

// ---------------- Detail-pane atoms (credentials, held permissions, scope) ----------------

/// A fixed UTC date. For values nothing measures against "now" (a creation or
/// start date) and for tests that pin a rendered date. Anything the demo shows
/// as *time left* — a credential or certificate expiry — uses
/// [`days_from_now`] instead: a fixed expiry ages past today and turns every
/// "expiring" badge into a contradiction with the tab that computes it live.
pub fn date(year: i16, month: i8, day: i8) -> Option<Timestamp> {
    crate::util::utc_midnight(Date::new(year, month, day).ok()?)
}

/// Midnight UTC `days` from today (negative = in the past). Anchored to the
/// start of the day so every rendered date stays stable within a UTC day, the
/// way the fixed [`date`]s it replaces were.
pub fn days_from_now(days: i64) -> Option<Timestamp> {
    crate::util::utc_midnight(crate::util::utc_date(Timestamp::now()))
        .map(|d| d + SignedDuration::from_hours(days * 24))
}

/// [`days_from_now`] as the RFC 3339 string the SSO DTOs carry
/// (`YYYY-MM-DDT00:00:00Z`, the same shape as the backend's).
pub fn rfc3339_days_from_now(days: i64) -> String {
    days_from_now(days)
        .expect("midnight always exists in UTC")
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Whole days from now until `end` — the backend's `days_to_expiry` arithmetic
/// (`end.duration_since(now).as_hours() / 24`), so a fixture's count agrees with its date.
pub fn days_until(end: Timestamp) -> i64 {
    end.duration_since(Timestamp::now()).as_hours() / 24
}

/// A deterministic, synthetic v4-shaped GUID from a seed string: stable across
/// reloads (no RNG) so detail lookups by id are reproducible, while *looking*
/// like a real Entra object/app id (`8-4-4-4-12` hex, version+variant nibbles set).
pub fn guid(seed: &str) -> String {
    // FNV-1a 64-bit of the seed, expanded to 128 bits via two splitmix64 draws.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    let hi = mix(h);
    let lo = mix(h ^ 0xd1b5_4a32_d192_ed03);
    let mut s = format!("{hi:016x}{lo:016x}").into_bytes();
    s[12] = b'4'; // version nibble
    s[16] = b"89ab"[(lo & 3) as usize]; // variant nibble
    let s = String::from_utf8(s).expect("hex is ascii");
    format!(
        "{}-{}-{}-{}-{}",
        &s[0..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..32]
    )
}

/// A client secret with a display name, masked hint, and expiry (Credentials tab).
pub fn password_credential(
    display_name: &str,
    hint: &str,
    end: Option<Timestamp>,
) -> PasswordCredential {
    PasswordCredential {
        key_id: guid(&format!("secret:{display_name}")),
        display_name: Some(display_name.to_string()),
        hint: Some(hint.to_string()),
        start_date_time: date(2024, 6, 1),
        end_date_time: end,
        secret_text: None,
    }
}

/// A certificate (key) credential with a display name and expiry (Credentials tab).
pub fn key_credential(display_name: &str, end: Option<Timestamp>) -> KeyCredential {
    KeyCredential {
        key_id: guid(&format!("cert:{display_name}")),
        display_name: Some(display_name.to_string()),
        usage: Some("Verify".to_string()),
        r#type: Some("AsymmetricX509Cert".to_string()),
        start_date_time: date(2024, 6, 1),
        end_date_time: end,
        custom_key_identifier: Some("0f7a2c9b1e4d6a8f3b5c2e1d9a4f6b8c0e2d4a6f".to_string()),
    }
}

/// Recycle-bin sample for the "Recently deleted" dialog: one app mid-window,
/// one nearing its 30-day expiry. Restore/purge are deliberately NOT mocked
/// (mutations stay unregistered in the demo).
pub fn deleted_apps() -> DeletedAppsDto {
    DeletedAppsDto {
        apps: vec![
            DeletedAppDto {
                object_id: guid("deleted-crm"),
                app_id: Some(guid("deleted-crm-app")),
                display_name: Some("Contoso CRM".to_string()),
                deleted_date_time: Some(Timestamp::now() - SignedDuration::from_hours(4 * 24)),
            },
            DeletedAppDto {
                object_id: guid("deleted-sync"),
                app_id: Some(guid("deleted-sync-app")),
                display_name: Some("HR Sync".to_string()),
                deleted_date_time: Some(Timestamp::now() - SignedDuration::from_hours(27 * 24)),
            },
        ],
        truncated: false,
    }
}

/// A resolved (held) permission row for the Permissions tab. SharePoint scope
/// badges are name-based off `value` (`Sites.Selected` → scoped, `Sites.*` →
/// org-wide); Exchange mailbox scope comes from [`mail_scope_scoped`] via
/// `get_mail_permission_scopes`.
pub fn resolved_permission(
    resource_app_id: &str,
    resource_display_name: &str,
    value: &str,
    display_name: &str,
    kind: PermissionKind,
) -> ResolvedPermission {
    ResolvedPermission {
        resource_app_id: resource_app_id.to_string(),
        resource_display_name: Some(resource_display_name.to_string()),
        permission_id: guid(&format!("perm:{value}")),
        permission_value: Some(value.to_string()),
        permission_display_name: Some(display_name.to_string()),
        permission_kind: kind,
        runtime_assignment_id: Some(guid(&format!("assign:{value}"))),
        runtime_grant_id: None,
    }
}

/// A `get_mail_permission_scopes` entry confining a Graph mail permission to a
/// named group via Exchange RBAC for Applications — drives the "Scoped: N
/// group(s)" mailbox badge on the Permissions tab.
pub fn mail_scope_scoped(
    graph_permission: &str,
    scope_name: &str,
    group_count: u32,
) -> MailScopeEntry {
    MailScopeEntry {
        graph_permission: graph_permission.to_string(),
        exchange_role: format!("Application {graph_permission}"),
        scope: MailPermissionScope::Scoped {
            scope_name: Some(scope_name.to_string()),
            recipient_filter: Some(format!("MemberOfGroup -eq '{scope_name}'")),
            group_count: Some(group_count),
            mechanism: ScopeMechanism::Rbac,
        },
    }
}

/// [`mail_scope_scoped`]'s legacy twin: a Graph mail permission confined by a
/// deprecated **Application Access Policy** rather than RBAC for Applications.
/// Still effective, so it reads as scoped — but the audit files it under the
/// legacy-scoping finding with a migrate-to-RBAC fix.
pub fn mail_scope_legacy_policy(
    graph_permission: &str,
    scope_name: &str,
    group_count: u32,
) -> MailScopeEntry {
    let mut entry = mail_scope_scoped(graph_permission, scope_name, group_count);
    if let MailPermissionScope::Scoped {
        recipient_filter,
        mechanism,
        ..
    } = &mut entry.scope
    {
        // A policy names its group directly; it has no OPATH filter.
        *recipient_filter = None;
        *mechanism = ScopeMechanism::LegacyApplicationAccessPolicy;
    }
    entry
}

// ---------------- Enterprise-app & managed-identity detail tabs ----------------

/// A directory object (user/group) — an enterprise-app owner or assigned principal.
pub fn directory_object(id_seed: &str, display_name: &str, upn: &str) -> DirectoryObject {
    DirectoryObject {
        id: guid(id_seed),
        display_name: Some(display_name.to_string()),
        user_principal_name: Some(upn.to_string()),
        mail: None,
        odata_type: Some("#microsoft.graph.user".to_string()),
    }
}

/// Demo users returned by `search_users` (owner pickers). Args-agnostic — any
/// 2+ char query surfaces this set so the add-owner flow is demoable.
pub fn directory_user_search() -> Vec<DirectoryObject> {
    vec![
        directory_object("search:jordan", "Jordan Lee", "jordan@contoso.com"),
        directory_object("search:pat", "Pat Rivera", "pat@contoso.com"),
        directory_object("search:morgan", "Morgan Diaz", "morgan@contoso.com"),
    ]
}

/// Demo groups returned by `search_groups` — the Access tab's Users/Groups
/// picker and the Exchange scope typeahead.
pub fn directory_group_search() -> Vec<DirectoryObject> {
    let g = |seed: &str, name: &str| DirectoryObject {
        id: guid(seed),
        display_name: Some(name.to_string()),
        user_principal_name: None,
        mail: None,
        odata_type: Some("#microsoft.graph.group".to_string()),
    };
    vec![
        g("grp:sales", "Sales Team"),
        g("grp:finance", "Finance Mailboxes"),
        g("grp:saas", "SaaS Applications"),
    ]
}

/// Demo distribution lists returned by `search_distribution_lists` (each carries
/// a mail address), for the SSO notification-email picker.
/// Sample Entra application-gallery templates for the "Browse the gallery"
/// picker (demo + GUI tests). Deliberately varied — names that only match a
/// query mid-word ("force" → Salesforce), by a later word ("teams" → Microsoft
/// Teams), or via the publisher only ("google" → Workspace) — so the demo's
/// args-aware mock ([`gallery_search_for`]) actually exercises the backend's
/// substring/token ranking instead of looking like a fixed list.
pub fn application_templates() -> Vec<ApplicationTemplateDto> {
    let tmpl = |seed: &str, name: &str, publisher: &str, modes: &[&str]| ApplicationTemplateDto {
        id: guid(seed),
        display_name: name.to_string(),
        publisher: Some(publisher.to_string()),
        description: Some(format!("{name} single sign-on integration.")),
        categories: vec!["collaboration".to_string()],
        logo_url: None,
        supported_single_sign_on_modes: modes.iter().map(|m| m.to_string()).collect(),
    };
    vec![
        tmpl(
            "tmpl:sf",
            "Salesforce",
            "Salesforce.com",
            &["saml", "password"],
        ),
        tmpl("tmpl:snow", "ServiceNow", "ServiceNow", &["saml"]),
        tmpl("tmpl:zoom", "Zoom", "Zoom Video Communications", &["saml"]),
        tmpl("tmpl:teams", "Microsoft Teams", "Microsoft", &["saml"]),
        tmpl("tmpl:o365", "Office 365", "Microsoft", &["saml"]),
        tmpl(
            "tmpl:gws",
            "Google Workspace",
            "Google LLC",
            &["saml", "password"],
        ),
        tmpl("tmpl:slack", "Slack", "Slack Technologies", &["saml"]),
        tmpl("tmpl:box", "Dropbox Business", "Dropbox", &["saml"]),
        tmpl("tmpl:gh", "GitHub", "GitHub, Inc.", &["saml"]),
        tmpl(
            "tmpl:cs",
            "CrowdStrike Falcon Platform",
            "CrowdStrike",
            &["saml"],
        ),
    ]
}

/// Static GUI-test reply for `search_application_templates`: every sample
/// template as an untruncated full-catalog result, ignoring the query. Used by
/// the gallery GUI test, which only needs a known template (Salesforce) present
/// to drive the pick → confirm → create flow; query matching is covered by
/// [`gallery_search_for`] and the backend's own unit tests.
pub fn gallery_search_results() -> GallerySearchResultsDto {
    let results = application_templates();
    GallerySearchResultsDto {
        total_matches: results.len(),
        results,
        truncated: false,
    }
}

/// Args-aware demo reply for `search_application_templates`: actually filters
/// and ranks the sample catalog by `query`, so the GitHub Pages demo shows the
/// real substring search ("force" → Salesforce, "365" → Office 365) instead of
/// echoing the whole list back for every keystroke.
///
/// Mirrors the backend's `gallery_relevance`
/// (`commands::enterprise_application`): a row matches only when **every**
/// whitespace token appears somewhere in its lowercased name or publisher (AND,
/// not OR), and the tier is exact < name-prefix < word-boundary < substring <
/// publisher/token-only. A query under 2 characters returns nothing, matching
/// the picker's gate.
pub fn gallery_search_for(query: &str) -> GallerySearchResultsDto {
    let needle = query.trim().to_lowercase();
    if needle.chars().count() < 2 {
        return GallerySearchResultsDto::default();
    }
    let tokens: Vec<&str> = needle.split_whitespace().collect();

    // Tier for one row (lower = better), or None when it doesn't match. Kept
    // byte-for-byte faithful to the backend's ordering so the demo can't drift
    // from the real ranking.
    let starts_word = |hay: &str, sub: &str| {
        hay.match_indices(sub).any(|(i, _)| {
            hay[..i]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric())
        })
    };
    let rank = |name_lc: &str, publisher_lc: &str| -> Option<u8> {
        if !tokens
            .iter()
            .all(|t| name_lc.contains(t) || publisher_lc.contains(t))
        {
            return None;
        }
        Some(if name_lc == needle {
            0
        } else if name_lc.starts_with(&needle) {
            1
        } else if starts_word(name_lc, &needle) {
            2
        } else if name_lc.contains(&needle) {
            3
        } else {
            4
        })
    };

    let mut hits: Vec<(u8, ApplicationTemplateDto)> = application_templates()
        .into_iter()
        .filter_map(|t| {
            let name_lc = t.display_name.to_lowercase();
            let publisher_lc = t.publisher.as_deref().unwrap_or_default().to_lowercase();
            rank(&name_lc, &publisher_lc).map(|r| (r, t))
        })
        .collect();
    hits.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.display_name.cmp(&b.1.display_name))
            .then_with(|| a.1.id.cmp(&b.1.id))
    });

    let results: Vec<ApplicationTemplateDto> = hits.into_iter().map(|(_, t)| t).collect();
    GallerySearchResultsDto {
        total_matches: results.len(),
        results,
        truncated: false,
    }
}

/// A gallery search that ran and matched nothing — distinct from "no query
/// yet", which the picker must not confuse it with.
pub fn gallery_search_no_matches() -> GallerySearchResultsDto {
    GallerySearchResultsDto::default()
}

/// Result of creating an enterprise app from a gallery template (demo).
pub fn gallery_app_summary() -> GalleryAppSummary {
    GalleryAppSummary {
        object_id: guid("gallery:obj"),
        service_principal_id: guid("gallery:sp"),
        app_id: guid("gallery:app"),
        display_name: "Salesforce".to_string(),
    }
}

pub fn distribution_list_search() -> Vec<DirectoryObject> {
    let dl = |seed: &str, name: &str, mail: &str| DirectoryObject {
        id: guid(seed),
        display_name: Some(name.to_string()),
        user_principal_name: None,
        mail: Some(mail.to_string()),
        odata_type: Some("#microsoft.graph.group".to_string()),
    };
    vec![
        dl("dl:sso", "SSO Alerts", "sso-alerts@contoso.com"),
        dl("dl:itops", "IT Operations", "it-ops@contoso.com"),
    ]
}

/// Sample per-tenant operator defaults for the Settings page demo.
pub fn tenant_defaults() -> azapptoolkit_core::defaults::TenantDefaults {
    use azapptoolkit_core::defaults::{
        AppRegistrationDefaults, EnterpriseApplicationDefaults, StoredPrincipal, TenantDefaults,
    };
    let owner = |seed: &str, name: &str, upn: &str| StoredPrincipal {
        id: guid(seed),
        display_name: Some(name.to_string()),
        user_principal_name: Some(upn.to_string()),
        odata_type: Some("#microsoft.graph.user".to_string()),
    };
    TenantDefaults {
        app_registration: AppRegistrationDefaults {
            default_owners: vec![owner("default:alex", "Alex Admin", "alex@contoso.com")],
        },
        enterprise_application: EnterpriseApplicationDefaults {
            default_owners: vec![owner("default:sam", "Sam Owner", "sam@contoso.com")],
            default_notification_emails: vec!["sso-alerts@contoso.com".to_string()],
        },
        scope_name_pattern: None,
        group_name_pattern: None,
        secret_name_pattern: None,
        default_vault: None,
        app_vaults: Default::default(),
    }
}

/// A held Microsoft Graph app-role grant — the Permissions/"granted" tab on an
/// enterprise application or managed identity (`list_held_app_role_grants`).
pub fn held_grant(value: &str) -> AppRoleGrantDto {
    AppRoleGrantDto {
        assignment_id: guid(&format!("held:{value}")),
        resource_id: guid("graph-sp"),
        resource_app_id: Some(MICROSOFT_GRAPH_APP_ID.to_string()),
        resource_display_name: Some("Microsoft Graph".to_string()),
        app_role_id: guid(&format!("role:{value}")),
        app_role_value: Some(value.to_string()),
    }
}

/// A held app-role grant on the legacy **Office 365 Exchange Online** resource —
/// how the EWS `full_access_as_app` scope reaches a principal. Distinct from
/// [`held_grant`] because scopability is per-resource: this resource's own
/// `Mail.Read`-family roles are NOT RBAC-scopable, while `full_access_as_app` is.
pub fn held_exchange_grant(value: &str) -> AppRoleGrantDto {
    AppRoleGrantDto {
        assignment_id: guid(&format!("held:exo:{value}")),
        resource_id: guid("exo-sp"),
        resource_app_id: Some(OFFICE365_EXCHANGE_ONLINE_APP_ID.to_string()),
        resource_display_name: Some("Office 365 Exchange Online".to_string()),
        app_role_id: guid(&format!("exo-role:{value}")),
        app_role_value: Some(value.to_string()),
    }
}

/// A principal assigned to an enterprise app's app role ("Users and groups").
pub fn app_assignment(principal: &str, principal_type: &str) -> AppAssignmentDto {
    AppAssignmentDto {
        assignment_id: guid(&format!("assign:{principal}")),
        principal_id: guid(&format!("principal:{principal}")),
        principal_display_name: Some(principal.to_string()),
        principal_type: Some(principal_type.to_string()),
        // All-zero GUID = "default access" (no specific role).
        app_role_id: "00000000-0000-0000-0000-000000000000".to_string(),
    }
}

/// A group the service principal is a direct member of ("Group memberships").
pub fn group_membership(name: &str, security_enabled: bool, m365: bool) -> GroupMembershipDto {
    GroupMembershipDto {
        id: guid(&format!("group:{name}")),
        display_name: name.to_string(),
        security_enabled: Some(security_enabled),
        group_types: if m365 {
            vec!["Unified".to_string()]
        } else {
            Vec::new()
        },
    }
}

/// A SCIM provisioning job for an enterprise application (Provisioning tab).
pub fn provisioning_job(status: &str, last_state: &str, last_run: &str) -> ProvisioningJobDto {
    ProvisioningJobDto {
        id: guid(&format!("prov:{status}")),
        template_id: Some("scim".to_string()),
        status_code: Some(status.to_string()),
        last_state: Some(last_state.to_string()),
        last_run: Some(last_run.to_string()),
        quarantine_reason: None,
    }
}

/// An exposed app role on the SP (App roles tab).
pub fn exposed_app_role(value: &str, display_name: &str, description: &str) -> AppRole {
    AppRole {
        id: guid(&format!("approle:{value}")),
        allowed_member_types: vec!["User".to_string()],
        display_name: display_name.to_string(),
        description: Some(description.to_string()),
        value: value.to_string(),
        is_enabled: Some(true),
    }
}

pub fn app_roles_view(roles: Vec<AppRole>) -> AppRolesView {
    AppRolesView {
        target_kind: AppRoleTargetKind::ServicePrincipal,
        roles,
    }
}

/// One Azure RBAC role assignment held by a managed identity (Azure roles tab).
pub fn azure_role(
    role_name: &str,
    scope_level: &str,
    subscription: &str,
    high_privilege: bool,
) -> AzureRoleDto {
    AzureRoleDto {
        role_name: role_name.to_string(),
        scope: format!("/subscriptions/{}/resourceGroups/rg-prod", guid("sub")),
        scope_level: scope_level.to_string(),
        subscription: subscription.to_string(),
        high_privilege,
    }
}

pub fn azure_roles(roles: Vec<AzureRoleDto>) -> AzureRolesResult {
    AzureRolesResult {
        roles,
        total: 2,
        skipped: 0,
    }
}

// ---- Consent / application-permission grant lenses ----

fn oauth2_grant(
    client: &str,
    resource: &str,
    consent_type: &str,
    scopes: &[&str],
    risky: &[&str],
) -> OAuth2GrantDto {
    OAuth2GrantDto {
        grant_id: Some(guid(client)),
        client_sp_id: guid(client),
        client_display_name: client.to_string(),
        client_app_id: Some(guid(&format!("{client}-app"))),
        resource_display_name: resource.to_string(),
        consent_type: consent_type.to_string(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        risky_scopes: risky.iter().map(|s| s.to_string()).collect(),
    }
}

pub fn oauth2_grants() -> Vec<OAuth2GrantDto> {
    vec![
        oauth2_grant(
            "Contoso CRM",
            "Microsoft Graph",
            "AllPrincipals",
            &["User.Read", "Directory.AccessAsUser.All"],
            &["Directory.AccessAsUser.All"],
        ),
        oauth2_grant(
            "Fabrikam Mail Sync",
            "Microsoft Graph",
            "AllPrincipals",
            &["Mail.ReadWrite", "offline_access"],
            &[],
        ),
        oauth2_grant(
            "Tailspin Reporting",
            "Azure Service Management",
            "Principal",
            &["user_impersonation"],
            &["user_impersonation"],
        ),
        oauth2_grant(
            "Wingtip Toys Connector",
            "Microsoft Graph",
            "Principal",
            &["User.Read"],
            &[],
        ),
    ]
}

/// Tenant consent posture (F274) for the demo and the grants/home posture
/// tests: user self-consent is ON — the legacy per-user consent policy is
/// still assigned to the default user role — which is the exact posture the
/// grants lens above it exists to review. `risky_app_user_consent: false`
/// keeps the demo Callout to the self-consent claim alone.
pub fn consent_posture() -> TenantConsentPostureDto {
    TenantConsentPostureDto {
        available: true,
        risky_app_user_consent: Some(false),
        default_user_role_consent_policies: Some(vec![
            "ManagePermissionGrantsForSelf.microsoft-user-default-legacy".to_string(),
        ]),
        admin_consent_workflow_enabled: Some(true),
    }
}

fn app_permission_grant(
    client: &str,
    permission: &str,
    resource: &str,
    risk: &str,
) -> AppPermissionGrantDto {
    AppPermissionGrantDto {
        client_sp_id: guid(client),
        client_display_name: client.to_string(),
        permission: permission.to_string(),
        resource_display_name: resource.to_string(),
        risk: risk.to_string(),
    }
}

pub fn app_permission_grants() -> Vec<AppPermissionGrantDto> {
    vec![
        app_permission_grant(
            "Fabrikam Mail Sync",
            "Mail.ReadWrite",
            "Microsoft Graph",
            "high",
        ),
        app_permission_grant(
            "Contoso CRM",
            "Directory.ReadWrite.All",
            "Microsoft Graph",
            "high",
        ),
        app_permission_grant(
            "Tailspin Reporting",
            "Sites.FullControl.All",
            "SharePoint",
            "high",
        ),
        app_permission_grant(
            "Northwind Provisioning",
            "Application.ReadWrite.OwnedBy",
            "Microsoft Graph",
            "medium",
        ),
        app_permission_grant(
            "Wingtip Toys Connector",
            "User.Read.All",
            "Microsoft Graph",
            "medium",
        ),
        app_permission_grant(
            "Adventure Works Sync",
            "full_access_as_app",
            "Office 365 Exchange Online",
            "high",
        ),
        app_permission_grant(
            "Litware Analytics",
            "Reports.Read.All",
            "Microsoft Graph",
            "low",
        ),
    ]
}

/// A Network lock status for an eligible app with no lock anywhere.
pub fn network_lock_status_none() -> azapptoolkit_dto::conditional_access::NetworkLockStatus {
    azapptoolkit_dto::conditional_access::NetworkLockStatus {
        ineligible: None,
        toolkit_lock: None,
        other: azapptoolkit_core::conditional_access::NetworkLock::None,
        other_policy_name: None,
        readout: None,
    }
}

/// Two IP named locations for the lock picker.
pub fn named_locations() -> Vec<azapptoolkit_dto::conditional_access::NamedLocationDto> {
    vec![
        azapptoolkit_dto::conditional_access::NamedLocationDto {
            id: "aaaaaaaa-0000-0000-0000-000000000001".into(),
            display_name: "Head office".into(),
            is_trusted: true,
            range_count: 2,
        },
        azapptoolkit_dto::conditional_access::NamedLocationDto {
            id: "aaaaaaaa-0000-0000-0000-000000000002".into(),
            display_name: "Payroll egress".into(),
            is_trusted: false,
            range_count: 1,
        },
    ]
}
