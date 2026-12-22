//! Exchange Online RBAC-for-Applications IPC bindings: grant/list/remove scoped
//! mailbox access and migrate legacy Application Access Policies. DTOs come
//! from the shared `azapptoolkit-dto` crate (re-exported here for callers).

use super::ipc::invoke_result;
use azapptoolkit_dto::UiError;
use serde::Serialize;

use crate::bindings::{AppIdArgs, ObjectIdArgs};
pub use azapptoolkit_dto::exchange::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantArgs<'a> {
    tenant_id: &'a str,
    object_id: &'a str,
    permissions: Option<&'a [String]>,
    groups: &'a [String],
    remove_unscoped_entra_grants: bool,
    permissions_picked: bool,
}

/// Scopes an app's mailbox access via Exchange RBAC. `permissions = None` scopes
/// every declared mail permission (the coarse "scope all" action in the
/// Exchange scoping section); `Some` scopes only the listed values (the
/// per-permission "Scope…" action).
///
/// `permissions_picked` is true only where a person chose the permissions, which
/// is the Grant access wizard. Everywhere else pass `false`: the result then
/// warns about any other mail permission still held org-wide.
pub async fn grant_exchange_mailbox_access(
    tenant_id: &str,
    object_id: &str,
    permissions: Option<&[String]>,
    groups: &[String],
    remove_unscoped_entra_grants: bool,
    permissions_picked: bool,
) -> Result<ExchangeAccessResult, UiError> {
    invoke_result(
        "grant_exchange_mailbox_access",
        GrantArgs {
            tenant_id,
            object_id,
            permissions,
            groups,
            remove_unscoped_entra_grants,
            permissions_picked,
        },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MiScopeArgs<'a> {
    tenant_id: &'a str,
    managed_identity_id: &'a str,
    app_id: &'a str,
    app_display_name: &'a str,
    mail_permissions: &'a [String],
    groups: &'a [String],
    remove_unscoped_entra_grants: bool,
    permissions_picked: bool,
}

/// Scopes a managed identity's mail permission(s) to mailbox group(s) via
/// Exchange RBAC for Applications. Mirrors `grant_exchange_mailbox_access` but
/// targets the permissions being granted rather than an app manifest
/// (`permissions_picked` means the same).
#[allow(clippy::too_many_arguments)]
pub async fn grant_managed_identity_scoped_exchange_access(
    tenant_id: &str,
    managed_identity_id: &str,
    app_id: &str,
    app_display_name: &str,
    mail_permissions: &[String],
    groups: &[String],
    remove_unscoped_entra_grants: bool,
    permissions_picked: bool,
) -> Result<ExchangeAccessResult, UiError> {
    invoke_result(
        "grant_managed_identity_scoped_exchange_access",
        MiScopeArgs {
            tenant_id,
            managed_identity_id,
            app_id,
            app_display_name,
            mail_permissions,
            groups,
            remove_unscoped_entra_grants,
            permissions_picked,
        },
    )
    .await
}

pub async fn list_exchange_role_assignments(
    tenant_id: &str,
    app_id: &str,
) -> Result<Vec<ExchangeRoleAssignmentDto>, UiError> {
    invoke_result(
        "list_exchange_role_assignments",
        AppIdArgs { tenant_id, app_id },
    )
    .await
}

pub async fn remove_exchange_mailbox_access(
    tenant_id: &str,
    app_id: &str,
) -> Result<ExchangeAccessRemovalResult, UiError> {
    invoke_result(
        "remove_exchange_mailbox_access",
        AppIdArgs { tenant_id, app_id },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MemberArgs<'a> {
    tenant_id: &'a str,
    app_id: &'a str,
    mailboxes: &'a [String],
}

/// State of the toolkit-managed scope group (default `app_scope_group_<appId>`):
/// whether it exists, how to reference it, and its current members. Degrades to a
/// `consent_required` / 403 error when the caller isn't an Exchange admin.
pub async fn list_exchange_scope_group(
    tenant_id: &str,
    app_id: &str,
) -> Result<ExchangeScopeGroupDto, UiError> {
    invoke_result("list_exchange_scope_group", AppIdArgs { tenant_id, app_id }).await
}

/// Adds mailboxes to the managed scope group, creating it on first use.
pub async fn add_exchange_scope_group_members(
    tenant_id: &str,
    app_id: &str,
    mailboxes: &[String],
) -> Result<ExchangeMemberMutationResult, UiError> {
    invoke_result(
        "add_exchange_scope_group_members",
        MemberArgs {
            tenant_id,
            app_id,
            mailboxes,
        },
    )
    .await
}

/// Removes mailboxes from the managed scope group.
pub async fn remove_exchange_scope_group_members(
    tenant_id: &str,
    app_id: &str,
    mailboxes: &[String],
) -> Result<ExchangeMemberMutationResult, UiError> {
    invoke_result(
        "remove_exchange_scope_group_members",
        MemberArgs {
            tenant_id,
            app_id,
            mailboxes,
        },
    )
    .await
}

/// Per-permission effective mailbox scoping for an app's declared mail/calendar/
/// contacts permissions. Degrades gracefully: when the signed-in user is not an
/// Exchange admin, every entry's scope is `Unknown` rather than an error.
pub async fn get_mail_permission_scopes(
    tenant_id: &str,
    object_id: &str,
) -> Result<Vec<MailScopeEntry>, UiError> {
    invoke_result(
        "get_mail_permission_scopes",
        ObjectIdArgs {
            tenant_id,
            object_id,
        },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrincipalScopeArgs<'a> {
    tenant_id: &'a str,
    app_id: &'a str,
    permissions: &'a [PrincipalPermission],
}

/// Effective mailbox scoping for a service principal (by `app_id`) given the
/// application permissions it holds — used for principals with no app
/// registration manifest, notably managed identities. Degrades to `Unknown`.
///
/// Each permission carries the resource that exposes it: `Mail.*` exists on both
/// Microsoft Graph and the legacy Office 365 Exchange Online resource and only
/// Graph's is confinable, while the EWS `full_access_as_app` scope exists only
/// on the Office 365 one. The backend re-derives scopability from the pair, so
/// callers no longer have to pre-filter correctly for the answer to be right.
pub async fn get_mail_scopes_for_principal(
    tenant_id: &str,
    app_id: &str,
    permissions: &[PrincipalPermission],
) -> Result<Vec<MailScopeEntry>, UiError> {
    invoke_result(
        "get_mail_scopes_for_principal",
        PrincipalScopeArgs {
            tenant_id,
            app_id,
            permissions,
        },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MigrateArgs<'a> {
    tenant_id: &'a str,
    app_id: Option<&'a str>,
    scope_name: Option<&'a str>,
    dry_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConsolidateArgs<'a> {
    tenant_id: &'a str,
    app_id: &'a str,
    dry_run: bool,
}

/// Moves an already-scoped app onto the toolkit-managed group: copies the
/// mailboxes its management scope covers today into `app_scope_group_<appId>`
/// and repoints the scope at it. `dry_run = true` reports what it would copy
/// and changes nothing. Fails closed — the scope keeps its current filter
/// unless every mailbox is verified present in the managed group.
pub async fn move_exchange_scope_to_managed_group(
    tenant_id: &str,
    app_id: &str,
    dry_run: bool,
) -> Result<ExchangeScopeConsolidationResult, UiError> {
    invoke_result(
        "move_exchange_scope_to_managed_group",
        ConsolidateArgs {
            tenant_id,
            app_id,
            dry_run,
        },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteGroupArgs<'a> {
    tenant_id: &'a str,
    app_id: &'a str,
    group_identity: &'a str,
}

/// Deletes a group a consolidation retired. **Not reversible** — the backend
/// re-checks live that the group isn't this app's managed scope group and isn't
/// referenced by any management scope or Application Access Policy it can see,
/// and refuses otherwise (`managed_group` / `group_in_use`). Those checks cannot
/// see mail flow, transport rules or non-Exchange consumers, so the caller must
/// confirm explicitly first.
pub async fn delete_exchange_scope_group(
    tenant_id: &str,
    app_id: &str,
    group_identity: &str,
) -> Result<(), UiError> {
    invoke_result(
        "delete_exchange_scope_group",
        DeleteGroupArgs {
            tenant_id,
            app_id,
            group_identity,
        },
    )
    .await
}

/// `scope_name` overrides the management-scope name (default `app_scope_<AppId>`);
/// pass `None` (or a blank string, which the backend treats as `None`) to use the
/// default. The override applies only to single-app migrations.
pub async fn migrate_application_access_policies(
    tenant_id: &str,
    app_id: Option<&str>,
    scope_name: Option<&str>,
    dry_run: bool,
) -> Result<AapMigrationReport, UiError> {
    invoke_result(
        "migrate_application_access_policies",
        MigrateArgs {
            tenant_id,
            app_id,
            scope_name,
            dry_run,
        },
    )
    .await
}

/// Signals an in-progress AAP migration to stop before the next application. An
/// application already mid-migration finishes (its steps are ordered never to
/// leave it half-scoped), so a single-app run stops only if this lands before
/// that application starts.
pub async fn cancel_aap_migration() -> Result<(), UiError> {
    invoke_result("cancel_aap_migration", ()).await
}

/// Stops an in-progress "Move to managed group" member copy. Adds already in
/// flight finish; the scope keeps its current filter and the result comes back
/// `incomplete`.
pub async fn cancel_scope_move() -> Result<(), UiError> {
    invoke_result("cancel_scope_move", ()).await
}
