# Every surface the app draws

`look.mjs` reads this file. A section is one surface; `files` are paths under `source` without
`.rs`, and a folder ends in `/`. Every file that holds a `view!` is in a section, or `look.mjs list`
fails. A section with no `open` and no `by hand` is a shared part: a change to it is followed to
what uses it.

`open (state): step > step` is the way there, in the demo build. A step is the text of something to
press (`#2` for the second one), `Label=text` to type, `key:Tab` for a key, and, before the app starts,
a change to what the sample backend answers:

- `set:command.field=json`, `fail:command=message`, `hang:command`: change, refuse or never answer
  one command

- source: apps/desktop/web-rs/src
- styles: apps/desktop/web-rs/styles.css
- sizes: normal 1280x800; smallest 900x600; wide 1920x1080; tall 1280x2400; dark 1280x800 dark

## Before sign-in
- by hand: not configured, sign-in screen, signing in, sign-in refused, consent missing, session expired, browser would not open (the demo starts signed in; use `just dev`)
- files: lib views/config_screen views/sign_in components/browser_fallback_notice

## Home
- open (scanned): App Registrations > Home
- open (never scanned): set:get_cached_audit_summary=null > App Registrations > Home
- open (loading): hang:get_app_registration_counts > hang:get_enterprise_app_counts > hang:get_managed_identity_counts > hang:get_credential_health_counts > hang:get_cached_audit_summary
- open (failed): fail:get_app_registration_counts > fail:get_enterprise_app_counts > fail:get_managed_identity_counts > fail:get_credential_health_counts > fail:get_cached_audit_summary
- files: views/home_dashboard

## Shell, search and account menu
- open (account menu): Account — access readiness, settings, sign out
- open (search, found): Search apps or jump to a page=con
- open (search, nothing): set:global_search.app_registrations=[] > Search apps or jump to a page=zzzz
- open (search, failed): fail:global_search > Search apps or jump to a page=con
- open (shortcuts): Account — access readiness, settings, sign out > Keyboard shortcuts
- open (what's new): Account — access readiness, settings, sign out > What's new
- open (cache): Account — access readiness, settings, sign out > Cache diagnostics
- by hand: work in progress on a nav item, token refreshing, update offered, installing and refused, sign-out and unsaved-changes questions, several toasts at once
- files: views/shell components/global_search components/shortcuts_help components/support_paths components/toast components/release_notes components/changelog_notes components/update_splash views/dialogs/cache_diagnostics_dialog

## App registrations
- open (list): App Registrations
- open (filters): App Registrations > Filters
- open (one ticked): App Registrations > Select Contoso CRM
- open (loading): hang:list_applications_with_pairing > App Registrations
- open (failed): fail:list_applications_with_pairing > App Registrations
- open (nothing matches): App Registrations > Filter by name or app ID…=zzzz
- open (empty tenant): set:list_applications_with_pairing=[] > App Registrations
- open (recently deleted): App Registrations > Recently deleted…
- open (new app): App Registrations > New app
- by hand: saved views, list cut short at the cap
- files: views/application_list views/applications_view views/dialogs/create_app_dialog views/dialogs/deleted_apps_dialog

## App registration: detail
- open (overview): App Registrations > Contoso CRM
- open (credentials): App Registrations > Contoso CRM > Credentials
- open (new secret): App Registrations > Contoso CRM > Credentials > New secret
- open (upload certificate): App Registrations > Contoso CRM > Credentials > Upload certificate
- open (rotate into vault): App Registrations > Contoso CRM > Credentials > Rotate into Key Vault…
- open (authentication): App Registrations > Contoso CRM > Authentication
- open (owners): App Registrations > Contoso CRM > Owners
- open (permissions): App Registrations > Fabrikam Mail Sync > API permissions
- open (expose an API): App Registrations > Adventure Works API > Expose an API
- open (conditional access): App Registrations > Contoso CRM > Conditional Access
- open (activity): App Registrations > Contoso CRM > Activity
- open (delete question): App Registrations > Contoso CRM > Delete
- open (loading): hang:get_application_detail > App Registrations > Contoso CRM
- open (failed): fail:get_application_detail > App Registrations > Contoso CRM
- by hand: a new secret shown once, several items open in the dock, unsaved edits and a reload, network lock, federated credential form
- files: views/application_detail_pane views/tabs/ hooks/pane_tabs components/open_items_workspace components/open_items_dock views/dialogs/secret_reveal_dialog views/dialogs/upload_certificate_dialog views/dialogs/network_lock_dialog views/dialogs/add_owner

## Granting and scoping access
- open (wizard): App Registrations > Fabrikam Mail Sync > API permissions > Grant access
- open (SharePoint app): App Registrations > Northwind SharePoint Bot > API permissions
- by hand: each scoping mechanism of the wizard to its last step, grant refused, move from an old policy, meeting policy, expiry, limit to an admin unit
- files: components/scope_wizard components/exchange_scoping_section components/sharepoint_sites_section components/sharepoint_item_scopes_section components/managed_scope_group_panel components/site_selection_panel components/item_selection_panel components/admin_unit_panel components/aap_migration_report components/retired_scope_groups views/dialogs/scope_remediation views/dialogs/migrate_legacy_scope views/dialogs/meeting_policy_dialog views/dialogs/grant_expiry_dialog

## Enterprise applications
- open (list): Enterprise Applications
- open (loading): hang:list_enterprise_applications > Enterprise Applications
- open (failed): fail:list_enterprise_applications > Enterprise Applications
- open (nothing matches): Enterprise Applications > Filter by name or app ID…=zzzz
- open (new application): Enterprise Applications > New application
- open (gallery): Enterprise Applications > New application > Browse the Entra gallery
- open (create your own): Enterprise Applications > New application > Create your own application
- by hand: each step of the single sign-on wizard
- files: views/enterprise_application_list views/enterprise_applications_view views/dialogs/new_app_chooser_dialog views/dialogs/gallery_dialog views/dialogs/sso_wizard_dialog components/claims_editor components/sso_summary

## Enterprise application: detail
- open (overview): Enterprise Applications > Salesforce
- open (SSO): Enterprise Applications > Salesforce > SSO
- open (credentials): Enterprise Applications > Salesforce > Credentials
- open (owners): Enterprise Applications > Salesforce > Owners
- open (permissions): Enterprise Applications > Salesforce > Permissions
- open (app roles): Enterprise Applications > Salesforce > App roles
- open (access): Enterprise Applications > Salesforce > Access
- open (provisioning): Enterprise Applications > Salesforce > Provisioning
- open (failed): fail:get_enterprise_application_detail > Enterprise Applications > Salesforce
- by hand: signing certificate at each step of its change, assigning a user or group
- files: views/enterprise_application_detail_pane/ components/claims_overview

## Managed identities
- open (list): Managed Identities
- open (failed): fail:list_managed_identities > Managed Identities
- open (overview): Managed Identities > aks-prod-identity
- open (permissions): Managed Identities > aks-prod-identity > Permissions
- open (Azure RBAC): Managed Identities > aks-prod-identity > Azure RBAC
- by hand: role assignment form
- files: views/managed_identities/ views/managed_identity_detail_pane

## Security: findings and all apps
- open (findings): Security
- open (one finding opened): Security > High-risk application permissions
- open (never scanned): set:get_cached_audit=null > Security
- open (last audit unreadable): fail:get_cached_audit > Security
- open (scan running): hang:run_audit > Security > Run audit
- open (scan failed): fail:run_audit > Security > Run audit
- open (scan cancelled): set:get_cached_audit.cancelled=true > Security
- open (scan cut short): set:get_cached_audit.truncated=true > Security
- open (sign-in consent needed): set:get_cached_audit.sign_in_consent_required=true > Security
- open (fix question): Security > Expired credentials > Remove 1 expired credential
- open (all apps): Security > All apps
- open (one app opened): Security > All apps > Open
- by hand: scan slowed down, bulk bar at each fix, fix finished with refusals, the nine finding groups the sample lacks
- files: views/security_view views/audit_view/ components/bulk_action_bar

## Security: dashboards
- open (credential expiry): Security > Credential expiry
- open (SSO certificates): Security > SSO certificates
- open (delegated grants): Security > Delegated grants
- open (application permissions): Security > Application permissions
- open (credential expiry, loading): hang:list_credential_expirations > Security > Credential expiry
- open (credential expiry, empty): set:list_credential_expirations=[] > Security > Credential expiry
- open (credential expiry, failed): fail:list_credential_expirations > Security > Credential expiry
- open (SSO certificates, failed): fail:list_sso_certificate_expirations > Security > SSO certificates
- open (application permissions, empty): set:list_app_permission_grants=[] > Security > Application permissions
- open (application permissions, failed): fail:list_app_permission_grants > Security > Application permissions
- files: components/audit_dashboard views/credentials_dashboard views/sso_certificates_dashboard views/consent_grants_view views/app_permission_grants_view

## Permission tester
- open (as opened): Permission Tester
- open (SharePoint): Permission Tester > SharePoint resource
- by hand: an identity picked, allowed, denied and unknown answers
- files: views/permission_tester_view

## Resource access
- open (mailboxes): Resource Access
- open (sites): Resource Access > Sites
- open (vault access): Resource Access > Vault access
- open (last site scan unreadable): fail:get_cached_site_sweep > Resource Access > Sites
- open (site scan failed): set:get_cached_site_sweep=null > fail:sweep_site_permissions > Resource Access > Sites > Scan sites
- open (mailbox check failed): fail:find_mailbox_reachers > Resource Access > shared@contoso.com=sales@contoso.com > Check mailbox
- by hand: a scan running, cancelled and incomplete, a mailbox checked
- files: views/resource_access/

## Bulk actions
- open (selected apps): Bulk Actions
- open (create apps): Bulk Actions > Create apps
- by hand: a file checked, a run with refusals
- files: views/bulk_actions_view

## Disaster recovery
- open (as opened): Disaster Recovery
- by hand: backing up, a plan loaded, the restore question, a restore report with secrets
- files: views/dr

## Key Vault
- open (as opened): Key Vault
- open (vault list failed): fail:list_available_key_vaults > Key Vault
- open (vault refused): fail:kv_list_secrets > Key Vault > kv-contoso-prod
- by hand: a vault opened, writing a secret
- files: views/key_vault_view components/vault_picker

## Guides
- open (list): Guides
- by hand: one guide opened, a guide kept open beside the app
- files: views/guides_view/

## Access readiness
- open (as opened): Account — access readiness, settings, sign out > Access Readiness
- open (failed): fail:check_readiness > Account — access readiness, settings, sign out > Access Readiness
- files: views/readiness_view components/verify_identity_button

## Settings
- open (app registration defaults): Account — access readiness, settings, sign out > Settings
- open (enterprise defaults): Account — access readiness, settings, sign out > Settings > Enterprise application defaults
- open (naming): Account — access readiness, settings, sign out > Settings > Naming defaults
- open (connection): Account — access readiness, settings, sign out > Settings > Tenant connection
- open (appearance): Account — access readiness, settings, sign out > Settings > Appearance
- files: views/settings_view components/owner_picker components/tenant_defaults_hint

## Shared parts
- files: util components/ui/ components/icon components/detail_header components/list_scaffold components/virtual_list components/saved_views components/index_cap_notice components/select_all_bar components/export_menu components/filter_chip components/filter_toggle components/date_range_filter components/modal_shell components/type_chip components/scope_badge components/requires_role components/feature_load_error components/scope_unavailable_banner components/directory_search components/group_autocomplete components/owners_table components/uri_list_editor components/permission_picker components/held_permissions_panel components/orgwide_scope_callout components/legacy_exchange_grants_callout components/collapsible_scoping_section components/directory_roles_section components/exchange_rbac_roles components/app_site_access_panel views/sp_permissions views/dialogs/confirm_dialog
