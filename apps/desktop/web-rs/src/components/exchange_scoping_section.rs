//! Collapsible "Exchange scoping" section rendered under the permissions table
//! (app-registration Permissions tab and enterprise-app Permissions content).
//! Folds in what used to be the standalone Exchange access tab: the coarse
//! "scope all mail permissions" RBAC-for-Applications grant, the current
//! Exchange role assignments, and the legacy Application Access Policy
//! migration. The old tab's "Effective mailbox scope" table is gone on
//! purpose — the per-row Scope badges in the table above are that view.
//!
//! An app registration's tab renders this only when the app declares an
//! Exchange-scopable permission, so the section never probes Exchange for the
//! vast majority of apps (a declaration survives the scoped grant's strip, so
//! a scoped app still shows it). A bare service principal has no declaration
//! and a scoped one holds no Entra grant, so its tabs read the role
//! assignments themselves (`exchange_rbac_roles`) and render this when a mail
//! permission is held OR an assignment exists. With no held mail permission
//! the section is "RBAC-only": nothing is left for a grant to derive roles
//! from, so it offers the managed group, the move and the removal only.

use leptos::prelude::*;

use azapptoolkit_core::defaults::TenantDefaults;

use crate::bindings::exchange::{self, AapMigrationReport};
use crate::bindings::{auth, defaults};
use crate::components::aap_migration_report::{AapMigrationReportView, AapMigrationStop};
use crate::components::collapsible_scoping_section::CollapsibleScopingSection;
use crate::components::group_autocomplete::MailboxGroupsField;
use crate::components::managed_scope_group_panel::ManagedScopeGroupPanel;
use crate::components::retired_scope_groups::RetiredScopeGroups;
use crate::components::scope_wizard::ScopeTarget;
use crate::components::ui::{
    Button, ButtonAppearance, Callout, DataTable, Field, FormError, Input, Spinner,
};
use crate::hooks::use_command::use_command;
use crate::state::use_session;
use crate::util::{count_noun, no_tenant, parse_lines};
use crate::views::dialogs::confirm_dialog::ConfirmDialog;

/// The sentence over the notes of a grant that came back with some. Not every
/// note doubts the grant: an expiry date that ended with the org-wide grant
/// leaves the access limited as asked.
pub(crate) fn what_the_notes_say(r: &exchange::ExchangeAccessResult) -> &'static str {
    if r.limited_as_asked() {
        "Access is limited as you asked. The notes below name each expiry date it doesn't carry."
    } else {
        "Some of what you asked for may not have been applied — read the notes below."
    }
}

// The principal this section addresses is a `ScopeTarget` — the SAME model the
// scoping wizard uses, and the one this file already imported for other reasons.
//
// It previously also defined its own `ExchangeScopeTarget::{Application,
// ServicePrincipal}` enum carrying the identical app-vs-SP distinction, so all
// three call sites built two values from one set of facts and kept them in
// step by hand. `ScopeTarget::object_id` already encodes the distinction
// (`Some` = app registration, whose roles come from the manifest; `None` = bare
// service principal, whose roles come from the permissions it holds), so the
// enum was a second spelling of a field that was already there.

#[component]
pub fn ExchangeScopingSection(
    /// appId (client id) — keys the role-assignment list and AAP migration.
    #[prop(into)]
    app_id: Signal<String>,
    #[prop(into)] target: Signal<ScopeTarget>,
    /// Mail permission values the principal HOLDS. Used only on the bare-SP
    /// path (an app registration's roles are derived from its manifest server
    /// side), so an app-registration caller passes an empty vec.
    #[prop(into, optional)]
    mail_permissions: Signal<Vec<String>>,
    /// The caller already lists this principal's role assignments above the
    /// section (the bare-SP tabs' "Exchange RBAC roles" table). The section
    /// then makes no read of its own and shows no second copy, and its Refresh
    /// reloads the caller.
    #[prop(optional)]
    roles_listed_by_caller: bool,
    /// Fired after a mutation (grant, or a non-dry-run migration with no
    /// failures). The caller's reload rebuilds this whole section, so durable
    /// success feedback rides a toast — inline notes here only survive on the
    /// error path (no reload happens then).
    on_changed: Callback<()>,
) -> impl IntoView {
    let session = use_session();
    let open = RwSignal::new(false);

    // Principal-aware copy: an app registration derives its mail roles from its
    // manifest, whereas a bare service principal (enterprise app or managed
    // identity) derives them from the permissions it actually holds. The noun
    // also tracks the principal kind so a managed identity never reads as
    // "application", and `is_mi` hides the AAP-migration block (never relevant
    // to a managed identity).
    let noun = Signal::derive(move || {
        if target.with(|t| t.is_managed_identity) {
            "managed identity"
        } else {
            "application"
        }
    });
    let derivation = Signal::derive(move || {
        if target.with(|t| t.object_id.is_some()) {
            "Roles are derived from the app's declared Mail/Calendars/Contacts permissions; one it holds but doesn't declare isn't scoped."
        } else {
            "Roles are derived from the Mail/Calendars/Contacts permissions it holds."
        }
    });
    let is_mi = Signal::derive(move || target.with(|t| t.is_managed_identity));
    // A bare service principal holding no mail permission: its mailbox access
    // is Exchange role assignments alone. A grant has nothing to derive roles
    // from (the backend refuses it, `no_scopable_permission`), and removing the
    // assignments revokes access instead of widening it to an Entra grant.
    let rbac_only = Signal::derive(move || {
        target.with(|t| t.object_id.is_none()) && mail_permissions.with(Vec::is_empty)
    });

    let groups_text = RwSignal::new(String::new());
    // Drives the shared-core grant flow (`run_grant`).
    // The consent fallback offers this component's OWN scope set, not the Graph
    // write scopes `use_command` defaults to: these mutations ride an on-demand
    // feature scope, so a `consent_required` here is closed by `exchange` — the
    // same key this file's existing "Grant consent" button already passes.
    // Offering the wrong set is the exact mis-mapping FR-02 found in the scope
    // wizard, where an org-wide Graph grant offered the Exchange scopes.
    // What "Remove all…" does depends on what is left behind it. Read once:
    // the caller rebuilds this section whenever the held permissions change.
    let remove_body = if rbac_only.get_untracked() {
        "This removes every Exchange role assignment for this principal. It holds no org-wide Microsoft Entra mail permission, so it loses its mailbox access entirely. The management scope and the mail-enabled group are left in place so the scoping can be re-applied."
    } else {
        "This removes every Exchange role assignment for this principal, so its mail permissions revert to the org-wide access the Entra grant allows — this widens access, it does not revoke it. The management scope and the mail-enabled group are left in place so the scoping can be re-applied."
    };
    let grant_cmd = use_command().with_consent_feature("exchange");

    // Resolved managed scope group (`app_scope_group_<appId>`) state — owned
    // here, populated by the embedded `ManagedScopeGroupPanel`, and read by
    // `do_grant_managed` to pull the group's SMTP for the recommended grant.
    #[allow(clippy::type_complexity)]
    let group_state: RwSignal<
        Option<Result<exchange::ExchangeScopeGroupDto, azapptoolkit_dto::UiError>>,
    > = RwSignal::new(None);

    // Drives the legacy Application Access Policy migration (`do_migrate`).
    let mig_cmd = use_command().with_consent_feature("exchange");
    // Tearing a scope back down. Without this the app could CREATE Exchange RBAC
    // scoping but not remove it — the operator had to drop to PowerShell to undo
    // something this tool did, which is the exact workflow it exists to replace.
    let remove_cmd = use_command().with_consent_feature("exchange");
    let confirm_remove = RwSignal::new(false);
    let mig_result: RwSignal<Option<AapMigrationReport>> = RwSignal::new(None);
    // True once a dry-run plan has landed for the current scope name; cleared
    // when a run starts, so the commit always follows a plan the operator read.
    let mig_planned = RwSignal::new(false);
    // The recommended grant's "this strips org-wide grants" confirmation.
    let confirm_strip = RwSignal::new(false);
    // The same strip from the Advanced block (free-text groups): it removes the
    // same org-wide grants, so it asks the same question.
    let confirm_strip_advanced = RwSignal::new(false);
    // A grant outcome that carries warnings, kept inline until it's been read.
    // A clean grant toasts and reloads the caller (which rebuilds this whole
    // section), but a warned one must survive that: the backend reports
    // "a management scope already exists for this app with a different group
    // set" as a warning, and it means the groups just requested were NOT
    // applied — counting the warnings in the toast made a no-op read as a
    // success. Same tradeoff `do_migrate` makes for a partial run; the
    // callout's own button runs the caller's reload once the notes are read.
    let grant_result: RwSignal<Option<exchange::ExchangeAccessResult>> = RwSignal::new(None);
    // Consolidating an EXISTING scope onto the managed group (copy the
    // mailboxes it covers today into the managed group, then repoint it). Runs
    // as a plan first — it rewrites what every role assignment on that scope
    // reaches, so the operator sees the mailbox list before committing.
    let move_cmd = use_command().with_consent_feature("exchange");
    let move_result: RwSignal<Option<exchange::ExchangeScopeConsolidationResult>> =
        RwSignal::new(None);
    // Optional override for the management-scope name. Blank => backend default.
    // The concrete default is surfaced as helper text — resolved from THIS
    // tenant's `scope_name_pattern` rather than assuming the built-in
    // `app_scope_<appId>`, or the hint would name a scope the backend never
    // creates for a tenant that configured a pattern. Not yet loaded ⇒
    // `TenantDefaults::default()`, whose answer *is* the built-in default.
    let scope_name_override = RwSignal::new(String::new());
    let tenant_defaults: RwSignal<Option<TenantDefaults>> = RwSignal::new(None);
    Effect::new(move |_| {
        // Gated on `open` like the assignments read, and re-runs on a tenant
        // switch (patterns are per-tenant). Nothing here reads `tenant_defaults`
        // reactively, so setting it can't re-trigger this.
        let Some(t) = session.active_tenant.get() else {
            return;
        };
        if !open.get() {
            return;
        }
        leptos::task::spawn_local(async move {
            tenant_defaults.set(Some(defaults::get_tenant_defaults(&t.tenant_id).await));
        });
    });
    let default_scope_name = Signal::derive(move || {
        tenant_defaults
            .get()
            .unwrap_or_default()
            .scope_name_for(&app_id.get())
    });

    // Bumped to refresh the assignments list (consent retry / manual refresh).
    let reload = RwSignal::new(0_u32);

    // Gated on `open` so a collapsed section costs no Exchange round trip.
    let assignments = LocalResource::new(move || {
        let tenant = session.active_tenant.get();
        let app_id = app_id.get();
        let is_open = open.get();
        let _ = reload.get();
        async move {
            if !is_open || roles_listed_by_caller {
                return Ok(Vec::new());
            }
            let Some(t) = tenant else {
                return Err(no_tenant());
            };
            exchange::list_exchange_role_assignments(&t.tenant_id, &app_id).await
        }
    });

    // Interactive consent for the Exchange admin scope, then refresh.
    let do_consent = move || {
        let Some(t) = session.active_tenant.get_untracked() else {
            return;
        };
        leptos::task::spawn_local(async move {
            let res = auth::request_scope_consent(&t.tenant_id, "exchange").await;
            if !session.is_active_tenant(&t.tenant_id) {
                return;
            }
            match res {
                Ok(()) => reload.update(|n| *n += 1),
                // The section's own consent button covers consent; a dead
                // session or rejected token needs the sink's lever.
                // The operator's own cancel of the browser prompt is not
                // an error; anything else must not vanish.
                Err(e) => {
                    if !session.report_if_session_lost(&e) && e.code != "cancelled" {
                        session.toast_error(format!("Couldn't grant consent: {}", e.message), None);
                    }
                }
            }
        });
    };

    // Shared grant core: scope the principal to `groups` (the managed group, or
    // the free-text advanced groups), assigning the mail roles and — when
    // `remove_unscoped` — stripping the org-wide Entra grant so scoping bites.
    let run_grant = move |groups: Vec<String>, remove_unscoped: bool| {
        if groups.is_empty() {
            grant_cmd.error.set(Some(
                "Add at least one mailbox to the managed group, or enter a group below.".into(),
            ));
            return;
        }
        let target = target.get();
        let held = mail_permissions.get();
        let app = app_id.get();
        grant_result.set(None);
        grant_cmd.run(
            move |r: exchange::ExchangeAccessResult| {
                if r.warnings.is_empty() {
                    session.toast_success(format!(
                        "Scope “{}”: assigned {}, skipped {}, removed {}.",
                        r.scope_name,
                        count_noun(r.roles_assigned.len(), "role", "roles"),
                        r.roles_skipped.len(),
                        count_noun(
                            r.removed_entra_grants.len(),
                            "org-wide grant",
                            "org-wide grants"
                        ),
                    ));
                    on_changed.try_run(());
                } else {
                    // Hold the reload so the notes survive to be read; refresh
                    // the assignments list in place (a local signal, unaffected).
                    grant_result.set(Some(r));
                    reload.update(|n| *n += 1);
                }
            },
            move |tenant_id| async move {
                // `object_id` IS the app-vs-SP distinction: an app
                // registration lets the backend read the manifest, a bare
                // service principal must be told which values it holds. Nobody
                // picks permissions here, hence the `false`.
                match &target.object_id {
                    Some(object_id) => {
                        exchange::grant_exchange_mailbox_access(
                            &tenant_id,
                            object_id,
                            None,
                            &groups,
                            remove_unscoped,
                            false,
                        )
                        .await
                    }
                    None => {
                        exchange::grant_managed_identity_scoped_exchange_access(
                            &tenant_id,
                            &target.sp_object_id,
                            &app,
                            &target.display_name,
                            &held,
                            &groups,
                            remove_unscoped,
                            false,
                        )
                        .await
                    }
                }
            },
        );
    };

    // Advanced path: scope to the free-text groups the user typed.
    let do_grant =
        move |remove_unscoped: bool| run_grant(parse_lines(&groups_text.get()), remove_unscoped);

    // Recommended path: scope to the toolkit-managed group. Requires the group
    // to exist (created by adding at least one mailbox).
    let do_grant_managed = move |remove_unscoped: bool| match group_state.get() {
        Some(Ok(g)) if g.exists => {
            let identifier = g
                .primary_smtp_address
                .clone()
                .unwrap_or_else(|| g.group_name.clone());
            run_grant(vec![identifier], remove_unscoped);
        }
        _ => grant_cmd.error.set(Some(
            "Add at least one mailbox first — that creates the managed group to scope to.".into(),
        )),
    };

    // Plan (dry_run) then commit. The plan is what makes this safe to offer as
    // a button: Exchange applies a repointed scope to every role assignment
    // using it, so the operator reads the mailbox list first.
    let do_move = move |dry_run: bool| {
        if move_cmd.busy.get_untracked() {
            return;
        }
        move_result.set(None);
        let app = app_id.get();
        move_cmd.run(
            move |r: exchange::ExchangeScopeConsolidationResult| {
                if r.repointed && r.warnings.is_empty() {
                    session.toast_success(format!("Scope now points at “{}”.", r.group_name));
                    on_changed.try_run(());
                } else {
                    // A plan, a fail-closed no-op, or a repoint with notes: all
                    // three have to be readable, so they stay inline (the same
                    // reason `grant_result` does).
                    move_result.set(Some(r));
                    reload.update(|n| *n += 1);
                }
            },
            move |tenant_id| async move {
                exchange::move_exchange_scope_to_managed_group(&tenant_id, &app, dry_run).await
            },
        );
    };

    let do_migrate = move |dry_run: bool| {
        if mig_cmd.busy.get_untracked() {
            return;
        }
        mig_result.set(None);
        mig_planned.set(false);
        let app_id = app_id.get();
        // Blank override => None, so the backend applies the `app_scope_<appId>` default.
        let scope = scope_name_override.get_untracked().trim().to_string();
        let scope = (!scope.is_empty()).then_some(scope);
        mig_cmd.run(
            move |r: AapMigrationReport| {
                // Only a clean run (`AapMigrationReport::is_clean`, the same
                // gate the Security tab's migrate dialog uses) toasts and
                // reloads the caller — the reload rebuilds this section, so
                // anything held here is gone. Every other shape keeps the
                // report inline, because the report is the only place that
                // says what happened: a dry run's plan; a `partial` item that
                // kept its legacy policy because a grant is still org-wide
                // (reported as a warning, not a failure); a failed app; and a
                // stopped run (Stop migration, or a dead session) with its
                // unattempted tail. Refresh picks up whatever did land.
                mig_planned.set(r.dry_run);
                if !r.is_clean() {
                    mig_result.set(Some(r));
                } else {
                    // One item per app; an app can fold several policies.
                    let policies: usize = r.items.iter().map(|i| i.removed_policies.len()).sum();
                    session.toast_success(format!(
                        "Migrated {}; removed {}.",
                        count_noun(r.items.len(), "app", "apps"),
                        count_noun(policies, "legacy policy", "legacy policies"),
                    ));
                    on_changed.try_run(());
                }
            },
            move |tenant_id| async move {
                exchange::migrate_application_access_policies(
                    &tenant_id,
                    Some(&app_id),
                    scope.as_deref(),
                    dry_run,
                )
                .await
            },
        );
    };

    view! {
        <CollapsibleScopingSection
            title="Exchange scoping"
            capability_key="exchange_rbac"
            open=open
        >
            <span class="ui-text">
                {move || {
                    format!(
                        "Manage which mailboxes this {}'s scoped mail access covers, using RBAC for Applications (the replacement for Application Access Policies). Add mailboxes to the toolkit-managed group, then grant once — afterwards you adjust who's in scope just by changing its membership (no re-grant needed). {}",
                        noun.get(),
                        derivation.get(),
                    )
                }}
            </span>

            <ManagedScopeGroupPanel app_id=app_id group_state=group_state />

            {move || rbac_only.get().then(|| view! {
                <Callout tone="info">
                    {format!(
                        "This {} holds no org-wide mail permission, so there is nothing further to scope: its mailbox access is the Exchange role assignments alone. Change which mailboxes it reaches by editing the managed group's members. To add another mail permission, use Grant access.",
                        noun.get_untracked(),
                    )}
                </Callout>
            })}
            {move || (!rbac_only.get()).then(|| view! {
            <div class="actions-row">
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                    on_click=Box::new(move |_| confirm_strip.set(true))
                    disabled=Signal::derive(move || grant_cmd.busy.get())
                >
                    {move || {
                        if grant_cmd.busy.get() {
                            view! { <Spinner /> }.into_any()
                        } else {
                            view! { "Grant scoped access (recommended)" }.into_any()
                        }
                    }}
                </Button>
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                    on_click=Box::new(move |_| do_grant_managed(false))
                    disabled=Signal::derive(move || grant_cmd.busy.get())
                >
                    "Grant, keep org-wide grants"
                </Button>
            </div>
            <span class="ui-text hint">
                {move || {
                    format!(
                        "“Recommended” also removes the {}'s org-wide Microsoft Entra grant for the scoped permissions — required for scoping to take effect. Only direct members are in scope (nested groups don't count), and Exchange can take 30 min–2 h to apply RBAC changes (the permission tester bypasses that cache).",
                        noun.get(),
                    )
                }}
            </span>
            })}

            // The recommended path strips org-wide grants, so it states that in
            // a confirm instead of leaving it to the hint above
            // (`frontend-workspace.md`, "Confirmation tiers"). It speaks for the
            // scoped permissions only: the principal may hold another, undeclared
            // or granted since this tab loaded.
            <ConfirmDialog
                open=confirm_strip
                title="Grant scoped access and remove org-wide grants?"
                body="Scoped access is granted first. Then the org-wide Microsoft Entra grants for the scoped mail permissions are removed, so this principal reaches only the mailboxes in the managed group with those permissions. If it holds another mail permission that Exchange can scope, that one stays organization-wide and the result names it. Exchange can take 30 min–2 h to apply the change."
                subject=Signal::derive(move || target.with(|t| t.display_name.clone()))
                confirm_label="Grant scoped access"
                on_confirm=Callback::new(move |_| {
                    confirm_strip.set(false);
                    do_grant_managed(true);
                })
                on_close=Callback::new(move |_| confirm_strip.set(false))
            />
            // The Advanced block's "remove org-wide" grant ran on one click
            // while the recommended one above asked first — the guard follows
            // what the action does, not which button started it.
            <ConfirmDialog
                open=confirm_strip_advanced
                title="Grant scoped access to these groups and remove org-wide grants?"
                body="Scoped access to the groups you entered is granted first. Then the org-wide Microsoft Entra grants for the scoped mail permissions are removed, so this principal reaches only the mailboxes in those groups with those permissions. If it holds another mail permission that Exchange can scope, that one stays organization-wide and the result names it. Exchange can take 30 min–2 h to apply the change."
                subject=Signal::derive(move || target.with(|t| t.display_name.clone()))
                confirm_label="Grant scoped access"
                on_confirm=Callback::new(move |_| {
                    confirm_strip_advanced.set(false);
                    do_grant(true);
                })
                on_close=Callback::new(move |_| confirm_strip_advanced.set(false))
            />

            // Warned grant outcome (either grant path — this sits above both).
            {move || {
                grant_result
                    .get()
                    .map(|r| {
                        let summary = format!(
                            "Scope “{}”: assigned {}, skipped {}, removed {}. {}",
                            r.scope_name,
                            count_noun(r.roles_assigned.len(), "role", "roles"),
                            r.roles_skipped.len(),
                            count_noun(r.removed_entra_grants.len(), "org-wide grant", "org-wide grants"),
                            what_the_notes_say(&r),
                        );
                        let filter = r.scope_filter.clone();
                        let warnings = r.warnings.clone();
                        view! {
                            <Callout tone="warn" role="status">
                                <span class="ui-text">{summary}</span>
                                <ul class="warnings">
                                    {warnings
                                        .into_iter()
                                        .map(|w| view! { <li>{w}</li> })
                                        .collect_view()}
                                </ul>
                                <span class="ui-text hint">
                                    {format!("Scope filter in effect: {filter}")}
                                </span>
                                <div class="actions-row">
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                        on_click=Box::new(move |_| {
                                            grant_result.set(None);
                                            on_changed.run(());
                                        })
                                    >
                                        "Dismiss & refresh"
                                    </Button>
                                </div>
                            </Callout>
                        }
                    })
            }}

                            {move || (!rbac_only.get()).then(|| view! {
                            <hr />
                            <strong>"Advanced: scope to existing groups"</strong>
                            <MailboxGroupsField
                                value=groups_text
                                label="Existing group identifiers (one per line)"
                            />
                            <div class="actions-row">
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                    on_click=Box::new(move |_| confirm_strip_advanced.set(true))
                                    disabled=Signal::derive(move || grant_cmd.busy.get())
                                >
                                    "Grant scoped (remove org-wide)"
                                </Button>
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                    on_click=Box::new(move |_| do_grant(false))
                                    disabled=Signal::derive(move || grant_cmd.busy.get())
                                >
                                    "Grant, keep org-wide grants"
                                </Button>
                            </div>
                            })}
                            {move || {
                                grant_cmd
                                    .error
                                    .get()
                                    .map(|e| view! { <FormError>{e}</FormError> })
                            }}

                            <hr />
                            <header class="row-between">
                                <strong>"Current Exchange role assignments"</strong>
                                <span class="row-actions">
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                        on_click=Box::new(move |_| do_move(true))
                                        disabled=Signal::derive(move || move_cmd.busy.get())
                                    >
                                        "Move to managed group…"
                                    </Button>
                                    {move || move_cmd.busy.get().then(|| view! { <ScopeMoveStop /> })}
                                    <Button
                                        class="button--danger"
                                        appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                        on_click=Box::new(move |_| confirm_remove.set(true))
                                        disabled=Signal::derive(move || remove_cmd.busy.get())
                                    >
                                        "Remove all…"
                                    </Button>
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                        on_click=Box::new(move |_| {
                                            if roles_listed_by_caller {
                                                on_changed.run(());
                                            } else {
                                                reload.update(|n| *n += 1);
                                            }
                                        })
                                    >
                                        "Refresh"
                                    </Button>
                                </span>
                            </header>
                            {move || {
                                move_cmd
                                    .error
                                    .get()
                                    .map(|e| view! { <FormError>{e}</FormError> })
                            }}
                            {move || {
                                move_result
                                    .get()
                                    .map(|r| {
                                        let tone = if r.repointed { "ok" } else { "warn" };
                                        let headline = match (r.dry_run, r.repointed) {
                                            // A plan the reads alone already show would be
                                            // refused: say so, never "copy N… then point".
                                            (true, _) if r.refused.is_some() => {
                                                format!(
                                                    "The move would be refused, so nothing will change: {}",
                                                    r.refused.clone().unwrap_or_default(),
                                                )
                                            }
                                            (false, false) if r.incomplete => {
                                                format!(
                                                    "Move stopped — scope “{}” still points at its current group(s).",
                                                    r.scope_name,
                                                )
                                            }
                                            (true, _) => {
                                                format!(
                                                    "Plan: copy {} into “{}”, then point scope “{}” at it. Nothing has changed yet.",
                                                    count_noun(r.members_copied.len(), "mailbox", "mailboxes"),
                                                    r.group_name,
                                                    r.scope_name,
                                                )
                                            }
                                            (false, true) => {
                                                format!(
                                                    "Scope “{}” now points at “{}” ({}).",
                                                    r.scope_name,
                                                    r.group_name,
                                                    count_noun(r.members_copied.len(), "mailbox", "mailboxes"),
                                                )
                                            }
                                            (false, false) => {
                                                format!(
                                                    "Scope “{}” was left unchanged — the move could not be completed safely.",
                                                    r.scope_name,
                                                )
                                            }
                                        };
                                        let mailboxes = r.members_copied.clone();
                                        let unverified = r.members_unverified.clone();
                                        let warnings = r.warnings.clone();
                                        let is_plan = r.dry_run;
                                        // Only a plan that can succeed offers "Move now".
                                        let can_move = is_plan && r.refused.is_none();
                                        let retired = r.retired_groups.clone();
                                        let retired_app_id = r.app_id.clone();
                                        view! {
                                            <Callout tone=tone role="status">
                                                <span class="ui-text">{headline}</span>
                                                {(!mailboxes.is_empty())
                                                    .then(|| {
                                                        view! {
                                                            <span class="ui-text hint">
                                                                {format!("Mailboxes: {}", mailboxes.join(", "))}
                                                            </span>
                                                        }
                                                    })}
                                                {(!unverified.is_empty())
                                                    .then(|| {
                                                        view! {
                                                            <FormError>
                                                                {format!(
                                                                    "Not verified in the managed group: {}",
                                                                    unverified.join(", "),
                                                                )}
                                                            </FormError>
                                                        }
                                                    })}
                                                {(!warnings.is_empty())
                                                    .then(|| {
                                                        view! {
                                                            <ul class="warnings">
                                                                {warnings
                                                                    .into_iter()
                                                                    .map(|w| view! { <li>{w}</li> })
                                                                    .collect_view()}
                                                            </ul>
                                                        }
                                                    })}
                                                // Names the group the scope no longer points at,
                                                // with its guarded cleanup. Empty (so absent)
                                                // unless the repoint actually happened.
                                                <RetiredScopeGroups
                                                    app_id=retired_app_id
                                                    groups=retired
                                                    on_deleted=Callback::new(move |()| {
                                                        reload.update(|n| *n += 1)
                                                    })
                                                />
                                                <div class="actions-row">
                                                    {can_move
                                                        .then(|| {
                                                            view! {
                                                                <Button
                                                                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                                                                    on_click=Box::new(move |_| do_move(false))
                                                                    disabled=Signal::derive(move || move_cmd.busy.get())
                                                                >
                                                                    "Move now"
                                                                </Button>
                                                            }
                                                        })}
                                                    <Button
                                                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                                        on_click=Box::new(move |_| {
                                                            move_result.set(None);
                                                            if !is_plan {
                                                                on_changed.run(());
                                                            }
                                                        })
                                                    >
                                                        {if is_plan { "Cancel" } else { "Dismiss & refresh" }}
                                                    </Button>
                                                </div>
                                            </Callout>
                                        }
                                    })
                            }}
                            {move || {
                                remove_cmd
                                    .error
                                    .get()
                                    .map(|e| view! { <FormError>{e}</FormError> })
                            }}
                            <ConfirmDialog
                                open=Signal::derive(move || confirm_remove.get())
                                title="Remove Exchange mailbox scoping?"
                                body=remove_body
                                // "This principal" is whichever detail window the
                                // section is mounted in, and the modal covers them
                                // all — so it names the principal it will widen.
                                subject=Signal::derive(move || target.with(|t| t.display_name.clone()))
                                confirm_label="Remove assignments"
                                busy=Signal::derive(move || remove_cmd.busy.get())
                                on_confirm=Callback::new(move |_| {
                                    let aid = app_id.get_untracked();
                                    remove_cmd
                                        .run(
                                            move |res: exchange::ExchangeAccessRemovalResult| {
                                                confirm_remove.set(false);
                                                let removed = count_noun(
                                                    res.removed_assignments.len(),
                                                    "Exchange role assignment",
                                                    "Exchange role assignments",
                                                );
                                                // A partial removal must not read as done:
                                                // whatever is still assigned still grants
                                                // mailbox access.
                                                match removal_failure_note(&res) {
                                                    Some(note) => {
                                                        session.toast_error(
                                                            format!("Removed {removed}, but {note}"),
                                                            None,
                                                        );
                                                    }
                                                    None => {
                                                        session.toast_success(format!("Removed {removed}"));
                                                    }
                                                }
                                                reload.update(|v| *v += 1);
                                                on_changed.try_run(());
                                            },
                                            move |tenant_id: String| async move {
                                                exchange::remove_exchange_mailbox_access(&tenant_id, &aid)
                                                    .await
                                            },
                                        );
                                })
                                on_close=Callback::new(move |_| confirm_remove.set(false))
                            />
                            {roles_listed_by_caller.then(|| view! {
                                <span class="ui-text hint">
                                    "Listed under Exchange RBAC roles above."
                                </span>
                            })}
                            {(!roles_listed_by_caller).then(|| view! {
                            <Suspense fallback=move || {
                                view! {
                                    <Spinner label="Loading…" />
                                }
                            }>
                                {move || Suspend::new(async move {
                                    match assignments.await {
                                        Ok(list) => {
                                            view! {
                                                <DataTable
                                                    headers=vec!["Role", "Scope"]
                                                    rows=list
                                                    empty_message=format!(
                                                        "No Exchange role assignments for this {}.",
                                                        noun.get_untracked(),
                                                    )
                                                    row=|a: exchange::ExchangeRoleAssignmentDto| {
                                                        let scope = assignment_scope_label(&a);
                                                        view! {
                                                            <tr>
                                                                <td>{a.role.unwrap_or_default()}</td>
                                                                <td class="mono">{scope}</td>
                                                            </tr>
                                                        }
                                                            .into_any()
                                                    }
                                                />
                                            }
                                                .into_any()
                                        }
                                        Err(e) => {
                                            let needs_consent = e.is_consent_required();
                                            view! {
                                                <Callout tone="warn">
                                                    <span class="ui-text">{e.message}</span>
                                                    <div class="actions-row">
                                                        {needs_consent
                                                            .then(|| {
                                                                view! {
                                                                    <Button
                                                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                                                        on_click=Box::new(move |_| do_consent())
                                                                    >
                                                                        "Grant consent & retry"
                                                                    </Button>
                                                                }
                                                            })}
                                                        <Button
                                                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                                            on_click=Box::new(move |_| reload.update(|n| *n += 1))
                                                        >
                                                            "Retry"
                                                        </Button>
                                                    </div>
                                                </Callout>
                                            }
                                                .into_any()
                                        }
                                    }
                                })}
                            </Suspense>
                            })}

                            {move || (!is_mi.get()).then(|| view! {
                            <hr />
                            <header class="row-between">
                                <strong>"Migrate legacy Application Access Policy"</strong>
                            </header>
                            <span class="ui-text">
                                "If this app is still scoped by a legacy Application Access Policy, migrate it to RBAC: the policy group's mailboxes (all the groups', if the app has several policies) are copied into the toolkit-managed group, a management scope is built over that group, the scoped roles are assigned, and the matching org-wide Entra grants are removed — Microsoft Graph mail permissions and the Exchange Web Services full_access_as_app scope alike. The legacy group is left in place for you to clean up. If any mailbox can't be verified in the managed group, the scope is built over the legacy group instead, so the app never loses reach. The legacy policy is deleted only once every grant it was confining has been re-scoped; anything left org-wide keeps its policy, because that policy is the only thing still restricting it. Only RestrictAccess policies are migrated: a DenyAccess policy is a blocklist and has no equivalent management scope. Preview first to see the plan."
                            </span>
                            <Field label="Management scope name (optional)">
                                <Input
                                    value=scope_name_override
                                    placeholder=Signal::derive(move || default_scope_name.get())
                                />
                            </Field>
                            <span class="ui-text hint">
                                "Leave blank to use the default "
                                <code>{move || default_scope_name.get()}</code>
                                "."
                            </span>
                            <div class="actions-row">
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                    on_click=Box::new(move |_| do_migrate(true))
                                    disabled=Signal::derive(move || mig_cmd.busy.get())
                                >
                                    "Preview migration"
                                </Button>
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                                    on_click=Box::new(move |_| do_migrate(false))
                                    // Never offer the commit before a plan has
                                    // been read — the plan is what surfaces the
                                    // fail-closed outcomes (same gate as the
                                    // Security tab's migrate dialog).
                                    disabled=Signal::derive(move || {
                                        mig_cmd.busy.get() || !mig_planned.get()
                                    })
                                >
                                    {move || {
                                        if mig_cmd.busy.get() {
                                            view! {
                                                <Spinner />
                                            }
                                                .into_any()
                                        } else {
                                            view! { "Migrate this app" }.into_any()
                                        }
                                    }}
                                </Button>
                                {move || mig_cmd.busy.get().then(|| view! { <AapMigrationStop /> })}
                            </div>
                            {move || {
                                (!mig_planned.get())
                                    .then(|| {
                                        view! {
                                            <span class="ui-text hint">
                                                "Preview the migration first — “Migrate this app” unlocks once a plan is shown."
                                            </span>
                                        }
                                    })
                            }}
                            {move || {
                                mig_cmd
                                    .error
                                    .get()
                                    .map(|e| view! { <FormError>{e}</FormError> })
                            }}
                            {move || {
                                mig_result
                                    .get()
                                    .map(|r| view! { <AapMigrationReportView report=r /> })
                            }}
                            })}
        </CollapsibleScopingSection>
    }
}

/// Stops an in-flight "Move to managed group" copy. Adds already in flight
/// finish; the scope keeps its current filter. Mounted only while the move is
/// busy, so each run gets a fresh button (the `AapMigrationStop` precedent).
#[component]
fn ScopeMoveStop() -> impl IntoView {
    let stopping = RwSignal::new(false);
    let do_stop = move |_| {
        if stopping.get() {
            return;
        }
        stopping.set(true);
        leptos::task::spawn_local(async move {
            let _ = exchange::cancel_scope_move().await;
        });
    };
    view! {
        <Button
            appearance=Signal::derive(|| ButtonAppearance::Subtle)
            on_click=Box::new(do_stop)
            disabled=Signal::derive(move || stopping.get())
        >
            {move || if stopping.get() { "Stopping…" } else { "Stop move" }}
        </Button>
    }
}

/// What a partial "Remove all…" left behind, or `None` when nothing failed:
/// "N could not be removed: Role (reason); …".
fn removal_failure_note(res: &exchange::ExchangeAccessRemovalResult) -> Option<String> {
    if res.failed.is_empty() {
        return None;
    }
    let list = res
        .failed
        .iter()
        .map(|f| format!("{} ({})", f.assignment, f.reason))
        .collect::<Vec<_>>()
        .join("; ");
    Some(format!(
        "{} could not be removed and still grant mailbox access: {list}",
        count_noun(res.failed.len(), "assignment", "assignments"),
    ))
}

/// The Scope cell of "Current Exchange role assignments". An assignment with
/// no management scope is org-wide only when nothing else confines it: one
/// made with `-RecipientAdministrativeUnitScope` reaches just that unit.
/// Blank strings count as absent. Other raw `RecipientWriteScope` values are
/// never shown: an unfamiliar value on a genuinely org-wide row would
/// otherwise read as a confinement.
pub(crate) fn assignment_scope_label(a: &exchange::ExchangeRoleAssignmentDto) -> String {
    let present = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if let Some(scope) = present(&a.custom_resource_scope) {
        return scope;
    }
    if let Some(unit) = present(&a.recipient_administrative_unit_scope) {
        return format!("Administrative unit {unit}");
    }
    let custom = present(&a.custom_recipient_write_scope);
    let is_au = present(&a.recipient_write_scope)
        .is_some_and(|t| t.eq_ignore_ascii_case("AdministrativeUnit"));
    match (is_au, custom) {
        (true, Some(unit)) => format!("Administrative unit {unit}"),
        (true, None) => "Administrative unit".to_string(),
        (false, Some(scope)) => scope,
        (false, None) => "(org-wide)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment() -> exchange::ExchangeRoleAssignmentDto {
        exchange::ExchangeRoleAssignmentDto {
            name: None,
            role: Some("Application Mail.Read".into()),
            custom_resource_scope: None,
            identity: None,
            recipient_write_scope: None,
            custom_recipient_write_scope: None,
            recipient_administrative_unit_scope: None,
        }
    }

    #[test]
    fn only_a_note_about_the_scoping_doubts_it() {
        let mut r = exchange::ExchangeAccessResult {
            app_id: "app-1".into(),
            service_principal_object_id: None,
            scope_name: "s".into(),
            scope_filter: String::new(),
            groups: Vec::new(),
            roles_assigned: Vec::new(),
            roles_skipped: Vec::new(),
            removed_entra_grants: vec!["Mail.Read".into()],
            warnings: vec!["Mail.Read was set to expire on 2099-01-01.".into()],
            expiries_ended: 1,
        };
        assert!(what_the_notes_say(&r).starts_with("Access is limited as you asked."));
        r.warnings
            .push("group 'Sales' not found in Exchange".into());
        assert!(what_the_notes_say(&r).contains("may not have been applied"));
    }

    #[test]
    fn a_partial_removal_names_what_is_still_assigned() {
        let mut res = exchange::ExchangeAccessRemovalResult {
            app_id: "app-1".into(),
            removed_assignments: vec!["Application Mail.Send".into()],
            failed: Vec::new(),
            warnings: Vec::new(),
        };
        assert_eq!(removal_failure_note(&res), None);
        res.failed.push(exchange::ExchangeAssignmentFailure {
            assignment: "Application Mail.Read".into(),
            reason: "denied".into(),
        });
        let note = removal_failure_note(&res).expect("a failure is reported");
        assert!(
            note.contains("1 assignment") && note.contains("Application Mail.Read (denied)"),
            "{note}"
        );
    }

    #[test]
    fn a_management_scope_wins_over_every_write_scope_field() {
        let a = exchange::ExchangeRoleAssignmentDto {
            custom_resource_scope: Some("app_scope_x".into()),
            recipient_write_scope: Some("AdministrativeUnit".into()),
            custom_recipient_write_scope: Some("au-1".into()),
            recipient_administrative_unit_scope: Some("au-2".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&a), "app_scope_x");
    }

    #[test]
    fn an_administrative_unit_scope_is_named_not_called_org_wide() {
        let named = exchange::ExchangeRoleAssignmentDto {
            recipient_administrative_unit_scope: Some("au-2".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&named), "Administrative unit au-2");

        let typed = exchange::ExchangeRoleAssignmentDto {
            recipient_write_scope: Some("administrativeunit".into()),
            custom_recipient_write_scope: Some("au-1".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&typed), "Administrative unit au-1");

        let bare = exchange::ExchangeRoleAssignmentDto {
            recipient_write_scope: Some("AdministrativeUnit".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&bare), "Administrative unit");
    }

    #[test]
    fn a_custom_recipient_write_scope_is_shown_by_name() {
        let a = exchange::ExchangeRoleAssignmentDto {
            recipient_write_scope: Some("CustomRecipientScope".into()),
            custom_recipient_write_scope: Some("Sales".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&a), "Sales");
    }

    #[test]
    fn nothing_confining_reads_org_wide_and_blanks_count_as_absent() {
        assert_eq!(assignment_scope_label(&assignment()), "(org-wide)");
        // An unfamiliar write-scope type alone is not a confinement.
        let unknown = exchange::ExchangeRoleAssignmentDto {
            recipient_write_scope: Some("Organization".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&unknown), "(org-wide)");
        let blanks = exchange::ExchangeRoleAssignmentDto {
            custom_resource_scope: Some("  ".into()),
            recipient_write_scope: Some(" ".into()),
            custom_recipient_write_scope: Some(String::new()),
            recipient_administrative_unit_scope: Some("\t".into()),
            ..assignment()
        };
        assert_eq!(assignment_scope_label(&blanks), "(org-wide)");
    }
}
