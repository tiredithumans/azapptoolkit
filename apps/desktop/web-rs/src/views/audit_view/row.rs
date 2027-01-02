//! Per-row actions for an audit finding: the "Open" deep-link plus any
//! one-click remediation the scorer attached.

use std::fmt::Write;

use azapptoolkit_core::audit::{
    AuditItem, AuditPrincipalKind, RemediationAction, RemediationKind, issue,
};
use leptos::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::HtmlElement;

use crate::bindings::remediation::{RedundantPermissionsOutcome, RevokeExpiredResult};
use crate::bindings::{enterprise_application, remediation};
use crate::components::ui::{Button, ButtonAppearance};
use crate::state::{Session, use_session};
use crate::util::plural;
use crate::views::dialogs::add_owner::AddOwnerButton;
use crate::views::dialogs::confirm_dialog::ConfirmDialog;
use crate::views::dialogs::migrate_legacy_scope::MigrateLegacyScopeButton;
use crate::views::dialogs::scope_remediation::{
    ScopeDirectoryWriteButton, ScopeFixTarget, ScopeMailboxButton, ScopeSharePointButton,
};
use azapptoolkit_dto::permissions::GrantRef;

use super::controller::AuditController;
use super::groups::{GroupSpec, group_remediation_kinds};

/// Lands a row Fix's failure: the recovery lever when one applies (a session
/// that dies mid-Fix needs Re-authenticate, not a red line saying "sign in
/// again") and the dialog's inline text — `Session::fail_inline`, for the
/// three hand-spawned Fixes below.
fn fail_fix(session: Session, error: RwSignal<Option<String>>, e: azapptoolkit_dto::UiError) {
    session.fail_inline(&e, "write", error);
}

/// Which detail-pane tab this row's "Open" deep-link lands on.
///
/// Under a finding section, the section decides (`GroupSpec::tab`): the
/// operator opened *that* finding, so Open must land where *it* is acted on —
/// otherwise Open from "Expired credentials" landed on Permissions, because the
/// item-wide scan below ranks a scoping finding the same app also tripped
/// above the credential one. Without a section (the ungrouped All-apps pane)
/// the row stands for the whole app, so the scan picks its most actionable tab.
///
/// Which *pane* opens follows `principal_kind`; the managed-identity pane has
/// only Overview and Permissions, so anything else is clamped to Overview
/// rather than deep-linking a tab that pane never renders.
fn target_tab(item: &AuditItem, section: Option<&GroupSpec>) -> &'static str {
    let tab = match section {
        Some(spec) => spec.tab,
        None => scan_item_for_tab(item),
    };
    if item.principal_kind == AuditPrincipalKind::ManagedIdentity
        && !matches!(tab, "overview" | "permissions")
    {
        return "overview";
    }
    tab
}

/// The item-wide fallback: the most actionable tab across *every* finding this
/// item tripped (mailbox/site scoping and risky perms → Permissions, which
/// hosts the Exchange/SharePoint scoping sections; ownership → Owners; expiry →
/// Credentials), falling back to Overview.
fn scan_item_for_tab(item: &AuditItem) -> &'static str {
    use azapptoolkit_core::audit::CredentialStatus;
    let has = |p: &str| item.issues.iter().any(|x| x.starts_with(p));
    if has(issue::ORG_WIDE_MAILBOX)
        || item
            .issues
            .iter()
            .any(|x| x.contains(issue::SCOPED_VIA_RBAC))
        // The Permissions tab hosts the Exchange scoping section, which is where
        // a legacy policy is managed by hand once the operator wants more than
        // the one-click migration.
        || has(issue::LEGACY_MAILBOX_POLICY)
        // The three "cannot be confined here" markers carry no one-click Fix,
        // so the Permissions tab — where the grant itself is removed or
        // re-declared on the confinable resource — is the only place to act.
        || has(issue::UNSCOPABLE_LEGACY_MAILBOX)
        || has(issue::UNCONFINABLE_MAILBOX)
        || has(issue::UNCONFINABLE_SHAREPOINT)
        || has(issue::ORG_WIDE_SHAREPOINT)
        // Org-wide Files is advisory too — the only action is on the
        // Permissions tab (remove the grant, or add the item-level scope).
        || has(issue::ORG_WIDE_FILES)
        || has(issue::SCOPED_SHAREPOINT)
        || has(issue::HIGH_RISK_APP_PERMS)
        || has(issue::HIGH_RISK_DELEGATED_PERMS)
        || has(issue::REDUNDANT_APP_PERMS)
        // The Permissions tab lists the principal's directory roles.
        || has(issue::PRIVILEGED_DIRECTORY_ROLES)
        || has(issue::UNIT_LIMITED_ADMIN_ROLES)
    {
        "permissions"
    } else if has(issue::NO_OWNERS) || has(issue::SINGLE_OWNER) {
        "owners"
    } else if matches!(
        item.credential_status,
        CredentialStatus::ExpiringSoon | CredentialStatus::Expired
    ) {
        "credentials"
    } else {
        "overview"
    }
}

/// The action for `kind`, if the item carries one AND this surface is allowed to
/// offer that kind. `kinds = None` means "no rule context" — the All-apps pane,
/// whose row stands for the whole application, so every attached Fix shows.
/// Under a finding group it is `Some(group_remediation_kinds(key))`, which keeps
/// a section to the Fix for its own rule.
fn pick(
    item: &AuditItem,
    kinds: Option<&[RemediationKind]>,
    kind: RemediationKind,
) -> Option<RemediationAction> {
    if kinds.is_some_and(|allowed| !allowed.contains(&kind)) {
        return None;
    }
    item.remediations.iter().find(|r| r.kind == kind).cloned()
}

/// Per-row actions for an audit finding. Always renders an "Open" deep-link into
/// the app's detail pane (turning the audit from a dead-end table into a
/// launchpad), followed by the one-click remediations the scorer attached that
/// this surface owns: remove-expired-credentials (a confirm dialog naming the
/// credentials) and the scoping fixes (guided group/site modals). On success
/// each reports through the controller's wrapper for its OWN kind
/// (`AuditController::done_for`), so the controller drops just that
/// remediation — the button disappears for good (surviving facet/search
/// changes) while the row's other Fixes, which nothing has fixed yet, stay
/// put. The audit cache is busted server-side, so a re-run reflects the new
/// scores.
#[component]
pub(super) fn AuditRowActions(
    item: AuditItem,
    /// The finding section rendering this row. It decides both which Fixes
    /// show (its own rule's) and where "Open" lands — a row listed under
    /// several sections must not offer, or deep-link to, a sibling's finding.
    /// Omitted by the All-apps pane, which is not grouped by rule: there the
    /// row stands for the whole app and offers everything it carries.
    #[prop(optional)]
    section: Option<&'static GroupSpec>,
) -> impl IntoView {
    let session = use_session();
    let ctrl = expect_context::<AuditController>();
    // Each button reports the kind it fixed, so the controller clears that one
    // remediation instead of the row's whole set. The wrappers are the
    // controller's, not this row's: a wrapper owned here died with the row,
    // and a Fix whose row was rebuilt mid-flight then reported to nobody.
    let done = move |kind: RemediationKind| ctrl.done_for(kind);
    let kinds = section.map(|s| group_remediation_kinds(s.key));
    let find = |k: RemediationKind| pick(&item, kinds, k);
    let expired = find(RemediationKind::RemoveExpiredCredentials);
    let redundant = find(RemediationKind::RemoveRedundantPermissions);
    let mailbox = find(RemediationKind::ScopeMailboxAccess);
    let migrate = find(RemediationKind::MigrateApplicationAccessPolicy);
    let sharepoint = find(RemediationKind::ScopeSharePointAccess);
    let add_owner = find(RemediationKind::AddOwner);
    let disable = find(RemediationKind::DisableSignIn);
    let revoke_expired = find(RemediationKind::RevokeExpiredGrants);
    let directory_write = find(RemediationKind::ScopeDirectoryWrite);

    let tab = target_tab(&item, section);
    let kind = item.principal_kind;
    let object_id = item.object_id.clone();
    // SP-only rows route their scope Fixes to the SP-only cores, which need the
    // appId + display name alongside the SP object id — all on the item.
    let scope_target = match kind {
        AuditPrincipalKind::Application => ScopeFixTarget::AppReg {
            object_id: object_id.clone(),
        },
        AuditPrincipalKind::ServicePrincipal | AuditPrincipalKind::ManagedIdentity => {
            ScopeFixTarget::ServicePrincipal {
                sp_object_id: object_id.clone(),
                app_id: item.app_id.clone(),
                display_name: item.application_name.clone(),
            }
        }
    };
    let oid_open = object_id.clone();
    let oid_r = object_id.clone();
    let oid_owner = object_id.clone();
    let oid_disable = object_id.clone();
    // The legacy-policy migration is keyed on the **appId** (a policy names the
    // application, not a directory object), and works from granted roles — so it
    // needs no `ScopeFixTarget` split: one call serves an app registration, a
    // foreign enterprise app and a managed identity alike. `row_id` stays the
    // audit row's object id so `on_done` clears the right row.
    let app_id_migrate = item.app_id.clone();
    let oid_migrate = object_id.clone();
    // Every confirm dialog names the app: the modal covers the row it was opened
    // from.
    let app_name_expired = item.application_name.clone();
    let app_name_redundant = item.application_name.clone();
    let app_name_disable = item.application_name.clone();
    let app_name_revoke = item.application_name.clone();
    let oid_revoke = object_id.clone();
    let grants_revoke: Vec<GrantRef> = item
        .expired_grants
        .iter()
        .map(|e| GrantRef {
            resource_app_id: e.resource_app_id.clone(),
            app_role_id: e.app_role_id.clone(),
        })
        .collect();
    let target_m = scope_target.clone();
    let target_d = scope_target.clone();
    let app_id_directory = item.app_id.clone();
    let target_s = scope_target;

    // A landed Fix re-keys this row, so the stack is rebuilt and the focus
    // that was on its Fix button fell to <body>. The controller names the row
    // to re-focus; the rebuilt stack claims it from its own effect (never a
    // rAF — it does not fire in a hidden tab). Claimed only when focus truly
    // moved: the same app may sit in the keep-alive All-apps pane too, whose
    // hidden copy must not consume the hand-over.
    let stack_ref: NodeRef<leptos::html::Div> = NodeRef::new();
    let focus_oid = object_id.clone();
    Effect::new(move |_| {
        if ctrl.focus_row.get().as_deref() != Some(focus_oid.as_str()) {
            return;
        }
        // Only a focus that was actually lost is restored: if the operator
        // has moved on (typing in the search box, say), the hand-over is
        // stale and is dropped rather than pulling focus away.
        let lost = document()
            .active_element()
            .is_none_or(|a| a.tag_name().eq_ignore_ascii_case("body"));
        if !lost {
            ctrl.focus_row.set(None);
            return;
        }
        if let Some(stack) = stack_ref.get()
            && let Ok(Some(btn)) = stack.query_selector("button")
            && let Some(btn) = btn.dyn_ref::<HtmlElement>()
        {
            let _ = btn.focus();
            let placed = document()
                .active_element()
                .is_some_and(|a| &a == btn.unchecked_ref::<web_sys::Element>());
            if placed {
                ctrl.focus_row.set(None);
            }
        }
    });
    view! {
        <div class="audit-actions-stack" node_ref=stack_ref>
            <Button
                appearance=Signal::derive(|| ButtonAppearance::Subtle)
                on_click=Box::new(move |_| match kind {
                    AuditPrincipalKind::Application => {
                        session.open_app_on_tab(oid_open.clone(), tab)
                    }
                    AuditPrincipalKind::ServicePrincipal => {
                        session.open_enterprise_on_tab(oid_open.clone(), tab)
                    }
                    AuditPrincipalKind::ManagedIdentity => {
                        session.open_managed_identity_on_tab(oid_open.clone(), tab)
                    }
                })
            >
                "Open"
            </Button>
            {expired
                .map(|action| {
                    view! {
                        <ExpiredCredsAction
                            object_id=object_id.clone()
                            app_name=app_name_expired.clone()
                            action=action
                            on_done=done(RemediationKind::RemoveExpiredCredentials)
                        />
                    }
                })}
            {redundant
                .map(|action| {
                    view! {
                        <RedundantPermsAction
                            object_id=oid_r.clone()
                            app_name=app_name_redundant.clone()
                            action=action
                            on_done=done(RemediationKind::RemoveRedundantPermissions)
                        />
                    }
                })}
            {mailbox
                .map(|action| {
                    view! {
                        <ScopeMailboxButton
                            target=target_m.clone()
                            action=action
                            on_done=done(RemediationKind::ScopeMailboxAccess)
                        />
                    }
                })}
            {migrate
                .map(|action| {
                    view! {
                        <MigrateLegacyScopeButton
                            app_id=app_id_migrate.clone()
                            row_id=oid_migrate.clone()
                            action=action
                            on_done=done(RemediationKind::MigrateApplicationAccessPolicy)
                        />
                    }
                })}
            {sharepoint
                .map(|action| {
                    view! {
                        <ScopeSharePointButton
                            target=target_s.clone()
                            action=action
                            on_done=done(RemediationKind::ScopeSharePointAccess)
                        />
                    }
                })}
            {add_owner
                .map(|action| {
                    view! {
                        <AddOwnerButton
                            object_id=oid_owner.clone()
                            action=action
                            on_done=done(RemediationKind::AddOwner)
                        />
                    }
                })}
            {disable
                .map(|action| {
                    view! {
                        <DisableSignInAction
                            object_id=oid_disable.clone()
                            principal_kind=kind
                            app_name=app_name_disable.clone()
                            action=action
                            on_done=done(RemediationKind::DisableSignIn)
                        />
                    }
                })}
            {directory_write
                .map(|action| {
                    view! {
                        <ScopeDirectoryWriteButton
                            target=target_d.clone()
                            app_id=app_id_directory.clone()
                            action=action
                            on_limited=ctrl.directory_write_limited
                        />
                    }
                })}
            {revoke_expired
                .map(|action| {
                    view! {
                        <RevokeExpiredGrantsAction
                            object_id=oid_revoke.clone()
                            principal_kind=kind
                            grants=grants_revoke.clone()
                            app_name=app_name_revoke.clone()
                            action=action
                            on_done=done(RemediationKind::RevokeExpiredGrants)
                        />
                    }
                })}
        </div>
    }
}

/// The disable-sign-in fix for an unused app or a principal Identity Protection
/// flags as risky: a button gated by a confirm dialog naming the app. Sets
/// `accountEnabled: false` on the app's service principal — reversible any time
/// from the enterprise app's Overview toggle, which is why a plain confirm (no
/// typed keyword) suffices.
#[component]
fn DisableSignInAction(
    /// The audit row's object id: the application for an app registration, the
    /// service principal for a row without one.
    object_id: String,
    /// Which of the two `object_id` names, so which command disables it.
    principal_kind: AuditPrincipalKind,
    /// The dialog's subject. Its siblings pass `action.detail`, which names the
    /// credentials or permissions they remove; this action changes the *app*, so
    /// the app is what the dialog has to name. `detail` here is a rationale
    /// ("No recent sign-in activity…") the body already covers, and
    /// `ConfirmDialog::subject` is documented as the object being affected.
    app_name: String,
    action: RemediationAction,
    #[prop(into)] on_done: Callback<String>,
) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    let open = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let confirm = move |()| {
        if busy.get() {
            return;
        }
        busy.set(true);
        error.set(None);
        let object_id = object_id.clone();
        let tenant = tenant.get();
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                busy.set(false);
                return;
            };
            // The remediation starts from the app registration, which a risky
            // foreign app doesn't have here.
            let res = match principal_kind {
                AuditPrincipalKind::Application => {
                    remediation::remediate_disable_sign_in(&t.tenant_id, &object_id).await
                }
                AuditPrincipalKind::ServicePrincipal | AuditPrincipalKind::ManagedIdentity => {
                    enterprise_application::set_enterprise_app_account_enabled(
                        &t.tenant_id,
                        &object_id,
                        false,
                    )
                    .await
                }
            };
            // Sign-out mid-Fix: the toast would surface at the next sign-in.
            if !session.is_active_tenant(&t.tenant_id) {
                busy.set(false);
                return;
            }
            match res {
                Ok(()) => {
                    open.set(false);
                    session.toast_success(
                        "Sign-in disabled — re-enable anytime from the enterprise app's Overview. Re-run the audit to refresh scores.",
                    );
                    on_done.try_run(object_id);
                }
                Err(e) => fail_fix(session, error, e),
            }
            busy.set(false);
        });
    };

    let label = action.label.clone();
    let detail = action.detail.clone();

    view! {
        <div class="audit-actions">
            <Button
                appearance=Signal::derive(|| ButtonAppearance::Secondary)
                on_click=Box::new(move |_| open.set(true))
            >
                {label}
            </Button>
            <div class="audit-actions__preview">{detail}</div>
            <ConfirmDialog
                open=Signal::derive(move || open.get())
                title="Disable sign-in?"
                body="Blocks token issuance for this app by disabling its service principal. This is reversible — re-enable it anytime from the enterprise app's Overview tab. Nothing is deleted. Re-run the audit afterward to refresh scores."
                // The modal covers the row it was opened from, and every
                // app's dialog is otherwise identical.
                subject=app_name
                confirm_label="Disable sign-in"
                busy=Signal::derive(move || busy.get())
                error=Signal::derive(move || error.get())
                on_confirm=Callback::new(confirm)
                on_close=Callback::new(move |()| open.set(false))
            />
        </div>
    }
        .into_any()
}

/// The toast for a revoke-expired-grants run, and whether the finding cleared
/// (nothing failed).
fn revoke_expired_report(r: &RevokeExpiredResult) -> (String, bool) {
    // A warning may be an expiry that stayed, so only a run without one says
    // the dates are cleared.
    let cleared = |note: &'static str| if r.warnings.is_empty() { note } else { "" };
    let mut parts: Vec<String> = Vec::new();
    if !r.revoked.is_empty() {
        parts.push(format!("Revoked {}.", r.revoked.join(", ")));
    }
    if !r.already_gone.is_empty() {
        parts.push(format!(
            "No longer held: {}{}.",
            r.already_gone.join(", "),
            cleared(" (expiry cleared)")
        ));
    }
    if !r.kept_in_exchange.is_empty() {
        parts.push(format!(
            "Exchange still gives the app this access, so kept in its API permissions: {}{}. \
             \"Grant admin consent\" would give it back for every mailbox, with no expiry date.",
            r.kept_in_exchange.join(", "),
            cleared(" (old expiry cleared)")
        ));
    }
    if !r.regranted.is_empty() {
        parts.push(format!(
            "Granted again after its expiry date, so kept: {}{}.",
            r.regranted.join(", "),
            cleared(" (old expiry cleared)")
        ));
    }
    if !r.unchanged.is_empty() {
        parts.push(format!(
            "No longer past an expiry date: {} — nothing revoked; re-run the audit.",
            r.unchanged.join(", ")
        ));
    }
    if !r.failed.is_empty() {
        let why = r
            .error
            .as_ref()
            .map(|e| format!(" ({})", e.message))
            .unwrap_or_default();
        parts.push(format!(
            "Couldn't revoke {}{why} — try again, or revoke on the Permissions tab.",
            r.failed.join(", ")
        ));
    }
    parts.extend(r.warnings.iter().cloned());
    if parts.is_empty() {
        parts.push("Nothing to revoke.".to_string());
    }
    // Done only when nothing failed and nothing was left undone.
    let done = r.failed.is_empty() && r.warnings.is_empty() && r.error.is_none();
    (parts.join(" "), done)
}

/// Rule 25's Fix: revokes the grants whose expiry passed (the backend re-reads
/// both the dates and the held grants live). Removes access the operator
/// already chose to end, so a click-confirm naming the app and grants.
#[component]
fn RevokeExpiredGrantsAction(
    object_id: String,
    principal_kind: AuditPrincipalKind,
    /// The grants the confirm names: the Fix revokes exactly these.
    grants: Vec<GrantRef>,
    app_name: String,
    action: RemediationAction,
    #[prop(into)] on_done: Callback<String>,
) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;
    let open = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let confirm = move |()| {
        if busy.get() {
            return;
        }
        busy.set(true);
        error.set(None);
        let object_id = object_id.clone();
        let grants = grants.clone();
        let tenant = tenant.get();
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                busy.set(false);
                return;
            };
            let res = remediation::remediate_revoke_expired_grants(
                &t.tenant_id,
                &object_id,
                principal_kind,
                &grants,
            )
            .await;
            if !session.is_active_tenant(&t.tenant_id) {
                busy.set(false);
                return;
            }
            match res {
                Ok(r) => {
                    open.set(false);
                    let (msg, done) = revoke_expired_report(&r);
                    if done {
                        session.toast_success(msg);
                        on_done.try_run(object_id);
                    } else {
                        // Unfinished work keeps the Fix and a toast that stays;
                        // a failure's code raises its lever (re-authenticate,
                        // consent) like any other command's.
                        session.toast_error(msg, None);
                        if let Some(e) = &r.error {
                            session.report_command_error(e);
                        }
                    }
                }
                Err(e) => fail_fix(session, error, e),
            }
            busy.set(false);
        });
    };

    let label = action.label.clone();
    let subject = format!("{app_name}: {}", action.targets.join(", "));

    view! {
        <div class="audit-actions">
            <Button
                class="button--danger"
                appearance=Signal::derive(|| ButtonAppearance::Secondary)
                on_click=Box::new(move |_| open.set(true))
            >
                {label}
            </Button>
            <ConfirmDialog
                open=Signal::derive(move || open.get())
                title="Revoke expired grants?"
                body="Revokes these application permissions now: their expiry dates have passed. On an app registration they're also removed from its API permissions. A mailbox permission stays there if Exchange still gives it to the app, or can't be checked. To keep one, cancel and set a new expiry on the Permissions tab instead."
                subject=subject
                confirm_label="Revoke"
                busy=Signal::derive(move || busy.get())
                error=Signal::derive(move || error.get())
                on_confirm=Callback::new(confirm)
                on_close=Callback::new(move |()| open.set(false))
            />
        </div>
    }
    .into_any()
}

/// What the remove-redundant-permissions Fix reports, and whether it cleared the
/// finding (`true` ⇒ the row's Fix can go).
///
/// Cleared only when nothing is `skipped`: a skipped value is still declared
/// (and possibly granted) because its covering permission isn't confirmed
/// org-wide — revoked, scoped via Exchange, or Exchange couldn't be checked — so
/// the finding stands. Gating on a non-empty `removed` instead would hide the
/// Fix while a skipped value remains, and keep it forever after an idempotent
/// re-run that found nothing left to do.
fn redundant_outcome_report(o: &RedundantPermissionsOutcome) -> (String, bool) {
    let n = o.removed.len();
    let mut msg = format!("Removed {n} redundant permission{}", plural(n));
    if !o.skipped.is_empty() {
        let _ = write!(
            msg,
            "; kept {} — its covering permission isn't confirmed org-wide (revoked, scoped \
             via Exchange, or Exchange couldn't be checked)",
            o.skipped.join(", ")
        );
    }
    msg.push_str(" — re-run the audit to refresh scores.");
    (msg, o.skipped.is_empty())
}

/// The remove-redundant-permissions fix: a button gated by a confirm dialog
/// that names the narrower permissions (the same string previewed in-row). The
/// backend re-plans against the live manifest + grants, so the toast reports
/// what was actually removed/kept — see [`redundant_outcome_report`].
#[component]
fn RedundantPermsAction(
    object_id: String,
    app_name: String,
    action: RemediationAction,
    #[prop(into)] on_done: Callback<String>,
) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    let open = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let confirm = move |()| {
        if busy.get() {
            return;
        }
        busy.set(true);
        error.set(None);
        let object_id = object_id.clone();
        let tenant = tenant.get();
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                busy.set(false);
                return;
            };
            let res =
                remediation::remediate_remove_redundant_permissions(&t.tenant_id, &object_id).await;
            if !session.is_active_tenant(&t.tenant_id) {
                busy.set(false);
                return;
            }
            match res {
                Ok(outcome) => {
                    open.set(false);
                    let (msg, fixed) = redundant_outcome_report(&outcome);
                    if fixed {
                        session.toast_success(msg);
                        on_done.try_run(object_id);
                    } else {
                        // Something the Fix offered is still in place, so the
                        // finding stands and the Fix stays on the row. An error
                        // toast lingers until read (the credentials tab's
                        // partial-failure precedent).
                        session.toast_error(msg, None);
                    }
                }
                Err(e) => fail_fix(session, error, e),
            }
            busy.set(false);
        });
    };

    let label = action.label.clone();
    let detail = action.detail.clone();
    // The modal covers the row it was opened from, so it names the app and
    // the permissions itself rather than pointing at a column it is sitting on top of.
    let subject = format!("{app_name} · {}", action.detail);

    view! {
        <div class="audit-actions">
            <Button
                class="button--danger"
                appearance=Signal::derive(|| ButtonAppearance::Secondary)
                on_click=Box::new(move |_| open.set(true))
            >
                {label}
            </Button>
            <div class="audit-actions__preview">{detail}</div>
            <ConfirmDialog
                open=Signal::derive(move || open.get())
                title="Remove redundant permissions?"
                body="Removes these narrower permissions — a broader permission this app also holds already grants the same access, so its calls keep working. Each removal is re-checked against the live grants first; a permission whose covering grant has since been revoked or scoped, or can't be confirmed, is kept. Re-run the audit afterward to refresh scores."
                subject=subject
                confirm_label="Remove"
                busy=Signal::derive(move || busy.get())
                error=Signal::derive(move || error.get())
                on_confirm=Callback::new(confirm)
                on_close=Callback::new(move |()| open.set(false))
            />
        </div>
    }
        .into_any()
}

/// The remove-expired-credentials fix: a button gated by a confirm dialog that
/// names the specific credentials (the same string previewed in-row).
#[component]
fn ExpiredCredsAction(
    object_id: String,
    app_name: String,
    action: RemediationAction,
    #[prop(into)] on_done: Callback<String>,
) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    let open = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let confirm = move |()| {
        if busy.get() {
            return;
        }
        busy.set(true);
        error.set(None);
        let object_id = object_id.clone();
        let tenant = tenant.get();
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                busy.set(false);
                return;
            };
            let res =
                remediation::remediate_remove_expired_credentials(&t.tenant_id, &object_id).await;
            if !session.is_active_tenant(&t.tenant_id) {
                busy.set(false);
                return;
            }
            match res {
                Ok(outcome) => {
                    open.set(false);
                    let n = outcome.removed_secrets + outcome.removed_certificates;
                    session.toast_success(
                        format!(
                            "Removed {n} expired credential{} — re-run the audit to refresh scores.",
                            plural(n)
                        )
                        .as_str(),
                    );
                    // Parent drops this item's remediations → button replaced by
                    // "—", and the state can't be lost by a re-render.
                    on_done.try_run(object_id);
                }
                Err(e) => fail_fix(session, error, e),
            }
            busy.set(false);
        });
    };

    let label = action.label.clone();
    let detail = action.detail.clone();
    // The modal covers the in-row preview naming these credentials, so it
    // restates them, after the app they belong to: two apps can hold a secret of
    // the same name.
    let subject = format!("{app_name} · {}", action.detail);

    view! {
        <div class="audit-actions">
            <Button
                class="button--danger"
                appearance=Signal::derive(|| ButtonAppearance::Secondary)
                on_click=Box::new(move |_| open.set(true))
            >
                {label}
            </Button>
            <div class="audit-actions__preview">{detail}</div>
            <ConfirmDialog
                open=Signal::derive(move || open.get())
                title="Remove expired credentials?"
                body="Permanently removes this app's expired secrets and certificates. Expired credentials can't authenticate, so removing them won't disrupt a working sign-in — you can add a new credential anytime. Re-run the audit afterward to refresh scores."
                subject=subject
                confirm_label="Remove"
                busy=Signal::derive(move || busy.get())
                error=Signal::derive(move || error.get())
                on_confirm=Callback::new(confirm)
                on_close=Callback::new(move |()| open.set(false))
            />
        </div>
    }
        .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use azapptoolkit_core::audit::{CredentialStatus, RiskLevel};

    fn blank() -> AuditItem {
        AuditItem {
            application_name: "App".into(),
            app_id: "app-1".into(),
            object_id: "obj-1".into(),
            created_date: None,
            publisher: None,
            sign_in_audience: None,
            risk_score: 0,
            risk_level: RiskLevel::Low,
            issues: vec![],
            recommendations: vec![],
            remediations: vec![],
            credential_status: CredentialStatus::Active,
            permission_count: 0,
            service_principal_enabled: None,
            days_since_created: None,
            certificates: vec![],
            secrets: vec![],
            last_sign_in: None,
            unused: false,
            sign_in_report_available: false,
            principal_kind: AuditPrincipalKind::Application,
            app_owner_organization_id: None,
            sp_risk_state: None,
            sp_risk_level: None,
            unscopable_grants: Vec::new(),
            expired_grants: Vec::new(),
        }
    }

    fn with_issue(text: String) -> AuditItem {
        AuditItem {
            issues: vec![text],
            ..blank()
        }
    }

    fn action(kind: RemediationKind) -> RemediationAction {
        RemediationAction {
            kind,
            label: format!("{kind:?}"),
            detail: String::new(),
            targets: Vec::new(),
        }
    }

    /// An item scored under several rules carries a Fix per rule and is listed
    /// under each of their sections. Without the `kinds` gate, the legacy-policy
    /// section rendered the expired-credentials button too — and firing it
    /// cleared the migration Fix the operator went there for.
    #[test]
    fn pick_offers_only_the_kinds_the_surface_owns() {
        let item = AuditItem {
            remediations: vec![
                action(RemediationKind::RemoveExpiredCredentials),
                action(RemediationKind::MigrateApplicationAccessPolicy),
            ],
            ..blank()
        };
        let legacy_only: &[RemediationKind] = &[RemediationKind::MigrateApplicationAccessPolicy];

        assert!(
            pick(
                &item,
                Some(legacy_only),
                RemediationKind::MigrateApplicationAccessPolicy
            )
            .is_some()
        );
        assert!(
            pick(
                &item,
                Some(legacy_only),
                RemediationKind::RemoveExpiredCredentials
            )
            .is_none(),
            "a section must not render a sibling rule's Fix"
        );
        // An advisory section owns nothing: "Open" only, even on a row that
        // carries fixes for other rules.
        assert!(pick(&item, Some(&[]), RemediationKind::RemoveExpiredCredentials).is_none());
        // No rule context (the All-apps pane) → every attached Fix.
        assert!(pick(&item, None, RemediationKind::RemoveExpiredCredentials).is_some());
        assert!(pick(&item, None, RemediationKind::MigrateApplicationAccessPolicy).is_some());
        // Owning a kind the item never carried still renders nothing.
        assert!(
            pick(
                &item,
                Some(&[RemediationKind::AddOwner]),
                RemediationKind::AddOwner
            )
            .is_none()
        );
    }

    /// Ungrouped (All-apps) routing: the item-wide scan.
    #[test]
    fn target_tab_routes_each_marker_to_its_detail_tab() {
        let tab = |text: String| target_tab(&with_issue(text), None);
        // Mailbox/site scoping findings land on Permissions, which hosts the
        // Exchange/SharePoint scoping sections (the dedicated tabs are gone).
        assert_eq!(tab(format!("{} x", issue::ORG_WIDE_MAILBOX)), "permissions");
        assert_eq!(
            tab(format!("Mail.Read {} (Sales)", issue::SCOPED_VIA_RBAC)),
            "permissions"
        );
        assert_eq!(
            tab(format!("{} x", issue::ORG_WIDE_SHAREPOINT)),
            "permissions"
        );
        assert_eq!(
            tab(format!("{}: Files.ReadWrite.All", issue::ORG_WIDE_FILES)),
            "permissions"
        );
        assert_eq!(
            tab(format!("{} x", issue::REDUNDANT_APP_PERMS)),
            "permissions"
        );
        assert_eq!(
            tab(format!("{} x", issue::PRIVILEGED_DIRECTORY_ROLES)),
            "permissions"
        );
        assert_eq!(
            tab(format!("{} x", issue::UNIT_LIMITED_ADMIN_ROLES)),
            "permissions"
        );
        assert_eq!(tab(format!("{} x", issue::NO_OWNERS)), "owners");
        let expired = AuditItem {
            credential_status: CredentialStatus::Expired,
            ..blank()
        };
        assert_eq!(target_tab(&expired, None), "credentials");
        assert_eq!(target_tab(&blank(), None), "overview");
    }

    fn spec(key: &str) -> &'static GroupSpec {
        super::super::groups::GROUP_CATALOG
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("no group {key}"))
    }

    /// From a section, Open lands on THAT finding's tab. The item-wide scan
    /// ranks a scoping finding above a credential one, so an app tripping both
    /// opened on Permissions even from the Expired-credentials section.
    #[test]
    fn section_decides_the_tab_over_the_item_wide_scan() {
        let both = AuditItem {
            issues: vec![format!("{}: Mail.Read", issue::LEGACY_MAILBOX_POLICY)],
            credential_status: CredentialStatus::Expired,
            ..blank()
        };
        assert_eq!(target_tab(&both, None), "permissions", "scan ranks scoping");
        assert_eq!(target_tab(&both, Some(spec("expired"))), "credentials");
        assert_eq!(
            target_tab(&both, Some(spec("legacy_mailbox_scope"))),
            "permissions"
        );
        // A section pins its tab even for a row carrying no other finding — the
        // scan would have said "overview".
        assert_eq!(target_tab(&blank(), Some(spec("ownership"))), "owners");
        assert_eq!(target_tab(&blank(), Some(spec("unused"))), "overview");
    }

    /// The managed-identity pane renders Overview, Permissions and Azure RBAC
    /// only. Deep-linking it to "owners"/"credentials" leaves the pane's tab
    /// body empty — no `keep_alive` branch matches — so those clamp.
    #[test]
    fn managed_identity_rows_never_deep_link_a_tab_that_pane_lacks() {
        let mi = AuditItem {
            principal_kind: AuditPrincipalKind::ManagedIdentity,
            credential_status: CredentialStatus::Expired,
            ..blank()
        };
        assert_eq!(target_tab(&mi, Some(spec("ownership"))), "overview");
        assert_eq!(target_tab(&mi, Some(spec("expired"))), "overview");
        // The two tabs it does have pass through untouched.
        assert_eq!(
            target_tab(&mi, Some(spec("orgwide_mailbox"))),
            "permissions"
        );
        assert_eq!(target_tab(&mi, Some(spec("no_local_app"))), "overview");
        // Same clamp on the ungrouped path.
        assert_eq!(target_tab(&mi, None), "overview");
        // An enterprise-app row keeps them — that pane has both.
        let sp = AuditItem {
            principal_kind: AuditPrincipalKind::ServicePrincipal,
            ..blank()
        };
        assert_eq!(target_tab(&sp, Some(spec("ownership"))), "owners");
    }

    fn redundant(removed: &[&str], skipped: &[&str]) -> RedundantPermissionsOutcome {
        RedundantPermissionsOutcome {
            removed: removed.iter().map(|s| s.to_string()).collect(),
            skipped: skipped.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// A warning may mean an expiry stayed (the manifest write failed), so the
    /// toast must not say it was cleared.
    #[test]
    fn a_revoke_with_a_warning_never_claims_the_expiry_was_cleared() {
        let mut r = RevokeExpiredResult {
            already_gone: vec!["Chat.Read.All".into()],
            kept_in_exchange: vec!["Mail.Read".into()],
            regranted: vec!["Sites.Read.All".into()],
            ..Default::default()
        };
        let (msg, done) = revoke_expired_report(&r);
        assert!(done);
        assert!(
            msg.contains("No longer held: Chat.Read.All (expiry cleared)."),
            "{msg}"
        );
        assert!(
            msg.contains("kept in its API permissions: Mail.Read (old expiry cleared)."),
            "{msg}"
        );
        // Kept declared, so the portal's button can undo the Exchange limit.
        assert!(
            msg.contains(
                "\"Grant admin consent\" would give it back for every mailbox, with no expiry date."
            ),
            "{msg}"
        );

        r.warnings = vec!["Removing Chat.Read.All failed.".into()];
        let (msg, done) = revoke_expired_report(&r);
        assert!(!done, "unfinished work keeps the Fix");
        assert!(msg.contains("No longer held: Chat.Read.All."), "{msg}");
        assert!(!msg.contains("cleared"), "{msg}");
    }

    /// The Fix clears only when nothing it offered is still in place: an
    /// all-vetoed run (nothing removed, the value kept) must keep the button and
    /// say why, rather than toast "Removed 0" and vanish.
    #[test]
    fn the_redundant_fix_clears_only_when_nothing_was_kept() {
        let (msg, fixed) = redundant_outcome_report(&redundant(&["Mail.Read"], &[]));
        assert!(fixed);
        assert!(msg.contains("Removed 1 redundant permission "), "{msg}");

        let (msg, fixed) = redundant_outcome_report(&redundant(&[], &["Mail.Read"]));
        assert!(!fixed, "an all-vetoed run leaves the finding standing");
        assert!(msg.contains("kept Mail.Read"), "{msg}");
        assert!(msg.contains("isn't confirmed org-wide"), "{msg}");

        let (_, fixed) = redundant_outcome_report(&redundant(&["Mail.Read"], &["Mail.ReadBasic"]));
        assert!(!fixed, "a kept value keeps the Fix");

        let (_, fixed) = redundant_outcome_report(&redundant(&[], &[]));
        assert!(fixed, "an idempotent re-run found nothing left to do");
    }
}
