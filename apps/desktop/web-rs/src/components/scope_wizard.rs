//! "Grant access" wizard — one guided flow to grant Graph permissions and,
//! where the mechanism allows, confine them to specific resources. The shell is
//! uniform — **select permissions → choose access → review & grant** — while the
//! "choose access" step's target panel and the apply call vary by scoping
//! mechanism (`azapptoolkit_core::scoping::ScopeKind`):
//!
//! - **Exchange RBAC** (mail/calendar/contacts) → confine to a mailbox group;
//!   declare-only (no org-wide Entra grant is ever created), access comes from the
//!   scoped RBAC role assignment.
//! - **SharePoint** (`Sites.*`) → confine to specific sites via `Sites.Selected`
//!   (`convert_site_access_to_selected` grants the narrow role + per-site access
//!   and strips the broad grant).
//! - **SharePoint item** (`Lists.`/`ListItems.`/`Files.SelectedOperations.Selected`)
//!   → confine to specific libraries, folders or files
//!   (`grant_selected_item_access`). Strips nothing: these scopes have no
//!   org-wide predecessor — they are least-privilege from the start.
//!
//! Step 3 is the last point before a change that is not undone by clicking
//! Back: it names the principal, the permission values and the resolved
//! targets, and — for the scoped Exchange and site paths, which BOTH strip the
//! app's matching org-wide Entra grants once the scoped access lands — says so
//! before the apply rather than afterwards in the result toast. An apply that
//! comes back with warnings stays on step 3 and lists them, with Done in place
//! of Grant access: the warnings are where the backend says what did NOT happen
//! (a site or group that failed, org-wide reach the app still holds). The
//! host's `on_changed` reload waits until the wizard closes, because hosts
//! rebuild the subtree holding it.
//!
//! Step 1 is the full live permission catalog (the [`PermissionPicker`]) as a
//! multi-select cart, so any permission — scopable or not — can be granted from
//! here. Scoped targets are offered **only** when the whole cart is one scopable
//! mechanism (all mailbox, or all SharePoint); mixed / non-scopable / delegated
//! selections grant org-wide. **One mechanism per run.** Opening with
//! `preseed = Some(selection)` seeds the cart with that one permission and jumps
//! to the choose-access step (the per-row "Scope…" entry).
//!
//! Step 2's options come from one table, `mode_options(kind)` — the scoped
//! modes a mechanism offers, recommended first — with org-wide appended for
//! every mechanism, so no choice is a one-way door. Everything that describes or
//! runs the grant reads `effective_mode`, which is org-wide whenever the cart
//! has no mechanism: a scoped mode can never outlive the mechanism it belongs to.

use std::fmt::Write;

use leptos::prelude::*;

use crate::bindings::admin_units::{self, AdminUnitDto};
use crate::bindings::exchange::{self, ExchangeScopeGroupDto};
use crate::bindings::{auth, managed_identity, permissions, sharepoint};
use crate::components::admin_unit_panel::{AdminUnitPanel, DirectoryWriteDisclosures};
use crate::components::group_autocomplete::MailboxGroupsField;
use crate::components::item_selection_panel::ItemSelectionPanel;
use crate::components::managed_scope_group_panel::ManagedScopeGroupPanel;
use crate::components::modal_shell::ModalShell;
use crate::components::permission_picker::{PermissionPicker, PickerMode, PickerSelection};
use crate::components::requires_role::RequiresRole;
use crate::components::site_selection_panel::SiteSelectionPanel;
use crate::components::ui::{Button, ButtonAppearance, Callout, Field, FormError, Select, Spinner};
use crate::state::use_session;
use crate::util::{count_noun, parse_lines};
use azapptoolkit_core::audit::{is_unscopable_privileged, unmanaged_mechanism_for};
use azapptoolkit_core::scoping::admin_unit::{covering_warning, directory_write_mapping};
use azapptoolkit_core::scoping::{
    MICROSOFT_GRAPH_APP_ID, ScopeKind, SelectedScopeLevel, scope_kind_for, selected_scope_level_for,
};
use azapptoolkit_dto::UiError;
use azapptoolkit_dto::permissions::{GrantRef, PermissionKind};

/// Everything the wizard needs about the principal, across mechanisms.
/// `object_id` is the app-registration object id (drives the Exchange
/// declare-only manifest path, and enables delegated permissions) — `None` for a
/// bare service principal (enterprise app / managed identity), whose org-wide
/// grants are app-role-only. `sp_object_id` receives `Sites.Selected` / scoped
/// roles and is always required.
#[derive(Clone, Default)]
pub struct ScopeTarget {
    pub object_id: Option<String>,
    pub sp_object_id: String,
    pub app_id: String,
    pub display_name: String,
    pub is_managed_identity: bool,
}

/// How step 2 confines (or doesn't) the granted permissions. Which options apply
/// depends on the inferred mechanism (Managed/Existing for Exchange, Sites for
/// SharePoint; OrgWide for both, and the only option when the cart isn't
/// homogeneously scopable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeMode {
    Managed,
    Existing,
    Sites,
    Items,
    AdminUnit,
    OrgWide,
}

/// Why "Next" is off on the choose-access step: what `mode` still needs.
fn missing_target(mode: ScopeMode) -> &'static str {
    match mode {
        ScopeMode::Managed => "Add at least one mailbox to continue.",
        ScopeMode::Existing => "Enter at least one group to continue.",
        ScopeMode::Sites => "Choose at least one site to continue.",
        ScopeMode::Items => "Enter at least one library, folder or file to continue.",
        ScopeMode::AdminUnit => "Pick an admin unit to continue.",
        ScopeMode::OrgWide => "",
    }
}

/// The scoped options step 2 offers for a mechanism, recommended first. Org-wide
/// is appended by the view for EVERY mechanism, so no choice is a one-way door.
///
/// Each [`ScopeMode`] other than org-wide belongs to exactly one mechanism (pinned
/// by test), which is what lets the apply plan key on the mode alone.
fn mode_options(kind: ScopeKind) -> &'static [(ScopeMode, &'static str)] {
    match kind {
        ScopeKind::Exchange => &[
            (ScopeMode::Managed, "Specific mailboxes"),
            (ScopeMode::Existing, "Existing groups"),
        ],
        ScopeKind::SharePoint => &[(ScopeMode::Sites, "Specific sites")],
        ScopeKind::SharePointItem => &[(ScopeMode::Items, "Specific libraries, folders & files")],
        ScopeKind::AdministrativeUnit => &[(ScopeMode::AdminUnit, "One admin unit")],
    }
}

/// The default scope mode for a mechanism (the recommended scoped path).
fn default_mode(kind: ScopeKind) -> ScopeMode {
    mode_options(kind)[0].0
}

/// The mode the wizard actually shows and applies. No mechanism ⇒ org-wide. A
/// stale scoped mode from another mechanism falls to that mechanism's default,
/// never to org-wide (never widen silently).
///
/// `scope_mode` (what the operator last picked) and the cart's mechanism are two
/// signals; reading them apart once let a preseeded permission the wizard cannot
/// scope reach step 3 described as scoped, with a Grant button that did nothing.
fn effective_mode(mechanism: Option<ScopeKind>, chosen: ScopeMode) -> ScopeMode {
    match mechanism {
        None => ScopeMode::OrgWide,
        Some(k)
            if chosen == ScopeMode::OrgWide
                || mode_options(k).iter().any(|(m, _)| *m == chosen) =>
        {
            chosen
        }
        Some(k) => default_mode(k),
    }
}

/// Which consent a FAILED apply in `mode` needed — keyed on the mode that ran,
/// not on the cart's mechanism. An org-wide grant goes through
/// `grant_single_permission` / `grant_managed_identity_permission`, which ride
/// the ordinary Graph write scopes; an old `_ => "exchange"` fall-through
/// consented the Exchange scopes for it, which cannot fix the failure the
/// operator just saw (and left the button looking broken). Both SharePoint
/// mechanisms ride the same Sites.FullControl.All consent — the permission
/// endpoints need it at every level.
fn consent_scope(mode: ScopeMode) -> &'static str {
    match mode {
        ScopeMode::OrgWide => "write",
        ScopeMode::Managed | ScopeMode::Existing => "exchange",
        ScopeMode::Sites | ScopeMode::Items => "sharepoint",
        ScopeMode::AdminUnit => "admin_unit_roles",
    }
}

/// What an apply did: the one-line summary, plus the warnings the backend
/// returned with it.
///
/// A clean apply toasts the summary and closes. A warned one keeps the wizard
/// open on the review step with every warning in view — the result toast used
/// to end in "N warnings." and nothing else, so a `Sites.Selected` conversion
/// that left the app reaching every site, or a scoped grant whose groups were
/// never applied, read as done.
#[derive(Clone)]
struct Applied {
    summary: String,
    warnings: Vec<String>,
}

impl Applied {
    /// An apply with nothing to warn about (the org-wide path, whose failures
    /// are already in its summary).
    fn clean(summary: String) -> Self {
        Applied {
            summary,
            warnings: Vec::new(),
        }
    }
}

fn exchange_summary(r: &exchange::ExchangeAccessResult) -> String {
    format!(
        "Scoped “{}”: assigned {}, removed {}.",
        r.scope_name,
        count_noun(r.roles_assigned.len(), "role", "roles"),
        count_noun(
            r.removed_entra_grants.len(),
            "org-wide grant",
            "org-wide grants"
        ),
    )
}

fn sharepoint_summary(r: &sharepoint::SiteScopeResult) -> String {
    let mut s = format!(
        "Scoped to {}, removed {}.",
        count_noun(r.sites_granted.len(), "site", "sites"),
        count_noun(
            r.removed_orgwide_grants.len(),
            "org-wide grant",
            "org-wide grants"
        ),
    );
    if r.declared_permission {
        s.push_str(" Added Sites.Selected to the app registration.");
    }
    s
}

fn sharepoint_item_summary(r: &sharepoint::SelectedItemScopeResult) -> String {
    let mut s = format!(
        "Scoped to {}.",
        count_noun(r.granted.len(), "resource", "resources")
    );
    if r.granted_role_added {
        s.push_str(" Granted the Selected permission.");
    }
    if r.declared_permission {
        s.push_str(" Added it to the app registration.");
    }
    s
}

/// The expiry date an "Expires" choice (`never` / a day count) means from
/// `now`, by the UTC calendar the audit judges expiry in.
fn expiry_date_in(choice: &str, now: jiff::Timestamp) -> Option<jiff::civil::Date> {
    let days: i64 = choice.parse().ok()?;
    jiff::tz::Offset::UTC
        .to_datetime(now)
        .date()
        .checked_add(jiff::Span::new().days(days))
        .ok()
}

/// Comma-joined permission values for the review line / summaries.
fn perm_values(items: &[PickerSelection]) -> Vec<String> {
    items.iter().map(|i| i.permission_value.clone()).collect()
}

/// The review step's warning for cart items Microsoft offers no way to narrow
/// (application permissions only — the audit's Rule 24 classifier), or `None`
/// when there are none. They are granted org-wide by definition.
fn unscopable_cart_warning(items: &[PickerSelection]) -> Option<String> {
    let flagged: Vec<(&str, Option<azapptoolkit_core::audit::UnmanagedMechanism>)> = items
        .iter()
        .filter(|i| {
            i.kind == PermissionKind::Application
                && is_unscopable_privileged(Some(&i.resource_app_id), &i.permission_value)
        })
        .map(|i| {
            (
                i.permission_value.as_str(),
                unmanaged_mechanism_for(Some(&i.resource_app_id), &i.permission_value),
            )
        })
        .collect();
    if flagged.is_empty() {
        return None;
    }
    let values_with = |m: Option<azapptoolkit_core::audit::UnmanagedMechanism>| {
        flagged
            .iter()
            .filter(|(_, mm)| *mm == m)
            .map(|(v, _)| *v)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut parts = Vec::new();
    let bare = values_with(None);
    if !bare.is_empty() {
        parts.push(format!(
            "{bare}: Microsoft offers no way to narrow these, so the app will reach the whole tenant with each."
        ));
    }
    let mut mechanisms = Vec::new();
    for m in flagged.iter().filter_map(|(_, m)| *m) {
        if !mechanisms.contains(&m) {
            mechanisms.push(m);
        }
    }
    for m in mechanisms {
        parts.push(format!(
            "{}: tenant-wide as granted; Microsoft can narrow these with {}; {}.",
            values_with(Some(m)),
            m.label(),
            m.toolkit_note()
        ));
    }
    Some(parts.join(" "))
}

/// Exchange scoped path: declare each permission without an org-wide grant (app
/// registration only) — using the id the cart already carries — then assign the
/// scoped Exchange RBAC roles + strip any org-wide grant so scoping bites.
async fn apply_exchange_scoped(
    tenant_id: String,
    target: ScopeTarget,
    items: Vec<PickerSelection>,
    groups: Vec<String>,
) -> Result<Applied, UiError> {
    let perms = perm_values(&items);
    // The operator chose these in step 1, so another mail permission left
    // org-wide is their choice, not something to warn about. The only caller
    // that may say so (`repo_invariants/commands.rs`).
    let permissions_picked = true;
    let r = if let Some(object_id) = &target.object_id {
        for item in &items {
            permissions::declare_app_permission(
                &tenant_id,
                object_id,
                &item.resource_app_id,
                &item.permission_id,
                PermissionKind::Application,
            )
            .await?;
        }
        exchange::grant_exchange_mailbox_access(
            &tenant_id,
            object_id,
            Some(&perms),
            &groups,
            true,
            permissions_picked,
        )
        .await?
    } else {
        exchange::grant_managed_identity_scoped_exchange_access(
            &tenant_id,
            &target.sp_object_id,
            &target.app_id,
            &target.display_name,
            &perms,
            &groups,
            true,
            permissions_picked,
        )
        .await?
    };
    Ok(Applied {
        summary: exchange_summary(&r),
        warnings: r.warnings,
    })
}

/// SharePoint per-item path: grant the Selected appRole plus per-resource
/// access on each target.
///
/// No org-wide strip, deliberately — unlike the site path there is no broad
/// grant to convert away from. A `Files.SelectedOperations.Selected` grant
/// starts confined, so "remove the org-wide grant" has nothing to remove and a
/// caller passing `remove_orgwide` would be describing a different flow.
async fn apply_sharepoint_item_scoped(
    tenant_id: String,
    target: ScopeTarget,
    target_urls: Vec<String>,
    role: &'static str,
    permission_value: String,
) -> Result<Applied, UiError> {
    if target.sp_object_id.is_empty() {
        return Err(UiError::validation(
            "no_service_principal",
            "This app has no service principal yet — create one before scoping resource access.",
        ));
    }
    let r = sharepoint::grant_selected_item_access(
        &tenant_id,
        &target.sp_object_id,
        target.object_id.as_deref(),
        &target.app_id,
        &target.display_name,
        &permission_value,
        &target_urls,
        role,
    )
    .await?;
    Ok(Applied {
        summary: sharepoint_item_summary(&r),
        warnings: r.warnings,
    })
}

/// SharePoint scoped path: grant `Sites.Selected` + per-site access on the given
/// sites and strip the org-wide `Sites.*` grant (`convert_site_access_to_selected`
/// handles the grant-before-strip ordering). Its warnings include any org-wide
/// SharePoint reach the app still holds afterwards, which the wizard must show.
async fn apply_sharepoint_scoped(
    tenant_id: String,
    target: ScopeTarget,
    site_urls: Vec<String>,
    role: &'static str,
) -> Result<Applied, UiError> {
    if target.sp_object_id.is_empty() {
        return Err(UiError::validation(
            "no_service_principal",
            "This app has no service principal yet — create one before scoping site access.",
        ));
    }
    let r = sharepoint::convert_site_access_to_selected(
        &tenant_id,
        &target.sp_object_id,
        target.object_id.as_deref(),
        &target.app_id,
        &target.display_name,
        &site_urls,
        role,
        true,
    )
    .await?;
    Ok(Applied {
        summary: sharepoint_summary(&r),
        warnings: r.warnings,
    })
}

/// Org-wide path: grant the permissions with tenant-wide reach (no scoping).
/// App registrations grant each `(resource, permission, kind)` directly — so any
/// resource and delegated scopes work. Bare service principals get app-role
/// grants by value, one call per resource.
async fn apply_orgwide(
    tenant_id: String,
    target: ScopeTarget,
    items: Vec<PickerSelection>,
    expires_on: Option<jiff::civil::Date>,
) -> Result<Applied, UiError> {
    // `(holding SP, item)` for each Application grant that landed, for the
    // expiry pass after the grants.
    let mut held: Vec<(String, PickerSelection)> = Vec::new();
    // Where a grant failed after others landed: the cart stops there, and the
    // expiry pass below still dates what landed. With nothing landed the
    // error is returned as before, so consent-and-retry still works.
    let mut stopped: Option<String> = None;
    let mut applied = if let Some(object_id) = &target.object_id {
        let mut failures: Vec<String> = Vec::new();
        let mut landed = 0usize;
        for item in &items {
            match permissions::grant_single_permission(
                &tenant_id,
                object_id,
                &item.resource_app_id,
                &item.permission_id,
                item.kind,
            )
            .await
            {
                Ok(r) => {
                    landed += 1;
                    if item.kind == PermissionKind::Application
                        && r.failures.is_empty()
                        && !r.client_service_principal_id.is_empty()
                    {
                        held.push((r.client_service_principal_id.clone(), item.clone()));
                    }
                    failures.extend(r.failures.into_iter().map(|f| f.message));
                }
                Err(e) if landed == 0 => return Err(e),
                Err(e) => {
                    stopped = Some(format!(
                        "Stopped at {}: {}.",
                        item.permission_value, e.message
                    ));
                    break;
                }
            }
        }
        let mut s = format!(
            "Granted {} org-wide.",
            count_noun(landed, "permission", "permissions")
        );
        if !failures.is_empty() {
            let _ = write!(
                s,
                " {}: {}",
                count_noun(failures.len(), "issue", "issues"),
                failures.join("; ")
            );
        }
        Applied::clean(s)
    } else {
        // Bare SP: app-role grants only, grouped by resource (one call each).
        let mut by_resource: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for item in &items {
            by_resource
                .entry(item.resource_app_id.clone())
                .or_default()
                .push(item.permission_value.clone());
        }
        let (mut granted, mut skipped) = (0usize, 0usize);
        let mut failures: Vec<String> = Vec::new();
        let mut answered = 0usize;
        for (resource, values) in &by_resource {
            let r = match managed_identity::grant_managed_identity_permission(
                &tenant_id,
                &target.sp_object_id,
                resource,
                values,
            )
            .await
            {
                Ok(r) => {
                    answered += 1;
                    r
                }
                Err(e) if answered == 0 => return Err(e),
                Err(e) => {
                    stopped = Some(format!("Stopped at {}: {}.", values.join(", "), e.message));
                    break;
                }
            };
            granted += r.granted.len();
            skipped += r.skipped.len();
            // Already-present grants take the expiry too: the operator chose
            // one for this permission.
            for item in items.iter().filter(|i| {
                i.resource_app_id == *resource
                    && (r.granted.contains(&i.permission_value)
                        || r.skipped.contains(&i.permission_value))
            }) {
                held.push((target.sp_object_id.clone(), item.clone()));
            }
            failures.extend(r.failures);
        }
        let mut s = format!(
            "Granted {} org-wide",
            count_noun(granted, "permission", "permissions")
        );
        if skipped > 0 {
            let _ = write!(s, ", {skipped} already present");
        }
        s.push('.');
        if !failures.is_empty() {
            let _ = write!(
                s,
                " {}: {}",
                count_noun(failures.len(), "issue", "issues"),
                failures.join("; ")
            );
        }
        Applied::clean(s)
    };
    applied.warnings.extend(stopped);
    // The expiry, written per holding service principal in one write. "Never"
    // writes too: it clears a date an earlier grant of the same permission
    // left behind.
    let day = expires_on.map(|d| d.to_string());
    let mut by_sp: std::collections::BTreeMap<&str, Vec<&PickerSelection>> =
        std::collections::BTreeMap::new();
    for (sp_object_id, item) in &held {
        by_sp.entry(sp_object_id.as_str()).or_default().push(item);
    }
    let mut dated = 0usize;
    for (sp_object_id, items) in by_sp {
        let grants: Vec<GrantRef> = items
            .iter()
            .map(|i| GrantRef {
                resource_app_id: i.resource_app_id.clone(),
                app_role_id: i.permission_id.clone(),
            })
            .collect();
        match permissions::set_grant_expiry(&tenant_id, sp_object_id, &grants, day.as_deref()).await
        {
            Ok(()) => dated += grants.len(),
            Err(e) => {
                let names: Vec<&str> = items.iter().map(|i| i.permission_value.as_str()).collect();
                applied.warnings.push(match &day {
                    Some(_) => format!(
                        "Granted {}, but the expiry couldn't be set ({}). Set it with Expiry… on \
                         the Permissions tab.",
                        names.join(", "),
                        e.message
                    ),
                    None => format!(
                        "Granted {}, but an earlier expiry on it couldn't be cleared ({}). Check \
                         it with Expiry… on the Permissions tab.",
                        names.join(", "),
                        e.message
                    ),
                });
            }
        }
    }
    if let Some(day) = &day
        && dated > 0
    {
        let _ = write!(applied.summary, " Expires {day}.");
    }
    Ok(applied)
}

/// Limits `value` to the admin unit `unit` (assign the matching role at the
/// unit, ensure tenant-wide read, strip the tenant-wide write when safe).
/// What was kept, or still covers the app, comes back as warnings so the
/// wizard stays open on them.
async fn apply_admin_unit_scoped(
    tenant_id: String,
    target: ScopeTarget,
    value: String,
    unit: AdminUnitDto,
    created_now: bool,
) -> Result<Applied, UiError> {
    let r = admin_units::scope_directory_write(admin_units::ScopeDirectoryWriteArgs {
        tenant_id: &tenant_id,
        sp_object_id: (!target.sp_object_id.is_empty()).then_some(target.sp_object_id.as_str()),
        object_id: target.object_id.as_deref(),
        app_id: &target.app_id,
        permission_value: &value,
        admin_unit_id: &unit.id,
        created_now,
        // The wizard may give limited write access from scratch.
        require_held: false,
    })
    .await?;
    let role = directory_write_mapping(Some(MICROSOFT_GRAPH_APP_ID), &value)
        .map_or("The admin role", |m| m.role_name);
    let mut summary = if r.role_already_held {
        format!("{role} was already limited to {}.", unit.display_name)
    } else {
        format!("{role} assigned, limited to {}.", unit.display_name)
    };
    if r.orgwide_removed {
        let _ = write!(summary, " Removed the tenant-wide {value}.");
    }
    let mut warnings: Vec<String> = Vec::new();
    warnings.extend(r.kept_reason);
    warnings.extend(covering_warning(&r.covering));
    warnings.extend(r.warnings);
    Ok(Applied { summary, warnings })
}

/// The single scoping mechanism this cart can apply, or `None` for org-wide.
///
/// `Some(k)` only when the cart is non-empty **and** every item is an
/// Application permission resolving to the same [`ScopeKind`] on its own
/// resource. A delegated scope, a mixed cart, or anything unscopable forces
/// `None` — the wizard then offers org-wide only, because there is no single
/// apply path that would honour every item.
///
/// A free function so the rule is testable without mounting the wizard: it
/// decides whether a scoped apply is offered at all, and getting it wrong
/// either hides a scoping the operator can perform or offers one that silently
/// leaves half the cart org-wide.
fn cart_mechanism(cart: &[PickerSelection]) -> Option<ScopeKind> {
    if cart.is_empty() {
        return None;
    }
    let mut kind: Option<ScopeKind> = None;
    for item in cart {
        if item.kind != PermissionKind::Application {
            return None;
        }
        // Resource-aware: `PickerSelection` carries the resource the permission
        // was picked on, and only Graph's mail family and `Sites.*` can actually
        // be confined. Inferring from the value alone offered an apply step that
        // would leave the grant org-wide on the legacy resource.
        let k = scope_kind_for(Some(&item.resource_app_id), &item.permission_value)?;
        match kind {
            None => kind = Some(k),
            Some(prev) if prev == k => {}
            // Two mechanisms have two apply paths and two target types; there
            // is no single scoped apply that honours both.
            _ => return None,
        }
    }
    // Within the item mechanism the *level* must agree too. `Lists.*` grants
    // against a library and `Files.*` against an item inside one — two
    // securables, two endpoints — so a cart holding both has no single target
    // panel to show and falls back to org-wide, exactly as a mixed-mechanism
    // cart does. One level is what makes the resolved-target preview meaningful.
    if kind == Some(ScopeKind::SharePointItem) && cart_level(cart).is_none() {
        return None;
    }
    // One directory write per run: each needs a different role and a
    // different kind of admin unit, so one unit can't serve two.
    if kind == Some(ScopeKind::AdministrativeUnit) && cart.len() != 1 {
        return None;
    }
    kind
}

/// The single [`SelectedScopeLevel`] every item in the cart grants at, or `None`
/// when the cart is empty, mixed, or holds something that isn't a sub-site
/// Selected scope.
///
/// Also the level the target panel checks resolved URLs against, so the
/// wizard's "can this be scoped" question and its "can this URL be granted"
/// question are answered from one place.
fn cart_level(cart: &[PickerSelection]) -> Option<SelectedScopeLevel> {
    let mut level: Option<SelectedScopeLevel> = None;
    for item in cart {
        let l = selected_scope_level_for(Some(&item.resource_app_id), &item.permission_value)?;
        match level {
            None => level = Some(l),
            Some(prev) if prev == l => {}
            _ => return None,
        }
    }
    level
}

/// Whether a SharePoint site grant needs write access: true unless every item
/// in the cart is the read-only `Sites.Read.All`.
///
/// Erring toward write on a mixed cart is deliberate — under-granting here
/// produces a scoped grant that cannot do what the app was consented for, and
/// the operator has no signal beyond the app failing later.
fn sites_need_write(cart: &[PickerSelection]) -> bool {
    cart.iter().any(|i| i.permission_value != "Sites.Read.All")
}

#[component]
pub fn ScopeWizard(
    #[prop(into)] open: Signal<bool>,
    #[prop(into)] target: Signal<ScopeTarget>,
    /// When set on open, seeds the cart with this permission and jumps to the
    /// choose-access step (the per-row "Scope…" entry). `None` opens a blank
    /// select step.
    #[prop(into)]
    preseed: Signal<Option<PickerSelection>>,
    #[prop(into)] on_close: Callback<()>,
    /// Fired once an apply has landed (a warned one included) so the host
    /// refreshes detail + scope badges — when the wizard closes, never while it
    /// is on screen: hosts rebuild the subtree holding it on this reload.
    #[prop(into)]
    on_changed: Callback<()>,
) -> impl IntoView {
    let session = use_session();
    let app_id = Signal::derive(move || target.with(|t| t.app_id.clone()));
    let tenant_for_picker: Signal<Option<String>> =
        Signal::derive(move || session.active_tenant.get().map(|t| t.tenant_id.clone()));
    // App registrations (manifest present) can grant delegated scopes; a bare
    // service principal (MI / enterprise app) only takes app-role grants, so
    // restrict its picker to Application permissions.
    let picker_mode = if target.with_untracked(|t| t.object_id.is_some()) {
        PickerMode::AppAndDelegated
    } else {
        PickerMode::ApplicationOnly
    };

    let step = RwSignal::new(0u8);
    let selected: RwSignal<Vec<PickerSelection>> = RwSignal::new(Vec::new());
    let scope_mode = RwSignal::new(ScopeMode::Managed);

    // Exchange target state.
    let existing_groups = RwSignal::new(String::new());
    let group_state: RwSignal<Option<Result<ExchangeScopeGroupDto, UiError>>> = RwSignal::new(None);
    // SharePoint target state.
    let site_urls = RwSignal::new(String::new());
    let site_write = RwSignal::new(false);
    let item_urls = RwSignal::new(String::new());
    let item_write = RwSignal::new(false);
    // The admin-unit mechanism's target: the unit picked or created, and
    // whether it was created in this run.
    let au_selected: RwSignal<Option<AdminUnitDto>> = RwSignal::new(None);
    let au_created_now = RwSignal::new(false);
    // The org-wide path's "Expires" choice: `never` or a day count.
    let expires_in = RwSignal::new("never".to_string());
    // Only Application grants can carry an expiry (it's a tag on the holding
    // service principal, matched to an app role).
    let has_app_items =
        move || selected.with(|s| s.iter().any(|i| i.kind == PermissionKind::Application));
    // The level the cart grants at — drives the target panel's per-URL
    // accept/reject preview. `None` whenever the cart isn't a homogeneous
    // sub-site Selected selection, which is also when the panel isn't shown.
    let cart_scope_level = Signal::derive(move || selected.with(|s| cart_level(s)));

    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    let needs_consent = RwSignal::new(false);
    // An apply that landed with warnings: shown on the review step, with Done
    // in place of Grant access, until the operator closes or goes Back.
    let warned: RwSignal<Option<Applied>> = RwSignal::new(None);
    // Set once an apply lands; `on_changed` then runs ONCE, when the wizard
    // closes (`close()`, or the open Effect for Escape), never mid-review.
    // Hosts rebuild the subtree holding the wizard on that reload (the app
    // registration's Permissions tab, the managed identity window), so running
    // it on a warned apply took the warnings off the screen with it — the
    // Exchange section holds its reload behind "Dismiss & refresh" for the
    // same reason.
    let reload_on_close = RwSignal::new(false);

    // The single mechanism this run scopes: `Some(k)` only when the cart is
    // non-empty and every item is an Application permission mapping to the same
    // `ScopeKind`; otherwise `None` (org-wide only). Delegated scopes never
    // scope, so they force `None`.
    let mechanism = Memo::new(move |_| selected.with(|s| cart_mechanism(s)));
    // The mode every reader uses — see `effective_mode`. Writes go to
    // `scope_mode`; reads of what will run go through this.
    let active_mode = Signal::derive(move || effective_mode(mechanism.get(), scope_mode.get()));

    let reset = move || {
        step.set(0);
        selected.set(Vec::new());
        scope_mode.set(ScopeMode::Managed);
        existing_groups.set(String::new());
        group_state.set(None);
        site_urls.set(String::new());
        site_write.set(false);
        // The item targets reset with the rest: they were the one pair left
        // behind, so a previous run's library/folder URLs survived into the next
        // open of the wizard, pre-filled against a different permission.
        item_urls.set(String::new());
        item_write.set(false);
        au_selected.set(None);
        au_created_now.set(false);
        expires_in.set("never".to_string());
        busy.set(false);
        error.set(None);
        needs_consent.set(false);
        warned.set(None);
        reload_on_close.set(false);
    };
    let close = move || {
        // Read before `reset()` clears it. A disposed wizard reads as "reload":
        // only the apply task reaches here after an await, and it has just
        // landed something.
        let reload = reload_on_close.try_get_untracked().unwrap_or(true);
        reset();
        // `try_run`: the apply task calls this after an await, when the
        // wizard may already be disposed (the pane closed, or a sign-out and
        // sign-in back into the same tenant while the apply ran), and `run`
        // on a disposed callback panics the window.
        on_close.try_run(());
        if reload {
            on_changed.try_run(());
        }
    };

    // Re-anchor the mode (and any mechanism-specific cart state) to the cart as
    // it now stands: that mechanism's default, or org-wide when the cart isn't
    // scopable. The ONE step both the preseed and a cart toggle run, so the two
    // can never infer the mechanism from different predicates. Computed from the
    // cart directly rather than the memo, so it is never a stale read.
    let anchor = move || {
        let kind = selected.with_untracked(|s| cart_mechanism(s));
        match kind {
            Some(ScopeKind::SharePoint) => {
                site_write.set(selected.with_untracked(|s| sites_need_write(s)));
            }
            Some(
                ScopeKind::Exchange | ScopeKind::SharePointItem | ScopeKind::AdministrativeUnit,
            )
            | None => {}
        }
        scope_mode.set(kind.map_or(ScopeMode::OrgWide, default_mode));
    };

    // Pre-seed on open: a row "Scope…" opens the wizard with one permission
    // already in the cart, jumping to the choose-access step for its mechanism.
    Effect::new(move |_| {
        if !open.get() {
            // Escape closes through the host's `on_close`, never `close()`:
            // run the reload a landed apply held back, now that its notes are
            // off the screen. After `close()` the flag is already clear.
            if reload_on_close.get_untracked() {
                reload_on_close.set(false);
                on_changed.try_run(());
            }
            return;
        }
        // A warned result belongs to the run that produced it. Escape closes
        // through the host's `on_close`, not `close()`, so without this the
        // next run's review step would open on the old notes, with Done in
        // place of Grant access.
        warned.set(None);
        if let Some(sel) = preseed.get_untracked() {
            selected.set(vec![sel]);
            anchor();
            step.set(1);
        }
    });

    // Add/remove a permission from the cart, then re-anchor the scope mode to the
    // resulting mechanism's default (org-wide when the cart isn't scopable).
    let toggle = move |sel: PickerSelection| {
        selected.update(|s| {
            if let Some(pos) = s.iter().position(|x| x == &sel) {
                s.remove(pos);
            } else {
                s.push(sel.clone());
            }
        });
        error.set(None);
        anchor();
    };
    let on_toggle = Callback::new(move |sel: PickerSelection| toggle(sel));

    let run_apply = move || {
        // Reached after an await on the consent-retry path, when the wizard
        // may be disposed: reading a disposed signal panics, so check first.
        if busy.is_disposed() || busy.get_untracked() {
            return;
        }
        let Some(t) = session.active_tenant.get_untracked() else {
            return;
        };
        let items = selected.get_untracked();
        if items.is_empty() {
            error.set(Some("Select at least one permission.".into()));
            return;
        }
        let tenant_id = t.tenant_id.clone();
        let target = target.get_untracked();

        // Resolve targets for the scoped modes up front so a missing selection
        // fails fast with a clear message. Org-wide needs no mechanism.
        enum Plan {
            ExchangeScoped(Vec<String>),
            SharePointScoped(Vec<String>, &'static str),
            SharePointItemScoped(Vec<String>, &'static str, String),
            AdminUnitScoped(String, AdminUnitDto, bool),
            OrgWide,
        }
        // Keyed on the effective mode alone: a scoped mode exists only while its
        // mechanism does (`effective_mode`), and each belongs to one mechanism,
        // so there is no (mechanism, mode) pair left to fall through silently.
        let plan = match active_mode.get_untracked() {
            ScopeMode::OrgWide => Plan::OrgWide,
            ScopeMode::Managed => match group_state.get_untracked() {
                Some(Ok(g)) if g.exists => Plan::ExchangeScoped(vec![
                    g.primary_smtp_address
                        .clone()
                        .unwrap_or(g.group_name.clone()),
                ]),
                _ => {
                    error.set(Some(
                            "Add at least one mailbox to the managed group first — that creates the group to scope to.".into(),
                        ));
                    return;
                }
            },
            ScopeMode::Existing => {
                let g = parse_lines(&existing_groups.get_untracked());
                if g.is_empty() {
                    error.set(Some(
                        "Enter at least one group identifier (one per line).".into(),
                    ));
                    return;
                }
                Plan::ExchangeScoped(g)
            }
            ScopeMode::Sites => {
                let urls = parse_lines(&site_urls.get_untracked());
                if urls.is_empty() {
                    error.set(Some("Enter at least one site URL (one per line).".into()));
                    return;
                }
                let role = if site_write.get_untracked() {
                    "write"
                } else {
                    "read"
                };
                Plan::SharePointScoped(urls, role)
            }
            ScopeMode::Items => {
                let urls = parse_lines(&item_urls.get_untracked());
                if urls.is_empty() {
                    error.set(Some(
                        "Enter at least one library, folder or file URL (one per line).".into(),
                    ));
                    return;
                }
                // The cart is level-homogeneous whenever the mechanism
                // resolved, so any item's value names the scope to grant.
                let Some(value) = items.first().map(|i| i.permission_value.clone()) else {
                    error.set(Some("Select at least one permission.".into()));
                    return;
                };
                let role = if item_write.get_untracked() {
                    "write"
                } else {
                    "read"
                };
                Plan::SharePointItemScoped(urls, role, value)
            }
            ScopeMode::AdminUnit => {
                let Some(unit) = au_selected.get_untracked() else {
                    error.set(Some("Pick an admin unit, or create one.".into()));
                    return;
                };
                let Some(value) = items.first().map(|i| i.permission_value.clone()) else {
                    error.set(Some("Select at least one permission.".into()));
                    return;
                };
                Plan::AdminUnitScoped(value, unit, au_created_now.get_untracked())
            }
        };

        let expires_on = expiry_date_in(&expires_in.get_untracked(), jiff::Timestamp::now());
        busy.set(true);
        error.set(None);
        needs_consent.set(false);
        warned.set(None);
        let started_for = tenant_id.clone();
        leptos::task::spawn_local(async move {
            let res = match plan {
                Plan::OrgWide => apply_orgwide(tenant_id, target, items, expires_on).await,
                Plan::ExchangeScoped(groups) => {
                    apply_exchange_scoped(tenant_id, target, items, groups).await
                }
                Plan::SharePointScoped(urls, role) => {
                    apply_sharepoint_scoped(tenant_id, target, urls, role).await
                }
                Plan::SharePointItemScoped(urls, role, value) => {
                    apply_sharepoint_item_scoped(tenant_id, target, urls, role, value).await
                }
                Plan::AdminUnitScoped(value, unit, created_now) => {
                    apply_admin_unit_scoped(tenant_id, target, value, unit, created_now).await
                }
            };
            // Land nothing on a switched or signed-out tenant: the task outlives
            // the dialog (`frontend-workspace.md`), and a toast here would
            // surface in whatever tenant is active now.
            if !session.is_active_tenant(&started_for) {
                busy.set(false);
                return;
            }
            match res {
                Ok(applied) if applied.warnings.is_empty() => {
                    session.toast_success(applied.summary);
                    // `close()` runs the host's reload.
                    reload_on_close.set(true);
                    close();
                }
                // Something landed, so the host must refresh — after the
                // warnings have been read, not now (see `reload_on_close`):
                // they stay on screen instead of a toast that counted them, as
                // a conversion that left the app reaching every site must not
                // read as done (see `Applied`).
                Ok(applied) => {
                    reload_on_close.set(true);
                    warned.set(Some(applied));
                    busy.set(false);
                }
                Err(e) => {
                    if e.is_consent_required() {
                        needs_consent.set(true);
                    }
                    error.set(Some(e.message));
                    busy.set(false);
                }
            }
        });
    };

    // Grant the admin scope consent the mechanism needs, then retry the apply.
    let consent_and_retry = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(t) = session.active_tenant.get_untracked() else {
            return;
        };
        // Which consent the FAILED apply needed — see `consent_scope`.
        let scope = consent_scope(active_mode.get_untracked());
        busy.set(true);
        error.set(None);
        let tenant_id = t.tenant_id.clone();
        leptos::task::spawn_local(async move {
            let consent = auth::request_scope_consent(&tenant_id, scope).await;
            // Land nothing on a switched or signed-out tenant: the task outlives
            // the dialog (`frontend-workspace.md`), and the retried apply here
            // would surface — or write — in whatever tenant is active now.
            if !session.is_active_tenant(&tenant_id) {
                busy.set(false);
                return;
            }
            match consent {
                Ok(()) => {
                    needs_consent.set(false);
                    busy.set(false);
                    run_apply();
                }
                Err(e) => {
                    error.set(Some(e.message));
                    busy.set(false);
                }
            }
        });
    };

    let step0_ready = move || selected.with(|s| !s.is_empty());

    // ---- Step 3's review facts ------------------------------------------------
    // All three read the same signals `run_apply` reads, so the review can never
    // describe a different grant from the one that executes.

    // What the resolved targets ARE, for the definition-list label.
    let targets_label = move || match active_mode.get() {
        ScopeMode::Managed | ScopeMode::Existing => "Mailbox groups",
        ScopeMode::Sites => "Sites",
        ScopeMode::Items => "Libraries, folders & files",
        ScopeMode::AdminUnit => "Admin unit",
        ScopeMode::OrgWide => "Reach",
    };

    // The exact target strings this run will send — the managed group's own
    // address, or the lines the operator typed two steps back. Empty for
    // org-wide (which has no targets) and for a scoped mode whose target isn't
    // resolved yet (which `run_apply` refuses).
    let review_targets = move || -> Vec<String> {
        match active_mode.get() {
            ScopeMode::Managed => match group_state.get() {
                Some(Ok(g)) if g.exists => vec![
                    g.primary_smtp_address
                        .clone()
                        .unwrap_or(g.group_name.clone()),
                ],
                _ => Vec::new(),
            },
            ScopeMode::Existing => parse_lines(&existing_groups.get()),
            ScopeMode::Sites => parse_lines(&site_urls.get()),
            ScopeMode::Items => parse_lines(&item_urls.get()),
            ScopeMode::AdminUnit => au_selected
                .with(|u| u.as_ref().map(|u| u.display_name.clone()))
                .into_iter()
                .collect(),
            ScopeMode::OrgWide => Vec::new(),
        }
    };

    // A scoped mode needs at least one resolved target; org-wide has none.
    let targets_ready =
        move || active_mode.get() == ScopeMode::OrgWide || !review_targets().is_empty();

    // What the apply REMOVES, named before it runs rather than after. The
    // scoped Exchange apply passes `remove_unscoped = true` and the site
    // conversion `remove_orgwide = true`, so both delete the app's matching
    // org-wide Entra grants once the scoped access is in place — the
    // irreversible half of the operation, and until now it was reported only
    // afterwards, in the result toast. The item path strips nothing: a
    // `…Selected` scope has no org-wide predecessor to convert away from.
    // The backend keeps the tenant-wide write for a unit just created or
    // whose rule is paused (`kept_reason`): the copy follows it.
    let au_paused = move || {
        au_selected.with(|u| {
            u.as_ref()
                .is_some_and(|u| u.dynamic && !u.rule_processing_on)
        })
    };
    let strip_warning = move || -> Option<String> {
        let (after, also) = match active_mode.get() {
            ScopeMode::Managed | ScopeMode::Existing => ("the scoped role assignment", ""),
            ScopeMode::Sites => ("per-site access", ""),
            ScopeMode::AdminUnit => {
                if au_created_now.get() || au_paused() {
                    return None;
                }
                // Only an app registration has a manifest the strip edits.
                (
                    "the limited role and tenant-wide read",
                    if target.with(|t| t.object_id.is_some()) {
                        ", and removes it from the app's API permissions"
                    } else {
                        ""
                    },
                )
            }
            ScopeMode::Items | ScopeMode::OrgWide => return None,
        };
        let perms = selected.with(|s| perm_values(s).join(", "));
        Some(format!(
            "Once {after} is in place, this REMOVES any org-wide {perms} grant this app already holds in Entra{also}. Restoring org-wide access afterwards is a separate, manual grant."
        ))
    };

    let review_line = move || {
        let perms = selected.with(|s| perm_values(s).join(", "));
        match active_mode.get() {
            ScopeMode::OrgWide => format!(
                "Grant {perms} org-wide. The app will reach EVERY resource in the tenant — use only when the permission genuinely needs tenant-wide reach.",
            ),
            ScopeMode::Managed | ScopeMode::Existing => format!(
                "Grant {perms}, scoped to the chosen mailbox groups. Any other org-wide mail permission this app holds stays, and can still reach every mailbox.",
            ),
            ScopeMode::Sites => format!(
                "Grant {perms}, scoped to the chosen sites via Sites.Selected. The app will not have org-wide site access through Microsoft Graph's Sites.* permissions; if it reaches every site or file another way, the result says so.",
            ),
            ScopeMode::Items => format!(
                "Grant {perms}, scoped to the chosen libraries, folders or files; permission inheritance is broken on each target. This removes nothing, so any wider SharePoint access this app already holds stays.",
            ),
            ScopeMode::AdminUnit => {
                let role = selected.with(|s| {
                    s.first()
                        .and_then(|i| {
                            directory_write_mapping(Some(&i.resource_app_id), &i.permission_value)
                        })
                        .map_or("The matching admin role", |m| m.role_name)
                });
                let dynamic = au_selected.with(|u| u.as_ref().is_some_and(|u| u.dynamic));
                if au_created_now.get() {
                    format!(
                        "Assign {role}, limited to this admin unit. The unit was just created, so the tenant-wide {perms} stays for now."
                    )
                } else if au_paused() {
                    format!(
                        "Assign {role}, limited to this admin unit. The unit's rule is paused, so the tenant-wide {perms} stays."
                    )
                } else {
                    let over_time = if dynamic {
                        " Microsoft adds a rule-based unit's members over time; until it finishes, the writes reach only those listed so far."
                    } else {
                        ""
                    };
                    format!(
                        "Assign {role}, limited to this admin unit, in place of the tenant-wide {perms}. The app keeps reading the whole directory; its writes reach only the unit's members, unless something else it holds lets it write tenant-wide (the result says so).{over_time}"
                    )
                }
            }
        }
    };

    // The target panel for one scoped mode — exhaustive, so a new mode cannot
    // compile without saying what step 2 shows for it.
    let mode_panel = move |m: ScopeMode| -> AnyView {
        match m {
            ScopeMode::Managed => {
                view! { <ManagedScopeGroupPanel app_id=app_id group_state=group_state /> }
                    .into_any()
            }
            ScopeMode::Existing => {
                view! { <MailboxGroupsField value=existing_groups /> }.into_any()
            }
            ScopeMode::Sites => {
                view! { <SiteSelectionPanel site_urls=site_urls write=site_write /> }.into_any()
            }
            ScopeMode::Items => view! {
                <ItemSelectionPanel
                    target_urls=item_urls
                    write=item_write
                    scope_level=cart_scope_level
                />
            }
            .into_any(),
            ScopeMode::AdminUnit => {
                let kind = Signal::derive(move || {
                    selected.with(|s| {
                        s.first()
                            .and_then(|i| {
                                directory_write_mapping(
                                    Some(&i.resource_app_id),
                                    &i.permission_value,
                                )
                            })
                            .map(|m| m.member_kind)
                    })
                });
                view! {
                    <AdminUnitPanel
                        member_kind=kind
                        selected=au_selected
                        created_now=au_created_now
                    />
                }
                .into_any()
            }
            ScopeMode::OrgWide => ().into_any(),
        }
    };

    // The admin-unit mechanism's disclosures, shown before the operator
    // confirms (shared with the audit's Scope fix).
    let au_permission = Signal::derive(move || {
        (active_mode.get() == ScopeMode::AdminUnit)
            .then(|| selected.with(|s| s.first().map(|i| i.permission_value.clone())))
            .flatten()
    });

    view! {
        <ModalShell open=open title="Grant access" busy=busy on_close=on_close wide=true>
            <div class="sso-wizard__steps">
                <span class="ui-text hint">
                    {move || match step.get() {
                        0 => "Step 1 of 3 — Select permissions",
                        1 => "Step 2 of 3 — Choose access",
                        _ => "Step 3 of 3 — Review & grant",
                    }}
                </span>
            </div>

            // ---- Step 0: select permissions (full catalog, multi-select) ----
            <Show when=move || step.get() == 0 fallback=|| ()>
                <SelectPermissionsStep
                    tenant_id=tenant_for_picker
                    mode=picker_mode
                    selected=selected
                    on_toggle=on_toggle
                />
            </Show>

            // ---- Step 1: choose access (dispatched on mechanism) ----
            <Show when=move || step.get() == 1 fallback=|| ()>
                // One radio per scoped mode the mechanism offers (from
                // `mode_options`, recommended first), each with its target
                // panel; then org-wide — a de-emphasized alternative when
                // the cart is scopable, reversible like every other choice.
                {move || {
                    mechanism
                        .get()
                        .map(|k| {
                            view! {
                                {mode_options(k)
                                    .iter()
                                    .enumerate()
                                    .map(|(i, &(m, label))| {
                                        view! {
                                            <label class="radio-row">
                                                <input
                                                    type="radio"
                                                    name="scope-mode"
                                                    prop:checked=move || active_mode.get() == m
                                                    on:change=move |_| scope_mode.set(m)
                                                />
                                                <span>
                                                    <strong>{label}</strong>
                                                    {(i == 0).then_some(" (recommended)")}
                                                </span>
                                            </label>
                                            <Show
                                                when=move || active_mode.get() == m
                                                fallback=|| ()
                                            >
                                                {mode_panel(m)}
                                            </Show>
                                        }
                                    })
                                    .collect_view()}
                                <label class="radio-row">
                                    <input
                                        type="radio"
                                        name="scope-mode"
                                        prop:checked=move || {
                                            active_mode.get() == ScopeMode::OrgWide
                                        }
                                        on:change=move |_| scope_mode.set(ScopeMode::OrgWide)
                                    />
                                    <span class="muted">"Org-wide — no scoping (rare)"</span>
                                </label>
                            }
                        })
                }}
                {move || {
                    mechanism
                        .get()
                        .is_none()
                        .then(|| {
                            view! {
                                <span class="ui-text hint">
                                    {if selected.with(Vec::len) == 1 {
                                        "This permission can't be scoped here, so it will be granted org-wide."
                                    } else {
                                        "These permissions can't be scoped together — they'll be granted org-wide. To scope instead, select only mailbox permissions, only SharePoint site permissions, or only one Selected permission for libraries/folders/files, in one pass."
                                    }}
                                </span>
                            }
                        })
                }}
                <Show when=move || active_mode.get() == ScopeMode::OrgWide fallback=|| ()>
                    <Callout tone="warn">
                        <span class="ui-text">
                            "The app will reach every resource in the tenant. Only choose this when the permission genuinely needs tenant-wide reach."
                        </span>
                    </Callout>
                    {move || {
                        has_app_items()
                            .then(|| {
                                view! {
                                    <div class="scope-wizard__expiry">
                                        <Field label="Expires">
                                            <Select value=expires_in label="Expires">
                                                <option value="never">"Never"</option>
                                                <option value="7">"In 7 days"</option>
                                                <option value="30">"In 30 days"</option>
                                                <option value="90">"In 90 days"</option>
                                            </Select>
                                        </Field>
                                        <span class="hint">
                                            "Nothing is revoked on the day: the next Security audit lists the grant under \"Grants past their expiry\", whose Fix revokes it."
                                        </span>
                                    </div>
                                }
                            })
                    }}
                </Show>
                {move || {
                    mechanism
                        .get()
                        .map(|k| view! { <RequiresRole capability_key=k.capability_key() /> })
                }}
            </Show>

            // ---- Step 2: review & grant ----
            <Show when=move || step.get() == 2 fallback=|| ()>
                // The facts of the operation, above the sentence that
                // characterises it. The sentence alone named neither the
                // principal nor the targets the operator typed two steps
                // back, so there was nothing here to check the grant
                // against — on the step whose whole job is that check.
                <dl class="read-field">
                    <dt>"Application"</dt>
                    <dd>
                        {move || target.with(|t| t.display_name.clone())}
                        " "
                        <span class="mono">
                            {move || target.with(|t| t.app_id.clone())}
                        </span>
                    </dd>
                    <dt>"Permissions"</dt>
                    <dd class="mono">
                        {move || selected.with(|s| perm_values(s).join(", "))}
                    </dd>
                    <dt>{targets_label}</dt>
                    <dd>
                        {move || {
                            let targets = review_targets();
                            match (active_mode.get(), targets.is_empty()) {
                                (ScopeMode::OrgWide, _) => {
                                    view! { "Every resource in the tenant" }.into_any()
                                }
                                (_, true) => {
                                    view! {
                                        <span class="hint">
                                            "Nothing chosen yet — go back and pick a target."
                                        </span>
                                    }
                                        .into_any()
                                }
                                _ => {
                                    view! {
                                        <ul class="member-list">
                                            {targets
                                                .into_iter()
                                                .map(|t| view! { <li class="mono">{t}</li> })
                                                .collect_view()}
                                        </ul>
                                    }
                                        .into_any()
                                }
                            }
                        }}
                    </dd>
                    {move || {
                        let date = (active_mode.get() == ScopeMode::OrgWide && has_app_items())
                            .then(|| expiry_date_in(&expires_in.get(), jiff::Timestamp::now()))
                            .flatten()?;
                        Some(
                            view! {
                                <dt>"Expiry"</dt>
                                <dd>{format!("Expires {date} (end of day, UTC)")}</dd>
                            },
                        )
                    }}
                </dl>
                <span class="ui-text">{review_line}</span>
                <DirectoryWriteDisclosures permission=au_permission />
                {move || {
                    selected
                        .with(|s| unscopable_cart_warning(s))
                        .map(|w| {
                            view! {
                                <Callout tone="warn">
                                    <span class="ui-text">{w}</span>
                                </Callout>
                            }
                        })
                }}
                {move || {
                    strip_warning()
                        .map(|w| {
                            view! {
                                <Callout tone="warn">
                                    <span class="ui-text">{w}</span>
                                </Callout>
                            }
                        })
                }}
                {move || {
                    needs_consent
                        .get()
                        .then(|| {
                            // An org-wide apply fails on the Graph WRITE
                            // scopes, not on a mechanism's admin scope —
                            // the same distinction `consent_and_retry`
                            // now keys on, said out loud. A scoped apply's
                            // `consent_required` may be either: the
                            // mechanism's scope, or the Graph write scope its
                            // declare / appRole grant rides, and the code does
                            // not say which. So the error's own message (shown
                            // below) names what failed, and this line says only
                            // what the button grants.
                            let what = if active_mode.get() == ScopeMode::OrgWide {
                                "Granting these permissions needs an admin consent."
                            } else {
                                "An admin consent is missing; the error below says for what. Grant consent & retry grants this mechanism's own scope."
                            };
                            view! {
                                <Callout tone="warn">
                                    {what}
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                        on_click=Box::new(consent_and_retry)
                                        disabled=Signal::derive(move || busy.get())
                                    >
                                        "Grant consent & retry"
                                    </Button>
                                </Callout>
                            }
                        })
                }}
                {move || {
                    warned
                        .get()
                        .map(|a| {
                            view! {
                                <Callout tone="warn" role="status">
                                    <span class="ui-text">
                                        {format!(
                                            "{} Read the notes below: they say what did not happen, or what the app can still reach.",
                                            a.summary,
                                        )}
                                    </span>
                                    <ul class="warnings">
                                        {a
                                            .warnings
                                            .into_iter()
                                            .map(|w| view! { <li>{w}</li> })
                                            .collect_view()}
                                    </ul>
                                </Callout>
                            }
                        })
                }}
            </Show>

            {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}

            // Tell the user why "Next" is disabled on step 1 — the cart is
            // empty. The apply-time validation message is unreachable from
            // step 0, so without this the disabled button has no explanation.
            {move || {
                (step.get() == 0 && selected.with(|s| s.is_empty()))
                    .then(|| {
                        view! {
                            <span class="ui-text hint">
                                "Select at least one permission to continue."
                            </span>
                        }
                    })
            }}

            // The same for the choose-access step: a scoped mode with no target
            // has nothing to review.
            {move || {
                let resolving = active_mode.get() == ScopeMode::Managed
                    && group_state.with(Option::is_none);
                (step.get() == 1 && !targets_ready() && !resolving)
                    .then(|| view! { <span class="ui-text hint">{missing_target(active_mode.get())}</span> })
            }}

            // ---- Footer ----
            <div class="actions-row">
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                    on_click=Box::new(move |_| {
                        if step.get() == 0 {
                            close()
                        } else {
                            warned.set(None);
                            step.update(|s| *s -= 1)
                        }
                    })
                    disabled=Signal::derive(move || busy.get())
                >
                    {move || if step.get() == 0 { "Cancel" } else { "Back" }}
                </Button>
                <Show when=move || step.get() < 2 fallback=move || {
                    // A warned apply has landed: the next step is reading its
                    // notes and closing, not granting the same thing again.
                    view! {
                        <Show
                            when=move || warned.with(Option::is_some)
                            fallback=move || {
                                view! {
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                        on_click=Box::new(move |_| run_apply())
                                        // Never offer a grant the review says
                                        // has no target: `run_apply` refuses
                                        // it anyway, but only after the click.
                                        disabled=Signal::derive(move || {
                                            busy.get() || !targets_ready()
                                        })
                                    >
                                        {move || {
                                            if busy.get() {
                                                view! { <Spinner /> }.into_any()
                                            } else {
                                                view! { "Grant access" }.into_any()
                                            }
                                        }}
                                    </Button>
                                }
                            }
                        >
                            <Button
                                appearance=Signal::derive(|| ButtonAppearance::Primary)
                                on_click=Box::new(move |_| close())
                            >
                                "Done"
                            </Button>
                        </Show>
                    }
                }>
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                        on_click=Box::new(move |_| step.update(|s| *s += 1))
                        disabled=Signal::derive(move || match step.get() {
                            0 => !step0_ready(),
                            _ => !targets_ready(),
                        })
                    >
                        "Next"
                    </Button>
                </Show>
            </div>
        </ModalShell>
    }
}

/// Step 1: the full live permission catalog as a multi-select cart. The picker
/// emits toggles; this renders the running cart (removable chips) above it.
#[component]
fn SelectPermissionsStep(
    #[prop(into)] tenant_id: Signal<Option<String>>,
    mode: PickerMode,
    selected: RwSignal<Vec<PickerSelection>>,
    on_toggle: Callback<PickerSelection>,
) -> impl IntoView {
    view! {
        <span class="ui-text hint">
            "Choose the permissions to grant. You'll decide how to grant them — org-wide, or scoped to specific mailboxes or sites — next."
        </span>
        {move || {
            let items = selected.get();
            (!items.is_empty())
                .then(|| {
                    view! {
                        <div class="scope-wizard__cart">
                            <span class="hint">{format!("{} selected", items.len())}</span>
                            {items
                                .into_iter()
                                .map(|item| {
                                    let sel = item.clone();
                                    let label = item.permission_value.clone();
                                    view! {
                                        <button
                                            type="button"
                                            class="scope-wizard__chip"
                                            title="Remove"
                                            on:click=move |_| on_toggle.run(sel.clone())
                                        >
                                            <span class="mono">{label}</span>
                                            " ✕"
                                        </button>
                                    }
                                })
                                .collect_view()}
                        </div>
                    }
                })
        }}
        <PermissionPicker tenant_id=tenant_id mode=mode selected=selected on_toggle=on_toggle />
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azapptoolkit_core::scoping::{
        MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID,
        OFFICE365_SHAREPOINT_ONLINE_APP_ID,
    };

    fn app(resource: &str, value: &str) -> PickerSelection {
        PickerSelection {
            resource_app_id: resource.to_string(),
            kind: PermissionKind::Application,
            permission_id: format!("id-{value}"),
            permission_value: value.to_string(),
        }
    }

    #[test]
    fn unscopable_cart_warning_names_only_unnarrowable_application_items() {
        let mut chat = app(MICROSOFT_GRAPH_APP_ID, "Chat.Read.All");
        chat.kind = PermissionKind::Delegated;
        assert_eq!(
            unscopable_cart_warning(&[
                app(MICROSOFT_GRAPH_APP_ID, "CallRecords.Read.All"),
                app(MICROSOFT_GRAPH_APP_ID, "Mail.Read"),
                chat,
            ]),
            Some(
                "CallRecords.Read.All: Microsoft offers no way to narrow these, so the app will reach the whole tenant with each."
                    .to_string()
            )
        );
        assert_eq!(
            unscopable_cart_warning(&[app(MICROSOFT_GRAPH_APP_ID, "Mail.Read")]),
            None
        );
        // One Microsoft can narrow says how, as the picker row does.
        let text =
            unscopable_cart_warning(&[app(MICROSOFT_GRAPH_APP_ID, "GroupMember.ReadWrite.All")])
                .unwrap();
        assert!(
            text.starts_with("GroupMember.ReadWrite.All: tenant-wide as granted; Microsoft can narrow these with an admin role assigned over an administrative unit"),
            "{text}"
        );
        assert!(!text.contains("no way to narrow"), "{text}");
    }

    fn delegated(resource: &str, value: &str) -> PickerSelection {
        PickerSelection {
            kind: PermissionKind::Delegated,
            ..app(resource, value)
        }
    }

    #[test]
    fn an_empty_cart_has_no_mechanism() {
        assert_eq!(cart_mechanism(&[]), None);
    }

    #[test]
    fn a_uniform_application_cart_resolves_to_its_one_mechanism() {
        assert_eq!(
            cart_mechanism(&[
                app(MICROSOFT_GRAPH_APP_ID, "Mail.Read"),
                app(MICROSOFT_GRAPH_APP_ID, "Calendars.Read"),
            ]),
            Some(ScopeKind::Exchange)
        );
        assert_eq!(
            cart_mechanism(&[
                app(MICROSOFT_GRAPH_APP_ID, "Sites.Read.All"),
                app(MICROSOFT_GRAPH_APP_ID, "Sites.Selected"),
            ]),
            Some(ScopeKind::SharePoint)
        );
    }

    #[test]
    fn a_mixed_cart_falls_back_to_org_wide() {
        // Two mechanisms have two different apply paths and two target types;
        // there is no single scoped apply that honours both, so offering one
        // would leave half the cart org-wide without saying so.
        assert_eq!(
            cart_mechanism(&[
                app(MICROSOFT_GRAPH_APP_ID, "Mail.Read"),
                app(MICROSOFT_GRAPH_APP_ID, "Sites.Read.All"),
            ]),
            None
        );
    }

    #[test]
    fn one_unscopable_item_disqualifies_the_whole_cart() {
        assert_eq!(
            cart_mechanism(&[
                app(MICROSOFT_GRAPH_APP_ID, "Mail.Read"),
                app(MICROSOFT_GRAPH_APP_ID, "Directory.Read.All"),
            ]),
            None,
            "a scoped apply that silently skips Directory.Read.All would report \
             success while leaving it org-wide"
        );
    }

    #[test]
    fn a_delegated_scope_never_scopes() {
        // Delegated permissions are consented per user and carry no
        // resource-scoping mechanism at all.
        assert_eq!(
            cart_mechanism(&[delegated(MICROSOFT_GRAPH_APP_ID, "Mail.Read")]),
            None
        );
        assert_eq!(
            cart_mechanism(&[
                app(MICROSOFT_GRAPH_APP_ID, "Mail.Read"),
                delegated(MICROSOFT_GRAPH_APP_ID, "Mail.Read"),
            ]),
            None
        );
    }

    #[test]
    fn the_legacy_resources_offer_no_mechanism_even_under_a_familiar_name() {
        // The resource-blind version of this rule offered an Exchange apply for
        // Office 365 Exchange Online's retired Outlook REST `Mail.*`, which RBAC
        // for Applications cannot confine — the apply would report success and
        // the grant would stay org-wide.
        assert_eq!(
            cart_mechanism(&[app(OFFICE365_EXCHANGE_ONLINE_APP_ID, "Mail.Read")]),
            None
        );
        assert_eq!(
            cart_mechanism(&[app(OFFICE365_SHAREPOINT_ONLINE_APP_ID, "Sites.Read.All")]),
            None
        );
        // The EWS scope on that same resource IS scopable, so the rule must not
        // be "reject the whole resource".
        assert_eq!(
            cart_mechanism(&[app(OFFICE365_EXCHANGE_ONLINE_APP_ID, "full_access_as_app")]),
            Some(ScopeKind::Exchange)
        );
    }

    const MECHANISMS: [ScopeKind; 4] = [
        ScopeKind::Exchange,
        ScopeKind::SharePoint,
        ScopeKind::SharePointItem,
        ScopeKind::AdministrativeUnit,
    ];
    const SCOPED_MODES: [ScopeMode; 5] = [
        ScopeMode::Managed,
        ScopeMode::Existing,
        ScopeMode::Sites,
        ScopeMode::Items,
        ScopeMode::AdminUnit,
    ];

    #[test]
    fn one_directory_write_per_run_takes_the_admin_unit_mechanism() {
        let pick = |value: &str| PickerSelection {
            resource_app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
            kind: PermissionKind::Application,
            permission_id: format!("{value}-id"),
            permission_value: value.to_string(),
        };
        assert_eq!(
            cart_mechanism(&[pick("User.ReadWrite.All")]),
            Some(ScopeKind::AdministrativeUnit)
        );
        assert_eq!(
            cart_mechanism(&[pick("User.ReadWrite.All"), pick("Group.ReadWrite.All")]),
            None,
            "each permission needs a different role and kind of unit"
        );
        assert_eq!(consent_scope(ScopeMode::AdminUnit), "admin_unit_roles");
    }

    #[test]
    fn every_mechanism_offers_a_scoped_mode_and_defaults_to_its_first() {
        // A mechanism with no scoped radio is the one-way door: once org-wide is
        // picked, nothing on step 2 could bring the target panel back.
        for k in MECHANISMS {
            let options = mode_options(k);
            assert!(!options.is_empty(), "{k:?} offers no scoped mode");
            assert!(
                options.iter().all(|(m, _)| *m != ScopeMode::OrgWide),
                "{k:?}: org-wide is appended by the view, never a table row"
            );
            assert_eq!(default_mode(k), options[0].0);
        }
    }

    #[test]
    fn no_mode_belongs_to_two_mechanisms() {
        // What makes an apply plan keyed on the mode alone sound.
        for (i, a) in MECHANISMS.iter().enumerate() {
            for b in &MECHANISMS[i + 1..] {
                for (m, _) in mode_options(*a) {
                    assert!(
                        mode_options(*b).iter().all(|(n, _)| n != m),
                        "{m:?} is offered by both {a:?} and {b:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_cart_without_a_mechanism_always_applies_org_wide() {
        // A preseed the wizard cannot scope — delegated, or `Sites.*` on the
        // SharePoint Online resource — once kept its scoped default: the review
        // described a scoped grant and "Grant access" silently did nothing.
        assert_eq!(
            effective_mode(
                cart_mechanism(&[delegated(MICROSOFT_GRAPH_APP_ID, "Mail.Read")]),
                ScopeMode::Managed
            ),
            ScopeMode::OrgWide
        );
        assert_eq!(
            effective_mode(
                cart_mechanism(&[app(OFFICE365_SHAREPOINT_ONLINE_APP_ID, "Sites.Read.All")]),
                ScopeMode::Sites
            ),
            ScopeMode::OrgWide
        );
        for m in SCOPED_MODES {
            assert_eq!(effective_mode(None, m), ScopeMode::OrgWide);
        }
    }

    #[test]
    fn a_stale_scoped_mode_falls_to_the_mechanisms_default_never_org_wide() {
        assert_eq!(
            effective_mode(Some(ScopeKind::SharePoint), ScopeMode::Managed),
            ScopeMode::Sites
        );
        assert_eq!(
            effective_mode(Some(ScopeKind::Exchange), ScopeMode::Existing),
            ScopeMode::Existing
        );
        assert_eq!(
            effective_mode(Some(ScopeKind::SharePointItem), ScopeMode::Sites),
            ScopeMode::Items
        );
        // Org-wide is a choice every mechanism honours.
        assert_eq!(
            effective_mode(Some(ScopeKind::SharePointItem), ScopeMode::OrgWide),
            ScopeMode::OrgWide
        );
    }

    #[test]
    fn consent_follows_the_mode_that_ran() {
        assert_eq!(consent_scope(ScopeMode::OrgWide), "write");
        assert_eq!(consent_scope(ScopeMode::Managed), "exchange");
        assert_eq!(consent_scope(ScopeMode::Existing), "exchange");
        assert_eq!(consent_scope(ScopeMode::Sites), "sharepoint");
        assert_eq!(consent_scope(ScopeMode::Items), "sharepoint");
    }

    #[test]
    fn site_write_is_needed_unless_every_item_is_read_only() {
        assert!(!sites_need_write(&[app(
            MICROSOFT_GRAPH_APP_ID,
            "Sites.Read.All"
        )]));
        assert!(sites_need_write(&[app(
            MICROSOFT_GRAPH_APP_ID,
            "Sites.ReadWrite.All"
        )]));
        assert!(
            sites_need_write(&[
                app(MICROSOFT_GRAPH_APP_ID, "Sites.Read.All"),
                app(MICROSOFT_GRAPH_APP_ID, "Sites.ReadWrite.All"),
            ]),
            "a mixed cart must not under-grant — the app would fail later with no signal here"
        );
        assert!(
            !sites_need_write(&[]),
            "an empty cart never reaches the sites step"
        );
    }

    #[test]
    fn expiry_choices_count_days_on_the_utc_calendar() {
        let now: jiff::Timestamp = "2026-11-25T23:30:00Z".parse().unwrap();
        assert_eq!(expiry_date_in("never", now), None);
        assert_eq!(
            expiry_date_in("7", now),
            Some("2026-12-02".parse().unwrap())
        );
        assert_eq!(
            expiry_date_in("90", now),
            Some("2027-02-23".parse().unwrap())
        );
    }
}
