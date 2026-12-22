//! Deriving what to scope: turning an application's declared or granted mailbox
//! permissions into concrete Exchange RBAC targets.
//!
//! The invariant-bearing half of mailbox scoping, and pure: given resolved
//! resource role indexes it needs no `State`, no Tauri, no live Graph client.
//! It lived inside the Tauri command handler, reachable only through a
//! signed-in session — the rules below could be checked by review but not by
//! tests. Two of them had already gone wrong that way: the app-registration
//! entry point scoped an empty target set (pinning a management scope forever),
//! and target derivation once read Microsoft Graph alone, which made the EWS
//! `full_access_as_app` scope invisible and silently widened an app's reach to
//! every mailbox.
//!
//! The load-bearing rule throughout: mailbox permissions live on **two**
//! resources, and both expose appRoles literally named `Mail.Read`. Every target
//! therefore carries its own `(resource, appRole id)` pair, and nothing here
//! keys a decision on a bare permission value.

use std::collections::{HashMap, HashSet};

use azapptoolkit_core::models::{AppRoleAssignment, Application};

use crate::models::ExoRoleAssignment;

use crate::roles::{
    MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID, composite_role_confers,
    exchange_role_for_resource_permission, is_aap_confinable_permission,
};

/// One resource's appRole index: its service-principal object id (what an
/// `appRoleAssignment.resourceId` points at) and `appRoleId -> value`.
#[derive(Debug, Clone)]
pub struct ResourceRoles {
    /// The resource's *application* id — the stable well-known GUID, which is
    /// what `azapptoolkit_core::scoping` keys its role map on.
    pub app_id: &'static str,
    /// The resource service principal's object id in *this* tenant.
    pub sp_object_id: String,
    pub role_value_by_id: std::collections::HashMap<String, String>,
}

impl ResourceRoles {
    /// The appRole id for `value` on this resource, if it exposes one.
    fn role_id_for(&self, value: &str) -> Option<&str> {
        self.role_value_by_id
            .iter()
            .find(|(_, v)| v.as_str() == value)
            .map(|(id, _)| id.as_str())
    }
}

/// Looks up which mailbox resource an `appRoleAssignment` was granted on, and
/// the permission value it names: `(resource_app_id, resource_sp_object_id, value)`.
/// `None` when the grant is on some other resource, or names a role this tenant's
/// resource SP doesn't expose.
pub fn resolve_grant<'a>(
    resources: &'a [ResourceRoles],
    resource_sp_id: &str,
    app_role_id: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let r = resources
        .iter()
        .find(|r| r.sp_object_id == resource_sp_id)?;
    let value = r.role_value_by_id.get(app_role_id)?;
    Some((r.app_id, r.sp_object_id.as_str(), value.as_str()))
}

/// Resolves a bare permission `value` to the mailbox resource that exposes it:
/// `(resource_app_id, resource_sp_object_id, app_role_id)`. For callers handed a
/// permission list with no resource context (a managed-identity grant form, a
/// caller-supplied value set).
///
/// Both mailbox resources expose appRoles named `Mail.*`, so a name alone does
/// not identify a resource. The **scopable** one wins: RBAC for Applications can
/// confine the Graph permission and cannot confine the legacy Office 365 one, so
/// resolving to the legacy resource turns a scopable request into an
/// unscopable one.
///
/// This used to be first-match-wins on list order, documented as "Graph is
/// first, so Graph wins". Order is not something the callers guarantee — they
/// build the list from whatever `mailbox_resource_roles` resolved, and Office
/// 365 Exchange Online resolving first silently dropped a scopable Graph mail
/// permission. Preferring by *scopability* makes the answer independent of how
/// the list happened to be assembled.
pub fn resolve_value<'a>(
    resources: &'a [ResourceRoles],
    value: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let matches = |r: &'a ResourceRoles| {
        let role_id = r.role_id_for(value)?;
        Some((r.app_id, r.sp_object_id.as_str(), role_id))
    };
    resources
        .iter()
        .filter(|r| exchange_role_for_resource_permission(r.app_id, value).is_some())
        .find_map(matches)
        // Nothing scopable exposes it — fall back to any resource that does, so
        // a non-mail permission still resolves for the callers that only need
        // the appRole id.
        .or_else(|| resources.iter().find_map(matches))
}

/// An Exchange permission the app declares/holds, paired with its Exchange
/// application role and the *exact* Entra app-role grant that backs it — the
/// resource plus the appRole id — so the unscoped grant can be removed without
/// ambiguity.
///
/// The resource is load-bearing: `full_access_as_app` lives on Office 365
/// Exchange Online while every other scopable value lives on Microsoft Graph,
/// and both resources expose appRoles named `Mail.Read`. Keying a strip on the
/// value alone would either miss the grant or remove the wrong one.
#[derive(Debug, Clone)]
pub struct ExchangeTarget {
    /// Permission value, e.g. `Mail.Send` or `full_access_as_app`.
    pub graph_value: String,
    pub exchange_role: &'static str,
    pub app_role_id: String,
    /// The resource's appId: a grant's expiry tag names the resource by it.
    pub resource_app_id: String,
    /// Object id of the resource service principal the grant is against.
    pub resource_sp_object_id: String,
    /// Whether a legacy Application Access Policy could govern this grant
    /// ([`is_aap_confinable_permission`] on its own resource). Decided here,
    /// where the resource is in hand, because the verdict resolver only sees
    /// the value and role.
    pub aap_confinable: bool,
}

/// One permission the mailbox-scope resolver probes for: the value, the
/// Exchange role its **own resource** maps it to, and whether a legacy
/// Application Access Policy could govern it. Every field is decided where the
/// resource is known, so the resolver — which keys its output by value — never
/// re-derives anything from the bare name.
///
/// `aap_confinable` gates the legacy-policy override: a policy confines only
/// what it governed (the eleven Graph values plus the EWS scope), so an
/// RBAC-only permission such as `MailboxItem.ReadWrite.All` on a
/// policy-confined app is still org-wide, never "Scoped (legacy)".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopableMailPermission {
    /// Permission value, e.g. `Mail.Send` or `full_access_as_app`.
    pub value: String,
    pub exchange_role: &'static str,
    pub aap_confinable: bool,
}

impl ScopableMailPermission {
    /// `value` on `resource_app_id`, or `None` when that resource doesn't
    /// expose it as an Exchange-scopable permission.
    pub fn on_resource(resource_app_id: &str, value: &str) -> Option<Self> {
        exchange_role_for_resource_permission(resource_app_id, value).map(|exchange_role| Self {
            value: value.to_string(),
            exchange_role,
            aap_confinable: is_aap_confinable_permission(resource_app_id, value),
        })
    }
}

impl From<&ExchangeTarget> for ScopableMailPermission {
    fn from(t: &ExchangeTarget) -> Self {
        Self {
            value: t.graph_value.clone(),
            exchange_role: t.exchange_role,
            aap_confinable: t.aap_confinable,
        }
    }
}

/// The request resolved no permission RBAC for Applications can confine.
///
/// A distinct type rather than a bare `bool` so a caller cannot accidentally
/// treat "nothing to scope" as success — see [`require_scopable_targets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoScopablePermission;

/// Builds an [`ExchangeTarget`] for a permission on a known resource, or `None`
/// when that resource doesn't expose it as an Exchange-scopable permission. The
/// single construction point shared by all three target-derivation paths
/// (declared perms, granted assignments, and the managed-identity value list),
/// so the `ExchangeTarget` shape and the scopability check live in one place.
pub fn exchange_target(
    resource_app_id: &str,
    resource_sp_object_id: &str,
    app_role_id: String,
    graph_value: String,
) -> Option<ExchangeTarget> {
    exchange_role_for_resource_permission(resource_app_id, &graph_value).map(|exchange_role| {
        ExchangeTarget {
            aap_confinable: is_aap_confinable_permission(resource_app_id, &graph_value),
            graph_value,
            exchange_role,
            app_role_id,
            resource_app_id: resource_app_id.to_string(),
            resource_sp_object_id: resource_sp_object_id.to_string(),
        }
    })
}

/// Fail-closed guard that **both** mailbox-scoping entry points must pass.
///
/// Scoping nothing is not a harmless no-op. With an empty target set the caller
/// still calls `ensure_management_scope`, creating the app's single management
/// scope pinned to the requested group filter while assigning no roles at all.
/// `ensure_management_scope` then keeps that EXISTING scope as-is rather than
/// rewriting its filter, so every later *correct* scoping request for the app
/// can only warn that its groups were not applied — an unrecoverable mis-scope
/// produced by a request that scoped nothing.
///
/// The two entry points diverged here once (one returned an error, the other
/// pushed a warning and carried on); sharing the guard is what stops them
/// drifting again.
pub fn require_scopable_targets(targets: &[ExchangeTarget]) -> Result<(), NoScopablePermission> {
    if targets.is_empty() {
        return Err(NoScopablePermission);
    }
    Ok(())
}

/// Targets derived from the app's *declared* permissions
/// (`requiredResourceAccess`), across **every** mailbox-bearing resource — not
/// Microsoft Graph alone, or a declared EWS `full_access_as_app` would be
/// silently unscopable.
pub fn targets_from_declared(
    app: &Application,
    resources: &[ResourceRoles],
) -> Vec<ExchangeTarget> {
    let mut out = Vec::new();
    for declared in &app.required_resource_access {
        let Some(resource) = resources
            .iter()
            .find(|r| r.app_id == declared.resource_app_id)
        else {
            continue;
        };
        for access in &declared.resource_access {
            if access.r#type != "Role" {
                continue;
            }
            if let Some(value) = resource.role_value_by_id.get(&access.id)
                && let Some(t) = exchange_target(
                    resource.app_id,
                    &resource.sp_object_id,
                    access.id.clone(),
                    value.clone(),
                )
            {
                out.push(t);
            }
        }
    }
    out
}

/// Targets derived from the app's *granted* Entra app-role assignments, across
/// **every** mailbox-bearing resource. Used during the Application Access
/// Policy migration, where the app already holds org-wide grants.
///
/// The migration's targets are **only what a policy could have been
/// confining** ([`is_aap_confinable_permission`]), not everything RBAC can
/// scope. A grant RBAC can scope but an AAP never governed (`MailboxItem.*`,
/// `Mail-Advanced.*`, …) is already org-wide today; the migration would assign
/// it a scoped role and then strip its org-wide grant, silently *narrowing*
/// live access — the one thing the fail-closed migration must never do. Such
/// grants stay untouched here and are surfaced by the audit's org-wide mailbox
/// finding, where the operator chooses to scope them explicitly.
pub fn targets_from_grants(
    assignments: &[AppRoleAssignment],
    resources: &[ResourceRoles],
) -> Vec<ExchangeTarget> {
    let mut out = Vec::new();
    for a in assignments {
        if let Some((resource_app_id, resource_sp_id, value)) =
            resolve_grant(resources, &a.resource_id, &a.app_role_id)
            && is_aap_confinable_permission(resource_app_id, value)
            && let Some(t) = exchange_target(
                resource_app_id,
                resource_sp_id,
                a.app_role_id.clone(),
                value.to_string(),
            )
        {
            out.push(t);
        }
    }
    out
}

/// Narrows `targets` to the requested permission values. `None` keeps every
/// target (scope all declared mail permissions); `Some` keeps only those whose
/// `graph_value` is listed — the per-permission "scope this one permission"
/// path. An empty `Some` list therefore retains nothing.
pub fn filter_targets_by_value(
    targets: Vec<ExchangeTarget>,
    only: Option<&[String]>,
) -> Vec<ExchangeTarget> {
    match only {
        None => targets,
        Some(values) => {
            let set: HashSet<&str> = values.iter().map(String::as_str).collect();
            targets
                .into_iter()
                .filter(|t| set.contains(t.graph_value.as_str()))
                .collect()
        }
    }
}

/// Given each target paired with whether its scoped Exchange role is now in place
/// (newly assigned **or** already present), returns the subset whose org-wide
/// Entra grant is safe to strip. A target whose scoped role assignment *failed*
/// is excluded, so the broad grant is never removed out from under a principal
/// that has no scoped replacement — the Exchange analogue of SharePoint's
/// `should_remove_orgwide` grant-before-strip guard.
pub fn targets_safe_to_strip(scoped: Vec<(ExchangeTarget, bool)>) -> Vec<ExchangeTarget> {
    scoped
        .into_iter()
        .filter_map(|(t, role_in_place)| role_in_place.then_some(t))
        .collect()
}

/// The Exchange roles already assigned to this app **and confined to
/// `scope_name`**.
///
/// An assignment on a *different* custom scope, or with no scope at all, does
/// not count: the whole point of the scoped grant is that the role is confined,
/// and treating an org-wide assignment as "already in place" would skip creating
/// the confined one.
///
/// The scope name compares **case-insensitively** (Exchange object names are).
/// The AAP migration names its scope from the policy's AppId in whatever case
/// Exchange stored it, so an upper-case GUID scope read back in another case
/// missed `AlreadyScoped`; the duplicate `New-ManagementRoleAssignment` then
/// failed, the target never counted as in place, and every re-run reported the
/// app "partial" forever.
pub fn roles_already_scoped<'a>(
    existing: &'a [ExoRoleAssignment],
    scope_name: &str,
) -> HashSet<&'a str> {
    existing
        .iter()
        .filter(|a| {
            a.custom_resource_scope
                .as_deref()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(scope_name.trim()))
        })
        .filter_map(|a| a.role.as_deref())
        .collect()
}

/// Whether an Exchange role assignment confines nothing: no management scope,
/// no administrative unit, no custom recipient write scope. Blank strings count
/// as absent, and an unfamiliar `RecipientWriteScope` type alone (e.g.
/// `Organization`) is not a confinement — the same reading as the frontend's
/// "(org-wide)" label for the role-assignment list.
pub fn is_org_wide_role_assignment(a: &ExoRoleAssignment) -> bool {
    let present = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
    let is_au = a
        .recipient_write_scope
        .as_deref()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("AdministrativeUnit"));
    !present(&a.custom_resource_scope)
        && !present(&a.recipient_administrative_unit_scope)
        && !present(&a.custom_recipient_write_scope)
        && !is_au
}

/// The **org-wide** Exchange role assignments this app already holds for a role
/// some target is being scoped to: `(role, assignment identity)`, in snapshot
/// order.
///
/// RBAC grants union. Adding a scoped `Application Mail.Read` beside an
/// unscoped one and then stripping the Entra grant confines nothing — the
/// org-wide RBAC assignment still reaches every mailbox — while the run used to
/// report success. The caller states it as a "Scoping is NOT effective" warning;
/// it does **not** remove the assignment, because the operator may have made it
/// on purpose and removing access is a decision, not a side effect.
///
/// A **composite** role (`Application Mail Full Access`, `Application Exchange
/// Full Access`) counts too when it bundles a target's permission
/// ([`composite_role_confers`], the table the verdict layer reads): an org-wide
/// `Application Mail Full Access` reaches every mailbox with `Mail.Send` just as
/// an org-wide `Application Mail.Send` does.
pub fn orgwide_role_assignments(
    existing: &[ExoRoleAssignment],
    targets: &[ExchangeTarget],
) -> Vec<(String, String)> {
    existing
        .iter()
        .filter(|a| is_org_wide_role_assignment(a))
        .filter_map(|a| {
            let role = a.role.as_deref()?;
            targets
                .iter()
                .any(|t| {
                    t.exchange_role.eq_ignore_ascii_case(role)
                        || composite_role_confers(role, &t.graph_value)
                })
                .then(|| {
                    let identity = a
                        .identity
                        .clone()
                        .or_else(|| a.name.clone())
                        .unwrap_or_else(|| "(unnamed)".to_string());
                    (role.to_string(), identity)
                })
        })
        .collect()
}

/// What the caller must do about one target's Exchange role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleStep {
    /// Already confined to this scope per the live snapshot — nothing to do,
    /// and the role counts as in place.
    AlreadyScoped,
    /// First target in this batch needing this role: assign it.
    Assign,
    /// A later target that maps to the SAME Exchange role as the target at
    /// `mirrors`. Its outcome is that assignment's outcome — it must NOT issue
    /// its own `New-RoleAssignment`.
    ///
    /// Several permission values legitimately map to one role (`Mail.ReadBasic`
    /// and `Mail.ReadBasic.All` both map to `Application Mail.ReadBasic`), so
    /// without this the second one issued a duplicate `New-RoleAssignment`,
    /// took the resulting `Err` as "the scoped role did not land", and was
    /// therefore excluded from `targets_safe_to_strip` — leaving its org-wide
    /// Entra grant in place beside the scope. The scoping silently did not take
    /// effect, and every re-run repeated the same failure.
    SameRoleAs { mirrors: usize },
}

/// Plans one scoped-role assignment pass: what to do for each target, given the
/// roles already confined to `scope_name`.
///
/// Pure, and takes the live snapshot as an argument rather than fetching it, so
/// the caller has to decide what a failed pre-read means. It used to be
/// `unwrap_or_default()`, which turned an unreadable snapshot into "this app has
/// no scoped roles" — every role was then re-assigned, every duplicate failed,
/// and every target became unsafe to strip. A silent read failure produced a
/// grant that was neither scoped nor stripped.
pub fn plan_role_assignments(
    existing: &[ExoRoleAssignment],
    scope_name: &str,
    targets: &[ExchangeTarget],
) -> Vec<RoleStep> {
    let in_place = roles_already_scoped(existing, scope_name);
    // role -> index of the target in this batch that assigns it.
    let mut assigner: HashMap<&str, usize> = HashMap::new();
    let mut steps = Vec::with_capacity(targets.len());
    for (i, t) in targets.iter().enumerate() {
        // Case-insensitive, like the scope name above and every other role
        // comparison in this crate: the cmdlets echo whatever case they
        // stored, and a role echoed in another case read as "not in place",
        // was re-assigned, failed as a duplicate, and left the app "partial"
        // on every re-run — the loop #298 closed for scope names.
        if in_place
            .iter()
            .any(|r| r.eq_ignore_ascii_case(t.exchange_role))
        {
            steps.push(RoleStep::AlreadyScoped);
        } else if let Some(&first) = assigner.get(t.exchange_role) {
            steps.push(RoleStep::SameRoleAs { mirrors: first });
        } else {
            assigner.insert(t.exchange_role, i);
            steps.push(RoleStep::Assign);
        }
    }
    steps
}

/// Whether the resource resolution saw **both** mailbox-bearing resources.
/// Gates the fail-closed branch of [`policies_safe_to_remove`]: an Application
/// Access Policy can confine grants on either, so a partial view cannot prove a
/// policy governs nothing.
pub fn mailbox_resources_complete(resources: &[ResourceRoles]) -> bool {
    [MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID]
        .iter()
        .all(|id| resources.iter().any(|r| r.app_id == *id))
}

/// Whether the legacy Application Access Policies for an app may be deleted.
///
/// Fail-closed on an unverifiable view: Office 365 Exchange Online resolves
/// best-effort, so an empty target set read as "this policy governs nothing"
/// when in truth we may simply not have looked at the resource whose grant it
/// confines. "Delete" would then remove the only thing confining that grant,
/// widening the app to every mailbox in the tenant. An empty target set is
/// trustworthy only when we know we looked at every resource an AAP can
/// constrain.
pub fn policies_safe_to_remove(
    target_count: usize,
    removed_grant_count: usize,
    resources_complete: bool,
) -> bool {
    if !resources_complete {
        return false;
    }
    target_count == 0 || removed_grant_count == target_count
}

/// One `MemberOfGroup -eq '…'` comparison located in an OPATH filter: the byte
/// range it occupies, and the group DN it names with escaping undone.
struct MemberClause {
    span: (usize, usize),
    dn: String,
}

/// Reads the OPATH single-quoted literal whose opening quote sits at `open`,
/// undoing the `''` escape. Returns the decoded value and the index one past
/// the closing quote, or `None` if the literal is unterminated.
fn read_opath_literal(s: &str, open: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut out = String::new();
    let mut i = open + 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            // A doubled '' is an escaped quote inside the value, not a close.
            if bytes.get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            return Some((out, i + 1));
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// Locates every `MemberOfGroup -eq '…'` comparison in an OPATH filter.
///
/// Deliberately narrow: it matches the property, the `-eq` operator and the
/// quoted operand, so a quoted literal belonging to some *other* property is
/// not mistaken for a group DN. Reading any quoted string as a group DN is what
/// let `RecipientTypeDetails -eq 'UserMailbox'` be re-emitted as a
/// `MemberOfGroup` clause, which both widened the scope and dropped the
/// restriction it came from.
fn member_of_group_clauses(filter: &str) -> Vec<MemberClause> {
    let lower = filter.to_ascii_lowercase();
    let bytes = filter.as_bytes();
    let mut out = Vec::new();
    for start in member_of_group_keys(&lower) {
        let mut i = start + MEMBER_OF_GROUP_KEY.len();
        // The key must be a whole property name, not the tail of a longer one.
        // A substring match let `NotMemberOfGroup -eq '…'` read as a plain
        // `MemberOfGroup` clause — and `rewritable_scope_dns` would then see a
        // pure OR-chain, blank the clause out, find no residue, and rewrite
        // the filter WITHOUT the exclusion. That widens the scope's reach, in
        // the one product area whose purpose is narrowing it.
        if !starts_property(&lower, start) {
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if !lower[i..].starts_with("-eq") {
            continue;
        }
        i += "-eq".len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'\'') {
            continue;
        }
        let Some((dn, end)) = read_opath_literal(filter, i) else {
            continue;
        };
        // A blank operand names no group. Accepting it produced a DN set of
        // {""}, which is non-empty — so every "did this resolve to any group?"
        // check downstream passed while the filter confined nothing.
        if dn.trim().is_empty() {
            continue;
        }
        out.push(MemberClause {
            span: (start, end),
            dn,
        });
    }
    out
}

const MEMBER_OF_GROUP_KEY: &str = "memberofgroup";

/// Byte offsets of every `memberofgroup` token in `lower` (an ASCII-lowercased
/// filter) that sits **outside a quoted literal** — the one scan both
/// [`member_of_group_clauses`] and [`count_member_of_group`] read from.
///
/// They used to scan separately, and only the counter tracked quotes. A key
/// inside some other property's literal (`CustomAttribute1 -eq 'x MemberOfGroup
/// -eq ' -or MemberOfGroup -eq 'CN=G'`) was then parsed as a clause with a
/// bogus DN while the counter ignored it, so the clause and key counts agreed,
/// the parse read as complete, and the real group was missing from the set —
/// the retire guard reported it unreferenced. One scan cannot disagree with
/// itself.
///
/// Both OPATH literal forms are tracked: single quotes (with the `''` escape)
/// and double quotes, each inert inside the other.
fn member_of_group_keys(lower: &str) -> Vec<usize> {
    let bytes = lower.as_bytes();
    let mut keys = Vec::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => {
                // OPATH escapes an inner quote by doubling it, so `''` inside
                // a literal stays inside it.
                if in_single && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = !in_single;
                i += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            _ if !in_single && !in_double && lower[i..].starts_with(MEMBER_OF_GROUP_KEY) => {
                keys.push(i);
                i += MEMBER_OF_GROUP_KEY.len();
            }
            // Advance a whole CHARACTER, not a byte. `i` indexes a `str`, so a
            // byte-at-a-time walk lands mid-sequence on the first non-ASCII
            // character outside a quoted literal and `lower[i..]` panics on
            // the char boundary. Operator-authored filters reach this from
            // three call sites this crate did not generate the input for, and
            // a smart quote or a non-breaking space pasted from a document is
            // enough.
            _ => i += lower[i..].chars().next().map_or(1, char::len_utf8),
        }
    }
    keys
}

/// Whether the `memberofgroup` occurrence at `at` starts a property name rather
/// than ending a longer one (`NotMemberOfGroup`, `XMemberOfGroup`).
///
/// OPath property names are alphanumeric, so any alphanumeric immediately
/// before the key means this is the tail of a different property.
fn starts_property(lower: &str, at: usize) -> bool {
    lower[..at]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_alphanumeric() && c != '_')
}

/// The groups a management scope's recipient filter confines access to.
///
/// `complete` is the load-bearing field: `false` means the filter holds a
/// `MemberOfGroup` token this parser could not read as a plain `-eq` operand,
/// so `dns` is a *partial* view. A caller asking "does this filter reference
/// group X" must treat an incomplete answer as "it might" — the empty set means
/// "no reference" only when the filter was fully understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeGroups {
    pub dns: HashSet<String>,
    pub complete: bool,
}

impl ScopeGroups {
    /// The DN set case-folded, for comparing what was asked against what
    /// Exchange echoed back.
    ///
    /// Exchange Online normalises the casing of the DNs it returns —
    /// `aap.rs` already lowercases an identity for exactly that reason — so a
    /// case-sensitive `HashSet` comparison of "what I wrote" against "what the
    /// server reports" can differ on a write that DID land. The post-write
    /// proof then tells the operator the scope was NOT repointed, after the
    /// filter has already been applied to every role assignment on it, which is
    /// the worst direction for that message to be wrong in.
    ///
    /// Each DN folds through [`fold_dn`], the one definition every "same group"
    /// comparison in the crate and the desktop commands shares.
    pub fn folded_dns(&self) -> HashSet<String> {
        self.dns.iter().map(|d| fold_dn(d)).collect()
    }
}

/// The case-folded group set a filter confines access to — `Some` only when
/// the filter is a pure `MemberOfGroup` OR-chain ([`rewritable_scope_dns`]),
/// `None` for anything else.
///
/// This is the ONE comparison behind every "does this scope already confine
/// exactly these groups?" check: the grant's existing-scope guard, the AAP
/// migration's agreement test, [`filter_names_only_group`] and the
/// management-scope mutator's pre- and post-write proofs. It used to be a DN
/// *set* comparison (`ScopeGroups::same_groups_as`), which read `MemberOfGroup
/// -eq 'G' -or RecipientTypeDetails -eq 'UserMailbox'` and `-not
/// (MemberOfGroup -eq 'G')` both as "confines exactly {G}": the clauses parsed
/// and the token count agreed, so the parse was complete, and the residue was
/// never looked at. The grant then kept that scope, assigned the app's roles
/// to it and stripped the org-wide Entra grants — against a scope reaching
/// every user mailbox (or every mailbox *except* G) while the report said
/// "scoped to G". An unreadable or compound filter is never agreement; the
/// caller refuses, and the scope keeps working exactly as it is.
pub fn exact_scope_dns(filter: &str) -> Option<HashSet<String>> {
    rewritable_scope_dns(filter)
        .ok()
        .map(|dns| dns.iter().map(|d| fold_dn(d)).collect())
}

/// Case-folds one group DN for comparison (Exchange echoes DNs in its own
/// casing). Unicode lowercase rather than ASCII, so a `CN=Zürich,…` DN folds
/// too; folding more can only turn a false refusal into agreement, never widen
/// anything, because AD distinguished names are unique case-insensitively.
pub fn fold_dn(dn: &str) -> String {
    dn.to_lowercase()
}

/// True when two group DNs name the same group, ignoring the casing Exchange
/// echoes them back in. See [`fold_dn`].
pub fn same_dn(a: &str, b: &str) -> bool {
    fold_dn(a) == fold_dn(b)
}

/// Parses a management scope's recipient filter into the group DNs it names.
/// Handles OPATH's doubled-quote escaping (`''` → `'`), so a group whose DN
/// contains an apostrophe round-trips through
/// [`member_of_group_filter`](crate::member_of_group_filter) rather than
/// vanishing.
pub fn scope_groups_in_filter(filter: &str) -> ScopeGroups {
    let clauses = member_of_group_clauses(filter);
    ScopeGroups {
        complete: clauses.len() == count_member_of_group(filter),
        dns: clauses.into_iter().map(|c| c.dn).collect(),
    }
}

/// Counts `MemberOfGroup` tokens in an OPATH recipient filter (the number of
/// groups a management scope confines access to, when every token is a plain
/// `-eq` clause).
///
/// Occurrences **inside a quoted literal do not count** — the same scan
/// (`member_of_group_keys`) `member_of_group_clauses` reads from. This is
/// what makes [`scope_groups_in_filter`]'s `complete` flag meaningful: it
/// compares the clauses parsed against the tokens present, so a group whose
/// DN happens to contain the text `memberofgroup` (`CN=memberofgroup-admins,…`
/// — an ordinary name) used to inflate this count, mark a perfectly readable
/// filter incomplete, and make `rewritable_scope_dns` refuse to rewrite a
/// filter this crate had itself generated. A lookalike property
/// (`NotMemberOfGroup`) still counts here and never parses as a clause, which
/// is what turns it into a refusal.
pub fn count_member_of_group(filter: &str) -> usize {
    member_of_group_keys(&filter.to_ascii_lowercase()).len()
}

/// Why a stored recipient filter cannot be rewritten from a list of group DNs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrewritableFilter {
    /// Not built from group membership at all, so its mailboxes can't be
    /// copied into a group.
    NoGroupClauses,
    /// A `MemberOfGroup` token that isn't a plain `-eq '…'` comparison.
    UnparsedClause,
    /// Something beyond `MemberOfGroup` clauses OR-ed together — an `-and`
    /// restriction, a `-not` exclusion, or a condition on another property.
    UnsupportedClause { leftover: String },
}

impl std::fmt::Display for UnrewritableFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoGroupClauses => f.write_str("it isn't built from group membership"),
            Self::UnparsedClause => f.write_str(
                "it uses a MemberOfGroup comparison this toolkit can't read (only `-eq 'DN'` is understood)",
            ),
            Self::UnsupportedClause { leftover } => write!(
                f,
                "it combines group membership with conditions this toolkit can't preserve ({leftover})",
            ),
        }
    }
}

/// The group DNs a scope filter confines access to — or a refusal when the
/// filter is anything other than `MemberOfGroup` comparisons OR-ed together.
///
/// **Fail closed.** Rewriting a scope means writing a *new* filter from this DN
/// list, and Exchange applies a management scope's filter to **every** role
/// assignment on it. Any clause not modelled here — an `-and` recipient-type
/// restriction, a `-not` exclusion, a hand-written condition — would be dropped
/// by that rewrite, and the app's mailbox reach would widen silently in the one
/// product area whose entire purpose is narrowing it. Refusing is the correct
/// outcome, not a fallback: the scope keeps working exactly as it is.
pub fn rewritable_scope_dns(filter: &str) -> Result<Vec<String>, UnrewritableFilter> {
    let clauses = member_of_group_clauses(filter);
    if clauses.is_empty() {
        return Err(UnrewritableFilter::NoGroupClauses);
    }
    if clauses.len() != count_member_of_group(filter) {
        return Err(UnrewritableFilter::UnparsedClause);
    }
    // Blank out the clauses we understand; whatever survives is a clause we
    // would silently drop on rewrite.
    let mut residue = String::with_capacity(filter.len());
    let mut cursor = 0usize;
    for c in &clauses {
        residue.push_str(&filter[cursor..c.span.0]);
        cursor = c.span.1;
    }
    residue.push_str(&filter[cursor..]);
    let leftover: String = residue
        .to_ascii_lowercase()
        .replace("-or", " ")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '(' && *c != ')')
        .collect();
    if !leftover.is_empty() {
        return Err(UnrewritableFilter::UnsupportedClause { leftover });
    }
    let mut dns: Vec<String> = clauses.into_iter().map(|c| c.dn).collect();
    dns.sort();
    dns.dedup();
    Ok(dns)
}

/// A consolidation the caller may apply: the group DNs the scope filter should
/// name afterwards, and whether that differs from what it names today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidationPlan {
    pub scope_dns: Vec<String>,
    pub repoint: bool,
}

/// Why a consolidation was refused. Every variant leaves the scope exactly as
/// it is, so nothing the app can reach changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The stored filter is a shape a rewrite would not preserve.
    Filter(UnrewritableFilter),
    /// Source groups whose membership could not be read. An **empty** group
    /// counts as unreadable: `Get-DistributionGroupMember` is also silent for a
    /// Microsoft 365 group (its members need `Get-UnifiedGroupLinks`), and
    /// consolidating that onto an empty managed group would cut the app off
    /// from every mailbox at once.
    UnreadableSourceGroups(Vec<String>),
    /// The toolkit-managed group's DN could not be resolved.
    ManagedGroupUnresolved,
    /// Source members not verified present in the managed group after the copy
    /// — an add that failed, or one that reported success but didn't land
    /// (EXO silently ignores some recipient types).
    UnverifiedMembers(usize),
    /// Mailboxes the toolkit-managed group ALREADY holds that no source group
    /// does, named. The consolidation is "the managed group now equals the
    /// source"; a group that is a strict superset of the source is not that, and
    /// repointing at it **widens** reach. The path is ordinary: an AAP run copies
    /// G1 and refuses, the policy is changed to G2, and the re-run copies G2,
    /// verifies every G2 member present and repoints — the app then reaches
    /// G1 ∪ G2. Reusing an existing group as-is was the bug.
    ExtraManagedMembers(Vec<String>),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Filter(why) => {
                write!(f, "the management scope's filter can't be rewritten: {why}")
            }
            Self::UnreadableSourceGroups(groups) => write!(
                f,
                "the membership of {} couldn't be read (an empty result is treated as unreadable, \
                 not as \"no mailboxes\")",
                groups.join(", "),
            ),
            Self::ManagedGroupUnresolved => {
                f.write_str("the toolkit-managed group's distinguished name couldn't be resolved")
            }
            Self::UnverifiedMembers(n) => write!(
                f,
                "{n} mailbox(es) couldn't be verified present in the toolkit-managed group",
            ),
            Self::ExtraManagedMembers(extra) => write!(
                f,
                "the toolkit-managed group already holds {} mailbox(es) the source group(s) don't \
                 ({}), so pointing the scope at it would widen what the app can reach — remove \
                 them from the managed group (or add them to the source) and run it again",
                extra.len(),
                capped_list(extra),
            ),
        }
    }
}

/// How many names a refusal lists before "and N more" — the same cap restore
/// applies to a backup manifest's problems. A managed group left over from an
/// earlier attempt can hold thousands of mailboxes; listing every one buried
/// the reason under the names.
pub const MAX_LISTED_MEMBERS: usize = 10;

/// `a, b, c` — or the first [`MAX_LISTED_MEMBERS`] then `and N more`.
fn capped_list(items: &[String]) -> String {
    let shown = items
        .iter()
        .take(MAX_LISTED_MEMBERS)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    match items.len().checked_sub(MAX_LISTED_MEMBERS) {
        Some(more) if more > 0 => format!("{shown}, and {more} more"),
        _ => shown,
    }
}

/// Whether `filter` confines access to the group `dn` and nothing else — a pure
/// `MemberOfGroup` OR-chain ([`exact_scope_dns`]) every clause of which names
/// that group (case-folded).
///
/// A consolidation whose scope ALREADY points at the managed group alone cannot
/// widen anything by "repointing" at it: the app's reach is already exactly
/// that group's membership, extras included (an operator adding mailboxes to the
/// managed group after the move is the intended way to edit reach). The
/// extra-members refusal therefore does not apply, and applying it refused
/// every re-run of such an app. A filter that names the managed group *and*
/// something else (`-or RecipientTypeDetails …`, a `-not` around it) is not
/// "the managed group alone" — its reach is not the group's membership — so it
/// gets the full check.
pub fn filter_names_only_group(filter: &str, dn: &str) -> bool {
    let wanted = fold_dn(dn);
    exact_scope_dns(filter).is_some_and(|dns| dns.iter().all(|d| *d == wanted))
}

/// Decides — fail closed — whether a management scope may be repointed at the
/// toolkit-managed group, and what its filter should then name.
///
/// The scope only moves once **all five** hold: the current filter is a shape a
/// rewrite preserves exactly, every source group's membership was readable, the
/// managed group's DN resolved, every source member is *verified present* in
/// it, and it holds *nothing else* (`extra_members` is empty — see
/// [`Refusal::ExtraManagedMembers`]). Otherwise the scope keeps its current
/// filter.
///
/// The asymmetry is deliberate in both directions. Repointing at a
/// partially-populated group silently drops mailboxes out of the app's reach,
/// and a mailbox an integration can no longer read fails as "not found" rather
/// than "denied" — the hardest kind of outage to trace back to a permission
/// change. Rewriting a filter whose other clauses we cannot reproduce, or
/// repointing at a managed group that already holds mailboxes the source does
/// not, widens reach instead. All are refusals, not fallbacks.
///
/// `current_filter` is re-parsed here rather than taken as a DN list, so the
/// plan can never disagree with the filter that is about to be overwritten.
pub fn plan_consolidation(
    current_filter: &str,
    managed_dn: Option<&str>,
    unreadable_source_groups: &[String],
    unverified_members: usize,
    extra_members: &[String],
) -> Result<ConsolidationPlan, Refusal> {
    let source_dns = rewritable_scope_dns(current_filter).map_err(Refusal::Filter)?;
    if !unreadable_source_groups.is_empty() {
        return Err(Refusal::UnreadableSourceGroups(
            unreadable_source_groups.to_vec(),
        ));
    }
    let Some(managed_dn) = managed_dn else {
        return Err(Refusal::ManagedGroupUnresolved);
    };
    if unverified_members > 0 {
        return Err(Refusal::UnverifiedMembers(unverified_members));
    }
    if !extra_members.is_empty() {
        return Err(Refusal::ExtraManagedMembers(extra_members.to_vec()));
    }
    Ok(ConsolidationPlan {
        // Case-folded: the source DNs are parsed from the filter Exchange
        // echoed, the managed DN comes from a group object, and the two can
        // differ only in casing. `all` (not `len() == 1`) also covers a filter
        // naming the managed group twice in different casings. `source_dns` is
        // non-empty: `rewritable_scope_dns` refuses a filter with no clause.
        repoint: !source_dns.iter().all(|d| same_dn(d, managed_dn)),
        scope_dns: vec![managed_dn.to_string()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::EWS_FULL_ACCESS_AS_APP;
    use azapptoolkit_core::models::{RequiredResourceAccess, ResourceAccess};
    use std::collections::HashMap;

    fn target(value: &str) -> ExchangeTarget {
        ExchangeTarget {
            graph_value: value.to_string(),
            exchange_role: "Application Mail.Read",
            app_role_id: "role-id".to_string(),
            resource_app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
            resource_sp_object_id: "graph-sp".to_string(),
            aap_confinable: true,
        }
    }

    /// The two mailbox resources as they resolve in a tenant, with one appRole
    /// each keyed `role-<value>`.
    fn mailbox_resources() -> Vec<ResourceRoles> {
        let index = |values: &[&str]| -> HashMap<String, String> {
            values
                .iter()
                .map(|v| (format!("role-{v}"), v.to_string()))
                .collect()
        };
        vec![
            ResourceRoles {
                app_id: MICROSOFT_GRAPH_APP_ID,
                sp_object_id: "graph-sp".to_string(),
                // `MailboxItem.ReadWrite.All` is RBAC-scopable but was never
                // governed by an Application Access Policy (AAP) — the
                // migration-parity case in the grants test.
                role_value_by_id: index(&[
                    "Mail.Read",
                    "Mail.Send",
                    "User.Read.All",
                    "MailboxItem.ReadWrite.All",
                ]),
            },
            ResourceRoles {
                app_id: OFFICE365_EXCHANGE_ONLINE_APP_ID,
                sp_object_id: "exo-sp".to_string(),
                // The legacy resource exposes the EWS scope AND its own
                // Outlook-REST `Mail.Read` appRole (a different GUID).
                role_value_by_id: [
                    (
                        format!("exo-role-{EWS_FULL_ACCESS_AS_APP}"),
                        EWS_FULL_ACCESS_AS_APP.to_string(),
                    ),
                    ("exo-role-Mail.Read".to_string(), "Mail.Read".to_string()),
                ]
                .into(),
            },
        ]
    }

    fn declared(resource_app_id: &str, role_ids: &[&str]) -> RequiredResourceAccess {
        RequiredResourceAccess {
            resource_app_id: resource_app_id.to_string(),
            resource_access: role_ids
                .iter()
                .map(|id| ResourceAccess {
                    id: id.to_string(),
                    r#type: "Role".to_string(),
                })
                .collect(),
        }
    }

    fn values(targets: &[ExchangeTarget]) -> Vec<&str> {
        targets.iter().map(|t| t.graph_value.as_str()).collect()
    }

    fn grant(resource_sp_id: &str, app_role_id: &str) -> AppRoleAssignment {
        AppRoleAssignment {
            id: format!("assign-{app_role_id}"),
            resource_id: resource_sp_id.to_string(),
            app_role_id: app_role_id.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn empty_target_set_is_refused() {
        // Regression: the app-registration entry point used to push a warning
        // and carry on, which pinned the app's one management scope to that
        // group set forever — a later correct request keeps the existing scope
        // and only warns.
        assert_eq!(
            require_scopable_targets(&[]),
            Err(NoScopablePermission),
            "an empty target set must fail closed"
        );
        assert!(require_scopable_targets(&[target("Mail.Read")]).is_ok());
    }

    #[test]
    fn declared_targets_span_graph_and_the_legacy_ews_scope() {
        // The EWS `full_access_as_app` scope is the one non-Graph permission an
        // Application Access Policy could confine. Deriving targets from
        // Microsoft Graph alone made it invisible: no `Application
        // EWS.AccessAsApp` was ever assigned and its org-wide grant was never
        // stripped. A non-mail value beside them resolves no target.
        let app = Application {
            required_resource_access: vec![
                declared(
                    MICROSOFT_GRAPH_APP_ID,
                    &["role-Mail.Read", "role-User.Read.All"],
                ),
                declared(
                    OFFICE365_EXCHANGE_ONLINE_APP_ID,
                    &[&format!("exo-role-{EWS_FULL_ACCESS_AS_APP}")],
                ),
            ],
            ..Default::default()
        };
        let targets = targets_from_declared(&app, &mailbox_resources());
        let mut got = values(&targets);
        got.sort_unstable();
        // ASCII sort: uppercase `M` sorts before lowercase `f`.
        assert_eq!(got, vec!["Mail.Read", EWS_FULL_ACCESS_AS_APP]);
        // Each target carries the resource SP its grant lives on, so the strip
        // can't hit the wrong resource.
        let by_value = |v: &str| {
            targets
                .iter()
                .find(|t| t.graph_value == v)
                .expect("target present")
        };
        assert_eq!(by_value("Mail.Read").resource_sp_object_id, "graph-sp");
        let ews = by_value(EWS_FULL_ACCESS_AS_APP);
        assert_eq!(ews.resource_sp_object_id, "exo-sp");
        assert_eq!(ews.exchange_role, "Application EWS.AccessAsApp");
    }

    #[test]
    fn declared_targets_skip_the_legacy_resources_own_mail_roles() {
        // Office 365 Exchange Online's own `Mail.Read` appRole (retired Outlook
        // REST) has no RBAC counterpart, so it is not a scopable target — only
        // the EWS scope is, on that resource.
        let app = Application {
            required_resource_access: vec![declared(
                OFFICE365_EXCHANGE_ONLINE_APP_ID,
                &["exo-role-Mail.Read"],
            )],
            ..Default::default()
        };
        assert!(
            targets_from_declared(&app, &mailbox_resources()).is_empty(),
            "the legacy resource's Mail.Read is not RBAC-confinable"
        );
    }

    #[test]
    fn a_non_mail_permission_resolves_no_target() {
        // The precondition that trips the fail-closed guard.
        let app = Application {
            required_resource_access: vec![declared(
                MICROSOFT_GRAPH_APP_ID,
                &["role-User.Read.All"],
            )],
            ..Default::default()
        };
        assert!(targets_from_declared(&app, &mailbox_resources()).is_empty());
    }

    #[test]
    fn granted_targets_span_both_resources_and_keep_resources_apart() {
        // Migration derives its targets from held grants. Both resources expose
        // an appRole named `Mail.Read`; each target must point at the resource
        // its own grant was made on.
        let assignments = vec![
            grant("graph-sp", "role-Mail.Send"),
            grant("exo-sp", &format!("exo-role-{EWS_FULL_ACCESS_AS_APP}")),
            grant("exo-sp", "exo-role-Mail.Read"), // not RBAC-scopable
            grant("other-sp", "role-Mail.Read"),   // unrelated resource
            // RBAC-scopable, but no Application Access Policy ever governed it:
            // it is org-wide today and must stay org-wide through a migration,
            // which would otherwise scope it and strip its grant — a silent
            // narrowing of live access.
            grant("graph-sp", "role-MailboxItem.ReadWrite.All"),
        ];
        let targets = targets_from_grants(&assignments, &mailbox_resources());
        assert_eq!(values(&targets), ["Mail.Send", EWS_FULL_ACCESS_AS_APP]);
        assert_eq!(targets[0].resource_sp_object_id, "graph-sp");
        assert_eq!(targets[1].resource_sp_object_id, "exo-sp");

        // The same permission IS a target on the Grant-access / Scope-fix path,
        // which derives from what the operator asked to scope, not from a policy.
        let app = Application {
            required_resource_access: vec![declared(
                MICROSOFT_GRAPH_APP_ID,
                &["role-MailboxItem.ReadWrite.All"],
            )],
            ..Default::default()
        };
        let declared_targets = targets_from_declared(&app, &mailbox_resources());
        assert_eq!(values(&declared_targets), ["MailboxItem.ReadWrite.All"]);
        assert_eq!(
            declared_targets[0].exchange_role,
            "Application MailboxItem.ReadWrite"
        );
    }

    /// A target on a named Exchange role, so a batch can mix roles.
    fn target_on(value: &str, role: &'static str) -> ExchangeTarget {
        ExchangeTarget {
            graph_value: value.to_string(),
            exchange_role: role,
            app_role_id: "role-id".to_string(),
            resource_app_id: MICROSOFT_GRAPH_APP_ID.to_string(),
            resource_sp_object_id: "graph-sp".to_string(),
            aap_confinable: true,
        }
    }

    fn assignment(role: &str, scope: Option<&str>) -> ExoRoleAssignment {
        ExoRoleAssignment {
            name: None,
            role: Some(role.to_string()),
            role_assignee_name: None,
            custom_resource_scope: scope.map(str::to_string),
            identity: None,
            recipient_write_scope: None,
            custom_recipient_write_scope: None,
            recipient_administrative_unit_scope: None,
        }
    }

    #[test]
    fn a_group_dn_containing_the_property_name_round_trips() {
        // `CN=memberofgroup-admins` is an ordinary group name. Counting the bare
        // substring saw TWO `MemberOfGroup` tokens in a one-clause filter, so
        // `scope_groups_in_filter` marked a filter this crate had itself
        // generated "incomplete" — and `rewritable_scope_dns` then refused to
        // rewrite it, permanently, for that tenant's group.
        let dn = "CN=memberofgroup-admins,OU=Groups,DC=x";
        let filter = crate::client::member_of_group_filter(&[dn.to_string()]);
        assert_eq!(count_member_of_group(&filter), 1);

        let groups = scope_groups_in_filter(&filter);
        assert!(
            groups.complete,
            "a filter we generated must parse completely"
        );
        assert_eq!(groups.dns, HashSet::from([dn.to_string()]));
        assert_eq!(rewritable_scope_dns(&filter).unwrap(), vec![dn.to_string()]);
    }

    #[test]
    fn a_quoted_literal_never_contributes_to_the_clause_count() {
        // Same rule as `member_of_group_clauses`, which is what makes the
        // `complete` flag a real comparison rather than two different scans.
        let two = crate::client::member_of_group_filter(&[
            "CN=memberofgroup-a,DC=x".to_string(),
            "CN=b,DC=x".to_string(),
        ]);
        assert_eq!(count_member_of_group(&two), 2);

        // An apostrophe in the DN is escaped as `''` and must not end the
        // literal early — otherwise the rest of the DN is scanned as filter
        // syntax.
        let quoted =
            crate::client::member_of_group_filter(&["CN=O'Brien memberofgroup,DC=x".to_string()]);
        assert_eq!(count_member_of_group(&quoted), 1);
        assert!(scope_groups_in_filter(&quoted).complete);

        // A genuinely unreadable token still marks the parse incomplete — the
        // fix must not have made `complete` unconditionally true.
        let unparsed = "MemberOfGroup -like 'CN=a,DC=x'";
        assert_eq!(count_member_of_group(unparsed), 1);
        assert!(!scope_groups_in_filter(unparsed).complete);

        // A key inside ANOTHER property's literal. The clause scan used to
        // ignore quotes while the counter honoured them: it parsed the token
        // inside `'x MemberOfGroup -eq '` as a clause with a bogus DN, the
        // counts agreed (1 == 1), the parse read as complete, and `CN=G` was
        // missing from the set — so the retire guard reported G unreferenced.
        let inside =
            "CustomAttribute1 -eq 'x MemberOfGroup -eq ' -or MemberOfGroup -eq 'CN=G,DC=x'";
        assert_eq!(count_member_of_group(inside), 1);
        let groups = scope_groups_in_filter(inside);
        assert!(groups.complete);
        assert_eq!(groups.dns, HashSet::from(["CN=G,DC=x".to_string()]));
        assert!(matches!(
            rewritable_scope_dns(inside),
            Err(UnrewritableFilter::UnsupportedClause { .. })
        ));

        // A double-quoted literal is a literal too.
        let double = "CustomAttribute1 -eq \"MemberOfGroup -eq 'CN=G,DC=x'\"";
        assert_eq!(count_member_of_group(double), 0);
        assert!(scope_groups_in_filter(double).dns.is_empty());
        assert_eq!(
            rewritable_scope_dns(double),
            Err(UnrewritableFilter::NoGroupClauses)
        );
        // ...and a quote of the other kind inside it does not open a literal.
        let nested = "MemberOfGroup -eq 'CN=say \"hi\",DC=x' -or MemberOfGroup -eq 'CN=G,DC=x'";
        assert_eq!(count_member_of_group(nested), 2);
        assert_eq!(
            rewritable_scope_dns(nested),
            Ok(vec![
                "CN=G,DC=x".to_string(),
                "CN=say \"hi\",DC=x".to_string()
            ])
        );
    }

    /// A lookalike property and a blank operand must both REFUSE, not rewrite.
    ///
    /// `find` matches a substring, so `NotMemberOfGroup -eq '…'` used to read as
    /// a plain `MemberOfGroup` clause; `rewritable_scope_dns` then saw a pure
    /// OR-chain, blanked it out, found no residue, and would have rewritten the
    /// filter WITHOUT the exclusion — widening the scope. And `-eq ''` produced
    /// a DN set of `{""}`, non-empty, so every downstream "did that resolve to a
    /// group?" check passed on a filter confining nothing.
    ///
    /// Note the fix is deliberately in `member_of_group_clauses` ALONE.
    /// `count_member_of_group` still counts the lookalike, so the
    /// `clauses.len() != count` check turns both cases into `UnparsedClause` and
    /// the filter is refused. Anchoring the counter too would make the counts
    /// agree again and the rewrite would proceed, dropping the exclusion — the
    /// exact bug. Refusing is the correct outcome here, not a fallback.
    #[test]
    fn a_lookalike_property_or_a_blank_dn_refuses_the_rewrite() {
        // Tail of a longer property name: not a MemberOfGroup clause.
        let excl = "NotMemberOfGroup -eq 'CN=Blocked,DC=x'";
        assert!(member_of_group_clauses(excl).is_empty());
        assert_eq!(
            rewritable_scope_dns(excl),
            Err(UnrewritableFilter::NoGroupClauses)
        );

        // Mixed with a real clause: counts disagree, so the whole filter is
        // refused rather than rewritten without the exclusion.
        let mixed = "MemberOfGroup -eq 'CN=a,DC=x' -or NotMemberOfGroup -eq 'CN=b,DC=x'";
        assert_eq!(member_of_group_clauses(mixed).len(), 1);
        assert_eq!(
            rewritable_scope_dns(mixed),
            Err(UnrewritableFilter::UnparsedClause)
        );
        // ...and it must not read as a complete view of the groups either.
        assert!(!scope_groups_in_filter(mixed).complete);

        // A blank operand names no group. With it skipped there are no clauses
        // at all, so this refuses as NoGroupClauses rather than UnparsedClause —
        // a different arm, the same fail-closed outcome.
        let blank = "MemberOfGroup -eq ''";
        assert!(member_of_group_clauses(blank).is_empty());
        assert_eq!(
            rewritable_scope_dns(blank),
            Err(UnrewritableFilter::NoGroupClauses)
        );
        assert!(scope_groups_in_filter(blank).dns.is_empty());
        // Beside a real clause it is the counts-disagree arm instead.
        let blank_mixed = "MemberOfGroup -eq 'CN=a,DC=x' -or MemberOfGroup -eq ''";
        assert_eq!(
            rewritable_scope_dns(blank_mixed),
            Err(UnrewritableFilter::UnparsedClause)
        );

        // Whitespace-only is the same case.
        assert!(member_of_group_clauses("MemberOfGroup -eq '   '").is_empty());

        // The ordinary filters this crate writes are untouched.
        let ok = crate::client::member_of_group_filter(&[
            "CN=a,DC=x".to_string(),
            "CN=b,DC=x".to_string(),
        ]);
        assert_eq!(member_of_group_clauses(&ok).len(), 2);
        assert_eq!(rewritable_scope_dns(&ok).unwrap().len(), 2);
    }

    /// A non-ASCII character OUTSIDE a quoted literal must not panic.
    ///
    /// The scan walked `i` one BYTE at a time and then sliced `lower[i..]`, so
    /// the first multi-byte character landed it mid-sequence and the slice
    /// panicked on the char boundary. Everything here is a filter an operator
    /// could plausibly have written or pasted, and all three call sites
    /// (`commands/exchange/` twice, `client/rbac.rs`) feed this function
    /// filters this crate did not generate.
    #[test]
    fn a_non_ascii_filter_is_counted_rather_than_panicking() {
        // A smart quote pasted from a document: not the ASCII `'` that opens a
        // literal, so it stays outside quotes — the exact shape that panicked.
        assert_eq!(
            count_member_of_group("Office -eq \u{2019}Zurich\u{2019}"),
            0
        );

        // Non-ASCII outside quotes, with a real clause after it: the clause
        // still has to be found, not merely survived.
        let mixed = "Office -eq \u{2019}Z\u{fc}rich\u{2019} -and MemberOfGroup -eq 'CN=a,DC=x'";
        assert_eq!(count_member_of_group(mixed), 1);

        // Non-ASCII INSIDE a literal was always safe (the in-literal
        // short-circuit skipped the slice); pin it so the fix keeps it that way.
        let inside = crate::client::member_of_group_filter(&["CN=Z\u{fc}rich,DC=x".to_string()]);
        assert_eq!(count_member_of_group(&inside), 1);
        assert!(scope_groups_in_filter(&inside).complete);

        // A non-breaking space, and an unterminated literal that leaves the
        // scanner "inside quotes" at EOF — neither may panic.
        assert_eq!(count_member_of_group("A\u{a0}-eq 'x'"), 0);
        assert_eq!(count_member_of_group("MemberOfGroup -eq 'CN=\u{e9}"), 1);
    }

    #[test]
    fn a_shared_permission_name_resolves_to_the_scopable_resource_whatever_the_order() {
        // Both mailbox resources expose an appRole called `Mail.Read`. Only the
        // Graph one can be confined by RBAC for Applications, so resolving to
        // the legacy Office 365 resource turns a scopable request into an
        // unscopable one — and the old first-match-wins rule made that depend on
        // the order `mailbox_resource_roles` happened to return.
        let forward = mailbox_resources();
        let mut reversed = mailbox_resources();
        reversed.reverse();

        for (label, resources) in [("graph first", &forward), ("legacy first", &reversed)] {
            let (app_id, sp, role_id) =
                resolve_value(resources, "Mail.Read").expect("Mail.Read resolves");
            assert_eq!(app_id, MICROSOFT_GRAPH_APP_ID, "{label}");
            assert_eq!(sp, "graph-sp", "{label}");
            assert_eq!(role_id, "role-Mail.Read", "{label}");
        }
    }

    #[test]
    fn a_value_only_the_legacy_resource_exposes_still_resolves() {
        // `full_access_as_app` lives on Office 365 Exchange Online alone, and is
        // scopable there — the preference must not become "always Graph".
        let resources = mailbox_resources();
        let (app_id, sp, _) =
            resolve_value(&resources, EWS_FULL_ACCESS_AS_APP).expect("the EWS scope resolves");
        assert_eq!(app_id, OFFICE365_EXCHANGE_ONLINE_APP_ID);
        assert_eq!(sp, "exo-sp");
    }

    #[test]
    fn a_non_mail_value_still_resolves_through_the_fallback() {
        // Nothing scopable exposes `User.Read.All`, so the scopability filter
        // finds no candidate; callers that only need the appRole id must still
        // get an answer.
        let resources = mailbox_resources();
        let (app_id, _, role_id) =
            resolve_value(&resources, "User.Read.All").expect("resolves via fallback");
        assert_eq!(app_id, MICROSOFT_GRAPH_APP_ID);
        assert_eq!(role_id, "role-User.Read.All");
        // And an unknown value resolves nowhere.
        assert!(resolve_value(&resources, "Nope.Nope").is_none());
    }

    #[test]
    fn a_role_confined_to_this_scope_is_already_in_place() {
        let existing = [assignment("Application Mail.Read", Some("app_scope_a"))];
        let steps = plan_role_assignments(
            &existing,
            "app_scope_a",
            &[target_on("Mail.Read", "Application Mail.Read")],
        );
        assert_eq!(steps, vec![RoleStep::AlreadyScoped]);
    }

    #[test]
    fn a_role_on_another_scope_or_no_scope_still_needs_assigning() {
        // The confinement is the point. An org-wide assignment (no custom
        // scope) or one on a different app's scope must not be mistaken for
        // this app's scoped role, or the confined assignment is never created
        // and the org-wide grant is then stripped against nothing.
        let existing = [
            assignment("Application Mail.Read", None),
            assignment("Application Mail.Send", Some("some_other_scope")),
        ];
        let steps = plan_role_assignments(
            &existing,
            "app_scope_a",
            &[
                target_on("Mail.Read", "Application Mail.Read"),
                target_on("Mail.Send", "Application Mail.Send"),
            ],
        );
        assert_eq!(steps, vec![RoleStep::Assign, RoleStep::Assign]);
    }

    #[test]
    fn the_scope_name_matches_case_insensitively() {
        // The AAP migration's scope is named from the AppId in Exchange's stored
        // case; a case-sensitive compare missed it and issued a duplicate
        // `New-ManagementRoleAssignment` that failed on every re-run.
        let existing = [assignment(
            "Application Mail.Read",
            Some("app_scope_71487ACD-EC93-476D-BD0E-6C8B31831053"),
        )];
        let steps = plan_role_assignments(
            &existing,
            "app_scope_71487acd-ec93-476d-bd0e-6c8b31831053",
            &[target_on("Mail.Read", "Application Mail.Read")],
        );
        assert_eq!(steps, vec![RoleStep::AlreadyScoped]);
    }

    /// The role name is compared the same way: Exchange echoes the role in
    /// whatever case it stored, and a case-sensitive compare read a scoped
    /// `application mail.read` as absent, re-assigned it, failed on the
    /// duplicate and reported the app "partial" on every re-run — the loop
    /// the scope-name fix above closed, one field over.
    #[test]
    fn the_role_name_matches_case_insensitively() {
        let existing = [assignment(
            "application mail.read",
            Some("app_scope_71487acd-ec93-476d-bd0e-6c8b31831053"),
        )];
        let steps = plan_role_assignments(
            &existing,
            "app_scope_71487acd-ec93-476d-bd0e-6c8b31831053",
            &[
                target_on("Mail.Read", "Application Mail.Read"),
                target_on("Mail.Send", "Application Mail.Send"),
            ],
        );
        assert_eq!(steps, vec![RoleStep::AlreadyScoped, RoleStep::Assign]);
    }

    #[test]
    fn an_org_wide_assignment_of_a_scoped_role_is_reported() {
        let mut orgwide = assignment("Application Mail.Read", None);
        orgwide.identity = Some("Mail.Read-orgwide".into());
        let targets = [target_on("Mail.Read", "Application Mail.Read")];
        assert_eq!(
            orgwide_role_assignments(&[orgwide], &targets),
            vec![(
                "Application Mail.Read".to_string(),
                "Mail.Read-orgwide".to_string()
            )],
            "an unscoped assignment of the same role still reaches every mailbox"
        );

        // Confined assignments are not org-wide: a management scope, an AU
        // (either wire shape), or a custom recipient write scope.
        let scoped = assignment("Application Mail.Read", Some("app_scope_a"));
        let mut au = assignment("Application Mail.Read", None);
        au.recipient_administrative_unit_scope = Some("au-1".into());
        let mut au_typed = assignment("Application Mail.Read", None);
        au_typed.recipient_write_scope = Some("AdministrativeUnit".into());
        let mut custom = assignment("Application Mail.Read", None);
        custom.custom_recipient_write_scope = Some("Sales".into());
        assert!(orgwide_role_assignments(&[scoped, au, au_typed, custom], &targets).is_empty());

        // An org-wide assignment of a role nobody is scoping is not this run's
        // business.
        let other = assignment("Application Calendars.Read", None);
        assert!(orgwide_role_assignments(&[other], &targets).is_empty());

        // An org-wide COMPOSITE role bundling a target's permission defeats the
        // scope just the same; one that bundles none of them does not.
        let mut full = assignment("Application Mail Full Access", None);
        full.identity = Some("full-orgwide".into());
        let send = [target_on("Mail.Send", "Application Mail.Send")];
        assert_eq!(
            orgwide_role_assignments(std::slice::from_ref(&full), &send),
            vec![(
                "Application Mail Full Access".to_string(),
                "full-orgwide".to_string()
            )]
        );
        assert!(orgwide_role_assignments(&[full], &targets).is_empty());
    }

    #[test]
    fn two_values_mapping_to_one_role_assign_once_and_share_the_outcome() {
        // `Mail.ReadBasic` and `Mail.ReadBasic.All` both map to
        // `Application Mail.ReadBasic`. The second used to issue its own
        // `New-RoleAssignment`, get a duplicate error, and be recorded as "the
        // scoped role did not land" — which excluded it from
        // `targets_safe_to_strip`, so its org-wide grant survived beside the
        // scope and the scoping silently did not take effect.
        let steps = plan_role_assignments(
            &[],
            "app_scope_a",
            &[
                target_on("Mail.ReadBasic", "Application Mail.ReadBasic"),
                target_on("Mail.ReadBasic.All", "Application Mail.ReadBasic"),
                target_on("Mail.Send", "Application Mail.Send"),
            ],
        );
        assert_eq!(
            steps,
            vec![
                RoleStep::Assign,
                RoleStep::SameRoleAs { mirrors: 0 },
                RoleStep::Assign,
            ]
        );
        // The fixture's premise, pinned to the real role map: both values do
        // map to one Exchange role.
        let basic = exchange_role_for_resource_permission(MICROSOFT_GRAPH_APP_ID, "Mail.ReadBasic");
        assert!(basic.is_some());
        assert_eq!(
            basic,
            exchange_role_for_resource_permission(MICROSOFT_GRAPH_APP_ID, "Mail.ReadBasic.All")
        );
    }

    #[test]
    fn an_empty_snapshot_plans_every_target_as_an_assignment() {
        // Documents what a failed pre-read would have looked like, which is why
        // the snapshot is an argument: indistinguishable from a genuinely
        // unscoped app. The caller must propagate the read error rather than
        // pass an empty slice.
        let steps = plan_role_assignments(
            &[],
            "app_scope_a",
            &[target_on("Mail.Read", "Application Mail.Read")],
        );
        assert_eq!(steps, vec![RoleStep::Assign]);
    }

    #[test]
    fn only_targets_whose_scoped_role_landed_may_be_stripped() {
        let stripped = targets_safe_to_strip(vec![
            (target("Mail.Read"), true),
            (target("Mail.Send"), false),
        ]);
        assert_eq!(
            values(&stripped),
            vec!["Mail.Read"],
            "a failed scoped assignment must keep its org-wide grant"
        );
        assert!(
            targets_safe_to_strip(vec![
                (target("Mail.Read"), false),
                (target("Mail.Send"), false)
            ])
            .is_empty(),
            "nothing landed ⇒ nothing is stripped"
        );
    }

    #[test]
    fn filter_some_keeps_only_requested() {
        let all = vec![target("Mail.Read"), target("Mail.Send")];
        let only = ["Mail.Send".to_string()];
        assert_eq!(
            values(&filter_targets_by_value(all.clone(), Some(&only))),
            vec!["Mail.Send"]
        );
        assert_eq!(values(&filter_targets_by_value(all, None)).len(), 2);
        // An explicit empty request scopes nothing, never everything.
        assert!(filter_targets_by_value(vec![target("Mail.Read")], Some(&[])).is_empty());
    }

    #[test]
    fn policies_are_never_removed_on_an_unverifiable_resource_view() {
        // The fail-closed rule: an empty target set means "governs nothing" ONLY
        // when both mailbox resources actually resolved.
        assert!(!policies_safe_to_remove(0, 0, false));
        assert!(policies_safe_to_remove(0, 0, true));
        assert!(policies_safe_to_remove(2, 2, true));
        assert!(!policies_safe_to_remove(2, 1, true));
        // Nothing stripped keeps the policy.
        assert!(!policies_safe_to_remove(1, 0, true));
        // An incomplete view never authorizes deletion, even when fully re-scoped.
        assert!(!policies_safe_to_remove(2, 2, false));
    }

    #[test]
    fn resource_completeness_requires_both_mailbox_resources() {
        assert!(mailbox_resources_complete(&mailbox_resources()));
        assert!(!mailbox_resources_complete(&mailbox_resources()[..1]));
        assert!(!mailbox_resources_complete(&[]));
    }

    #[test]
    fn only_member_of_group_operands_are_read_as_group_dns() {
        // A quoted literal belonging to another property is NOT a group DN.
        // Reading it as one re-emitted `RecipientTypeDetails -eq 'UserMailbox'`
        // as a MemberOfGroup clause on rewrite — widening the scope and
        // dropping the restriction it came from.
        let f = "RecipientTypeDetails -eq 'UserMailbox' -and MemberOfGroup -eq 'CN=b,DC=x'";
        let got = scope_groups_in_filter(f).dns;
        assert_eq!(got, HashSet::from(["CN=b,DC=x".to_string()]));
        assert_eq!(count_member_of_group(f), 1);
    }

    #[test]
    fn a_dn_containing_an_apostrophe_round_trips_through_the_filter() {
        // `escape_opath` writes `''`; the scanner used to SKIP any value
        // containing one. That hid a live reference from the irreversible
        // group-delete check and silently shrank a scope on move.
        let dns = vec!["CN=O'Brien Mailboxes,OU=Groups,DC=x".to_string()];
        let filter = crate::client::member_of_group_filter(&dns);
        assert!(filter.contains("O''Brien"), "escaping must be exercised");
        assert_eq!(
            scope_groups_in_filter(&filter).dns,
            HashSet::from([dns[0].clone()])
        );
        assert_eq!(rewritable_scope_dns(&filter).unwrap(), dns);
        assert!(scope_groups_in_filter(&filter).complete);
    }

    #[test]
    fn a_pure_or_chain_is_rewritable_whatever_its_formatting() {
        let dns = vec!["CN=a,DC=x".to_string(), "CN=b,DC=y".to_string()];
        assert_eq!(
            rewritable_scope_dns(&crate::client::member_of_group_filter(&dns)).unwrap(),
            dns
        );
        assert_eq!(
            rewritable_scope_dns(
                "( MemberOfGroup -eq 'CN=a,DC=x' )  -Or ( MemberOfGroup -eq 'CN=b,DC=y' )"
            )
            .unwrap(),
            dns
        );
    }

    #[test]
    fn a_filter_a_rewrite_would_not_preserve_is_refused() {
        // Each of these silently WIDENS if rebuilt as a pure OR-chain.
        for (filter, why) in [
            (
                "MemberOfGroup -eq 'CN=a,DC=x' -and RecipientTypeDetails -eq 'UserMailbox'",
                "an -and restriction",
            ),
            ("-not (MemberOfGroup -eq 'CN=a,DC=x')", "a -not exclusion"),
            (
                "MemberOfGroup -eq 'CN=a,DC=x' -or CustomAttribute1 -eq 'keep'",
                "a condition on another property",
            ),
            (
                "MemberOfGroup -like 'CN=a*'",
                "a MemberOfGroup comparison that isn't -eq",
            ),
        ] {
            assert!(
                rewritable_scope_dns(filter).is_err(),
                "{why} must refuse the rewrite, not be dropped from it: {filter}"
            );
        }
        assert_eq!(
            rewritable_scope_dns("RecipientTypeDetails -eq 'UserMailbox'"),
            Err(UnrewritableFilter::NoGroupClauses)
        );
    }

    #[test]
    fn an_unreadable_member_of_group_clause_marks_the_parse_incomplete() {
        // `complete: false` is what stops an empty/partial DN set from reading
        // as "this filter doesn't reference the group".
        let got = scope_groups_in_filter("MemberOfGroup -like 'CN=a*'");
        assert!(got.dns.is_empty());
        assert!(
            !got.complete,
            "a MemberOfGroup token we can't read must not report a clean absence"
        );
    }

    fn managed() -> &'static str {
        "CN=Managed,DC=x"
    }

    #[test]
    fn consolidation_repoints_only_on_a_fully_verified_copy() {
        let legacy = crate::client::member_of_group_filter(&["CN=Legacy,DC=x".to_string()]);
        assert_eq!(
            plan_consolidation(&legacy, Some(managed()), &[], 0, &[]).unwrap(),
            ConsolidationPlan {
                scope_dns: vec!["CN=Managed,DC=x".to_string()],
                repoint: true,
            },
        );
    }

    #[test]
    fn consolidation_is_refused_on_anything_unproved() {
        // Fail closed: one mailbox that didn't make it into the managed group
        // means repointing would cut it out of the app's reach.
        let legacy = crate::client::member_of_group_filter(&["CN=Legacy,DC=x".to_string()]);
        assert_eq!(
            plan_consolidation(&legacy, Some(managed()), &[], 1, &[]),
            Err(Refusal::UnverifiedMembers(1)),
            "an unverified member must leave the scope alone"
        );
        assert_eq!(
            plan_consolidation(&legacy, None, &[], 0, &[]),
            Err(Refusal::ManagedGroupUnresolved),
            "an unresolved managed-group DN must leave the scope alone"
        );
        assert_eq!(
            plan_consolidation(
                &legacy,
                Some(managed()),
                &["CN=Legacy,DC=x".to_string()],
                0,
                &[]
            ),
            Err(Refusal::UnreadableSourceGroups(vec![
                "CN=Legacy,DC=x".to_string()
            ])),
            "an unreadable (or empty) source group must leave the scope alone"
        );
        assert!(
            matches!(
                plan_consolidation(
                    "MemberOfGroup -eq 'CN=Legacy,DC=x' -and RecipientTypeDetails -eq 'UserMailbox'",
                    Some(managed()),
                    &[],
                    0,
                    &[],
                ),
                Err(Refusal::Filter(_))
            ),
            "a filter the rewrite would not preserve must leave the scope alone"
        );
    }

    #[test]
    fn a_managed_group_holding_mailboxes_outside_the_source_is_refused() {
        // AAP run 1 copied G1 and refused; the policy moved to G2; run 2 copied
        // G2 and verified every G2 member. Repointing now would reach G1 ∪ G2,
        // so a managed group that is a strict SUPERSET of the source is refused
        // and named, even with every source member verified.
        let g2 = crate::client::member_of_group_filter(&["CN=G2,DC=x".to_string()]);
        assert_eq!(
            plan_consolidation(
                &g2,
                Some(managed()),
                &[],
                0,
                &["g1@contoso.com".to_string()]
            ),
            Err(Refusal::ExtraManagedMembers(vec![
                "g1@contoso.com".to_string()
            ])),
        );
        let why = Refusal::ExtraManagedMembers(vec!["g1@contoso.com".to_string()]).to_string();
        assert!(
            why.contains("g1@contoso.com") && why.contains("widen"),
            "{why}"
        );
    }

    #[test]
    fn an_extra_members_refusal_lists_at_most_ten() {
        let many: Vec<String> = (0..13).map(|i| format!("m{i}@contoso.com")).collect();
        let why = Refusal::ExtraManagedMembers(many).to_string();
        assert!(why.contains("13 mailbox(es)"), "{why}");
        assert!(why.contains("m9@contoso.com, and 3 more"), "{why}");
        assert!(!why.contains("m10@contoso.com"), "{why}");
        let few = Refusal::ExtraManagedMembers(vec!["a@contoso.com".into()]).to_string();
        assert!(!few.contains("more"), "{few}");
    }

    #[test]
    fn a_filter_already_on_the_managed_group_alone_is_recognised() {
        let on = crate::client::member_of_group_filter(&["cn=managed,dc=X".to_string()]);
        assert!(filter_names_only_group(&on, managed()), "case-folded");
        let both = crate::client::member_of_group_filter(&[
            "CN=Managed,DC=x".to_string(),
            "CN=G1,DC=x".to_string(),
        ]);
        assert!(
            !filter_names_only_group(&both, managed()),
            "another group still in reach"
        );
        assert!(!filter_names_only_group(
            "MemberOfGroup -like 'CN=Managed*'",
            managed()
        ));
        assert!(!filter_names_only_group("", managed()));
        // Names the managed group — and other mailboxes too. Its reach is not
        // the group's membership, so the extra-members check must still run.
        for compound in [
            "MemberOfGroup -eq 'CN=Managed,DC=x' -or RecipientTypeDetails -eq 'UserMailbox'",
            "MemberOfGroup -eq 'CN=Managed,DC=x' -and RecipientTypeDetails -eq 'UserMailbox'",
            "-not (MemberOfGroup -eq 'CN=Managed,DC=x')",
        ] {
            assert!(!filter_names_only_group(compound, managed()), "{compound}");
        }
        // Exchange's own reformatting of the pure case still counts.
        assert!(filter_names_only_group(
            "((MemberOfGroup -eq 'cn=managed,dc=X'))",
            managed()
        ));
    }

    #[test]
    fn consolidation_folds_several_source_groups_into_one() {
        // Several RestrictAccess policies migrate as a union; consolidating that
        // union onto the managed group collapses the filter to a single clause.
        let legacy = crate::client::member_of_group_filter(&[
            "CN=A,DC=x".to_string(),
            "CN=B,DC=x".to_string(),
        ]);
        let plan = plan_consolidation(&legacy, Some(managed()), &[], 0, &[]).unwrap();
        assert_eq!(plan.scope_dns.len(), 1);
        assert_eq!(
            count_member_of_group(&crate::client::member_of_group_filter(&plan.scope_dns)),
            1
        );
    }

    #[test]
    fn consolidation_is_a_no_op_when_the_scope_is_already_managed() {
        let already = crate::client::member_of_group_filter(&["CN=Managed,DC=x".to_string()]);
        let plan = plan_consolidation(&already, Some(managed()), &[], 0, &[]).unwrap();
        assert!(!plan.repoint, "no rewrite when the scope already names it");

        // Exchange echoes DNs in its own casing: still the managed group.
        let echoed = crate::client::member_of_group_filter(&["cn=managed,dc=X".to_string()]);
        let plan = plan_consolidation(&echoed, Some(managed()), &[], 0, &[]).unwrap();
        assert!(!plan.repoint, "a case-only difference is not a repoint");

        // The same group named twice in two casings is still only that group.
        let twice = crate::client::member_of_group_filter(&[
            "CN=Managed,DC=x".to_string(),
            "CN=MANAGED,DC=X".to_string(),
        ]);
        let plan = plan_consolidation(&twice, Some(managed()), &[], 0, &[]).unwrap();
        assert!(
            !plan.repoint,
            "case variants of the managed group are one group"
        );

        // A second, different group still has to be folded away.
        let extra = crate::client::member_of_group_filter(&[
            "CN=Managed,DC=x".to_string(),
            "CN=Other,DC=x".to_string(),
        ]);
        let plan = plan_consolidation(&extra, Some(managed()), &[], 0, &[]).unwrap();
        assert!(
            plan.repoint,
            "another group in the filter still needs a rewrite"
        );
    }

    #[test]
    fn exact_scope_dns_folds_case_and_refuses_anything_but_a_pure_or_chain() {
        let a = exact_scope_dns("MemberOfGroup -eq 'CN=A,DC=x'");
        assert!(a.is_some());
        assert_eq!(a, exact_scope_dns("MemberOfGroup -eq 'cn=a,DC=X'"));
        assert!(same_dn("CN=A,DC=x", "cn=a,dc=X"));

        // Unicode folding, not ASCII-only.
        assert_eq!(
            exact_scope_dns("MemberOfGroup -eq 'CN=Zürich,DC=x'"),
            exact_scope_dns("MemberOfGroup -eq 'cn=ZÜRICH,DC=x'")
        );

        // Exchange's own reformatting of the same chain is the same set.
        let ab = exact_scope_dns(
            "((MemberOfGroup -eq 'CN=A,DC=x') -or (MemberOfGroup -eq 'CN=B,DC=x'))",
        );
        assert!(ab.is_some());
        assert_eq!(
            ab,
            exact_scope_dns("MemberOfGroup -eq 'CN=B,DC=x' -or MemberOfGroup -eq 'CN=A,DC=x'")
        );
        assert_ne!(a, ab, "a different group set is not the same");

        // Everything below used to compare EQUAL to {A} under the DN-set
        // comparison: the clause and token counts agreed, so the parse was
        // "complete", and the residue was never looked at. Each one reaches
        // mailboxes the set does not say, so none may ever be agreement.
        for compound in [
            // Widened by another property.
            "MemberOfGroup -eq 'CN=A,DC=x' -or RecipientTypeDetails -eq 'UserMailbox'",
            // Narrowed by another property — not the same reach either.
            "MemberOfGroup -eq 'CN=A,DC=x' -and RecipientTypeDetails -eq 'UserMailbox'",
            // Inverted: everything EXCEPT A.
            "-not (MemberOfGroup -eq 'CN=A,DC=x')",
            "(-not(MemberOfGroup -eq 'CN=A,DC=x'))",
            // The clause sits inside another property's double-quoted literal.
            "CustomAttribute1 -eq \"MemberOfGroup -eq 'CN=A,DC=x'\"",
            // Not fully readable.
            "MemberOfGroup -eq 'CN=A,DC=x' -or MemberOfGroup -like 'CN=B*'",
            // Confines nothing.
            "RecipientTypeDetails -eq 'UserMailbox'",
            "",
        ] {
            assert_eq!(exact_scope_dns(compound), None, "{compound:?}");
        }
    }
}
