//! Conditional Access policy applicability — pure, so the Conditional Access
//! tab (`commands::conditional_access`) and the audit's network-lock check read
//! one implementation of the two condition axes.

use serde::{Deserialize, Serialize};

use crate::models::{
    CaApplicationFilter, CaApplications, CaClientApplications, CaConditions,
    ConditionalAccessPolicy,
};

/// The client-axis outcome for this app's service principal.
enum ClientAxis {
    /// No client constraint (or no resolvable SP to check it against).
    Unconstrained,
    /// The policy explicitly names this app's SP (or every workload identity)
    /// as an allowed client.
    Matched,
    /// A client attribute filter may cover this SP — never evaluable
    /// client-side, so "may apply".
    MayApply,
    /// The policy's client axis names clients this app is not (or explicitly
    /// excludes it) — it cannot involve this app.
    Hidden,
}

/// Decides whether (and why) a CA policy targets `app_id`, across both
/// condition axes. The security-critical contract: **exclude always wins**
/// on either axis, the well-known `All` token is matched before any GUID
/// compare, and a policy that targets neither this app as a resource nor its
/// SP as a client never matches.
///
/// Reason codes name the axis that *made* the policy relevant: resource codes
/// (`appId` / `all` / `office365` / `adminPortals` / `filter` /
/// `filterExclude`) when the resource axis matches, client codes (`sp` /
/// `allWorkload` / `clientFilter` / `clientFilterExclude`) when only the
/// client axis matches — the latter surfaces "blocks this app's SP from
/// other resources" policies that the resource-only view silently dropped.
///
/// The codes that state a match outright (`all` / `appId` / `sp` /
/// `allWorkload`) also carry [`Applicability::filter_may_exempt`]: a filter
/// can't be evaluated here, so one that may take this app back out is never
/// shown as a certain match.
pub fn applies(
    conditions: &CaConditions,
    app_id: &str,
    sp_id: Option<&str>,
) -> Option<Applicability> {
    let apps = conditions.applications.as_ref()?;
    // Excluded apps are never subject to the policy, even under an `All`
    // include and even when the client axis matches.
    if apps
        .exclude_applications
        .iter()
        .any(|a| a.eq_ignore_ascii_case(app_id))
    {
        return None;
    }
    let clients = match &conditions.client_applications {
        Some(ca) if !ca.is_empty() => ca,
        _ => {
            return resource_or_filter_reason(apps, app_id)
                .map(|r| Applicability::by_resource(r, apps));
        }
    };
    let axis = client_axis(clients, sp_id);
    match axis {
        ClientAxis::Hidden => None,
        ClientAxis::Unconstrained => {
            resource_or_filter_reason(apps, app_id).map(|r| Applicability::by_resource(r, apps))
        }
        ClientAxis::Matched | ClientAxis::MayApply => {
            // The client axis involves this app: show the policy whether it
            // matched on the resource axis or not — a workload-identity
            // block that lists only *other* resources still gates this app
            // signing in elsewhere with its credentials.
            //
            // Its place on this axis is uncertain when only a filter gives it,
            // or when a filter beside an explicit match may take it away.
            let client_uncertain = matches!(axis, ClientAxis::MayApply)
                || filter_may_exempt(clients.service_principal_filter.as_ref());
            let (reason, filter_may_exempt) = match resource_reason(apps, app_id) {
                Some(r) => {
                    let by_resource = Applicability::by_resource(r, apps);
                    let uncertain = is_definite(r) && client_uncertain;
                    (r, by_resource.filter_may_exempt || uncertain)
                }
                // The app filter is about the other resources here.
                None if matches!(axis, ClientAxis::Matched) => {
                    let code = if client_includes_sp(clients, sp_id) {
                        "sp"
                    } else {
                        "allWorkload"
                    };
                    (code, client_uncertain)
                }
                // Filter-only client axis with no resource match: keep the
                // filter codes so the cell still reads "may apply".
                None => {
                    let code = if client_filter_is_exclude(clients) {
                        "clientFilterExclude"
                    } else {
                        "clientFilter"
                    };
                    (code, false)
                }
            };
            Some(Applicability {
                reason,
                workload_clients: true,
                filter_may_exempt,
            })
        }
    }
}

/// How a policy involves an app, as [`applies`] answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applicability {
    /// The stable reason code (see [`applies`]).
    pub reason: &'static str,
    /// The policy's client axis names this app's service principal, every
    /// workload identity, or a filter that may cover it.
    pub workload_clients: bool,
    /// The code states a match outright, but an attribute filter may leave
    /// this app out. Never set for a code that already says "may apply".
    pub filter_may_exempt: bool,
}

impl Applicability {
    /// A match on the resource axis alone.
    fn by_resource(reason: &'static str, apps: &CaApplications) -> Self {
        Self {
            reason,
            workload_clients: false,
            filter_may_exempt: is_definite(reason)
                && filter_may_exempt(apps.application_filter.as_ref()),
        }
    }
}

/// The resource codes that state a match outright; the rest say "may apply".
fn is_definite(resource_code: &str) -> bool {
    matches!(resource_code, "all" | "appId")
}

/// Whether an axis' attribute filter may take an explicit match back out. An
/// `include` filter is read as only adding to the include list (Microsoft
/// doesn't document how the two combine), so it never weakens one. Any other
/// mode (`exclude`, one this build doesn't know, none at all) may, and the rule
/// can't be evaluated here.
fn filter_may_exempt(filter: Option<&CaApplicationFilter>) -> bool {
    filter.is_some_and(|f| f.mode.as_deref() != Some("include"))
}

/// Whether an axis' attribute filter may bring in something its include list
/// doesn't name. Microsoft doesn't say how a list and a filter combine, so
/// beside a list of others this is a "may", never a "no". An `exclude` filter
/// only takes things out.
fn filter_may_add(filter: Option<&CaApplicationFilter>) -> bool {
    filter.is_some_and(|f| f.mode.as_deref() != Some("exclude"))
}

/// The resource-axis answer when nothing on the client axis names the app:
/// [`resource_reason`], or the filter that may add the app to a list of others.
fn resource_or_filter_reason(apps: &CaApplications, app_id: &str) -> Option<&'static str> {
    resource_reason(apps, app_id)
        .or_else(|| filter_may_add(apps.application_filter.as_ref()).then_some("filter"))
}

/// The resource-axis ladder over the include list, and a filter that stands
/// alone.
fn resource_reason(apps: &CaApplications, app_id: &str) -> Option<&'static str> {
    let inc = &apps.include_applications;
    if inc.iter().any(|a| a == "All") {
        return Some("all");
    }
    if inc.iter().any(|a| a.eq_ignore_ascii_case(app_id)) {
        return Some("appId");
    }
    // Well-known groupings *may* include this app (Graph doesn't expand them).
    if inc.iter().any(|a| a == "Office365") {
        return Some("office365");
    }
    if inc.iter().any(|a| a == "MicrosoftAdminPortals") {
        return Some("adminPortals");
    }
    // An application filter (attribute-based, on the app's custom security
    // attributes) may target this app; only consider it when no explicit app
    // include is present. We can't evaluate the rule, so the result is always
    // "may apply" — but the *mode* flips the bias, so report it: an `include`
    // filter applies only to the matching subset, while an `exclude` filter
    // applies to everything *except* a matching subset (so it likely applies).
    if inc.is_empty()
        && let Some(f) = &apps.application_filter
    {
        return Some(if f.mode.as_deref() == Some("exclude") {
            "filterExclude"
        } else {
            "filter"
        });
    }
    // Empty include with user actions (or nothing) → not app-targeting.
    None
}

fn client_includes_sp(clients: &CaClientApplications, sp_id: Option<&str>) -> bool {
    let Some(sp) = sp_id else {
        return false;
    };
    clients
        .include_service_principals
        .iter()
        .any(|c| c.eq_ignore_ascii_case(sp))
}

fn client_filter_is_exclude(clients: &CaClientApplications) -> bool {
    clients
        .service_principal_filter
        .as_ref()
        .and_then(|f| f.mode.as_deref())
        == Some("exclude")
}

/// Well-known tokens that name *every* workload identity as a client. Graph
/// has written this set with different casing/spelling across API versions;
/// all spellings under-match (they never name a single foreign SP), so
/// matching all of them only ever over-shows, never hides.
/// `ServicePrincipalsInMyTenant` is the one Graph's v1.0
/// `conditionalAccessClientApplications` reference documents.
const ALL_WORKLOAD_TOKENS: [&str; 5] = [
    "All",
    "ServicePrincipalsInMyTenant",
    "WorkloadIdentities",
    "workloadIdentity",
    "workloadIdentityAll",
];

fn client_axis(clients: &CaClientApplications, sp_id: Option<&str>) -> ClientAxis {
    // No SP (or a failed lookup) → the client axis cannot name this app;
    // skip it rather than guess. Matches the pre-client-axis behaviour.
    let Some(sp) = sp_id else {
        return ClientAxis::Unconstrained;
    };
    // Excluded clients win over any include, including `All`.
    if clients
        .exclude_service_principals
        .iter()
        .any(|c| c.eq_ignore_ascii_case(sp))
    {
        return ClientAxis::Hidden;
    }
    let inc = &clients.include_service_principals;
    if client_includes_sp(clients, Some(sp)) {
        return ClientAxis::Matched;
    }
    if inc
        .iter()
        .any(|t| ALL_WORKLOAD_TOKENS.contains(&t.as_str()))
    {
        return ClientAxis::Matched;
    }
    if !inc.is_empty() {
        // An explicit client list that names neither this SP nor all
        // workload identities targets other clients only, unless a filter
        // beside it may add this one.
        return if filter_may_add(clients.service_principal_filter.as_ref()) {
            ClientAxis::MayApply
        } else {
            ClientAxis::Hidden
        };
    }
    // Empty include: a filter "may apply", otherwise clients are not
    // constrained (Graph echoes an empty clientApplications for many
    // user-action policies).
    if clients.service_principal_filter.is_some() {
        ClientAxis::MayApply
    } else {
        ClientAxis::Unconstrained
    }
}

// ---- network lock ----------------------------------------------------------

/// Whether a Conditional Access policy locks a service principal's sign-ins to
/// named network locations for one resource — the safeguard the audit's "no
/// built-in scoping" checklist reports per grant. A lock limits WHERE a stolen
/// credential works; it never narrows what the app can read.
///
/// Crosses IPC inside `AuditItem` (internally tagged: `{"state": "enforced",
/// "policy_ids": [...]}`), so a rename is a wire-format change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NetworkLock {
    /// Enabled block policies that name this service principal, cover the
    /// grant's resource and include every location (`All`, trusted ones
    /// excluded) with no risk gate.
    Enforced { policy_ids: Vec<String> },
    /// The same shape, but the policy is report-only: it blocks nothing yet.
    ReportOnly,
    /// A filter or an app group (`Office365`) might cover it, or a filter might
    /// exempt it from a policy that otherwise would; not evaluable.
    MayApply,
    /// The policies were read and none locks this principal for this resource.
    None,
    /// Microsoft does not let Conditional Access target this principal.
    NotPossible { reason: LockIneligible },
    /// The policies could not be read. Never shown as "no lock".
    #[default]
    Unknown,
}

/// Why Conditional Access for workload identities can't target a principal:
/// Microsoft covers only single-tenant service principals registered in this
/// tenant — not managed identities, not multi-tenant or third-party apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockIneligible {
    ManagedIdentity,
    OtherTenant,
    MultiTenantApp,
    NoServicePrincipal,
}

/// Three-valued axis match: covered, might be covered (not evaluable
/// client-side), or not covered.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cover {
    Yes,
    May,
    No,
}

impl Cover {
    /// This match with the axis' attribute filter taken into account: what was
    /// certain is only "may" when the filter may exempt it
    /// ([`filter_may_exempt`]).
    fn unless_exempted_by(self, filter: Option<&CaApplicationFilter>) -> Cover {
        match self {
            Cover::Yes if filter_may_exempt(filter) => Cover::May,
            other => other,
        }
    }
}

/// The policy's client axis against this service principal. A policy with no
/// client axis targets users, which is not a workload-identity lock.
fn lock_client_cover(conditions: &CaConditions, sp_object_id: &str) -> Cover {
    match &conditions.client_applications {
        Some(clients) if !clients.is_empty() => {
            let named = match client_axis(clients, Some(sp_object_id)) {
                ClientAxis::Matched => Cover::Yes,
                ClientAxis::MayApply => Cover::May,
                ClientAxis::Hidden | ClientAxis::Unconstrained => Cover::No,
            };
            named.unless_exempted_by(clients.service_principal_filter.as_ref())
        }
        _ => Cover::No,
    }
}

/// The policy's resource axis against the grant's resource — NOT the app's
/// own appId, which is what [`applies`] asks (the app as the thing called).
/// Exclude wins; `Office365` and an application filter can't be expanded
/// here, so they "may" cover, and an exclude-mode filter "may" exempt.
fn lock_resource_cover(conditions: &CaConditions, resource_app_id: &str) -> Cover {
    let Some(apps) = &conditions.applications else {
        return Cover::No;
    };
    if apps
        .exclude_applications
        .iter()
        .any(|a| a.eq_ignore_ascii_case(resource_app_id))
    {
        return Cover::No;
    }
    let inc = &apps.include_applications;
    let named = if inc
        .iter()
        .any(|a| a == "All" || a.eq_ignore_ascii_case(resource_app_id))
    {
        Cover::Yes
    } else if inc.iter().any(|a| a == "Office365")
        || (inc.is_empty() && apps.application_filter.is_some())
        || filter_may_add(apps.application_filter.as_ref())
    {
        Cover::May
    } else {
        Cover::No
    };
    named.unless_exempted_by(apps.application_filter.as_ref())
}

/// Whether `policies` lock `sp_object_id`'s sign-ins to named locations for
/// `resource_app_id`. The policies were read, so this never answers
/// [`NetworkLock::Unknown`] or [`NetworkLock::NotPossible`] — the caller
/// decides those. Precedence: Enforced > MayApply > ReportOnly > None.
pub fn network_lock_for(
    policies: &[ConditionalAccessPolicy],
    sp_object_id: &str,
    resource_app_id: &str,
) -> NetworkLock {
    let mut enforced: Vec<String> = Vec::new();
    let mut may_apply = false;
    let mut report_only = false;
    for policy in policies {
        let enabled = match policy.state.as_deref() {
            Some("enabled") => true,
            Some("enabledForReportingButNotEnforced") => false,
            _ => continue,
        };
        let Some(conditions) = &policy.conditions else {
            continue;
        };
        let blocks = policy
            .grant_controls
            .as_ref()
            .is_some_and(|g| g.built_in_controls.iter().any(|c| c == "block"));
        // Microsoft's documented lock: include ANY location (`All`), exclude
        // the trusted / named ones, block. Any other include — a deny-list of
        // places, or `AllTrusted` — blocks only there, and a stolen credential
        // still works everywhere else. A risk-gated block fires only for risky
        // sign-ins. Neither is a lock.
        let locks_everywhere = conditions
            .locations
            .as_ref()
            .is_some_and(|l| l.include_locations.iter().any(|x| x == "All"));
        if !blocks || !locks_everywhere || !conditions.service_principal_risk_levels.is_empty() {
            continue;
        }
        let client = lock_client_cover(conditions, sp_object_id);
        let resource = lock_resource_cover(conditions, resource_app_id);
        if client == Cover::No || resource == Cover::No {
            continue;
        }
        let certain = client == Cover::Yes && resource == Cover::Yes;
        match (enabled, certain) {
            (true, true) => enforced.push(policy.id.clone().unwrap_or_default()),
            (true, false) => may_apply = true,
            (false, _) => report_only = true,
        }
    }
    if !enforced.is_empty() {
        NetworkLock::Enforced {
            policy_ids: enforced,
        }
    } else if may_apply {
        NetworkLock::MayApply
    } else if report_only {
        NetworkLock::ReportOnly
    } else {
        NetworkLock::None
    }
}

/// Why an app registration's service principal can't be locked, if it
/// can't: no service principal, or a sign-in audience beyond this tenant.
pub fn lock_ineligibility_for_app(
    sign_in_audience: Option<&str>,
    has_service_principal: bool,
) -> Option<LockIneligible> {
    if !has_service_principal {
        Some(LockIneligible::NoServicePrincipal)
    } else if sign_in_audience.is_some_and(|a| a != "AzureADMyOrg") {
        Some(LockIneligible::MultiTenantApp)
    } else {
        None
    }
}

/// Why a service principal with no local app registration can't be locked,
/// if it can't: a managed identity, or an app owned by another tenant. An
/// unknown owner is evaluated rather than guessed.
pub fn lock_ineligibility_for_sp(
    service_principal_type: Option<&str>,
    app_owner_organization_id: Option<&str>,
    tenant_id: &str,
) -> Option<LockIneligible> {
    if service_principal_type == Some("ManagedIdentity") {
        Some(LockIneligible::ManagedIdentity)
    } else if app_owner_organization_id.is_some_and(|o| !o.eq_ignore_ascii_case(tenant_id)) {
        Some(LockIneligible::OtherTenant)
    } else {
        None
    }
}

// ---- the toolkit's own lock (B2) -------------------------------------------

/// Display-name prefix of every lock policy the toolkit creates — one of the
/// three things [`toolkit_lock_for`] checks before the toolkit will change or
/// delete a policy.
pub const TOOLKIT_LOCK_PREFIX: &str = "azapptoolkit network lock — ";

/// The lock policy's display name for an app, within Graph's 256-char limit
/// (cut on a character boundary).
pub fn lock_display_name(app_display_name: &str) -> String {
    format!("{TOOLKIT_LOCK_PREFIX}{app_display_name}")
        .chars()
        .take(256)
        .collect()
}

/// The create body for a per-app network lock: report-only, block every
/// resource for this one service principal from everywhere except the given
/// named locations. Shape per Microsoft Learn's workload-identity sample plus
/// the documented-required `clientAppTypes`; [`network_lock_for`] reads it
/// back as `ReportOnly` (then `Enforced` once enabled) — pinned by test.
pub fn lock_policy_body(
    display_name: &str,
    sp_object_id: &str,
    excluded_location_ids: &[String],
) -> serde_json::Value {
    serde_json::json!({
        "displayName": display_name,
        "state": "enabledForReportingButNotEnforced",
        "conditions": {
            "applications": { "includeApplications": ["All"] },
            "clientApplications": { "includeServicePrincipals": [sp_object_id] },
            "clientAppTypes": ["all"],
            "locations": {
                "includeLocations": ["All"],
                "excludeLocations": excluded_location_ids,
            },
        },
        "grantControls": { "operator": "OR", "builtInControls": ["block"] },
    })
}

/// The toolkit's own lock for `sp_object_id`, in ANY state (report-only,
/// enabled, or disabled in the portal): our display-name prefix, exactly this
/// one service principal, and the exact lock shape. Anything else — someone's
/// own policy, a tenant-wide lock, or ours edited in the portal — is not ours
/// to change or delete.
pub fn toolkit_lock_for<'a>(
    policies: &'a [ConditionalAccessPolicy],
    sp_object_id: &str,
) -> Option<&'a ConditionalAccessPolicy> {
    policies.iter().find(|p| {
        let Some(c) = &p.conditions else {
            return false;
        };
        let named = p
            .display_name
            .as_deref()
            .is_some_and(|n| n.starts_with(TOOLKIT_LOCK_PREFIX));
        // Exactly this one service principal, with no client exclusion or
        // filter: an "unbreak it for now" exclusion leaves a lock that blocks
        // nothing, which the tab must not call a lock.
        let only_this_sp = c.client_applications.as_ref().is_some_and(|ca| {
            ca.include_service_principals.len() == 1
                && ca.include_service_principals[0].eq_ignore_ascii_case(sp_object_id)
                && ca.exclude_service_principals.is_empty()
                && ca.service_principal_filter.is_none()
        });
        let all_apps = c.applications.as_ref().is_some_and(|a| {
            a.include_applications == ["All"]
                && a.exclude_applications.is_empty()
                && a.application_filter.is_none()
        });
        let all_but_some_places = c.locations.as_ref().is_some_and(|l| {
            l.include_locations.iter().any(|x| x == "All")
                && !l.exclude_locations.is_empty()
                && !l.exclude_locations.iter().any(|x| x == "All")
        });
        let blocks = p
            .grant_controls
            .as_ref()
            .is_some_and(|g| g.built_in_controls == ["block"]);
        named
            && only_this_sp
            && all_apps
            && all_but_some_places
            && blocks
            && c.service_principal_risk_levels.is_empty()
    })
}

/// Why a CIDR range was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrError {
    /// Not `address/prefix`, or the prefix is past the address family's width.
    Malformed,
    /// `/0` covers every address: an exclusion of it makes the lock meaningless.
    PrefixZero,
}

/// Parses an IPv4 / IPv6 CIDR range for a named location: `(is_ipv6, text)`,
/// with the text in canonical form (`10.0.0.0/8`, never `/+8` or `/08`;
/// IPv6 compressed and lower-case), so a retried create compares equal.
/// `/0` is refused.
pub fn parse_cidr(input: &str) -> Result<(bool, String), CidrError> {
    let text = input.trim();
    let (addr, prefix) = text.split_once('/').ok_or(CidrError::Malformed)?;
    let addr: std::net::IpAddr = addr.parse().map_err(|_| CidrError::Malformed)?;
    let prefix: u8 = prefix.parse().map_err(|_| CidrError::Malformed)?;
    let max = if addr.is_ipv6() { 128 } else { 32 };
    if prefix > max {
        return Err(CidrError::Malformed);
    }
    if prefix == 0 {
        return Err(CidrError::PrefixZero);
    }
    Ok((addr.is_ipv6(), format!("{addr}/{prefix}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CaApplicationFilter;

    fn apps(include: &[&str], exclude: &[&str], user_actions: &[&str]) -> CaApplications {
        CaApplications {
            include_applications: include.iter().map(|s| s.to_string()).collect(),
            exclude_applications: exclude.iter().map(|s| s.to_string()).collect(),
            include_user_actions: user_actions.iter().map(|s| s.to_string()).collect(),
            application_filter: None,
        }
    }

    fn cond(apps: CaApplications, clients: Option<CaClientApplications>) -> CaConditions {
        CaConditions {
            applications: Some(apps),
            client_applications: clients,
            locations: None,
            service_principal_risk_levels: Vec::new(),
        }
    }

    fn clients(include: &[&str], exclude: &[&str]) -> CaClientApplications {
        CaClientApplications {
            include_service_principals: include.iter().map(|s| s.to_string()).collect(),
            exclude_service_principals: exclude.iter().map(|s| s.to_string()).collect(),
            service_principal_filter: None,
        }
    }

    fn sp_filter(mode: &str) -> CaClientApplications {
        CaClientApplications {
            include_service_principals: Vec::new(),
            exclude_service_principals: Vec::new(),
            service_principal_filter: Some(CaApplicationFilter {
                mode: Some(mode.into()),
                rule: Some("servicePrincipals.tags -contains \"wi\"".into()),
            }),
        }
    }

    const APP: &str = "11111111-1111-1111-1111-111111111111";
    const OTHER: &str = "22222222-2222-2222-2222-222222222222";
    const SP: &str = "33333333-3333-3333-3333-333333333333";
    const OTHER_SP: &str = "44444444-4444-4444-4444-444444444444";

    /// A match no filter puts in doubt.
    fn hit(reason: &'static str, workload_clients: bool) -> Applicability {
        Applicability {
            reason,
            workload_clients,
            filter_may_exempt: false,
        }
    }

    /// No client axis → exactly the pre-workload-identity ladder.
    #[test]
    fn resource_axis_ladder_unchanged_without_client_axis() {
        let cases: [(&CaApplications, Option<Applicability>); 8] = [
            (&apps(&[APP], &[], &[]), Some(hit("appId", false))),
            (&apps(&["All"], &[], &[]), Some(hit("all", false))),
            // Exclude wins even under an All include.
            (&apps(&["All"], &[APP], &[]), None),
            (&apps(&[OTHER], &[APP], &[]), None),
            (&apps(&[OTHER], &[], &[]), None),
            (
                &apps(&["Office365"], &[], &[]),
                Some(hit("office365", false)),
            ),
            (
                &apps(&["MicrosoftAdminPortals"], &[], &[]),
                Some(hit("adminPortals", false)),
            ),
            // Empty include + user actions → targets user actions, not apps.
            (&apps(&[], &[], &["urn:user:registersecurityinfo"]), None),
        ];
        for (a, want) in cases {
            assert_eq!(
                applies(&cond(a.clone(), None), APP, Some(SP)),
                want,
                "{a:?}"
            );
        }
    }

    #[test]
    fn application_filter_may_apply_when_no_explicit_include() {
        let mut a = apps(&[], &[], &[]);
        a.application_filter = Some(CaApplicationFilter {
            mode: Some("include".into()),
            rule: Some("app.tags -contains \"hr\"".into()),
        });
        assert_eq!(
            applies(&cond(a.clone(), None), APP, Some(SP)),
            Some(hit("filter", false))
        );
        // An exclude-mode filter targets every app except the matching subset,
        // so it must not be reported with the (narrower) "filter" code.
        a.application_filter = Some(CaApplicationFilter {
            mode: Some("exclude".into()),
            rule: Some("app.tags -contains \"hr\"".into()),
        });
        assert_eq!(
            applies(&cond(a, None), APP, Some(SP)),
            Some(hit("filterExclude", false))
        );
    }

    #[test]
    fn include_is_case_insensitive() {
        assert_eq!(
            applies(
                &cond(apps(&[&APP.to_uppercase()], &[], &[]), None),
                APP,
                Some(SP)
            ),
            Some(hit("appId", false))
        );
    }

    // ---- client axis ----------------------------------------------------

    #[test]
    fn all_apps_with_foreign_clients_no_longer_over_reports() {
        // The over-report fix: `applications: All` but the client axis names
        // only other service principals → this app is not a subject.
        let c = cond(apps(&["All"], &[], &[]), Some(clients(&[OTHER_SP], &[])));
        assert_eq!(applies(&c, APP, Some(SP)), None);
        // …but with no resolvable SP the axis is skipped, not guessed.
        assert_eq!(applies(&c, APP, None), Some(hit("all", false)));
    }

    #[test]
    fn sp_direct_match_narrows_an_all_apps_policy() {
        let c = cond(apps(&["All"], &[], &[]), Some(clients(&[SP], &[])));
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("all", true)));
    }

    #[test]
    fn sp_direct_match_shows_policies_that_only_name_other_resources() {
        // The under-report fix: a policy blocking this app's SP while naming
        // other resources was invisible to the resource-only view.
        let c = cond(apps(&[OTHER], &[], &[]), Some(clients(&[SP], &[])));
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("sp", true)));
        // Matching is case-insensitive, like the app-id ladder.
        let c = cond(
            apps(&[OTHER], &[], &[]),
            Some(clients(&[&SP.to_uppercase()], &[])),
        );
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("sp", true)));
    }

    #[test]
    fn all_workload_tokens_match_this_sp() {
        for token in ALL_WORKLOAD_TOKENS {
            let c = cond(apps(&[OTHER], &[], &[]), Some(clients(&[token], &[])));
            assert_eq!(
                applies(&c, APP, Some(SP)),
                Some(hit("allWorkload", true)),
                "token {token}"
            );
        }
        // Under the resource ladder the resource code wins, flag set.
        let c = cond(
            apps(&["All"], &[], &[]),
            Some(clients(&["workloadIdentityAll"], &[])),
        );
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("all", true)));
    }

    /// Graph's v1.0 `conditionalAccessClientApplications` reference documents
    /// `includeServicePrincipals` as SP object ids "or
    /// ServicePrincipalsInMyTenant" — the value a tenant-wide workload-identity
    /// policy carries. Read as an explicit list naming other clients, it hid
    /// that policy from every app.
    #[test]
    fn documented_all_service_principals_token_matches_this_sp() {
        let token = "ServicePrincipalsInMyTenant";
        let c = cond(apps(&["All"], &[], &[]), Some(clients(&[token], &[])));
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("all", true)));
        let c = cond(apps(&[OTHER], &[], &[]), Some(clients(&[token], &[])));
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("allWorkload", true)));
        // An excluded SP stays excluded under the tenant-wide token.
        let c = cond(apps(&["All"], &[], &[]), Some(clients(&[token], &[SP])));
        assert_eq!(applies(&c, APP, Some(SP)), None);
    }

    #[test]
    fn client_exclude_wins_over_both_includes() {
        // Exclude wins even under an All-on-everything policy…
        let c = cond(apps(&["All"], &[], &[]), Some(clients(&["All"], &[SP])));
        assert_eq!(applies(&c, APP, Some(SP)), None);
        // …including a direct SP include that also excludes it.
        let c = cond(apps(&[APP], &[], &[]), Some(clients(&[SP], &[SP])));
        assert_eq!(applies(&c, APP, Some(SP)), None);
        // The exclusion is keyed on *our* SP only — excluding another SP
        // changes nothing.
        let c = cond(
            apps(&["All"], &[], &[]),
            Some(clients(&["All"], &[OTHER_SP])),
        );
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("all", true)));
    }

    #[test]
    fn resource_exclude_wins_over_client_match() {
        // APP excluded → hidden regardless of the client axis.
        let c = cond(apps(&[OTHER], &[APP], &[]), Some(clients(&[SP], &[])));
        assert_eq!(applies(&c, APP, Some(SP)), None);
    }

    #[test]
    fn empty_client_axis_behaves_as_absent() {
        // Graph echoes `clientApplications: {"excludeServicePrincipals": [], …}`
        // for plain user policies — `is_empty()` must treat that as
        // unconstrained, or every app loses its "All apps" policies.
        let c = cond(
            apps(&["All"], &[], &[]),
            Some(CaClientApplications::default()),
        );
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("all", false)));
    }

    #[test]
    fn client_filter_may_apply_and_mode_flips_the_bias() {
        // A filter-only client axis is never evaluable → "may apply", shown
        // even when the resource axis doesn't name this app.
        let c = cond(
            apps(&[], &[], &["urn:user:registersecurityinfo"]),
            Some(sp_filter("include")),
        );
        assert_eq!(applies(&c, APP, Some(SP)), Some(hit("clientFilter", true)));
        let c = cond(apps(&[], &[], &[]), Some(sp_filter("exclude")));
        assert_eq!(
            applies(&c, APP, Some(SP)),
            Some(hit("clientFilterExclude", true))
        );
        // Under a matching resource ladder the resource code still leads.
        let c = cond(apps(&[APP], &[], &[]), Some(sp_filter("include")));
        assert_eq!(
            applies(&c, APP, Some(SP)),
            Some(Applicability {
                reason: "appId",
                workload_clients: true,
                filter_may_exempt: true,
            })
        );
    }

    #[test]
    fn no_sp_skips_the_client_axis_entirely() {
        // An app without a service principal cannot be a named client; every
        // client-axis shape degrades to the resource ladder unchanged — the
        // OTHER-only policy stays hidden exactly as before this axis existed.
        for (c, want) in [
            (
                cond(apps(&["All"], &[], &[]), Some(clients(&[OTHER_SP], &[]))),
                Some(hit("all", false)),
            ),
            (
                cond(apps(&["All"], &[], &[]), Some(clients(&[SP], &[]))),
                Some(hit("all", false)),
            ),
            (
                cond(apps(&["All"], &[], &[]), Some(clients(&["All"], &[SP]))),
                Some(hit("all", false)),
            ),
            (
                cond(apps(&[OTHER], &[], &[]), Some(sp_filter("include"))),
                None,
            ),
        ] {
            assert_eq!(applies(&c, APP, None), want, "{c:?}");
        }
    }

    /// Every definite code, against both axes' filters in every mode. A filter
    /// that isn't plainly `include` may leave this app out; on the client codes
    /// the app filter is about the other resources and changes nothing.
    #[test]
    fn a_definite_match_a_filter_may_undo_says_so() {
        let modes = [
            (None, false),
            (Some(Some("include")), false),
            (Some(Some("exclude")), true),
            (Some(Some("unknownFutureValue")), true),
            (Some(None), true),
        ];
        let filter = |mode: Option<Option<&str>>| {
            mode.map(|m| CaApplicationFilter {
                mode: m.map(Into::into),
                rule: Some("CustomSecurityAttribute.Eng_Tier -eq \"1\"".into()),
            })
        };
        // (includeApplications, includeServicePrincipals, code, whether the app
        // filter is about this app)
        let shapes: [(&str, Option<&str>, &str, bool); 8] = [
            ("All", None, "all", true),
            (APP, None, "appId", true),
            ("All", Some(SP), "all", true),
            (APP, Some(SP), "appId", true),
            ("All", Some("ServicePrincipalsInMyTenant"), "all", true),
            (APP, Some("ServicePrincipalsInMyTenant"), "appId", true),
            (OTHER, Some(SP), "sp", false),
            (
                OTHER,
                Some("ServicePrincipalsInMyTenant"),
                "allWorkload",
                false,
            ),
        ];
        for (resource, client, reason, app_filter_counts) in shapes {
            for (app_mode, app_exempts) in modes {
                for (client_mode, client_exempts) in modes {
                    if client.is_none() && client_mode.is_some() {
                        continue; // A filter-only client axis: the test below.
                    }
                    let mut a = apps(&[resource], &[], &[]);
                    a.application_filter = filter(app_mode);
                    let ca = client.map(|c| {
                        let mut ca = clients(&[c], &[]);
                        ca.service_principal_filter = filter(client_mode);
                        ca
                    });
                    assert_eq!(
                        applies(&cond(a, ca), APP, Some(SP)),
                        Some(Applicability {
                            reason,
                            workload_clients: client.is_some(),
                            filter_may_exempt: (app_filter_counts && app_exempts) || client_exempts,
                        }),
                        "{resource} / {client:?}, app {app_mode:?}, client {client_mode:?}"
                    );
                }
            }
        }
    }

    /// A filter beside a list that names only others may bring this app in, so
    /// the policy is shown as "may apply"; an exclude-mode one can't. A client
    /// match stated outright still leads (the test above).
    #[test]
    fn a_filter_beside_a_list_of_others_may_add_this_app() {
        for (mode, adds) in [
            (Some("include"), true),
            (Some("unknownFutureValue"), true),
            (None, true),
            (Some("exclude"), false),
        ] {
            let filter = Some(CaApplicationFilter {
                mode: mode.map(Into::into),
                rule: None,
            });
            let mut a = apps(&[OTHER], &[], &[]);
            a.application_filter = filter.clone();
            assert_eq!(
                applies(&cond(a.clone(), None), APP, Some(SP)),
                adds.then(|| hit("filter", false)),
                "app filter {mode:?}"
            );
            a.exclude_applications = vec![APP.into()];
            assert_eq!(applies(&cond(a, None), APP, Some(SP)), None);

            let mut ca = clients(&[OTHER_SP], &[]);
            ca.service_principal_filter = filter;
            assert_eq!(
                applies(
                    &cond(apps(&[OTHER], &[], &[]), Some(ca.clone())),
                    APP,
                    Some(SP)
                ),
                adds.then(|| hit("clientFilter", true)),
                "client filter {mode:?}"
            );
            ca.exclude_service_principals = vec![SP.into()];
            assert_eq!(
                applies(&cond(apps(&[OTHER], &[], &[]), Some(ca)), APP, Some(SP)),
                None
            );
        }
    }

    /// A client axis that is only a filter leaves this app's place open in
    /// every mode, `include` too.
    #[test]
    fn a_filter_only_client_axis_puts_a_resource_match_in_doubt() {
        for mode in ["include", "exclude", "unknownFutureValue"] {
            for (resource, reason) in [("All", "all"), (APP, "appId")] {
                let c = cond(apps(&[resource], &[], &[]), Some(sp_filter(mode)));
                assert_eq!(
                    applies(&c, APP, Some(SP)),
                    Some(Applicability {
                        reason,
                        workload_clients: true,
                        filter_may_exempt: true,
                    }),
                    "{resource} / {mode}"
                );
            }
        }
    }

    /// A code that already says "may apply" carries no second doubt.
    #[test]
    fn a_may_apply_code_never_carries_the_exempt_flag() {
        let exclude = || {
            Some(CaApplicationFilter {
                mode: Some("exclude".into()),
                rule: None,
            })
        };
        for (include, reason) in [
            (&["Office365"][..], "office365"),
            (&["MicrosoftAdminPortals"][..], "adminPortals"),
            (&[][..], "filterExclude"),
        ] {
            let mut a = apps(include, &[], &[]);
            a.application_filter = exclude();
            assert_eq!(
                applies(&cond(a.clone(), None), APP, Some(SP)),
                Some(hit(reason, false))
            );
            let mut ca = clients(&[SP], &[]);
            ca.service_principal_filter = exclude();
            assert_eq!(
                applies(&cond(a, Some(ca)), APP, Some(SP)),
                Some(hit(reason, true))
            );
        }
    }

    // ---- network lock ---------------------------------------------------

    mod network_lock {
        use super::*;
        use crate::models::{CaGrantControls, CaLocations, ConditionalAccessPolicy};

        const G: &str = "00000003-0000-0000-c000-000000000000";

        fn locs(include: &[&str], exclude: &[&str]) -> CaLocations {
            CaLocations {
                include_locations: include.iter().map(|s| s.to_string()).collect(),
                exclude_locations: exclude.iter().map(|s| s.to_string()).collect(),
            }
        }

        /// One policy; the defaults are a textbook workload-identity lock.
        fn lock_policy(
            id: &str,
            state: &str,
            client_axis: Option<CaClientApplications>,
            resources: CaApplications,
            locations: Option<CaLocations>,
            controls: &[&str],
        ) -> ConditionalAccessPolicy {
            ConditionalAccessPolicy {
                id: Some(id.into()),
                display_name: Some(id.into()),
                state: Some(state.into()),
                conditions: Some(CaConditions {
                    applications: Some(resources),
                    client_applications: client_axis,
                    locations,
                    service_principal_risk_levels: Vec::new(),
                }),
                grant_controls: Some(CaGrantControls {
                    built_in_controls: controls.iter().map(|s| s.to_string()).collect(),
                    operator: Some("OR".into()),
                }),
            }
        }

        fn textbook(id: &str) -> ConditionalAccessPolicy {
            lock_policy(
                id,
                "enabled",
                Some(clients(&[SP], &[])),
                apps(&["All"], &[], &[]),
                Some(locs(&["All"], &["AllTrusted"])),
                &["block"],
            )
        }

        fn verdict(p: ConditionalAccessPolicy) -> NetworkLock {
            network_lock_for(&[p], SP, G)
        }

        #[test]
        fn enforced_when_enabled_block_with_locations_names_sp() {
            assert_eq!(
                verdict(textbook("p1")),
                NetworkLock::Enforced {
                    policy_ids: vec!["p1".into()]
                }
            );
        }

        #[test]
        fn tenant_token_counts() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().client_applications =
                Some(clients(&["ServicePrincipalsInMyTenant"], &[]));
            assert!(matches!(verdict(p), NetworkLock::Enforced { .. }));
        }

        #[test]
        fn report_only() {
            let mut p = textbook("p1");
            p.state = Some("enabledForReportingButNotEnforced".into());
            assert_eq!(verdict(p), NetworkLock::ReportOnly);
        }

        #[test]
        fn disabled_is_none() {
            let mut p = textbook("p1");
            p.state = Some("disabled".into());
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn no_block_is_none() {
            let mut p = textbook("p1");
            p.grant_controls.as_mut().unwrap().built_in_controls = vec!["mfa".into()];
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn no_locations_is_none() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().locations = None;
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn exclude_only_locations_is_none() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().locations = Some(locs(&[], &["AllTrusted"]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        /// A block on a deny-list of places is the opposite of a lock: a stolen
        /// credential still works from everywhere else.
        #[test]
        fn deny_list_include_is_not_a_lock() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().locations =
                Some(locs(&["11111111-aaaa-bbbb-cccc-blockedplace"], &[]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn all_trusted_include_is_not_a_lock() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().locations = Some(locs(&["AllTrusted"], &[]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        /// A risk-gated block fires only for risky sign-ins — not a lock.
        #[test]
        fn risk_gated_block_is_not_a_lock() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().service_principal_risk_levels = vec!["high".into()];
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn client_exclude_wins() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().client_applications =
                Some(clients(&["ServicePrincipalsInMyTenant"], &[SP]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn other_sp_only_is_none() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().client_applications = Some(clients(&[OTHER_SP], &[]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn no_client_axis_is_none() {
            // A user policy: blocking users outside named locations is not a
            // workload-identity lock.
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().client_applications = None;
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn resource_excluded_is_none() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().applications = Some(apps(&["All"], &[G], &[]));
            assert_eq!(verdict(p), NetworkLock::None);
            // Case-insensitive, like every other id compare.
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().applications =
                Some(apps(&["All"], &[&G.to_uppercase()], &[]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn other_resource_only_is_none() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().applications = Some(apps(&[OTHER], &[], &[]));
            assert_eq!(verdict(p), NetworkLock::None);
        }

        #[test]
        fn named_resource_counts() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().applications =
                Some(apps(&[&G.to_uppercase()], &[], &[]));
            assert!(matches!(verdict(p), NetworkLock::Enforced { .. }));
        }

        #[test]
        fn office365_or_app_filter_may_apply() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().applications = Some(apps(&["Office365"], &[], &[]));
            assert_eq!(verdict(p), NetworkLock::MayApply);
            let mut p = textbook("p1");
            let mut a = apps(&[], &[], &[]);
            a.application_filter = Some(CaApplicationFilter {
                mode: Some("include".into()),
                rule: Some("app.tags -contains \"x\"".into()),
            });
            p.conditions.as_mut().unwrap().applications = Some(a);
            assert_eq!(verdict(p), NetworkLock::MayApply);
        }

        #[test]
        fn client_filter_may_apply() {
            let mut p = textbook("p1");
            p.conditions.as_mut().unwrap().client_applications = Some(sp_filter("include"));
            assert_eq!(verdict(p), NetworkLock::MayApply);
        }

        fn filter(mode: Option<&str>) -> CaApplicationFilter {
            CaApplicationFilter {
                mode: mode.map(str::to_string),
                rule: Some("CustomSecurityAttribute.Ops_Exempt -eq true".into()),
            }
        }

        /// What an attribute filter does to a match, on both axes: an
        /// exclude-mode filter may exempt this app or resource whatever the
        /// include list says, so the lock is never `Enforced` beside one; an
        /// unknown or missing mode counts the same. An include-mode filter
        /// beside an explicit match only adds others, so the lock stands. On a
        /// policy that names others, any filter but an exclude-mode one may
        /// add this app or resource, so that never reads as "no lock".
        #[test]
        fn a_filter_that_may_exempt_is_never_an_enforced_lock() {
            /// (include list, exclude list, the lock it reads as)
            type Case = (
                &'static [&'static str],
                &'static [&'static str],
                NetworkLock,
            );
            const TENANT_SPS: &str = "ServicePrincipalsInMyTenant";
            // (filter mode, whether a certain match stays certain)
            let modes = [
                (Some("include"), true),
                (Some("exclude"), false),
                (Some("somethingNew"), false),
                (None, false),
            ];
            let enforced = NetworkLock::Enforced {
                policy_ids: vec!["p1".into()],
            };
            for (mode, stays_certain) in modes {
                let certain = if stays_certain {
                    enforced.clone()
                } else {
                    NetworkLock::MayApply
                };
                let names_others = if mode == Some("exclude") {
                    NetworkLock::None
                } else {
                    NetworkLock::MayApply
                };
                // Client axis.
                let on_client: [Case; 7] = [
                    (&[SP], &[], certain.clone()),
                    (&["All"], &[], certain.clone()),
                    (&[TENANT_SPS], &[], certain.clone()),
                    (&[], &[], NetworkLock::MayApply),
                    (&[OTHER_SP], &[], names_others.clone()),
                    (&[OTHER_SP], &[SP], NetworkLock::None),
                    (&[TENANT_SPS], &[SP], NetworkLock::None),
                ];
                for (include, exclude, want) in on_client {
                    let mut axis = clients(include, exclude);
                    axis.service_principal_filter = Some(filter(mode));
                    let mut p = textbook("p1");
                    p.conditions.as_mut().unwrap().client_applications = Some(axis);
                    assert_eq!(
                        verdict(p),
                        want,
                        "clients {include:?} minus {exclude:?}, filter {mode:?}"
                    );
                }
                // Resource axis.
                let on_resource: [Case; 7] = [
                    (&["All"], &[], certain.clone()),
                    (&[G], &[], certain.clone()),
                    (&["Office365"], &[], NetworkLock::MayApply),
                    (&[], &[], NetworkLock::MayApply),
                    (&[OTHER], &[], names_others.clone()),
                    (&[OTHER], &[G], NetworkLock::None),
                    (&["All"], &[G], NetworkLock::None),
                ];
                for (include, exclude, want) in on_resource {
                    let mut axis = apps(include, exclude, &[]);
                    axis.application_filter = Some(filter(mode));
                    let mut p = textbook("p1");
                    p.conditions.as_mut().unwrap().applications = Some(axis);
                    assert_eq!(
                        verdict(p),
                        want,
                        "resources {include:?} minus {exclude:?}, filter {mode:?}"
                    );
                }
            }
        }

        /// One policy that may exempt the app doesn't hide another that locks it.
        #[test]
        fn a_certain_lock_beats_one_that_may_exempt() {
            let mut p = textbook("p2");
            p.conditions
                .as_mut()
                .unwrap()
                .applications
                .as_mut()
                .unwrap()
                .application_filter = Some(filter(Some("exclude")));
            assert_eq!(
                network_lock_for(&[p, textbook("p1")], SP, G),
                NetworkLock::Enforced {
                    policy_ids: vec!["p1".into()]
                }
            );
        }

        #[test]
        fn enforced_beats_report_only() {
            let mut report = textbook("p2");
            report.state = Some("enabledForReportingButNotEnforced".into());
            assert_eq!(
                network_lock_for(&[report, textbook("p1")], SP, G),
                NetworkLock::Enforced {
                    policy_ids: vec!["p1".into()]
                }
            );
        }

        #[test]
        fn no_policies_is_none() {
            assert_eq!(network_lock_for(&[], SP, G), NetworkLock::None);
        }

        #[test]
        fn ineligibility_for_apps() {
            assert_eq!(
                lock_ineligibility_for_app(Some("AzureADMultipleOrgs"), true),
                Some(LockIneligible::MultiTenantApp)
            );
            assert_eq!(
                lock_ineligibility_for_app(Some("AzureADMyOrg"), false),
                Some(LockIneligible::NoServicePrincipal)
            );
            assert_eq!(lock_ineligibility_for_app(Some("AzureADMyOrg"), true), None);
        }

        #[test]
        fn ineligibility_for_service_principals() {
            const T: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
            assert_eq!(
                lock_ineligibility_for_sp(Some("ManagedIdentity"), Some(T), T),
                Some(LockIneligible::ManagedIdentity)
            );
            assert_eq!(
                lock_ineligibility_for_sp(
                    Some("Application"),
                    Some("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
                    T
                ),
                Some(LockIneligible::OtherTenant)
            );
            assert_eq!(
                lock_ineligibility_for_sp(Some("Application"), Some(&T.to_uppercase()), T),
                None
            );
            assert_eq!(
                lock_ineligibility_for_sp(Some("Application"), None, T),
                None
            );
        }

        #[test]
        fn wire_spelling_is_pinned() {
            let v = serde_json::to_value(NetworkLock::NotPossible {
                reason: LockIneligible::OtherTenant,
            })
            .unwrap();
            assert_eq!(
                v,
                serde_json::json!({"state": "not_possible", "reason": "other_tenant"})
            );
            let v = serde_json::to_value(NetworkLock::Enforced {
                policy_ids: vec!["p".into()],
            })
            .unwrap();
            assert_eq!(
                v,
                serde_json::json!({"state": "enforced", "policy_ids": ["p"]})
            );
            assert_eq!(NetworkLock::default(), NetworkLock::Unknown);
        }
    }

    // ---- the toolkit's own lock (B2) ------------------------------------

    mod toolkit_lock {
        use super::*;
        use crate::models::ConditionalAccessPolicy;

        const G: &str = "00000003-0000-0000-c000-000000000000";
        const LOC: &str = "aaaaaaaa-0000-0000-0000-00000000loc1";

        fn body_policy() -> ConditionalAccessPolicy {
            let mut v = lock_policy_body(&lock_display_name("Payroll"), SP, &[LOC.to_string()]);
            v["id"] = serde_json::json!("pol-1");
            serde_json::from_value(v).unwrap()
        }

        #[test]
        fn lock_body_round_trips_as_a_report_only_lock() {
            let p = body_policy();
            assert_eq!(
                network_lock_for(std::slice::from_ref(&p), SP, G),
                NetworkLock::ReportOnly
            );
            let mut enabled = p.clone();
            enabled.state = Some("enabled".into());
            assert_eq!(
                network_lock_for(&[enabled.clone()], SP, G),
                NetworkLock::Enforced {
                    policy_ids: vec!["pol-1".into()]
                }
            );
            let mut disabled = p.clone();
            disabled.state = Some("disabled".into());
            for policy in [p, enabled, disabled] {
                assert!(
                    toolkit_lock_for(std::slice::from_ref(&policy), SP).is_some(),
                    "{:?}",
                    policy.state
                );
            }
            let v = lock_policy_body("n", SP, &[LOC.to_string()]);
            assert_eq!(v["state"], "enabledForReportingButNotEnforced");
            assert_eq!(
                v["conditions"]["clientAppTypes"],
                serde_json::json!(["all"])
            );
        }

        #[test]
        fn toolkit_lock_for_refuses_foreign_or_changed_policies() {
            let changed: [fn(&mut ConditionalAccessPolicy); 11] = [
                |p| p.display_name = Some("Someone's lock".into()),
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .client_applications
                        .as_mut()
                        .unwrap()
                        .include_service_principals
                        .push(OTHER_SP.into())
                },
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .client_applications
                        .as_mut()
                        .unwrap()
                        .include_service_principals = vec!["ServicePrincipalsInMyTenant".into()]
                },
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .locations
                        .as_mut()
                        .unwrap()
                        .include_locations = vec!["AllTrusted".into()]
                },
                |p| p.grant_controls.as_mut().unwrap().built_in_controls = vec!["mfa".into()],
                |p| {
                    p.conditions.as_mut().unwrap().service_principal_risk_levels =
                        vec!["high".into()]
                },
                // "Unbreak it for now" edits that leave the lock blocking nothing.
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .client_applications
                        .as_mut()
                        .unwrap()
                        .exclude_service_principals = vec![SP.into()]
                },
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .applications
                        .as_mut()
                        .unwrap()
                        .exclude_applications = vec![G.into()]
                },
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .client_applications
                        .as_mut()
                        .unwrap()
                        .service_principal_filter = Some(crate::models::CaApplicationFilter {
                        mode: Some("exclude".into()),
                        rule: Some("x".into()),
                    })
                },
                |p| {
                    p.grant_controls
                        .as_mut()
                        .unwrap()
                        .built_in_controls
                        .push("mfa".into())
                },
                |p| {
                    p.conditions
                        .as_mut()
                        .unwrap()
                        .locations
                        .as_mut()
                        .unwrap()
                        .exclude_locations
                        .push("All".into())
                },
            ];
            for (i, change) in changed.iter().enumerate() {
                let mut p = body_policy();
                change(&mut p);
                assert!(toolkit_lock_for(&[p], SP).is_none(), "case {i}");
            }
            // The SP compare is case-insensitive.
            assert!(toolkit_lock_for(&[body_policy()], &SP.to_uppercase()).is_some());
        }

        #[test]
        fn parse_cidr_table() {
            type Case<'a> = (&'a str, Result<(bool, &'a str), CidrError>);
            let cases: [Case<'_>; 10] = [
                ("10.0.0.0/8", Ok((false, "10.0.0.0/8"))),
                // Stored in canonical form, so a retried create matches (B2b).
                ("10.0.0.0/+8", Ok((false, "10.0.0.0/8"))),
                ("10.0.0.0/08", Ok((false, "10.0.0.0/8"))),
                ("2001:DB8:0:0::/32", Ok((true, "2001:db8::/32"))),
                (" 2001:db8::/32 ", Ok((true, "2001:db8::/32"))),
                ("0.0.0.0/0", Err(CidrError::PrefixZero)),
                ("::/0", Err(CidrError::PrefixZero)),
                ("10.0.0.0/33", Err(CidrError::Malformed)),
                ("10.0.0.0", Err(CidrError::Malformed)),
                ("nope/8", Err(CidrError::Malformed)),
            ];
            for (input, want) in cases {
                let got = parse_cidr(input);
                assert_eq!(
                    got.as_ref().map(|(v6, t)| (*v6, t.as_str())),
                    want.as_ref().map(|(v6, t)| (*v6, *t)),
                    "{input}"
                );
            }
        }

        #[test]
        fn lock_display_name_caps_at_256() {
            assert_eq!(
                lock_display_name("Payroll"),
                format!("{TOOLKIT_LOCK_PREFIX}Payroll")
            );
            let long = "é".repeat(400);
            let name = lock_display_name(&long);
            assert!(name.chars().count() <= 256);
            assert!(name.starts_with(TOOLKIT_LOCK_PREFIX));
        }
    }
}
