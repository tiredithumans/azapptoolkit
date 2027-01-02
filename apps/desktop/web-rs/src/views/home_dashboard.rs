//! Home dashboard — the post-sign-in landing surface. A tenant inventory
//! (App Registrations, Enterprise apps, Managed identities) plus tenant health
//! at a glance (credential expiry + security posture). Each card loads
//! independently so the page renders immediately, and each asks the backend
//! for its counts rather than the rows behind them: the cards show a dozen
//! numbers, and decoding four tenant-wide lists in the webview to count them
//! (again on every reload bump, since Home stays mounted) was the launch's
//! heaviest frontend work.

use azapptoolkit_core::audit::RiskLevel;
use leptos::prelude::*;

use crate::bindings::audit::{CachedAuditSummary, DIRECTORY_ROLES_UNREAD};
use crate::bindings::consent::TenantConsentPostureDto;
use crate::bindings::{
    applications, audit, consent, credentials, enterprise_application, managed_identity,
};
use crate::components::icon::{Icon, IconName};
use crate::components::ui::{
    Button, ButtonAppearance, Callout, DetailLoadError, SectionHeader, SkeletonCard, read_failed,
};
use crate::state::{ActiveView, SecurityTab, Session, use_session};
use crate::util::{TimeAgo, count_noun, time_ago};
use crate::views::audit_view::{ranked_actionable_findings, tone};

#[component]
pub fn HomeDashboard() -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    // Shared retry trigger for the inventory cards: a failed card keeps its
    // error (not a silent empty card) and renders a Retry button that bumps
    // this to refetch all four.
    let reload = RwSignal::new(0u32);

    let apps = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        // Same keep-alive reasoning as `cached_audit` below: the dashboard stays
        // mounted, so without this bump a bulk delete/create elsewhere leaves
        // the inventory count showing its pre-mutation value.
        let _ = session.apps_reload.get();
        async move {
            match tenant {
                Some(t) => Some(applications::get_app_registration_counts(&t.tenant_id).await),
                None => None,
            }
        }
    });

    let enterprise = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        let _ = session.enterprise_apps_reload.get();
        async move {
            match tenant {
                Some(t) => {
                    Some(enterprise_application::get_enterprise_app_counts(&t.tenant_id).await)
                }
                None => None,
            }
        }
    });

    let managed = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        async move {
            match tenant {
                Some(t) => Some(managed_identity::get_managed_identity_counts(&t.tenant_id).await),
                None => None,
            }
        }
    });

    let creds = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        // Credential expirations are derived from the app registrations, and the
        // backend busts them transitively via `invalidate_app_lists` — so this
        // card follows the same bump as `apps`.
        let _ = session.apps_reload.get();
        async move {
            match tenant {
                Some(t) => Some(credentials::get_credential_health_counts(&t.tenant_id).await),
                None => None,
            }
        }
    });

    let cached_audit = LocalResource::new(move || {
        let tenant = tenant.get();
        // Refetch after an audit run: this dashboard stays mounted across view
        // switches (keep-alive panes), so without tracking this bump the tile
        // would keep its first value (e.g. "No audit has been run yet").
        // The counts-only summary, never the run: the card shows a dozen
        // numbers, and the run is up to 10k scored principals the Security
        // view already holds its own copy of.
        let _ = session.audit_reload.get();
        async move {
            match tenant {
                Some(t) => audit::get_cached_audit_summary(&t.tenant_id)
                    .await
                    .map_err(|e| read_failed("the last audit", e)),
                None => Ok(None),
            }
        }
    });

    // Tenant consent posture (F274): mount-time tenant config, deliberately NOT
    // riding `audit_reload` — it is not run-derived — and served by its own
    // Suspense so the posture counts never wait on a live Graph read. A failed
    // read is `None` and renders nothing (the command never errors); unknown
    // fields render nothing too.
    let consent_posture = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        async move {
            match tenant {
                Some(t) => consent::get_tenant_consent_posture(&t.tenant_id).await.ok(),
                None => None,
            }
        }
    });

    view! {
        <main class="dashboard">
            <SectionHeader title="Home".to_string() />
            <div class="dash-grid">
                <section class="dash-card">
                    <h3 class="dash-card__title">
                        <Icon name=IconName::AppWindow size=18 />
                        "App Registrations"
                    </h3>
                    <Suspense fallback=card_skeleton>
                        {move || Suspend::new(async move {
                            match apps.await {
                                Some(Ok(counts)) => {
                                    let applications::AppRegistrationCounts {
                                        total,
                                        with_secrets,
                                        with_certs,
                                    } = counts;
                                    view! {
                                        <span class="dash-card__count">{total}</span>
                                        <div class="dash-metrics">
                                            // Drill into the App Registrations
                                            // chip of the same name.
                                            {metric_link(
                                                with_secrets,
                                                "With secrets",
                                                "muted",
                                                move || session.open_apps_with_facet("secrets"),
                                            )}
                                            {metric_link(
                                                with_certs,
                                                "With certs",
                                                "muted",
                                                move || session.open_apps_with_facet("certs"),
                                            )}
                                        </div>
                                        <div class="dash-card__actions">
                                            <Button
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Secondary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.set_view(ActiveView::Apps)
                                                })
                                            >
                                                "View app registrations"
                                            </Button>
                                            <Button
                                                class="btn-icon-label"
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Primary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.set_view(ActiveView::Apps);
                                                    session.open_create_app();
                                                })
                                            >
                                                <Icon name=IconName::Plus size=16 />
                                                "New app registration"
                                            </Button>
                                        </div>
                                    }
                                        .into_any()
                                }
                                Some(Err(e)) => {
                                    view! {
                                        <DetailLoadError
                                            error=e
                                            on_retry=Callback::new(move |_| reload.update(|n| *n += 1))
                                        />
                                    }
                                        .into_any()
                                }
                                None => {
                                    view! {
                                        <span class="ui-text">"Couldn't load app registrations for this tenant."</span>
                                    }
                                        .into_any()
                                }
                            }
                        })}
                    </Suspense>
                </section>

                <section class="dash-card">
                    <h3 class="dash-card__title">
                        <Icon name=IconName::Building size=18 />
                        "Enterprise Applications"
                    </h3>
                    <Suspense fallback=card_skeleton>
                        {move || Suspend::new(async move {
                            match enterprise.await {
                                Some(Ok(counts)) => {
                                    let enterprise_application::EnterpriseAppCounts {
                                        total,
                                        disabled,
                                        foreign,
                                    } = counts;
                                    view! {
                                        <span class="dash-card__count">{total}</span>
                                        <div class="dash-metrics">
                                            {metric_link(
                                                disabled,
                                                "Disabled",
                                                "warning",
                                                move || session.open_enterprise_with_facet("disabled"),
                                            )}
                                            {metric_link(
                                                foreign,
                                                "Foreign tenant",
                                                "warning",
                                                move || session.open_enterprise_with_facet("foreign"),
                                            )}
                                        </div>
                                        <div class="dash-card__actions">
                                            <Button
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Secondary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.set_view(ActiveView::EnterpriseApps)
                                                })
                                            >
                                                "View enterprise apps"
                                            </Button>
                                            <Button
                                                class="btn-icon-label"
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Primary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.set_view(ActiveView::EnterpriseApps);
                                                    session.open_new_app_chooser();
                                                })
                                            >
                                                <Icon name=IconName::Plus size=16 />
                                                "New application"
                                            </Button>
                                        </div>
                                    }
                                        .into_any()
                                }
                                Some(Err(e)) => {
                                    view! {
                                        <DetailLoadError
                                            error=e
                                            on_retry=Callback::new(move |_| reload.update(|n| *n += 1))
                                        />
                                    }
                                        .into_any()
                                }
                                None => {
                                    view! {
                                        <span class="ui-text">"Couldn't load enterprise applications for this tenant."</span>
                                    }
                                        .into_any()
                                }
                            }
                        })}
                    </Suspense>
                </section>

                <section class="dash-card">
                    <h3 class="dash-card__title">
                        <Icon name=IconName::Server size=18 />
                        "Managed Identities"
                    </h3>
                    <Suspense fallback=card_skeleton>
                        {move || Suspend::new(async move {
                            match managed.await {
                                Some(Ok(counts)) => {
                                    let managed_identity::ManagedIdentityCounts {
                                        total,
                                        system_assigned: system,
                                        user_assigned: user,
                                    } = counts;
                                    view! {
                                        <span class="dash-card__count">{total}</span>
                                        <div class="dash-metrics">
                                            {metric_link(
                                                system,
                                                "System-assigned",
                                                "neutral",
                                                move || {
                                                    session.open_managed_identities_with_facet("system")
                                                },
                                            )}
                                            {metric_link(
                                                user,
                                                "User-assigned",
                                                "neutral",
                                                move || {
                                                    session.open_managed_identities_with_facet("user")
                                                },
                                            )}
                                        </div>
                                        <div class="dash-card__actions">
                                            <Button
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Secondary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.set_view(ActiveView::ManagedIdentities)
                                                })
                                            >
                                                "View managed identities"
                                            </Button>
                                        </div>
                                    }
                                        .into_any()
                                }
                                Some(Err(e)) => {
                                    view! {
                                        <DetailLoadError
                                            error=e
                                            on_retry=Callback::new(move |_| reload.update(|n| *n += 1))
                                        />
                                    }
                                        .into_any()
                                }
                                None => {
                                    view! {
                                        <span class="ui-text">"Couldn't load managed identities for this tenant."</span>
                                    }
                                        .into_any()
                                }
                            }
                        })}
                    </Suspense>
                </section>

                <section class="dash-card dash-card--compact">
                    <h3 class="dash-card__title">"Credential health"</h3>
                    <Suspense fallback=card_skeleton>
                        {move || Suspend::new(async move {
                            match creds.await {
                                Some(Ok(counts)) => {
                                    let credentials::CredentialHealthCounts {
                                        expired,
                                        within_critical: soon,
                                        within_warning: m30,
                                    } = counts;
                                    view! {
                                        <div class="dash-metrics">
                                            {metric_link(
                                                expired,
                                                "Expired",
                                                "danger",
                                                move || session.open_credentials_with_facet("expired"),
                                            )}
                                            {metric_link(
                                                soon,
                                                "≤ 7 days",
                                                "danger",
                                                move || session.open_credentials_with_facet("7"),
                                            )}
                                            {metric_link(
                                                m30,
                                                "≤ 30 days",
                                                "warning",
                                                move || session.open_credentials_with_facet("30"),
                                            )}
                                        </div>
                                        <div class="dash-card__actions">
                                            <Button
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Secondary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.open_security(SecurityTab::Credentials)
                                                })
                                            >
                                                "View credentials"
                                            </Button>
                                        </div>
                                    }
                                        .into_any()
                                }
                                Some(Err(e)) => {
                                    view! {
                                        <DetailLoadError
                                            error=e
                                            on_retry=Callback::new(move |_| reload.update(|n| *n += 1))
                                        />
                                    }
                                        .into_any()
                                }
                                None => {
                                    view! {
                                        <span class="ui-text">"Couldn't load credential data for this tenant."</span>
                                    }
                                        .into_any()
                                }
                            }
                        })}
                    </Suspense>
                </section>

                // Two columns wide: it holds the page's longest content (the
                // consent note and the ranked findings), which a one-column card
                // truncated while the slot beside it sat empty.
                <section class="dash-card dash-card--wide">
                    <h3 class="dash-card__title">"Security posture"</h3>
                    // The consent-posture note sits ABOVE the run-derived counts
                    // and outside their Suspense: it answers "how did this tenant
                    // get these grants" (tenant config, live read at mount), not
                    // "what did the scan find". An unreachable Graph must not
                    // delay or alter the counts.
                    <Suspense fallback=move || view! { <></> }>
                        {move || Suspend::new(async move {
                            match consent_posture.await {
                                Some(p) if p.available => {
                                    consent_posture_note(&p).into_any()
                                }
                                _ => ().into_any(),
                            }
                        })}
                    </Suspense>
                    <Suspense fallback=card_skeleton>
                        {move || Suspend::new(async move {
                            match cached_audit.await {
                                // Not "No audit run": whether there is one is
                                // what the failed read could not tell.
                                Err(e) => {
                                    view! {
                                        <DetailLoadError
                                            error=e
                                            on_retry=Callback::new(move |()| cached_audit.refetch())
                                        />
                                    }
                                        .into_any()
                                }
                                Ok(Some(r)) => {
                                    // Counted by the backend with core's
                                    // `posture_counts` — the function the
                                    // Security workbench's posture strip runs
                                    // over its own copy — so the numbers here
                                    // and there can never disagree.
                                    let c = r.posture;
                                    // Ranked with the workbench Findings pane's
                                    // own ordering (imported, not re-hardcoded)
                                    // so the card rhymes with what it opens.
                                    // Only the findings the card drills into;
                                    // zero-count ones are dropped.
                                    let findings: Vec<_> = ranked_actionable_findings(|key| {
                                            card_lists(key).then(|| r.finding_tally(key)).flatten()
                                        })
                                        .into_iter()
                                        .map(|(key, title, worst, n)| {
                                            finding_row(n, title, worst, key, session)
                                        })
                                        .collect();
                                    // The card lists the widest-reaching findings
                                    // only, so it says how many kinds it left out.
                                    let unlisted = unlisted_findings(&r);
                                    // Flagged principals the counts can't show:
                                    // said here too, and the card never calls
                                    // the tenant healthy over them.
                                    let unmatched = audit::risky_principals_unmatched(
                                        r.unmatched_risky_principals,
                                    );
                                    // The severity counts too, so that a rule
                                    // this card doesn't list can't put "High 1"
                                    // above "the tenant looks healthy".
                                    let clean = findings.is_empty()
                                        && (c.critical, c.high, c.medium) == (0, 0, 0)
                                        && unmatched.is_none();
                                    view! {
                                        // Severity row up top — large, box geometry,
                                        // still clickable drills.
                                        <div class="dash-metrics posture-severities">
                                            {metric_link(
                                                c.critical,
                                                "Critical",
                                                "danger",
                                                move || session.open_posture_with_facet("critical"),
                                            )}
                                            {metric_link(
                                                c.high,
                                                "High",
                                                "danger",
                                                move || session.open_posture_with_facet("high"),
                                            )}
                                            {metric_link(
                                                c.medium,
                                                "Medium",
                                                "warning",
                                                move || session.open_posture_with_facet("medium"),
                                            )}
                                        </div>
                                        // Directly under the counts, because it
                                        // qualifies them: the run cache is
                                        // in-process with a 60-minute TTL, so
                                        // this card presented an hour-old scan
                                        // exactly like one that just finished
                                        // while every number on it is something
                                        // an operator acts on. The exact stamp
                                        // hangs off the title for a change
                                        // ticket that has to cite it.
                                        {r
                                            .completed_at
                                            .as_deref()
                                            .and_then(time_ago)
                                            .map(|TimeAgo { relative, exact }| {
                                                view! {
                                                    <p class="muted" title=exact>
                                                        {format!("Scanned {relative}")}
                                                    </p>
                                                }
                                            })}
                                        {
                                            // Tenant credential-lifetime posture (F260/F270),
                                            // riding the cached run: this card and the audit's
                                            // per-app advice read the SAME pair decided at run
                                            // time, so they cannot disagree after an hour-old
                                            // cache serves both. Rendered only when the policy
                                            // is knowable — `credential_policy_available` is
                                            // false when Policy.Read.All was absent, and
                                            // available-but-capless renders nothing either:
                                            // neither unknown nor "no cap enforced" belongs on
                                            // the posture strip, which qualifies findings.
                                            r
                                                .credential_policy_available
                                                .then_some(r.credential_policy_max_days)
                                                .flatten()
                                                .map(|cap| {
                                                    view! {
                                                        <p class="muted">
                                                            {format!(
                                                                "Tenant policy caps secret lifetimes at {cap} days."
                                                            )}
                                                        </p>
                                                    }
                                                })
                                        }
                                        {unmatched
                                            .map(|line| view! { <Callout tone="warn">{line}</Callout> })}
                                        // A run that never looked for admin
                                        // roles can't call the tenant healthy.
                                        {r
                                            .directory_roles_unavailable
                                            .then(|| {
                                                view! { <p class="muted">{DIRECTORY_ROLES_UNREAD}</p> }
                                            })}
                                        // Ranked "Top findings" list below.
                                        {(clean && !r.directory_roles_unavailable)
                                            .then(|| {
                                                view! {
                                                    <p class="muted">
                                                        "No priority findings — the tenant looks healthy."
                                                    </p>
                                                }
                                            })}
                                        <div class="posture-findings">{findings}</div>
                                        {(unlisted > 0)
                                            .then(|| {
                                                view! {
                                                    <p class="muted">
                                                        {format!(
                                                            "Plus {} in the security audit.",
                                                            count_noun(
                                                                unlisted,
                                                                "other kind of finding",
                                                                "other kinds of finding",
                                                            ),
                                                        )}
                                                    </p>
                                                }
                                            })}
                                        <div class="dash-card__actions">
                                            <Button
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Secondary
                                                })
                                                on_click=Box::new(move |_| {
                                                    session.open_security(SecurityTab::Findings)
                                                })
                                            >
                                                "Open security audit"
                                            </Button>
                                        </div>
                                    }
                                        .into_any()
                                }
                                Ok(None) => {
                                    view! {
                                        // NOT "no audit has been run yet": the
                                        // run cache is in-process with a 60-minute
                                        // TTL, so this is what an operator sees
                                        // after every relaunch and after any
                                        // hour-long gap — a tenant audited daily
                                        // for a year lands here every morning.
                                        <span class="ui-text">"No audit run in this session."</span>
                                        <div class="dash-card__actions">
                                            <Button
                                                appearance=Signal::derive(|| {
                                                    ButtonAppearance::Primary
                                                })
                                                on_click=Box::new(move |_| {
                                                    // One click, not two: trip the
                                                    // one-shot flag the audit
                                                    // controller consumes on
                                                    // arrival so the scan starts
                                                    // itself. Navigating alone
                                                    // left the operator to find
                                                    // and press "Run audit" again.
                                                    session.tenant_ui.pending_audit_run.set(true);
                                                    session.open_security(SecurityTab::Findings);
                                                })
                                            >
                                                "Run a security audit"
                                            </Button>
                                        </div>
                                    }
                                        .into_any()
                                }
                            }
                        })}
                    </Suspense>
                </section>
            </div>
        </main>
    }
}

/// Loading placeholder for a dashboard card — a big count block plus two metric
/// lines, matching the card's loaded geometry (skeletons for content regions;
/// spinners are reserved for in-button busy affordances).
fn card_skeleton() -> impl IntoView {
    view! { <SkeletonCard /> }
}

/// Whether the card lists a finding — `false` for the ones it doesn't drill
/// into (redundant / delegated / external exposure / no-local-app), so they're
/// dropped from the ranked list. The two unconfinable-reach groups are listed:
/// an app that reaches every mailbox or site must not leave the card reading
/// "the tenant looks healthy" — and neither may the org-wide Files finding,
/// which describes the same kind of blind tenant-wide reach, nor an app that
/// is a tenant-wide admin, has a credential of its own nobody sees or is
/// flagged by Identity Protection. An admin role limited to an admin unit is
/// left out on purpose: the card is about reach across the tenant, and that role
/// stops at its unit's members. The tier 0 one still rates its app Medium, which
/// keeps the healthy line off. A single write role rates Low, so the healthy
/// line can show over it. The counts themselves come from the summary's
/// `PostureCounts`, the one shared source, so the card and the Security
/// workbench can't disagree.
fn card_lists(key: &str) -> bool {
    matches!(
        key,
        "expired"
            | "orgwide_mailbox"
            | "legacy_mailbox_scope"
            | "unscopable_legacy_mailbox"
            | "unconfinable_orgwide"
            | "orgwide_sharepoint"
            | "orgwide_files"
            | "high_risk_perms"
            | "privileged_directory_roles"
            | "direct_sp_credentials"
            | "risky_service_principal"
            | "ownership"
            | "unused"
    )
}

/// How many kinds of actionable finding the run holds that the card doesn't
/// list.
fn unlisted_findings(r: &CachedAuditSummary) -> usize {
    ranked_actionable_findings(|key| {
        let worst = r.worst.get(key)?;
        (!card_lists(key)).then_some((1, *worst))
    })
    .len()
}

/// The consent-posture note (F274) for one posture read. Mirrors the grants
/// view's header Callout but sized for the card. Whole-DTO contract: an absent
/// `default_user_role_consent_policies` is UNKNOWN — neither "consent is
/// restricted" nor "all clear" — so it renders nothing, exactly like the
/// credential-lifetime line's policy-unavailable case below it. The
/// recommended setup (user consent off, admin consent workflow on) also
/// renders nothing; only a confirmed-off workflow gets a muted line.
fn consent_posture_note(p: &TenantConsentPostureDto) -> impl IntoView {
    let Some(names) = p.default_user_role_consent_policies.as_ref() else {
        return ().into_any();
    };
    if !names.is_empty() {
        let mut text = format!(
            "Users in this tenant can approve apps' access to their own data without an admin \
             (consent policy: {}). Any per-user permission in the audit may have been granted \
             this way, not by an admin.",
            names.join(", ")
        );
        if p.risky_app_user_consent == Some(true) {
            text.push_str(" Users can also approve apps Microsoft flags as risky.");
        }
        return view! { <Callout tone="warn">{text}</Callout> }.into_any();
    }
    // User consent is off. With the admin consent workflow on, that is the
    // recommended setup and the card says nothing; an unknown workflow state
    // says nothing either. Only a confirmed-off workflow earns a line, as a
    // suggestion rather than a warning.
    if p.admin_consent_workflow_enabled != Some(false) {
        return ().into_any();
    }
    view! {
        <p class="muted">
            "Users can't approve apps on their own, and they can't ask an admin for approval \
             either: the admin consent workflow is off."
        </p>
    }
    .into_any()
}

/// One ranked "Top findings" line: tone dot · title · count · chevron, drilling
/// into the matching pre-filtered Security workbench pane. Rhymes with the
/// pane's finding-group header (reuses its `finding-group__tone--*` dot classes).
fn finding_row(
    n: usize,
    title: &'static str,
    worst: RiskLevel,
    key: &'static str,
    session: Session,
) -> impl IntoView {
    let tone = tone(worst);
    view! {
        <button
            type="button"
            class="posture-finding"
            title=format!("Show {title}")
            on:click=move |_| session.open_posture_with_facet(key)
        >
            // Named like the Findings pane's dot — colour alone said nothing
            // to a screen reader.
            <span
                class=format!("finding-group__tone finding-group__tone--{tone}")
                role="img"
                aria-label=format!("Worst: {}", worst.as_str())
            ></span>
            <span class="posture-finding__title">{title}</span>
            <span class=format!(
                "posture-finding__count posture-finding__count--{tone}",
            )>{n}</span>
            <Icon name=IconName::ChevronRight size=16 class="posture-finding__chevron" />
        </button>
    }
}

/// A clickable metric that drills into the matching pre-filtered list/facet
/// (`on_click` sets the destination facet + navigates). A zero count degrades to
/// a muted, non-interactive box — there's nothing to drill into — but keeps the
/// same geometry so it lines up with its clickable siblings in the row. Mirrors
/// the audit view's posture cards (`.audit-card`).
fn metric_link(
    n: usize,
    label: &'static str,
    tone: &'static str,
    on_click: impl Fn() + 'static,
) -> impl IntoView {
    if n == 0 {
        return view! {
            <div class="dash-metric dash-metric--box">
                <span class="dash-metric__num">{n}</span>
                <span class="dash-metric__label">{label}</span>
            </div>
        }
        .into_any();
    }
    let num_class = format!("dash-metric__num dash-metric__num--{tone}");
    view! {
        <button
            type="button"
            class="dash-metric dash-metric--link"
            title=format!("Show {label}")
            on:click=move |_| on_click()
        >
            <span class=num_class>{n}</span>
            <span class="dash-metric__label">{label}</span>
        </button>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use azapptoolkit_core::audit::{POSTURE_FINDING_KEYS, RiskLevel, UNCOUNTED_FINDING_KEYS};

    use super::{card_lists, ranked_actionable_findings};

    /// A new finding group must be listed on the card or left out here on
    /// purpose. The healthy line already needs every severity count at zero, so
    /// what a group left out can still hide is a finding on an app rated Low.
    #[test]
    fn every_actionable_finding_is_listed_on_home_or_left_out_on_purpose() {
        const LEFT_OUT: [&str; 11] = [
            "unused_credential",
            "redundant_perms",
            "granted_undeclared",
            "unscopable_privileged",
            "expired_grants",
            "orgwide_directory_write",
            "unit_limited_admin_roles",
            "disabled_by_microsoft",
            "external_exposure",
            "high_risk_delegated",
            "no_local_app",
        ];
        let all = ranked_actionable_findings(|_| Some((1, RiskLevel::Low)));
        assert!(all.len() > LEFT_OUT.len());
        for (key, ..) in &all {
            assert_ne!(card_lists(key), LEFT_OUT.contains(key), "{key}");
            // A listed finding without a count would never show.
            assert!(
                !card_lists(key) || POSTURE_FINDING_KEYS.contains(key),
                "{key}"
            );
        }
        for (key, ..) in &all {
            // Neither counted nor known as uncounted, it would turn up in the
            // audit without Home ever mentioning it.
            assert!(
                POSTURE_FINDING_KEYS.contains(key) || UNCOUNTED_FINDING_KEYS.contains(key),
                "{key}"
            );
        }
        for key in LEFT_OUT {
            assert!(all.iter().any(|(k, ..)| *k == key), "{key} is no group");
        }
    }
}
