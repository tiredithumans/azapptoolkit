//! Unified Security workbench.
//!
//! One posture strip (read-only severity counts + Run / Cancel / Export /
//! progress / consent — the single owner of the audit-run lifecycle via
//! `AuditController`) above six co-equal sub-tabs: **Findings** (grouped,
//! remediation-centric — the default), **All apps** (the ranked score table),
//! and the four inventory lenses (Credential expiry, SSO certificates,
//! Delegated grants, Application permissions) — each lens an `AuditDashboard`
//! over its own dataset, with its own facets + `SavedViews`. The
//! controller is constructed once here and provided via context so both audit
//! panes read the same scan; the strip's counts are display-only — filtering
//! happens inside the panes (this view retired the old triple-control setup:
//! severity TabBar + finding-chip drawer + clickable scorecard all driving the
//! same two signals).
//!
//! Sub-panes are **keep-alive** (mounted on first visit, then toggled by CSS
//! `display`) so switching never tears down the audit's scan result or refetches
//! a lens — mirroring the main shell's view keep-alive.

use std::collections::HashSet;

use azapptoolkit_core::audit::PostureCounts;
use leptos::prelude::*;

use crate::bindings::audit::{DIRECTORY_ROLES_UNREAD, risky_principals_unmatched};
use crate::components::export_menu::ExportMenu;
use crate::components::ui::{
    Button, ButtonAppearance, Callout, DetailLoadError, ProgressBar, SectionHeader, Spinner,
    TabBar, TabBarItem,
};
use crate::state::{SecurityTab, use_session};
use crate::util::{TimeAgo, keep_alive, time_ago};
use crate::views::app_permission_grants_view::AppPermissionGrantsView;
use crate::views::audit_view::{AuditAppsPane, AuditController, FindingsPane};
use crate::views::consent_grants_view::ConsentGrantsView;
use crate::views::credentials_dashboard::CredentialsDashboard;
use crate::views::sso_certificates_dashboard::SsoCertificatesDashboard;

#[component]
pub fn SecurityView() -> impl IntoView {
    let session = use_session();
    let sub = session.security_tab;

    // One controller for the whole workbench: the strip runs/cancels/exports,
    // both audit panes read the same scan via context.
    let ctrl = AuditController::new(session);
    provide_context(ctrl);

    // The two audit panes share one selection set; switching between them
    // clears it so a Findings-group selection can't silently feed the All-apps
    // bar's action set (and vice versa).
    Effect::new(move |prev: Option<String>| {
        let cur = sub.get();
        if let Some(prev) = prev
            && prev != cur
        {
            session.clear_audit_selection();
        }
        cur
    });

    // Insert-only latch of visited panes, seeded with the active one so the
    // first pane mounts immediately and is grown as the user switches.
    let visited = RwSignal::new(HashSet::from([sub.get_untracked()]));
    Effect::new(move |_| {
        let v = sub.get();
        visited.update(|set| {
            set.insert(v);
        });
    });

    let tabs: Vec<TabBarItem> = SecurityTab::ALL
        .iter()
        .map(|t| TabBarItem {
            value: t.value(),
            label: t.label(),
        })
        .collect();
    // One keep-alive pane per tab. The `match` is exhaustive on purpose: a
    // new `SecurityTab` variant gets its tab from `ALL` and refuses to compile
    // until it has a pane here too.
    let panes: Vec<_> = SecurityTab::ALL
        .iter()
        .map(|tab| {
            let tab = *tab;
            keep_alive(sub, visited, tab.value(), move || match tab {
                SecurityTab::Findings => view! { <FindingsPane /> }.into_any(),
                SecurityTab::Apps => view! { <AuditAppsPane /> }.into_any(),
                SecurityTab::Credentials => view! { <CredentialsDashboard /> }.into_any(),
                SecurityTab::SsoCertificates => view! { <SsoCertificatesDashboard /> }.into_any(),
                SecurityTab::Grants => view! { <ConsentGrantsView /> }.into_any(),
                SecurityTab::AppPermissions => view! { <AppPermissionGrantsView /> }.into_any(),
            })
        })
        .collect();

    view! {
        <div class="security-view">
            <TabBar label="Security sections" selected=sub items=tabs />
            // The strip is the AUDIT's: its counts, its age, Run audit and its
            // export. It sat above all six tabs, so the four inventory lenses
            // (which read their own data, not the scan) opened under ~200px of
            // someone else's header and a second Export button. Hidden there,
            // not unmounted: the controller's effects and a running scan's
            // progress live in it.
            <div style:display=move || {
                let tab = sub.get();
                if tab == SecurityTab::Findings.value() || tab == SecurityTab::Apps.value() {
                    "contents"
                } else {
                    "none"
                }
            }>
                <PostureStrip />
            </div>
            {panes}
        </div>
    }
}

/// The workbench header: title, Run/Cancel/Export actions, read-only severity
/// summary, scan progress (+ rate-limit notice), scan/export messages, and the
/// AuditLog.Read.All consent prompt. Owns no filter state — counts here are
/// informational; drilling happens in the panes.
#[component]
fn PostureStrip() -> impl IntoView {
    let ctrl = expect_context::<AuditController>();
    let scanning = ctrl.scanning;
    let progress = ctrl.progress;
    let peak_cap = ctrl.peak_cap;

    view! {
        <div class="posture-strip">
            <SectionHeader title="Security".to_string() />
            // One line: the severity counts, how old they are, and the audit's
            // actions. These were three stacked bands (a header row for the
            // buttons, the tiles, the age), above every tab.
            <div class="posture-strip__bar">
                {move || {
                    ctrl.posture
                        .get()
                        .map(|c: PostureCounts| {
                            view! {
                                <div class="posture-strip__counts dash-metrics">
                                    {metric_box(c.critical, "Critical", "danger")}
                                    {metric_box(c.high, "High", "danger")}
                                    {metric_box(c.medium, "Medium", "warning")}
                                    {metric_box(c.low, "Low", "muted")}
                                </div>
                            }
                        })
                }}
                // How old the counts above are. The run cache is in-process with a
                // 60-minute TTL, so a scan an operator is about to act on can be an
                // hour stale with nothing on screen saying so; the exact stamp
                // hangs off the title for a change ticket that has to cite it.
                {move || {
                    ctrl.result
                        .with(|r| r.as_ref().and_then(|r| r.completed_at.clone()))
                        .and_then(|ts| time_ago(&ts))
                        .map(|TimeAgo { relative, exact }| {
                            view! {
                                <p class="muted posture-strip__age" title=exact>
                                    {format!("Scanned {relative}")}
                                </p>
                            }
                        })
                }}
                <div class="posture-strip__actions">
                    <Button
                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                        on_click=Box::new(move |_| ctrl.run())
                        disabled=Signal::derive(move || scanning.get())
                    >
                        {move || {
                            if scanning.get() {
                                view! { <Spinner /> }
                                    .into_any()
                            } else {
                                view! { "Run audit" }.into_any()
                            }
                        }}
                    </Button>
                    <Show when=move || scanning.get() fallback=|| view! { <></> }>
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                            on_click=Box::new(move |_| ctrl.cancel())
                        >
                            "Cancel"
                        </Button>
                    </Show>
                    <ExportMenu
                        disabled=Signal::derive(move || {
                            ctrl.exporting.get() || ctrl.result.with(|r| r.is_none())
                        })
                        on_select=Callback::new(move |fmt| ctrl.export(fmt))
                        options=vec![
                            ("csv", "Export as CSV…"),
                            ("json", "Export as JSON…"),
                            ("html", "Export as HTML…"),
                        ]
                    />
                </div>
            </div>
            {move || {
                progress
                    .get()
                    .map(|p| {
                        let pct = if p.total > 0 {
                            (p.done as f64) / (p.total as f64)
                        } else {
                            0.0
                        };
                        let cap = p.in_flight_cap;
                        // `total == 0` is a PHASE, not a fraction: the app
                        // count is not known until the tenant-wide prefetch
                        // (the longest part of a large run) lands, and
                        // "0 / 0 apps" read as a stalled scan.
                        let status = if p.total == 0 {
                            let label = p
                                .current_app
                                .unwrap_or_else(|| "Preparing the scan…".to_string());
                            view! { <span class="ui-text">{label}</span> }.into_any()
                        } else {
                            view! {
                                <span class="ui-text">
                                    {format!(
                                        "{} / {} apps  (cap: {}{})",
                                        p.done,
                                        p.total,
                                        cap,
                                        if p.cancelled { ", cancelled" } else { "" },
                                    )}
                                </span>
                                {p.current_app.map(|n| view! { <span class="ui-text">{n}</span> })}
                            }
                                .into_any()
                        };
                        view! {
                            <div class="audit-progress">
                                <ProgressBar value=Signal::derive(move || pct) />
                                {status}
                                <Show when=move || cap < peak_cap.get()>
                                    <p class="audit-progress__notice" role="status">
                                        "Microsoft Graph is rate-limiting this scan, so it's automatically slowing down to recover. It will still complete — large tenants just take longer."
                                    </p>
                                </Show>
                            </div>
                        }
                    })
            }}
            {move || {
                ctrl.scan_error
                    .get()
                    .map(|e| {
                        view! {
                            <DetailLoadError
                                error=e
                                on_retry=Callback::new(move |()| ctrl.run())
                            />
                        }
                    })
            }}
            // A cancelled scan leaves an arbitrary PREFIX of the tenant scored,
            // and every number on this workbench — the counts above, the findings
            // groups, each "Fix all N" — is computed over that prefix. On a
            // security-posture surface an unmarked partial reads as an unmarked
            // false negative, so say so and keep saying it until the next run.
            {move || {
                ctrl.result
                    .with(|r| {
                        r.as_ref()
                            .filter(|r| r.cancelled)
                            .map(|r| (r.items.len(), r.total_apps))
                    })
                    .map(|(scored, total)| {
                        view! {
                            <Callout tone="warn">
                                {format!(
                                    "This scan was cancelled early — {scored} of {total} principals were scored. Everything below covers only those; re-run for full coverage.",
                                )}
                            </Callout>
                        }
                    })
            }}
            // A truncated run is the same prefix problem from the other side:
            // the tenant holds more app registrations than one run scores, so
            // the counts, groups and every "Fix all N" cover only an arbitrary
            // prefix. Unconditional (unlike the Findings pane's empty-state
            // variant), independent of the cancelled notice (both can hold),
            // and worded exactly as the export's `coverage_sentences`.
            {move || {
                ctrl.result
                    .with(|r| r.as_ref().is_some_and(|r| r.truncated))
                    .then(|| {
                        view! {
                            <Callout tone="warn">
                                "The tenant holds more app registrations than one run scores, so this scan covered an arbitrary prefix of them. This is not an all-clear, and re-running will not extend it."
                            </Callout>
                        }
                    })
            }}
            // A run whose tenant-wide reads partly failed under-reports risk,
            // and every other signal on this workbench looks identical to a
            // clean scan. Unconditional (not folded into the Findings pane's
            // no-findings case): the dangerous outcome is a run that DOES show
            // findings while silently omitting whole categories of them. On the
            // strip so both audit panes carry it.
            {move || {
                let gaps = ctrl
                    .result
                    .with(|r| r.as_ref().map(|r| r.degraded.clone()).unwrap_or_default());
                (!gaps.is_empty())
                    .then(|| {
                        view! {
                            <Callout tone="warn">
                                // Deliberately not "reached every application":
                                // `PerPrincipalScoring` is exactly the gap where
                                // it did not, so a lede claiming full coverage
                                // would contradict the item below it.
                                <p class="posture-strip__degraded-lede">
                                    "Part of this scan could not run — treat the results as incomplete and re-run."
                                </p>
                                <ul class="posture-strip__degraded-list">
                                    {gaps
                                        .into_iter()
                                        .map(|g| view! { <li>{g.description()}</li> })
                                        .collect_view()}
                                </ul>
                            </Callout>
                        }
                    })
            }}
            // Principals Identity Protection flags that no row can show. Not a
            // coverage gap (the run is complete and cached), but nothing below
            // mentions them, so the strip does, above both panes and whatever
            // else the run found. The same sentence the export carries.
            {move || {
                ctrl.result
                    .with(|r| {
                        r.as_ref()
                            .and_then(|r| risky_principals_unmatched(r.unmatched_risky_principals))
                    })
                    .map(|line| view! { <Callout tone="warn">{line}</Callout> })
            }}
            // Microsoft Graph refused the directory-role read, so nobody was
            // checked for an admin role: no gap (a re-run with this account
            // changes nothing), but a Global Administrator would look clean.
            {move || {
                ctrl.result
                    .with(|r| r.as_ref().is_some_and(|r| r.directory_roles_unavailable))
                    .then(|| view! { <Callout tone="warn">{DIRECTORY_ROLES_UNREAD}</Callout> })
            }}
            // AuditLog.Read.All consent prompt — the sign-in activity report
            // (behind the Unused finding) needs it. Offered when the last run
            // found it un-consented; granting re-runs the audit.
            {move || {
                ctrl.consent_needed
                    .get()
                    .then(|| {
                        view! {
                            <Callout tone="warn">
                                "Unused-app detection needs the AuditLog.Read.All permission (it reads each app's last sign-in). Grant consent to enable it — requires a Global Reader / Security Reader / Reports Reader role and Entra ID P1 or P2."
                                <div class="actions-row">
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                        on_click=Box::new(move |_| ctrl.grant_reports_consent())
                                        disabled=Signal::derive(move || scanning.get())
                                    >
                                        "Grant consent & re-run"
                                    </Button>
                                </div>
                            </Callout>
                        }
                    })
            }}
        </div>
    }
}

/// One read-only severity count. Zero counts render muted; non-zero use the
/// tone colour. Deliberately NOT clickable — the strip summarizes, the panes
/// filter (the old clickable scorecard doubled the panes' own controls).
fn metric_box(n: usize, label: &'static str, tone: &'static str) -> impl IntoView {
    let num_class = if n == 0 {
        "dash-metric__num".to_string()
    } else {
        format!("dash-metric__num dash-metric__num--{tone}")
    };
    view! {
        <div class="dash-metric dash-metric--box">
            <span class=num_class>{n}</span>
            <span class="dash-metric__label">{label}</span>
        </div>
    }
}
