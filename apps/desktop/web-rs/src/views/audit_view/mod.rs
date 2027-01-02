//! Security audit — the findings-first workbench's data modules and the
//! "All apps" pane.
//!
//! The workbench shell ([`crate::views::security_view::SecurityView`]) owns
//! the run lifecycle via `AuditController` (posture strip: run / cancel /
//! export / progress / consent) and hosts two audit panes over the same scan:
//! `FindingsPane` (grouped by finding, remediation-centric — the default)
//! and [`AuditAppsPane`] (this file: the ranked per-app table for search /
//! score triage, filtered by ONE severity control).

mod controller;
mod filter;
mod findings;
mod groups;
mod row;
mod sort;
mod unscopable_checklist;

pub(crate) use controller::AuditController;
pub(crate) use findings::FindingsPane;
pub(crate) use groups::{ranked_actionable_findings, tone};

use std::sync::Arc;

use azapptoolkit_core::audit::{AuditItem, AuditPrincipalKind, CredentialStatus, RiskLevel};
use leptos::prelude::*;

use crate::components::bulk_action_bar::{BulkAction, BulkActionBar};
use crate::components::icon::IconName;
use crate::components::select_all_bar::{RowCheck, SelectAllBar};
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, CopyableId, DetailLoadError, EmptyState,
    SearchInput, ShowMore, TabBar, TabBarItem, breakable,
};
use crate::constants::*;
use crate::hooks::use_debounced::use_debounced;
use crate::hooks::use_grid_keynav::use_grid_keynav;
use crate::state::use_session;
use crate::util::fmt_day;

use filter::filter_indices;
use row::AuditRowActions;
use sort::SortCol;

/// The All-apps pane's bulk set: the management actions only. Finding-paired
/// fixes live on the Findings pane's per-group bars (`groups::group_bulk_actions`),
/// and bulk admin consent is on no audit surface (pinned beside that catalog).
pub(super) const ALL_APPS_BULK_ACTIONS: [BulkAction; 2] =
    [BulkAction::RemoveExpired, BulkAction::Delete];

/// The ranked per-app audit table. Reads the shared scan from the
/// `AuditController` context; its one filter dimension is the severity
/// TabBar (`Session.tenant_ui.audit_severity`, so Home's Critical/High/Medium drills
/// seed it) intersected with the name/appId search. Finding-shaped filtering
/// and remediation grouping live in the Findings pane — this table's bulk bar
/// offers only the management set (Remove expired / Delete).
#[component]
pub fn AuditAppsPane() -> impl IntoView {
    let session = use_session();
    let ctrl = expect_context::<AuditController>();
    let result = ctrl.result;

    let severity = session.tenant_ui.audit_severity;
    let selection = session.tenant_ui.selected_audit_ids;
    let search = RwSignal::new(String::new());
    // Column sort: `None` keeps the backend's risk-ranked order. `Some((col,
    // desc))` sorts the filtered indices by that column.
    let sort: RwSignal<Option<(SortCol, bool)>> = RwSignal::new(None);

    let search_debounced = use_debounced(search.into(), LIST_FILTER_DEBOUNCE_MS);
    let total_items = ctrl.total_items;
    // Filter to row INDICES, not cloned items: a keystroke/facet click rescans
    // to a `Vec<usize>` (no `AuditItem` clones), and the renderer below clones
    // only the rows it actually draws.
    let filtered = Memo::new(move |_| {
        let sev = severity.get();
        let q = search_debounced.get().to_lowercase();
        let srt = sort.get();
        result.with(|r| {
            r.as_ref()
                .map(|r| {
                    let mut idx = filter_indices(&r.items, &sev, "all", &q);
                    if let Some((col, desc)) = srt {
                        // Name sorting is case-insensitive, so lowercase ONCE per
                        // row up front rather than twice per comparison — the
                        // comparator runs O(n log n) times, and allocating two
                        // Strings inside it made a sort-toggle on a large tenant
                        // allocate tens of thousands of times.
                        let name_keys: Option<Vec<String>> =
                            matches!(col, SortCol::Name).then(|| {
                                r.items
                                    .iter()
                                    .map(|it| it.application_name.to_lowercase())
                                    .collect()
                            });
                        // Stable sort over indices — reads the column value from
                        // the items by index, never cloning a row.
                        idx.sort_by(|&a, &b| {
                            let (ia, ib) = (&r.items[a], &r.items[b]);
                            let ord = match col {
                                SortCol::Name => match &name_keys {
                                    Some(keys) => keys[a].cmp(&keys[b]),
                                    None => ia.application_name.cmp(&ib.application_name),
                                },
                                SortCol::Score => ia.risk_score.cmp(&ib.risk_score),
                                SortCol::LastSignIn => ia.last_sign_in.cmp(&ib.last_sign_in),
                            };
                            if desc { ord.reverse() } else { ord }
                        });
                    }
                    idx
                })
                .unwrap_or_default()
        })
    });

    // Select-all inputs, derived once. `selectable_ids` is the object_ids of
    // every row matching the active filters (not just the rendered window), so
    // "select all visible" covers the whole filtered set. SP-only rows are
    // excluded — the bulk commands loop app-registration cores, which have
    // nothing to resolve for a principal without a local app.
    let selectable_ids: Memo<Arc<Vec<String>>> = Memo::new(move |_| {
        Arc::new(filtered.with(|idx| {
            result.with(|r| {
                r.as_ref()
                    .map(|r| {
                        idx.iter()
                            .filter_map(|&i| r.items.get(i))
                            .filter(|it| it.principal_kind == AuditPrincipalKind::Application)
                            .map(|it| it.object_id.clone())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
        }))
    });
    // `object_id -> application name` so a bulk failure names the app rather
    // than printing its GUID — shared with the Findings groups via the
    // controller so the full-tenant map is built once per scan, not per reader.
    let names = ctrl.names;
    let selectbar_label = Signal::derive(move || {
        format!(
            "{} of {} apps match",
            filtered.with(Vec::len),
            total_items.get().unwrap_or(0),
        )
    });

    // Click a sortable header: cycle default-direction → reverse → unsorted.
    let toggle_sort = move |col: SortCol| {
        sort.update(|s| {
            *s = match *s {
                Some((c, desc)) if c == col => {
                    if desc == col.default_desc() {
                        Some((col, !desc))
                    } else {
                        None
                    }
                }
                _ => Some((col, col.default_desc())),
            };
        });
    };
    // `aria-sort` for a header cell. The glyph below is the sighted half of the
    // same fact and this is the announced half — a screen-reader user otherwise
    // has no way to tell which column the table is ordered by, because the
    // direction lives only in an appended "↑"/"↓" character. Both read the same
    // signal so they cannot disagree. WAI-ARIA puts this on the `th`, not on the
    // button inside it, and only the sorted column carries a value.
    let sort_aria = move |col: SortCol| -> Option<&'static str> {
        match sort.get() {
            Some((c, desc)) if c == col => Some(if desc { "descending" } else { "ascending" }),
            _ => None,
        }
    };
    // Sort-direction glyph for a header (empty when that column isn't the sort).
    let sort_glyph = move |col: SortCol| -> &'static str {
        match sort.get() {
            Some((c, desc)) if c == col => {
                if desc {
                    " ↓"
                } else {
                    " ↑"
                }
            }
            _ => "",
        }
    };

    // Render window. This table is the one view guaranteed to hold every app
    // in the tenant; rendering all matched rows at once builds ~15 nodes ×
    // 10k rows = a multi-second main-thread stall. Draw the first page and grow
    // on demand, keeping the DOM bounded and the keyed table/keyboard-nav intact.
    let render_limit = RwSignal::new(RENDER_PAGE);
    // Reset the window to the first page whenever the filter changes or a new
    // scan lands a different item set. Tracks facet/search/total — an in-place
    // remediation changes none of those, so an expanded window survives a Fix.
    Effect::new(move |prev: Option<()>| {
        severity.track();
        search_debounced.track();
        total_items.track();
        sort.track();
        if prev.is_some() {
            render_limit.set(RENDER_PAGE);
        }
    });

    // Roving-tabindex keyboard navigation for the results table — Arrow/Home/End
    // move between rows and Enter activates the row's first button (its "Open"
    // deep-link), matching the lens tables (which get it via AuditDashboard).
    let tbody_ref: NodeRef<leptos::html::Tbody> = NodeRef::new();
    let on_grid_key = use_grid_keynav(tbody_ref, move || {
        // Reseed on the rendered row set: filter changes AND window growth
        // (Show more) both add/remove navigable rows.
        let _ = filtered.with(|f| f.len());
        let _ = render_limit.get();
    });

    view! {
        <div class="audit-apps-pane">
            // The ONE severity filter control (the old scorecard-as-filter and
            // finding-chip drawer are gone — findings live in their own pane).
            <TabBar
                label="Severity"
                selected=severity
                items=vec![
                    TabBarItem { value: "all", label: "All" },
                    TabBarItem { value: "critical", label: "Critical" },
                    TabBarItem { value: "high", label: "High" },
                    TabBarItem { value: "medium", label: "Medium" },
                    TabBarItem { value: "low", label: "Low" },
                ]
            />
            <SearchInput value=search placeholder="Filter by name or appId…" />
            {move || {
                if total_items.get().is_none() {
                    return no_run_state(ctrl, "Run an audit to populate this view.").into_any();
                }
                // The table shell renders once per scan; the count line and the
                // keyed <For> below react to filter changes on their own, so a
                // facet click or keystroke diffs rows by key instead of tearing
                // down the whole <tbody>.
                view! {
                    <div>
                        // Inline bulk-action bar — the management set only.
                        // Finding-paired fixes (scope/redundant/owner/disable)
                        // live on the Findings pane's per-group bars.
                        <BulkActionBar
                            names=names
                            selection=selection
                            actions=Signal::derive(|| ALL_APPS_BULK_ACTIONS.to_vec())
                            on_done=ctrl.on_bulk_done
                        />
                        // Tri-state select-all + result count. `visible_ids` is the
                        // object_ids of every row matching the active filters (not
                        // just the rendered window), so "select all visible" covers
                        // the whole filtered set. SP-only rows are excluded — the
                        // bulk commands loop app-registration cores, which have
                        // nothing to resolve for a principal without a local app.
                        // An empty filter result used to render a select-all bar
                        // controlling nothing plus a bare table header, under a
                        // flat one-line notice. Hide those rather than unmount
                        // them: the shell above is deliberately kept stable
                        // across filter ticks so the keyed <For> can diff.
                        {move || {
                            filtered
                                .with(|f| f.is_empty())
                                .then(|| {
                                    view! {
                                        <EmptyState
                                            icon=IconName::Search
                                            title="No matching apps".to_string()
                                            body="No applications match this filter. Clear or widen the severity tab and search above to see more."
                                                .to_string()
                                        />
                                    }
                                })
                        }}
                        <div style:display=move || {
                            if filtered.with(|f| f.is_empty()) { "none" } else { "contents" }
                        }>
                        <SelectAllBar
                            count_label=selectbar_label
                            visible_ids=selectable_ids
                            selected=selection
                        />
                        <table class="data-table">
                            <thead>
                                <tr>
                                    <th class="data-table__check" aria-label="Select"></th>
                                    <th aria-sort=move || sort_aria(SortCol::Name)>
                                        <button
                                            class="th-sort"
                                            type="button"
                                            on:click=move |_| toggle_sort(SortCol::Name)
                                        >
                                            "Application"
                                            {move || sort_glyph(SortCol::Name)}
                                        </button>
                                    </th>
                                    <th aria-sort=move || sort_aria(SortCol::Score)>
                                        // Risk tier and Score are the same
                                        // ordering, so this header drives
                                        // `SortCol::Score` — and must therefore
                                        // render that column's glyph too, or
                                        // clicking it silently re-sorts with no
                                        // visible feedback.
                                        <button
                                            class="th-sort"
                                            type="button"
                                            title="Sort by risk score"
                                            on:click=move |_| toggle_sort(SortCol::Score)
                                        >
                                            "Risk"
                                            {move || sort_glyph(SortCol::Score)}
                                        </button>
                                    </th>
                                    <th aria-sort=move || sort_aria(SortCol::Score)>
                                        <button
                                            class="th-sort"
                                            type="button"
                                            on:click=move |_| toggle_sort(SortCol::Score)
                                        >
                                            "Score"
                                            {move || sort_glyph(SortCol::Score)}
                                        </button>
                                    </th>
                                    <th>"Status"</th>
                                    <th aria-sort=move || sort_aria(SortCol::LastSignIn)>
                                        <button
                                            class="th-sort"
                                            type="button"
                                            on:click=move |_| toggle_sort(SortCol::LastSignIn)
                                        >
                                            "Last sign-in"
                                            {move || sort_glyph(SortCol::LastSignIn)}
                                        </button>
                                    </th>
                                    <th>"Issues"</th>
                                    <th>"Actions"</th>
                                </tr>
                            </thead>
                            <tbody node_ref=tbody_ref on:keydown=on_grid_key.clone()>
                                // Window over filtered INDICES: clone only the
                                // rows actually drawn (the first `render_limit`
                                // matches), not the whole matched set. Key carries
                                // the remediation count so a keyed row re-renders
                                // only when its key changes — the one in-place
                                // mutation this view performs is `on_remediated`
                                // dropping the remediation that just succeeded
                                // (that Fix must vanish).
                                <For
                                    each=move || {
                                        let limit = render_limit.get();
                                        filtered.with(|idx| {
                                            result
                                                .with(|r| {
                                                    r.as_ref()
                                                        .map(|r| {
                                                            idx.iter()
                                                                .take(limit)
                                                                .filter_map(|&i| {
                                                                    r.items.get(i).map(|it| (i, it.clone()))
                                                                })
                                                                .collect::<Vec<_>>()
                                                        })
                                                        .unwrap_or_default()
                                                })
                                        })
                                    }
                                    key=|(_, i)| (
                                    i.object_id.clone(),
                                    i.remediations.len(),
                                    i.remediations.iter().map(|a| a.targets.len()).sum::<usize>(),
                                )
                                    children=move |(_, i)| {
                                        let oid = i.object_id.clone();
                                        let oid_change = oid.clone();
                                        let check_label = format!(
                                            "Select {} for bulk actions",
                                            i.application_name,
                                        );
                                        // SP-only rows can't join the bulk selection (the
                                        // bulk commands target app registrations), and the
                                        // status is about a registration's credentials
                                        // (Rule 28 reports the principal's own).
                                        let is_app_reg = i.principal_kind
                                            == AuditPrincipalKind::Application;
                                        view! {
                                            <tr>
                                                <td class="data-table__check">
                                                    {if is_app_reg {
                                                        view! {
                                                            <RowCheck
                                                                label=check_label
                                                                checked=Signal::derive(move || session.is_audit_selected(&oid))
                                                                on_toggle=move |()| session.toggle_audit_selected(oid_change.clone())
                                                            />
                                                        }
                                                            .into_any()
                                                    } else {
                                                        view! {
                                                            <span
                                                                class="muted"
                                                                title="Bulk actions target app registrations — this principal has no local one"
                                                            >
                                                                "—"
                                                            </span>
                                                        }
                                                            .into_any()
                                                    }}
                                                </td>
                                                // Name over id, as in the other
                                                // lenses: a column of its own pushed
                                                // the Fix buttons out of a narrow window.
                                                <td>
                                                    <div class="permissions-cell__primary">
                                                        {i.application_name.clone()}
                                                    </div>
                                                    <div class="permissions-cell__secondary">
                                                        <CopyableId value=i.app_id.clone() label="app id" />
                                                    </div>
                                                </td>
                                                <td>
                                                    <Badge
                                                        label=i.risk_level.as_str()
                                                        tone=risk_tone(&i.risk_level)
                                                    />
                                                </td>
                                                <td>{i.risk_score}</td>
                                                <td>
                                                    {if is_app_reg {
                                                        view! { {credential_state(&i)} }.into_any()
                                                    } else {
                                                        view! {
                                                            <span
                                                                class="muted"
                                                                title="This status covers an app registration's credentials, and this principal has none in this tenant"
                                                            >
                                                                "—"
                                                            </span>
                                                        }
                                                            .into_any()
                                                    }}
                                                </td>
                                                <td>{last_sign_in_cell(&i)}</td>
                                                <td>
                                                    <ul class="issues">
                                                        {i.issues
                                                            .iter()
                                                            .take(ISSUES_INLINE)
                                                            .map(|issue| view! { <li>{breakable(issue)}</li> })
                                                            .collect_view()}
                                                        {(i.issues.len() > ISSUES_INLINE)
                                                            .then(|| {
                                                                let more = i.issues.len() - ISSUES_INLINE;
                                                                view! {
                                                                    <li class="issues__more">
                                                                        {format!("+{more} more — open to see all")}
                                                                    </li>
                                                                }
                                                            })}
                                                    </ul>
                                                </td>
                                                <td>
                                                    // No `kinds` filter here: this pane is not
                                                    // grouped by rule, so a row stands for the whole
                                                    // application and offers every Fix it carries
                                                    // (the Findings pane scopes each section to its
                                                    // own rule instead).
                                                    <AuditRowActions item=i.clone() />
                                                </td>
                                            </tr>
                                        }
                                    }
                                />
                            </tbody>
                        </table>
                        // "Show more" grows the render window a page at a time.
                        // Shown only when matches exceed what's drawn.
                        {move || {
                            let matched = filtered.with(|f| f.len());
                            let limit = render_limit.get();
                            view! {
                                <ShowMore
                                    total=matched
                                    limit=limit
                                    render_limit=render_limit
                                    noun="matching rows"
                                />
                            }
                        }}
                        </div>
                    </div>
                }
                    .into_any()
            }}
        </div>
    }
}

/// What either pane shows before it has a run: the failed read of the last one
/// with its Retry, or the empty state carrying the action it asks for (the
/// posture strip's own button is a scroll away).
fn no_run_state(ctrl: AuditController, body: &'static str) -> impl IntoView {
    move || {
        if let Some(e) = ctrl.hydrate_error.get().filter(|_| !ctrl.scanning.get()) {
            return view! {
                <DetailLoadError error=e on_retry=Callback::new(move |()| ctrl.rehydrate()) />
            }
            .into_any();
        }
        view! {
            <EmptyState title="No audit run in this session" body=body>
                <Button
                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                    disabled=ctrl.scanning
                    on_click=Box::new(move |_| ctrl.run())
                >
                    {move || if ctrl.scanning.get() { "Audit running…" } else { "Run audit now" }}
                </Button>
            </EmptyState>
        }
        .into_any()
    }
}

/// The All apps "Credentials" cell. The audit flags an app once ANY credential
/// has expired, while the app list says "Expired" only when none is left, so
/// the same app read "Expired" here and "Active" there. Say how many.
fn credential_state(item: &AuditItem) -> String {
    let all = item.secrets.iter().chain(&item.certificates);
    let total = all.clone().count();
    let expired = all
        .filter(|c| c.status == CredentialStatus::Expired)
        .count();
    if expired > 0 && expired < total {
        format!("{expired} of {total} expired")
    } else {
        item.credential_status.as_str().to_string()
    }
}

/// A risk badge's tone, derived from the one tone map ([`groups::tone`]) so
/// badges and finding-group dots can't drift apart.
fn risk_tone(level: &RiskLevel) -> BadgeTone {
    groups::tone(*level)
}

/// "Last sign-in" cell. Distinguishes never-signed-in from an unavailable report
/// (no `AuditLog.Read.All` / no Entra ID P1-P2) so an empty value isn't read as
/// "never used".
fn last_sign_in_cell(i: &AuditItem) -> AnyView {
    if !i.sign_in_report_available {
        return view! { <span class="muted" title="Sign-in report unavailable">"—"</span> }
            .into_any();
    }
    match i.last_sign_in {
        Some(dt) => view! { <span>{fmt_day(dt)}</span> }.into_any(),
        None => view! { <span class="muted">"Never"</span> }.into_any(),
    }
}
