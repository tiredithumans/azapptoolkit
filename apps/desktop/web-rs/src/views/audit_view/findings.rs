//! The Findings pane — the Security workbench's default view.
//!
//! A ranked, grouped list of finding categories (Defender-recommendations
//! style): each group header shows its severity tone, affected-principal
//! count, and a "Fix all" affordance; expanding (accordion, one at a time via
//! `Session.tenant_ui.audit_expanded_group`) reveals the affected principals with
//! per-row Open/Fix actions, a per-group multi-select, and the shared
//! `BulkActionBar` offering exactly the fix that pairs with the group's rule.
//! Positive signals (already-scoped access) sit demoted in a collapsed
//! "Healthy configuration" disclosure below the ranked list.

use std::collections::HashSet;
use std::sync::Arc;

use azapptoolkit_core::audit::AuditPrincipalKind;
use leptos::prelude::*;

use crate::bindings::audit::MAILBOX_SCOPING_UNRESOLVED;
use crate::components::bulk_action_bar::BulkActionBar;
use crate::components::icon::{Icon, IconName};
use crate::components::select_all_bar::{RowCheck, SelectAllBar};
use crate::components::ui::{Badge, Button, ButtonAppearance, Callout, ShowMore};
use crate::constants::*;
use crate::hooks::use_grid_keynav::use_grid_keynav;
use crate::state::use_session;
use crate::util::count_noun;

use super::controller::AuditController;
use super::filter::issue_lines_for;
use super::groups::{FindingGroup, GroupSection, group_bulk_actions, group_findings, tone};
use super::row::AuditRowActions;
use super::unscopable_checklist::UnscopableChecklist;
use super::{last_sign_in_cell, risk_tone};

/// The revealed "Healthy configuration" groups' container — the target of the
/// section header's `aria-controls`. The pane mounts once, so it is unique.
const HEALTHY_SECTION_ID: &str = "finding-section-healthy";

#[component]
pub(crate) fn FindingsPane() -> impl IntoView {
    let session = use_session();
    let ctrl = expect_context::<AuditController>();
    let expanded = session.tenant_ui.audit_expanded_group;
    let selection = session.tenant_ui.selected_audit_ids;

    let groups = Memo::new(move |_| {
        ctrl.result
            .with(|r| r.as_ref().map(|r| group_findings(&r.items)))
    });

    // Render window inside the one expanded group (a group can hold every app
    // in the tenant). Reset when the expansion changes; clearing the selection
    // there too keeps "Fix selected" scoped to the group the user is looking
    // at (one shared selection set serves both workbench panes).
    let render_limit = RwSignal::new(RENDER_PAGE);
    Effect::new(move |prev: Option<Option<String>>| {
        let cur = expanded.get();
        if let Some(prev) = prev
            && prev != cur
        {
            session.clear_audit_selection();
            render_limit.set(RENDER_PAGE);
        }
        cur
    });

    let healthy_open = RwSignal::new(false);

    view! {
        <div class="findings-pane">
            {move || {
                let Some(gs) = groups.get() else {
                    return view! {
                        <span class="ui-text">"Run an audit to populate the findings."</span>
                    }
                        .into_any();
                };
                let (actionable, healthy): (Vec<FindingGroup>, Vec<FindingGroup>) = gs
                    .into_iter()
                    .partition(|g| matches!(g.spec.section, GroupSection::Actionable));
                let any_findings = actionable.iter().any(|g| !g.item_indices.is_empty());
                view! {
                    <div class="finding-groups">
                        {(!any_findings)
                            .then(|| {
                                // "Nothing to fix" is an all-clear, and a run that
                                // saw only part of the tenant has not earned one —
                                // it scored an arbitrary prefix, so a clean result
                                // means "nothing found YET". Qualify rather than
                                // suppress: the pane must not go silently blank.
                                //
                                // THREE ways to be partial, with different remedies:
                                // cancelled (re-run as-is), truncated (the tenant
                                // holds more apps than one run scores, so re-running
                                // changes nothing) and degraded (a tenant-wide read
                                // failed or was refused, so whole categories of
                                // finding may be missing). `coverage()` decides, so
                                // "complete" here means what it means in the export.
                                // A complete run can still hold a flagged principal
                                // it couldn't match, which is no all-clear either.
                                let coverage = ctrl.result.with(|r| {
                                    r.as_ref().map(|r| r.coverage()).unwrap_or_default()
                                });
                                let (cancelled, truncated) = (coverage.cancelled, coverage.truncated);
                                if coverage.is_all_clear() {
                                    view! {
                                        <Callout tone="ok">
                                            "No actionable findings — nothing to fix right now."
                                        </Callout>
                                    }
                                } else if coverage.is_complete() {
                                    view! {
                                        <Callout tone="warn">
                                            "No actionable findings among the principals this scan matched. This is not an all-clear: Identity Protection flags others (see the notice above)."
                                        </Callout>
                                    }
                                } else if truncated {
                                    view! {
                                        <Callout tone="warn">
                                            "No actionable findings among the applications this scan reached — but the tenant holds more app registrations than one run scores, so this is not an all-clear and re-running will not extend it."
                                        </Callout>
                                    }
                                } else if cancelled {
                                    view! {
                                        <Callout tone="warn">
                                            "No actionable findings in the part of the tenant this cancelled scan reached. This is not an all-clear — re-run for full coverage."
                                        </Callout>
                                    }
                                } else {
                                    // Degraded: the strip above lists what could
                                    // not run; this must not contradict it.
                                    view! {
                                        <Callout tone="warn">
                                            "No actionable findings among the checks that ran — but part of this scan could not run (see the notice above), so this is not an all-clear. Re-run once the cause is fixed."
                                        </Callout>
                                    }
                                }
                            })}
                        {actionable
                            .into_iter()
                            .filter(|g| !g.item_indices.is_empty())
                            .map(|g| {
                                finding_group_view(g, ctrl, expanded, selection, render_limit, true)
                            })
                            .collect_view()}
                        {(!ctrl.report_available.get())
                            .then(|| {
                                view! {
                                    <p class="muted findings-pane__note">
                                        {unused_detection_off_note(
                                            ctrl.sign_in_read_failed.get(),
                                            ctrl.consent_needed.get(),
                                        )}
                                        // The note names Access Readiness,
                                        // which has no nav entry — link it.
                                        " "
                                        <button
                                            type="button"
                                            class="link-btn"
                                            on:click=move |_| {
                                                session.set_view(crate::state::ActiveView::Readiness)
                                            }
                                        >
                                            "Open Access Readiness"
                                        </button>
                                    </p>
                                }
                            })}
                        <div class="finding-groups__healthy">
                            <button
                                type="button"
                                class="finding-group__header finding-group__header--section"
                                // A string, never a bare bool (see
                                // `finding_group_view`).
                                aria-expanded=move || healthy_open.get().to_string()
                                // Only while the body is rendered — a collapsed
                                // section's body is not in the DOM, so the
                                // reference would dangle (as for the groups).
                                aria-controls=move || {
                                    healthy_open.get().then_some(HEALTHY_SECTION_ID)
                                }
                                on:click=move |_| healthy_open.update(|o| *o = !*o)
                            >
                                <span class="finding-group__chevron" aria-hidden="true">
                                    {move || chevron(healthy_open.get())}
                                </span>
                                "Healthy configuration"
                            </button>
                            <Show when=move || healthy_open.get()>
                                <div class="finding-groups__healthy-body" id=HEALTHY_SECTION_ID>
                                    {healthy
                                        .iter()
                                        .map(|g| {
                                            finding_group_view(
                                                g.clone(),
                                                ctrl,
                                                expanded,
                                                selection,
                                                render_limit,
                                                false,
                                            )
                                        })
                                        .collect_view()}
                                </div>
                            </Show>
                        </div>
                    </div>
                }
                    .into_any()
            }}
        </div>
    }
}

/// One finding group: a header row (severity-labelled tone dot, title, count,
/// chevron, optional "Fix N of M") plus the expandable panel (blurb, bulk bar,
/// select-all, rows). `actionable` gates the checkbox column, Fix-all, and the
/// bulk bar — Healthy groups render read-only rows. The row's Detail column is
/// the group's own matched issue line(s), so the column set is a property of
/// the finding, not of the item.
fn finding_group_view(
    g: FindingGroup,
    ctrl: AuditController,
    expanded: RwSignal<Option<String>>,
    selection: RwSignal<HashSet<String>>,
    render_limit: RwSignal<usize>,
    actionable: bool,
) -> AnyView {
    let session = use_session();
    let spec = g.spec;
    let key = spec.key;
    let title = spec.title;
    let blurb = spec.blurb;
    let count = g.item_indices.len();
    // Sign-in activity IS the unused rule's evidence, so that group keeps the
    // column; everywhere else it is a fact about the app, not about the finding
    // the operator opened the section for.
    let shows_last_sign_in = key == "unused";
    let is_open = move || expanded.get().as_deref() == Some(key);
    let toggle = move |_| {
        expanded.update(|e| {
            if e.as_deref() == Some(key) {
                *e = None;
            } else {
                *e = Some(key.to_string());
            }
        });
    };

    // Bulk-eligible rows: app registrations only — SP/MI rows must never enter
    // the selection (the bulk commands loop app-registration cores).
    //
    // A `Memo` over an `Arc`, not a plain `Signal::derive` over a `Vec`: this is
    // read by the Fix-all handler, its count label, AND the select-all bar, so
    // an unmemoized derive rebuilt the whole id list once per reader per render.
    let indices = g.item_indices.clone();
    let eligible_ids: Memo<Arc<Vec<String>>> = Memo::new({
        let indices = indices.clone();
        move |_| {
            Arc::new(ctrl.result.with(|r| {
                r.as_ref()
                    .map(|r| {
                        indices
                            .iter()
                            .filter_map(|&i| r.items.get(i))
                            .filter(|it| it.principal_kind == AuditPrincipalKind::Application)
                            .map(|it| it.object_id.clone())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            }))
        }
    });
    // `object_id -> application name` for failure labels (see BulkActionBar).
    // One shared memo on the controller — this used to be rebuilt per finding
    // group, so a tenant with a dozen populated groups built a dozen identical
    // full-tenant maps.
    let names = ctrl.names;
    let bulk_actions = group_bulk_actions(key);
    let has_bulk = actionable && !bulk_actions.is_empty();
    let fix_all = move |_| {
        let ids: HashSet<String> = eligible_ids.with(|v| v.iter().cloned().collect());
        if ids.is_empty() {
            return;
        }
        expanded.set(Some(key.to_string()));
        selection.set(ids);
    };

    // Roving-tabindex grid nav for this group's rows, reseeded whenever the
    // rendered set changes (expansion, window growth, a remediation landing).
    let tbody_ref: NodeRef<leptos::html::Tbody> = NodeRef::new();
    let on_grid_key = use_grid_keynav(tbody_ref, move || {
        let _ = expanded.get();
        let _ = render_limit.get();
        let _ = ctrl.result.with(|r| r.as_ref().map(|r| r.items.len()));
    });

    let tone = tone(g.worst);
    // The dot is the collapsed header's only severity signal, so the tier has to
    // survive being unable to see colour: `role="img"` + `aria-label` folds it
    // into the header button's accessible name (which was otherwise just
    // "{title} {count} principals"; the chevron is `aria-hidden`, the
    // open state is `aria-expanded`), and `title` gives the same word to a
    // sighted operator who can't separate two reds. It deliberately does NOT go
    // in `.finding-group__title` — a GUI test reads that element's text as the
    // group's name.
    let worst_label = format!("Worst: {}", g.worst.as_str());
    // Group keys are unique static snake_case strings and the pane mounts once,
    // so this id cannot collide. `aria-controls` points at it only while the
    // body is rendered (it sits inside `<Show>`), so it never dangles.
    let body_id = format!("finding-group-body-{key}");
    let controls_id = body_id.clone();
    let head_class = if actionable {
        "finding-group"
    } else {
        "finding-group finding-group--healthy"
    };

    let rows = {
        let indices = indices.clone();
        move || {
            let limit = render_limit.get();
            ctrl.result.with(|r| {
                r.as_ref()
                    .map(|r| {
                        indices
                            .iter()
                            .take(limit)
                            .filter_map(|&i| r.items.get(i).map(|it| (i, it.clone())))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
        }
    };

    view! {
        <section class=head_class>
            <div class="finding-group__head">
                <button
                    type="button"
                    class="finding-group__header"
                    // A *string*, never a bare `bool`: Leptos renders a bool as
                    // a boolean attribute, and neither `aria-expanded=""` nor an
                    // absent one is a valid ARIA value.
                    aria-expanded=move || is_open().to_string()
                    aria-controls=move || is_open().then(|| controls_id.clone())
                    on:click=toggle
                >
                    <span
                        class=format!("finding-group__tone finding-group__tone--{tone}")
                        role="img"
                        aria-label=worst_label.clone()
                        title=worst_label
                    ></span>
                    <span class="finding-group__title">{title}</span>
                    <span class="finding-group__count">
                        {count_noun(count, "principal", "principals")}
                    </span>
                    <span class="finding-group__chevron" aria-hidden="true">
                        {move || chevron(is_open())}
                    </span>
                </button>
                // Only on the expanded group — collapsed headers stay calm, and
                // at most one "Fix all" exists at a time (accordion).
                {has_bulk
                    .then(|| {
                        view! {
                            <Show when=is_open>
                                <Button
                                    class="finding-fix-all"
                                    appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                    on_click=Box::new(fix_all)
                                    // "Fix all 0" was a live button that did
                                    // nothing; it also says what the click
                                    // does — it selects, the bar below acts.
                                    disabled=Signal::derive(move || {
                                        eligible_ids.with(|v| v.is_empty())
                                    })
                                    attr:title="Selects every eligible principal in this group; choose the fix in the bar below"
                                >
                                    {move || fix_label(eligible_ids.with(|v| v.len()), count)}
                                </Button>
                            </Show>
                        }
                    })}
            </div>
            <Show when=is_open>
                <div class="finding-group__body" id=body_id.clone()>
                    <p class="muted finding-group__blurb">{blurb}</p>
                    {(key == "unused" && !ctrl.report_available.get())
                        .then(|| {
                            view! {
                                <Callout>
                                    {unused_group_no_signal_note(
                                        ctrl.sign_in_read_failed.get(),
                                        ctrl.consent_needed.get(),
                                    )}
                                </Callout>
                            }
                        })}
                    // The same sentence the export's coverage notes carry.
                    {(key == "orgwide_mailbox" && !ctrl.mailbox_scoping_resolved.get())
                        .then(|| {
                            view! { <Callout tone="warn">{MAILBOX_SCOPING_UNRESOLVED}</Callout> }
                        })}
                    {has_bulk
                        .then(|| {
                            let actions = bulk_actions.clone();
                            view! {
                                <BulkActionBar
                                    names=names
                                    selection=selection
                                    actions=Signal::derive(move || actions.clone())
                                    on_done=ctrl.on_bulk_done
                                />
                            }
                        })}
                    {actionable
                        .then(|| {
                            let label = Signal::derive(move || {
                                format!(
                                    "{count} affected — {} selectable for bulk fixes",
                                    eligible_ids.with(|v| v.len()),
                                )
                            });
                            view! {
                                <SelectAllBar
                                    count_label=label
                                    visible_ids=eligible_ids
                                    selected=selection
                                />
                            }
                        })}
                    <table class="data-table">
                        <thead>
                            <tr>
                                {actionable
                                    .then(|| {
                                        view! {
                                            <th class="data-table__check" aria-label="Select"></th>
                                        }
                                    })}
                                <th>"Application"</th>
                                // This pane is organized BY finding, so the one
                                // column it cannot omit is what the finding
                                // actually says about each principal — which
                                // mail permission is org-wide, on which
                                // resource. Without it the grouped,
                                // remediation-focused pane showed strictly less
                                // finding detail than the ungrouped All-apps one.
                                <th>"Detail"</th>
                                <th>"Risk"</th>
                                <th>"Score"</th>
                                // Evidence in the unused group, dead weight in
                                // every other — the scoping and ownership rules
                                // say nothing about sign-in activity, and the
                                // column's width is what pays for Detail.
                                {shows_last_sign_in.then(|| view! { <th>"Last sign-in"</th> })}
                                <th>"Actions"</th>
                            </tr>
                        </thead>
                        // Keyboard grid nav, like every sibling table. This is
                        // the Security workbench's DEFAULT pane and was the one
                        // table without it.
                        <tbody node_ref=tbody_ref on:keydown=on_grid_key.clone()>
                            <For
                                each=rows.clone()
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
                                    let is_app_reg = i.principal_kind
                                        == AuditPrincipalKind::Application;
                                    // Owned: the view outlives this closure body,
                                    // so it can't hold `&str`s borrowed from `i`.
                                    let detail: Vec<String> = issue_lines_for(&i, key)
                                        .into_iter()
                                        .map(str::to_owned)
                                        .collect();
                                    // Rule 24 evidences its rows with a structured
                                    // checklist, not the issue line.
                                    let checklist = (key == "unscopable_privileged"
                                        && !i.unscopable_grants.is_empty())
                                        .then(|| i.clone());
                                    view! {
                                        <tr>
                                            {actionable
                                                .then(|| {
                                                    view! {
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
                                                    }
                                                })}
                                            <td>
                                                <div>{i.application_name.clone()}</div>
                                                <div class="mono muted finding-group__appid">
                                                    {i.app_id.clone()}
                                                </div>
                                            </td>
                                            <td class="finding-group__detail">
                                                {if let Some(item) = checklist {
                                                    view! { <UnscopableChecklist item=item /> }
                                                        .into_any()
                                                } else if detail.is_empty() {
                                                    view! {
                                                        <span
                                                            class="muted"
                                                            title="Structured finding — evidenced by a field on this row rather than an issue line"
                                                        >
                                                            "—"
                                                        </span>
                                                    }
                                                        .into_any()
                                                } else {
                                                    view! {
                                                        <ul class="issues">
                                                            {detail
                                                                .into_iter()
                                                                .map(|line| view! { <li>{line}</li> })
                                                                .collect_view()}
                                                        </ul>
                                                    }
                                                        .into_any()
                                                }}
                                            </td>
                                            <td>
                                                <Badge
                                                    label=i.risk_level.as_str()
                                                    tone=risk_tone(&i.risk_level)
                                                />
                                            </td>
                                            <td>{i.risk_score}</td>
                                            {shows_last_sign_in
                                                .then(|| view! { <td>{last_sign_in_cell(&i)}</td> })}
                                            <td>
                                                <AuditRowActions item=i.clone() section=spec />
                                            </td>
                                        </tr>
                                    }
                                }
                            />
                        </tbody>
                    </table>
                    {move || {
                        let limit = render_limit.get();
                        view! {
                            <ShowMore
                                total=count
                                limit=limit
                                render_limit=render_limit
                                noun="affected"
                            />
                        }
                    }}
                </div>
            </Show>
        </section>
    }
    .into_any()
}

/// The disclosure arrow, shared by the group headers and the healthy section.
fn chevron(open: bool) -> impl IntoView {
    let name = if open {
        IconName::ChevronDown
    } else {
        IconName::ChevronRight
    };
    view! { <Icon name=name size=16 /> }
}

/// The bulk button's label. Rows with no local app registration can't join a
/// bulk fix, so it says when it covers only part of the group.
fn fix_label(eligible: usize, total: usize) -> String {
    if eligible < total {
        format!("Fix {eligible} of {total}")
    } else if total == 1 {
        "Fix 1".to_string()
    } else {
        format!("Fix all {total}")
    }
}

/// Why unused-app detection is off, under the actionable groups. Only a
/// missing consent is fixed by the grant button above; a transient read
/// failure is fixed by re-running. The fallback names all three causes: a
/// cached run reads back `sign_in_consent_required = false`
/// (`commands/audit/cache.rs`), so it cannot rule out the consent.
fn unused_detection_off_note(read_failed: bool, consent_needed: bool) -> &'static str {
    if read_failed {
        "Unused-app detection is off for this run — the sign-in activity report couldn't be read just now. Re-run to include it."
    } else if consent_needed {
        "Unused-app detection is off for this run — it needs the sign-in activity report (AuditLog.Read.All and Entra ID P1/P2). Grant consent above and re-run to enable it."
    } else {
        "Unused-app detection is off for this run — the sign-in activity report needs AuditLog.Read.All consent, an Entra ID P1/P2 license and a reporting role (see Access Readiness)."
    }
}

/// The `unused` group's twin of [`unused_detection_off_note`].
fn unused_group_no_signal_note(read_failed: bool, consent_needed: bool) -> &'static str {
    if read_failed {
        "The sign-in activity report couldn't be read for this run, so unused detection carries no signal — re-run to include it."
    } else if consent_needed {
        "The sign-in activity report wasn't available for this run, so unused detection carries no signal — grant consent above and re-run."
    } else {
        "The sign-in activity report wasn't available for this run (it needs AuditLog.Read.All consent, an Entra ID P1/P2 license and a reporting role), so unused detection carries no signal."
    }
}
