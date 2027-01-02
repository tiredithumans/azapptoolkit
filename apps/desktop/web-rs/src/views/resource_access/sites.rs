//! Sites panel — a tenant-wide sweep of every enumerable site's application
//! permissions, filterable by app or site.

use std::sync::Arc;

use leptos::prelude::*;

use crate::bindings::auth;
use crate::bindings::events;
use crate::bindings::sharepoint::{self, SiteAppGrantRow, SiteSweepProgress, SiteSweepResult};
use crate::components::app_site_access_panel::site_sweep_cap_message;
use crate::components::export_menu::ExportMenu;
use crate::components::toast::ToastKind;
use crate::components::ui::{
    Button, ButtonAppearance, Callout, DetailLoadError, ProgressBar, SearchInput, ShowMore,
    read_failed,
};
use crate::hooks::use_grid_keynav::use_grid_keynav;
use crate::hooks::use_list_export::use_list_export;
use crate::hooks::use_progress_stream::use_progress_stream;
use crate::state::{BackgroundWork, use_session};
use crate::util::{count_noun, plural};
use azapptoolkit_dto::UiError;

/// Lowercased haystack of a row's site + app facets, newline-joined so one
/// search box serves both lookup directions without cross-field false matches.
/// Built once per sweep result (see `super::use_sweep_filter`), never per keystroke.
fn row_haystack(row: &SiteAppGrantRow) -> String {
    let mut hay = String::new();
    for field in [
        &row.site_display_name,
        &row.site_url,
        &row.app_display_name,
        &row.app_id,
    ] {
        if let Some(v) = field.as_deref() {
            hay.push_str(&v.to_lowercase());
            hay.push('\n');
        }
    }
    hay
}

#[component]
pub(super) fn SitesPanel() -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    let result: RwSignal<Option<SiteSweepResult>> = RwSignal::new(None);
    let scanning = RwSignal::new(false);
    // The nav marks Resource Access while the sweep runs (it can take minutes,
    // and this pane stays mounted when the operator leaves it).
    Effect::new(move |_| {
        session.set_background_work(BackgroundWork::SiteSweep, scanning.get());
    });
    let progress: RwSignal<Option<SiteSweepProgress>> = RwSignal::new(None);
    let error: RwSignal<Option<UiError>> = RwSignal::new(None);
    // The stored scan could not be read: "No scan yet" would be a guess.
    let read_error: RwSignal<Option<UiError>> = RwSignal::new(None);
    let reread = RwSignal::new(0u32);
    let consent_required = RwSignal::new(false);
    let search = RwSignal::new(String::new());

    let (filtered_rows, render_limit) =
        super::use_sweep_filter(result, search, |r| &r.rows, row_haystack);
    // Roving-tabindex keyboard nav over the result rows (matches the audit table).
    let tbody_ref: NodeRef<leptos::html::Tbody> = NodeRef::new();
    let on_grid_key = use_grid_keynav(tbody_ref, move || {
        let _ = render_limit.get();
        let _ = filtered_rows.with(|r| r.len());
    });
    let summary = Memo::new(move |_| {
        result.with(|r| {
            r.as_ref().map(|r| {
                filtered_rows.with(|rows| {
                    let distinct_sites = {
                        let mut ids: Vec<&str> = rows.iter().map(|x| x.site_id.as_str()).collect();
                        ids.sort_unstable();
                        ids.dedup();
                        ids.len()
                    };
                    format!(
                        "{} app grant{} across {} site{} — scanned {} of {} sites{}{}{}",
                        rows.len(),
                        plural(rows.len()),
                        distinct_sites,
                        plural(distinct_sites),
                        r.sites_scanned,
                        r.total_sites,
                        if r.sites_failed > 0 {
                            format!(" ({} failed — coverage is partial)", r.sites_failed)
                        } else {
                            String::new()
                        },
                        // The export ships this sentence, so the cap caveat
                        // reaches the CSV/JSON coverage line through it.
                        if r.truncated {
                            format!(
                                " — stopped at the {}-site scan cap, coverage is partial",
                                r.total_sites
                            )
                        } else {
                            String::new()
                        },
                        if r.cancelled {
                            " — scan was cancelled early"
                        } else {
                            ""
                        },
                    )
                })
            })
        })
    });

    // "Which apps can touch this site?" is an answer an operator gets asked to
    // produce in writing; before this the only way out of the app was a
    // screenshot. Reuses the inventory lists' export handle (snapshot +
    // double-submit guard + toast), and ships the SUMMARY alongside the rows:
    // a site whose permission read failed contributes none, and this index is
    // the only way `Sites.Selected` reach is knowable at all, so a file without
    // "(N failed — coverage is partial)" would read as the complete answer to a
    // question the sweep couldn't fully answer.
    let (export_rows, exporting, do_export) = use_list_export(
        move |rows: Arc<Vec<SiteAppGrantRow>>, format| async move {
            let coverage = summary.get_untracked().unwrap_or_default();
            sharepoint::save_site_access_to_file(&rows, &coverage, format).await
        },
        "site grants",
    );
    // Keep the export snapshot in step with what's rendered — what you see is
    // what you export, filter included. Tagged with the active tenant, read
    // untracked: the rows follow `result`, which the hydration Effect below
    // clears on every tenant switch and only ever sets for the active tenant.
    Effect::new(move |_| {
        let tenant_id = tenant.with_untracked(|t| t.as_ref().map(|t| t.tenant_id.clone()));
        export_rows.set(tenant_id, Arc::new(filtered_rows.get()));
    });

    // Subscribe to sweep progress for this view's lifetime; abort on unmount so
    // the stream task doesn't leak or race a remount's task (audit pattern).
    use_progress_stream(progress, events::site_sweep_progress);

    // Hydrate from the backend cache on tenant change, clearing stale state
    // synchronously and guarding the async write against a tenant switch.
    Effect::new(move |_| {
        let t = tenant.get();
        reread.track();
        result.set(None);
        error.set(None);
        read_error.set(None);
        progress.set(None);
        consent_required.set(false);
        let Some(t) = t else { return };
        let tenant_id = t.tenant_id.clone();
        leptos::task::spawn_local(async move {
            let cached = sharepoint::get_cached_site_sweep(&tenant_id).await;
            if session.is_active_tenant(&tenant_id) {
                match cached {
                    Ok(cached) => result.set(cached),
                    Err(e) => read_error.set(Some(read_failed("the last site scan", e))),
                }
            }
        });
    });

    // Zero-arg so the Scan button and the post-consent retry share it.
    let do_run = move || {
        if scanning.get() {
            return;
        }
        scanning.set(true);
        error.set(None);
        consent_required.set(false);
        progress.set(Some(SiteSweepProgress {
            done: 0,
            total: 0,
            current_site: None,
            cancelled: false,
        }));
        let t = tenant.get();
        leptos::task::spawn_local(async move {
            let Some(t) = t else {
                scanning.set(false);
                return;
            };
            let res = sharepoint::sweep_site_permissions(&t.tenant_id).await;
            if !session.is_active_tenant(&t.tenant_id) {
                scanning.set(false);
                progress.set(None);
                return;
            }
            match res {
                Ok(r) => {
                    let (sites, cancelled) = (r.sites_scanned, r.cancelled);
                    result.set(Some(r));
                    // Finished while the operator was on another page.
                    session.notify_background_done(
                        BackgroundWork::SiteSweep,
                        ToastKind::Info,
                        if cancelled {
                            "The site sweep was cancelled.".to_string()
                        } else {
                            format!(
                                "The site sweep finished: {} checked.",
                                count_noun(sites, "site", "sites")
                            )
                        },
                    );
                }
                Err(e) => {
                    consent_required.set(e.is_consent_required());
                    // A dead session gets the Re-authenticate lever instead of a
                    // dead-end line; consent keeps this panel's own button.
                    if !session.report_if_session_lost(&e) {
                        error.set(Some(e));
                    }
                }
            }
            scanning.set(false);
            progress.set(None);
        });
    };

    // Interactive consent for the SharePoint scope, then re-run the sweep.
    let grant_consent = move |_| {
        if scanning.get() {
            return;
        }
        let Some(t) = tenant.get() else { return };
        error.set(None);
        leptos::task::spawn_local(async move {
            let res = auth::request_scope_consent(&t.tenant_id, "sharepoint").await;
            // The consent prompt is answered minutes later, perhaps after a
            // sign-out: `do_run` reads `scanning`, which panics once disposed.
            if scanning.is_disposed() || !session.is_active_tenant(&t.tenant_id) {
                return;
            }
            match res {
                Ok(()) => do_run(),
                Err(e) => {
                    if !session.report_if_session_lost(&e) {
                        error.set(Some(e));
                    }
                }
            }
        });
    };

    let cancel = move |_| {
        leptos::task::spawn_local(async move {
            let _ = sharepoint::cancel_site_sweep().await;
        });
    };

    view! {
        <span class="ui-text">
            "Lists the apps given access to individual SharePoint sites (the Sites.Selected permission). Filter by app to see its sites, or by site to see its apps."
        </span>
        <div class="lookup-row">
            {move || {
                if scanning.get() {
                    view! {
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                            on_click=Box::new(cancel)
                        >
                            "Cancel"
                        </Button>
                    }
                        .into_any()
                } else {
                    view! {
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| do_run())
                        >
                            {if result.with(|r| r.is_some()) {
                                "Re-scan sites"
                            } else {
                                "Scan sites"
                            }}
                        </Button>
                    }
                        .into_any()
                }
            }}
            <div class="page__search">
                <SearchInput value=search placeholder="Filter by site, app name, or app id…" />
            </div>
            <ExportMenu
                disabled=Signal::derive(move || {
                    exporting.get() || filtered_rows.with(Vec::is_empty)
                })
                on_select=Callback::new(do_export)
                options=vec![("csv", "Export as CSV…"), ("json", "Export as JSON…")]
            />
        </div>
        {move || {
            progress
                .get()
                .filter(|_| scanning.get())
                .map(|p| {
                    let pct = if p.total == 0 {
                        0.0
                    } else {
                        p.done as f64 / p.total as f64
                    };
                    view! {
                        <div class="audit-progress">
                            <ProgressBar value=Signal::derive(move || pct) />
                            <span class="ui-text">
                                {format!(
                                    "{} / {} sites{}{}",
                                    p.done,
                                    p.total,
                                    p.current_site.as_deref().map(|s| format!(" — {s}")).unwrap_or_default(),
                                    if p.cancelled { " (cancelling…)" } else { "" },
                                )}
                            </span>
                        </div>
                    }
                })
        }}
        {move || {
            error
                .get()
                .map(|e| {
                    if !consent_required.get() {
                        return view! {
                            <DetailLoadError
                                error=e
                                on_retry=Callback::new(move |()| do_run())
                            />
                        }
                            .into_any();
                    }
                    view! {
                        <Callout tone="warn">
                            <span class="ui-text">{e.message}</span>
                            {consent_required
                                .get()
                                .then(|| {
                                    view! {
                                        <div class="actions-row">
                                            <Button
                                                appearance=Signal::derive(|| ButtonAppearance::Primary)
                                                on_click=Box::new(grant_consent)
                                            >
                                                "Grant consent & retry"
                                            </Button>
                                        </div>
                                    }
                                })}
                        </Callout>
                    }
                        .into_any()
                })
        }}
        {move || {
            if result.with(|r| r.is_none()) {
                if let Some(e) = read_error.get().filter(|_| !scanning.get()) {
                    return view! {
                        <DetailLoadError
                            error=e
                            on_retry=Callback::new(move |()| reread.update(|n| *n += 1))
                        />
                    }
                        .into_any();
                }
                return if !scanning.get() {
                    view! {
                        <span class="ui-text">
                            "No scan yet for this tenant. Scanning reads every site's application permissions with the signed-in user's SharePoint admin rights — it can take a while on large tenants and can be cancelled anytime."
                        </span>
                    }
                        .into_any()
                } else {
                    ().into_any()
                };
            }
            // The shell renders once per sweep; the summary line and the keyed
            // <For> react to search changes on their own, so a keystroke diffs
            // rows instead of tearing down the whole table.
            // Clone the keynav handler into the nested <Show> body so this outer
            // reactive closure stays `Fn` (only borrows the captured handler).
            let on_grid_key = on_grid_key.clone();
            view! {
                {move || {
                    result
                        .with(|r| r.as_ref().filter(|r| r.truncated).map(|r| r.total_sites))
                        .map(|cap| view! { <Callout tone="warn">{site_sweep_cap_message(cap)}</Callout> })
                }}
                <span class="ui-text page__summary">{move || summary.get().unwrap_or_default()}</span>
                <Show
                    when=move || filtered_rows.with(|r| !r.is_empty())
                    fallback=|| {
                        view! {
                            <span class="ui-text">
                                "No application grants match. Sites without app permissions don't produce rows — only the Sites.Selected model creates per-site grants (org-wide Sites.* holders reach every site without appearing here; see the Security audit for those)."
                            </span>
                        }
                    }
                >
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>"Site"</th>
                                <th>"Application"</th>
                                <th>"Roles"</th>
                            </tr>
                        </thead>
                        <tbody node_ref=tbody_ref on:keydown=on_grid_key.clone()>
                            <For
                                each=move || {
                                    let limit = render_limit.get();
                                    filtered_rows
                                        .with(|r| r.iter().take(limit).cloned().collect::<Vec<_>>())
                                }
                                key=|row| (row.site_id.clone(), row.permission_id.clone())
                                children=move |row| {
                                    let site_primary = row
                                        .site_display_name
                                        .clone()
                                        .or_else(|| row.site_url.clone())
                                        .unwrap_or_else(|| row.site_id.clone());
                                    let site_secondary = row.site_url.clone().unwrap_or_default();
                                    let app_primary = row
                                        .app_display_name
                                        .clone()
                                        .or_else(|| row.app_id.clone())
                                        .unwrap_or_else(|| "(unknown app)".into());
                                    let app_secondary = row.app_id.clone().unwrap_or_default();
                                    view! {
                                        <tr>
                                            <td class="permission-cell">
                                                <div class="permissions-cell__primary">{site_primary}</div>
                                                <div class="permissions-cell__secondary mono">{site_secondary}</div>
                                            </td>
                                            <td class="permission-cell">
                                                <div class="permissions-cell__primary">{app_primary}</div>
                                                <div class="permissions-cell__secondary mono">{app_secondary}</div>
                                            </td>
                                            <td class="cell-mid">{row.roles.join(", ")}</td>
                                        </tr>
                                    }
                                }
                            />
                        </tbody>
                    </table>
                    {move || {
                        let total = filtered_rows.with(|r| r.len());
                        let limit = render_limit.get();
                        view! {
                            <ShowMore
                                total=total
                                limit=limit
                                render_limit=render_limit
                                noun="matching rows"
                            />
                        }
                    }}
                </Show>
            }
                .into_any()
        }}
    }
}
