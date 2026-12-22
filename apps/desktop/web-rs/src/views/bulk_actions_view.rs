//! Bulk actions page. Two sections behind a sub-tab bar:
//!
//! - **Selected apps** — the shared [`BulkActionBar`] (Grant admin consent / Remove
//!   expired credentials / Delete) over the apps checked in the App
//!   Registrations list (`session.tenant_ui.selected_app_ids`). The bar is the single home
//!   of the bulk command-calling logic; this page just hosts it. It reviews the
//!   selection by name too — that disclosure started here and moved into the
//!   bar, where the other four hosts get it as well.
//! - **Create apps** — a JSON form that ignores the selection. "Load from
//!   file…" fills it from a CSV inventory or a JSON array (F283); the textarea
//!   stays the review surface, so a loaded file is validated and run exactly
//!   like a pasted one.
//!
//! Promoted from a modal to a page: the modal used to cover the very App
//! Registrations selection it operates on. The selection persists in the
//! session, so checking apps in the list and then opening this page works.

use crate::hooks::use_progress_stream::use_progress_stream;
use leptos::html;
use leptos::prelude::*;
use std::collections::HashSet;
use std::rc::Rc;
use wasm_bindgen::JsCast;

use crate::bindings::bulk;
use crate::bindings::bulk::BulkCreateStatus;
use crate::bindings::events;
use crate::components::bulk_action_bar::{
    BulkAction, BulkActionBar, BulkFailure, BulkProgressRow, session_dead_error,
};
use crate::components::icon::IconName;
use crate::components::toast::ToastKind;
use crate::components::ui::{
    Button, ButtonAppearance, Callout, EmptyState, Field, FormError, IconButton, SectionHeader,
    TabBar, TabBarItem, Textarea, tab_id,
};
use crate::constants::RENDER_PAGE;
use crate::state::{ActiveView, use_session};
use crate::util::{count_noun, keep_alive};

/// The apps the bar will act on, by name, each with a way out of the selection.
#[component]
fn SelectedApps() -> impl IntoView {
    let ui = use_session().tenant_ui;
    let selection = ui.selected_app_ids;
    // Removing a row takes its focused button with it: the row now in its
    // place (or the last one) takes the focus, so the keyboard stays here.
    let refocus: StoredValue<Option<usize>> = StoredValue::new(None);
    move || {
        let ids = selection.get();
        if ids.is_empty() {
            return ().into_any();
        }
        let mut rows: Vec<(String, String)> = ui.app_names.with(|names| {
            ids.into_iter()
                .map(|id| (names.get(&id).cloned().unwrap_or_else(|| id.clone()), id))
                .collect()
        });
        rows.sort_unstable();
        let overflow = rows.len().saturating_sub(RENDER_PAGE);
        rows.truncate(RENDER_PAGE);
        let last = rows.len() - 1;
        view! {
            <ul class="bulk-selected" aria-label="Selected apps">
                {rows
                    .into_iter()
                    .enumerate()
                    .map(|(i, (name, id))| {
                        let row: NodeRef<html::Li> = NodeRef::new();
                        Effect::new(move |_| {
                            if let Some(li) = row.get()
                                && refocus.get_value().is_some_and(|at| at.min(last) == i)
                            {
                                refocus.set_value(None);
                                if let Ok(Some(button)) = li.query_selector("button") {
                                    let _ = button.unchecked_into::<web_sys::HtmlElement>().focus();
                                }
                            }
                        });
                        view! {
                            <li node_ref=row>
                                <span>{name.clone()}</span>
                                <IconButton
                                    icon=IconName::Close
                                    aria_label=format!("Remove {name} from the selection")
                                    title="Remove from the selection".to_string()
                                    disabled=ui.bulk_running
                                    on_click=Callback::new(move |_| {
                                        refocus.set_value(Some(i));
                                        selection
                                            .update(|s| {
                                                s.remove(&id);
                                            })
                                    })
                                />
                            </li>
                        }
                    })
                    .collect_view()}
                {(overflow > 0)
                    .then(|| view! { <li class="muted">{format!("…and {overflow} more")}</li> })}
            </ul>
        }
        .into_any()
    }
}

#[component]
pub fn BulkActionsView() -> impl IntoView {
    let session = use_session();
    let tab = RwSignal::new(String::from("selected"));
    // Both sub-tabs mount on first visit and then stay mounted, hidden
    // (`util::keep_alive`, as the Security workbench's panes). They used to be
    // a `match` that remounted on every switch: leaving "Selected apps"
    // mid-run disposed the bar's progress, failures and Undo, and coming back
    // showed only "Another bulk action is still running" with no Cancel.
    let visited = RwSignal::new(HashSet::from([tab.get_untracked()]));
    Effect::new(move |_| {
        let current = tab.get();
        visited.update(|set| {
            set.insert(current);
        });
    });

    // After a successful selection-driven run, refetch the App Registrations
    // list (a delete / remove-expired sweep invalidates the backend cache). The
    // bar drops the ids a delete actually removed from the selection itself, so
    // the host only refreshes.
    let on_done = Callback::new(move |_| session.bump_apps_reload());

    // ---- Create-apps flow state (the only non-selection action) -------------
    let busy = RwSignal::new(false);
    // Shared with every `BulkActionBar`: a create shares the backend's one
    // bulk cancel flag with the bars' runs, so only one bulk run is in flight
    // at a time (see `TenantScopedUi::bulk_running`).
    let bulk_running = session.tenant_ui.bulk_running;
    let summary: RwSignal<Option<String>> = RwSignal::new(None);
    let failures: RwSignal<Vec<BulkFailure>> = RwSignal::new(Vec::new());
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    // Live per-app progress emitted by the backend bulk loop ("bulk-progress").
    let progress: RwSignal<Option<bulk::BulkProgress>> = RwSignal::new(None);
    use_progress_stream(progress, events::bulk_progress);

    let create_json = RwSignal::new(String::new());

    // (No clearing on a tab change: the create result renders only inside the
    // Create tab, and wiping it on a switch threw away a result that landed
    // while the operator was looking at the other tab.)

    // Its own flag, not `busy`: `busy` also shows the run's progress row, and
    // the file dialog is not a run.
    let loading = RwSignal::new(false);
    let load_file = move || {
        if busy.get() || loading.get() {
            return;
        }
        loading.set(true);
        leptos::task::spawn_local(async move {
            match bulk::load_bulk_create_specs_from_file().await {
                Ok(Some(specs)) => {
                    summary.set(None);
                    failures.set(Vec::new());
                    error.set(None);
                    // Pretty JSON so the operator can read (and edit) every row
                    // the file produced before validating it.
                    match serde_json::to_string_pretty(&specs) {
                        Ok(json) => create_json.set(json),
                        Err(e) => error.set(Some(e.to_string())),
                    }
                }
                Ok(None) => {}
                Err(e) => error.set(Some(e.message)),
            }
            loading.set(false);
        });
    };

    let do_create = move |validate_only: bool| {
        if busy.get() || loading.get() || bulk_running.get() {
            return;
        }
        let specs: Vec<bulk::BulkCreateSpec> = match serde_json::from_str(&create_json.get()) {
            Ok(s) => s,
            Err(e) => {
                error.set(Some(format!("Invalid JSON: {e}")));
                return;
            }
        };
        if specs.is_empty() {
            error.set(Some("JSON array is empty.".into()));
            return;
        }
        // Declaring a permission is not consenting to it; say so after a run
        // that declared any, so nobody reads "created" as "has access".
        let declares = specs.iter().any(|s| !s.permissions.is_empty());
        busy.set(true);
        bulk_running.set(true);
        summary.set(None);
        failures.set(Vec::new());
        error.set(None);
        let tenant = session.active_tenant.get();
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                busy.set(false);
                bulk_running.set(false);
                return;
            };
            let res = bulk::bulk_create_applications(&t.tenant_id, &specs, validate_only).await;
            // Land nothing for a tenant that is no longer active: the page
            // shows another tenant (or none), and the in-flight flag this run
            // would clear is that tenant's.
            if !session.is_active_tenant(&t.tenant_id) {
                busy.set(false);
                return;
            }
            match res {
                Ok(r) => {
                    let fails: Vec<BulkFailure> = r
                        .outcomes
                        .iter()
                        // A created row with a message is a partial success
                        // (an owner not added, a later step failed): the app
                        // exists, but not as the input described it.
                        .filter(|o| {
                            !matches!(
                                o.status,
                                BulkCreateStatus::Created | BulkCreateStatus::Valid
                            ) || o.message.is_some()
                        })
                        .map(|o| BulkFailure {
                            label: o.display_name.clone(),
                            reason: o
                                .message
                                .clone()
                                .unwrap_or_else(|| o.status.as_str().to_string()),
                            // The apps this flow reports on were never created,
                            // so there is no object id to re-select — the only
                            // shape in the app where that is true.
                            object_id: None,
                            // `None` for a rejection (`invalid`), which
                            // created nothing and says nothing about the
                            // session.
                            code: o.error.as_ref().map(|e| e.code.clone()),
                        })
                        .collect();
                    let ok = r.outcomes.len() - fails.len();
                    let consent_note = if declares
                        && !r.validate_only
                        && r.outcomes
                            .iter()
                            .any(|o| o.status == BulkCreateStatus::Created)
                    {
                        " Declared permissions are not consented yet — select the new apps in App Registrations and use Grant admin consent."
                    } else {
                        ""
                    };
                    let headline = format!(
                        "{}: {ok} ok, {}{}.",
                        if r.validate_only {
                            "Validated"
                        } else {
                            "Created"
                        },
                        count_noun(fails.len(), "problem", "problems"),
                        if r.cancelled { " (cancelled)" } else { "" }
                    );
                    summary.set(Some(format!("{headline}{consent_note}")));
                    // A create that finished while the operator was on another
                    // page or tab ended without a word: say so, with the way
                    // back to its result.
                    let away = session.view.try_get_untracked() != Some(ActiveView::BulkActions)
                        || tab.try_get_untracked().as_deref() != Some("create");
                    if away && !r.validate_only {
                        session.push_toast(
                            if fails.is_empty() {
                                ToastKind::Success
                            } else {
                                ToastKind::Info
                            },
                            format!("Bulk create finished. {headline}"),
                            Some("View".to_string()),
                            Some(Rc::new(move || {
                                session.set_view(ActiveView::BulkActions);
                                tab.set("create".to_string());
                            })),
                        );
                    }
                    // A row that failed because the session died is the
                    // run stopping, not that app being broken: offer
                    // Re-authenticate like the bulk bar does.
                    if let Some(dead) = session_dead_error(&fails) {
                        session.report_if_session_dead(&dead);
                    }
                    failures.set(fails);
                    if !r.validate_only && !r.cancelled {
                        session.bump_apps_reload();
                    }
                }
                Err(e) => session.fail_inline(&e, "write", error),
            }
            busy.set(false);
            bulk_running.set(false);
        });
    };

    view! {
        <main class="tool-page">
            <SectionHeader
                title="Bulk Actions".to_string()
                description="Act on the app registrations you've selected, or create apps in bulk."
                    .to_string()
            />
            <TabBar
                label="Bulk actions sections"
                panel_id="bulk-tab"
                items=vec![
                    TabBarItem { value: "selected", label: "Selected apps" },
                    TabBarItem { value: "create", label: "Create apps" },
                ]
                selected=tab
            />
            <div
                class="bulk-tab"
                id="bulk-tab"
                role="tabpanel"
                aria-labelledby=move || tab_id("bulk-tab", &tab.get())
            >
                {keep_alive(tab, visited, "create", move || {
                        view! {
                            <div class="bulk-action">
                                <span class="ui-text hint">
                                    "Paste a JSON list of apps, or load a CSV file with the columns DisplayName, SignInAudience, Description, Owners and Permissions. Owners are sign-in names (UPNs). Permissions are added but not consented. Validate checks every app without creating anything."
                                </span>
                                <div class="bulk-create__json">
                                    <Field label="Apps to create (JSON)">
                                        <Textarea
                                            value=create_json
                                            placeholder="[{\"displayName\": \"App A\", \"signInAudience\": \"AzureADMyOrg\"}]"
                                        />
                                    </Field>
                                </div>
                                <div class="actions-row">
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                        on_click=Box::new(move |_| load_file())
                                        disabled=Signal::derive(move || busy.get() || loading.get())
                                    >
                                        "Load from file…"
                                    </Button>
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Secondary)
                                        on_click=Box::new(move |_| do_create(true))
                                        disabled=Signal::derive(move || {
                                            busy.get() || loading.get() || bulk_running.get()
                                        })
                                    >
                                        "Validate"
                                    </Button>
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                        on_click=Box::new(move |_| do_create(false))
                                        disabled=Signal::derive(move || {
                                            busy.get() || loading.get() || bulk_running.get()
                                        })
                                    >
                                        "Create apps"
                                    </Button>
                                </div>
                                {move || {
                                    busy.get()
                                        .then(|| {
                                            // The bar's row, verbatim: these apps
                                            // don't exist yet, so `current_app`
                                            // is already a display name and there
                                            // is no id map to resolve it against.
                                            view! { <BulkProgressRow progress=progress names=None /> }
                                        })
                                }}
                                {move || {
                                    summary
                                        .get()
                                        .map(|s| {
                                            let tone = if failures.with(|f| f.is_empty()) {
                                                "ok"
                                            } else {
                                                "warn"
                                            };
                                            view! { <Callout tone=tone>{s}</Callout> }
                                        })
                                }}
                                {move || {
                                    let fs = failures.get();
                                    (!fs.is_empty())
                                        .then(|| {
                                            view! {
                                                <div class="bulk-failures">
                                                    <span class="ui-text bulk-failures__title">
                                                        {format!("{} failed:", count_noun(fs.len(), "item", "items"))}
                                                    </span>
                                                    <ul class="bulk-failures__list">
                                                        {fs
                                                            .into_iter()
                                                            .map(|f| {
                                                                view! {
                                                                    <li>
                                                                        <span class="mono">{f.label}</span>
                                                                        " — "
                                                                        {f.reason}
                                                                    </li>
                                                                }
                                                            })
                                                            .collect_view()}
                                                    </ul>
                                                </div>
                                            }
                                        })
                                }}
                                {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}
                            </div>
                        }
                })}
                {keep_alive(tab, visited, "selected", move || {
                        // The bar self-gates (visible while there's a selection or
                        // a result on screen); the hint shows whenever nothing is
                        // checked, including right after a run clears the selection.
                        view! {
                            // On the other hosts the checked rows are on screen
                            // behind the bar. Here nothing else says which apps
                            // Delete is about to act on.
                            <SelectedApps />
                            <BulkActionBar
                                names=Signal::derive(move || session.tenant_ui.app_names.get())
                                selection=session.tenant_ui.selected_app_ids
                                actions=Signal::derive(|| {
                                    vec![
                                        BulkAction::Grant,
                                        BulkAction::RemoveExpired,
                                        BulkAction::Delete,
                                    ]
                                })
                                on_done=on_done
                            />
                            <Show when=move || session.tenant_ui.selected_app_ids.with(|s| s.is_empty()) fallback=|| ()>
                                <EmptyState
                                    icon=IconName::AppWindow
                                    title="No apps selected".to_string()
                                    body="Check one or more apps in App Registrations, then return here (or use the inline bar on the list) to grant consent, remove expired credentials, or delete them."
                                        .to_string()
                                >
                                    // The empty state named the page to go to
                                    // and offered no way to get there.
                                    <Button
                                        appearance=Signal::derive(|| ButtonAppearance::Primary)
                                        on_click=Box::new(move |_| session.set_view(ActiveView::Apps))
                                    >
                                        "Go to App Registrations"
                                    </Button>
                                </EmptyState>
                            </Show>
                        }
                })}
            </div>
        </main>
    }
}
