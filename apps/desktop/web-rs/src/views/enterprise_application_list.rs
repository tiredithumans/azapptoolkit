//! Virtualized list of Enterprise Application service principals — every SP
//! in the tenant that is **not** a managed identity. Mirrors the App
//! Registration list's pattern: search + virtualized rows, with a type chip,
//! foreign-tenant pill, and pairing arrow per row. Filtering runs through the
//! shared [`use_filtered_list`] memos over the loaded rows, so a keystroke or
//! chip click never rebuilds the loaded subtree. The chrome (header, search,
//! filter drawer) is the shared [`ListScaffold`].

use std::sync::Arc;

use jiff::civil::Date;
use leptos::prelude::*;

use crate::bindings::diagnostics::{self, ListCacheKindDto};
use crate::bindings::enterprise_application::{self, EnterpriseApplicationDto};
use crate::components::date_range_filter::DateRangeFilter;
use crate::components::export_menu::ExportMenu;
use crate::components::filter_chip::FilterChip;
use crate::components::icon::{Icon, IconName};
use crate::components::index_cap_notice::IndexCapNotice;
use crate::components::list_scaffold::ListScaffold;
use crate::components::type_chip::{AppKind, TypeChip};
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, DataAge, DetailLoadError, EmptyState, IconButton,
    SectionHeader, SkeletonList, stamp_data_age,
};
use crate::components::virtual_list::{VirtualList, reset_scroll_offset_on_change};
use crate::constants::*;
use crate::hooks::use_debounced::use_debounced;
use crate::hooks::use_filtered_list::{Facet, FilteredListSpec, use_filtered_list};
use crate::hooks::use_list_export::{ExportRows, TenantRows, use_list_export};
use crate::state::{ActiveView, OpenItemKind, use_session};
use crate::util::{contains_ignore_case, created_in_range, fmt_day};
use crate::views::pairing::jump_to_paired_app;

#[component]
pub fn EnterpriseApplicationList() -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    // "Filter this list" query, lifted to the session so the top-bar Global
    // Search can seed it (picking an Enterprise Application there lands the user
    // here with the list pre-filtered to that name).
    let raw_search = session.tenant_ui.enterprise_search;
    let search = use_debounced(raw_search.into(), LIST_FILTER_DEBOUNCE_MS);

    // Facet over the loaded page (all | enabled | disabled | foreign), lifted to
    // the session (like the search above) so the Home dashboard's Enterprise
    // metrics can seed it. Credential status is the App Registration lens, not
    // the enterprise-app lens, so it's not offered here.
    let ent_filter = session.tenant_ui.enterprise_facet;
    // Unset date picker (None) leaves that side of the creation-date range open;
    // together they bound creation date to an inclusive window. Lifted to
    // `TenantScopedUi` so it resets on tenant switch — this view stays mounted,
    // and a leftover range would silently narrow the next tenant's list.
    let created_after = session.tenant_ui.enterprise_created_after;
    let created_before = session.tenant_ui.enterprise_created_before;

    // Collapsible advanced-filter drawer (saved views + created-on range + facet
    // chips); search stays outside it. Default collapsed to reclaim list space,
    // with the active-filter count badged on the toggle.
    let filters_open = RwSignal::new(false);
    // A Home dashboard drill (open_enterprise_with_facet) lands here pre-filtered
    // but with the drawer collapsed, hiding the active facet chip. Consume the
    // one-shot flag to expand the drawer once so the chip is visible — only when
    // it names THIS list: the App Registrations list consumes the same flag.
    Effect::new(move |_| {
        if session.tenant_ui.pending_open_filters.get() == Some(ActiveView::EnterpriseApps) {
            filters_open.set(true);
            session.tenant_ui.pending_open_filters.set(None);
        }
    });
    let active_filters = Signal::derive(move || {
        (ent_filter.get() != "all") as usize
            + created_after.get().is_some() as usize
            + created_before.get().is_some() as usize
    });

    // Refresh tick — bumped by the Refresh button and session.
    let reload = RwSignal::new(0_u64);
    // True while a Refresh-triggered refetch is in flight, so the Refresh
    // button can show a spinner. Cleared when the resource fetcher resolves.
    let refreshing = RwSignal::new(false);

    // Rows currently shown (after every filter) — captured for the inventory
    // export so "what you see is what you export". Published by
    // `LoadedEnterpriseApps` from its `shown` memo, tagged with the tenant the
    // rows were fetched for; the `Arc`s make each snapshot a pointer copy. The
    // binding borrows the rows, so the click builds one `Vec` of references and
    // copies none.
    let (export_rows, exporting, do_export) = use_list_export(
        |rows: Arc<Vec<Arc<EnterpriseApplicationDto>>>, format| async move {
            let rows: Vec<&EnterpriseApplicationDto> = rows.iter().map(Arc::as_ref).collect();
            enterprise_application::save_enterprise_applications_to_file(&rows, format).await
        },
        "enterprise applications",
    );

    // When the rows on screen were read, for the header's "Updated … ago".
    let loaded_at = RwSignal::new(None);
    let sps = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        // Bump from session for enterprise-app-specific refetch.
        let _ = session.enterprise_apps_reload.get();
        async move {
            let Some(t) = tenant else {
                refreshing.set(false);
                return Ok(TenantRows::new(None, Vec::new()));
            };
            let result = enterprise_application::list_enterprise_applications(&t.tenant_id).await;
            refreshing.set(false);
            if result.is_ok() {
                stamp_data_age(
                    session,
                    t.tenant_id.clone(),
                    Some(ListCacheKindDto::Enterprise),
                    loaded_at,
                );
            }
            // Each row wrapped ONCE, here (every later stage — the resource's
            // own read, the filter memos, the export snapshot, the virtual
            // window — copies a refcount instead of the row), and tagged with
            // the tenant the fetch ran for.
            result.map(|rows| TenantRows::new(Some(&t.tenant_id), rows))
        }
    });

    let on_refresh = move |_| {
        let Some(t) = tenant.get() else {
            return;
        };
        refreshing.set(true);
        leptos::task::spawn_local(async move {
            diagnostics::invalidate_list_cache(t.tenant_id.clone(), ListCacheKindDto::Enterprise)
                .await;
            // Only now: the backend's cache-hit path is synchronous, so a
            // refetch started first could re-serve the list being dropped.
            reload.update(|n| *n = n.wrapping_add(1));
        });
    };

    view! {
        <div class="apps-view">
            <SectionHeader title="Enterprise Applications".to_string() />
            <div class="apps-view__body">
                <ListScaffold
                    search=raw_search
                    search_placeholder="Filter by name or app ID…"
                    search_label="Filter Enterprise Applications by name or app ID"
                    saved_view_key="enterprise"
                    facet=ent_filter
                    filters_open=filters_open
                    active_filters=active_filters
                    after=Some(created_after)
                    before=Some(created_before)
                    drawer=move || {
                        view! {
                            <DateRangeFilter
                                after=created_after
                                before=created_before
                                noun="enterprise applications"
                            />
                        }
                    }
                    actions=move || {
                        view! {
                        <DataAge loaded_at=loaded_at />
                        <ExportMenu
                            disabled=Signal::derive(move || exporting.get())
                            on_select=Callback::new(do_export)
                            options=vec![("csv", "Export as CSV…"), ("json", "Export as JSON…")]
                        />
                        <IconButton
                            icon=IconName::Refresh
                            aria_label="Refresh Enterprise Applications".to_string()
                            title="Refresh".to_string()
                            on_click=Callback::new(on_refresh)
                            busy=Signal::derive(move || refreshing.get())
                        />
                        <Button
                            class="btn-icon-label"
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| session.open_new_app_chooser())
                        >
                            <Icon name=IconName::Plus size=16 />
                            "New application"
                        </Button>
                        }
                    }
                >
                    <Suspense fallback=move || view! { <SkeletonList rows=8 /> }>
                        {move || {
                            // Re-runs only on an actual refetch; the filters are read
                            // inside `LoadedEnterpriseApps`' memos, not here. A refetch
                            // remounts the loaded body; `tenant_ui.enterprise_scroll_top`
                            // carries the scroll position across it.
                            Suspend::new(async move {
                                match sps.await {
                                    Ok(loaded) => {
                                        view! {
                                            <LoadedEnterpriseApps
                                                loaded=loaded
                                                search=search
                                                ent_filter=ent_filter
                                                created_after=created_after
                                                created_before=created_before
                                                filters_open=filters_open
                                                export_rows=export_rows
                                            />
                                        }
                                            .into_any()
                                    }
                                    Err(err) => {
                                        // Transient (429 / network) loads get an in-context
                                        // Retry through the shared load-failure primitive —
                                        // parity with the detail panes and dashboard cards.
                                        view! {
                                            <DetailLoadError
                                                error=err
                                                on_retry=Callback::new(move |_| {
                                                    reload.update(|n| *n = n.wrapping_add(1))
                                                })
                                                class="app-list__error".to_string()
                                            />
                                        }
                                            .into_any()
                                    }
                                }
                            })
                        }}
                    </Suspense>
                </ListScaffold>
            </div>
        </div>
    }
}

/// The loaded-list body: the shared filter memos feeding the facet chips, the
/// result count, and the virtualized rows.
#[component]
fn LoadedEnterpriseApps(
    /// The fetch's rows and the tenant it ran for.
    loaded: TenantRows<EnterpriseApplicationDto>,
    search: Signal<String>,
    ent_filter: RwSignal<String>,
    created_after: RwSignal<Option<Date>>,
    created_before: RwSignal<Option<Date>>,
    /// Shared with the list view's filter toggle — the facet chips collapse with
    /// the rest of the drawer.
    filters_open: RwSignal<bool>,
    export_rows: ExportRows<Arc<EnterpriseApplicationDto>>,
) -> impl IntoView {
    let TenantRows {
        tenant_id,
        rows: items,
    } = loaded;
    let list = use_filtered_list(FilteredListSpec {
        items,
        search,
        // Name OR appId — the identifier a sign-in log, a ticket, or a
        // Conditional Access policy names an app by, and the one printed on
        // every row here.
        search_match: |sp: &EnterpriseApplicationDto, needle: &str| {
            contains_ignore_case(&sp.display_name, needle)
                || contains_ignore_case(&sp.app_id, needle)
        },
        extra_active: Signal::derive(move || {
            created_after.get().is_some() || created_before.get().is_some()
        }),
        extra: move |sp: &EnterpriseApplicationDto| {
            created_in_range(
                sp.created_date_time,
                created_after.get(),
                created_before.get(),
            )
        },
        facet: ent_filter,
        facet_any: "all",
        // No assignment-required facet: the shared SP list index doesn't
        // `$select` `appRoleAssignmentRequired`, so it's only known on the
        // detail pane.
        facets: vec![
            Facet::new("Enabled", "enabled", |sp: &EnterpriseApplicationDto| {
                sp.account_enabled == Some(true)
            }),
            Facet::new(
                "Disabled",
                "disabled",
                EnterpriseApplicationDto::is_disabled,
            ),
            Facet::new("Foreign", "foreign", |sp: &EnterpriseApplicationDto| {
                sp.is_foreign_tenant
            }),
        ],
    });

    let total = list.total;
    let shown = list.shown;
    // "What you see is what you export", refused under any tenant but the one
    // these rows were fetched for.
    export_rows.publish(tenant_id, shown);
    let base_total = list.base_total();
    let enabled = list.count_of("enabled");
    let disabled = list.count_of("disabled");
    let foreign = list.count_of("foreign");
    let shown_total = list.shown_total();

    // No bulk-selection bar: there is no SP-targeted bulk operation (the bulk
    // dialog acts on app registrations), so the list shows only the result
    // count, not a select-all / Bulk-actions control that would act on nothing.
    view! {
        <Show when=move || filters_open.get()>
            <div class="filter-chips">
                <FilterChip label="All" value="all" count=base_total facet=ent_filter />
                <FilterChip label="Enabled" value="enabled" count=enabled facet=ent_filter />
                <FilterChip label="Disabled" value="disabled" count=disabled facet=ent_filter />
                <FilterChip label="Foreign" value="foreign" count=foreign facet=ent_filter />
            </div>
        </Show>
        <IndexCapNotice noun="enterprise application" />
        <div class="app-list__selectbar">
            <span class="app-list__count">
                {move || {
                    let shown_n = shown_total.get();
                    if shown_n == total {
                        format!("{total} enterprise applications")
                    } else {
                        format!("{shown_n} of {total} enterprise applications")
                    }
                }}
            </span>
        </div>
        <VirtualRows items=shown total=total />
    }
}

/// Reactive wrapper around the shared `VirtualList`: the empty state when
/// every row is filtered out, otherwise the keyed virtualized window.
#[component]
fn VirtualRows(
    items: Memo<Arc<Vec<Arc<EnterpriseApplicationDto>>>>,
    // Pre-filter tenant count: 0 ⇒ no enterprise apps at all (onboarding CTA)
    // rather than a filtered-empty list ("broaden your search").
    total: usize,
) -> impl IntoView {
    let session = use_session();
    // Here, not in `VirtualList`: the `<Show>` below unmounts the list when a
    // search matches nothing, and the carried offset must still reset then.
    reset_scroll_offset_on_change(items, session.tenant_ui.enterprise_scroll_top);
    view! {
        <Show
            when=move || items.with(|v| !v.is_empty())
            fallback=move || {
                if total == 0 {
                    view! {
                        <EmptyState
                            icon=IconName::Building
                            title="No enterprise applications yet".to_string()
                            body="Add one from the Entra gallery, or set up a new SSO application — both under New application."
                                .to_string()
                        >
                            <Button
                                class="btn-icon-label"
                                appearance=Signal::derive(|| ButtonAppearance::Primary)
                                on_click=Box::new(move |_| session.open_new_app_chooser())
                            >
                                <Icon name=IconName::Plus size=16 />
                                "New application"
                            </Button>
                        </EmptyState>
                    }
                        .into_any()
                } else {
                    view! {
                        <EmptyState
                            icon=IconName::Search
                            title="No matching enterprise applications".to_string()
                            body="Try a broader search term or clear the filters.".to_string()
                        />
                    }
                        .into_any()
                }
            }
        >
            <VirtualList
                items=items
                row_height=ROW_HEIGHT
                overscan=OVERSCAN
                scroller_class="app-list__scroller"
                sizer_class="app-list__sizer"
                row_selector=".app-list__row"
                key={|sp: &Arc<EnterpriseApplicationDto>| sp.id.clone()}
                render_row=move |idx, sp| view_row(idx, sp, session).into_any()
                scroll_offset=session.tenant_ui.enterprise_scroll_top
            />
        </Show>
    }
}

/// One row of the window. The row is shared with the filter memos (an `Arc`),
/// so the few fields it renders are copied out here, once per row entering the
/// window, never per filter change.
fn view_row(
    idx: usize,
    sp: Arc<EnterpriseApplicationDto>,
    session: crate::state::Session,
) -> impl IntoView {
    // The list offers an Enabled/Disabled facet, but the rows never showed the
    // state they filter on — so a filtered view and an unfiltered one looked
    // identical row-for-row.
    let is_disabled = sp.is_disabled();
    // One shared allocation for the row id; the per-handler captures below are
    // refcount bumps instead of String clones.
    let id: Arc<str> = sp.id.as_str().into();
    let id_click = Arc::clone(&id);
    // Highlight every row open in the workspace (the working set). Class name
    // stays `--selected` so `pairing.rs`'s scroll-settle selector keeps matching.
    let row_class = move || {
        let mut c = String::from("app-list__row");
        if session.is_open(OpenItemKind::Enterprise, &id).is_some() {
            c.push_str(" app-list__row--selected");
        }
        c
    };
    let top = idx as f64 * ROW_HEIGHT;
    let display_name = if sp.display_name.is_empty() {
        sp.app_id.clone()
    } else {
        sp.display_name.clone()
    };
    let title_name = display_name.clone();
    // Owned name copies for the open handlers (the open chip's label).
    let name_click = display_name.clone();
    let app_id_string = sp.app_id.clone();
    let is_foreign = sp.is_foreign_tenant;
    let paired_app_id = sp.paired_app_registration_id.clone();

    // Descriptive per-row label so the row button announces which enterprise
    // application it opens.
    // The Disabled / Foreign badges are separate elements the row button's
    // label replaces, so the label has to carry them itself.
    // The wide-window columns: the kind of service principal, named only when it
    // is not the ordinary "Application" nearly every row is, and its age.
    let type_text = match sp.service_principal_type.as_deref() {
        Some("Legacy") => "Legacy",
        Some("SocialIdp") => "Social IdP",
        Some("ManagedIdentity") => "Managed identity",
        _ => "",
    };
    let created_text = sp
        .created_date_time
        .map(|d| format!("Created {}", fmt_day(d)))
        .unwrap_or_default();
    let mut row_label = format!("{display_name} ({app_id_string})");
    if is_disabled {
        row_label.push_str(", sign-in disabled");
    }
    if is_foreign {
        row_label.push_str(", from another tenant");
    }

    view! {
        <div
            class=row_class
            style:top=format!("{top}px")
            style:height=format!("{ROW_HEIGHT}px")
        >
            <button
                class="app-list__row-btn"
                type="button"
                aria-label=row_label
                on:click=move |_| {
                    session.open_item(OpenItemKind::Enterprise, id_click.to_string(), name_click.clone());
                }
            >
                <span class="row-meta">
                    <TypeChip kind=AppKind::EnterpriseApp compact=true />
                    // Name over id, as one block: everything else in the row
                    // (chip, badges, columns) centres on the row, not on the name.
                    <span class="app-list__row-main">
                        <span class="app-list__row-title" title=title_name>{display_name}</span>
                        <span class="app-list__row-appid">{app_id_string}</span>
                    </span>
                    {is_disabled
                        .then(|| {
                            view! {
                                <Badge
                                    label="Disabled"
                                    tone=BadgeTone::Unknown
                                    title="Sign-in is disabled for this enterprise application."
                                />
                            }
                        })}
                    {is_foreign
                        .then(|| {
                            view! {
                                <Badge
                                    label="Foreign"
                                    tone=BadgeTone::Warning
                                    title="Foreign tenant — app registered in a different tenant; consented locally."
                                />
                            }
                        })}
                    // Wide windows only (`.app-list__row-col`), packed to the
                    // end after the badges so they line up from row to row.
                    <span class="app-list__row-col">{type_text}</span>
                    <span class="app-list__row-col">{created_text}</span>
                </span>
            </button>
            // A SIBLING of the row button, never nested inside it: nested
            // interactive content is invalid HTML, and Leptos builds the DOM
            // node-by-node so the parser never corrects it — the arrow's label
            // ended up spliced into the middle of the row's accessible name,
            // and Tab stopped on it between the name and the appId.
            {paired_app_id
                .map(|app_id| {
                    view! {
                        <button
                            class="pair-arrow"
                            type="button"
                            title="Jump to paired App Registration"
                            aria-label="Jump to paired App Registration"
                            on:click=move |_| jump_to_paired_app(session, app_id.clone())
                        >
                            "↔"
                        </button>
                    }
                })}
        </div>
    }
}
