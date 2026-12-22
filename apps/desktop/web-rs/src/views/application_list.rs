//! Searchable, virtualized list of app registrations, with hand-rolled
//! fixed-row windowing.
//!
//! All filtering (search, creation-date range, credential facet) runs **in
//! memory** over the loaded rows through the shared [`use_filtered_list`] memos
//! — a keystroke or chip click re-filters the cached list without refetching or
//! rebuilding the subtree. The chrome (header, search, filter drawer) is the
//! shared [`ListScaffold`].

use std::cmp::Ordering;
use std::sync::Arc;

use azapptoolkit_core::audit::{EXPIRY_WARNING_DAYS, ListCredentialStatus};
use jiff::Timestamp;
use jiff::civil::Date;
use leptos::prelude::*;

use crate::bindings::applications::{self, APPS_MAX, ApplicationListRowDto};
use crate::bindings::diagnostics::{self, ListCacheKindDto};
use crate::components::bulk_action_bar::{BulkAction, BulkActionBar};
use crate::components::date_range_filter::DateRangeFilter;
use crate::components::export_menu::ExportMenu;
use crate::components::filter_chip::FilterChip;
use crate::components::icon::{Icon, IconName};
use crate::components::index_cap_notice::PairingCapNotice;
use crate::components::list_scaffold::ListScaffold;
use crate::components::select_all_bar::{RowCheck, SelectAllBar};
use crate::components::type_chip::{AppKind, TypeChip};
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, Callout, DataAge, DetailLoadError, EmptyState,
    IconButton, SectionHeader, SkeletonList, stamp_data_age,
};
use crate::components::virtual_list::{VirtualList, reset_scroll_offset_on_change};
use crate::constants::*;
use crate::hooks::use_debounced::use_debounced;
use crate::hooks::use_filtered_list::{Facet, FilteredListSpec, use_filtered_list};
use crate::hooks::use_list_export::{ExportRows, TenantRows, use_list_export};
use crate::state::{ActiveView, OpenItemKind, use_session};
use crate::util::{
    contains_ignore_case, count_noun, created_in_range, expiry_label, floored_days_until, fmt_day,
};
use crate::views::pairing::jump_to_paired_enterprise;

/// A sortable App Registrations column.
///
/// The order Graph returned is the unsorted default — the list command sends no
/// `$orderby` precisely because ordering happens here — and clicking a column
/// cycles default-direction → reverse → back to unsorted, so that original
/// order is always recoverable. Modelled on the audit table's `SortCol`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AppSortCol {
    Name,
    Expiry,
    Created,
}

impl AppSortCol {
    /// First-click direction: names A→Z, soonest expiry first (the triage
    /// need), newest apps first.
    fn default_desc(self) -> bool {
        matches!(self, AppSortCol::Created)
    }

    fn label(self) -> &'static str {
        match self {
            AppSortCol::Name => "Name",
            AppSortCol::Expiry => "Soonest expiry",
            AppSortCol::Created => "Created",
        }
    }
}

/// Orders two optional column values, keeping the rows that *have* no value at
/// the bottom in **both** directions. Reversing them along with everything else
/// would head the descending view with "no credentials" / "creation date
/// unknown" — the one thing the column cannot rank.
fn cmp_missing_last<T: Ord>(a: Option<&T>, b: Option<&T>, desc: bool) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => {
            let ord = x.cmp(y);
            if desc { ord.reverse() } else { ord }
        }
    }
}

/// The live end date inside the warning window, if there is one.
fn imminent_expiry(next: Option<Timestamp>, now: Timestamp) -> Option<Timestamp> {
    next.filter(|end| floored_days_until(*end, now) <= EXPIRY_WARNING_DAYS)
}

/// The end date a row shows, which is also what the expiry sort goes by: a
/// credential about to lapse outranks one that already did. A long-dead secret
/// used to be the only date shown while a live one had days left.
fn headline_expiry(row: &ApplicationListRowDto, now: Timestamp) -> Option<Timestamp> {
    imminent_expiry(row.next_credential_expiry, now).or(row.soonest_credential_expiry)
}

/// Orders the filtered rows by `col`. Pure so the column semantics — above all
/// where a missing value lands — are pinned by tests rather than by eyeballing
/// a 5 000-app tenant.
fn sort_rows(rows: &mut [Arc<ApplicationListRowDto>], col: AppSortCol, desc: bool, now: Timestamp) {
    match col {
        AppSortCol::Name => {
            // Lowercase ONCE per row (`sort_by_cached_key`) instead of twice per
            // comparison: the comparator runs O(n log n) times, and at the
            // 10 000-row list ceiling allocating inside it dominates the sort.
            // `reverse()` afterwards rather than a reversing comparator keeps
            // that single allocation; the only difference is the relative order
            // of rows sharing one name exactly.
            rows.sort_by_cached_key(|r| r.display_name.to_lowercase());
            if desc {
                rows.reverse();
            }
        }
        AppSortCol::Expiry => rows.sort_by(|a, b| {
            cmp_missing_last(
                headline_expiry(a, now).as_ref(),
                headline_expiry(b, now).as_ref(),
                desc,
            )
        }),
        AppSortCol::Created => rows.sort_by(|a, b| {
            cmp_missing_last(
                a.created_date_time.as_ref(),
                b.created_date_time.as_ref(),
                desc,
            )
        }),
    }
}

/// One row's credential cell: the state badge plus the relative expiry beside
/// it.
///
/// Tones are `util::credential_status_badge`'s vocabulary
/// (`BadgeTone::Danger` / `Warning` / `Ok` / `Unknown`), because a row and that dashboard
/// describe the same credential — two colour languages for one fact is how an
/// operator learns to trust neither.
struct CredentialMeta {
    label: &'static str,
    tone: BadgeTone,
    /// `"12d left"` / `"Expired 3d ago"` / `"one expired 239d ago"` /
    /// `"one expires in 11d"`. `None` when nothing on the app carries an end date, where the badge already
    /// says all there is to say.
    expiry: Option<String>,
    /// The expiry date itself, hovered on the relative phrase — a relative
    /// phrase alone is unciteable in a change ticket.
    exact: Option<String>,
    /// The badge says Active while one credential is about to lapse, so the
    /// phrase carries the warning colour itself.
    warn: bool,
}

fn credential_meta(
    status: ListCredentialStatus,
    soonest: Option<Timestamp>,
    next: Option<Timestamp>,
    now: Timestamp,
) -> CredentialMeta {
    let (label, tone) = match status {
        ListCredentialStatus::Active => ("Active", BadgeTone::Ok),
        ListCredentialStatus::Expiring => ("Expiring", BadgeTone::Warning),
        ListCredentialStatus::Expired => ("Expired", BadgeTone::Danger),
        ListCredentialStatus::None => ("No creds", BadgeTone::Unknown),
    };
    if let Some(end) = imminent_expiry(next, now) {
        let days = floored_days_until(end, now);
        // Active: another credential outlasts the warning window.
        let warn = status == ListCredentialStatus::Active;
        let phrase = match days {
            _ if !warn => expiry_label(days),
            0 => "one expires within 1d".to_string(),
            _ => format!("one expires in {days}d"),
        };
        return CredentialMeta {
            label,
            tone,
            expiry: Some(phrase),
            exact: Some(fmt_day(end)),
            warn,
        };
    }
    CredentialMeta {
        label,
        tone,
        warn: false,
        expiry: soonest.map(|end| {
            // The app's one expiry phrase, both ways ("12d left", "Expired 3d
            // ago") — the past used to read "240 days ago", a different
            // vocabulary from the row below it.
            let phrase = expiry_label(floored_days_until(end, now));
            // The soonest end date is in the past but the app still has a live
            // credential (the badge says Active / Expiring): it is an OLDER
            // credential that lapsed. Bare, "Active · 240 days ago" read as a
            // contradiction.
            if end <= now && status != ListCredentialStatus::Expired {
                format!("one {}", phrase.to_lowercase())
            } else {
                phrase
            }
        }),
        exact: soonest.map(fmt_day),
    }
}

#[component]
pub fn ApplicationList() -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    // "Filter this list" query, lifted to the session so the top-bar Global
    // Search can seed it (picking an App Registration there lands the user here
    // with the list pre-filtered to that name). Debounced, then applied in
    // memory over the loaded rows — like the other two lists, a keystroke
    // never re-enters Graph.
    let raw_search = session.tenant_ui.apps_search;
    let search = use_debounced(raw_search.into(), LIST_FILTER_DEBOUNCE_MS);

    // Client-side filters over the loaded rows. "any" disables the credential
    // filter; an unset date picker (None) leaves that side of the creation-date
    // range open — together they bound creation date to an inclusive window.
    // Both are lifted to `TenantScopedUi`: the credential facet because Home's
    // "With secrets" / "With certs" metrics seed it (`open_apps_with_facet`),
    // and both so they reset on tenant switch — this view stays mounted, and a
    // leftover filter would silently narrow the next tenant's list.
    let cred_filter = session.tenant_ui.apps_facet;
    let created_after = session.tenant_ui.apps_created_after;
    let created_before = session.tenant_ui.apps_created_before;

    // Row order. `None` keeps the order Graph returned. Local rather than
    // lifted to `TenantScopedUi`: nothing outside this view seeds it, and it lives above `LoadedApps` so a Refresh
    // doesn't silently drop the operator back into Graph order.
    let sort: RwSignal<Option<(AppSortCol, bool)>> = RwSignal::new(None);

    // Collapsible advanced-filter drawer (saved views + created-on range + the
    // facet chips). Search stays outside it (always visible). Default collapsed
    // to reclaim list space; the toggle badges the active-filter count so a
    // filter hidden behind it stays discoverable.
    let filters_open = RwSignal::new(false);
    // A Home drill (`open_apps_with_facet`) lands here pre-filtered with the
    // drawer collapsed, hiding the active chip. Consume the one-shot flag — only
    // when it names THIS list; the Enterprise list consumes the same flag — to
    // expand the drawer once.
    Effect::new(move |_| {
        if session.tenant_ui.pending_open_filters.get() == Some(ActiveView::Apps) {
            filters_open.set(true);
            session.tenant_ui.pending_open_filters.set(None);
        }
    });
    let active_filters = Signal::derive(move || {
        (cred_filter.get() != "any") as usize
            + created_after.get().is_some() as usize
            + created_before.get().is_some() as usize
    });

    // Refresh tick — bumped by the Refresh button to force the resource to
    // re-evaluate after the backend cache for this list has been dropped.
    let reload = RwSignal::new(0_u64);
    // True while a Refresh-triggered refetch is in flight, so the Refresh
    // button can show a spinner. Cleared when the resource fetcher resolves.
    let refreshing = RwSignal::new(false);

    // Rows currently shown (after every filter) — captured for the inventory
    // export so "what you see is what you export". Published by `LoadedApps`
    // from its `sorted` memo, tagged with the tenant they were fetched for;
    // the `Arc`s make each snapshot a pointer copy, not a row-by-row clone of
    // the filtered list. The binding borrows the rows, so the click builds one
    // `Vec` of references and copies none.
    let (export_rows, exporting, do_export) = use_list_export(
        |rows: Arc<Vec<Arc<ApplicationListRowDto>>>, format| async move {
            let rows: Vec<&ApplicationListRowDto> = rows.iter().map(Arc::as_ref).collect();
            applications::save_applications_to_file(&rows, format).await
        },
        "app registrations",
    );

    // When the rows on screen were read from Graph, for the header's
    // "Updated … ago" (`components::ui::DataAge`).
    let loaded_at = RwSignal::new(None);
    let apps = LocalResource::new(move || {
        let tenant = tenant.get();
        let _ = reload.get();
        // Bulk delete / remove-expired bump this to force a refetch after the
        // backend cache for this list has been invalidated.
        let _ = session.apps_reload.get();
        async move {
            let Some(t) = tenant else {
                refreshing.set(false);
                return Ok(TenantRows::new(None, Vec::new()));
            };
            let result = applications::list_applications_with_pairing(&t.tenant_id).await;
            refreshing.set(false);
            if result.is_ok() {
                stamp_data_age(
                    session,
                    t.tenant_id.clone(),
                    Some(ListCacheKindDto::Apps),
                    loaded_at,
                );
            }
            // Each row wrapped ONCE, here (every later stage — the resource's
            // own read, the filter memos, the sort, the export snapshot, the
            // virtual window — copies a refcount instead of the row), and
            // tagged with the tenant the fetch ran for.
            result.map(|rows| TenantRows::new(Some(&t.tenant_id), rows))
        }
    });

    let on_refresh = move |_| {
        let Some(t) = tenant.get() else {
            return;
        };
        refreshing.set(true);
        leptos::task::spawn_local(async move {
            diagnostics::invalidate_list_cache(t.tenant_id.clone(), ListCacheKindDto::Apps).await;
            // Only now: the backend's cache-hit path is synchronous, so a
            // refetch started first could re-serve the list being dropped.
            reload.update(|n| *n = n.wrapping_add(1));
        });
    };

    view! {
        <div class="apps-view">
            <SectionHeader title="App Registrations".to_string() />
            <div class="apps-view__body">
                <ListScaffold
                    search=raw_search
                    search_placeholder="Filter by name or app ID…"
                    search_label="Filter App Registrations by name or app ID"
                    saved_view_key="apps"
                    facet=cred_filter
                    filters_open=filters_open
                    active_filters=active_filters
                    after=Some(created_after)
                    before=Some(created_before)
                    drawer=move || {
                        view! {
                            <DateRangeFilter after=created_after before=created_before noun="apps" />
                        }
                    }
                    // One selection surface: the bar at the foot of the card
                    // says how many are selected and what can be done to them.
                    // The header used to repeat "N selected" and Clear beside a
                    // "Bulk Actions…" jump to a page that hosts the same bar.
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
                            aria_label="Refresh App Registrations".to_string()
                            title="Refresh".to_string()
                            on_click=Callback::new(on_refresh)
                            busy=Signal::derive(move || refreshing.get())
                        />
                        <Button
                            class="btn-icon-label"
                            appearance=Signal::derive(|| ButtonAppearance::Secondary)
                            on_click=Box::new(move |_| session.open_deleted_apps())
                        >
                            <Icon name=IconName::Trash size=16 />
                            "Recently deleted…"
                        </Button>
                        <Button
                            class="btn-icon-label"
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| session.open_create_app())
                        >
                            <Icon name=IconName::Plus size=16 />
                            "New app"
                        </Button>
                        }
                    }
                >
                    <Suspense fallback=move || view! { <SkeletonList rows=8 /> }>
                        {move || {
                            // Re-runs only on an actual refetch (tenant switch / reload
                            // bump): the filters are read inside `LoadedApps`' memos,
                            // not here, so typing or a chip click never tears the
                            // loaded subtree down. A refetch does remount it;
                            // `tenant_ui.apps_scroll_top` carries the scroll position
                            // across that.
                            Suspend::new(async move {
                                match apps.await {
                                    Ok(loaded) => {
                                        view! {
                                            <LoadedApps
                                                loaded=loaded
                                                search=search
                                                cred_filter=cred_filter
                                                created_after=created_after
                                                created_before=created_before
                                                filters_open=filters_open
                                                sort=sort
                                                export_rows=export_rows
                                            />
                                        }
                                            .into_any()
                                    }
                                    Err(err) => {
                                        // A list load can fail transiently (429 / network);
                                        // offer an in-context Retry through the shared
                                        // load-failure primitive (same as the detail panes
                                        // and dashboard cards).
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
                    // At the FOOT of the card, after the rows: the bar appears
                    // on the first tick and used to open above the list, pushing
                    // the row just ticked 66px down from under the pointer. Here
                    // the list gives up height from its bottom edge instead and
                    // every row stays where it was.
                    //
                    // Persistent chrome, deliberately OUTSIDE the `Suspense`
                    // body: a refetch remounts everything inside it, and this
                    // bar's own `on_done` bumps `apps_reload` — mounting it
                    // inside would wipe its run summary (and Undo) on the very
                    // refetch the run triggers. Self-gating: renders nothing
                    // until a selection or a run result exists.
                    <BulkActionBar
                        names=Signal::derive(move || session.tenant_ui.app_names.get())
                        selection=session.tenant_ui.selected_app_ids
                        actions=Signal::derive(|| {
                            vec![BulkAction::Grant, BulkAction::RemoveExpired, BulkAction::Delete]
                        })
                        on_done=Callback::new(move |_| session.bump_apps_reload())
                    />
                </ListScaffold>
            </div>
        </div>
    }
}

/// The loaded-list body: the shared filter memos feeding the chips, the select
/// bar, and the virtualized rows. Built once per fetch; every filter
/// interaction flows through the memos, so each stage rescans only when its
/// own inputs change and downstream subtrees update independently.
#[component]
fn LoadedApps(
    /// The fetch's rows and the tenant it ran for.
    loaded: TenantRows<ApplicationListRowDto>,
    search: Signal<String>,
    cred_filter: RwSignal<String>,
    created_after: RwSignal<Option<Date>>,
    created_before: RwSignal<Option<Date>>,
    /// Shared with the list view's filter toggle — the facet chips collapse with
    /// the rest of the drawer.
    filters_open: RwSignal<bool>,
    /// Active `(column, descending)`, or `None` for the order Graph returned.
    sort: RwSignal<Option<(AppSortCol, bool)>>,
    export_rows: ExportRows<Arc<ApplicationListRowDto>>,
) -> impl IntoView {
    let session = use_session();
    let TenantRows {
        tenant_id,
        rows: items,
    } = loaded;

    // Publish the `object_id -> display name` map for the bulk bars (here and
    // the standalone Bulk Actions page), which operate on this same selection
    // but own no rows to build the map from — without it their failure lists
    // are columns of raw GUIDs. It lives on `tenant_ui`, not a local signal,
    // because the bar mounts OUTSIDE this subtree (see `ApplicationList`): the
    // bar must read the map published by the *current* fetch, not one frozen
    // at its own mount.
    session.tenant_ui.app_names.set(Arc::new(
        items
            .iter()
            .map(|r| (r.id.clone(), r.display_name.clone()))
            .collect(),
    ));

    let list = use_filtered_list(FilteredListSpec {
        items,
        search,
        // Name OR appId — an appId is what a sign-in log, a ticket, and a
        // Conditional Access policy name an app by, and it is printed on every
        // row here. Same two fields the audit and credential searches match.
        search_match: |row: &ApplicationListRowDto, needle: &str| {
            contains_ignore_case(&row.display_name, needle)
                || contains_ignore_case(&row.app_id, needle)
        },
        extra_active: Signal::derive(move || {
            created_after.get().is_some() || created_before.get().is_some()
        }),
        extra: move |row: &ApplicationListRowDto| {
            created_in_range(
                row.created_date_time,
                created_after.get(),
                created_before.get(),
            )
        },
        facet: cred_filter,
        facet_any: "any",
        // The four status chips partition the base set; each one's predicate is
        // the same `as_facet` test the count and the partition share, so a
        // chip's count always agrees with what clicking it shows. The two kind
        // chips (With secrets / With certs) overlap them, as the Enterprise
        // list's Disabled/Foreign chips do, and carry the Home metrics' labels
        // and predicates so the chip a drill lands on matches what was clicked.
        facets: vec![
            Facet::new("Active", "active", |row: &ApplicationListRowDto| {
                row.credential_status.as_facet() == "active"
            }),
            Facet::new("Expiring", "expiring", |row: &ApplicationListRowDto| {
                row.credential_status.as_facet() == "expiring"
            }),
            Facet::new("Expired", "expired", |row: &ApplicationListRowDto| {
                row.credential_status.as_facet() == "expired"
            }),
            Facet::new("No creds", "none", |row: &ApplicationListRowDto| {
                row.credential_status.as_facet() == "none"
            }),
            Facet::new(
                "With secrets",
                "secrets",
                ApplicationListRowDto::has_secrets,
            ),
            Facet::new("With certs", "certs", ApplicationListRowDto::has_certs),
        ],
    });

    // The backend paginates to completion (bounded by the `APPS_MAX` it shares
    // with this crate through azapptoolkit-dto). `total` is the full tenant
    // count, taken before client-side filters shrink the view.
    let total = list.total;
    let capped = total >= APPS_MAX;
    let shown = list.shown;
    let base_total = list.base_total();
    let active = list.count_of("active");
    let expiring = list.count_of("expiring");
    let expired = list.count_of("expired");
    let none = list.count_of("none");
    let secrets = list.count_of("secrets");
    let certs = list.count_of("certs");

    // The sort sits BETWEEN the filtered set and the `VirtualList`: the scroller
    // is handed an already-ordered `Arc<Vec<_>>` exactly as it is handed the
    // filtered one, so virtualization never learns that sorting exists.
    let sorted: Memo<Arc<Vec<Arc<ApplicationListRowDto>>>> = Memo::new(move |_| {
        let Some((col, desc)) = sort.get() else {
            // Unsorted: a pointer copy of the filtered set, not a row-by-row
            // clone of it (the same short-circuit `use_filtered_list` makes).
            return shown.get();
        };
        // The filtered set's own `Vec` to own an order — of `Arc`s, so one
        // refcount per row, never a copy of a row, and only while a sort is
        // actually held.
        let mut rows = shown.with(|s| s.as_ref().clone());
        sort_rows(&mut rows, col, desc, Timestamp::now());
        Arc::new(rows)
    });

    // "What you see is what you export", order included: published from
    // `sorted`, not `shown`, and refused under any tenant but the one these
    // rows were fetched for.
    export_rows.publish(tenant_id, sorted);

    // Derived ONCE, outside the render closures: each is memoized, so a
    // keystroke updates the count text and the selection bar in place instead of
    // rebuilding the chip row and re-materializing every visible id.
    let visible_ids: Memo<Arc<Vec<String>>> = Memo::new(move |_| {
        Arc::new(shown.with(|items| items.iter().map(|r| r.id.clone()).collect()))
    });
    // `object_id -> display name` so a bulk failure names the app instead of
    // printing its GUID. Derived from the loaded rows the selection came from.
    let count_label = Signal::derive(move || {
        let shown_n = shown.with(|items| items.len());
        if shown_n == total {
            format!("{total} app registrations")
        } else {
            format!("{shown_n} of {total} app registrations")
        }
    });

    // Click a column: cycle default-direction → reverse → unsorted, so the
    // order Graph returned is always one more click away (the audit table's
    // contract).
    let toggle_sort = move |col: AppSortCol| {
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
    let sort_buttons = [AppSortCol::Name, AppSortCol::Expiry, AppSortCol::Created]
        .into_iter()
        .map(|col| {
            let active = move || sort.get().is_some_and(|(c, _)| c == col);
            view! {
                <button
                    type="button"
                    class=move || {
                        if active() {
                            "app-list__sort app-list__sort--active"
                        } else {
                            "app-list__sort"
                        }
                    }
                    // A *string*, never a bare `bool`: Leptos renders a bool as
                    // a boolean attribute, and neither `aria-pressed=""` nor an
                    // absent one is a valid ARIA value.
                    aria-pressed=move || active().to_string()
                    on:click=move |_| toggle_sort(col)
                >
                    {col.label()}
                    {move || match sort.get() {
                        Some((c, desc)) if c == col => {
                            if desc { " ↓" } else { " ↑" }
                        }
                        _ => "",
                    }}
                </button>
            }
        })
        .collect_view();

    view! {
        <Show when=move || filters_open.get()>
            <div class="filter-chips">
                <FilterChip label="All" value="any" count=base_total facet=cred_filter />
                <FilterChip label="Active" value="active" count=active facet=cred_filter />
                <FilterChip label="Expiring" value="expiring" count=expiring facet=cred_filter />
                <FilterChip label="Expired" value="expired" count=expired facet=cred_filter />
                <FilterChip label="No creds" value="none" count=none facet=cred_filter />
                <FilterChip label="With secrets" value="secrets" count=secrets facet=cred_filter />
                <FilterChip label="With certs" value="certs" count=certs facet=cred_filter />
            </div>
        </Show>
        // The count (with select-all) and the sort on ONE line — two bands of
        // chrome before, for what is a single "what am I looking at, in what
        // order" statement.
        <div class="app-list__metabar">
            <SelectAllBar
                count_label=count_label
                visible_ids=visible_ids
                selected=session.tenant_ui.selected_app_ids
            />
            // Sits directly above the rows it reorders, outside the collapsed
            // filter drawer: a sort an operator cannot see is a sort they will not
            // use, and it is not a filter — it never changes the result count.
            // Suppressed only for a tenant with no apps at all, where the onboarding
            // empty state is the whole message; a filtered-empty list keeps it so
            // the chrome doesn't jump as the operator widens the search back out.
            {(total > 0)
                .then(|| {
                    view! {
                        <div
                            class="app-list__sortbar"
                            role="group"
                            aria-label="Sort app registrations"
                        >
                            <span class="app-list__sortbar-label">
                                {move || {
                                    if sort.get().is_some() { "Sorted by" } else { "Not sorted. Sort by" }
                                }}
                            </span>
                            {sort_buttons}
                        </div>
                    }
                })}
        </div>
        {capped
            .then(|| {
                view! {
                    <Callout tone="warn" class="app-list__cap-notice">
                        {format!(
                            "Loaded the first {APPS_MAX} apps — search and filters apply within this set.",
                        )}
                    </Callout>
                }
            })}
        // The SP index's cap, which this list's own row count cannot see: the
        // rows are app registrations, but every pair link (and the export's
        // `PairedEnterpriseAppId`) is joined from that index, so an app whose
        // service principal is past it reads as one with no enterprise app.
        <PairingCapNotice />
        <VirtualRows items=sorted total=total />
    }
}

/// Reactive wrapper around the shared `VirtualList`: the empty state when
/// every row is filtered out, otherwise the keyed virtualized window.
#[component]
fn VirtualRows(
    items: Memo<Arc<Vec<Arc<ApplicationListRowDto>>>>,
    // The pre-filter tenant count, so an empty tenant gets an onboarding CTA
    // rather than the "adjust your filters" copy meant for a filtered-empty list.
    total: usize,
) -> impl IntoView {
    let session = use_session();
    // Here, not in `VirtualList`: the `<Show>` below unmounts the list when a
    // search matches nothing, and the carried offset must still reset then.
    reset_scroll_offset_on_change(items, session.tenant_ui.apps_scroll_top);
    // One clock for the whole window rather than one per row: the backend
    // classified `credential_status` at fetch time, so a row's relative expiry
    // is already a snapshot of that moment — re-reading the clock per row would
    // only let neighbouring rows disagree about "today".
    let now = Timestamp::now();
    view! {
        <Show
            when=move || items.with(|v| !v.is_empty())
            fallback=move || {
                if total == 0 {
                    view! {
                        <EmptyState
                            icon=IconName::AppWindow
                            title="No app registrations yet".to_string()
                            body="Create your first app registration to get started.".to_string()
                        >
                            <Button
                                class="btn-icon-label"
                                appearance=Signal::derive(|| ButtonAppearance::Primary)
                                on_click=Box::new(move |_| session.open_create_app())
                            >
                                <Icon name=IconName::Plus size=16 />
                                "New app"
                            </Button>
                        </EmptyState>
                    }
                        .into_any()
                } else {
                    view! {
                        <EmptyState
                            icon=IconName::Search
                            title="No matching apps".to_string()
                            body="Adjust your search or filters to widen the result set.".to_string()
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
                key={|row: &Arc<ApplicationListRowDto>| row.id.clone()}
                render_row=move |idx, row| view_row(idx, row, session, now).into_any()
                scroll_offset=session.tenant_ui.apps_scroll_top
            />
        </Show>
    }
}

/// One row of the window. The row is shared with the filter memos (an `Arc`),
/// so the few fields it renders are copied out here, once per row entering the
/// window, never per filter change.
fn view_row(
    idx: usize,
    row: Arc<ApplicationListRowDto>,
    session: crate::state::Session,
    now: Timestamp,
) -> impl IntoView {
    let paired_sp_id = row.paired_service_principal_id.clone();
    // One shared allocation for the row id; the per-handler captures below are
    // refcount bumps instead of String clones.
    let id: Arc<str> = row.id.as_str().into();
    let id_class = Arc::clone(&id);
    let id_click = Arc::clone(&id);
    let id_check = Arc::clone(&id);
    // Highlight every row that's open in the workspace (the working set), not a
    // single selection. Class name stays `--selected` so `pairing.rs`'s
    // scroll-settle selector keeps matching.
    let row_class = move || {
        let mut c = String::from("app-list__row");
        if session.is_open(OpenItemKind::AppReg, &id_class).is_some() {
            c.push_str(" app-list__row--selected");
        }
        c
    };
    let top = idx as f64 * ROW_HEIGHT;
    let display_name = if row.display_name.is_empty() {
        row.app_id.clone()
    } else {
        row.display_name.clone()
    };
    let title_name = display_name.clone();
    // Owned name copies for the open handlers (the open chip's label).
    let name_click = display_name.clone();
    let app_id_string = row.app_id.clone();
    // Descriptive per-row label for the bulk-select checkbox: the row's
    // display name plus its appId, so screen-reader users can tell rows apart
    // instead of hearing "Select for bulk actions" repeated.
    let check_label = format!("Select {display_name} ({app_id_string}) for bulk actions");

    // The credential state the list already filters on but never showed — so
    // "Expiring" narrowed the set without saying which credential expires when.
    let CredentialMeta {
        label: cred_label,
        tone: cred_tone,
        expiry: cred_expiry,
        exact: cred_exact,
        warn: cred_warn,
    } = credential_meta(
        row.credential_status,
        row.soonest_credential_expiry,
        row.next_credential_expiry,
        now,
    );
    let expiry_class = if cred_warn {
        "app-list__row-expiry app-list__row-expiry--warn"
    } else {
        "app-list__row-expiry"
    };
    // The wide-window columns: what the app authenticates with, when it was
    // created, and who can sign in to it.
    let creds_text = match (row.password_credential_count, row.key_credential_count) {
        (0, 0) => String::new(),
        (secrets, 0) => count_noun(secrets, "secret", "secrets"),
        (0, certs) => count_noun(certs, "cert", "certs"),
        (secrets, certs) => format!(
            "{} · {}",
            count_noun(secrets, "secret", "secrets"),
            count_noun(certs, "cert", "certs")
        ),
    };
    let created_text = row
        .created_date_time
        .map(|d| format!("Created {}", fmt_day(d)))
        .unwrap_or_default();
    let audience_text = match row.sign_in_audience.as_deref() {
        Some("AzureADMyOrg") => "Single tenant",
        Some("AzureADMultipleOrgs") => "Multitenant",
        Some("AzureADandPersonalMicrosoftAccount") => "Multitenant + personal",
        Some("PersonalMicrosoftAccount") => "Personal accounts",
        _ => "",
    };
    // Spelled out rather than left to the browser's name computation: the row
    // button's accessible name would otherwise be the concatenation of a type
    // chip, a truncated title, a badge and a monospace GUID.
    let row_label = match &cred_expiry {
        Some(expiry) => format!("{display_name} ({app_id_string}) — {cred_label}, {expiry}"),
        None => format!("{display_name} ({app_id_string}) — {cred_label}"),
    };

    view! {
        <div
            class=row_class
            style:top=format!("{top}px")
            style:height=format!("{ROW_HEIGHT}px")
        >
            <RowCheck
                label=check_label
                checked=Signal::derive(move || session.is_app_selected(&id_check))
                on_toggle=Callback::new(move |()| session.toggle_app_selected(id.to_string()))
            />
            <button
                class="app-list__row-btn"
                type="button"
                aria-label=row_label
                on:click=move |_| {
                    session.open_item(OpenItemKind::AppReg, id_click.to_string(), name_click.clone());
                }
            >
                <span class="row-meta">
                    <TypeChip kind=AppKind::AppRegistration compact=true />
                    // Name over id, as one block: everything else in the row
                    // (chip, badges, columns) centres on the row, not on the name.
                    <span class="app-list__row-main">
                        <span class="app-list__row-title" title=title_name>{display_name}</span>
                        <span class="app-list__row-appid">{app_id_string}</span>
                    </span>
                    <Badge label=cred_label tone=cred_tone />
                    // Always rendered (empty with no end date), so the columns
                    // after it line up from row to row on a wide window.
                    <span class=expiry_class title=cred_exact>
                        {cred_expiry.unwrap_or_default()}
                    </span>
                    // Shown only when the window has the room (`styles.css`,
                    // `.app-list__row-col`): a maximized window used to leave a
                    // 1,400px gap between the name and its badge, and the list
                    // could be sorted by a Created date it never displayed.
                    <span class="app-list__row-col">{creds_text}</span>
                    <span class="app-list__row-col">{created_text}</span>
                    <span class="app-list__row-col app-list__row-col--extra">{audience_text}</span>
                </span>
            </button>
            // A SIBLING of the row button, never nested inside it: nested
            // interactive content is invalid HTML, and Leptos builds the DOM
            // node-by-node so the parser never corrects it — the arrow's label
            // ended up spliced into the middle of the row's accessible name,
            // and Tab stopped on it between the name and the appId.
            {paired_sp_id
                .map(|sp_id| {
                    view! {
                        <button
                            class="pair-arrow"
                            type="button"
                            title="Jump to paired Enterprise Application"
                            aria-label="Jump to paired Enterprise Application"
                            on:click=move |_| jump_to_paired_enterprise(session, sp_id.clone())
                        >
                            "↔"
                        </button>
                    }
                })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::{SignedDuration, Timestamp};

    fn at(days: i64) -> Timestamp {
        "2026-09-02T12:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_hours(days * 24)
    }

    fn row(name: &str, expiry: Option<i64>, created: Option<i64>) -> Arc<ApplicationListRowDto> {
        Arc::new(ApplicationListRowDto {
            id: name.to_string(),
            app_id: format!("{name}-appid"),
            display_name: name.to_string(),
            sign_in_audience: None,
            publisher_domain: None,
            created_date_time: created.map(at),
            password_credential_count: 0,
            key_credential_count: 0,
            soonest_credential_expiry: expiry.map(at),
            next_credential_expiry: expiry.filter(|d| *d > 0).map(at),
            credential_status: ListCredentialStatus::None,
            paired_service_principal_id: None,
        })
    }

    fn names(rows: &[Arc<ApplicationListRowDto>]) -> Vec<&str> {
        rows.iter().map(|r| r.display_name.as_str()).collect()
    }

    #[test]
    fn name_sort_is_case_insensitive_in_both_directions() {
        let mut rows = vec![row("beta", None, None), row("Alpha", None, None)];
        sort_rows(&mut rows, AppSortCol::Name, false, at(0));
        assert_eq!(names(&rows), ["Alpha", "beta"]);
        sort_rows(&mut rows, AppSortCol::Name, true, at(0));
        assert_eq!(names(&rows), ["beta", "Alpha"]);
    }

    #[test]
    fn expiry_sort_puts_the_soonest_first_by_default() {
        let mut rows = vec![
            row("far", Some(90), None),
            row("soon", Some(3), None),
            row("gone", Some(-10), None),
        ];
        let desc = AppSortCol::Expiry.default_desc();
        sort_rows(&mut rows, AppSortCol::Expiry, desc, at(0));
        assert_eq!(names(&rows), ["gone", "soon", "far"]);
    }

    /// The sort goes by the date the row shows, not a lapsed one it hides.
    #[test]
    fn expiry_sort_follows_the_date_each_row_shows() {
        let mut lapsed_too = (*row("eleven", Some(-240), None)).clone();
        lapsed_too.next_credential_expiry = Some(at(11));
        let mut rows = vec![
            Arc::new(lapsed_too),
            row("twenty", Some(20), None),
            row("two", Some(2), None),
        ];
        sort_rows(&mut rows, AppSortCol::Expiry, false, at(0));
        assert_eq!(names(&rows), ["two", "eleven", "twenty"]);
    }

    #[test]
    fn created_sort_puts_the_newest_first_by_default() {
        let mut rows = vec![row("old", None, Some(-400)), row("new", None, Some(-2))];
        let desc = AppSortCol::Created.default_desc();
        sort_rows(&mut rows, AppSortCol::Created, desc, at(0));
        assert_eq!(names(&rows), ["new", "old"]);
    }

    /// A row the column cannot rank belongs at the bottom whichever way the
    /// column points — heading the descending view with "no credentials" would
    /// bury the very rows the sort was reached for.
    #[test]
    fn a_missing_value_sorts_last_in_both_directions() {
        let mut rows = vec![
            row("none", None, None),
            row("far", Some(90), None),
            row("soon", Some(3), None),
        ];
        sort_rows(&mut rows, AppSortCol::Expiry, false, at(0));
        assert_eq!(names(&rows), ["soon", "far", "none"]);
        sort_rows(&mut rows, AppSortCol::Expiry, true, at(0));
        assert_eq!(names(&rows), ["far", "soon", "none"]);
    }

    #[test]
    fn credential_meta_reuses_the_dashboard_badge_vocabulary() {
        let tone = |s| credential_meta(s, None, None, at(0)).tone;
        assert_eq!(tone(ListCredentialStatus::Active), BadgeTone::Ok);
        assert_eq!(tone(ListCredentialStatus::Expiring), BadgeTone::Warning);
        assert_eq!(tone(ListCredentialStatus::Expired), BadgeTone::Danger);
        assert_eq!(tone(ListCredentialStatus::None), BadgeTone::Unknown);
    }

    #[test]
    fn credential_meta_reads_forward_to_an_expiry_and_back_from_a_lapse() {
        let now = at(0);
        let soon = credential_meta(
            ListCredentialStatus::Expiring,
            Some(at(12)),
            Some(at(12)),
            now,
        );
        assert_eq!(soon.expiry.as_deref(), Some("12d left"));
        // The relative phrase is unciteable on its own, so the exact date rides
        // along as the hover title.
        assert_eq!(soon.exact.as_deref(), Some("2026-09-14"));

        // The same vocabulary in the past tense.
        let lapsed = credential_meta(
            ListCredentialStatus::Expired,
            Some(at(-3) - SignedDuration::from_hours(1)),
            None,
            now,
        );
        assert_eq!(lapsed.expiry.as_deref(), Some("Expired 3d ago"));
        // A live app whose soonest end date has passed: an older credential
        // lapsed, and the phrase says so instead of contradicting the badge.
        let mixed = credential_meta(
            ListCredentialStatus::Active,
            Some(at(-240) - SignedDuration::from_hours(1)),
            None,
            now,
        );
        assert_eq!(mixed.expiry.as_deref(), Some("one expired 240d ago"));

        // Nothing with an end date: the badge alone carries the state.
        let bare = credential_meta(ListCredentialStatus::None, None, None, now);
        assert!(bare.expiry.is_none() && bare.exact.is_none());
    }

    /// The green badge must not hide a live credential about to lapse, nor an
    /// old lapsed one take its place on the row.
    #[test]
    fn an_active_app_names_the_credential_about_to_expire() {
        let meta = |next, status| credential_meta(status, Some(at(-240)), next, at(0));
        let soon = meta(Some(at(11)), ListCredentialStatus::Active);
        assert_eq!(soon.label, "Active");
        assert_eq!(soon.expiry.as_deref(), Some("one expires in 11d"));
        assert_eq!(soon.exact.as_deref(), Some("2026-09-13"));
        assert!(soon.warn);
        let today = at(0) + SignedDuration::from_hours(5);
        assert_eq!(
            meta(Some(today), ListCredentialStatus::Active)
                .expiry
                .as_deref(),
            Some("one expires within 1d")
        );

        // The badge already warns: the plain phrase, about the live credential.
        let expiring = meta(Some(at(11)), ListCredentialStatus::Expiring);
        assert_eq!(expiring.expiry.as_deref(), Some("11d left"));
        assert!(!expiring.warn);

        // Nothing inside the warning window: the lapsed one is the news.
        let far = meta(Some(at(400)), ListCredentialStatus::Active);
        assert!(far.expiry.unwrap().starts_with("one expired"));
        assert!(!far.warn);
    }
}
