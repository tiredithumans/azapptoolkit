//! GUI functionality tests for the App Registrations list — the anchor view
//! that proves the harness. These mount the *real* `ApplicationList` component
//! in a headless browser with the Tauri backend mocked (no tenant, no Graph),
//! and assert on what a user would see and do: rows render, the filter narrows
//! them, the error/empty states show, and the Refresh button fires the right
//! command.
//!
//! `#![cfg(target_arch = "wasm32")]` keeps these out of the host `just web-test`
//! run (they only execute under `just web-itest` via wasm-bindgen-test in a
//! browser). Build/run requires the `test-support` feature.
#![cfg(target_arch = "wasm32")]

use azapptoolkit_core::audit::ListCredentialStatus;
use jiff::{SignedDuration, Timestamp};
use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_web_rs::bindings::applications::DirectoryIndexStatus;
use azapptoolkit_web_rs::components::index_cap_notice::pairing_cap_message;
use azapptoolkit_web_rs::ipc_mock;
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::views::application_list::ApplicationList;

/// The text input the list filters on (the only non-checkbox input in the pane;
/// row + select-all controls are checkboxes).
const SEARCH: &str = ".app-list input:not([type=checkbox])";
/// Result-count line from `SelectAllBar` — reflects the filtered total
/// independent of row virtualization, so it's the robust assertion target.
const COUNT: &str = ".app-list__count";

#[wasm_bindgen_test]
async fn loads_and_renders_rows() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM", "Fabrikam API", "Northwind Portal"]),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });

    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;
    assert_eq!(ts::query_all(".app-list__row").len(), 3);
}

#[wasm_bindgen_test]
async fn search_narrows_rows() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM", "Fabrikam API", "Northwind Portal"]),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;

    // Typing is debounced (~300ms) then applied in memory; wait_for polls past it.
    ts::set_input_value(SEARCH, "contoso");
    ts::wait_for(|| ts::text(COUNT) == "1 of 3 app registrations").await;
    assert_eq!(ts::query_all(".app-list__row").len(), 1);
}

/// SCL-01: an operator pastes the appId out of a sign-in log or a ticket. The
/// list printed that id on every row while matching only the display name.
#[wasm_bindgen_test]
async fn search_matches_the_app_id() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM", "Fabrikam API", "Northwind Portal"]),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;

    // `fixtures::app_row` derives the appId from the object id (`obj-1-appid`).
    ts::set_input_value(SEARCH, "obj-1-appid");
    ts::wait_for(|| ts::text(COUNT) == "1 of 3 app registrations").await;
    assert_eq!(ts::query_all(".app-list__row").len(), 1);
}

/// SCL-02: the credential state the list already filters on now reaches the row.
#[wasm_bindgen_test]
async fn rows_show_credential_state_and_expiry() {
    ts::reset();
    let mut rows = fixtures::apps(&["Expiring App"]);
    rows[0].credential_status = ListCredentialStatus::Expiring;
    // Plus an hour so the render's own `Timestamp::now()`, taken a few ms later,
    // still truncates to 9 whole days rather than 8.
    rows[0].soonest_credential_expiry =
        Some(Timestamp::now() + SignedDuration::from_hours(9 * 24) + SignedDuration::from_hours(1));
    ts::mock_ok("list_applications_with_pairing", &rows);

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::query(".app-list__row").is_some()).await;

    assert_eq!(ts::text(".app-list__row .badge"), "Expiring");
    assert_eq!(ts::text(".app-list__row-expiry"), "9d left");
}

/// SCL-02: rows arrive in whatever order Graph returned; the sort is applied
/// between the filtered set and the virtualized window.
#[wasm_bindgen_test]
async fn sorting_by_name_reorders_the_rows() {
    ts::reset();
    // Deliberately a fixture whose Graph order heads with neither the A→Z nor
    // the Z→A row, so all three steps of the cycle are distinguishable.
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Mike", "Alpha", "Zulu"]),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;
    assert_eq!(ts::text(".app-list__row-title"), "Mike");

    // The toggle's state is a real `"true"`/`"false"` string, never a boolean
    // attribute (`aria-pressed=""` / absent).
    let pressed =
        || ts::query(".app-list__sortbar button").and_then(|b| b.get_attribute("aria-pressed"));
    assert_eq!(pressed().as_deref(), Some("false"));

    assert!(ts::text(".app-list__sortbar-label").contains("Not sorted"));

    // Name: A→Z, then reversed, then back to the order Graph returned.
    ts::click(".app-list__sortbar button");
    ts::wait_for(|| ts::text(".app-list__row-title") == "Alpha").await;
    assert_eq!(pressed().as_deref(), Some("true"));
    assert_eq!(ts::text(".app-list__sortbar-label"), "Sorted by");
    ts::click(".app-list__sortbar button");
    ts::wait_for(|| ts::text(".app-list__row-title") == "Zulu").await;
    assert_eq!(pressed().as_deref(), Some("true"));
    ts::click(".app-list__sortbar button");
    ts::wait_for(|| ts::text(".app-list__row-title") == "Mike").await;
    assert_eq!(pressed().as_deref(), Some("false"));
    assert_eq!(ts::query_all(".app-list__row").len(), 3);
}

/// A11Y-06: the pairing arrow is a SIBLING of the row button, not a button
/// nested inside one — which is invalid HTML and put the arrow's label in the
/// middle of the row's accessible name.
#[wasm_bindgen_test]
async fn the_pair_arrow_is_not_nested_in_the_row_button() {
    ts::reset();
    let mut rows = fixtures::apps(&["Paired App"]);
    rows[0].paired_service_principal_id = Some("sp-0".to_string());
    ts::mock_ok("list_applications_with_pairing", &rows);

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::query(".pair-arrow").is_some()).await;

    assert!(ts::query(".app-list__row-btn .pair-arrow").is_none());
    assert!(ts::query(".app-list__row > .pair-arrow").is_some());
}

/// A11Y-02: crossing the inventory by Tab alone costs ~2 presses per row. The
/// rendered window carries a roving tabindex and Arrow/Home/End move it.
#[wasm_bindgen_test]
async fn arrow_keys_move_focus_between_rows() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["First App", "Second App", "Third App"]),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;
    // Exactly one row is in the tab order at a time (the roving tabindex).
    ts::wait_for(|| ts::query_all(".app-list__row[tabindex='0']").len() == 1).await;

    // The tab stop rides along with focus, so it is what the move is read from.
    ts::focus(".app-list__row");
    ts::press_key(".app-list__row", "ArrowDown");
    assert!(ts::text(".app-list__row[tabindex='0']").contains("Second App"));
    ts::press_key(".app-list__row[tabindex='0']", "ArrowUp");
    assert!(ts::text(".app-list__row[tabindex='0']").contains("First App"));
}

/// Keyboard focus on a row used to die with the row's DOM when the window
/// scrolled past it: focus fell to <body>, the arrows went dead and the tab
/// stop jumped to the top of the window. The focused row now stays rendered
/// until focus leaves the list.
#[wasm_bindgen_test]
async fn a_focused_row_survives_scrolling_out_of_the_window() {
    use wasm_bindgen::JsCast;

    ts::reset();
    let names: Vec<String> = (0..200).map(|i| format!("App {i:03}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    ts::mock_ok("list_applications_with_pairing", &fixtures::apps(&names));

    // GUI tests load no `styles.css`: give the scroller a real viewport and the
    // rows their absolute positioning (ROW_HEIGHT is 52px).
    let _m = ts::mount_view(|| {
        view! {
            <style>
                {".app-list__scroller{height:260px;overflow:auto;position:relative}\
                  .app-list__sizer{position:relative}\
                  .app-list__row{position:absolute;left:0;width:100%}"}
            </style>
            <ApplicationList />
        }
    });
    ts::wait_for(|| ts::text(COUNT) == "200 app registrations").await;
    ts::wait_for(|| ts::query_all(".app-list__row[tabindex='0']").len() == 1).await;

    ts::focus(".app-list__row");
    assert!(ts::text(".app-list__row[tabindex='0']").contains("App 000"));

    let scroller: web_sys::HtmlElement = ts::query(".app-list__scroller")
        .expect("the list scroller")
        .unchecked_into();
    let scroll_to = |rows: i32| {
        scroller.set_scroll_top(rows * 52);
        let scrolled = web_sys::Event::new("scroll").unwrap();
        scroller.dispatch_event(&scrolled).unwrap();
    };
    let row_zero_keeps_focus = |step: &str| {
        assert!(
            ts::query_all(".app-list__row")
                .iter()
                .any(|r| r.text_content().unwrap_or_default().contains("App 000")),
            "{step}: the focused row is still rendered"
        );
        assert!(
            ts::focused_matches(".app-list__row"),
            "{step}: and still focused"
        );
        assert!(
            ts::text(".app-list__row[tabindex='0']").contains("App 000"),
            "{step}: and still the tab stop"
        );
    };

    // Nine rows down: the first step that pushes row 0 out of the window, so
    // the window grows past it (a wheel scroll's shape) rather than replacing
    // every row at once.
    scroll_to(9);
    ts::wait_for(|| ts::body_contains("App 021")).await;
    row_zero_keeps_focus("nine rows down");

    // Sixty rows down: nothing of the old window survives but the pinned row.
    scroll_to(60);
    ts::wait_for(|| ts::body_contains("App 060")).await;
    row_zero_keeps_focus("sixty rows down");

    // And back: the pinned row is inside the window again, with no move.
    scroll_to(0);
    ts::wait_for(|| !ts::body_contains("App 060")).await;
    row_zero_keeps_focus("back at the top");
}

/// From a focused row the window has scrolled away from, the arrow keys step to
/// that row's real neighbour — scrolling it into view — rather than to the
/// window's edge row (the DOM neighbour of a row kept rendered outside the
/// window), in both directions and from either side of the window; they stop
/// at the list's ends; Home reaches the top from far down; and focus survives
/// every jump in between (a jump can move the focused row's node, which drops
/// focus unless the list carries it through).
#[wasm_bindgen_test]
async fn arrows_from_a_row_scrolled_out_of_view_step_to_its_neighbour() {
    use wasm_bindgen::JsCast;

    ts::reset();
    let names: Vec<String> = (0..200).map(|i| format!("App {i:03}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    ts::mock_ok("list_applications_with_pairing", &fixtures::apps(&names));

    // GUI tests load no `styles.css`: give the scroller a real viewport and the
    // rows their absolute positioning (ROW_HEIGHT is 52px).
    let _m = ts::mount_view(|| {
        view! {
            <style>
                {".app-list__scroller{height:260px;overflow:auto;position:relative}\
                  .app-list__sizer{position:relative}\
                  .app-list__row{position:absolute;left:0;width:100%}"}
            </style>
            <ApplicationList />
        }
    });
    ts::wait_for(|| ts::text(COUNT) == "200 app registrations").await;
    ts::wait_for(|| ts::query_all(".app-list__row[tabindex='0']").len() == 1).await;

    let scroller: web_sys::HtmlElement = ts::query(".app-list__scroller")
        .expect("the list scroller")
        .unchecked_into();
    // The browser's own scroll event: a programmatic `scrollTop` change fires
    // one asynchronously; dispatching it here as well keeps the test off the
    // frame clock (the list's handler is idempotent).
    let scrolled = || {
        let ev = web_sys::Event::new("scroll").unwrap();
        scroller.dispatch_event(&ev).unwrap();
    };
    let scroll_to = |rows: i32| {
        scroller.set_scroll_top(rows * 52);
        scrolled();
    };
    // The focused ROW's text — empty when focus is anywhere else (on <body>,
    // whose text would contain every rendered row and pass any check).
    let focused_row = || {
        document()
            .active_element()
            .filter(|e| e.matches(".app-list__row").unwrap_or(false))
            .and_then(|e| e.text_content())
            .unwrap_or_default()
    };
    let focus_row = |name: &str| {
        let row: web_sys::HtmlElement = ts::query_all(".app-list__row")
            .into_iter()
            .find(|r| r.text_content().unwrap_or_default().contains(name))
            .unwrap_or_else(|| panic!("row {name} is rendered"))
            .unchecked_into();
        row.focus().unwrap();
    };
    const FOCUSED: &str = ".app-list__row[tabindex='0']";
    let press = |key: &str| {
        ts::press_key(FOCUSED, key);
        scrolled();
    };

    // Row 0 focused, then scrolled sixty rows away: it stays rendered and
    // focused, pinned above the window.
    focus_row("App 000");
    scroll_to(60);
    ts::wait_for(|| ts::body_contains("App 060")).await;
    ts::wait_until("App 000 keeps focus", || focused_row().contains("App 000")).await;

    // ArrowUp: row 0 is the list's first row, so nothing moves.
    press("ArrowUp");
    ts::tick().await;
    assert!(focused_row().contains("App 000"), "no row above the first");

    // ArrowDown: row 1, scrolled back into view — not App 052, the window's
    // first rendered row and row 0's DOM neighbour.
    press("ArrowDown");
    ts::wait_until("focus on App 001", || focused_row().contains("App 001")).await;
    assert!(
        ts::text(FOCUSED).contains("App 001"),
        "and it is the tab stop"
    );
    assert!(
        scroller.scroll_top() < 10 * 52,
        "the list scrolled back to the neighbour (scrollTop {})",
        scroller.scroll_top()
    );

    // A row pinned BELOW the window: both arrows step to its own neighbours.
    scroll_to(100);
    ts::wait_for(|| ts::body_contains("App 100")).await;
    focus_row("App 100");
    scroll_to(0);
    ts::wait_for(|| ts::body_contains("App 005")).await;
    ts::wait_until("App 100 keeps focus", || focused_row().contains("App 100")).await;
    press("ArrowDown");
    ts::wait_until("focus on App 101", || focused_row().contains("App 101")).await;
    scroll_to(0);
    ts::wait_for(|| ts::body_contains("App 005")).await;
    ts::wait_until("App 101 keeps focus", || focused_row().contains("App 101")).await;
    press("ArrowUp");
    ts::wait_until("focus on App 100", || focused_row().contains("App 100")).await;

    // A row pinned ABOVE the window, other than row 0: ArrowUp steps up.
    scroll_to(150);
    ts::wait_for(|| ts::body_contains("App 150")).await;
    ts::wait_until("App 100 keeps focus", || focused_row().contains("App 100")).await;
    press("ArrowUp");
    ts::wait_until("focus on App 099", || focused_row().contains("App 099")).await;

    // Home from far down: the top, focused.
    press("Home");
    ts::wait_until("focus on App 000", || focused_row().contains("App 000")).await;
    assert_eq!(scroller.scroll_top(), 0);
}

/// On a list shorter than the view, End has nothing to scroll: the last row is
/// already rendered, so it must be focused on the spot. It used to wait for a
/// scroll that never came, and End did nothing.
#[wasm_bindgen_test]
async fn end_reaches_the_last_row_of_a_list_shorter_than_the_view() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["First App", "Second App", "Third App"]),
    );
    // A 260px viewport over three 52px rows, as `styles.css` lays them out.
    let _m = ts::mount_view(|| {
        view! {
            <style>
                {".app-list__scroller{height:260px;overflow:auto;position:relative}\
                  .app-list__sizer{position:relative}\
                  .app-list__row{position:absolute;left:0;width:100%}"}
            </style>
            <ApplicationList />
        }
    });
    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;
    ts::wait_for(|| ts::query_all(".app-list__row[tabindex='0']").len() == 1).await;

    ts::focus(".app-list__row");
    ts::press_key(".app-list__row[tabindex='0']", "End");
    assert!(ts::text(".app-list__row[tabindex='0']").contains("Third App"));
    assert!(ts::focused_matches(".app-list__row"));
    ts::press_key(".app-list__row[tabindex='0']", "Home");
    assert!(ts::text(".app-list__row[tabindex='0']").contains("First App"));
}

#[wasm_bindgen_test]
async fn error_state_renders_message() {
    ts::reset();
    ts::mock_err(
        "list_applications_with_pairing",
        &fixtures::ui_error(
            "consent_required",
            "Admin consent is required for Microsoft Graph",
        ),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });

    ts::wait_for(|| ts::query(".app-list__error").is_some()).await;
    assert!(ts::text(".app-list__error").contains("Admin consent is required"));
}

#[wasm_bindgen_test]
async fn empty_tenant_shows_create_cta() {
    ts::reset();
    ts::mock_ok("list_applications_with_pairing", &fixtures::no_apps());

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });

    ts::wait_for(|| ts::text(COUNT) == "0 app registrations").await;
    assert_eq!(ts::query_all(".app-list__row").len(), 0);
    // A genuinely empty tenant gets an onboarding CTA, not the "adjust your
    // filters" copy meant for a filtered-empty list.
    ts::wait_for(|| ts::query(".ui-empty__title").is_some()).await;
    assert_eq!(ts::text(".ui-empty__title"), "No app registrations yet");
    assert!(ts::text(".ui-empty").contains("New app"));
}

/// The rows are app registrations, so the SP index's cap hides none of them —
/// it hides their pairing. An app whose service principal is past the cap
/// shows no pair link and exports no `PairedEnterpriseAppId`, exactly like an
/// app with no enterprise application, and the row count cannot say so: the
/// list has to ask the backend. It asks the cache-only form, so drawing the
/// notice never starts an SP-index scan.
#[wasm_bindgen_test]
async fn a_truncated_sp_index_says_the_pair_links_are_partial() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM"]),
    );
    ts::mock_ok(
        "get_cached_directory_index_status",
        &Some(DirectoryIndexStatus {
            sp_index_truncated: true,
            sp_index_cap: 10_000,
        }),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });

    ts::wait_until("the pairing cap notice", || {
        ts::body_contains(&pairing_cap_message(10_000))
    })
    .await;
    assert!(
        ts::body_contains("PairedEnterpriseAppId"),
        "the notice names the export column it also covers"
    );
    assert_eq!(
        ts::call_count("get_directory_index_status"),
        0,
        "the fetching form would scan a cold SP index just for the notice"
    );
}

/// Mounts the list with `status` as the cache-only index status and waits
/// until that reply has had time to render.
async fn mount_with_cached_status(
    status: Option<DirectoryIndexStatus>,
) -> azapptoolkit_web_rs::test_support::Mounted {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM"]),
    );
    ts::mock_ok("get_cached_directory_index_status", &status);
    let mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "1 app registrations").await;
    ts::wait_for(|| ts::call_count("get_cached_directory_index_status") >= 1).await;
    // The reply resolves and the notice's `Suspend` settles a tick or two later.
    for _ in 0..5 {
        ts::tick().await;
    }
    mounted
}

#[wasm_bindgen_test]
async fn an_untruncated_sp_index_adds_no_pairing_notice() {
    let _mounted = mount_with_cached_status(Some(DirectoryIndexStatus {
        sp_index_truncated: false,
        sp_index_cap: 10_000,
    }))
    .await;
    assert!(!ts::body_contains("PairedEnterpriseAppId"));
}

/// An SP index that is not cached draws no notice — and no scan to find out.
#[wasm_bindgen_test]
async fn an_uncached_sp_index_adds_no_pairing_notice_and_no_scan() {
    let _mounted = mount_with_cached_status(None).await;
    assert!(!ts::body_contains("PairedEnterpriseAppId"));
    assert_eq!(ts::call_count("get_directory_index_status"), 0);
}

#[wasm_bindgen_test]
async fn refresh_invokes_invalidate_list_cache() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Solo App"]),
    );
    ts::mock_ok("invalidate_list_cache", &()); // command returns ()

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "1 app registrations").await;

    ts::click("button[aria-label=\"Refresh App Registrations\"]");

    ts::wait_for(|| ts::call_count("invalidate_list_cache") >= 1).await;
    let call = ts::last_call("invalidate_list_cache").expect("recorded call");
    assert_eq!(call.arg_str("tenantId").as_deref(), Some("test-tenant"));
    // The per-page Refresh scopes invalidation to this list's kind only.
    assert_eq!(call.arg_str("kind").as_deref(), Some("apps"));
}

/// Refresh refetches only once the backend has dropped its cached list. The
/// backend's cache-hit path is synchronous, so a refetch started before the
/// invalidation lands re-serves the very list Refresh meant to drop. The mock
/// plays that cache: it serves the old rows until the invalidation arrives.
#[wasm_bindgen_test]
async fn refresh_refetches_only_after_the_cache_is_dropped() {
    ts::reset();
    ipc_mock::mock_each("list_applications_with_pairing", |_| {
        if ts::call_count("invalidate_list_cache") == 0 {
            fixtures::apps(&["Before Refresh"])
        } else {
            fixtures::apps(&["After Refresh"])
        }
    });
    ts::mock_ok("invalidate_list_cache", &());

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::body_contains("Before Refresh")).await;

    ts::click("button[aria-label=\"Refresh App Registrations\"]");

    ts::wait_for(|| ts::body_contains("After Refresh")).await;
    let call = ts::last_call("invalidate_list_cache").expect("recorded call");
    assert_eq!(call.arg_str("tenantId").as_deref(), Some("test-tenant"));
    assert_eq!(call.arg_str("kind").as_deref(), Some("apps"));
}

/// A reload (delete, remove-expired, "Fix", Refresh) remounts the loaded list
/// body — its `<Suspense>` re-runs — and used to throw the operator back to the
/// first row of a long list. The offset now lives on `tenant_ui` and is
/// replayed into the fresh scroller; a search still snaps to the top.
#[wasm_bindgen_test]
async fn refetch_keeps_the_scroll_position() {
    use wasm_bindgen::JsCast;

    ts::reset();
    let names: Vec<String> = (0..200).map(|i| format!("App {i:03}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    ts::mock_ok("list_applications_with_pairing", &fixtures::apps(&names));

    // GUI tests load no `styles.css`: give the scroller a real viewport and the
    // rows their absolute positioning (ROW_HEIGHT is 52px).
    let m = ts::mount_view(|| {
        view! {
            <style>
                {".app-list__scroller{height:260px;overflow:auto;position:relative}\
                  .app-list__sizer{position:relative}\
                  .app-list__row{position:absolute;left:0;width:100%}"}
            </style>
            <ApplicationList />
        }
    });
    ts::wait_for(|| ts::text(COUNT) == "200 app registrations").await;

    let scroller = || -> web_sys::HtmlElement {
        ts::query(".app-list__scroller")
            .expect("the list scroller")
            .unchecked_into()
    };
    let el = scroller();
    el.set_scroll_top(5200);
    let _ = el.dispatch_event(&web_sys::Event::new("scroll").unwrap());
    ts::wait_for(|| m.session.tenant_ui.apps_scroll_top.get_untracked() >= 5000.0).await;

    m.session.bump_apps_reload();
    ts::wait_for(|| ts::call_count("list_applications_with_pairing") >= 2).await;
    // A new scroller element, landed back at the operator's row.
    ts::wait_for(|| {
        ts::query(".app-list__scroller")
            .map(|el| el.unchecked_into::<web_sys::HtmlElement>().scroll_top() >= 5000)
            .unwrap_or(false)
            && ts::body_contains("App 100")
    })
    .await;

    // A new row set within the instance still starts at the top.
    ts::set_input_value(SEARCH, "App 1");
    ts::wait_for(|| m.session.tenant_ui.apps_scroll_top.get_untracked() == 0.0).await;
}

/// A search that matches nothing unmounts the list (the empty state replaces
/// it) before the list's own snap-to-top can run. The carried offset must still
/// reset, or the next non-empty result would reopen at the old row set's
/// position instead of the top.
#[wasm_bindgen_test]
async fn an_empty_search_does_not_carry_the_offset_into_the_next_result() {
    use wasm_bindgen::JsCast;

    ts::reset();
    let names: Vec<String> = (0..200).map(|i| format!("App {i:03}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    ts::mock_ok("list_applications_with_pairing", &fixtures::apps(&names));

    let m = ts::mount_view(|| {
        view! {
            <style>
                {".app-list__scroller{height:260px;overflow:auto;position:relative}\
                  .app-list__sizer{position:relative}\
                  .app-list__row{position:absolute;left:0;width:100%}"}
            </style>
            <ApplicationList />
        }
    });
    ts::wait_for(|| ts::text(COUNT) == "200 app registrations").await;

    let el: web_sys::HtmlElement = ts::query(".app-list__scroller")
        .expect("the list scroller")
        .unchecked_into();
    el.set_scroll_top(5200);
    let _ = el.dispatch_event(&web_sys::Event::new("scroll").unwrap());
    ts::wait_for(|| m.session.tenant_ui.apps_scroll_top.get_untracked() >= 5000.0).await;

    ts::set_input_value(SEARCH, "no such app");
    ts::wait_for(|| ts::body_contains("No matching apps")).await;
    ts::wait_for(|| m.session.tenant_ui.apps_scroll_top.get_untracked() == 0.0).await;

    // 100 rows (5200px) under a 260px viewport: a stale 5200 would clamp to a
    // non-zero offset here, so a zero really is "started at the top".
    ts::set_input_value(SEARCH, "App 0");
    ts::wait_for(|| ts::text(COUNT) == "100 of 200 app registrations").await;
    ts::wait_for(|| ts::body_contains("App 000")).await;
    // Give a (wrong) replay from the mount effect / ResizeObserver its chance.
    for _ in 0..10 {
        ts::tick().await;
    }
    let scroller: web_sys::HtmlElement = ts::query(".app-list__scroller")
        .expect("the list is back")
        .unchecked_into();
    assert_eq!(scroller.scroll_top(), 0, "the new result starts at the top");
    assert_eq!(m.session.tenant_ui.apps_scroll_top.get_untracked(), 0.0);
    assert!(ts::body_contains("App 000"));
}

/// Home's "With secrets" metric drills here (`open_apps_with_facet`): the list
/// lands filtered to apps holding a client secret, with the collapsed filter
/// drawer opened once by the destination-aware one-shot so the active chip is
/// visible.
#[wasm_bindgen_test]
async fn a_home_drill_lands_on_the_with_secrets_chip() {
    ts::reset();
    let mut with_secret = fixtures::app_row("app-1", "Payroll API");
    with_secret.password_credential_count = 1;
    let mut cert_only = fixtures::app_row("app-2", "HR Sync");
    cert_only.password_credential_count = 0;
    cert_only.key_credential_count = 1;
    ts::mock_ok(
        "list_applications_with_pairing",
        &vec![with_secret, cert_only],
    );

    let m = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "2 app registrations").await;
    assert!(
        ts::query(".filter-chips").is_none(),
        "drawer starts collapsed"
    );

    m.session.open_apps_with_facet("secrets");

    ts::wait_for(|| ts::query(".filter-chips").is_some()).await;
    ts::wait_for(|| ts::text(COUNT) == "1 of 2 app registrations").await;
    assert!(ts::body_contains("Payroll API"));
    assert!(!ts::body_contains("HR Sync"));
    assert!(ts::body_contains("With secrets"));
    assert_eq!(
        m.session.tenant_ui.pending_open_filters.get_untracked(),
        None
    );
    assert_eq!(m.session.tenant_ui.apps_facet.get_untracked(), "secrets");
}

/// The two date filters sat under a visible `<label>` that labelled nothing
/// (no `for`, no wrapping), so a screen reader announced two bare "date"
/// fields. Each carries its own name, in the order it renders; the saved-view
/// name box is named too, not left to its placeholder.
#[wasm_bindgen_test]
async fn filter_drawer_fields_have_accessible_names() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM"]),
    );

    let _mounted = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "1 app registrations").await;

    if ts::query_all(".date-range-field__native").is_empty() {
        ts::click(".filter-toggle");
    }
    ts::wait_for(|| ts::query_all(".date-range-field__native").len() == 2).await;
    let names: Vec<String> = ts::query_all(".date-range-field__native")
        .iter()
        .map(|el| el.get_attribute("aria-label").unwrap_or_default())
        .collect();
    assert_eq!(names, ["Created before", "Created after"]);

    ts::click_button_labelled("+ Save view");
    ts::wait_for(|| ts::query(".saved-views__input").is_some()).await;
    assert!(
        ts::query("input.saved-views__input[aria-label=\"View name\"]").is_some(),
        "the saved-view name box needs a name beyond its placeholder"
    );
}

/// The filter chip whose visible label (not its count) reads `label`. Chip
/// `textContent` includes the count, so match the label child.
fn chip(label: &str) -> Option<web_sys::Element> {
    ts::query_all(".filter-chip").into_iter().find(|c| {
        c.query_selector(".filter-chip__label")
            .ok()
            .flatten()
            .and_then(|l| l.text_content())
            .is_some_and(|t| t.trim() == label)
    })
}

fn attr(el: Option<web_sys::Element>, name: &str) -> Option<String> {
    el.and_then(|e| e.get_attribute(name))
}

/// The Filters toggle says whether its drawer is open, and the facet chips say
/// which one is applied, as real `"true"`/`"false"` strings — the active chip
/// used to be marked by color alone, and a bare-bool binding renders
/// `aria-expanded=""` / nothing, which no screen reader reads as a state.
#[wasm_bindgen_test]
async fn filter_toggle_and_chips_expose_their_state() {
    use wasm_bindgen::JsCast;
    ts::reset();
    let mut with_secret = fixtures::app_row("app-1", "Payroll API");
    with_secret.password_credential_count = 1;
    let mut cert_only = fixtures::app_row("app-2", "HR Sync");
    cert_only.password_credential_count = 0;
    cert_only.key_credential_count = 1;
    ts::mock_ok(
        "list_applications_with_pairing",
        &vec![with_secret, cert_only],
    );

    let _m = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "2 app registrations").await;
    assert!(
        ts::query(".filter-chips").is_none(),
        "drawer starts collapsed"
    );
    assert_eq!(
        attr(ts::query(".filter-toggle"), "aria-expanded").as_deref(),
        Some("false")
    );

    ts::click(".filter-toggle");
    ts::wait_for(|| ts::query(".filter-chips").is_some()).await;
    assert_eq!(
        attr(ts::query(".filter-toggle"), "aria-expanded").as_deref(),
        Some("true")
    );

    assert_eq!(attr(chip("All"), "aria-pressed").as_deref(), Some("true"));
    assert_eq!(
        attr(chip("With secrets"), "aria-pressed").as_deref(),
        Some("false")
    );
    let chips = ts::query_all(".filter-chip");
    assert!(!chips.is_empty());
    for c in &chips {
        let state = c.get_attribute("aria-pressed");
        assert!(
            matches!(state.as_deref(), Some("true" | "false")),
            "every chip carries a string aria-pressed, got {state:?} on {:?}",
            c.text_content()
        );
    }

    chip("With secrets")
        .expect("With secrets chip")
        .unchecked_ref::<web_sys::HtmlElement>()
        .click();
    ts::wait_for(|| {
        attr(chip("With secrets"), "aria-pressed").as_deref() == Some("true")
            && attr(chip("All"), "aria-pressed").as_deref() == Some("false")
    })
    .await;
}

/// F369: the drawer's created-on window is part of a saved view. A view
/// restores it; a view saved WITHOUT one clears an active window — applying
/// must never silently keep fewer rows than the view's name promises.
#[wasm_bindgen_test]
async fn saved_views_carry_the_date_range_and_clear_it() {
    use wasm_bindgen::JsCast;
    ts::reset();
    // Views persist in localStorage across tests on the same origin; start
    // from an empty "apps" view list so chip assertions are about THIS test.
    if let Some(ls) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = ls.remove_item("azapptoolkit:savedviews:test-tenant:apps");
        let _ = ls.remove_item("azapptoolkit:savedviews::apps");
    }
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM"]),
    );

    let _m = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "1 app registrations").await;

    if ts::query_all(".date-range-field__native").is_empty() {
        ts::click(".filter-toggle");
    }
    ts::wait_for(|| ts::query_all(".date-range-field__native").len() == 2).await;
    let dates = || {
        ts::query_all(".date-range-field__native")
            .into_iter()
            .filter_map(|e| e.dyn_into::<web_sys::HtmlInputElement>().ok())
            .map(|i| i.value())
            .collect::<Vec<_>>()
    };
    let clear_dates = || {
        ts::set_input_value("input[aria-label=\"Created before\"]", "");
        ts::set_input_value("input[aria-label=\"Created after\"]", "");
    };

    // Save a view WITH a window (created 2026-01-02…2026-01-10) — the chip's
    // tooltip names the window it will restore.
    ts::set_input_value("input[aria-label=\"Created before\"]", "2026-01-10");
    ts::set_input_value("input[aria-label=\"Created after\"]", "2026-01-02");
    ts::click_button_labelled("+ Save view");
    ts::wait_for(|| ts::query("input.saved-views__input").is_some()).await;
    ts::set_input_value("input.saved-views__input", "Q1 window");
    ts::click_button_labelled("Save");
    ts::wait_for(|| ts::body_contains("Q1 window")).await;
    assert!(
        ts::query(".saved-view-chip__apply[title=\"Q1 window · created 2026-01-02…2026-01-10\"]")
            .is_some(),
        "the chip says which window it restores"
    );

    // Clearing the drawer, then applying the chip, restores both dates.
    clear_dates();
    ts::wait_for(|| dates().iter().all(|v| v.is_empty())).await;
    ts::click(".saved-view-chip__apply");
    ts::wait_for(|| dates() == ["2026-01-10", "2026-01-02"]).await;

    // A view saved WITHOUT a range clears an active one on apply.
    clear_dates();
    ts::click_button_labelled("+ Save view");
    ts::wait_for(|| ts::query("input.saved-views__input").is_some()).await;
    ts::set_input_value("input.saved-views__input", "All time");
    ts::click_button_labelled("Save");
    ts::wait_for(|| ts::body_contains("All time")).await;

    ts::set_input_value("input[aria-label=\"Created after\"]", "2026-01-02");
    ts::wait_for(|| dates()[1] == "2026-01-02").await;
    ts::click(".saved-view-chip__apply[aria-label=\"Apply saved view All time\"]");
    ts::wait_for(|| dates().iter().all(|v| v.is_empty())).await;
}

/// "What you see is what you export", order included: the inventory export
/// hands the save command exactly the rows the facet left, in the order the
/// sort put them. The list holds its rows as shared `Arc`s and the binding
/// borrows them, so this also pins that each still reaches the wire as a
/// whole row object.
#[wasm_bindgen_test]
async fn export_saves_the_shown_rows_in_the_shown_order() {
    ts::reset();
    let mut zulu = fixtures::app_row("app-1", "Zulu");
    zulu.password_credential_count = 1;
    let mut cert_only = fixtures::app_row("app-2", "Mike");
    cert_only.key_credential_count = 1;
    let mut alpha = fixtures::app_row("app-3", "Alpha");
    alpha.password_credential_count = 1;
    ts::mock_ok(
        "list_applications_with_pairing",
        &vec![zulu, cert_only, alpha],
    );
    ts::mock_ok("save_applications_to_file", &Option::<String>::None);

    let m = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "3 app registrations").await;

    m.session.tenant_ui.apps_facet.set("secrets".to_string());
    ts::wait_for(|| ts::text(COUNT) == "2 of 3 app registrations").await;
    // Name, A→Z: the reverse of the order Graph returned the two in.
    ts::click(".app-list__sortbar button");
    ts::wait_for(|| ts::text(".app-list__row-title") == "Alpha").await;

    ts::click_button_labelled("Export");
    ts::wait_for(|| !ts::query_all("[role=\"menuitem\"]").is_empty()).await;
    ts::click_button_labelled("Export as CSV…");
    ts::wait_for(|| ts::call_count("save_applications_to_file") == 1).await;

    let call = ts::last_call("save_applications_to_file").expect("recorded call");
    assert_eq!(call.arg_str("format").as_deref(), Some("csv"));
    let rows = call
        .args
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("a rows array");
    let names: Vec<_> = rows
        .iter()
        .map(|r| r.get("display_name").and_then(|n| n.as_str()))
        .collect();
    assert_eq!(names, [Some("Alpha"), Some("Zulu")]);
    assert_eq!(
        rows[0].get("app_id").and_then(|v| v.as_str()),
        Some("app-3-appid"),
        "each row goes over whole, not as a bare name"
    );
}

/// Cross-tenant leakage, the repo's #1 footgun. This view stays mounted across
/// a tenant switch, and its export snapshot used to outlive the rows it came
/// from: tenant B's list fails to load, so the loaded list never mounts to
/// replace it, and the export saved tenant A's app registrations.
#[wasm_bindgen_test]
async fn export_after_a_tenant_switch_never_saves_the_previous_tenants_rows() {
    ts::reset();
    ts::mock_ok(
        "list_applications_with_pairing",
        &fixtures::apps(&["Contoso CRM", "Fabrikam API"]),
    );
    ts::mock_ok("save_applications_to_file", &Option::<String>::None);

    let m = ts::mount_view(|| view! { <ApplicationList /> });
    ts::wait_for(|| ts::text(COUNT) == "2 app registrations").await;

    ts::mock_err(
        "list_applications_with_pairing",
        &fixtures::ui_error("forbidden", "Insufficient privileges in this tenant"),
    );
    let mut other = ts::test_tenant();
    other.tenant_id = "other-tenant".into();
    m.session.set_active_tenant(Some(other));
    ts::wait_for(|| ts::body_contains("Insufficient privileges in this tenant")).await;

    ts::click_button_labelled("Export");
    ts::wait_for(|| !ts::query_all("[role=\"menuitem\"]").is_empty()).await;
    ts::click_button_labelled("Export as CSV…");
    for _ in 0..5 {
        ts::tick().await;
    }
    assert_eq!(
        ts::call_count("save_applications_to_file"),
        0,
        "the export saved the previous tenant's app registrations"
    );
}
