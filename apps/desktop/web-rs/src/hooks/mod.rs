//! Shared reactive hooks.

use wasm_bindgen::JsCast;
use web_sys::{HtmlElement, HtmlInputElement};

pub mod one_time;
pub mod pane_tabs;
pub mod use_command;
pub mod use_debounced;
pub mod use_deferred_blur;
pub mod use_escape;
pub mod use_filtered_list;
pub mod use_focus_return;
pub mod use_focus_trap;
pub mod use_grid_keynav;
pub mod use_list_export;
pub mod use_menu_keynav;
pub mod use_progress_stream;
pub mod use_shortcuts;

pub use use_command::{CommandState, use_command};

/// The open item a detail pane is mounted for — provided by the workspace
/// around each pane, read by [`use_unsaved_marker`].
#[derive(Debug, Clone, Copy)]
pub struct OpenItemId(pub u64);

/// Report this component's unsaved-edit state to the open item it lives in, so
/// closing that item (a dock chip's ×, "Close all", Cmd/Ctrl-W, the dock cap)
/// asks before discarding the edits.
///
/// `dirty` is tracked reactively. The flag is cleared when the component is
/// disposed — by then the edits are gone or saved. A no-op outside the
/// workspace (a tab mounted on its own, as the GUI tests do).
///
/// Inside a detail-pane tab ([`pane_tabs::PaneTabs::slot`]) the report goes to
/// the pane instead, keyed by tab and by this call: the pane then knows WHICH
/// tab is dirty (a reload keeps that tab and rebuilds the others) and reports
/// the item as a whole. Two markers used to share the item's one flag, so a
/// clean tab mounting cleared a dirty sibling's report.
pub fn use_unsaved_marker(dirty: impl Fn() -> bool + 'static) {
    report_unsaved(crate::state::Unsaved::Edits, dirty);
}

/// The next id of a marker, unique for the process.
fn next_marker() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_MARKER: AtomicU64 = AtomicU64::new(0);
    NEXT_MARKER.fetch_add(1, Ordering::Relaxed)
}

/// [`use_unsaved_marker`] for either kind of loss; [`one_time`] reports the
/// other one.
fn report_unsaved(kind: crate::state::Unsaved, held: impl Fn() -> bool + 'static) {
    use leptos::prelude::*;

    if let (Some(pane_tabs::PaneDirtyTabs(set)), Some(pane_tabs::TabKey(tab))) = (
        use_context::<pane_tabs::PaneDirtyTabs>(),
        use_context::<pane_tabs::TabKey>(),
    ) {
        let key = (tab, next_marker());
        let report = move |want: bool| {
            // `try_`: the cleanup below can run after the pane's signal is gone.
            if set.try_with_untracked(|s| s.contains_key(&key)) == Some(!want) {
                set.try_update(|s| {
                    if want {
                        s.insert(key, kind);
                    } else {
                        s.remove(&key);
                    }
                });
            }
        };
        Effect::new(move |_| report(held()));
        on_cleanup(move || report(false));
        return;
    }
    let Some(OpenItemId(id)) = use_context::<OpenItemId>() else {
        return;
    };
    let session = crate::state::use_session();
    Effect::new(move |_| session.set_item_unsaved(id, held().then_some(kind)));
    on_cleanup(move || session.set_item_unsaved(id, None));
}

/// True when the keystroke came from a text-entry control, where a bare key
/// belongs to the caret and not to a binding.
///
/// The ONE "is the user typing?" predicate, shared by the window layer
/// ([`use_shortcuts`]) and the surface layer ([`use_grid_keynav`]). It lives in
/// this leaf module so neither hook reaches into the other, and so the two can
/// no longer drift (the window copy once treated every `<input>` as typing, so
/// `?` and `/` went dead after Space-toggling a row's bulk-select checkbox).
/// A checkbox, radio or button-type input is explicitly not a text field;
/// `textarea`, `select` and `contenteditable` are.
pub(crate) fn is_text_entry(ev: &leptos::ev::KeyboardEvent) -> bool {
    let Some(el) = ev.target().and_then(|t| t.dyn_into::<HtmlElement>().ok()) else {
        return false;
    };
    if el.is_content_editable() {
        return true;
    }
    match el.tag_name().to_ascii_lowercase().as_str() {
        "textarea" | "select" => true,
        "input" => !matches!(
            el.unchecked_ref::<HtmlInputElement>().type_().as_str(),
            "checkbox" | "radio" | "button" | "submit" | "reset"
        ),
        _ => false,
    }
}

/// True while any modal dialog is open.
///
/// Every dialog renders its `.modal-backdrop` only while it is open — each is
/// a `ModalShell`, which is `<Show>`-gated (and `SecretRevealDialog`'s is
/// mounted only while open) — so the backdrop's presence is the one app-wide
/// "a dialog owns the keyboard" signal. Open is not always on screen: a
/// dialog left open in a workspace pane or view that a Cmd/Ctrl shortcut then
/// hid keeps its backdrop in the DOM (`display:none` above it), and this
/// stays true until it closes. Window-level bindings (the workspace's
/// Escape, the bare-key shortcuts) gate on it so a keystroke meant for the
/// dialog doesn't also act on the page behind it, or stack a second dialog on
/// top.
pub(crate) fn modal_is_open() -> bool {
    leptos::prelude::document()
        .query_selector(".modal-backdrop")
        .ok()
        .flatten()
        .is_some()
}
