//! The "Open" dock — a persistent strip of chips for the shared, cross-entity
//! working set (`Session::open_items`). A chip click focuses its item in the
//! workspace (`Cmd`/`Ctrl`-click pins it for side-by-side compare); the ×
//! closes it. Mounted once by the shell so the set is visible from every view.
//! Modeled on `ToastHost` — it just renders a `Session`-owned `Vec`.

use leptos::prelude::*;

use crate::components::icon::{Icon, IconName};
use crate::components::type_chip::{AppKind, TypeChip};
use crate::state::{OpenItem, OpenItemKind, Session, Unsaved, use_session};

#[component]
pub fn OpenItemsDock() -> impl IntoView {
    let session = use_session();
    view! {
        <Show when=move || session.open_items.with(|l| !l.is_empty())>
            // `role="region"` + a label, for the reason the workspace overlay
            // documents at its own root: a bare `aria-label` on a generic `div`
            // has no role to attach to and is never announced. `region` rather
            // than `toolbar` because the chips are each their own tab stop —
            // `toolbar` would promise a roving tabindex and arrow keys that
            // aren't here (the keyboard route is Cmd/Ctrl-`[`/`]`), and it
            // wouldn't put the dock in the landmark list, which is the shortest
            // way to reach a strip that sits after the whole content slot.
            <div class="open-dock" role="region" aria-label="Open items">
                // Chips scroll; the "Close all" control stays pinned beside them.
                <div class="open-dock__chips">
                    <For each=move || session.open_items.get() key=|it| it.id let:item>
                        {dock_chip(session, item)}
                    </For>
                </div>
                // Inline discoverability hint for the compare gesture — in the
                // bar itself (user preference: no toast). Appears once a second
                // item makes comparing possible; hides while a 2-up compare is
                // active (the gesture has been found).
                <Show when=move || {
                    session.open_items.with(|l| l.len() > 1)
                        && session.shown_items.with(|s| s.len() < 2)
                }>
                    <span class="open-dock__hint">
                        {format!("{} a chip to compare", crate::util::accel_click())}
                    </span>
                </Show>
                // Only meaningful with more than one open — a lone chip's × already
                // closes it.
                <Show when=move || session.open_items.with(|l| l.len() > 1)>
                    <button
                        type="button"
                        class="open-dock__clear"
                        title="Close all open items"
                        on:click=move |_| session.request_close_all_items()
                    >
                        "Close all"
                    </button>
                </Show>
            </div>
        </Show>
    }
}

/// The `AppKind` glyph for a dock chip. The dock doesn't carry an MI's subtype,
/// so a managed identity shows the generic chip. Shared with the workspace
/// pane-bar so a chip and its pane's title show the same kind glyph.
pub(crate) fn chip_kind(kind: OpenItemKind) -> AppKind {
    match kind {
        OpenItemKind::AppReg => AppKind::AppRegistration,
        OpenItemKind::Enterprise => AppKind::EnterpriseApp,
        OpenItemKind::ManagedIdentity => AppKind::ManagedIdentityUnknown,
    }
}

fn dock_chip(session: Session, item: OpenItem) -> impl IntoView {
    let id = item.id;
    let app_kind = chip_kind(item.kind);
    // Read the title live from the signal (rather than capturing it) so a
    // re-open with a corrected name updates the chip — the keyed `<For>` won't
    // rebuild this row on a title-only change.
    let label = move || {
        session
            .open_items
            .with(|l| l.iter().find(|it| it.id == id).map(|it| it.title.clone()))
            .unwrap_or_default()
    };
    let is_active = move || session.shown_items.with(|s| s.contains(&id));
    let chip_class = move || {
        let mut c = String::from("open-dock__chip");
        if is_active() {
            c.push_str(" open-dock__chip--active");
        }
        c
    };
    view! {
        <div class=chip_class>
            <button
                type="button"
                class="open-dock__chip-main"
                aria-pressed=move || if is_active() { "true" } else { "false" }
                // Surface the otherwise-invisible compare gesture; keeps the
                // live-title behavior (closure form) the label comment requires.
                title=move || {
                    format!(
                        "{} — click to focus · {} to compare side-by-side",
                        label(),
                        crate::util::accel_click(),
                    )
                }
                on:click=move |ev: leptos::ev::MouseEvent| {
                    session.focus_item(id, ev.meta_key() || ev.ctrl_key());
                }
            >
                <TypeChip kind=app_kind compact=true />
                <span class="open-dock__chip-label">{label}</span>
                {move || {
                    let (title, spoken) = match session
                        .dirty_items
                        .with(|d| d.get(&id).copied())?
                    {
                        Unsaved::Edits => ("Unsaved changes", " (unsaved changes)"),
                        Unsaved::OneTimeValue => {
                            ("One-time secret not saved", " (one-time secret not saved)")
                        }
                    };
                    Some(
                        view! {
                            <span class="open-dock__chip-unsaved" title=title>
                                <span aria-hidden="true">"●"</span>
                                <span class="visually-hidden">{spoken}</span>
                            </span>
                        },
                    )
                }}
            </button>
            <button
                type="button"
                class="open-dock__close"
                // Six open chips announced six identical "Close"es, so a
                // screen-reader user could not tell which one they were about
                // to close. Same live-title closure as the label above, so it
                // self-corrects with the chip.
                aria-label=move || format!("Close {}", label())
                title=move || format!("Close {}", label())
                on:click=move |ev: leptos::ev::MouseEvent| {
                    ev.stop_propagation();
                    session.request_close_item(id);
                }
            >
                <Icon name=IconName::Close size=14 />
            </button>
        </div>
    }
}
