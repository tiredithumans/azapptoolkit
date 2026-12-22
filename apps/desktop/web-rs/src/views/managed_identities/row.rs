//! Virtualized managed-identity list row: subtype-aware type chip + name +
//! app id, reusing the shared `app-list__*` classes so the MI list matches the
//! App Registration / Enterprise Application lists.

use std::sync::Arc;

use leptos::prelude::*;

use crate::bindings::managed_identity::{ManagedIdentityDto, MiSubtype};
use crate::components::type_chip::{AppKind, TypeChip};
use crate::components::ui::{Badge, BadgeTone};
use crate::constants::*;
use crate::state::{OpenItemKind, use_session};

pub(crate) fn chip_kind_for(subtype: MiSubtype) -> AppKind {
    match subtype {
        MiSubtype::SystemAssigned => AppKind::ManagedIdentitySystem,
        MiSubtype::UserAssigned => AppKind::ManagedIdentityUser,
        MiSubtype::Unknown => AppKind::ManagedIdentityUnknown,
    }
}

/// Which kind of identity a row is, in words: the chip only says it is one.
fn subtype_text(subtype: MiSubtype) -> &'static str {
    match subtype {
        MiSubtype::SystemAssigned => "System-assigned",
        MiSubtype::UserAssigned => "User-assigned",
        MiSubtype::Unknown => "",
    }
}

// Reuses the shared `app-list__*` row classes (and the VirtualList scroller)
// so the managed-identity list matches the App Registration / Enterprise
// Application lists exactly. Rows are absolutely positioned inside the sizer.
// The row is shared with the filter memos (an `Arc`), so the few fields it
// renders are copied out here, once per row entering the window, never per
// filter change.
pub(super) fn render_row(idx: usize, mi: Arc<ManagedIdentityDto>) -> impl IntoView {
    let session = use_session();
    // One shared allocation for the row id; the per-handler captures below are
    // refcount bumps instead of String clones.
    let id: Arc<str> = mi.id.as_str().into();
    let id_for_click = Arc::clone(&id);
    // Highlight every row open in the workspace (the working set). Class name
    // stays `--selected` so `pairing.rs`'s scroll-settle selector keeps matching.
    let row_class = move || {
        let mut c = String::from("app-list__row");
        if session
            .is_open(OpenItemKind::ManagedIdentity, &id)
            .is_some()
        {
            c.push_str(" app-list__row--selected");
        }
        c
    };
    let chip_kind = chip_kind_for(mi.mi_subtype);
    // Mirrors the Enterprise Apps row: the Enabled/Disabled facet filtered on a
    // state the row never displayed.
    let is_disabled = mi.account_enabled == Some(false);
    let top = idx as f64 * ROW_HEIGHT;
    let display_name = if mi.display_name.is_empty() {
        mi.app_id.clone()
    } else {
        mi.display_name.clone()
    };
    let title_name = display_name.clone();
    let name_for_open = display_name.clone();
    // Screen readers announce the row by name — without this the button's
    // accessible name is whatever the chip + truncated spans happen to
    // concatenate to (the sibling lists both label their rows).
    let subtype = subtype_text(mi.mi_subtype);
    let row_label = if subtype.is_empty() {
        format!("Open managed identity {display_name}")
    } else {
        format!("Open managed identity {display_name}, {subtype}")
    };
    let app_id = mi.app_id.clone();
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
                    session.open_item(
                        OpenItemKind::ManagedIdentity,
                        id_for_click.to_string(),
                        name_for_open.clone(),
                    );
                }
            >
                <span class="row-meta">
                    <TypeChip kind=chip_kind compact=true />
                    // Name over id, as one block: everything else in the row
                    // (chip, badges, columns) centres on the row, not on the name.
                    <span class="app-list__row-main">
                        <span class="app-list__row-title" title=title_name>{display_name}</span>
                        <span class="app-list__row-appid">{app_id}</span>
                    </span>
                    {is_disabled
                        .then(|| {
                            view! {
                                <Badge
                                    label="Disabled"
                                    tone=BadgeTone::Unknown
                                    title="Sign-in is disabled for this managed identity."
                                />
                            }
                        })}
                    <span class="app-list__row-col app-list__row-col--always">{subtype}</span>
                </span>
            </button>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chip_kind_for_maps_each_subtype() {
        assert_eq!(
            chip_kind_for(MiSubtype::SystemAssigned),
            AppKind::ManagedIdentitySystem
        );
        assert_eq!(
            chip_kind_for(MiSubtype::UserAssigned),
            AppKind::ManagedIdentityUser
        );
        assert_eq!(
            chip_kind_for(MiSubtype::Unknown),
            AppKind::ManagedIdentityUnknown
        );
    }
}
