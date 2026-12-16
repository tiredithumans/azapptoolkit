//! The guide kept open beside the app: a side panel in a wide window, a strip
//! along the bottom showing one step at a time in a narrow one. Both are this
//! one markup; `styles.css` (`.guide-panel`) picks between them by width.
//!
//! The shell mounts it once, next to the page rather than inside it, and a
//! dialog's backdrop stops at its edge, so the steps stay readable through a
//! whole wizard.

use leptos::html;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::content::{GUIDES, Guide};
use super::step_body;
use crate::components::icon::IconName;
use crate::components::ui::{Button, ButtonAppearance, Callout, IconButton};
use crate::hooks::modal_is_open;
use crate::state::{OpenGuide, use_session};

#[component]
pub fn GuidePanel() -> impl IntoView {
    let session = use_session();
    // Keyed on the guide alone, so moving a step doesn't rebuild the panel.
    let shown = Memo::new(move |_| session.guide.get().map(|g| g.guide));
    move || {
        shown
            .get()
            .and_then(|index| GUIDES.get(index).map(|guide| (index, guide)))
            .map(|(index, guide)| view! { <PanelBody index=index guide=guide /> })
    }
}

#[component]
fn PanelBody(index: usize, guide: &'static Guide) -> impl IntoView {
    let session = use_session();
    // The closing "Check the result" counts as the last step.
    let last = guide.steps.len();
    let current = Memo::new(move |_| session.guide.get().map_or(0, |g| g.step.min(last)));
    let go_to = move |step: usize| session.guide.set(Some(OpenGuide { guide: index, step }));

    // Opening it hides the button that was clicked, so take the focus. A step
    // that opens a dialog keeps it there.
    let heading: NodeRef<html::H2> = NodeRef::new();
    Effect::new(move |_| {
        if let Some(el) = heading.get()
            && !modal_is_open()
        {
            let _ = el.focus();
        }
    });

    let step_class = move |step: usize| {
        if current.get() == step {
            "guide-panel__step guide-panel__step--current"
        } else {
            "guide-panel__step"
        }
    };
    let body_of = move |step: usize| {
        let data = guide.steps.get(step).unwrap_or(&guide.check);
        step_body(data, Callback::new(move |()| go_to(step)))
    };

    view! {
        <aside class="guide-panel" aria-label="Guide">
            <div class="guide-panel__head">
                <h2 node_ref=heading tabindex="-1">
                    {guide.title}
                </h2>
                <div class="guide-panel__pager">
                    <span role="status">
                        {move || format!("Step {} of {}", current.get() + 1, last + 1)}
                    </span>
                    <Button
                        appearance=ButtonAppearance::Subtle
                        disabled=Signal::derive(move || current.get() == 0)
                        on_click=move |_| go_to(current.get_untracked().saturating_sub(1))
                    >
                        "Back"
                    </Button>
                    <Button
                        disabled=Signal::derive(move || current.get() == last)
                        on_click=move |_| go_to((current.get_untracked() + 1).min(last))
                    >
                        "Next"
                    </Button>
                </div>
                <IconButton
                    icon=IconName::Close
                    aria_label="Close guide"
                    on_click=move |_| {
                        focus_current_page();
                        session.guide.set(None);
                    }
                />
            </div>
            <div class="guide-panel__body">
                {guide
                    .changes
                    .map(|changes| view! { <Callout tone="warn" role="note">{changes}</Callout> })}
                <ol class="guides__steps">
                    {(0..last)
                        .map(|step| view! { <li class=move || step_class(step)>{body_of(step)}</li> })
                        .collect_view()}
                </ol>
                <section class=move || format!("guides__check {}", step_class(last))>
                    <h3>"Check the result"</h3>
                    {body_of(last)}
                </section>
            </div>
        </aside>
    }
}

/// Closing the panel removes the focused button: hand focus to the current
/// page's row in the nav. A dialog keeps its own focus.
fn focus_current_page() {
    if modal_is_open() {
        return;
    }
    if let Some(row) = document()
        .query_selector(".nav__item--selected")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = row.focus();
    }
}
