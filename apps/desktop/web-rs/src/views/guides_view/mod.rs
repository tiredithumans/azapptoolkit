//! The Guides page: written walkthroughs of common tasks, with buttons that
//! jump to where each step happens. The text lives in [`content`].
//!
//! Reading a guide here is a local signal. Following one, by its **Keep open
//! beside the app** button or any step's button, moves it to `Session::guide`,
//! which the shell shows in [`panel`] next to every page.

pub mod content;
pub mod panel;

use leptos::html;
use leptos::prelude::*;

use crate::components::icon::{Icon, IconName};
use crate::components::requires_role::RequiresRole;
use crate::components::ui::{Badge, BadgeTone, Button, ButtonAppearance, Callout, SectionHeader};
use crate::state::{OpenGuide, use_session};
use content::{GUIDES, Guide, Step, text_parts};

#[component]
pub fn GuidesView() -> impl IntoView {
    let session = use_session();
    let open: RwSignal<Option<usize>> = RwSignal::new(None);
    // The card to focus when the grid comes back, so closing a guide returns a
    // keyboard user to where they were.
    let return_to: RwSignal<Option<usize>> = RwSignal::new(None);

    view! {
        <div class="guides">
            <SectionHeader
                title="Guides"
                description="Step-by-step help with common tasks. Each guide says up front whether it changes your tenant."
            />
            {move || match open.get().and_then(|i| GUIDES.get(i)) {
                Some(guide) => {
                    view! {
                        <GuideDetail
                            guide=guide
                            on_back=Callback::new(move |()| {
                                return_to.set(open.get_untracked());
                                open.set(None);
                            })
                            on_follow=Callback::new(move |step| {
                                if let Some(guide) = open.get_untracked() {
                                    session.guide.set(Some(OpenGuide { guide, step }));
                                }
                                open.set(None);
                            })
                        />
                    }
                        .into_any()
                }
                None => view! { <GuideGrid open=open return_to=return_to /> }.into_any(),
            }}
        </div>
    }
}

fn change_badge(guide: &Guide) -> impl IntoView + use<> {
    if guide.changes.is_some() {
        view! { <Badge label="Makes changes" tone=BadgeTone::Warning /> }
    } else {
        view! { <Badge label="Read-only" tone=BadgeTone::Ok /> }
    }
}

#[component]
fn GuideGrid(open: RwSignal<Option<usize>>, return_to: RwSignal<Option<usize>>) -> impl IntoView {
    view! {
        <ul class="guides__grid">
            {GUIDES
                .iter()
                .enumerate()
                .map(|(i, guide)| {
                    let card: NodeRef<html::Button> = NodeRef::new();
                    Effect::new(move |_| {
                        if let Some(el) = card.get()
                            && return_to.get_untracked() == Some(i)
                        {
                            return_to.set(None);
                            let _ = el.focus();
                        }
                    });
                    view! {
                        <li>
                            <button
                                type="button"
                                class="guides__card"
                                node_ref=card
                                on:click=move |_| open.set(Some(i))
                            >
                                <span class="guides__card-title">{guide.title}</span>
                                <span class="guides__card-summary">{guide.summary}</span>
                                {change_badge(guide)}
                            </button>
                        </li>
                    }
                })
                .collect_view()}
        </ul>
    }
}

#[component]
fn GuideDetail(
    guide: &'static Guide,
    on_back: Callback<()>,
    /// Keep the guide open beside the app, at this step.
    on_follow: Callback<usize>,
) -> impl IntoView {
    let body_of = move |index: usize, step: &'static Step| {
        step_body(step, Callback::new(move |()| on_follow.run(index)))
    };
    // The card that had focus is gone; hand it to the guide's own heading.
    let heading: NodeRef<html::H2> = NodeRef::new();
    Effect::new(move |_| {
        if let Some(el) = heading.get() {
            let _ = el.focus();
        }
    });
    view! {
        <article class="guides__guide">
            <div>
                <Button
                    class="btn-icon-label"
                    appearance=ButtonAppearance::Subtle
                    on_click=move |_| on_back.run(())
                >
                    <Icon name=IconName::ChevronLeft size=14 />
                    "All guides"
                </Button>
            </div>
            <div class="guides__heading">
                <h2 node_ref=heading tabindex="-1">
                    {guide.title}
                </h2>
                {change_badge(guide)}
            </div>
            <p>{guide.why}</p>
            <div>
                <Button
                    appearance=ButtonAppearance::Primary
                    on_click=move |_| on_follow.run(0)
                >
                    "Keep open beside the app"
                </Button>
            </div>
            {(!guide.needs.is_empty())
                .then(|| {
                    view! {
                        <div class="guides__needs">
                            {guide
                                .needs
                                .iter()
                                .map(|key| view! { <RequiresRole capability_key=*key /> })
                                .collect_view()}
                        </div>
                    }
                })}
            {guide
                .changes
                .map(|changes| view! { <Callout tone="warn" role="note">{changes}</Callout> })}
            <ol class="guides__steps">
                {guide
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(i, step)| view! { <li>{body_of(i, step)}</li> })
                    .collect_view()}
            </ol>
            <section class="guides__check">
                <h3>"Check the result"</h3>
                {body_of(guide.steps.len(), &guide.check)}
            </section>
        </article>
    }
}

/// A step's text, with control names in bold, and its "go there" button, which
/// also runs `on_go`. The button does nothing behind an open dialog: it would
/// change the page underneath it.
fn step_body(step: &'static Step, on_go: Callback<()>) -> impl IntoView + use<> {
    let session = use_session();
    let text = text_parts(step.text, crate::util::accel_click())
        .into_iter()
        .map(|(is_label, part)| {
            if is_label {
                view! { <strong>{part}</strong> }.into_any()
            } else {
                part.into_any()
            }
        })
        .collect_view();
    view! {
        <p>{text}</p>
        {step
            .link
            .as_ref()
            .map(|link| {
                let go = link.go;
                let follow = move |_| {
                    if !crate::hooks::modal_is_open() {
                        go(session);
                        on_go.run(());
                    }
                };
                view! { <Button on_click=follow>{link.label}</Button> }
            })}
    }
}
