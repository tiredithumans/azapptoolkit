use leptos::ev::MouseEvent;
use leptos::html;
use leptos::prelude::*;

/// How much emphasis a [`Button`] carries. The ladder is described beside the
/// `.ui-button` rules in `styles.css`: one `Primary` per surface, `Secondary`
/// for its alternatives, `Subtle` for chrome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonAppearance {
    /// A bordered button on the surface colour: alternatives and sibling
    /// actions (Cancel, View all, Show more).
    #[default]
    Secondary,
    /// The filled accent button: the one advancing action of a surface.
    Primary,
    /// No border or fill until hovered: toolbar and row chrome.
    Subtle,
}

impl ButtonAppearance {
    /// The modifier class for this appearance. `Secondary` is the base rule,
    /// but it still gets a class so a test (or a rule) can tell it apart.
    fn class(self) -> &'static str {
        match self {
            Self::Secondary => "ui-button--secondary",
            Self::Primary => "ui-button--primary",
            Self::Subtle => "ui-button--subtle",
        }
    }
}

/// A labelled push button: a plain `<button type="button">` with the
/// `ui-button` class. It replaces Thaw's `Button` and keeps the prop names the
/// call sites already used (`appearance`, `disabled`, `class`, `on_click`).
///
/// The root is the `<button>` itself, with nothing wrapped around it, so an
/// `attr:aria-label` / `attr:title` / `attr:aria-expanded` written on the
/// component lands on the element, and the children are its only content (the
/// GUI tests find a button by its exact text).
///
/// `disabled` sets the native attribute, which already keeps the browser from
/// delivering a click and takes the button out of the tab order; the handler
/// checks it again because a script can still call `click()`.
///
/// What Thaw's had and this does not, because nothing used it: `size`,
/// `shape`, `icon`, `loading`, `block`, `disabled_focusable` and the
/// `Transparent` appearance. An in-button spinner is a [`Spinner`] child, and
/// an icon-only button is an [`IconButton`].
///
/// [`Spinner`]: super::Spinner
/// [`IconButton`]: super::IconButton
#[component]
pub fn Button(
    /// Emphasis; `Secondary` when omitted.
    #[prop(optional, into)]
    appearance: Signal<ButtonAppearance>,
    #[prop(optional, into)] disabled: Signal<bool>,
    /// Extra classes for the `<button>` (`button--danger`, `btn-icon-label`).
    #[prop(optional, into)]
    class: String,
    /// The element, for a caller that has to move focus onto the button.
    #[prop(optional)]
    node_ref: NodeRef<html::Button>,
    /// Called on a click while the button is enabled. `try_run`, because the
    /// click that closes a dialog can dispose the owner of this callback
    /// before a second, already queued, click is delivered.
    #[prop(into)]
    on_click: Callback<MouseEvent>,
    children: Children,
) -> impl IntoView {
    let classes = move || {
        let mut classes = String::from("ui-button ");
        classes.push_str(appearance.get().class());
        if !class.is_empty() {
            classes.push(' ');
            classes.push_str(&class);
        }
        classes
    };
    let click = move |ev: MouseEvent| {
        if disabled.get_untracked() {
            return;
        }
        on_click.try_run(ev);
    };
    view! {
        <button
            type="button"
            class=classes
            disabled=move || disabled.get()
            node_ref=node_ref
            on:click=click
        >
            {children()}
        </button>
    }
}
