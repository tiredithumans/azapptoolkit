use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::field::claim_field_id;

/// A single-line text box bound both ways to `value`: a `<span class="ui-input">`
/// drawing the box around a bare `<input type="text">`. It replaces Thaw's
/// `Input`, of which the app used `value`, `placeholder`, `id` and the suffix
/// slot.
///
/// **Naming.** Inside a labelled [`Field`] the input takes the field's id, so
/// the visible label names it. Outside one, pass `aria_label` (it lands on the
/// `<input>` itself), or pass `id` and write the `<label for>` yourself. A
/// placeholder is not a name: it is gone after the first keystroke.
///
/// **The box is the click target.** A press anywhere on the box that is not the
/// `<input>` (the padding, or a control in `suffix`) focuses the input and
/// keeps the focus there, so the clear (×) of a [`SearchInput`] does not blur
/// the field it clears.
///
/// The handlers hold only the signal and write it with `try_set`, so an event
/// the browser delivers while the element is being removed (Chromium blurs a
/// focused element synchronously on removal) has nothing disposed to call.
///
/// [`Field`]: super::Field
/// [`SearchInput`]: super::SearchInput
#[component]
pub fn Input(
    value: RwSignal<String>,
    /// Static text or a signal.
    #[prop(optional, into)]
    placeholder: MaybeProp<String>,
    /// The `<input>`'s id; defaults to the enclosing labelled `Field`'s.
    #[prop(optional, into)]
    id: Option<String>,
    /// The accessible name, for an input no `<label>` names.
    #[prop(optional, into)]
    aria_label: Option<String>,
    /// The `autocomplete` attribute, for a box that must not offer past entries.
    #[prop(optional, into)]
    autocomplete: Option<String>,
    /// Content drawn inside the box, after the text (a clear button).
    #[prop(optional)]
    suffix: Option<Children>,
) -> impl IntoView {
    let id = id.or_else(claim_field_id);
    let input_ref = NodeRef::<html::Input>::new();
    let class = if suffix.is_some() {
        "ui-input ui-input--suffix"
    } else {
        "ui-input"
    };
    let on_mousedown = move |ev: ev::MouseEvent| {
        let on_the_input = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .is_some_and(|el| el.tag_name() == "INPUT");
        if on_the_input {
            return;
        }
        ev.prevent_default();
        if let Some(input) = input_ref.get_untracked() {
            let _ = input.focus();
        }
    };
    view! {
        <span class=class on:mousedown=on_mousedown>
            <input
                type="text"
                class="ui-input__input"
                id=id
                aria-label=aria_label
                autocomplete=autocomplete
                placeholder=move || placeholder.get()
                node_ref=input_ref
                prop:value=move || value.get()
                on:input=move |ev| {
                    value.try_set(event_target_value(&ev));
                }
            />
            {suffix.map(|suffix| view! { <span class="ui-input__suffix">{suffix()}</span> })}
        </span>
    }
}
