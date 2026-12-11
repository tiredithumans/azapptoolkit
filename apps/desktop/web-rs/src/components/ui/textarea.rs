use leptos::prelude::*;

use super::field::claim_field_id;

/// A multi-line text box bound both ways to `value`: a `<span class="ui-textarea">`
/// drawing the box around a bare `<textarea>`. It replaces Thaw's `Textarea`, of
/// which the app used `value` and `placeholder`.
///
/// Named like an [`Input`]: by the enclosing labelled [`Field`], or by
/// `aria_label` (on the `<textarea>` itself) where there is none. It does not
/// resize, and grows no wider than its container: in a `Field` (a grid) it
/// fills the row.
///
/// [`Input`]: super::Input
/// [`Field`]: super::Field
#[component]
pub fn Textarea(
    value: RwSignal<String>,
    /// Static text or a signal.
    #[prop(optional, into)]
    placeholder: MaybeProp<String>,
    /// The accessible name, for a textarea no `<label>` names.
    #[prop(optional, into)]
    aria_label: Option<String>,
) -> impl IntoView {
    let id = claim_field_id();
    view! {
        <span class="ui-textarea">
            <textarea
                class="ui-textarea__textarea"
                id=id
                aria-label=aria_label
                placeholder=move || placeholder.get()
                prop:value=move || value.get()
                on:input=move |ev| {
                    value.try_set(event_target_value(&ev));
                }
            ></textarea>
        </span>
    }
}
