use std::sync::atomic::{AtomicUsize, Ordering};

use leptos::context::Provider;
use leptos::prelude::*;

/// One id per labelled field, so each `<label for>` points at one control.
static NEXT_FIELD_ID: AtomicUsize = AtomicUsize::new(0);

/// What a labelled [`Field`] offers the controls inside it: the id its
/// `<label for>` names, and whether a control has taken it yet.
#[derive(Clone)]
struct FieldControl {
    id: String,
    claimed: StoredValue<bool>,
}

/// The context every [`Field`] provides to its children, and only to them:
/// `None` under an unlabelled one, so a field nested in a labelled field does
/// not hand the outer label's id to its own control.
#[derive(Clone)]
struct FieldSlot(Option<FieldControl>);

/// The id of the enclosing labelled [`Field`], for the first [`Input`] or
/// [`Textarea`] mounted inside it; `None` outside one, or once another control
/// holds it. The claim is given back when the control is unmounted, so a
/// control re-created by a `Show` is still the one its label names.
///
/// Thaw handed the same id to every control under a `Field`, so a field with
/// two inputs rendered a duplicate DOM id; here the label names the first.
///
/// [`Input`]: super::Input
/// [`Textarea`]: super::Textarea
pub(super) fn claim_field_id() -> Option<String> {
    let field = use_context::<FieldSlot>()?.0?;
    if field.claimed.try_get_value()? {
        return None;
    }
    field.claimed.set_value(true);
    let claimed = field.claimed;
    on_cleanup(move || {
        claimed.try_update_value(|c| *c = false);
    });
    Some(field.id)
}

/// A form row: a visible `<label>` above whatever control the children render.
/// It replaces Thaw's `Field`, of which the app used only `label`.
///
/// The label names the first [`Input`] or [`Textarea`] inside it (its `for` is
/// their `id`), through context, so it also reaches one rendered by a child
/// component such as `VaultPicker`. A control that is neither (a
/// [`Select`], a [`DateInput`], a raw `<input type="checkbox">`) is not
/// reached and must name itself, as each of those primitives does.
///
/// Without a `label` it is only the grid wrapper, and names nothing.
///
/// `group` is for a label over several controls that each have their own name
/// (a set of checkboxes): the wrapper becomes a `role="group"` named by the
/// label text, which is then a `<span>`, not a `<label for>` that could only
/// point at one of them. No control inside takes the id. It needs a `label`:
/// without one there is nothing to name the group, and it stays a plain wrapper.
///
/// [`Input`]: super::Input
/// [`Textarea`]: super::Textarea
/// [`Select`]: super::Select
/// [`DateInput`]: super::DateInput
#[component]
pub fn Field(
    #[prop(optional, into)] label: Option<String>,
    #[prop(optional)] group: bool,
    children: Children,
) -> impl IntoView {
    // `Provider`, not `provide_context`: a component body runs in its parent's
    // owner, so a bare `provide_context` here would also reach the inputs that
    // follow this field, and one of them would take a label that is not its.
    let control = label.as_ref().map(|_| FieldControl {
        id: format!("ui-field-{}", NEXT_FIELD_ID.fetch_add(1, Ordering::Relaxed)),
        claimed: StoredValue::new(false),
    });
    if group {
        let id = control.map(|c| c.id);
        let label = label.zip(id.clone()).map(|(text, id)| {
            view! {
                <span class="ui-field__label" id=id>
                    {text}
                </span>
            }
        });
        return view! {
            <div class="ui-field" role=id.as_ref().map(|_| "group") aria-labelledby=id>
                {label}
                <Provider value=FieldSlot(None)>{children()}</Provider>
            </div>
        }
        .into_any();
    }
    let label = label.zip(control.clone()).map(|(text, control)| {
        view! {
            <label class="ui-field__label" for=control.id>
                {text}
            </label>
        }
    });
    view! {
        <div class="ui-field">
            {label} <Provider value=FieldSlot(control)>{children()}</Provider>
        </div>
    }
    .into_any()
}
