use leptos::prelude::*;

use crate::components::ui::CopyableId;

/// An id in an Overview's `.read-grid`: its label over the whole value with a
/// copy button. All three detail panes show their ids with this one.
#[component]
pub fn ReadId(label: &'static str, #[prop(into)] value: String) -> impl IntoView {
    view! {
        <div class="read-grid__item">
            <dt>{label}</dt>
            <dd>
                <CopyableId value=value label=label.to_lowercase() full=true />
            </dd>
        </div>
    }
}
