use leptos::ev::MouseEvent;
use leptos::prelude::*;

use crate::components::ui::{Button, ButtonAppearance};

/// The "Open" button at the end of a table row. Enter on the focused row presses
/// this one (`hooks::use_grid_keynav`), wherever it is in the row: a row that
/// shows an app id has the button that copies it first.
#[component]
pub fn RowOpenButton(#[prop(into)] on_click: Callback<MouseEvent>) -> impl IntoView {
    view! {
        <Button
            attr:data-row-open=""
            appearance=Signal::derive(|| ButtonAppearance::Subtle)
            on_click=on_click
        >
            "Open"
        </Button>
    }
}
