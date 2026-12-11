//! The design-system primitives' keyboard and ARIA contracts, mounted bare.
//!
//! `components/ui` carries the app-wide keyboard behaviour — `TabBar`'s roving
//! tabindex and arrow keys, `DataTable`'s row navigation, `ModalShell`'s focus
//! trap — and every other GUI module only exercised them incidentally through
//! whichever view happened to mount them. Each contract is pinned here on the
//! primitive itself, so a regression names the primitive.
//!
//! Lives in shard 4: every one of these primitives is already linked there
//! (Settings mounts TabBar and DetailSkeleton, Key Vault mounts DataTable, the
//! shortcuts tests mount ModalShell), so the module adds only test code.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_web_rs::components::modal_shell::ModalShell;
use azapptoolkit_web_rs::components::ui::{
    Button, ButtonAppearance, DataTable, Field, Input, SkeletonList, TabBar, TabBarItem, Textarea,
    tab_id,
};
use azapptoolkit_web_rs::test_support::{self as ts};

/// A tab strip names itself, keeps exactly one tab stop, moves selection AND
/// focus with the arrows (wrapping) and Home/End, and links its tabs to the
/// panel it switches.
#[wasm_bindgen_test]
async fn tab_bar_names_itself_and_moves_with_arrows_home_and_end() {
    ts::reset();
    let selected = RwSignal::new("b".to_string());
    let _m = ts::mount_view(move || {
        view! {
            <TabBar
                label="Letters"
                panel_id="letters-panel"
                selected=selected
                items=vec![
                    TabBarItem { value: "a", label: "A" },
                    TabBarItem { value: "b", label: "B" },
                    TabBarItem { value: "c", label: "C" },
                ]
            />
            <div
                id="letters-panel"
                role="tabpanel"
                aria-labelledby=move || tab_id("letters-panel", &selected.get())
            >
                "panel"
            </div>
        }
    });
    ts::wait_until("the tablist", || ts::query("[role=tablist]").is_some()).await;
    let list = ts::query("[role=tablist]").unwrap();
    assert_eq!(list.get_attribute("aria-label").as_deref(), Some("Letters"));

    // Roving tabindex: the selected tab is the one tab stop, and it names its panel.
    assert_eq!(ts::query_all("[role=tab][tabindex='0']").len(), 1);
    assert_eq!(ts::text("[role=tab][tabindex='0']"), "B");
    let active = ts::query("[role=tab][aria-selected='true']").unwrap();
    assert_eq!(
        active.get_attribute("aria-controls").as_deref(),
        Some("letters-panel")
    );
    assert_eq!(
        active.get_attribute("id").as_deref(),
        Some("letters-panel-tab-b")
    );

    ts::focus("#letters-panel-tab-b");
    ts::press_key("#letters-panel-tab-b", "ArrowRight");
    ts::tick().await;
    assert_eq!(selected.get_untracked(), "c");
    assert!(
        ts::focused_matches("#letters-panel-tab-c"),
        "focus follows selection"
    );
    ts::press_key("#letters-panel-tab-c", "ArrowRight");
    ts::tick().await;
    assert_eq!(selected.get_untracked(), "a", "wraps at the end");
    ts::press_key("#letters-panel-tab-a", "ArrowLeft");
    ts::tick().await;
    assert_eq!(selected.get_untracked(), "c", "wraps at the start");
    ts::press_key("#letters-panel-tab-c", "Home");
    ts::tick().await;
    assert_eq!(selected.get_untracked(), "a");
    ts::press_key("#letters-panel-tab-a", "End");
    ts::tick().await;
    assert_eq!(selected.get_untracked(), "c");
    assert_eq!(ts::query_all("[role=tab][tabindex='0']").len(), 1);
    assert_eq!(
        ts::query("#letters-panel")
            .unwrap()
            .get_attribute("aria-labelledby")
            .as_deref(),
        Some("letters-panel-tab-c"),
        "the panel is labelled by the active tab"
    );
}

/// A `DataTable` seeds one tab stop among its rows, Home/End/arrows move it,
/// and Enter activates the focused row's first button.
#[wasm_bindgen_test]
async fn data_table_rows_take_arrows_home_end_and_enter() {
    ts::reset();
    let clicked = RwSignal::new(String::new());
    let _m = ts::mount_view(move || {
        view! {
            <DataTable
                headers=vec!["Name", ""]
                rows=vec!["one", "two", "three"]
                empty_message="none"
                row=move |name: &'static str| {
                    view! {
                        <tr>
                            <td>{name}</td>
                            <td>
                                <button type="button" on:click=move |_| clicked.set(name.to_string())>
                                    "Open"
                                </button>
                            </td>
                        </tr>
                    }
                        .into_any()
                }
            />
        }
    });
    let rows = ".data-table tbody tr";
    ts::wait_until("three rows", || ts::query_all(rows).len() == 3).await;
    ts::wait_until("the roving tab stop", || {
        ts::query(".data-table tbody tr[tabindex='0']").is_some()
    })
    .await;
    assert_eq!(ts::query_all(".data-table tbody tr[tabindex='0']").len(), 1);

    ts::focus(".data-table tbody tr[tabindex='0']");
    ts::press_key(".data-table tbody tr[tabindex='0']", "End");
    ts::tick().await;
    assert!(ts::focused_matches(".data-table tbody tr:nth-child(3)"));
    ts::press_key(".data-table tbody tr:nth-child(3)", "Home");
    ts::tick().await;
    assert!(ts::focused_matches(".data-table tbody tr:nth-child(1)"));
    ts::press_key(".data-table tbody tr:nth-child(1)", "ArrowDown");
    ts::tick().await;
    assert!(ts::focused_matches(".data-table tbody tr:nth-child(2)"));
    ts::press_key(".data-table tbody tr:nth-child(2)", "Enter");
    ts::tick().await;
    assert_eq!(
        clicked.get_untracked(),
        "two",
        "Enter presses the row's first button"
    );
}

/// A `ModalShell` takes focus on open, cycles Tab and Shift+Tab at its edges,
/// closes on Escape, and hands focus back to the trigger on close.
#[wasm_bindgen_test]
async fn modal_shell_traps_focus_closes_on_escape_and_returns_focus() {
    ts::reset();
    let open = RwSignal::new(false);
    let closes = RwSignal::new(0u32);
    let _m = ts::mount_view(move || {
        view! {
            <button type="button" class="probe">"open"</button>
            <ModalShell
                open=Signal::derive(move || open.get())
                title="Trap".to_string()
                on_close=Callback::new(move |()| closes.update(|n| *n += 1))
            >
                <button type="button" class="first">"first"</button>
                <button type="button" class="last">"last"</button>
            </ModalShell>
        }
    });
    ts::wait_until("the probe", || ts::query(".probe").is_some()).await;
    ts::focus(".probe");
    open.set(true);
    ts::wait_until("focus on the first control", || {
        ts::focused_matches(".first")
    })
    .await;

    ts::focus(".last");
    ts::press_key(".last", "Tab");
    ts::tick().await;
    assert!(
        ts::focused_matches(".first"),
        "Tab wraps from the last control"
    );
    ts::press_key_with_shift(".first", "Tab");
    ts::tick().await;
    assert!(
        ts::focused_matches(".last"),
        "Shift+Tab wraps from the first control"
    );

    ts::press_key("body", "Escape");
    ts::tick().await;
    assert_eq!(closes.get_untracked(), 1, "Escape asks to close");
    open.set(false);
    ts::wait_until("focus back on the trigger", || {
        ts::focused_matches(".probe")
    })
    .await;
}

/// Escape is refused while the dialog is busy, and altogether when the dialog
/// says so (a one-time secret reveal).
#[wasm_bindgen_test]
async fn modal_shell_ignores_escape_while_busy_or_when_told_to() {
    ts::reset();
    let closes = RwSignal::new(0u32);
    let busy = RwSignal::new(true);
    let _m = ts::mount_view(move || {
        view! {
            <ModalShell
                open=Signal::derive(|| true)
                title="Busy".to_string()
                busy=Signal::derive(move || busy.get())
                on_close=Callback::new(move |()| closes.update(|n| *n += 1))
            >
                <button type="button">"a"</button>
            </ModalShell>
            <ModalShell
                open=Signal::derive(|| true)
                title="Sticky".to_string()
                close_on_escape=false
                on_close=Callback::new(move |()| closes.update(|n| *n += 1))
            >
                <button type="button">"b"</button>
            </ModalShell>
        }
    });
    ts::wait_until("both dialogs", || {
        ts::query_all(".modal-backdrop").len() == 2
    })
    .await;
    ts::press_key("body", "Escape");
    ts::tick().await;
    assert_eq!(closes.get_untracked(), 0);
    // The positive control: once the first dialog is no longer busy, the same
    // Escape closes it — and only it.
    busy.set(false);
    ts::tick().await;
    ts::press_key("body", "Escape");
    ts::tick().await;
    assert_eq!(closes.get_untracked(), 1);
}

/// A skeleton is a status region that says it is loading, not a silent block.
#[wasm_bindgen_test]
async fn skeletons_announce_loading() {
    ts::reset();
    let _m = ts::mount_view(|| view! { <SkeletonList rows=2 /> });
    ts::wait_until("the skeleton", || ts::query(".ui-skel-list").is_some()).await;
    let region = ts::query(".ui-skel-list").unwrap();
    assert_eq!(region.get_attribute("role").as_deref(), Some("status"));
    assert!(ts::text(".ui-skel-list .visually-hidden").contains("Loading"));
    assert_eq!(ts::query_all(".ui-skel-list .ui-skel-row").len(), 2);
}

/// A `Button` is one plain `<button type="button">`: its text is the element's
/// own, an `attr:` written on the component lands on the element, the
/// appearance and the caller's class are both on it, and its `node_ref` is the
/// element a caller can focus.
#[wasm_bindgen_test]
async fn button_is_one_plain_button_that_carries_its_class_attributes_and_ref() {
    ts::reset();
    let appearance = RwSignal::new(ButtonAppearance::Primary);
    let clicks = RwSignal::new(0);
    let node = NodeRef::<leptos::html::Button>::new();
    let _m = ts::mount_view(move || {
        view! {
            <Button
                appearance=appearance
                class="button--danger"
                node_ref=node
                attr:aria-label="Delete Contoso CRM"
                attr:title="Delete"
                on_click=move |_| clicks.update(|n| *n += 1)
            >
                "Delete"
            </Button>
            <Button on_click=move |_| ()>"Plain"</Button>
        }
    });
    ts::wait_until("the button", || ts::has_button_labelled("Delete")).await;
    let button = ts::button_labelled("Delete").unwrap();
    assert_eq!(button.tag_name(), "BUTTON");
    assert_eq!(button.get_attribute("type").as_deref(), Some("button"));
    assert_eq!(
        button.class_name(),
        "ui-button ui-button--primary button--danger"
    );
    assert_eq!(
        button.get_attribute("aria-label").as_deref(),
        Some("Delete Contoso CRM")
    );
    assert_eq!(button.get_attribute("title").as_deref(), Some("Delete"));
    assert!(!button.has_attribute("disabled"));
    // No wrapper inside or around it: the label is the element's only content.
    assert_eq!(button.child_element_count(), 0);

    // Secondary is what an omitted appearance means.
    assert_eq!(
        ts::button_labelled("Plain").unwrap().class_name(),
        "ui-button ui-button--secondary"
    );

    button.click();
    ts::wait_until("the click", || clicks.get_untracked() == 1).await;

    // The appearance is a signal, so the class follows it.
    appearance.set(ButtonAppearance::Subtle);
    ts::wait_until("the subtle class", || {
        button.class_name() == "ui-button ui-button--subtle button--danger"
    })
    .await;

    let el = node.get_untracked().expect("the node ref is filled");
    let _ = el.focus();
    assert!(ts::focused_matches(
        "button[aria-label='Delete Contoso CRM']"
    ));
}

/// A disabled `Button` carries the native attribute (which is what the focus
/// trap and the tests read) and runs nothing, a scripted `click()` included.
#[wasm_bindgen_test]
async fn a_disabled_button_is_natively_disabled_and_runs_nothing() {
    ts::reset();
    let disabled = RwSignal::new(true);
    let clicks = RwSignal::new(0);
    let _m = ts::mount_view(move || {
        view! {
            <Button
                appearance=ButtonAppearance::Primary
                disabled=disabled
                on_click=Box::new(move |_| clicks.update(|n| *n += 1))
            >
                "Save"
            </Button>
        }
    });
    ts::wait_until("the button", || ts::has_button_labelled("Save")).await;
    let button = ts::button_labelled("Save").unwrap();
    assert!(button.has_attribute("disabled"));
    assert!(!ts::button_labelled_enabled("Save"));
    button.click();
    ts::tick().await;
    assert_eq!(clicks.get_untracked(), 0);

    disabled.set(false);
    ts::wait_until("the button to enable", || {
        ts::button_labelled_enabled("Save")
    })
    .await;
    assert!(!button.has_attribute("disabled"));
    button.click();
    ts::wait_until("the click", || clicks.get_untracked() == 1).await;
}

/// A `Field`'s label names the first text control inside it and only that one
/// (two controls under one label must not share a DOM id), and an `Input` is
/// bound both ways to its signal.
#[wasm_bindgen_test]
async fn a_field_names_its_first_input_which_is_bound_both_ways() {
    ts::reset();
    let name = RwSignal::new("Contoso".to_string());
    let other = RwSignal::new(String::new());
    let _m = ts::mount_view(move || {
        view! {
            <div class="t-field">
                <Field label="Display name">
                    <Input value=name placeholder="e.g. Contoso CRM" />
                    <Input value=other aria_label="Second" />
                </Field>
            </div>
        }
    });
    ts::wait_until("the field", || ts::query(".t-field label").is_some()).await;
    let label = ts::query(".t-field label").unwrap();
    assert_eq!(label.text_content().as_deref(), Some("Display name"));
    let target = label.get_attribute("for").expect("the label has a for");
    let inputs = ts::query_all(".t-field input");
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].get_attribute("id").as_deref(), Some(&*target));
    assert_eq!(inputs[0].get_attribute("type").as_deref(), Some("text"));
    assert_eq!(
        inputs[0].get_attribute("placeholder").as_deref(),
        Some("e.g. Contoso CRM")
    );
    // The second control is not the label's, so it carries no id and is named
    // by its own `aria_label`, on the <input> itself.
    assert!(!inputs[1].has_attribute("id"));
    assert_eq!(
        inputs[1].get_attribute("aria-label").as_deref(),
        Some("Second")
    );

    // Signal -> DOM, then DOM -> signal.
    let first: web_sys::HtmlInputElement = wasm_bindgen::JsCast::unchecked_into(inputs[0].clone());
    ts::wait_until("the initial value in the box", || {
        first.value() == "Contoso"
    })
    .await;
    name.set("Fabrikam".to_string());
    ts::wait_until("the new value in the box", || first.value() == "Fabrikam").await;
    ts::set_input_value(".t-field input", "Northwind");
    ts::wait_until("the typed value in the signal", || {
        name.get_untracked() == "Northwind"
    })
    .await;
}

/// A `Textarea` is named by its `Field` too, and typing reaches its signal.
#[wasm_bindgen_test]
async fn a_textarea_is_named_by_its_field_and_bound_both_ways() {
    ts::reset();
    let notes = RwSignal::new("one".to_string());
    let _m = ts::mount_view(move || {
        view! {
            <div class="t-area">
                <Field label="Notes">
                    <Textarea value=notes placeholder="One per line" />
                </Field>
            </div>
        }
    });
    ts::wait_until("the textarea", || ts::query(".t-area textarea").is_some()).await;
    let area = ts::query(".t-area textarea").unwrap();
    let target = ts::query(".t-area label").unwrap().get_attribute("for");
    assert!(target.is_some());
    assert_eq!(area.get_attribute("id"), target);
    let el: web_sys::HtmlTextAreaElement = wasm_bindgen::JsCast::unchecked_into(area);
    ts::wait_until("the initial value in the box", || el.value() == "one").await;
    ts::set_textarea_value(".t-area textarea", "one\ntwo");
    ts::wait_until("the typed value in the signal", || {
        notes.get_untracked() == "one\ntwo"
    })
    .await;
    notes.set(String::new());
    ts::wait_until("the cleared box", || el.value().is_empty()).await;
}

/// A press on the box outside the `<input>` (here, a control in the suffix)
/// focuses the input and is default-prevented, so it never takes the focus
/// away; and removing the focused input from the page is quiet.
#[wasm_bindgen_test]
async fn a_press_on_the_input_box_keeps_focus_in_the_input() {
    ts::reset();
    let value = RwSignal::new("abc".to_string());
    let shown = RwSignal::new(true);
    let _m = ts::mount_view(move || {
        view! {
            <div class="t-suffix">
                <Show when=move || shown.get()>
                    <Input
                        value=value
                        aria_label="Filter"
                        suffix=Box::new(|| {
                            view! { <button type="button" class="t-clear">"x"</button> }.into_any()
                        })
                    />
                </Show>
            </div>
        }
    });
    ts::wait_until("the input", || ts::query(".t-suffix input").is_some()).await;
    assert!(ts::query(".t-suffix .ui-input--suffix").is_some());
    // Built in JS: a real, cancelable, bubbling `MouseEvent`, without widening
    // the crate's `web-sys` feature list for one test.
    let press = || -> web_sys::Event {
        let make = js_sys::Function::new_no_args(
            "return new MouseEvent('mousedown', { bubbles: true, cancelable: true })",
        );
        wasm_bindgen::JsCast::unchecked_into(make.call0(&wasm_bindgen::JsValue::NULL).unwrap())
    };

    let on_suffix = press();
    ts::query(".t-clear")
        .unwrap()
        .dispatch_event(&on_suffix)
        .unwrap();
    assert!(on_suffix.default_prevented());
    assert!(ts::focused_matches(".t-suffix input"));

    // A press on the <input> itself is the browser's to handle.
    let on_input = press();
    ts::query(".t-suffix input")
        .unwrap()
        .dispatch_event(&on_input)
        .unwrap();
    assert!(!on_input.default_prevented());

    // Removing it while focused fires `blur` during the removal; nothing here
    // may touch a disposed value.
    shown.set(false);
    ts::wait_until("the input to go", || ts::query(".t-suffix input").is_none()).await;
}

/// A `Field`'s id reaches only the controls inside it: an input that follows
/// the field, or one inside an unlabelled field nested in it, is not the
/// label's control and must not take its id.
#[wasm_bindgen_test]
async fn a_field_label_does_not_reach_outside_the_field() {
    ts::reset();
    let a = RwSignal::new(String::new());
    let b = RwSignal::new(String::new());
    let _m = ts::mount_view(move || {
        view! {
            <div class="t-scope">
                <Field label="Role">
                    <select aria-label="Role"></select>
                    <Field>
                        <Input value=a aria_label="Nested" />
                    </Field>
                </Field>
                <Input value=b aria_label="After" />
            </div>
        }
    });
    ts::wait_until("the inputs", || ts::query_all(".t-scope input").len() == 2).await;
    assert!(ts::query(".t-scope label[for]").is_some());
    for input in ts::query_all(".t-scope input") {
        assert!(
            !input.has_attribute("id"),
            "{:?} took the Role label's id",
            input.get_attribute("aria-label")
        );
    }
}

/// A `group` field names the set, not one control: the wrapper is a
/// `role="group"` labelled by the visible text, there is no `<label for>` left
/// pointing at nothing, and each checkbox keeps the name its own label gives.
#[wasm_bindgen_test]
async fn a_group_field_names_its_set_of_checkboxes() {
    ts::reset();
    let _m = ts::mount_view(move || {
        view! {
            <div class="t-scope">
                <Field label="Allowed member types" group=true>
                    <label>
                        <input type="checkbox" />
                        " Users/Groups"
                    </label>
                    <label>
                        <input type="checkbox" />
                        " Applications"
                    </label>
                </Field>
            </div>
        }
    });
    ts::wait_until("the group", || ts::query(".t-scope [role=group]").is_some()).await;
    let group = ts::query(".t-scope [role=group]").unwrap();
    let id = group
        .get_attribute("aria-labelledby")
        .expect("the group is labelled");
    let name = ts::query(&format!("#{id}")).expect("the label the group points at");
    assert_eq!(name.text_content().unwrap().trim(), "Allowed member types");
    assert!(group.contains(Some(&name)));
    assert!(ts::query(".t-scope label[for]").is_none());
    let names: Vec<String> = ts::query_all(".t-scope [role=group] input")
        .iter()
        .map(|input| {
            let own = input.closest("label").unwrap().expect("its own label");
            own.text_content().unwrap().trim().to_string()
        })
        .collect();
    assert_eq!(names, ["Users/Groups", "Applications"]);
}
