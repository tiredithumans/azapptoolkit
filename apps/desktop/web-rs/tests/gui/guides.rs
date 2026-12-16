//! GUI tests for the Guides page: the grid, opening and leaving a guide, and
//! the buttons that jump to where a step happens.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen_test::*;

use azapptoolkit_web_rs::components::modal_shell::ModalShell;
use azapptoolkit_web_rs::state::{ActiveView, OpenGuide};
use azapptoolkit_web_rs::test_support as ts;
use azapptoolkit_web_rs::views::guides_view::GuidesView;
use azapptoolkit_web_rs::views::guides_view::content::GUIDES;
use azapptoolkit_web_rs::views::guides_view::panel::GuidePanel;
use azapptoolkit_web_rs::views::shell::AppShell;

#[wasm_bindgen_test]
async fn a_guide_opens_from_its_card_and_returns_focus_to_it() {
    ts::reset();
    let _m = ts::mount_view(|| view! { <GuidesView /> });
    ts::tick().await;
    assert_eq!(ts::query_all(".guides__card").len(), GUIDES.len());

    ts::click(".guides__card");
    ts::wait_for(|| ts::query(".guides__guide").is_some()).await;
    assert!(ts::body_contains(GUIDES[0].title));
    assert_eq!(
        ts::query_all(".guides__steps > li").len(),
        GUIDES[0].steps.len()
    );
    ts::wait_for(|| ts::focused_matches(".guides__heading h2")).await;

    ts::click_button_labelled("All guides");
    ts::wait_for(|| ts::query(".guides__guide").is_none()).await;
    ts::wait_for(|| ts::focused_matches(".guides__card")).await;
}

/// Following a step leaves the Guides page, so the guide has to come along.
#[wasm_bindgen_test]
async fn a_step_button_goes_to_its_page_and_keeps_the_guide_beside_it() {
    ts::reset();
    let m = ts::mount_view(|| view! { <AppShell><GuidesView /></AppShell> });
    m.session.set_view(ActiveView::Guides);
    ts::wait_for(|| ts::query(".guides__card").is_some()).await;
    assert!(ts::query(".guide-panel").is_none());
    ts::click(".guides__card");
    ts::wait_for(|| ts::has_button_labelled("Open App Registrations")).await;

    ts::click_button_labelled("Open App Registrations");
    ts::wait_for(|| ts::query(".guide-panel").is_some()).await;
    assert_eq!(m.session.view.get_untracked(), ActiveView::Apps);
    assert_eq!(
        ts::query_all(".guide-panel .guides__steps > li").len(),
        GUIDES[0].steps.len()
    );
    ts::wait_for(|| ts::focused_matches(".guide-panel h2")).await;
    // One copy: the page is back on its cards.
    assert!(ts::query(".guides__guide").is_none());

    m.session.set_view(ActiveView::Security);
    ts::tick().await;
    assert!(
        ts::query(".guide-panel").is_some(),
        "the panel must outlast a page change"
    );

    ts::click("[aria-label=\"Close guide\"]");
    ts::wait_for(|| ts::query(".guide-panel").is_none()).await;
    assert!(ts::focused_matches(".nav__item--selected"));
}

#[wasm_bindgen_test]
async fn the_panel_pages_through_the_steps_and_ends_on_the_check() {
    ts::reset();
    let m = ts::mount_view(|| view! { <GuidePanel /> });
    m.session.guide.set(Some(OpenGuide { guide: 0, step: 0 }));
    ts::wait_for(|| ts::body_contains("Step 1 of")).await;
    for _ in 0..GUIDES[0].steps.len() {
        ts::click_button_labelled("Next");
        ts::tick().await;
    }
    assert!(ts::query(".guides__check.guide-panel__step--current").is_some());
    assert_eq!(ts::query_all(".guide-panel__step--current").len(), 1);
    ts::click_button_labelled("Back");
    ts::tick().await;
    assert!(ts::query("li.guide-panel__step--current").is_some());
}

/// A step button pressed behind a dialog would change the page underneath it.
#[wasm_bindgen_test]
async fn the_panels_step_buttons_do_nothing_while_a_dialog_is_open() {
    ts::reset();
    let dialog = RwSignal::new(true);
    let m = ts::mount_view(move || {
        view! {
            <GuidePanel />
            <ModalShell open=dialog title="A wizard" on_close=move |()| dialog.set(false)>
                <p>"…"</p>
            </ModalShell>
        }
    });
    m.session.set_view(ActiveView::Home);
    m.session.guide.set(Some(OpenGuide { guide: 0, step: 0 }));
    ts::wait_for(|| ts::has_button_labelled("Open App Registrations")).await;
    ts::click_button_labelled("Open App Registrations");
    ts::tick().await;
    assert_eq!(m.session.view.get_untracked(), ActiveView::Home);

    dialog.set(false);
    ts::wait_for(|| ts::query(".modal-backdrop").is_none()).await;
    ts::click_button_labelled("Open App Registrations");
    ts::tick().await;
    assert_eq!(m.session.view.get_untracked(), ActiveView::Apps);
}

/// The new-application chooser is mounted under Enterprise Applications, so a
/// link that only raised its flag would open nothing.
#[wasm_bindgen_test]
async fn the_sso_guide_opens_the_chooser_on_the_page_that_mounts_it() {
    ts::reset();
    let m = ts::mount_view(|| view! { <GuidesView /> });
    ts::tick().await;
    ts::click(".guides__grid li:nth-child(3) .guides__card");
    ts::wait_for(|| ts::has_button_labelled("Start a new application")).await;
    ts::click_button_labelled("Start a new application");
    ts::tick().await;
    assert_eq!(m.session.view.get_untracked(), ActiveView::EnterpriseApps);
    assert!(m.session.tenant_ui.new_app_chooser_open.get_untracked());
}
