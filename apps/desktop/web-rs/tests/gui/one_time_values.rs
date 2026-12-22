//! GUI tests for one-time values — a client secret's text and a generated
//! certificate's private key, which Entra returns only in the reply that creates
//! them (`hooks::one_time`). Losing the view that shows one loses the value for
//! good and leaves a live credential nobody can use, so these pin that:
//!
//! - a detail reload already in flight when the operator presses Create keeps
//!   the tab, whether it lands during the call or during the reveal;
//! - closing the item asks first, in words that fit a secret, and so does
//!   signing out (which asks about typed edits too, in their own words);
//! - a page change keeps the SSO wizard up while it holds one, and no other
//!   dialog for a value held elsewhere;
//! - a reply that lands after its view closed anyway says which credential to
//!   remove, and never says the value;
//! - a rotation into Key Vault, whose value the vault keeps, still reports an
//!   old secret it could not remove when its tab is gone.
//!
//! Mounted through [`AppShell`], which owns the close question, the toast stack
//! and the wizard. The isolated tab's reveal is `certificate_reveal.rs`.
#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

use azapptoolkit_core::defaults::TenantDefaults;
use azapptoolkit_core::models::PasswordCredential;
use azapptoolkit_dto::applications::GeneratedCertificateResult;
use azapptoolkit_dto::keyvault::RotateCredentialResult;
use azapptoolkit_dto::sso::OidcSsoSummary;
use azapptoolkit_web_rs::bindings::applications::ApplicationDetail;
use azapptoolkit_web_rs::state::{ActiveView, OpenItemKind};
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};
use azapptoolkit_web_rs::util::ls_get;
use azapptoolkit_web_rs::views::shell::AppShell;

const VALUE: &str = "ONETIMEVALUE";
const ASKS: &str = "Close and lose this secret?";
const REFRESH: &str = "button[aria-label=\"Refresh this application\"]";

/// The app's detail under `name`, holding one named client secret. A reload is
/// told from the first load by the name it brings.
fn detail(name: &str) -> ApplicationDetail {
    let mut d = fixtures::application_detail("obj-1", "app-1", name);
    d.application.password_credentials = vec![PasswordCredential {
        key_id: "key-1".into(),
        display_name: Some("Build agent".into()),
        end_date_time: Some(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(90 * 24)),
        ..Default::default()
    }];
    d
}

fn new_secret() -> PasswordCredential {
    PasswordCredential {
        key_id: "key-2".into(),
        secret_text: Some(VALUE.into()),
        ..Default::default()
    }
}

/// The shell with the app open on its Credentials tab.
async fn open_credentials() -> ts::Mounted {
    ts::reset();
    ts::mock_ok("get_application_detail", &detail("Contoso CRM"));
    ts::mock_ok("invalidate_application_detail", &());
    ts::mock_ok("list_credential_usage", &fixtures::credential_usage_empty());
    ts::mock_ok(
        "get_app_credential_policy",
        &fixtures::credential_policy_unknown(),
    );
    let m = ts::mount_view(|| view! { <AppShell><div /></AppShell> });
    m.session.last_app_tab.set("credentials".into());
    m.session
        .open_item(OpenItemKind::AppReg, "obj-1", "Contoso CRM");
    ts::wait_until("the Credentials tab", || {
        ts::has_button_labelled("+ New secret")
    })
    .await;
    m
}

/// Ask for a new client secret; `add_password` answers as the test mocked it.
async fn create_secret() {
    ts::click_button_labelled("+ New secret");
    ts::wait_until("the new-secret dialog", || {
        ts::button_labelled_in(".modal", "Create").is_some()
    })
    .await;
    ts::click_button_labelled_in(".modal", "Create");
    ts::wait_until("the create call", || ts::call_count("add_password") == 1).await;
}

/// Settle the pending detail read under a new name and wait for it on screen.
async fn land_reload() {
    let landed = ts::resolve_pending("get_application_detail", &detail("Contoso CRM v2"));
    assert_eq!(landed, 1, "one reload in flight");
    ts::wait_until("the reloaded detail", || {
        ts::text(".app-detail__title") == "Contoso CRM v2"
    })
    .await;
    // The pane decides what to rebuild in the same effect; let it paint.
    for _ in 0..3 {
        ts::tick().await;
    }
}

/// The header's Refresh throws every tab away, and this one was pressed before
/// Create: the tab must outlive it, or the reply has nowhere to go.
#[wasm_bindgen_test]
async fn a_refresh_that_lands_while_a_secret_is_created_keeps_the_tab() {
    let _m = open_credentials().await;
    ts::mock_pending("get_application_detail");
    ts::mock_pending("add_password");
    ts::click(REFRESH);
    ts::wait_until("the refresh in flight", || {
        ts::call_count("get_application_detail") == 2
    })
    .await;

    create_secret().await;
    land_reload().await;

    assert_eq!(ts::resolve_pending("add_password", &new_secret()), 1);
    ts::wait_until("the reveal", || {
        ts::text(".modal .secret-reveal").contains(VALUE)
    })
    .await;
}

/// The same for a reload the tab itself asked for (removing another secret),
/// landing while a private key is on screen.
#[wasm_bindgen_test]
async fn the_tabs_own_reload_keeps_a_private_key_on_screen() {
    let _m = open_credentials().await;
    ts::mock_ok("remove_password", &());
    ts::mock_ok(
        "generate_self_signed_certificate",
        &GeneratedCertificateResult {
            thumbprint: "SHA1".into(),
            thumbprint_sha256: "SHA256".into(),
            certificate_pem: "PUBLICPART".into(),
            private_key_pem: VALUE.into(),
            pfx_base64: "PFX".into(),
            pfx_password: "PFXPASSWORD".into(),
            expires: "2027-01-01T00:00:00Z".into(),
        },
    );
    ts::mock_pending("get_application_detail");
    ts::click("button[aria-label=\"Remove secret Build agent\"]");
    ts::wait_until("the remove question", || {
        ts::button_labelled_in(".modal", "Remove").is_some()
    })
    .await;
    ts::click_button_labelled_in(".modal", "Remove");
    ts::wait_until("the tab's reload in flight", || {
        ts::call_count("get_application_detail") == 2
    })
    .await;

    ts::click_button_labelled("Generate certificate…");
    ts::wait_until("the generate dialog", || {
        ts::button_labelled_in(".modal", "Generate").is_some()
    })
    .await;
    ts::click_button_labelled_in(".modal", "Generate");
    ts::wait_until("the reveal", || ts::body_contains(VALUE)).await;

    land_reload().await;
    assert!(
        ts::body_contains(VALUE) && ts::body_contains("PFXPASSWORD"),
        "the reload rebuilt the tab and took the only copy of the key"
    );

    // Done is what lets go of it.
    ts::click_button_labelled_in(".modal", "Done");
    ts::wait_until("the reveal gone", || !ts::body_contains(VALUE)).await;
}

/// Closing an item that shows a secret asks, and not about "edits".
#[wasm_bindgen_test]
async fn closing_an_item_that_shows_a_secret_asks_about_the_secret() {
    let m = open_credentials().await;
    ts::mock_ok("add_password", &new_secret());
    create_secret().await;
    ts::wait_until("the reveal", || ts::body_contains(VALUE)).await;
    ts::wait_until("the chip's mark", || {
        ts::query(".open-dock__chip-unsaved[title=\"One-time secret not saved\"]").is_some()
    })
    .await;

    ts::click(".open-dock__close");
    ts::wait_until("the question", || ts::body_contains(ASKS)).await;
    assert!(!ts::body_contains("Discard unsaved changes?"));
    ts::click_button_labelled("Keep open");
    ts::wait_until("the question gone", || !ts::body_contains(ASKS)).await;
    assert!(ts::body_contains(VALUE), "keeping it open keeps the value");

    ts::click(".open-dock__close");
    ts::wait_until("the question again", || ts::body_contains(ASKS)).await;
    ts::click_button_labelled("Close and lose it");
    ts::wait_until("the item closed", || {
        ts::query(".open-dock__chip").is_none()
    })
    .await;
    assert!(!m.session.holds_one_time_value());
}

/// Closed while the call ran: the reply has no view, so a toast names the app
/// and the credential to remove. The value itself reaches nothing.
#[wasm_bindgen_test]
async fn a_secret_that_lands_after_its_item_closed_says_what_to_remove() {
    let _m = open_credentials().await;
    ts::mock_pending("add_password");
    create_secret().await;

    ts::click(".open-dock__close");
    ts::wait_until("the question", || ts::body_contains(ASKS)).await;
    ts::click_button_labelled("Close and lose it");
    ts::wait_until("the item closed", || {
        ts::query(".open-dock__chip").is_none()
    })
    .await;

    assert_eq!(ts::resolve_pending("add_password", &new_secret()), 1);
    ts::wait_until("the toast", || {
        ts::text(".toast--error").contains("Remove that client secret")
    })
    .await;
    let toast = ts::text(".toast--error");
    assert!(
        toast.contains("Contoso CRM") && toast.contains("\"client-secret\""),
        "the toast names the app and the credential: {toast}"
    );
    assert!(!ts::body_contains(VALUE), "the value must not be shown");
    let parked = ls_get("azapptoolkit:workspace:test-tenant").unwrap_or_default();
    assert!(!parked.contains(VALUE), "nor parked: {parked}");
}

async fn press_sign_out() {
    ts::wait_until("the account menu", || {
        ts::query(".shell__tenant-chip").is_some()
    })
    .await;
    ts::click(".shell__tenant-chip");
    ts::wait_until("Sign out", || {
        ts::query(".shell__account-item--signout").is_some()
    })
    .await;
    ts::click(".shell__account-item--signout");
}

/// Sign Out unmounts every pane, a parked one's reveal included, so it asks
/// first; with the value put away it does not.
#[wasm_bindgen_test]
async fn signing_out_over_a_parked_secret_asks_first() {
    let m = open_credentials().await;
    ts::mock_ok("add_password", &new_secret());
    ts::mock_ok("sign_out", &());
    create_secret().await;
    ts::wait_until("the reveal", || ts::body_contains(VALUE)).await;
    // Another page: the pane, and the secret in it, stay in the dock.
    m.session.set_view(ActiveView::Security);

    press_sign_out().await;
    ts::wait_until("the question", || {
        ts::body_contains("Signing out discards them")
    })
    .await;
    assert_eq!(
        ts::call_count("sign_out"),
        0,
        "signed out before the answer"
    );
    ts::click_button_labelled("Stay signed in");
    ts::wait_until("the question gone", || {
        !ts::has_button_labelled("Stay signed in")
    })
    .await;
    assert!(ts::body_contains(VALUE), "staying keeps the value");

    ts::click_button_labelled_in(".modal", "Done");
    ts::wait_until("the hold released", || !m.session.holds_one_time_value()).await;
    press_sign_out().await;
    ts::wait_until("signed out", || ts::call_count("sign_out") == 1).await;
}

/// Unsaved edits in an open item are lost to a sign-out as they are to closing
/// it, so it asks too, in words about edits: Stay keeps them, Sign out anyway
/// goes ahead.
#[wasm_bindgen_test]
async fn signing_out_over_unsaved_edits_asks_first() {
    const NOTES: &str = ".overview-tab textarea";
    let m = open_credentials().await;
    ts::mock_ok("sign_out", &());
    ts::click_button_labelled("Overview");
    ts::wait_until("the Overview tab", || ts::button_labelled_enabled("Edit")).await;
    ts::click_button_labelled("Edit");
    ts::wait_until("the form", || ts::query(NOTES).is_some()).await;
    ts::set_textarea_value(NOTES, "Owned by payroll");
    ts::wait_until("the edits noticed", || m.session.has_unsaved_edits()).await;
    // Another page: the item, and the edits in it, stay in the dock.
    m.session.set_view(ActiveView::Security);

    press_sign_out().await;
    ts::wait_until("the question", || {
        ts::body_contains("have edits that were not saved. Signing out discards them.")
    })
    .await;
    assert!(
        !ts::body_contains("one-time secret or private key"),
        "nothing one-time is lost here"
    );
    assert_eq!(
        ts::call_count("sign_out"),
        0,
        "signed out before the answer"
    );
    ts::click_button_labelled("Stay signed in");
    ts::wait_until("the question gone", || {
        !ts::has_button_labelled("Stay signed in")
    })
    .await;
    assert_eq!(ts::call_count("sign_out"), 0);
    let typed = ts::query(NOTES)
        .expect("the form is still open")
        .unchecked_into::<web_sys::HtmlTextAreaElement>()
        .value();
    assert_eq!(typed, "Owned by payroll", "staying keeps the edits");
    assert!(m.session.active_tenant.get_untracked().is_some());

    press_sign_out().await;
    ts::wait_until("the question again", || {
        ts::has_button_labelled("Sign out anyway")
    })
    .await;
    ts::click_button_labelled("Sign out anyway");
    ts::wait_until("signed out", || {
        ts::call_count("sign_out") == 1 && m.session.active_tenant.get_untracked().is_none()
    })
    .await;
}

/// With both to lose the question names both.
#[wasm_bindgen_test]
async fn signing_out_over_a_secret_and_edits_names_both() {
    let m = open_credentials().await;
    ts::mock_ok("add_password", &new_secret());
    create_secret().await;
    ts::wait_until("the reveal", || ts::body_contains(VALUE)).await;
    let other = m.session.open_item(
        OpenItemKind::AppReg,
        "app-2".to_string(),
        "Fabrikam".to_string(),
    );
    // A pane reports its own state as it loads, so the edits come after.
    ts::wait_until("the second item", || {
        ts::query_all(".app-detail__title").len() == 2
    })
    .await;
    for _ in 0..3 {
        ts::tick().await;
    }
    m.session.set_item_dirty(other, true);

    press_sign_out().await;
    ts::wait_until("the question", || {
        ts::body_contains("have edits that were not saved. Also, a restore is running")
            && ts::body_contains("Signing out discards them all.")
    })
    .await;
}

/// An open item with nothing unsaved signs out at once.
#[wasm_bindgen_test]
async fn signing_out_over_a_clean_open_item_does_not_ask() {
    let _m = open_credentials().await;
    ts::mock_ok("sign_out", &());
    press_sign_out().await;
    ts::wait_until("signed out", || ts::call_count("sign_out") == 1).await;
    assert!(!ts::has_button_labelled("Stay signed in"));
}

/// A create still running is a value too: its reply would land on nobody.
#[wasm_bindgen_test]
async fn signing_out_while_a_secret_is_created_asks_first() {
    let _m = open_credentials().await;
    ts::mock_pending("add_password");
    ts::mock_ok("sign_out", &());
    create_secret().await;

    press_sign_out().await;
    ts::wait_until("the question", || {
        ts::body_contains("Signing out discards them")
    })
    .await;
    assert_eq!(
        ts::call_count("sign_out"),
        0,
        "signed out before the answer"
    );
    ts::click_button_labelled("Sign out anyway");
    ts::wait_until("signed out", || ts::call_count("sign_out") == 1).await;
}

/// Start "Rotate & remove" into a vault, left in flight.
async fn start_rotation() {
    ts::mock_ok(
        "get_tenant_defaults",
        &TenantDefaults {
            default_vault: Some("kv-contoso".into()),
            ..Default::default()
        },
    );
    ts::mock_ok("list_available_key_vaults", &Vec::<String>::new());
    ts::mock_pending("rotate_app_credential");
    ts::click_button_labelled("Rotate into Key Vault…");
    ts::wait_until("the default vault filled in", || {
        ts::query_all(".modal input").iter().any(|el| {
            el.dyn_ref::<web_sys::HtmlInputElement>()
                .is_some_and(|input| input.value() == "kv-contoso")
        })
    })
    .await;
    ts::click_button_labelled("Rotate & remove 1 existing");
    ts::wait_until("the remove question", || {
        ts::button_labelled_in(".modal", "Rotate & remove").is_some()
    })
    .await;
    ts::click_button_labelled("Rotate & remove");
    ts::wait_until("the rotation call", || {
        ts::call_count("rotate_app_credential") == 1
    })
    .await;
}

/// Settle the rotation with an old secret left behind and wait for the word.
async fn land_rotation_with_a_warning() {
    let landed = ts::resolve_pending(
        "rotate_app_credential",
        &RotateCredentialResult {
            new_key_id: "key-new".into(),
            vault_name: "kv-contoso".into(),
            secret_name: "secret-app-1".into(),
            expires: None,
            removed_key_ids: vec![],
            warnings: vec!["failed to remove key-1: forbidden".into()],
        },
    );
    assert_eq!(landed, 1);
    ts::wait_until("the warning", || {
        ts::text(".toast--error").contains("failed to remove key-1")
    })
    .await;
    let toast = ts::text(".toast--error");
    assert!(toast.contains("Contoso CRM"), "it names the app: {toast}");
    assert_eq!(ts::query_all(".toast--error").len(), 1, "said once");
}

/// Nothing unsaved is on screen, so closing mid-rotation does not ask. The old
/// secret it could not remove is still live, and only the reply says so.
#[wasm_bindgen_test]
async fn a_rotation_that_lands_after_its_item_closed_still_reports_its_warning() {
    let m = open_credentials().await;
    start_rotation().await;
    let id = m.session.is_open(OpenItemKind::AppReg, "obj-1").unwrap();
    m.session.request_close_item(id);
    ts::wait_until("the item closed", || {
        ts::query(".open-dock__chip").is_none()
    })
    .await;
    land_rotation_with_a_warning().await;
}

/// The same when a refresh rebuilds the tab under the rotation.
#[wasm_bindgen_test]
async fn a_rotation_that_lands_after_a_refresh_still_reports_its_warning() {
    let _m = open_credentials().await;
    ts::mock_pending("get_application_detail");
    ts::click(REFRESH);
    ts::wait_until("the refresh in flight", || {
        ts::call_count("get_application_detail") == 2
    })
    .await;
    start_rotation().await;
    land_reload().await;
    land_rotation_with_a_warning().await;
}

/// The `n`th field of `selector` in the open dialog.
fn fill(selector: &str, n: usize, value: &str) {
    let field = ts::query_all(selector)
        .into_iter()
        .nth(n)
        .unwrap_or_else(|| panic!("no `{selector}` #{n}"));
    let event = if let Some(input) = field.dyn_ref::<web_sys::HtmlInputElement>() {
        input.set_value(value);
        "input"
    } else {
        field
            .unchecked_ref::<web_sys::HtmlSelectElement>()
            .set_value(value);
        "change"
    };
    field
        .dispatch_event(&web_sys::Event::new(event).unwrap())
        .unwrap();
}

async fn press(label: &str) {
    ts::wait_until(label, || ts::button_labelled_enabled(label)).await;
    ts::click_button_labelled(label);
}

/// The shell with the SSO wizard's OIDC create sent, answered as mocked.
async fn create_oidc_app() -> ts::Mounted {
    ts::mock_ok("get_tenant_defaults", &fixtures::tenant_defaults());
    let m = ts::mount_view(|| view! { <AppShell><div /></AppShell> });
    m.session.set_view(ActiveView::EnterpriseApps);
    m.session.open_sso_wizard();
    ts::wait_until("step 1", || ts::body_contains("Step 1 of 3")).await;
    fill(".modal select", 0, "oidc");
    fill(".modal input", 0, "Contoso OIDC");
    press("Next").await;
    ts::wait_until("step 2", || ts::body_contains("Step 2 of 3")).await;
    ts::set_textarea_value(".modal textarea", "https://app.contoso.com/auth/callback");
    press("Next").await;
    ts::wait_until("step 3", || ts::body_contains("Step 3 of 3")).await;
    press("Create").await;
    ts::wait_until("the create call", || {
        ts::call_count("create_oidc_sso_application") == 1
    })
    .await;
    m
}

fn oidc_summary() -> OidcSsoSummary {
    OidcSsoSummary {
        object_id: "obj-demo".into(),
        service_principal_id: "sp-demo".into(),
        client_id: "app-demo".into(),
        client_secret: Some(VALUE.into()),
        ..Default::default()
    }
}

/// A finished job's "View" toast sits above the wizard and changes page. The
/// wizard is mounted under Enterprise Applications only, so that used to take
/// the client secret with it.
#[wasm_bindgen_test]
async fn a_page_change_keeps_the_wizard_up_while_it_shows_the_secret() {
    ts::reset();
    ts::mock_ok("create_oidc_sso_application", &oidc_summary());
    let m = create_oidc_app().await;
    ts::wait_until("the secret", || ts::body_contains(VALUE)).await;

    m.session.set_view(ActiveView::Security);
    for _ in 0..3 {
        ts::tick().await;
    }
    assert!(
        ts::body_contains(VALUE),
        "leaving the page closed the wizard on its one-time secret"
    );
    assert!(
        m.session.holds_one_time_value(),
        "the update dialog warns while it is on screen"
    );

    ts::click_button_labelled_in(".modal", "Done");
    ts::wait_until("the wizard closed", || !ts::body_contains(VALUE)).await;
    ts::wait_until("the hold released", || !m.session.holds_one_time_value()).await;
}

/// "Open application" closes the wizard, so over an unsaved client secret it
/// asks what closing an item asks. (With no secret to lose it goes straight
/// there: `sso_wizard.rs`, a SAML app.)
#[wasm_bindgen_test]
async fn opening_the_created_app_over_its_secret_asks_first() {
    ts::reset();
    ts::mock_ok("create_oidc_sso_application", &oidc_summary());
    let m = create_oidc_app().await;
    ts::wait_until("the secret", || ts::body_contains(VALUE)).await;
    let opened = || m.session.is_open(OpenItemKind::Enterprise, "sp-demo");

    ts::click(".sso-wizard-open");
    ts::wait_until("the question", || ts::body_contains(ASKS)).await;
    assert!(opened().is_none(), "opened before the answer");
    ts::click_button_labelled("Keep open");
    ts::wait_until("the question gone", || !ts::body_contains(ASKS)).await;
    assert!(ts::body_contains(VALUE), "keeping it open keeps the value");
    assert!(opened().is_none());

    ts::click(".sso-wizard-open");
    ts::wait_until("the question again", || ts::body_contains(ASKS)).await;
    ts::click_button_labelled("Close and lose it");
    ts::wait_until("the app opened", || opened().is_some()).await;
    ts::wait_until("the wizard closed", || !ts::body_contains(VALUE)).await;
}

/// Whether a dialog called `title` is on screen.
fn dialog_open(title: &str) -> bool {
    ts::query_all(".modal h3")
        .iter()
        .any(|h| h.text_content().as_deref() == Some(title))
}

const PLAIN_DIALOG: &str = "New app registration";

/// A dialog left open on another page has nothing to lose, so a secret created
/// in a pane must not bring it back on top of the page.
#[wasm_bindgen_test]
async fn a_secret_in_a_pane_does_not_bring_back_a_dialog_left_on_another_page() {
    let m = open_credentials().await;
    m.session.set_view(ActiveView::Apps);
    m.session.open_create_app();
    ts::wait_until("the create dialog", || dialog_open(PLAIN_DIALOG)).await;
    m.session.set_view(ActiveView::Security);
    ts::wait_until("it gone with its page", || !dialog_open(PLAIN_DIALOG)).await;

    m.session
        .open_item(OpenItemKind::AppReg, "obj-1", "Contoso CRM");
    ts::mock_ok("add_password", &new_secret());
    create_secret().await;
    ts::wait_until("the reveal", || ts::body_contains(VALUE)).await;
    assert!(
        !dialog_open(PLAIN_DIALOG),
        "an unrelated dialog came back over the secret"
    );
}

/// The other order: with a secret held in a pane, leaving the page of a plain
/// dialog still takes the dialog away.
#[wasm_bindgen_test]
async fn a_secret_in_a_pane_does_not_make_a_dialog_follow_a_page_change() {
    let m = open_credentials().await;
    ts::mock_ok("add_password", &new_secret());
    create_secret().await;
    ts::wait_until("the hold", || m.session.holds_one_time_value()).await;
    m.session.set_view(ActiveView::Apps);
    m.session.open_create_app();
    ts::wait_until("the create dialog", || dialog_open(PLAIN_DIALOG)).await;

    m.session.set_view(ActiveView::Security);
    ts::wait_until("it gone with its page", || !dialog_open(PLAIN_DIALOG)).await;
    assert!(m.session.holds_one_time_value(), "the pane still holds it");
}

/// A wizard kept over a page change for its secret and closed on its own page
/// starts afresh: opened again with nothing to lose, it leaves with its page.
#[wasm_bindgen_test]
async fn a_wizard_reopened_after_its_secret_leaves_with_its_page() {
    const FIRST_STEP: &str = "Step 1 of 3";
    ts::reset();
    ts::mock_ok("create_oidc_sso_application", &oidc_summary());
    let m = create_oidc_app().await;
    ts::wait_until("the secret", || ts::body_contains(VALUE)).await;
    // Each page change has to land before the next step: the value is on screen
    // before and after, so there is nothing to wait for.
    for page in [ActiveView::Security, ActiveView::EnterpriseApps] {
        m.session.set_view(page);
        for _ in 0..3 {
            ts::tick().await;
        }
        assert!(ts::body_contains(VALUE), "the wizard went with its page");
    }
    ts::click_button_labelled_in(".modal", "Done");
    ts::wait_until("the wizard closed", || !ts::body_contains(VALUE)).await;

    m.session.open_sso_wizard();
    ts::wait_until("a new wizard", || ts::body_contains(FIRST_STEP)).await;
    m.session.set_view(ActiveView::Security);
    ts::wait_until("it gone with its page", || !ts::body_contains(FIRST_STEP)).await;
}

/// The wizard's own late reply: closed while the app was being created.
#[wasm_bindgen_test]
async fn a_wizard_secret_that_lands_after_the_wizard_closed_says_what_to_remove() {
    ts::reset();
    ts::mock_pending("create_oidc_sso_application");
    let m = create_oidc_app().await;
    let lists = m.session.apps_reload.get_untracked();
    m.session.tenant_ui.sso_wizard_open.set(false);
    ts::wait_until("the wizard closed", || !ts::body_contains("Step 3 of 3")).await;

    let landed = ts::resolve_pending("create_oidc_sso_application", &oidc_summary());
    assert_eq!(landed, 1);
    ts::wait_until("the toast", || {
        ts::text(".toast--error").contains("Contoso OIDC")
    })
    .await;
    assert!(!ts::body_contains(VALUE), "the value must not be shown");
    assert_ne!(
        m.session.apps_reload.get_untracked(),
        lists,
        "the app exists, so the lists refetch to show it"
    );
}
