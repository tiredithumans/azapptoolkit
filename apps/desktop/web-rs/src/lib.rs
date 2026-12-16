//! Library crate for the azapptoolkit front-end. The actual entry point is the
//! thin `main.rs` binary, which only calls [`run`]; everything else lives here
//! as a library so the views, components, and helpers are reachable from
//! integration tests (a binary-only crate exposes nothing). The Trunk build
//! still bundles the `main.rs` bin; this split adds no runtime cost.
//!
//! The view/component modules are `pub` only so integration tests can mount
//! them. No crate-wide `private_interfaces` allow: every prop type a `pub`
//! `#[component]` takes is itself reachable, so a crate-internal type leaking
//! through a `pub` item still warns (and fails `just web-clippy`).

use leptos::prelude::*;
// Only the shipped build's context-menu guard casts JS values here, and no
// debug or demo build compiles it: check a change to this with
// `cargo check --release --target wasm32-unknown-unknown`.
#[cfg(not(any(debug_assertions, feature = "demo")))]
use wasm_bindgen::JsCast;

pub mod bindings;
pub mod components;
pub mod constants;
pub mod hooks;
pub mod state;
pub mod util;
pub mod views;

// Shared mock Tauri IPC bridge (installs `window.__TAURI_INTERNALS__` + a route
// registry of canned fixtures). Compiled only for the test harness and the demo
// build — never the shipped desktop bundle.
#[cfg(feature = "mock-ipc")]
pub mod ipc_mock;

// Browser test harness: mounts real views with the Tauri IPC bridge mocked, so
// GUI behaviour is exercised without a live tenant. Behind a feature so it is
// never compiled into the shipped Trunk bundle (`web-build` doesn't enable it).
#[cfg(feature = "test-support")]
pub mod test_support;

// GitHub Pages demo: pre-loads the mock IPC bridge with curated sample data and
// signs into a demo tenant, so the full UI runs in a plain browser. Enabled only
// by `just web-build-pages`.
#[cfg(feature = "demo")]
pub mod demo;

use bindings::config::{AuthConfigStatus, ConfigSource};
use components::browser_fallback_notice::BrowserFallbackNotice;
use state::{ActiveView, provide_session, use_session};
use util::keep_alive;
use views::{
    applications_view::ApplicationsView,
    bulk_actions_view::BulkActionsView,
    config_screen::ConfigScreen,
    dr::DisasterRecoveryView,
    enterprise_applications_view::EnterpriseApplicationsView,
    guides_view::GuidesView,
    home_dashboard::HomeDashboard,
    key_vault_view::KeyVaultView,
    managed_identities::ManagedIdentitiesView,
    permission_tester_view::PermissionTesterView,
    readiness_view::ReadinessView,
    resource_access::ResourceAccessView,
    security_view::SecurityView,
    settings_view::SettingsView,
    shell::AppShell,
    sign_in::{RestoringSession, SignInScreen},
};

/// Boot the app: install the panic hook and mount the Leptos root onto the
/// document body. Called by the `main.rs` binary.
pub fn run() {
    console_error_panic_hook::set_once();
    // Demo build: install the mock IPC bridge + sample data before the app mounts
    // so the first resource fires against fixtures, not a (missing) backend.
    #[cfg(feature = "demo")]
    demo::install();
    suppress_webview_context_menu();
    mount_to_body(App);
}

/// Stops the webview's own right-click menu (Back, Reload, Save as, Print…)
/// from opening over the app's chrome.
///
/// That menu belongs to a web page. In a desktop app its entries are wrong at
/// best and destructive at worst: Reload restarts the frontend, dropping the
/// open items, an audit's result and any one-time secret on screen. It is kept
/// where it is the right tool — in a text field (cut / copy / paste / spelling)
/// and over a text selection (copy an id or an error message) — and in debug
/// builds, where Inspect is how the app is developed. The Pages demo is a web
/// page and keeps the browser's menu.
///
/// The listener is leaked deliberately: it lives as long as the process.
fn suppress_webview_context_menu() {
    #[cfg(not(any(debug_assertions, feature = "demo")))]
    {
        let Some(window) = web_sys::window() else {
            return;
        };
        let on_menu = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
            |ev: web_sys::Event| {
                if !wants_native_context_menu(&ev) {
                    ev.prevent_default();
                }
            },
        );
        let _ = window
            .add_event_listener_with_callback("contextmenu", on_menu.as_ref().unchecked_ref());
        on_menu.forget();
    }
}

/// Whether a right-click should still get the webview's menu: on a text-entry
/// control, or with text selected.
#[cfg(not(any(debug_assertions, feature = "demo")))]
fn wants_native_context_menu(ev: &web_sys::Event) -> bool {
    let in_text_entry = ev
        .target()
        .and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok())
        .is_some_and(|el| {
            el.is_content_editable()
                || matches!(
                    el.tag_name().to_ascii_lowercase().as_str(),
                    "input" | "textarea"
                )
        });
    let has_selection = web_sys::window()
        .and_then(|w| w.get_selection().ok().flatten())
        .is_some_and(|sel| !sel.is_collapsed());
    in_text_entry || has_selection
}

#[component]
fn App() -> impl IntoView {
    provide_session();
    // Demo build: start already signed in to the demo tenant so the config and
    // sign-in gates fall through to the authenticated shell.
    #[cfg(feature = "demo")]
    use_session().set_active_tenant(Some(demo::demo_tenant()));
    // The operator's choice of colour scheme (Settings → Appearance), applied as
    // the `data-theme` attribute `styles.css` keys its dark palette on. "System"
    // is no attribute at all: the stylesheet then follows the OS through
    // `prefers-color-scheme`, live, with nothing here to keep in step.
    let pref = use_session().theme_pref;
    Effect::new(move |_| {
        let choice = pref.get();
        if let Some(root) = document().document_element() {
            let _ = match choice.as_str() {
                "light" | "dark" => root.set_attribute("data-theme", &choice),
                _ => root.remove_attribute("data-theme"),
            };
        }
        util::ls_set(state::THEME_PREF_KEY, &choice);
    });

    // `.app-root` carries what every element inherits (the font, 14px/20px
    // regular text, the text colour) and the `height: 100%` link between
    // <body> and the shell; see its rule in `styles.css`.
    view! {
        <div class="app-root">
            <Root />
        </div>
    }
}

#[component]
fn Root() -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    // One-shot config-status check into a plain signal. Deliberately NOT a
    // <Suspense>/Suspend gate: a reactive `match` keeps the app's Suspense
    // topology unchanged. An app-wide Suspense around the whole shell can
    // surface write-during-render bugs in nested panes (it did — the enterprise
    // detail pane looped). `None` = the fast local-IPC check is still in flight.
    // Demo build short-circuits to "configured" (no first-run config screen); the
    // live build probes the backend.
    //
    // The whole status is kept, not just the boolean it gates on: both screens
    // behind this gate need the ids. The config form prefills from them (an
    // operator fixing a wrong tenant is editing, not retyping), and the sign-in
    // card names the tenant it is about to redirect to, so a typo is caught
    // before the browser round trip instead of after an opaque `token_exchange`
    // failure.
    let config = RwSignal::new(if cfg!(feature = "demo") {
        Some(AuthConfigStatus {
            configured: true,
            client_id: String::new(),
            tenant_id: String::new(),
            client_id_source: ConfigSource::Unset,
            tenant_id_source: ConfigSource::Unset,
            cloud: String::new(),
            cloud_warning: None,
            settings_error: None,
        })
    } else {
        None::<AuthConfigStatus>
    });
    // Whether the one launch attempt at reviving the previous session is still
    // outstanding. Tracked separately from `configured` so the sign-in card is
    // never painted in front of an operator who is about to be signed in
    // already — the friction this whole path exists to remove. The demo build
    // starts signed in and never asks.
    let restoring = RwSignal::new(!cfg!(feature = "demo"));
    // The code of a launch restore that got no verdict from Entra ID
    // (unreachable, a proxy or portal in its place, throttled or down): the
    // sign-in card then offers a Retry of the silent restore and says which.
    // Shared with the card so its Retry and this launch attempt are one code
    // path.
    let restore_failure = RwSignal::new(None::<String>);
    // The restore fence (`views::sign_in::attempt_restore`): moved when the
    // operator stops waiting or signs in, so a late restore lands nothing.
    let restore_generation = RwSignal::new(0u64);
    // Chained into the config probe rather than spawned beside it: the restore
    // is only meaningful once the app HAS a client/tenant to redeem a refresh
    // token against, and one task is also what makes "exactly once" structural.
    #[cfg(not(feature = "demo"))]
    leptos::task::spawn_local(async move {
        let status = bindings::config::get_auth_config().await;
        let configured = status.configured;
        config.set(Some(status));
        // Only a token endpoint that gave no verdict (offline, a captive portal
        // or proxy in Entra's place, throttled or down) gets a surface: a
        // warning Callout with Retry on the sign-in card, since the stored
        // session is intact and "sign in" would open a browser that can't get
        // through either. Every other failure — nothing stored, a revoked
        // token, a locked keyring — lands on the untouched card, which is the
        // recovery and already says what to do. An operator who chose "Sign in
        // instead" meanwhile moved the fence, so this attempt lands nothing.
        if configured {
            views::sign_in::attempt_restore(session, restore_failure, restore_generation).await;
        }
        restoring.set(false);
    });

    // The boot screen in `index.html` covers the window until there is a first
    // screen to show in its place — the config probe has answered — and is
    // then removed for good.
    Effect::new(move |_| {
        if config.with(Option::is_some)
            && let Some(boot) = document().get_element_by_id("boot")
        {
            boot.remove();
        }
    });

    view! {
        <div style="height: 100%; display: flex; flex-direction: column;">
            // Mounted once, above every screen: sign-in, consent, step-up and
            // re-auth all run the same browser flow, so a browser that won't
            // open offers its link here whichever surface started it.
            <BrowserFallbackNotice />
            {move || match config.get() {
                None => ().into_any(),
                // Freshly-downloaded release with no usable client/tenant IDs —
                // or an operator who chose "Change" on the sign-in card because
                // the ids we have point at the wrong tenant: configure them
                // (saved to settings.json) before any sign-in.
                Some(status) if !status.configured => {
                    view! {
                        <ConfigScreen
                            client_id=status.client_id
                            tenant_id=status.tenant_id
                            settings_error=status.settings_error
                        />
                    }
                        .into_any()
                }
                Some(status) => {
                    let tenant_id = status.tenant_id;
                    let cloud = status.cloud;
                    let cloud_warning = status.cloud_warning;
                    let settings_error = status.settings_error;
                    view! {
                        {move || match tenant.get() {
                            Some(_) => view! { <AuthedShell /> }.into_any(),
                            // Hold the sign-in card back until the launch
                            // restore has had its one chance, so a session that
                            // is about to come back never shows a sign-in button
                            // the operator can reach for and lose mid-click.
                            // Up to the operator, though: past a few seconds
                            // the card offers to stop waiting and sign in.
                            None if restoring.get() => {
                                view! {
                                    <RestoringSession on_sign_in_instead=Callback::new(move |()| {
                                        views::sign_in::stop_waiting_for_restore(
                                            restoring,
                                            restore_generation,
                                        )
                                    }) />
                                }
                                    .into_any()
                            }
                            None => {
                                view! {
                                    <SignInScreen
                                        tenant=tenant_id.clone()
                                        cloud=cloud.clone()
                                        cloud_warning=cloud_warning.clone()
                                        settings_error=settings_error.clone()
                                        restore_failure=restore_failure
                                        restore_generation=restore_generation
                                        // Drops back to the (prefilled) config
                                        // form. Sign-in is the only surface an
                                        // install pointed at the wrong tenant
                                        // can reach — Settings → Tenant
                                        // connection sits behind the sign-in it
                                        // can never complete — so without this
                                        // the fix is editing settings.json by
                                        // hand.
                                        on_reconfigure=Callback::new(move |()| {
                                            config
                                                .update(|c| {
                                                    if let Some(c) = c {
                                                        c.configured = false;
                                                    }
                                                });
                                        })
                                    />
                                }
                                    .into_any()
                            }
                        }}
                    }
                        .into_any()
                }
            }}
        </div>
    }
}

/// Authenticated content: the persistent shell plus a *keep-alive* set of view
/// panes. Each pane mounts lazily on first visit and then stays mounted; only
/// its CSS `display` toggles on view switch. This avoids unmounting/remounting
/// a view on every nav click — which previously re-ran each view's data
/// resource (a fresh Tauri IPC round trip + deserialize + re-render) and
/// discarded scroll/selection state. With keep-alive, returning to an
/// already-loaded view is instant: its `LocalResource` value is still cached
/// and nothing refetches (its tracked inputs don't change on a switch).
#[component]
fn AuthedShell() -> impl IntoView {
    let session = use_session();
    let view = session.view;

    // Insert-only latch of visited views. Seeded with the current view so the
    // first pane is mounted on the initial render (no empty flash), and grown
    // by the effect below as the user navigates.
    let visited = RwSignal::new(std::collections::HashSet::from([view.get_untracked()]));
    Effect::new(move |_| {
        let v = view.get();
        visited.update(|set| {
            set.insert(v);
        });
    });

    view! {
        <AppShell>
            {keep_alive(view, visited, ActiveView::Home, || view! { <HomeDashboard /> })}
            {keep_alive(view, visited, ActiveView::Apps, || view! { <ApplicationsView /> })}
            {keep_alive(
                view,
                visited,
                ActiveView::EnterpriseApps,
                || view! { <EnterpriseApplicationsView /> },
            )}
            {keep_alive(
                view,
                visited,
                ActiveView::ManagedIdentities,
                || view! { <ManagedIdentitiesView /> },
            )}
            {keep_alive(view, visited, ActiveView::Security, || view! { <SecurityView /> })}
            {keep_alive(
                view,
                visited,
                ActiveView::PermissionTester,
                || view! { <PermissionTesterView /> },
            )}
            {keep_alive(
                view,
                visited,
                ActiveView::ResourceAccess,
                || view! { <ResourceAccessView /> },
            )}
            {keep_alive(view, visited, ActiveView::KeyVault, || view! { <KeyVaultView /> })}
            {keep_alive(view, visited, ActiveView::BulkActions, || view! { <BulkActionsView /> })}
            {keep_alive(
                view,
                visited,
                ActiveView::DisasterRecovery,
                || view! { <DisasterRecoveryView /> },
            )}
            {keep_alive(view, visited, ActiveView::Readiness, || view! { <ReadinessView /> })}
            {keep_alive(view, visited, ActiveView::Settings, || view! { <SettingsView /> })}
            {keep_alive(view, visited, ActiveView::Guides, || view! { <GuidesView /> })}
        </AppShell>
    }
}

/// `build.rs`'s CHANGELOG parser, mounted so its tests run in `cargo test`.
/// A build script belongs to no test target, and this extraction has a second,
/// independent implementation in `release.yml`; agreement between the two is
/// pinned by `both_changelog_extractors_produce_the_same_notes`
/// (`src-tauri/tests/repo_invariants/release.rs`); the edge cases are pinned here.
#[cfg(test)]
#[path = "../build_support.rs"]
mod build_support;
