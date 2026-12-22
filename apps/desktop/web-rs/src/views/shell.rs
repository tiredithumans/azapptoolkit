//! Persistent application shell: left navigation rail + top bar + content
//! slot. The shell is mounted once per authenticated session so navigation
//! state (active view, tool-dialog flags) stays alive across view switches.

use std::collections::HashSet;
use std::rc::Rc;

use leptos::ev;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::bindings::{applications, updater};
use crate::components::global_search::GlobalSearch;
use crate::components::icon::{Icon, IconName};
use crate::components::open_items_dock::OpenItemsDock;
use crate::components::open_items_workspace::OpenItemsWorkspace;
use crate::components::release_notes::ReleaseNotesDialog;
use crate::components::shortcuts_help::ShortcutsHelp;
use crate::components::toast::{ToastHost, ToastKind};
use crate::components::ui::Spinner;
use crate::components::update_splash::UpdateSplash;
use crate::hooks::one_time::HostHolds;
use crate::hooks::use_escape::use_escape;
use crate::hooks::use_menu_keynav::use_menu_keynav;
use crate::hooks::use_shortcuts::use_shortcuts;
use crate::state::{ActiveView, PendingClose, Unsaved, use_session};
use crate::views::dialogs::confirm_dialog::{ConfirmDialog, LoseSecretDialog};
use crate::views::dialogs::{
    cache_diagnostics_dialog::CacheDiagnosticsDialog, create_app_dialog::CreateAppDialog,
    deleted_apps_dialog::DeletedAppsDialog, gallery_dialog::GalleryDialog,
    new_app_chooser_dialog::NewAppChooserDialog, sso_wizard_dialog::SsoWizardDialog,
};
use crate::views::guides_view::panel::GuidePanel;

#[component]
pub fn AppShell(children: Children) -> impl IntoView {
    let session = use_session();
    // The app's global keyboard layer (quick nav, list-filter focus, close item,
    // this sheet). Installed once, here, alongside the shell that owns the
    // surfaces the bindings act on.
    let shortcuts_open = RwSignal::new(false);
    use_shortcuts(session, shortcuts_open);
    let tenant = session.active_tenant;
    let view = session.view;

    let org = LocalResource::new(move || {
        let tenant = tenant.get();
        async move {
            match tenant {
                Some(t) => applications::get_organization(&t.tenant_id).await.ok(),
                None => None,
            }
        }
    });

    // In-flight flag so the button reads "Signing out…" (and can't be
    // double-clicked) while the backend clears the keyring + caches.
    let signing_out = RwSignal::new(false);
    // Asked before a sign-out that would discard a running restore's report, an
    // unsaved one's one-time secret values (`dr_unsaved_secrets`), a value a
    // pane or a dialog is creating or still shows (`one_time_holds`), or edits
    // typed into an open item. The words are set at the click, with the flag.
    let confirm_sign_out = RwSignal::new(false);
    let sign_out_loses = RwSignal::new("");
    let sign_out = move || {
        let session = session;
        if signing_out.get() {
            return;
        }
        if let Some(t) = tenant.get() {
            signing_out.set(true);
            leptos::task::spawn_local(async move {
                // A failed sign-out means the backend did NOT clear the OS
                // keyring, so the refresh token is still on disk. Discarding the
                // result and clearing the tenant anyway made "signed out" a
                // claim the app had never verified — and on a shared workstation
                // that claim is the entire point of the button.
                //
                // So the local session is cleared only on success. Staying put
                // is the honest state (the operator IS still signed in) and it
                // is also the only way the error can be seen: `ToastHost` mounts
                // inside this tenant-gated shell, so a toast pushed on the way
                // out would unmount before it rendered.
                let outcome = crate::bindings::auth::sign_out(&t).await;
                // Reset before the tenant clears: that unmounts this shell, and
                // writing to a signal after its owner is disposed is an error.
                signing_out.set(false);
                match outcome {
                    Ok(()) => session.set_active_tenant(None),
                    Err(e) => {
                        session.toast_error(
                            format!(
                                "Sign-out failed, so you are still signed in and the stored \
                                 credentials were not cleared: {}. Try again — if it keeps \
                                 failing, remove the azapptoolkit entry from your OS credential \
                                 store.",
                                e.message
                            ),
                            None,
                        );
                    }
                }
            });
        } else {
            session.set_active_tenant(None);
        }
    };
    let on_sign_out = move |_| {
        // The first two are one-time values the sign-out would drop: a
        // restore's, and one a pane or a dialog is creating or still shows,
        // perhaps parked in the dock behind another page. Edits can be parked
        // there too, and closing that item would ask.
        let ui = session.tenant_ui;
        let one_time = ui.dr_unsaved_secrets.get_untracked()
            || ui.one_time_holds.with_untracked(|h| !h.is_empty());
        match sign_out_question(one_time, session.has_unsaved_edits()) {
            Some(question) => {
                sign_out_loses.set(question);
                confirm_sign_out.set(true);
            }
            None => sign_out(),
        }
    };

    // Re-mints the session's tokens in place (no sign-out) so a role activated
    // after sign-in — e.g. an "Exchange Administrator" PIM role — takes effect.
    // `Session::spawn_refresh_token` tries the silent refresh first and, on a
    // dead session, falls back to one interactive browser round trip — still no
    // sign-out, so the cached lists + audit run survive. Its in-flight guard
    // lives on the session (shared with the 401 toast's action), so neither a
    // double-click nor a toast can race a second refresh; `token_reauthing`
    // flips the label while the browser flow is open.
    let refreshing = session.token_refreshing;
    let reauthing = session.token_reauthing;
    let on_refresh_token = move |_| session.spawn_refresh_token();

    // Auto-update: the pending update (if any) + the changelog-splash open flag.
    // The launch check (once on mount) toasts a notification whose action opens
    // the splash; the nav "Check for updates" button opens it directly.
    let update_info: RwSignal<Option<updater::UpdateInfo>> = RwSignal::new(None);
    let update_open = RwSignal::new(false);
    // Why the backend's update gate made no check (opt-out, MSI, .deb/.rpm) —
    // install-level, not tenant state, so a local signal rather than
    // `Session.tenant_ui`. Relabels the account-menu item instead of offering
    // a check that would never be made.
    let updates_disabled: RwSignal<Option<updater::UpdatesDisabled>> = RwSignal::new(None);
    // "What's new" for the version already installed — the notes baked into
    // this build, reachable from the account menu after the splash is gone.
    let release_notes_open = RwSignal::new(false);
    Effect::new(move |_| {
        // Runs once (no tracked reads). A check failure — e.g. a dev build with
        // no updater, or GitHub being unreachable — is swallowed silently; the
        // user can still trigger a manual check from the nav. A check the
        // backend's update gate refused (opt-out / MSI / .deb) is recorded
        // silently too: it only relabels the account-menu item.
        leptos::task::spawn_local(async move {
            match updater::check_for_update().await {
                Ok(updater::UpdateCheck::Available { info }) => {
                    let version = info.version.clone();
                    update_info.set(Some(info));
                    session.push_toast(
                        ToastKind::Info,
                        format!("Update available: v{version}"),
                        Some("View changelog".to_string()),
                        Some(Rc::new(move || update_open.set(true))),
                    );
                }
                Ok(updater::UpdateCheck::Disabled { reason }) => {
                    updates_disabled.set(Some(reason));
                }
                Ok(updater::UpdateCheck::UpToDate) | Err(_) => {}
            }
        });
    });

    // Manual "Check for updates" — opens the splash when one's found, else a
    // reassuring "up to date" toast; a real failure surfaces as an error toast.
    let checking = RwSignal::new(false);
    let on_check_updates = move |_| {
        if checking.get() {
            return;
        }
        checking.set(true);
        leptos::task::spawn_local(async move {
            match updater::check_for_update().await {
                Ok(updater::UpdateCheck::Available { info }) => {
                    update_info.set(Some(info));
                    update_open.set(true);
                }
                Ok(updater::UpdateCheck::UpToDate) => {
                    session.toast_success("You're on the latest version.");
                }
                // Only reachable when the click lands before the launch check
                // has returned; afterwards the item is disabled.
                Ok(updater::UpdateCheck::Disabled { reason }) => {
                    updates_disabled.set(Some(reason));
                    session.push_toast(ToastKind::Info, reason.description(), None, None);
                }
                Err(e) => {
                    session.toast_error(format!("Update check failed: {}", e.message), None);
                }
            }
            checking.set(false);
        });
    };

    // Account menu hung off the top-right tenant pill: the operator/tenant
    // cluster (identity, Access Readiness, Settings, cache diagnostics, update
    // check, Sign Out, version) that used to sit at the foot of the left rail.
    // Opens downward from the pill; closes on outside mousedown and on Escape.
    let menu_open = RwSignal::new(false);
    let account_ref = NodeRef::<leptos::html::Div>::new();
    let outside_handle = window_event_listener(ev::mousedown, move |evt| {
        if !menu_open.get_untracked() {
            return;
        }
        let Some(root) = account_ref.get() else {
            return;
        };
        let target = evt
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Node>().ok());
        if !root.contains(target.as_ref()) {
            menu_open.set(false);
        }
    });
    on_cleanup(move || outside_handle.remove());
    use_escape(
        move || menu_open.get_untracked(),
        move || menu_open.set(false),
    );
    // `role="menu"` keyboard contract (shared with `ExportMenu`): focus the
    // first item on open, Arrow/Home/End between items, focus back to the chip
    // however the menu closes.
    let menu_ref = NodeRef::<leptos::html::Div>::new();
    let on_menu_key = use_menu_keynav(menu_ref, menu_open.into());

    // A menu row that navigates to `target` and closes the menu. Marks the active
    // view with `aria-current` + a selected class (mirrors `nav_row_view`).
    let account_nav_item = move |label: &'static str, icon: IconName, target: ActiveView| {
        let class = move || {
            let mut c = String::from("shell__account-item");
            if view.get() == target {
                c.push_str(" shell__account-item--selected");
            }
            c
        };
        let aria_current = move || (view.get() == target).then_some("page");
        view! {
            <button
                class=class
                type="button"
                role="menuitem"
                aria-current=aria_current
                on:click=move |_| {
                    session.set_view(target);
                    menu_open.set(false);
                }
            >
                <span class="nav__icon"><Icon name=icon size=16 /></span>
                <span>{label}</span>
            </button>
        }
    };

    let nav_row_view = move |label: &'static str, icon: IconName, target: ActiveView| {
        let class = move || {
            let mut c = String::from("nav__item");
            if view.get() == target {
                c.push_str(" nav__item--selected");
            }
            c
        };
        // `aria-current="page"` on the active item; absent otherwise so AT
        // announces the current view. Returning `None` omits the attribute.
        let aria_current = move || (view.get() == target).then_some("page");
        view! {
            <button
                class=class
                type="button"
                title=label
                aria-current=aria_current
                on:click=move |_| session.set_view(target)
            >
                <span class="nav__icon">
                    <Icon name=icon size=18 />
                    // A job this page owns is running (an audit, a sweep, a
                    // backup or restore, a bulk run). On the icon, so the
                    // collapsed rail shows it too.
                    <Show when=move || session.view_is_busy(target)>
                        <span class="nav__activity" role="status">
                            <span class="visually-hidden">"Work in progress"</span>
                        </span>
                    </Show>
                </span>
                <span class="nav__label">{label}</span>
            </button>
        }
    };

    // Names what the close waiting on `pending_close` would close.
    let closing_subject = Signal::derive(move || match session.pending_close.get() {
        Some(PendingClose::One(id)) => session
            .open_items
            .with(|l| l.iter().find(|it| it.id == id).map(|it| it.title.clone()))
            .unwrap_or_default(),
        Some(PendingClose::All) => "All open items".to_string(),
        None => String::new(),
    });
    // Which of the two close questions to ask. Latched while one is up, so a
    // create that fails meanwhile does not swap the dialog under the pointer.
    let closing_loses_value = Memo::new(move |asked: Option<&bool>| {
        session.pending_close.with(Option::is_some)
            && (asked.copied().unwrap_or(false)
                || session.pending_close_loses() == Some(Unsaved::OneTimeValue))
    });

    view! {
        <div class="shell">
            <nav class="shell__nav">
                <div class="shell__brand">
                    <span class="shell__brand-mark">"a"</span>
                    <span class="shell__brand-text">"azapptoolkit"</span>
                </div>
                <div class="shell__nav-list">
                    // Nav IA: four labeled groups (Inventory / Security /
                    // Operations / Help) via `shell__nav-section-label`. Operator/tenant
                    // context (Access Readiness, Settings, cache, updates, Sign Out)
                    // is NOT here — it hangs off the top-bar tenant pill's account
                    // menu, since it's about the signed-in operator, not the org's apps.
                    <div class="shell__nav-section-label">"Inventory"</div>
                    {nav_row_view("Home", IconName::Home, ActiveView::Home)}
                    {nav_row_view("App Registrations", IconName::AppWindow, ActiveView::Apps)}
                    {nav_row_view("Enterprise Applications", IconName::Building, ActiveView::EnterpriseApps)}
                    {nav_row_view("Managed Identities", IconName::Server, ActiveView::ManagedIdentities)}
                    <div class="shell__nav-section-label">"Security"</div>
                    {nav_row_view("Security", IconName::ShieldCheck, ActiveView::Security)}
                    {nav_row_view("Permission Tester", IconName::Search, ActiveView::PermissionTester)}
                    {nav_row_view("Resource Access", IconName::Database, ActiveView::ResourceAccess)}
                    <div class="shell__nav-section-label">"Operations"</div>
                    {nav_row_view("Bulk Actions", IconName::Wrench, ActiveView::BulkActions)}
                    {nav_row_view("Disaster Recovery", IconName::Download, ActiveView::DisasterRecovery)}
                    {nav_row_view("Key Vault", IconName::Key, ActiveView::KeyVault)}
                    <div class="shell__nav-section-label">"Help"</div>
                    {nav_row_view("Guides", IconName::BookOpen, ActiveView::Guides)}
                </div>
            </nav>
            <div class="shell__main">
                {demo_banner()}
                <header class="shell__topbar">
                    // Left: the persistent app-level page identity — the nav
                    // section group as a crumb + the active view's title (mirrors
                    // the page's `SectionHeader` so identity survives content
                    // scroll). Derived from `session.view`, not the page header.
                    <div class="shell__topbar-left">
                        <div class="shell__topbar-title">
                            <span class="shell__topbar-crumb">
                                {move || topbar_labels(view.get()).0}
                            </span>
                            <span class="shell__topbar-view">
                                {move || topbar_labels(view.get()).1}
                            </span>
                        </div>
                    </div>
                    <div class="shell__topbar-center">
                        <GlobalSearch />
                    </div>
                    // Right: the signed-in tenant pill — which doubles as the
                    // account-menu trigger (org identity + chevron → operator/tenant
                    // actions) — plus the Refresh-token affordance (silent refresh,
                    // then interactive re-auth if the session is dead).
                    <div class="shell__topbar-right">
                        <div class="shell__account" node_ref=account_ref>
                            <button
                                class="shell__tenant-chip"
                                type="button"
                                title="Account — access readiness, settings, sign out"
                                aria-haspopup="menu"
                                aria-expanded=move || menu_open.get().to_string()
                                on:click=move |_| menu_open.update(|o| *o = !*o)
                            >
                                <span class="shell__tenant-chip-icon">
                                    <Icon name=IconName::Building size=14 />
                                </span>
                                <span class="shell__tenant-chip-text">
                                    {move || Suspend::new(async move {
                                        match org.await.as_ref() {
                                            Some(o) => {
                                                let domain = o
                                                    .verified_domains
                                                    .iter()
                                                    .find(|d| d.is_default == Some(true))
                                                    .or_else(|| o.verified_domains.first())
                                                    .map(|d| d.name.clone());
                                                view! {
                                                    <span class="shell__tenant-chip-name">
                                                        {o.display_name.clone()}
                                                    </span>
                                                    {domain
                                                        .map(|d| {
                                                            view! {
                                                                <span class="shell__tenant-chip-domain">{d}</span>
                                                            }
                                                        })}
                                                }
                                                    .into_any()
                                            }
                                            None => {
                                                view! {
                                                    <span class="shell__tenant-chip-name">
                                                        {tenant
                                                            .get_untracked()
                                                            .and_then(|t| t.username.clone())
                                                            .unwrap_or_else(|| "—".to_string())}
                                                    </span>
                                                }
                                                    .into_any()
                                            }
                                        }
                                    })}
                                </span>
                                // A pending update outlives its launch toast
                                // as a dot on the pill (the menu item names
                                // the version).
                                <Show when=move || update_info.with(Option::is_some)>
                                    <span class="shell__tenant-chip-update" title="Update available">
                                        <span class="visually-hidden">"Update available"</span>
                                    </span>
                                </Show>
                                <span class="shell__tenant-chip-caret">
                                    <Icon name=IconName::ChevronDown size=14 />
                                </span>
                            </button>
                            <Show when=move || menu_open.get()>
                                <div
                                    class="shell__account-menu"
                                    role="menu"
                                    node_ref=menu_ref
                                    on:keydown=on_menu_key.clone()
                                >
                                    <div class="shell__account-menu-header">
                                        <span class="shell__account-menu-label">"Signed in as"</span>
                                        <span class="shell__account-menu-user">
                                            {move || {
                                                tenant
                                                    .get()
                                                    .and_then(|t| t.username.clone())
                                                    .unwrap_or_else(|| "—".to_string())
                                            }}
                                        </span>
                                    </div>
                                    {account_nav_item(
                                        "Access Readiness",
                                        IconName::CheckCircle,
                                        ActiveView::Readiness,
                                    )}
                                    {account_nav_item("Settings", IconName::Settings, ActiveView::Settings)}
                                    <div class="shell__account-divider" role="separator"></div>
                                    <button
                                        class="shell__account-item"
                                        type="button"
                                        role="menuitem"
                                        on:click=move |_| {
                                            // Close the menu FIRST, so its focus
                                            // return to the chip runs before the
                                            // dialog's trap records and places focus.
                                            menu_open.set(false);
                                            session.tenant_ui.cache_open.set(true);
                                        }
                                    >
                                        <span class="nav__icon"><Icon name=IconName::Activity size=16 /></span>
                                        <span>"Cache diagnostics"</span>
                                    </button>
                                    // The sheet opened only with `?`, which
                                    // nothing on screen mentioned.
                                    <button
                                        class="shell__account-item"
                                        type="button"
                                        role="menuitem"
                                        on:click=move |_| {
                                            menu_open.set(false);
                                            shortcuts_open.set(true);
                                        }
                                    >
                                        <span class="nav__icon"><Icon name=IconName::Info size=16 /></span>
                                        <span>"Keyboard shortcuts"</span>
                                    </button>
                                    <button
                                        class="shell__account-item shell__account-item--update"
                                        type="button"
                                        role="menuitem"
                                        disabled=move || checking.get() || updates_disabled.get().is_some()
                                        title=move || updates_disabled.get().map(|r| r.description())
                                        on:click=move |ev| {
                                            on_check_updates(ev);
                                            menu_open.set(false);
                                        }
                                    >
                                        <span class="nav__icon">
                                            {move || {
                                                if checking.get() {
                                                    view! { <Spinner /> }
                                                        .into_any()
                                                } else {
                                                    view! { <Icon name=IconName::Download size=16 /> }.into_any()
                                                }
                                            }}
                                        </span>
                                        <span>
                                            {move || {
                                                if checking.get() {
                                                    "Checking…".to_string()
                                                } else if let Some(reason) = updates_disabled.get() {
                                                    reason.menu_label().to_string()
                                                } else if let Some(v) = update_info
                                                    .with(|i| i.as_ref().map(|i| i.version.clone()))
                                                {
                                                    // The launch toast is gone in
                                                    // seconds; this is where the
                                                    // pending update stays visible.
                                                    format!("Update available — v{v}")
                                                } else {
                                                    "Check for updates".to_string()
                                                }
                                            }}
                                        </span>
                                    </button>
                                    <div class="shell__account-divider" role="separator"></div>
                                    <button
                                        class="shell__account-item shell__account-item--signout"
                                        type="button"
                                        role="menuitem"
                                        disabled=move || signing_out.get()
                                        on:click=move |ev| {
                                            // Menu first — see "Cache diagnostics": the
                                            // sign-out confirmation may open.
                                            menu_open.set(false);
                                            on_sign_out(ev);
                                        }
                                    >
                                        <span class="nav__icon"><Icon name=IconName::LogOut size=16 /></span>
                                        <span>
                                            {move || if signing_out.get() { "Signing out…" } else { "Sign out" }}
                                        </span>
                                    </button>
                                    // App version, baked at compile time — the release
                                    // bumps web-rs in lockstep, so CARGO_PKG_VERSION is
                                    // the shipped one. "What's new" re-opens this
                                    // version's release notes, which otherwise existed
                                    // only in the update splash the user already
                                    // dismissed.
                                    <div class="shell__account-version">
                                        <span>{concat!("Version ", env!("CARGO_PKG_VERSION"))}</span>
                                        // `role="menuitem"` like its siblings: the
                                        // container is `role="menu"`, where an
                                        // interactive child with no role is invisible
                                        // to a screen reader walking the menu.
                                        <button
                                            class="link-btn"
                                            type="button"
                                            role="menuitem"
                                            on:click=move |_| {
                                                // Menu first — see "Cache diagnostics".
                                                menu_open.set(false);
                                                release_notes_open.set(true);
                                            }
                                        >
                                            "What's new"
                                        </button>
                                    </div>
                                </div>
                            </Show>
                        </div>
                        <button
                            class="ui-icon-btn shell__topbar-refresh"
                            type="button"
                            aria-label="Refresh token"
                            title=move || {
                                if reauthing.get() {
                                    "Re-authenticating…"
                                } else if refreshing.get() {
                                    "Refreshing token…"
                                } else {
                                    // One line. The paragraph this replaces
                                    // (PIM, expiry, the browser round trip) was
                                    // documentation in a tooltip; Access
                                    // Readiness explains when to use it.
                                    "Refresh token — picks up roles activated since you signed in"
                                }
                            }
                            disabled=move || refreshing.get()
                            on:click=on_refresh_token
                        >
                            {move || {
                                if refreshing.get() {
                                    view! { <Spinner /> }
                                        .into_any()
                                } else {
                                    // Not the reload arrows (every list's Refresh
                                    // re-reads data; this renews the sign-in), and
                                    // not the key it used to be — that is the Key
                                    // Vault nav icon, on screen at the same time.
                                    view! { <Icon name=IconName::UserCheck size=16 /> }.into_any()
                                }
                            }}
                        </button>
                    </div>
                </header>
                // The content area + the workspace overlay share one positioned
                // wrapper (the `1fr` grid row); the dock is the row below it.
                <div class="shell__content-wrap">
                    <div class="shell__content">{children()}</div>
                    <OpenItemsWorkspace />
                    <ShortcutsHelp open=shortcuts_open />
                </div>
                <OpenItemsDock />
            </div>
            <GuidePanel />
            <CacheDiagnosticsDialog
                open=Signal::derive(move || session.tenant_ui.cache_open.get())
                on_close=Callback::new(move |()| session.tenant_ui.cache_open.set(false))
            />
            <UpdateSplash open=update_open info=update_info />
            <ReleaseNotesDialog open=release_notes_open />
            // Confirm, not block: the operator may mean it, and a dead
            // restore's secrets are reissued either way.
            <ConfirmDialog
                open=confirm_sign_out
                title="Sign out?"
                body=move || sign_out_loses.get()
                confirm_label="Sign out anyway"
                cancel_label="Stay signed in"
                on_confirm=Callback::new(move |()| {
                    confirm_sign_out.set(false);
                    sign_out();
                })
                on_close=Callback::new(move |()| confirm_sign_out.set(false))
            />
            // The one "discard unsaved edits?" prompt for the open-items working
            // set — every operator close (chip ×, Close all, Cmd/Ctrl-W) parks
            // here when a pane is dirty (`Session::request_close_item`). Two
            // dialogs, one question: `ConfirmDialog`'s title and buttons are
            // fixed, and what a one-time secret costs is not "edits".
            <ConfirmDialog
                open=Signal::derive(move || {
                    session.pending_close.with(Option::is_some) && !closing_loses_value.get()
                })
                title="Discard unsaved changes?"
                body="This item has edits that were not saved. Closing it discards them."
                subject=closing_subject
                confirm_label="Discard and close"
                cancel_label="Keep editing"
                on_confirm=Callback::new(move |()| session.confirm_pending_close())
                on_close=Callback::new(move |()| session.pending_close.set(None))
            />
            <LoseSecretDialog
                open=closing_loses_value
                subject=closing_subject
                on_confirm=Callback::new(move |()| session.confirm_pending_close())
                on_close=Callback::new(move |()| session.pending_close.set(None))
            />
            <ToastHost />
            <ToolDialogs />
        </div>
    }
}

/// What Sign Out asks when it would discard something, `None` when it would
/// not: one-time values, edits typed into an open item, or both, and never a
/// loss that isn't there.
fn sign_out_question(one_time: bool, edits: bool) -> Option<&'static str> {
    match (one_time, edits) {
        (true, false) => Some(
            "A restore is running, or a one-time secret or private key is still being created or hasn't been saved. Signing out discards them. Sign out anyway?",
        ),
        (false, true) => Some(
            "One or more open items have edits that were not saved. Signing out discards them. Sign out anyway?",
        ),
        (true, true) => Some(
            "One or more open items have edits that were not saved. Also, a restore is running, or a one-time secret or private key is still being created or hasn't been saved. Signing out discards them all. Sign out anyway?",
        ),
        (false, false) => None,
    }
}

/// One shell-mounted tool dialog: gated on the active view AND on its own open
/// flag, with the `open` signal and the `on_close` callback both derived from
/// that single flag.
///
/// Four dialogs repeated this ~20-line shape verbatim inside `AppShell`. The
/// only things that genuinely differ are the view a dialog mounts under, the
/// flag that opens it, and the element itself — so those are the only things
/// left at the call site.
///
/// Leaving the view unmounts the dialog, except while the dialog itself holds a
/// one-time value (the SSO wizard's client secret, on screen or being created): a
/// toast's "View" sits above the dialog and navigates, and would take the only
/// copy with it. Such a dialog then stays up until it is closed, so a create that
/// fails after the page was left still shows why. It goes by its own
/// [`HostHolds`], not `Session::holds_one_time_value`: a secret held in a pane
/// would otherwise keep, or bring back, a dialog that has nothing to lose.
fn tool_dialog<V>(
    mount_on: ActiveView,
    flag: RwSignal<bool>,
    render: impl Fn(Signal<bool>, Callback<()>) -> V + Copy + Send + Sync + 'static,
) -> impl IntoView
where
    V: IntoView + 'static,
{
    let view = use_session().view;
    let own = RwSignal::new(HashSet::new());
    let kept = Memo::new(move |was: Option<&bool>| {
        flag.get()
            && (was.copied().unwrap_or(false)
                || (view.get() != mount_on && own.with(|h| !h.is_empty())))
    });
    view! {
        // `kept` first: a memo nobody reads keeps its last value, so on the
        // dialog's own page a close would not reset it, and the dialog opened
        // next would follow a page change.
        <Show when=move || kept.get() || view.get() == mount_on>
            {move || {
                if !flag.get() {
                    return ().into_any();
                }
                provide_context(HostHolds(own));
                render(Signal::derive(move || flag.get()), Callback::new(move |()| flag.set(false)))
                    .into_any()
            }}
        </Show>
    }
}

/// The shell-mounted dialogs, lifted out of the views that launch them so their
/// (often multi-step) state survives a view switch. Mounted exactly once, in
/// [`AppShell`].
#[component]
fn ToolDialogs() -> impl IntoView {
    let session = use_session();
    let ui = session.tenant_ui;
    // Every create below adds an app registration AND its service principal,
    // so both lists refetch.
    let on_created = Callback::new(move |()| session.bump_app_and_enterprise_reload());
    view! {
        {tool_dialog(
            ActiveView::Apps,
            ui.create_open,
            move |open, on_close| {
                view! {
                    <CreateAppDialog open=open on_close=on_close on_created=on_created />
                }
            },
        )}
        {tool_dialog(
            ActiveView::Apps,
            ui.deleted_open,
            move |open, on_close| {
                view! {
                    <DeletedAppsDialog
                        open=open
                        on_close=on_close
                        on_mutated=Callback::new(move |()| session.bump_apps_reload())
                    />
                }
            },
        )}
        {tool_dialog(
            ActiveView::EnterpriseApps,
            ui.sso_wizard_open,
            move |open, on_close| {
                view! {
                    <SsoWizardDialog open=open on_close=on_close on_created=on_created />
                }
            },
        )}
        {tool_dialog(
            ActiveView::EnterpriseApps,
            ui.new_app_chooser_open,
            move |open, on_close| view! { <NewAppChooserDialog open=open on_close=on_close /> },
        )}
        {tool_dialog(
            ActiveView::EnterpriseApps,
            ui.gallery_open,
            move |open, on_close| {
                view! {
                    <GalleryDialog open=open on_close=on_close on_created=on_created />
                }
            },
        )}
    }
}

/// The top-bar identity for `view`: `(crumb, title)` — the nav section group
/// and the view's one name (`ActiveView::section` / `title`). This is the only
/// place a page's title is drawn: the page's own `SectionHeader` keeps a
/// visually hidden `<h1>` and no longer repeats it sixty pixels lower.
fn topbar_labels(view: ActiveView) -> (&'static str, &'static str) {
    (view.section(), view.title())
}

/// A persistent "this is a demo" strip, rendered only in the GitHub Pages `demo`
/// build (compiled out of the desktop bundle). Sits above the top bar, spanning
/// the content column, so it reads as a global notice without disturbing the nav.
fn demo_banner() -> impl IntoView {
    #[cfg(feature = "demo")]
    {
        view! {
            <div class="demo-banner" role="status">
                <span class="demo-banner__text">
                    "Live demo — sample data, no sign-in. Mutations and exports are disabled."
                </span>
                <a
                    class="demo-banner__link"
                    href="https://github.com/tiredithumans/azapptoolkit"
                    target="_blank"
                    rel="noopener noreferrer"
                >
                    "Get the app"
                </a>
            </div>
        }
        .into_any()
    }
    #[cfg(not(feature = "demo"))]
    {
        ().into_any()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `ActiveView` gets a breadcrumb, and every breadcrumb sits under one
    /// of the known groups.
    ///
    /// `topbar_labels` is a total match, so a NEW variant fails to compile here
    /// — but a variant added with a placeholder, or moved between nav groups
    /// without the sidebar following, compiles fine and ships a wrong or blank
    /// breadcrumb. shell.rs is 679 lines with no inline tests at all; this is
    /// the pure logic in it.
    #[test]
    fn every_view_has_a_breadcrumb_in_a_known_group() {
        const GROUPS: [&str; 5] = ["Inventory", "Security", "Account", "Operations", "Help"];
        let views = [
            ActiveView::Home,
            ActiveView::Apps,
            ActiveView::EnterpriseApps,
            ActiveView::ManagedIdentities,
            ActiveView::Security,
            ActiveView::PermissionTester,
            ActiveView::ResourceAccess,
            ActiveView::Readiness,
            ActiveView::Settings,
            ActiveView::BulkActions,
            ActiveView::DisasterRecovery,
            ActiveView::KeyVault,
            ActiveView::Guides,
        ];
        for view in views {
            let (group, leaf) = topbar_labels(view);
            assert!(
                GROUPS.contains(&group),
                "{view:?} is filed under unknown nav group {group:?}"
            );
            assert!(!leaf.is_empty(), "{view:?} has a blank breadcrumb leaf");
        }
    }

    /// The question names only what would be lost, and nothing lost asks nothing.
    #[test]
    fn sign_out_asks_only_about_what_it_would_discard() {
        const EDITS: &str = "edits that were not saved";
        const ONE_TIME: &str = "one-time secret or private key";
        assert_eq!(sign_out_question(false, false), None);
        for (one_time, edits) in [(true, false), (false, true), (true, true)] {
            let asks = sign_out_question(one_time, edits).expect("something is lost");
            assert_eq!(asks.contains(ONE_TIME), one_time, "{asks}");
            assert_eq!(asks.contains(EDITS), edits, "{asks}");
            assert!(asks.contains("Signing out discards them"), "{asks}");
        }
    }

    /// Two destinations sharing a leaf label are indistinguishable in the
    /// breadcrumb. `Security` is the one deliberate self-titled case (the group
    /// and the page are the same thing); everything else must be unique.
    #[test]
    fn breadcrumb_leaves_are_unique() {
        let mut seen: Vec<&str> = Vec::new();
        for view in [
            ActiveView::Home,
            ActiveView::Apps,
            ActiveView::EnterpriseApps,
            ActiveView::ManagedIdentities,
            ActiveView::Security,
            ActiveView::PermissionTester,
            ActiveView::ResourceAccess,
            ActiveView::Readiness,
            ActiveView::Settings,
            ActiveView::BulkActions,
            ActiveView::DisasterRecovery,
            ActiveView::KeyVault,
            ActiveView::Guides,
        ] {
            let (_, leaf) = topbar_labels(view);
            assert!(!seen.contains(&leaf), "duplicate breadcrumb leaf {leaf:?}");
            seen.push(leaf);
        }
    }
}
