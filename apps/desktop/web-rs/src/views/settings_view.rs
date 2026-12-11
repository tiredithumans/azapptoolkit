//! Settings page — per-tenant operator defaults.
//!
//! Edits the defaults persisted by `get_tenant_defaults` / `set_tenant_defaults`:
//! default owners for app registrations and enterprise applications, the SSO
//! notification-email seed, and the legacy-AAP management-scope-name pattern.
//! These are reused elsewhere (the "Add default owners" buttons in the owner
//! tabs, the SSO field prefill, the migration default) so the operator configures
//! them once.
//!
//! Loads via a tenant-keyed resource, then mounts an editor seeded from the
//! loaded values — so a tenant switch refetches and remounts a fresh editor
//! rather than leaking the prior tenant's directory objects.
//!
//! The one exception is the **Tenant connection** tab, which edits the *app*-level
//! client / tenant IDs (`settings.json`, not the per-tenant defaults) — the
//! same form the first-run [`crate::views::config_screen::ConfigScreen`] shows.
//! It lives here because Settings is where an operator looks for "what tenant
//! am I pointed at", and because the sign-in card's AADSTS hints send them here
//! by name.

use std::collections::HashSet;

use azapptoolkit_core::models::DirectoryObject;
use leptos::prelude::*;
use thaw::{Field, Input, Textarea};

use crate::bindings::config::{self, ConfigSource};
use crate::bindings::defaults::{
    self, AppRegistrationDefaults, EnterpriseApplicationDefaults, StoredPrincipal, TenantDefaults,
};
use crate::components::directory_search::{DirectoryScope, DirectorySearch};
use crate::components::owner_picker::OwnerPicker;
use crate::components::support_paths::SupportPathsBlock;
use crate::components::ui::{
    Button, ButtonAppearance, Callout, DetailSkeleton, SectionHeader, Spinner, TabBar, TabBarItem,
};
use crate::state::use_session;
use crate::util::parse_lines;
use crate::views::config_screen::AuthConfigForm;

/// The Tenant connection tab's note on where the IDs in use come from, as
/// `(callout tone, text)`, or `None` when they come from `settings.json` (or
/// nowhere yet) — the case the tab's own form edits. An environment variable
/// beats the saved value, so an operator who saves and restarts would see the
/// old ID come back; a baked ID is overridden by saving, but is otherwise
/// invisible. An env var outranks a baked value, so it is the one named.
fn connection_source_note(
    client: ConfigSource,
    tenant: ConfigSource,
) -> Option<(&'static str, String)> {
    let subject = |c: bool, t: bool| match (c, t) {
        (true, true) => ("client and tenant IDs", true),
        (true, false) => ("client ID", false),
        _ => ("tenant ID", false),
    };
    let (client_env, tenant_env) = (client == ConfigSource::Env, tenant == ConfigSource::Env);
    if client_env || tenant_env {
        let (what, plural) = subject(client_env, tenant_env);
        let vars = match (client_env, tenant_env) {
            (true, true) => {
                "AZAPPTOOLKIT_CLIENT_ID and AZAPPTOOLKIT_TENANT_ID environment variables"
            }
            (true, false) => "AZAPPTOOLKIT_CLIENT_ID environment variable",
            _ => "AZAPPTOOLKIT_TENANT_ID environment variable",
        };
        let (verb, removed) = if plural {
            ("are", "those variables are")
        } else {
            ("is", "that variable is")
        };
        return Some((
            "warn",
            format!(
                "An environment variable on this computer overrides what you save here: the \
                 {what} in use {verb} set by the {vars}. A saved change takes effect only once \
                 {removed} removed."
            ),
        ));
    }
    let (client_baked, tenant_baked) =
        (client == ConfigSource::Baked, tenant == ConfigSource::Baked);
    if client_baked || tenant_baked {
        let (what, plural) = subject(client_baked, tenant_baked);
        let (verb, pronoun) = if plural {
            ("are", "them")
        } else {
            ("is", "it")
        };
        return Some((
            "info",
            format!(
                "The {what} in use {verb} built into this copy of azapptoolkit. Saving here \
                 overrides {pronoun}."
            ),
        ));
    }
    None
}

fn to_stored(o: &DirectoryObject) -> StoredPrincipal {
    StoredPrincipal {
        id: o.id.clone(),
        display_name: o.display_name.clone(),
        user_principal_name: o.user_principal_name.clone(),
        odata_type: o.odata_type.clone(),
    }
}

#[component]
pub fn SettingsView() -> impl IntoView {
    let session = use_session();
    // Keyed on the active tenant: switching tenants refetches (and remounts the
    // editor with fresh initial values).
    let loaded = LocalResource::new(move || {
        let tenant = session.active_tenant.get();
        async move {
            match tenant {
                Some(t) => Some((
                    t.tenant_id.clone(),
                    defaults::get_tenant_defaults(&t.tenant_id).await,
                )),
                None => None,
            }
        }
    });

    view! {
        <div class="settings-view">
            <SectionHeader title="Settings" />
            <span class="ui-text hint">
                "Operator defaults for this tenant — stored locally and reused so you don't re-enter \
                 them each time. They apply only when you choose to (e.g. the \"Add default owners\" \
                 button); nothing here changes an app on its own."
            </span>
            <Suspense fallback=move || view! { <DetailSkeleton /> }>
                {move || Suspend::new(async move {
                    match loaded.await {
                        Some((tenant_id, initial)) => {
                            view! { <SettingsEditor tenant_id=tenant_id initial=initial /> }
                                .into_any()
                        }
                        None => {
                            view! {
                                <Callout tone="info">
                                    "Sign in and select a tenant to configure its defaults."
                                </Callout>
                            }
                                .into_any()
                        }
                    }
                })}
            </Suspense>
        </div>
    }
}

#[component]
fn SettingsEditor(tenant_id: String, initial: TenantDefaults) -> impl IntoView {
    let session = use_session();

    let app_owners = RwSignal::new(initial.app_registration.default_owners.clone());
    let ent_owners = RwSignal::new(initial.enterprise_application.default_owners.clone());
    let emails = RwSignal::new(
        initial
            .enterprise_application
            .default_notification_emails
            .join("\n"),
    );
    let pattern = RwSignal::new(initial.scope_name_pattern.clone().unwrap_or_default());
    let group_pattern = RwSignal::new(initial.group_name_pattern.clone().unwrap_or_default());
    let secret_pattern = RwSignal::new(initial.secret_name_pattern.clone().unwrap_or_default());

    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    // Which group is showing. On the session (not a local signal) so
    // `Session::open_settings(tab)` lands on the named tab — the callouts that
    // say "set them in Settings" and the sign-in hints that name "Settings →
    // Tenant connection" both deep-link through it. All editor signals live in
    // this scope (not the tab subtree), so switching tabs never drops
    // in-progress edits, and one "Save defaults" button persists every
    // defaults tab's fields at once.
    let active_tab = session.settings_tab;

    // Tenant-connection tab: the app-level client / tenant IDs, held out here
    // for the same reason as everything above — a tab switch must not discard a
    // half-typed GUID. Read lazily on first open (below) rather than at mount,
    // so the three defaults tabs cost no extra IPC.
    let conn_client_id = RwSignal::new(String::new());
    let conn_tenant_id = RwSignal::new(String::new());
    // Which tier supplied each ID in use (client, tenant) — drives the note
    // that says an env var or the build, not the saved value, decides it.
    let conn_sources: RwSignal<Option<(ConfigSource, ConfigSource)>> = RwSignal::new(None);
    let conn_loaded = RwSignal::new(false);
    Effect::new(move |_| {
        if active_tab.get() != "connection" || conn_loaded.get_untracked() {
            return;
        }
        conn_loaded.set(true);
        leptos::task::spawn_local(async move {
            let current = config::get_auth_config().await;
            conn_sources.set(Some((current.client_id_source, current.tenant_id_source)));
            // Seed only what is still untouched: the read is a fast in-memory
            // IPC, but it must never overwrite an edit that beat it back.
            conn_client_id.update(|v| {
                if v.is_empty() {
                    *v = current.client_id;
                }
            });
            conn_tenant_id.update(|v| {
                if v.is_empty() {
                    *v = current.tenant_id;
                }
            });
        });
    });

    let app_exclude = Signal::derive(move || {
        app_owners
            .get()
            .iter()
            .map(|p| p.id.clone())
            .collect::<HashSet<_>>()
    });
    let ent_exclude = Signal::derive(move || {
        ent_owners
            .get()
            .iter()
            .map(|p| p.id.clone())
            .collect::<HashSet<_>>()
    });

    let add_app = Callback::new(move |o: DirectoryObject| {
        app_owners.update(|v| {
            if !v.iter().any(|p| p.id == o.id) {
                v.push(to_stored(&o));
            }
        });
    });
    let add_ent = Callback::new(move |o: DirectoryObject| {
        ent_owners.update(|v| {
            if !v.iter().any(|p| p.id == o.id) {
                v.push(to_stored(&o));
            }
        });
    });
    // Appends a distribution list's address to the notification-email textarea
    // (deduped, case-insensitive).
    let add_dl_email = Callback::new(move |email: String| {
        emails.update(|cur| {
            let mut lines: Vec<String> = cur
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            if !lines.iter().any(|l| l.eq_ignore_ascii_case(&email)) {
                lines.push(email);
            }
            *cur = lines.join("\n");
        });
    });

    // A `Callback` (Copy), not a bare closure: the Save-defaults row is now
    // rendered inside a reactive closure — which must be `Fn` — and a closure
    // owning the tenant id string is only `FnOnce`.
    let on_save = Callback::new({
        let tenant_id = tenant_id.clone();
        move |()| {
            if busy.get() {
                return;
            }
            busy.set(true);
            error.set(None);
            let tenant_id = tenant_id.clone();
            let payload = TenantDefaults {
                app_registration: AppRegistrationDefaults {
                    default_owners: app_owners.get(),
                },
                enterprise_application: EnterpriseApplicationDefaults {
                    default_owners: ent_owners.get(),
                    default_notification_emails: parse_lines(&emails.get()),
                },
                scope_name_pattern: {
                    let p = pattern.get().trim().to_string();
                    (!p.is_empty()).then_some(p)
                },
                group_name_pattern: {
                    let p = group_pattern.get().trim().to_string();
                    (!p.is_empty()).then_some(p)
                },
                secret_name_pattern: {
                    let p = secret_pattern.get().trim().to_string();
                    (!p.is_empty()).then_some(p)
                },
                ..Default::default()
            };
            leptos::task::spawn_local(async move {
                match defaults::set_tenant_defaults(&tenant_id, &payload).await {
                    Ok(()) => {
                        session.toast_success("Settings saved.");
                    }
                    Err(e) => error.set(Some(e.message)),
                }
                busy.set(false);
            });
        }
    });

    view! {
        <div class="settings-editor">
            <TabBar
                label="Settings sections"
                items=vec![
                    TabBarItem { value: "app-reg", label: "App registration defaults" },
                    TabBarItem { value: "enterprise", label: "Enterprise application defaults" },
                    TabBarItem { value: "naming", label: "Naming defaults" },
                    TabBarItem { value: "connection", label: "Tenant connection" },
                    TabBarItem { value: "appearance", label: "Appearance" },
                ]
                selected=active_tab
            />
            <div class="settings-tab">
                {move || match active_tab.get().as_str() {
                    "enterprise" => {
                        view! {
                            <section class="settings-section">
                                <span class="ui-text hint">
                                    "Default owners (users only — Entra rejects groups as service-principal owners) \
                                     and the notification email addresses seeded into a new SAML SSO configuration."
                                </span>
                                {owner_list(ent_owners)}
                                <OwnerPicker on_pick=add_ent exclude=ent_exclude />
                                <Field label="Default SSO notification emails (one per line, max 5)">
                                    <Textarea value=emails />
                                </Field>
                                <span class="ui-text hint">
                                    "Or search a distribution list / mail-enabled group to add its address:"
                                </span>
                                <DlEmailPicker on_pick=add_dl_email />
                            </section>
                        }
                            .into_any()
                    }
                    "naming" => {
                        view! {
                            <section class="settings-section">
                                <h3>"Key Vault secret"</h3>
                                <span class="ui-text hint">
                                    "Naming pattern for the Key Vault secret created when rotating a credential. \
                                     Use "
                                    <code>"{appId}"</code>
                                    " as the app's client id. Blank uses the built-in "
                                    <code>"secret-{appId}"</code>
                                    " (Key Vault secret names allow only letters, digits, and dashes — no underscores)."
                                </span>
                                <Field label="Secret name pattern">
                                    <Input value=secret_pattern placeholder="secret-{appId}" />
                                </Field>
                            </section>
                            <section class="settings-section">
                                <h3>"Management scope"</h3>
                                <span class="ui-text hint">
                                    "Naming pattern for the Exchange management scope this toolkit creates for any \
                                     scoped-mailbox grant (and when migrating a legacy Application Access Policy). \
                                     Use "
                                    <code>"{appId}"</code>
                                    " as the app's client id. Blank uses the built-in "
                                    <code>"app_scope_{appId}"</code>
                                    "."
                                </span>
                                <Field label="Management scope name pattern">
                                    <Input value=pattern placeholder="app_scope_{appId}" />
                                </Field>
                            </section>
                            <section class="settings-section">
                                <h3>"Mail-enabled security group"</h3>
                                <span class="ui-text hint">
                                    "Naming pattern for the toolkit-managed mail-enabled security group whose \
                                     membership defines which mailboxes a scoped app can reach. Use "
                                    <code>"{appId}"</code>
                                    " as the app's client id. Blank uses the built-in "
                                    <code>"app_scope_group_{appId}"</code>
                                    "."
                                </span>
                                <Field label="Mail-enabled group name pattern">
                                    <Input value=group_pattern placeholder="app_scope_group_{appId}" />
                                </Field>
                            </section>
                        }
                            .into_any()
                    }
                    // The colour scheme. Not a tenant default: it describes
                    // this screen, applies as soon as it is picked, and is
                    // remembered on this computer (`Session::theme_pref`).
                    "appearance" => {
                        view! {
                            <section class="settings-section">
                                <h3>"Theme"</h3>
                                <span class="ui-text hint">
                                    "Follow your system's light or dark setting, or pick one for azapptoolkit.                                      Applies immediately and is remembered on this computer."
                                </span>
                                <TabBar
                                    label="Theme"
                                    items=vec![
                                        TabBarItem { value: "system", label: "System" },
                                        TabBarItem { value: "light", label: "Light" },
                                        TabBarItem { value: "dark", label: "Dark" },
                                    ]
                                    selected=session.theme_pref
                                />
                            </section>
                        }
                            .into_any()
                    }
                    "connection" => {
                        view! {
                            <section class="settings-section">
                                <h3>"Tenant connection"</h3>
                                <span class="ui-text hint">
                                    "The Entra app registration azapptoolkit signs in through. Stored in \
                                     settings.json; an AZAPPTOOLKIT_CLIENT_ID / AZAPPTOOLKIT_TENANT_ID \
                                     environment variable still overrides it. Saving restarts the app and \
                                     signs you out — a sign-in that keeps failing on a well-formed ID is \
                                     usually a wrong one here."
                                </span>
                                {move || {
                                    conn_sources
                                        .get()
                                        .and_then(|(c, t)| connection_source_note(c, t))
                                        .map(|(tone, text)| {
                                            view! {
                                                <Callout tone=tone role="status">
                                                    {text}
                                                </Callout>
                                            }
                                        })
                                }}
                                <AuthConfigForm
                                    client_id=conn_client_id
                                    tenant_id=conn_tenant_id
                                    confirm_restart=true
                                />
                                <h3>"Logs and settings file"</h3>
                                <span class="ui-text hint">
                                    "Where this computer keeps azapptoolkit's logs and settings.json — \
                                     attach the day's log to a support request."
                                </span>
                                <SupportPathsBlock />
                            </section>
                        }
                            .into_any()
                    }
                    // "app-reg" (default): app-registration default owners.
                    _ => {
                        view! {
                            <section class="settings-section">
                                <span class="ui-text hint">
                                    "Default owners to add with one click from an app registration's Owners tab."
                                </span>
                                {owner_list(app_owners)}
                                <OwnerPicker on_pick=add_app exclude=app_exclude />
                            </section>
                        }
                            .into_any()
                    }
                }}
            </div>

            // Both belong to the defaults editor, so neither follows the
            // operator onto the connection tab: that tab saves through its own
            // button, and two "Save" controls on one page is a trap — the wrong
            // one silently does nothing you asked for. Appearance has nothing
            // to save: a theme applies when it is picked.
            {move || {
                active_tab
                    .with(|tab| tab != "connection" && tab != "appearance")
                    .then(|| {
                        view! {
                            {move || {
                                error
                                    .get()
                                    .map(|e| view! { <Callout tone="danger" role="alert">{e}</Callout> })
                            }}
                            <div class="actions-row">
                                <Button
                                    appearance=Signal::derive(|| ButtonAppearance::Primary)
                                    on_click=Box::new(move |_| on_save.run(()))
                                    disabled=Signal::derive(move || busy.get())
                                >
                                    {move || {
                                        if busy.get() {
                                            view! {
                                                <Spinner />
                                            }
                                                .into_any()
                                        } else {
                                            view! { "Save defaults" }.into_any()
                                        }
                                    }}
                                </Button>
                            </div>
                        }
                    })
            }}
        </div>
    }
}

/// Renders the current default-owner list with per-row remove. Shared by both
/// the app-registration and enterprise-application editors.
fn owner_list(owners: RwSignal<Vec<StoredPrincipal>>) -> impl IntoView {
    view! {
        {move || {
            let items = owners.get();
            if items.is_empty() {
                view! { <span class="ui-text hint">"No default owners set."</span> }.into_any()
            } else {
                view! {
                    <ul class="candidates">
                        {items
                            .into_iter()
                            .map(|p| {
                                let id = p.id.clone();
                                let display = p.display_name.clone().unwrap_or_else(|| p.id.clone());
                                let remove_aria = format!("Remove default owner {display}");
                                let upn = p
                                    .user_principal_name
                                    .clone()
                                    .unwrap_or_else(|| p.id.clone());
                                view! {
                                    <li>
                                        <div>
                                            <div>{display}</div>
                                            <div class="mono small">{upn}</div>
                                        </div>
                                        <Button
                                            class="button--danger"
                                            appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                            attr:aria-label=remove_aria
                                            on_click=Box::new(move |_| {
                                                let id = id.clone();
                                                owners.update(|v| v.retain(|x| x.id != id));
                                            })
                                        >
                                            "Remove"
                                        </Button>
                                    </li>
                                }
                            })
                            .collect_view()}
                    </ul>
                }
                    .into_any()
            }
        }}
    }
}

/// Distribution-list / mail-enabled-group search that emits the selected group's
/// mail address — for seeding the SSO notification-email default without typing.
/// A DL-scoped [`DirectorySearch`]; the mail address is derived from the picked
/// object, which is why the primitive emits the whole `DirectoryObject`.
#[component]
fn DlEmailPicker(on_pick: Callback<String>) -> impl IntoView {
    let emit = Callback::new(move |d: DirectoryObject| {
        // `DirectoryScope::DistributionLists` already drops mailless rows, so
        // this only has to unwrap what the primitive guaranteed.
        if let Some(mail) = d.mail.clone() {
            on_pick.run(mail);
        }
    });
    view! {
        <DirectorySearch
            scope=Signal::derive(|| DirectoryScope::DistributionLists)
            on_pick=emit
            label="Search distribution lists (2+ chars)"
            placeholder="sso-alerts"
            class="owner-picker"
        />
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConfigSource::*;

    #[test]
    fn a_saved_or_unset_id_needs_no_note() {
        assert_eq!(connection_source_note(Settings, Settings), None);
        assert_eq!(connection_source_note(Unset, Unset), None);
        assert_eq!(connection_source_note(Settings, Unset), None);
    }

    #[test]
    fn an_env_override_warns_and_names_only_the_overridden_ids() {
        let (tone, text) = connection_source_note(Env, Env).unwrap();
        assert_eq!(tone, "warn");
        assert!(text.contains("overrides what you save here"), "{text}");
        assert!(text.contains("client and tenant IDs"), "{text}");
        assert!(
            text.contains("AZAPPTOOLKIT_CLIENT_ID and AZAPPTOOLKIT_TENANT_ID"),
            "{text}"
        );

        let (tone, text) = connection_source_note(Settings, Env).unwrap();
        assert_eq!(tone, "warn");
        assert!(text.contains("the tenant ID in use is set by"), "{text}");
        assert!(text.contains("AZAPPTOOLKIT_TENANT_ID"), "{text}");
        assert!(!text.contains("AZAPPTOOLKIT_CLIENT_ID"), "{text}");
    }

    #[test]
    fn a_baked_id_is_explained_and_an_env_var_outranks_it() {
        let (tone, text) = connection_source_note(Baked, Settings).unwrap();
        assert_eq!(tone, "info");
        assert!(text.contains("client ID in use is built into"), "{text}");
        assert!(text.contains("overrides it"), "{text}");

        let (tone, text) = connection_source_note(Baked, Baked).unwrap();
        assert_eq!(tone, "info");
        assert!(
            text.contains("client and tenant IDs in use are built"),
            "{text}"
        );

        let (tone, text) = connection_source_note(Env, Baked).unwrap();
        assert_eq!(tone, "warn");
        assert!(text.contains("the client ID in use is set by"), "{text}");
    }
}
