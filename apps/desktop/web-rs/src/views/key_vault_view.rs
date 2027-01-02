//! Key Vault browser page — lists / fetches secrets in a named vault. Reached
//! from the nav rail (Tools). Promoted from a modal to a page so it isn't a
//! cramped dialog over the rest of the UI.
//!
//! Security: the shell keeps views alive (never unmounts them), so a revealed
//! secret would otherwise linger in `revealed` until sign-out. A view-watch
//! wipes the sensitive signals whenever the active view leaves Key Vault, so a
//! revealed secret exists in memory only while this page is on screen — the
//! page equivalent of the old `if !open` wipe.
//!
//! The listing, the vault name and the `loaded` flag are tenant-scoped: a
//! tenant-watch wipes them on tenant switch / sign-out, and a list or reveal
//! that resolves after the tenant changed is dropped rather than written into
//! the next tenant's screen.

use leptos::prelude::*;

use crate::bindings::keyvault::{self, KvSecretItemDto, KvSecretValueDto};
use crate::components::requires_role::RequiresRole;
use crate::components::ui::{
    Badge, BadgeTone, Button, ButtonAppearance, Callout, CopyableId, DataTable, Field, FormError,
    SectionHeader, Spinner,
};
use crate::components::vault_picker::VaultPicker;
use crate::state::{ActiveView, use_session};

#[component]
pub fn KeyVaultView() -> impl IntoView {
    let session = use_session();
    let vault_name = RwSignal::new(String::new());
    let listed: RwSignal<Vec<KvSecretItemDto>> = RwSignal::new(Vec::new());
    // The vault the table on screen was listed from. Reveal reads this, never
    // the text box: the box can be edited after a list, and a reveal that
    // followed it would fetch a same-named secret from a different vault than
    // the row the operator clicked.
    let listed_vault = RwSignal::new(String::new());
    let revealed: RwSignal<Option<KvSecretValueDto>> = RwSignal::new(None);
    let busy = RwSignal::new(false);
    // Whether a successful list has completed — so the empty table can say "no
    // secrets in this vault" rather than the pre-load prompt (the list could
    // genuinely return zero, or the same blank state could follow a failure).
    let loaded = RwSignal::new(false);
    // The secret name whose reveal is in flight, if any. Gates concurrent
    // reveals (which would race into `revealed`, last-resolved winning) and
    // drives the per-row spinner / disabled state.
    let revealing: RwSignal<Option<String>> = RwSignal::new(None);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    let has_list = RwSignal::new(false);

    // Wipe the revealed secret (and any error) whenever the active view leaves
    // Key Vault. The page stays mounted (keep-alive), so this is the page
    // analogue of wiping when a modal closes — the secret never outlives the
    // time this page is on screen.
    let view = session.view;
    Effect::new(move |_| {
        if view.get() != ActiveView::KeyVault {
            revealed.set(None);
            error.set(None);
        }
    });

    // Tenant-scoped: clear on tenant switch / sign-out so another tenant's vault
    // listing (secret names, content types, expiry) and vault name can never
    // linger (cross-tenant leakage). `busy` / `revealing` are left to the
    // in-flight task, which clears them; the task drops its result when the
    // tenant has changed underneath it.
    let tenant = session.active_tenant;
    Effect::new(move |_| {
        let _ = tenant.get();
        listed.set(Vec::new());
        listed_vault.set(String::new());
        loaded.set(false);
        vault_name.set(String::new());
        revealed.set(None);
        error.set(None);
    });

    // "List secrets" with nothing typed: said under the field, gone on typing.
    let missing = RwSignal::new(false);
    Effect::new(move |_| {
        vault_name.track();
        missing.set(false);
    });

    // The newest list request. Clicking a second vault while the first is still
    // loading must show the second, whichever answers last.
    let newest = StoredValue::new(0u32);

    let load = Callback::new(move |()| {
        let v = vault_name.get_untracked();
        if v.trim().is_empty() {
            missing.set(true);
            return;
        }
        newest.update_value(|n| *n += 1);
        let request = newest.get_value();
        busy.set(true);
        error.set(None);
        let tenant = session.active_tenant.get_untracked();
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                busy.set(false);
                return;
            };
            let result = keyvault::kv_list_secrets(&t.tenant_id, v.trim()).await;
            if newest.try_get_value() != Some(request) {
                return;
            }
            if session.is_active_tenant(&t.tenant_id) {
                match result {
                    Ok(items) => {
                        listed.set(items);
                        listed_vault.set(v.trim().to_string());
                        // A value revealed from the previous vault no longer
                        // belongs under this table.
                        revealed.set(None);
                        loaded.set(true);
                    }
                    // This view has no consent / step-up button of its own, so
                    // it takes the shared sink's whole ladder (dead session,
                    // rejected token, Key Vault consent, step-up) first.
                    Err(e) => {
                        if !session.report_recovery_action(&e, "keyvault") {
                            error.set(Some(e.message));
                        }
                    }
                }
            }
            busy.set(false);
        });
    });

    let reveal = move |secret_name: String| {
        // Guard against a second click (this row or another) while a reveal is
        // in flight — concurrent `kv_get_secret` calls race into `revealed`.
        if revealing.get().is_some() {
            return;
        }
        let tenant = session.active_tenant.get();
        let v = listed_vault.get();
        revealing.set(Some(secret_name.clone()));
        error.set(None);
        leptos::task::spawn_local(async move {
            let Some(t) = tenant else {
                revealing.set(None);
                return;
            };
            let result = keyvault::kv_get_secret(&t.tenant_id, v.trim(), &secret_name).await;
            if session.is_active_tenant(&t.tenant_id) {
                match result {
                    // Only while this page is still on screen. The wipe above
                    // runs when the view CHANGES, so a value landing after the
                    // operator navigated away would sit in the hidden page and
                    // be shown, unasked, on the next visit.
                    Ok(value) => {
                        // And only under the vault it was read from: another
                        // one listed meanwhile may hold a secret of this name.
                        if session.view.try_get_untracked() == Some(ActiveView::KeyVault)
                            && listed_vault.try_get_untracked().as_ref() == Some(&v)
                        {
                            revealed.set(Some(value));
                        }
                    }
                    Err(e) => {
                        if !session.report_recovery_action(&e, "keyvault") {
                            error.set(Some(e.message));
                        }
                    }
                }
            }
            revealing.set(None);
        });
    };

    view! {
        <main class="tool-page">
            <SectionHeader
                title="Key Vault".to_string()
                description="Browse and reveal secrets in a named vault.".to_string()
            />
            <RequiresRole capability_key="keyvault_secrets" />
            <div class="key-vault__pick">
                <Field label="Vault name">
                    <VaultPicker value=vault_name on_pick=load has_list=has_list>
                        <Button
                            appearance=Signal::derive(|| ButtonAppearance::Primary)
                            on_click=Box::new(move |_| load.run(()))
                            disabled=Signal::derive(move || busy.get())
                        >
                            {move || {
                                if busy.get() {
                                    view! { <Spinner /> }.into_any()
                                } else {
                                    view! { "List secrets" }.into_any()
                                }
                            }}
                        </Button>
                    </VaultPicker>
                    {move || {
                        missing.get().then(|| view! { <FormError>"Enter a vault name."</FormError> })
                    }}
                </Field>
            </div>
            // Names the vault the rows came from, since the box above can
            // have been edited since.
            {move || {
                let vault = listed_vault.get();
                (loaded.get() && !vault.is_empty())
                    .then(|| {
                        view! {
                            <span class="ui-text hint">
                                "Secrets in " <strong class="mono">{vault}</strong>
                            </span>
                        }
                    })
            }}
            {move || {
                // A refused vault: the error below is the answer, and "Enter a
                // vault name" beside it read as if nothing had been asked.
                if !loaded.get() && error.with(Option::is_some) {
                    return ().into_any();
                }
                view! {
                    <DataTable
                        headers=vec!["Name", "Content type", "Expires", ""]
                        rows=listed.get()
                        empty_message=if loaded.get() {
                            "No secrets in this vault.".to_string()
                        } else if has_list.get() {
                            "Enter a vault name and choose List secrets, or click a vault in the list.".to_string()
                        } else {
                            "Enter a vault name and choose List secrets.".to_string()
                        }
                        row=move |item: KvSecretItemDto| {
                            let name = item.name.clone();
                            let click_name = name.clone();
                            let row_name = name.clone();
                            let shown_name = name.clone();
                            // This row's value is on screen, directly under it.
                            let shown = Memo::new(move |_| {
                                revealed.with(|r| r.as_ref().is_some_and(|v| v.name == shown_name))
                            });
                            // Certificate-backed entries are vault certificate
                            // material, not writable secrets (F196): badge them
                            // so the list never reads as "more rotation targets".
                            let managed = item.managed == Some(true);
                            // This row's reveal is the in-flight one.
                            let this_revealing =
                                Signal::derive(move || revealing.get().as_deref() == Some(row_name.as_str()));
                            // Any reveal in flight disables every Reveal button.
                            let any_revealing = Signal::derive(move || revealing.get().is_some());
                            view! {
                                <tr>
                                    <td class="mono">
                                        <span class="row-meta">
                                            {name}
                                            {managed
                                                .then(|| {
                                                    view! {
                                                        <Badge
                                                            label="certificate-backed"
                                                            tone=BadgeTone::Warning
                                                            title="Vault certificate material — not a writable secret"
                                                        />
                                                    }
                                                })}
                                        </span>
                                    </td>
                                    <td>{item.content_type.unwrap_or_else(|| "—".into())}</td>
                                    <td>{item.expires.unwrap_or_else(|| "—".into())}</td>
                                    <td class="cell-mid">
                                        <Button
                                            appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                            disabled=any_revealing
                                            attr:aria-expanded=move || shown.get().to_string()
                                            on_click=Box::new(move |_| {
                                                if shown.get_untracked() {
                                                    revealed.set(None);
                                                } else {
                                                    reveal(click_name.clone());
                                                }
                                            })
                                        >
                                            {move || {
                                                if this_revealing.get() {
                                                    view! {
                                                        <Spinner />
                                                    }
                                                        .into_any()
                                                } else if shown.get() {
                                                    view! { "Hide" }.into_any()
                                                } else {
                                                    view! { "Reveal" }.into_any()
                                                }
                                            }}
                                        </Button>
                                    </td>
                                </tr>
                                // Under its own row: below the table, a long
                                // list put the value off the screen.
                                {move || {
                                    revealed
                                        .get()
                                        .filter(|_| shown.get())
                                        .map(|v| {
                                            view! {
                                                <tr class="data-table__detail">
                                                    <td colspan="4">
                                                        <Callout tone="ok">
                                                            <CopyableId
                                                                value=v.value
                                                                label="secret value"
                                                                full=true
                                                            />
                                                        </Callout>
                                                    </td>
                                                </tr>
                                            }
                                        })
                                }}
                            }
                                .into_any()
                        }
                    />
                }
                    .into_any()
            }}
            {move || error.get().map(|e| view! { <FormError>{e}</FormError> })}
        </main>
    }
}
