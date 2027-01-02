//! Vault name picker: a free-text input (always type-able, and the source of
//! truth via `value`) plus a **filter-as-you-type** list of discovered vaults.
//! The typed text filters the discovered set (case-insensitive substring), so it
//! scales to hundreds of vaults — clicking a row fills the input. Discovery is
//! best-effort ARM enumeration (`list_available_key_vaults`); if it fails
//! (e.g. no Azure consent) a line with a Retry says so under the free-text input,
//! so an operator who knows the name can always proceed.

use leptos::prelude::*;

use azapptoolkit_dto::UiError;

use crate::bindings::keyvault;
use crate::components::ui::Input;
use crate::state::use_session;
use crate::util::count_noun;

/// Max rows rendered at once (the list scrolls; the count line reports the rest).
const SHOW_MAX: usize = 25;

#[component]
pub fn VaultPicker(
    /// The chosen/typed vault name — the source of truth.
    value: RwSignal<String>,
    #[prop(optional, into, default = String::from("myvault"))] placeholder: String,
    /// Runs after a discovered vault is clicked (and `value` holds its name).
    #[prop(optional)]
    on_pick: Option<Callback<()>>,
    /// Set to whether there is a list to click in, for a page whose text
    /// mentions it.
    #[prop(optional)]
    has_list: Option<RwSignal<bool>>,
    /// Drawn beside the input, above the list: a button that acts on the name.
    #[prop(optional)]
    children: Option<Children>,
) -> impl IntoView {
    let session = use_session();
    // All discovered vaults, loaded once per mount / tenant change.
    let all_vaults: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
    // Why there is no list. The typed name still works, so a hint, not an error.
    let list_error: RwSignal<Option<UiError>> = RwSignal::new(None);
    let relist = RwSignal::new(0u32);
    Effect::new(move |_| {
        let tenant = session.active_tenant.get();
        relist.track();
        all_vaults.set(Vec::new());
        list_error.set(None);
        if let Some(t) = tenant {
            let tid = t.tenant_id.clone();
            leptos::task::spawn_local(async move {
                let listed = keyvault::list_available_key_vaults(&tid).await;
                // `try_set`: the dialog holding the picker can be gone by now.
                if !session.is_active_tenant(&tid) {
                    return;
                }
                match listed {
                    Ok(list) => drop(all_vaults.try_set(list)),
                    Err(e) => drop(list_error.try_set(Some(e))),
                }
            });
        }
    });
    if let Some(has_list) = has_list {
        Effect::new(move |_| has_list.set(all_vaults.with(|v| !v.is_empty())));
    }

    view! {
        {match children {
            Some(children) => {
                view! {
                    <div class="vault-picker__row">
                        <Input value=value placeholder=placeholder /> {children()}
                    </div>
                }
                    .into_any()
            }
            None => view! { <Input value=value placeholder=placeholder /> }.into_any(),
        }}
        {move || {
            if let Some(e) = list_error.get() {
                return view! {
                    <div class="vault-picker muted small" role="status">
                        {format!("Couldn't list your vaults, so type the name. {}", e.message)}
                        " "
                        <button
                            type="button"
                            class="link-btn"
                            on:click=move |_| relist.update(|n| *n += 1)
                        >
                            "Retry"
                        </button>
                    </div>
                }
                    .into_any();
            }
            let all = all_vaults.get();
            if all.is_empty() {
                return ().into_any();
            }
            let total = all.len();
            let q = value.get().trim().to_lowercase();
            let matched: Vec<String> = if q.is_empty() {
                all
            } else {
                all.into_iter()
                    .filter(|v| v.to_lowercase().contains(&q))
                    .collect()
            };
            let match_count = matched.len();
            let current = value.get();
            let visible: Vec<String> = matched.into_iter().take(SHOW_MAX).collect();
            view! {
                <div class="vault-picker">
                    <div class="vault-picker__count muted small">
                        {if q.is_empty() {
                            format!(
                                "{} — type to filter",
                                count_noun(total, "discovered vault", "discovered vaults"),
                            )
                        } else {
                            format!("{match_count} of {total} match")
                        }}
                    </div>
                    {(match_count > 0)
                        .then(|| {
                            view! {
                                <ul class="vault-picker__list">
                                    {visible
                                        .into_iter()
                                        .map(|name| {
                                            let pick = name.clone();
                                            let is_sel = current == name;
                                            view! {
                                                <li>
                                                    <button
                                                        type="button"
                                                        class="vault-picker__option"
                                                        class:vault-picker__option--selected=is_sel
                                                        on:click=move |_| {
                                                            value.set(pick.clone());
                                                            if let Some(on_pick) = on_pick {
                                                                on_pick.run(());
                                                            }
                                                        }
                                                    >
                                                        {name}
                                                    </button>
                                                </li>
                                            }
                                        })
                                        .collect_view()}
                                </ul>
                            }
                        })}
                    {(match_count > SHOW_MAX)
                        .then(|| {
                            view! {
                                <div class="muted small">
                                    {format!(
                                        "+{} more — keep typing to narrow",
                                        match_count - SHOW_MAX,
                                    )}
                                </div>
                            }
                        })}
                    {(!q.is_empty() && match_count == 0)
                        .then(|| {
                            view! {
                                <div class="muted small">
                                    "No discovered vault matches — the name you typed will be used."
                                </div>
                            }
                        })}
                </div>
            }
                .into_any()
        }}
    }
}
