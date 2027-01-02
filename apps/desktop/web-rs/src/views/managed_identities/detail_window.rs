//! Self-contained managed-identity detail window for the open-items workspace,
//! keyed off a single `mi_id` so several identities can be open at once. It
//! resolves the identity from the cached list and owns the header Refresh;
//! `ManagedIdentityDetailPane`'s tabs own their reads (held permissions, mail
//! scoping, Azure RBAC roles) and mutations, and read on their first visit.

use leptos::prelude::*;

use crate::bindings::diagnostics::{self, ListCacheKindDto};
use crate::bindings::managed_identity;
use crate::components::icon::IconName;
use crate::components::ui::{DetailLoadError, DetailSkeleton, EmptyState};
use crate::state::use_session;
use crate::views::managed_identity_detail_pane::ManagedIdentityDetailPane;

#[component]
pub fn ManagedIdentityDetailWindow(
    #[prop(into)] mi_id: Signal<String>,
    // Reports the resolved display name to the dock chip once the identity
    // resolves (the workspace passes a setter). `None` for standalone uses.
    #[prop(optional)] on_title: Option<Callback<String>>,
) -> impl IntoView {
    let session = use_session();
    let tenant = session.active_tenant;

    // Bumped by Refresh and by a failed load's Retry. It re-lands `mi_resource`,
    // whose `Suspend` rebuilds the pane, so the open tab re-reads by mounting
    // again. Nothing below may track it too, or a Refresh would read twice.
    let reload = RwSignal::new(0_u32);
    let refreshing = RwSignal::new(false);

    // Resolve this window's identity from the (server-cached) list — the same
    // lookup the old parent did, so it's a cache hit. Depends on `reload` so the
    // header status/subtype refresh after a Refresh busts the list cache.
    // `Result<Option<_>>`, NOT `Option<_>`: a failed fetch and a genuinely
    // absent identity are different outcomes and must not render the same.
    // Collapsing the error with `.ok()` made a transient 429 claim the identity
    // "may have been deleted", with no way to retry.
    let mi_resource = LocalResource::new(move || {
        let tenant = tenant.get();
        let id = mi_id.get();
        let _ = reload.get();
        async move {
            let Some(t) = tenant else {
                return Ok(None);
            };
            managed_identity::list_managed_identities(&t.tenant_id)
                .await
                .map(|list| list.into_iter().find(|m| m.id == id))
        }
    });

    // Refresh: bust the (cached) identity list — which backs the header's
    // status/subtype — then re-land the identity (see `reload`). Captures only
    // Copy signals, so it stays Copy across re-renders.
    let on_refresh_detail = move |_| {
        if refreshing.get() {
            return;
        }
        let Some(t) = tenant.get() else {
            return;
        };
        refreshing.set(true);
        leptos::task::spawn_local(async move {
            diagnostics::invalidate_list_cache(
                t.tenant_id.clone(),
                ListCacheKindDto::ManagedIdentities,
            )
            .await;
            reload.update(|n| *n += 1);
            refreshing.set(false);
        });
    };

    view! {
        <div class="mi-window">
            <Suspense fallback=move || view! { <DetailSkeleton /> }>
                {move || Suspend::new(async move {
                    match mi_resource.await {
                        Err(e) => {
                            view! {
                                <DetailLoadError
                                    error=e
                                    on_retry=Callback::new(move |_| reload.update(|n| *n += 1))
                                    class="app-detail__body"
                                />
                            }
                                .into_any()
                        }
                        Ok(None) => {
                            view! {
                                <EmptyState
                                    icon=IconName::Server
                                    title="Identity not found".to_string()
                                    body="This managed identity is no longer in the tenant — it may have been deleted."
                                        .to_string()
                                />
                            }
                                .into_any()
                        }
                        Ok(Some(mi)) => {
                            if let Some(cb) = on_title {
                                cb.run(mi.display_name.clone());
                            }
                            view! {
                                <ManagedIdentityDetailPane
                                    mi=mi
                                    refreshing=refreshing
                                    on_refresh=Callback::new(move |()| on_refresh_detail(()))
                                />
                            }
                                .into_any()
                        }
                    }
                })}
            </Suspense>
        </div>
    }
}
