//! Mailbox access a bare service principal (managed identity, enterprise app)
//! holds through Exchange RBAC for Applications, read from Exchange itself.
//!
//! The held-permissions table lists Microsoft Entra app-role grants. A scoped
//! principal has none: the scoped grant assigns Exchange roles over a
//! management scope and then removes the org-wide Entra grant, and a bare
//! service principal has no manifest to keep a declaration in. Listing Entra
//! grants alone therefore showed a correctly scoped identity as holding
//! nothing, while the Permission tester (which asks Exchange) showed its
//! mailbox access. Both bare-SP Permissions tabs read the role assignments
//! through this module and list them under the held table.

use azapptoolkit_dto::UiError;
use leptos::prelude::*;

use crate::bindings::exchange::{self, ExchangeRoleAssignmentDto};
use crate::components::exchange_scoping_section::assignment_scope_label;
use crate::components::ui::DataTable;
use crate::state::use_session;

/// What the held-permissions table says, in place of "holds no application
/// permissions", when the principal has no Entra grant but does have roles.
pub const RBAC_ONLY_EMPTY_MESSAGE: &str = "No Microsoft Entra application permissions. Mailbox access comes from the Exchange RBAC roles below.";

/// The Exchange role assignments of the principal with this appId.
///
/// Uncached and live: the assignments change through four write paths here and
/// through PowerShell outside the app. A `LocalResource` fetches when it is
/// created, so call this inside the Permissions tab body — the read then costs
/// one Exchange call on the first visit to that tab, not on every pane open.
/// Pass the PANE's reload signal (never the scoping section's own): a pane
/// reload rebuilds the section anyway, while a section-local refresh must not.
///
/// A principal Exchange has never seen answers `Ok(vec![])` (the client reads
/// "couldn't be found" as empty), so a never-scoped one renders nothing extra.
pub fn use_exchange_role_assignments(
    app_id: Signal<String>,
    reload: RwSignal<u32>,
) -> LocalResource<Result<Vec<ExchangeRoleAssignmentDto>, UiError>> {
    let session = use_session();
    LocalResource::new(move || {
        let tenant = session.active_tenant.get();
        let app_id = app_id.get();
        let _ = reload.get();
        async move {
            let Some(t) = tenant else {
                return Ok(Vec::new());
            };
            if app_id.is_empty() {
                return Ok(Vec::new());
            }
            exchange::list_exchange_role_assignments(&t.tenant_id, &app_id).await
        }
    })
}

/// The read-only "Exchange RBAC roles" table. Render it only for a non-empty
/// list: an identity with no Exchange roles gets no heading at all.
#[component]
pub fn ExchangeRbacRolesPanel(assignments: Vec<ExchangeRoleAssignmentDto>) -> impl IntoView {
    view! {
        <h4>"Exchange RBAC roles"</h4>
        <p class="muted">
            "Mailbox access assigned in Exchange Online (RBAC for Applications). It is held in Exchange rather than as a Microsoft Entra grant, so it is listed here. Change or remove it under Exchange scoping below."
        </p>
        <DataTable
            headers=vec!["Exchange role", "Mailbox scope"]
            rows=assignments
            empty_message=""
            row=|a: ExchangeRoleAssignmentDto| {
                let scope = assignment_scope_label(&a);
                view! {
                    <tr>
                        <td>{a.role.unwrap_or_default()}</td>
                        <td class="mono">{scope}</td>
                    </tr>
                }
                    .into_any()
            }
        />
    }
}
