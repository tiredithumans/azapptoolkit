//! The owners of an app registration or an enterprise application, one row each
//! with Remove. Both panes' Owners tabs render this, so the same people look the
//! same in both.

use azapptoolkit_core::models::DirectoryObject;
use leptos::prelude::*;

use crate::components::ui::{Button, ButtonAppearance, DataTable, Spinner};

fn owner_kind(o: &DirectoryObject) -> &'static str {
    let t = o.odata_type.as_deref().unwrap_or("");
    if t.contains("user") {
        "User"
    } else if t.contains("servicePrincipal") {
        "Service Principal"
    } else if t.contains("group") {
        "Group"
    } else {
        "—"
    }
}

/// What to call an owner outside its row (the confirm dialog, the button's
/// accessible name): never the bare "—" the Name column falls back to.
fn owner_label(o: &DirectoryObject) -> String {
    o.display_name
        .clone()
        .or_else(|| o.user_principal_name.clone())
        .unwrap_or_else(|| o.id.clone())
}

#[component]
pub fn OwnersTable(
    owners: Vec<DirectoryObject>,
    #[prop(into)] empty_message: String,
    /// The principal id being removed, whose button shows a spinner.
    #[prop(into)]
    removing: Signal<Option<String>>,
    /// Remove was clicked: (principal id, label). The caller confirms first.
    #[prop(into)]
    on_remove: Callback<(String, String)>,
) -> impl IntoView {
    view! {
        <DataTable
            headers=vec!["Name", "UPN / ID", "Kind", ""]
            rows=owners
            empty_message=empty_message
            row=move |o: DirectoryObject| {
                let upn = o.user_principal_name.clone().unwrap_or_else(|| o.id.clone());
                let name = o.display_name.clone().unwrap_or_else(|| "—".into());
                let kind = owner_kind(&o);
                let label = owner_label(&o);
                let remove_aria = format!("Remove owner {label}");
                let id = o.id.clone();
                let busy = Signal::derive({
                    let id = id.clone();
                    move || removing.with(|r| r.as_deref() == Some(id.as_str()))
                });
                view! {
                    <tr>
                        <td>{name}</td>
                        <td class="mono">{upn}</td>
                        <td>{kind}</td>
                        <td>
                            <Button
                                class="button--danger"
                                appearance=Signal::derive(|| ButtonAppearance::Subtle)
                                attr:aria-label=remove_aria
                                disabled=busy
                                on_click=Box::new(move |_| {
                                    on_remove.run((id.clone(), label.clone()))
                                })
                            >
                                {move || {
                                    if busy.get() {
                                        view! { <Spinner /> }.into_any()
                                    } else {
                                        view! { "Remove" }.into_any()
                                    }
                                }}
                            </Button>
                        </td>
                    </tr>
                }
                    .into_any()
            }
        />
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owner_without_a_name_is_still_called_something() {
        let mut o = DirectoryObject {
            id: "id-1".into(),
            ..Default::default()
        };
        assert_eq!(owner_label(&o), "id-1");
        o.user_principal_name = Some("a@contoso.com".into());
        assert_eq!(owner_label(&o), "a@contoso.com");
        o.display_name = Some("Alex".into());
        assert_eq!(owner_label(&o), "Alex");
    }
}
