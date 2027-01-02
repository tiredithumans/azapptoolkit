use leptos::prelude::*;

/// A dotted or slashed name (`EnterpriseResource.Read.All`, a claim URI) with a
/// line-break opportunity after each `.`, `/` and `_`. The browser sees such a name
/// as one word and, in a narrow column, splits it mid-word ("OwnedB" / "y").
/// `<wbr>` rather than a zero-width space: a copied name stays the name.
pub fn breakable(text: &str) -> impl IntoView + use<> {
    text.split_inclusive(['.', '/', '_'])
        .map(|part| view! { {part.to_string()} <wbr /> })
        .collect_view()
}
