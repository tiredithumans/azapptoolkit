---
paths:
  - "apps/desktop/web-rs/**"
---

# Frontend (Leptos/WASM) — what to know before the first edit

Detail: `docs/architecture/frontend-workspace.md` ("§" names a section there).

- **Reactivity is closure-based:** `{move || sig.get()}` to track, `.get()` / `.with()` to read; state is `RwSignal<T>` on the context-provided `Session`.
- **CSS** is one global `styles.css`, BEM-ish. Every class selector must be rendered in `src/` and every `var(--token)` declared. Only the two dark-palette blocks may test the colour scheme: add a token instead. Layout is fluid from 900 px: wrap toolbars, `minmax(0, …)` tracks; never `container-type` (it traps a dialog's fixed scrim), never wrap a virtualized `.app-list__row`. No GUI test loads the stylesheet, so look at a layout change. § Theme, § Responsive layout.
- **Keys:** global shortcuts live in `hooks::use_shortcuts`, labels come from `util::accel`. A **bare-key** binding must no-op in a text field (`hooks::is_text_entry`) and while a modal is open (`hooks::modal_is_open`). A `role="menu"` panel wires `hooks::use_menu_keynav`. A true/false ARIA state is bound to a *string* (`.to_string()`), never a bare `bool`.
- **A command's result can land after its component is gone.** After an await: if `Session::is_active_tenant(started_for)` is false, land nothing; on the same tenant skip component-local writes but keep session-level effects; use `try_run` and the `try_` reads, because a plain `.run` / `.get` / `.with` panics once disposed. `CommandState::land` does this for `use_command`. A consent-then-replay (`do_run()` after the consent await) must be gated by hand on `is_disposed()` + `is_active_tenant`, at the call site or at the top of the replay.
- **Give up focus before disposing a subtree.** Chromium fires `blur` while it removes a focused element, after the owner is cleaned up, so an `on:blur` that reads owned state panics. Call `util::blur_focus_within(scope)` **before** the disposing write; an `on_cleanup` is too late.
- **One primitive per UI pattern — reuse it, never re-implement the markup.** In `components::ui` unless a path is given; usage in § One primitive per UI pattern.
  - Page: `SectionHeader` (no `crumb`), list actions in `ListScaffold`'s `actions` slot, `DataAge` + `stamp_data_age`, `TabBar`, `ShowMore`
  - Loading and errors: `SkeletonList` / `DetailSkeleton` / `SkeletonCard` (`Spinner` only inline), `ProgressBar`, `DetailLoadError`, `components::feature_load_error::FeatureLoadError` (a tab on its own on-demand scope; it raises the session toast itself), `FormError`, `Callout`, `EmptyState`
  - Forms: `Field`, `Input` / `Textarea`, `Select`, `DateInput`, `SearchInput`, `Button`, `IconButton`, `components::uri_list_editor::UriListEditor`, `components::directory_search::DirectorySearch`
  - Data: `DataTable` (or `use_grid_keynav` for a keyed `<For>`), `Badge` with a `BadgeTone`, `<dl class="read-grid">`, `CopyableId`, `CopyBlock`
  - Dialog: `components::modal_shell::ModalShell`, passing only its content as children
  - Thaw is retired: don't bring it back, and keep the `.ui-*` base rules ahead of the component rules.
- **Accessible names:** a control is named by a `Field`, a wrapping `<label>` or `aria-label`, never by its placeholder; a label over a set of checkboxes is `<Field label=… group=true>`. Status text is a token colour, never `opacity`.
- **Confirmation tiers follow what the action does, never the surface:** irreversible or tenant-wide → `ConfirmDialog` `require_keyword`; destructive but narrow → click confirm naming the object; AAP migration → disabled until a plan is shown; bulk escalates one tier.
- **Open-items workspace:** `session.open_item(kind, entity_id, title)` fills ONE shared `Session.open_items`; dock and workspace mount **once in `shell.rs`**; no `selected_*_id` signals. **Footgun:** `open_items` + `shown_items` MUST reset in `set_active_tenant`, or the prior tenant's data leaks. `update_open_items` is the sole writer.
- **Unsaved edits:** a tab that can hold them calls `hooks::use_unsaved_marker`. A pane renders its tabs through `PaneTabs::slot`, never inside the detail resource's `Suspense`, so a reload keeps a dirty tab. An operator close goes through `Session::request_close_item`, never a bare `close_item`. The workspace's Escape is `use_escape_outside_entry`.
- **Per-list filter state lives on `Session.tenant_ui`.** A new tenant-scoped signal goes INTO `TenantScopedUi` with a `reset()` line and an assertion in `tenant_switch_resets_every_tenant_scoped_field`, never on `Session` itself. A long-running job mirrors its running flag with `Session::set_background_work`.
- **Bindings mirror commands:** the flat snake_case fn name; args structs `#[serde(rename_all = "camelCase")]`, reusing `bindings/common.rs`; `bindings::ipc::invoke_result`, never `bindings::tauri_bridge` directly. `Application` + `AuditItem` cross IPC as-is.
- **WASM gating:** server deps (tokio, reqwest, rustls) are `#[cfg(not(target_arch = "wasm32"))]` in shared crates. `web-rs` is outside the workspace and restates the root lint block (`unsafe_code = "deny"`).
- **Pages demo** mocks the backend. **Footgun:** an infallible `invoke()` missing from `demo::register_fixtures` **panics the whole page**; every read needs a fixture or an allowlisted reason.
- **Browser GUI tests are sharded** (`tests/gui_N.rs`), grouped by the view they mount, each under a wasm ceiling (`just web-itest-size`). Renaming a CSS class, aria-label or on-screen text that a test references fails CI.
