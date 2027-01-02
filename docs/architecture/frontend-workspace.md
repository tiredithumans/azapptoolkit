# Frontend workspace, session state & UI primitives

Deep-dive companion to the frontend gotchas in [AGENTS.md](../../AGENTS.md). Read this before
editing `web-rs/src/state/` (the `Session` struct in `mod.rs`, its impl split by concern into
`tenant.rs` / `navigation.rs` / `open_items.rs` / `toasts.rs` / `errors.rs`), the shell, the list
views, the open-items workspace, or the Security workbench's panes.

## Reactivity conventions

Leptos reactivity is closure-based: `{move || sig.get()}` inside `view!` for tracking,
`.get()`/`.with()` to read. Shared state is `RwSignal<T>` fields on a context-provided `Session`
(`web-rs/src/state/mod.rs`). CSS is one plain global `styles.css` with BEM-ish class names — no
CSS-in-Rust, no per-component stylesheets. Every class selector in it must be rendered somewhere in
`src/` (or be a modifier built by `format!("{base}--{…}")`), and every
`var(--token)` it uses must be declared in it — a fallback does not excuse an undefined token, which
renders transparent. Both are pinned by `web-rs/tests/stylesheet_coverage.rs`, so a rule whose
component is gone is deleted with it.

**Keyboard shortcuts.** Window-level keys live in `hooks::use_shortcuts`; a surface's own keys (Escape
in a dialog, arrows in a grid) belong to that surface's hook. A bare-key binding does nothing in a
text field (`hooks::is_text_entry`, the one predicate shared with the grid hook; a focused checkbox is
not typing) or while a modal is open (`hooks::modal_is_open`). A shortcut's on-screen label comes from
`util::accel` (⌘ on Apple, Ctrl elsewhere), never a literal.

**A command's result can land after its component is gone.** Sign-out clears the tenant and
unmounts the whole authed shell; closing a pane disposes its tabs. Reading a disposed signal or
`.run(`-ing a disposed `Callback` panics the window, so after an await: check the tenant the call
started for (`Session::is_active_tenant`) and land nothing if it changed, since a toast would
otherwise carry into the next sign-in; on the same tenant, skip the component-local writes once
it is disposed but keep the session-level effects (toasts, re-auth prompts, a session-owned
selection), call callbacks with `try_run`, and read signals with their `try_` twins (a plain
`get`/`get_untracked`/`with` panics once the signal is disposed; `.set` is a silent no-op).
`CommandState::land` does this for every `use_command` runner (an `on_err` whose view is gone goes
to the session's sink; an `on_ok` is dropped, so a reply that carries a one-time value goes through
`hooks::one_time` instead, see "One-time values"); the bulk bar's `Landing` does it for its runs. Hand-spawned tasks use
`.try_run(` and `try_get_untracked` after an await, both pinned by
`web-rs/tests/post_await_callbacks.rs` (textually, so an `is_disposed()` return does not excuse a
plain read after it). The same file holds `UNGATED_TOAST_CEILING`, the number of hand-spawned tasks
that still toast after an await with no `is_active_tenant` gate outside the session-level
`shell.rs` and `state/errors.rs`; it is held by equality, so gating a site lowers it in the same
change and a new ungated toast fails. A consent-then-replay — `do_run()` after the consent round trip, which is a
browser prompt answered minutes later — reads signals indirectly, so it is gated on
`is_disposed()` + `is_active_tenant` by hand: at the call site (the resource-access lenses, the
usage panel, the app site panel, the managed scope group panel, the Access tab, the audit
controller) or at the top of the replay itself (`ScopeWizard::run_apply`, `SsoWizard::run_create`),
which every caller then inherits.

**Give up focus before disposing a subtree.** Chromium fires `blur` synchronously while it
removes a focused element — after the reactive owner is cleaned up — so a blur handler that reads
anything its component owns panics. Thaw's `Input` / `Textarea` did (they validated on blur
through a `Callback`): Escape on a dialog with the caret in a field, or Cmd/Ctrl-W on a pane with
one focused, panicked the webview. `ui::Input` / `ui::Textarea` have no blur handler and write
their signal with `try_set`, but a view's own `on:blur` can still be caught the same way, so the
rule stands. `util::blur_focus_within(scope)` blurs the focused element (inside `scope`) so that
handler runs while everything it reads is alive. It must run **before** the disposing write, and an `on_cleanup`
is too late (an owner cleans its children first). The three places that dispose a subtree holding
fields do it: `ModalShell` inside `Show`'s `when` (its memo is re-evaluated before the children are
disposed, so every close path is covered — Escape, Cancel, a submit that lands),
`Session::update_open_items` / `set_active_tenant` before their writes, and `PaneTabs::land` for
the tabs it is about to rebuild.

## One primitive per UI pattern

The design-consistency invariant: every recurring UI pattern has exactly one primitive, and new
surfaces reuse it rather than re-implementing the markup.

- **Page header** — `components::ui::SectionHeader`, app-wide: a visually hidden `<h1>` (an `<h2>`
  with `sub`, for a Security lens), an optional one-line `description`, and the page's actions as
  children. **The title is drawn once, by the shell's top bar** (`ActiveView::section` / `title`,
  which the nav rail, the top bar and an open item's "Back to …" link share); the header used to
  draw the same crumb and title again directly under it, and its crumb slot did three jobs (the
  nav section, an alternate title, a sentence in capitals). There is no `crumb` prop and no
  `.view-header` class. A header with neither a description nor actions takes no space. The three
  list views put their actions in `ListScaffold`'s `actions` slot instead: the card's first row is
  search + Filters + actions, its second the count (with select-all) and the sort.
- **Loading** — skeletons for content regions (`SkeletonList` / `DetailSkeleton` /
  `SkeletonCard`), each a `role="status"` region with a hidden "Loading…"; spinners
  (`components::ui::Spinner`) are reserved for in-button / inline busy states only. Determinate
  progress is `ProgressBar`; date entry is `DateInput`.
- **Data age** — `components::ui::DataAge` ("Updated 5 min ago", exact time on hover) beside a
  list's or lens's Refresh. `stamp_data_age(session, tenant, kind, loaded_at)` sets it after a
  load: with a `ListCacheKindDto` it asks the backend how old the cached entry is
  (`list_cache_age`; the frontend cannot know — the lists are served from a long-lived cache and
  patched in place), with `None` (a live read) it stamps the moment the read landed.
- **Load failure** — `DetailLoadError`, the universal "message + Retry" block (detail panes and
  their tabs/sections, all three list views, dashboard cards). Pass `on_retry: Callback<()>` plus a
  context `class`. A `Suspend` `Err` arm never renders `form-error` / `FormError` directly — pinned
  by `repo_invariants/commands.rs`, with a reasoned exemption list for the typed searches whose
  `String` error it cannot take. A tab that reads on its own on-demand scope (Activity,
  Conditional Access, Provisioning) renders `components::feature_load_error::FeatureLoadError`
  instead, which falls back to `DetailLoadError` and adds the levers: "Grant consent & retry" for
  `consent_required`, `VerifyIdentityButton` for `interaction_required`, the backend's
  `*_unavailable` notice or a `forbidden_lead` role/license notice. It raises the session toast
  (`Session::report_if_session_lost`) itself, once per mount and never while signed out — the
  `ScopeUnavailableBanner` contract — so the caller only renders it from its `Err` arm.
- **Inline error** — `components::ui::FormError` (`.form-error` + `role="alert"`, so an error that
  appears after an action is announced); `DetailLoadError` uses it for its message. Never write
  `<Body1 class="form-error">` by hand — pinned by `repo_invariants/commands.rs`.
- **Notices/alerts** — `components::ui::Callout` (`info`/`ok`/`warn`/`danger`, reusing the `.alert`
  classes). New alert markup goes through it; migrate any raw `<div class="alert alert--…">` you
  touch.
- **Status pills** — `components::ui::Badge` with a typed `BadgeTone` (`Neutral`/`Ok`/`Info`/
  `Warning`/`Danger`/`Critical`/`Unknown`); a status helper returns a `BadgeTone`, never a class
  string. The `.badge` classes are spelled only in `badge.rs`, whose test proves every tone has a
  stylesheet rule (`badge--info` once shipped without one); pinned by `repo_invariants/commands.rs`.
- **Tables** — `DataTable`, which brings keyboard row navigation (roving tabindex, ↑ ↓ / Home /
  End, Enter on the row's `RowOpenButton` or else its first button) plus the empty state; pass `""`
  for an action column. A keyed `<For>` table that can't use it wires `use_grid_keynav` on its
  `<tbody>` (the Permissions tab, `resource_access/sites.rs`). Every `<table` in `web-rs/src` needs
  its own keynav call — pinned by `repo_invariants/commands.rs`, with a reasoned exemption list for non-grid tables.
- **Empty states** — a table's empty is `DataTable`'s `empty_message`; a whole section/pane with
  nothing to show is `EmptyState`; never a bare `<Body1>`. `.muted` (colour only) and `.hint`
  (smaller field-hint size) are different jobs — don't merge them.
- **Repeatable list-of-values field** — `components::uri_list_editor::UriListEditor`, backed by a
  `Copy` `UriListState` the parent builds from its DTO and reads back with `to_uris()` (pure
  presentation + state; the caller owns the save). One plain `<input>` per entry inside a
  `<ul>`/`<li>` under `role="group"` + `aria-labelledby` — **not** a `<Field>`, whose label names
  one control (its first `Input`), and **not** a `ui::Input`: its bordered/rounded box with an
  animated accent underline is right for a standalone field and wrong for forty stacked rows. The row owns its control, styled flat like a
  `.data-table` row with the affordance revealed on hover/focus. Rows are keyed by a stable
  `usize`, never by index, or an insert next to the caret drops focus mid-keystroke. A multi-line
  paste splits into rows — newlines only, because a redirect URI may legally contain `,` or `;`.
  **Validation is per-list and opt-in** (`UriListState::validated` + a `UriValidator` fn pointer):
  reply URLs and redirect URIs take `redirect_uri_reason` (the backend's own
  `core::redirect::validate_redirect_uri`); SAML **identifiers do not** — a bare `urn:` Entity ID
  is ordinary there and the redirect rules reject `urn:` on purpose, so one shared validator would
  red-bar a correct SAML config. It is **advisory** either way: it points at the offender before
  the round trip — the backend `?`s out of its loop and reports only the first — but never gates
  Save, because a client rule that drifted from the server's would make an object unsavable
  through the UI. Focus after add/remove/paste is handed over via a `focus_key` signal the target
  row claims from its own effect, **never** `request_animation_frame` — rAF does not fire in a
  hidden tab, so it works only while someone is watching and would flake the headless browser
  gate. Add/remove/paste announce through one `role="status"` line per list; the entry count is
  deliberately NOT live (it tracks row values, so it would fire on every keystroke). Used by the
  App Registration Authentication tab (3 lists) and the enterprise SSO tab (5); don't reintroduce
  a newline-separated `<Textarea>` for a set of values. `sso_wizard_dialog.rs` is the one
  remaining migration.
- **Large copyable value (certificate / one-time secret)** — `components::ui::CopyBlock`: label,
  optional hint, `pre.secret-reveal`, and a Copy button that rides `util::write_clipboard` and
  reports a failed clipboard write instead of claiming "Copied". Used by the SSO owner summaries
  and the SSO tab's staged / rotated certificate reveals; don't hand-roll a `pre` plus a clipboard
  call.
- **Read-only label/value pairs** — a `<dl class="read-grid">` of `<div class="read-grid__item">`
  groups (`read-grid__item--wide` for free text, `read-grid__value-row` for a state badge with its
  toggle). The Overview tab of all three detail panes uses it, with the same id labels ("Object
  ID" / "App ID"); they used to be three different label styles in one narrow column.
- **Select / dropdown** — `components::ui::Select` (two-way bound to a `RwSignal<String>`, named by
  its required `label`) or a hand-written `<select class="ui-select">` where the change handler
  parses. Both are bare `<select>`s inside a `Field`. Metrics match the input and the button they sit beside, chevron is an
  inline-SVG data URI because the CSP forbids fetching one, and the stroke colour is baked into
  the URI so the dark-mode override swaps the whole image — keep the two in sync. `:root` also
  sets `color-scheme`, which is the only thing that reaches the OS-drawn popup list and the
  scrollbars; without it they render light on a dark page.
- **Pick-one-of-N (tabs and segmented choice)** — `components::ui::TabBar` + `TabBarItem`, bound
  to one `RwSignal<String>`, with a required `label` (the tablist's accessible name — every strip
  used to be an unnamed "tab list") and an opt-in `panel_id` that links the tabs (`aria-controls`,
  ids from `tab_id`) to the one `role="tabpanel"` region the caller renders (Bulk Actions is the
  worked example; strips over keep-alive sibling panes stay unlinked). `SearchInput` likewise names
  its field with a hidden `<label for>` (default: the placeholder text) — a placeholder alone is
  not an accessible name. (An `attr:` on `ui::Input` lands on its wrapper span; its `aria_label`
  prop is the one that reaches the `<input>`.)
  **The** tab implementation: both detail panes, Security / Settings /
  Bulk Actions sub-tabs, the audit dashboard's facet bar, Resource Access, the permission picker's
  Application/Delegated choice, and the Access tab's Users/Groups. Do **not** reach for thaw's
  `TabList` — it was removed app-wide because `thaw::Tab` has no roving `tabindex` and no keydown
  handler, so a 10-tab strip is ten Tab presses with no arrow keys; `.ui-tabs` also scrolls
  natively where `.thaw-tab-list` needed an app-side `overflow-x` patch. Don't hand-roll a pair of
  buttons whose selected state is a Primary `appearance` either. `TabBar` only writes its bound
  signal, so a side effect on change (clearing a search box) belongs in an `Effect` that skips its
  first run. **Every true/false ARIA state is bound to a *string*** — `aria-selected`,
  `aria-expanded`, `aria-pressed`, `aria-checked`, … (`(sel == v).to_string()`): bound to a bare
  `bool`, Leptos renders a boolean attribute — `aria-selected=""` when true, absent when false —
  and neither is a valid ARIA value. Pinned by `web-rs/tests/aria_state_bindings.rs`, a source scan
  under `just web-test`. A **combobox**'s listbox holds only `role="option"`s or `role="group"`s of
  them (one group per heading, named by `aria-labelledby`); its loading / empty / error text
  lives in a sibling `role="status"` region, never among the options (`GlobalSearch`, the
  Permission Tester's picker). A notice that qualifies the results (`GlobalSearch`'s index-cap and
  failed-lookup `Callout`s) goes in its own `role="status"` region *before* the listbox, so it
  leads the scrolling panel instead of sitting below the fold.
  Two things legitimately stay different, and "consolidate" must not eat them: `FilterChip` keeps
  its count badge and zero-count disabled state (thaw's `Tab` takes only `class`/`value`/`children`
  and could not express either), and `.ui-select` stays where the option list is long or open-ended.
- **Dropdown menu** — a plain-DOM disclosure (`ExportMenu`, the shell's account menu), **not** a
  thaw `Menu`: an export opens the native Save dialog, and doing that from inside a teleported thaw
  overlay froze the webview on WebView2 as the overlay tore down. Its `role="menu"` panel wires
  `hooks::use_menu_keynav` — focus the first enabled item on open, Arrow Up/Down (wrapping) and
  Home/End between items, and focus back to the trigger however it closes (through
  `use_focus_return`); Escape itself stays with the caller's `use_escape`. Tab is not handled —
  closing on Tab would race the focus return against the browser's own move. The trigger carries
  `aria-haspopup="menu"` and a *string* `aria-expanded` (see `aria-selected` above); on a thaw
  `Button` both go on as `attr:`. An item that opens a dialog closes the menu **first**, so the
  menu's focus return runs before the dialog's trap records and places focus. Never ship
  `role="menu"` without the hook — the role promises keys that would otherwise not exist.
- **Modal** — `components::modal_shell::ModalShell` (backdrop, `role="dialog"`, focus trap,
  Escape) is the only dialog markup: every dialog — `ConfirmDialog`, `SecretRevealDialog`, the SSO
  and Grant-access wizards, the gallery, the create/upload dialogs and the audit's remediation
  modals included — passes just its content as children. `web-rs/tests/dialogs_use_modal_shell.rs`
  fails on `role="dialog"` / `role="alertdialog"`, `aria-modal`, a `modal-backdrop` class (any
  position, or a `class:` toggle) or a thaw `Dialog` — which would render `role="dialog"` without
  the backdrop `hooks::modal_is_open` keys on — in any other `src/` file (comments excepted); if a
  dialog needs something the shell lacks, extend the shell. It mints a per-instance title id
  (`modal-shell-title-{n}`): the shell alone mounts four shells at once, and a confirmation left
  open in a workspace pane switched away from stays mounted under the next one, so a fixed id
  (`ConfirmDialog` had `confirm-dialog-title`) labelled the second with the first's title. Escape is refused while
  `busy` and whenever `close_on_escape` is false — a signal, so a dialog can refuse it on one step
  only (the SSO wizard while it shows the one-time OIDC client secret; the secret reveal always). A
  dialog mounted only while visible passes `open=Signal::derive(|| true)`; children are a
  `ChildrenFn`, so a non-`Copy` value they use goes in a `StoredValue`. Global bare keys (`?`,
  `/`) no-op while any `.modal-backdrop` is present (`hooks::modal_is_open`, which the workspace's
  Escape also gates on), so `?` can't stack the sheet over a dialog and `/` can't pull focus out of
  its trap; the one exception is `?` closing the sheet it opened.
- **Directory search-and-pick** — `components::directory_search::DirectorySearch`, the single
  debounced "type 2+ chars, pick a `DirectoryObject`" control (`OwnerPicker`, `GroupAutocomplete`
  and the Settings DL picker are thin named wrappers over it). It **never mutates** — it hands the
  whole picked object to `on_pick`, which is what lets one component back a direct callback, a
  text-field append, and a stage-then-confirm dialog flow; a caller with the object can derive a
  name, an id, or a mail address, and none of those can reconstruct the object. `scope` is a
  `Signal<DirectoryScope>` so a caller can drive it from a `TabBar`; `DirectoryScope::Applications`
  searches apps through the cached global search and returns the **appId** as the row's `id` (the
  Expose an API tab's client picker). Both Owners tabs and the audit's add-owner dialog use it too
  (the app-registration tab mounts one instance per Add/Stage mode). Pass your own `query` +
  `clear_on_pick=false` when the box should clear only after a mutation succeeds. The results
  region gates on the **raw** query, not the debounced one, so an untouched box renders nothing
  rather than "No matches." — the bug two of the four copies had.
- **Form field labels** — `<Field label=…>` (`components::ui::Field`), drawn by the one
  `.ui-field__label` rule (medium weight, `--text-muted`). A label identical to body text
  flattens every form; don't re-specify label typography per view. A label over a set of
  checkboxes is `<Field label=… group=true>`: a `role="group"` named by the label, since a
  `<label for>` can name only one control.
- **Table rows share one line** — every `.data-table` cell is `vertical-align: middle`, so text, a
  pill, an id with its copy button and a 32px action button all centre on the row; never top-align
  a cell to "fix" one column. A pill, `.scope-chips` or `CopyableId` directly in a cell takes a
  negative `margin-block` (`styles.css`, beside `.cell-mid`) so it occupies one text line and rows
  with and without it are the same height. `class="cell-mid"` still marks control columns.
- **Detail-tab spacing** — a tab's root is `.detail-sections` (24px between sections) and each
  section `.detail-stack` (8px between its parts); both zero the UA `<h4>`/`<p>` margins, so the gap
  is the only spacing, and both let a wide table overflow the pane without stretching the section.
  Never leave a tab root without a rule: its rhythm silently falls back to UA margin collapse.
- **Destructive actions** — `button--danger`, on every control that destroys or revokes. Labeled
  buttons get border + red text + faint fill; icon-only ones (`.ui-icon-btn`, chip `×`) get the
  red glyph alone with the tint deferred to `:hover`, so a per-row trash repeated down a long list
  reads as actions rather than errors. Do **not** re-add `border-color` to the icon-only rule — a
  `.ui-icon-btn` has a transparent 1px border, so colouring it paints the heavy red square that
  rule exists to avoid. Reversible actions (Disable sign-in) stay un-reddened on purpose; bulk
  actions derive it from `BulkAction::is_destructive()` rather than per-call-site match arms.
  A per-row destructive control's accessible name names its row, starting with the visible verb
  (`Remove Application ID URI api://…`): `IconButton` via `aria_label`, a `ui::Button` via
  `attr:aria-label` (it also survives the label being swapped for a spinner), as the dock's Close
  chips do. An action column's header is `""` in `DataTable`, which renders a `.visually-hidden`
  "Actions" and right-aligns that column (`.data-table--actions`); a hand-built table writes the same
  span into its empty `<th>`.
- **Tool pages** — `.tool-page` is the root (16px between parts) and the introduction is
  `SectionHeader`'s `description`. Controls for a lookup go in `.lookup-row`, whose `.page__search`
  box takes the room. A required input left empty is a `FormError` under that input, gone on typing.
- **Ids** — `CopyableId` everywhere an id is worth copying: shortened in a table cell, whole in an
  Overview (`ReadId`). Owners render through `OwnersTable` in both detail panes.
- **Managed identities have one chip** — one icon and colour whatever the subtype, because the dock
  and search only know the kind; the list and the pane header say system- or user-assigned in words.

## Accessible names by default

Three primitives carry a name so a call site cannot forget one: a `Spinner` with no `label` is named
"Working…" (a busy button swaps its text for a bare spinner, which left the button nameless), a
`ProgressBar` defaults to "Progress", and a `warn` / `danger` `Callout` with no `role` is a polite
`status` region so a warning that appears after an action is announced. A form control is named by a
`Field` (its label names the first `ui::Input` / `ui::Textarea` inside it; with `group=true` it
names a set of checkboxes as a `role="group"`, each still named by its own label), a wrapping `<label>`
with a `.visually-hidden` span, or `aria-label` (the `aria_label` prop of `Input` / `Textarea`
outside a `Field`; a raw `<select>` / `<input>` inside one, which `Field` does not link) — never by
its placeholder.
`use_tab_cycle` pulls focus back into the dialog when it is outside every `.modal-backdrop`.

## Confirmation tiers

An action's guard follows what it does, never which surface triggers it. Every tier is
`ConfirmDialog` (or the bulk bar's own gate); pinned by `web-rs/tests/confirmation_tiers.rs`.

| Tier | Guard | Actions |
|---|---|---|
| Irreversible or tenant-wide | `require_keyword`, naming the object | permanent delete (`DELETE`), delete an app registration (`DELETE`), admin consent (`GRANT`), immediate signing-cert rotation (`ROTATE`), restore a backup into the tenant (`RESTORE`) |
| Destructive but narrow or recoverable | click confirm, naming the object and what is removed | remove a credential / expired credentials, revoke a grant, disable SSO, retire the previous signing cert, grant scoped access with the org-wide strip (the recommended path and the Advanced block's), replace an app's owner set, remove Exchange scoping |
| Planned | commit disabled until a dry-run plan is on screen | AAP migration (Exchange section and the Security tab's dialog) |

Bulk escalates one tier: a click-confirmed single-app removal ("Remove expired") asks for a typed
keyword in the bulk bar, because it runs across every selected app. The reverse never holds — a
single-app action is never weaker than the tier above gives it. A red button (`button--danger`)
marks the trigger of anything in the first two tiers.

## Moving off Thaw

Thaw (a pre-1.0 Fluent UI port whose last release is a beta) is gone: it was retired a few
components at a time, and the crate is no longer a dependency. Each replacement is a
`components::ui` primitive that renders the same plain HTML element (`<button>`, `<input>`,
`<span>`), so the GUI tests, which find elements by tag and visible text, carried over.
`web-rs/tests/thaw_retired.rs` keeps it gone: it fails on a `thaw` line in `Cargo.toml` or the
lockfile and on any `thaw::` import, naming the primitive to use instead. This section stays as
the record of what each primitive had to match, which is what a change to one still has to keep.

- **Retired so far:** `Body1` (a `<span class="ui-text …">`; see below), `Card` (the two detail
  panes render a plain `.app-detail` div; the relative positioning, clipping and 12px gap Thaw
  supplied are in that rule), `DatePicker`
  (`ui::DateInput`, the native date input the list filters already used), `ProgressBar`
  (`ui::ProgressBar`: a fraction, with NaN read as empty), `Select` (`ui::Select`: Thaw's is a
  wrapper span, and `styles.css` swept `.thaw-select` into the `.ui-select` rule, so it drew a box
  inside a box with two chevrons), `Spinner` (`ui::Spinner`: Fluent's
  20px "tiny" arc, the only size the app used, named by its `label`) and `Button` (`ui::Button`
  with `ButtonAppearance`: a `<button type="button" class="ui-button ui-button--…">` with Thaw's
  medium metrics; `ButtonRef`/`ComponentRef` became its `node_ref`. A disabled button is grey on
  every rung, a `button--danger` one included, and it has a focus ring, which Thaw's had not).
  The form controls went together: `Input` (`ui::Input`: the same wrapper span around a bare
  `<input>`, with `InputSuffix` now its `suffix` prop), `Textarea` (`ui::Textarea`) and `Field`
  (`ui::Field`, whose label names the first control inside it, where Thaw's gave every control
  under it the same id). Their box takes the edge `.ui-select` already drew.
  Earlier, `Dialog` became `ModalShell` and `TabList`/`Tab` became `TabBar`.
- **Last: `ConfigProvider`/`Theme`.** The wrapper div is now `<div class="app-root">` in `lib.rs`,
  and its rule carries what the wrapper supplied: `height: 100%`, 14px/20px regular text, and the
  font every element inherits, on Thaw's stack (`'Segoe UI'` first), not `--font-sans`
  (`"Segoe UI Variable"` first). Pointing it at `--font-sans` would re-set all Windows text; that
  is a design decision, left alone. `Theme` needed no replacement: nothing read Thaw's colour
  variables any more, and the scheme is the `data-theme` attribute alone.
- **Our CSS outranked Thaw's.** Thaw's `mount_style` *prepended* each component's stylesheet to
  `<head>`, ahead of the static `styles.css`, so at equal specificity our rule wins (a
  `.hint` on a Thaw `Body1` always got its 12px). A replacement keeps that order by putting its
  base rule ahead of the component rules: `.ui-text` sits right after the root rules and pins
  Thaw's body-1 metrics (14px/20px, regular, `white-space: normal`), so a `.hint` or `.mono` on
  the same span still wins. Verify a swap by diffing computed styles in the demo build before and
  after, not by reading rule text: the retirement of `Body1` changed none of 85 sampled spans.
- **Colours come from our tokens.** The replacements use `--accent` and `--border`, not Thaw's
  brand ramp. At rest, light mode matches Thaw to within a shade (the `Button` swap moved no size
  or spacing on 1,766 sampled buttons); hover, pressed, focus and disabled states are the app's
  own, and dark mode takes the app's own, lighter accent.

## Theme

The colour scheme is the operator's choice in Settings → Appearance: System (the default), Light
or Dark. `Session::theme_pref` holds it (a device preference in `localStorage`, key
`azapptoolkit:theme` — not tenant state, so it survives sign-out and a tenant switch), and one
effect in `lib.rs` applies it as a `data-theme` attribute on `<html>` (absent for System, where
the stylesheet follows the OS through `prefers-color-scheme` on its own).

`styles.css` has **one** dark palette, written twice with identical declarations — under
`@media (prefers-color-scheme: dark)` on `:root:not([data-theme="light"])`, and on
`:root[data-theme="dark"]` — because a selector cannot say "the media query matches *or* this
attribute is set". Every themed value is a token in that block, including the two that are not
plain colours (`--select-chevron`, an inline SVG whose stroke is baked into the data URI, and
`--skel-sheen`), so no other rule tests the scheme: a second `prefers-color-scheme` block would
follow the OS and ignore the choice. Both are pinned by `tests/stylesheet_coverage.rs`
(`both_dark_palettes_are_the_same`, `the_colour_scheme_is_tested_in_one_place`). The boot screen in
`index.html` is the one exception — it paints before the stylesheet and the stored choice exist,
so it follows the OS.

## Responsive layout

The desktop window runs from 900×600 (`minWidth`/`minHeight` in `tauri.conf.json`) to maximized,
and the layout should neither clip at the narrow end nor leave empty gutters at the wide one. It
gets there with intrinsic CSS rather than a ladder of breakpoints:

- **Flow, don't overflow.** Toolbars, action rows (`.actions-row`, `.app-list__toolbar`, the
  list's count/sort row, …) and tab strips (`.ui-tabs`) `flex-wrap` — beside a title
  (`.row-between > .actions-row`, `> .ui-button`) the buttons keep their width so the title
  wraps first. A panel nested inside a flex-column tab needs the column itself (`.cert-rollover`
  in `.sso-tab`): as a plain block, its buttons sit inline and a `.ui-text` hint — an inline
  `<span>` — wraps around them. Grid
  tracks that hold content are `minmax(0, 1fr)` (the comments at `.shell__main` and
  `.workspace__panes` say why); card and section groups are
  `repeat(auto-fill|auto-fit, minmax(min(100%, N), 1fr))`, so they add a column when the room is
  there. The one thing that must NOT wrap is a virtualized list row (`.app-list__row`): it is
  positioned at a fixed `constants::ROW_HEIGHT`.
- **Caps scale.** Widths that used to be fixed take `clamp()`/`min()` or a layout token in `:root`:
  `--gutter` (content and topbar side padding), `--page-max` (tool pages, Access Readiness),
  `--form-max` (Settings, Permission Tester), `--list-max-h` / `--list-max-h-sm` (scrolling
  picker lists, which follow the window height). Modals, the global search, the tenant pill and
  dock chips clamp between their old size and a wider one. Intro prose inside a capped page
  keeps a `100ch` measure.
- **One width breakpoint reaches the desktop** (an open guide adds its own, see "Guides")**:** `max-width: 1199px` collapses the nav to the icon
  rail, so the content area never drops below ~960 px with labels showing. The 740/560/480 px
  blocks are below the window minimum — they serve the GitHub Pages demo on phones only.
- **Width-gated extras use the window, not the container.** A list row gains columns when there
  is room (`.app-list__row-col`: credential counts and created date from 1100px, sign-in audience
  from 1500px; type and created on the enterprise list) — fixed-width cells after the flexible
  name, hidden by default, switched on by `min-width` media queries because container queries are
  off the table (next bullet). Each value says what it is ("2 secrets", "Created 2024-03-14"), so
  there is no header row. Home's `.dash-grid` has explicit column counts by window width (1 / 2
  from 700px / 3 from 1200px) rather than `auto-fill`: its Security posture card spans two
  columns, and a free column count left a ragged last row at most widths.
- **No container queries.** `ModalShell` renders its dialog inline, inside the view that opened it,
  and a query container gets layout containment, which makes it the containing block of every
  `position: fixed` descendant: a pane that was a container would pin its dialog's scrim to the
  pane. Pinned by `stylesheet_coverage.rs::no_container_queries`.

No GUI test loads `styles.css`, so none of this is behaviourally tested: check a layout change by
building the demo (`just web-build-pages /`) and resizing it, or with `just dev`.

## The open-items workspace (one shared working set)

The three list views (App Registrations / Enterprise Apps / Managed Identities) render full-width;
there is no side detail pane. Opening a row calls `session.open_item(kind, entity_id, title)`,
which adds it to ONE shared, cross-entity working set:

- **State shape** — `Session.open_items: RwSignal<Vec<OpenItem>>` plus `open_seq` (one monotonic
  clock: it mints ids *and* stamps `focused_at`) and `shown_items: Vec<u64>` (the 1–2 items
  currently displayed). Cap `MAX_OPEN_ITEMS = 8` (`state/open_items.rs`); overflow evicts the
  **least-recently-focused** item (min `focused_at`, stamped by `focus_item`), not the oldest
  opened — drain-oldest threw away a parked reference app. The eviction raises an `Info` toast
  ("Open dock is full (8) — closed "…"") with a **Reopen** action. Pinned by
  `open_item_cap_evicts_the_least_recently_focused` (`state/mod.rs` tests).
- **Helpers** — `open_item` (dedupes by `(kind, entity_id)`, re-focuses an existing entry),
  `focus_item(id, split)` (split mode caps `shown` at 2, drop-oldest), `close_item` /
  `close_item_by_entity` / `close_all_items`, `set_open_item_title`, `is_open`.
- **Cross-tenant footgun** — the same one as the lifted searches/facets below: `open_items` +
  `shown_items` MUST reset in `set_active_tenant`, or a stale open item leaks the prior tenant's
  data.
- **Persistence (tenant-keyed)** — the working set is parked in `localStorage` under
  `azapptoolkit:workspace:{tenant_id}` (`workspace_key`). Every in-session mutation goes through
  `Session::update_open_items`, the one write path, which also saves the snapshot. The only other
  writes are deliberate raw `set`s: the clear in `set_active_tenant` (not persisted — by then
  `active_tenant` is already the new tenant) and `restore_open_items`, the only reader, which
  `set_active_tenant` calls *after* the clear. Restore fast-forwards `open_seq` past the
  snapshot's ids and stamps (so a new item can't reuse a restored id) and never repopulates
  `shown_items` — the dock comes back, the overlay doesn't. `OpenItemKind` variant names are a
  stored format: renaming one silently drops parked docks (an undecodable snapshot is discarded
  whole). Restore dedupes the snapshot by `(kind, entity_id)` and by id and clamps it to
  `MAX_OPEN_ITEMS` by dropping the least recently focused (removing, never sorting, so dock order
  holds), so a snapshot cannot violate the in-memory model (`sanitize_restored`, pinned by the
  `state/open_items.rs` tests). Never add an unkeyed snapshot or a second write path; pinned by
  `restore_open_items_never_crosses_tenants`.
- **Mounting** — `OpenItemsDock` (the chip strip) + `OpenItemsWorkspace` (the overlay, 1-up or
  `--two` side-by-side) are mounted **once in `shell.rs`** so the set is shared, cross-entity, and
  survives nav. Never mount them per-view — keep-alive would duplicate them.
- **Keep-alive rendering** — the workspace mounts a window shell per open item (keyed `<For>`
  over `open_items`) and toggles visibility by `shown`; collapse is `style:display:none`, not
  unmount, so pane state survives chip switches. The pane *body* mounts on the window's first show,
  via a per-window latch seeded from `shown_items` (an interactive open is already shown, so it
  mounts eagerly), and is then kept alive. A restored dock therefore fetches nothing for a chip
  that has not been opened. Pinned by `restored_chips_fetch_nothing_until_opened` (`gui_1`).
- **Pane chrome** — with ONE pane shown, `workspace__pane-bar` is a "Back to {page}" link
  (`ActiveView::title` of the view underneath; it hides the pane, as Escape does). The pane's own
  header right below names the item, so the bar repeating the kind chip and name was the item's
  name three times on screen, with an unlabelled chevron as the only visible way out. Comparing
  two panes, the bar shows the dock chip's `TypeChip` kind glyph plus the item's **live** title
  (read from the `open_items` signal, self-correcting like the chip) so each pane says which one
  it is, with Full (`Icon::Maximize`) and hide (`Icon::ChevronDown`) on the right.
- **Pane contents** — the app-reg and enterprise detail panes are self-contained and reused
  directly. The MI detail is split: `ManagedIdentityDetailWindow` (keyed off one
  `mi_id`) resolves the identity and owns the header Refresh, and each tab of
  `ManagedIdentityDetailPane` owns its reads, created in the tab body, so opening an identity on
  Overview reads nothing from Azure or Exchange. A Refresh bumps only the window's `reload`: the
  rebuilt pane re-reads the open tab by mounting it, so a tab resource that also tracked that signal
  would read twice. Each tab reloads on a signal of its own after its own mutation. Pinned by
  `opening_an_identity_reads_only_its_overview` and `a_refresh_reads_the_open_tab_once` (`gui_3`).
- **Bare-SP Permissions tab** — `views::sp_permissions::SpPermissions` is the held-grants view of
  both an enterprise app and a managed identity (reads, Revoke, wizard, Exchange scoping). The caller
  renders the SharePoint sections, because the gates differ: the enterprise one also matches org-wide
  `Sites.*` and can manage sites, the MI one shows `Sites.Selected` reach read-only.
- **Title self-correction** — each pane takes an optional `on_title` callback. Opens that lack a
  real name (pairing jumps, `open_*_on_tab` deep-links — they pass the id as a placeholder)
  correct the chip label once the detail loads.
- **Row highlight** — the "open" highlight reuses `app-list__row--selected` (so the `pairing.rs`
  scroll-settle selector still matches) but keys off `is_open`, not a single selection.
- **No per-list selected-id signals.** Global search, pairing jumps, and deep-links all route
  through `open_item` / `close_item_by_entity` — do not reintroduce
  `selected_*_id`-style signals on `Session`.

### Unsaved edits in a pane

A tab that can hold unsaved edits calls `hooks::use_unsaved_marker(dirty)`. Inside a detail pane
the report goes to the pane's `hooks::pane_tabs::PaneTabs`, keyed by tab and by call (two markers
used to share the item's one flag, so a clean tab mounting cleared a dirty sibling's report); the
pane reports the item as a whole to `Session.dirty_items` (never persisted, reset in
`set_active_tenant`) through the `OpenItemId` the workspace provides. Markers today: the app
registration Overview and Authentication tabs, the owners "replace all" set, the federated
add/edit forms, the scope-group mailbox box, the SSO editor's fields and the enterprise notes.

**A pane reload keeps unsaved edits.** Both detail panes hold the last loaded detail in a signal
and stay mounted across a reload (the resource's results are landed by an effect, numbered so a
refetch that is still in flight is not mistaken for a result). They used to render inside the
resource's `Suspense`, so a tab's `on_changed` after its own mutation — or the header's Refresh —
swapped the pane for a skeleton and rebuilt every tab: editing Overview and then adding an owner
threw the Overview form away without asking. `PaneTabs::land` now decides per tab what fresh data
does: a tab with unsaved edits that did not ask for the reload is kept (its reactive reads follow
the new detail); the tab on screen is otherwise rebuilt in place; every other mounted tab is
dropped and mounts fresh when next opened, as before. Each tab's `on_changed` is
`reload_from(tab)` (`Reload::From`); the header's Refresh is `Reload::DiscardAll`, so with a
tab holding unsaved edits it asks "Discard unsaved changes and refresh?" first, and its icon spins
while the reload runs (the pane no longer blanks to show it). Every operator close — a dock chip's ×, "Close all", Cmd/Ctrl-W — goes through
`Session::request_close_item` / `request_close_all_items`, which park a dirty close on
`Session.pending_close` for one of two dialogs in `shell.rs`: "Discard unsaved changes?", or "Close
and lose this secret?" when the close would lose a one-time value (below). `close_item` stays
unconditional for callers whose edits are moot (the entity was deleted). The dock cap evicts the
least recently focused item *without* unsaved edits. The update dialog warns before "Update &
restart" when anything is unsaved.

Escape hides the workspace through `use_escape_outside_entry`: it stands down when the key was
typed into a text field, when a `role="menu"` is open, or when a nearer handler prevented the
event — so leaving the global search or a picker with Escape no longer hides the pane.

### One-time values

A client secret's text and a generated certificate's private key exist only in the reply to the
call that created them. Whatever disposes the view waiting for that reply, or showing it, leaves a
live credential nobody can use. The Credentials tab used to hold both in plain local signals with
no marker, so a detail reload already in flight when the operator pressed Create rebuilt the tab
and took the value with it, and a reply that landed after its view closed was dropped without a
word (`CommandState::land` is silent on a success by design).

Every such call now goes through `hooks::one_time::use_one_time_value` and its `mint`, which holds
the view from the start of the call until the operator dismisses the value:

- **In a detail pane** the tab reports `Unsaved::OneTimeValue`, the costlier of the two things a tab
  can lose. `PaneTabs::land` keeps such a tab whoever asked for the reload, `Reload::DiscardAll`
  and the tab's own `Reload::From` included: a request can predate the hold. So Refresh does not
  ask about it (`PaneTabs::any_edits`). Closing the item asks "Close and lose this secret?" in
  place of "Discard unsaved changes?", and the dock cap evicts a pane with mere edits before one
  that holds a value.
- **In a shell dialog** (the SSO wizard's client secret) the hold also joins that dialog's own
  `HostHolds`, a context `shell::tool_dialog` provides. The shell mounts a dialog only under its
  own page, and a toast's "View" sits above the dialog and changes page, so a dialog left while it
  holds a value itself stays up until it is closed. It must go by its own set: judged by every hold
  in the app, a secret created in a pane would put an unrelated dialog, left open on another page,
  on top of it. The wizard's "Open application" closes it, so with the secret on screen it asks the
  same question as closing an item (`LoseSecretDialog`); Done is the operator saying the value is
  saved.
- **For the whole app** every hold joins `TenantScopedUi::one_time_holds`, which the update dialog
  warns on and Sign Out asks about: a pane parked in the dock behind another page still holds its
  value. Sign Out asks about unsaved edits in an open item too (`Session::has_unsaved_edits`), as
  closing that item would; `shell::sign_out_question` words the one dialog for what would be lost.
- **A reply that lands after its view is gone anyway**, on the same tenant, raises a sticky toast
  naming the app and the credential to remove. Its words (`Minted`) are fixed before the call from
  what the operator typed, so the value cannot reach it. After a tenant switch or a sign-out
  nothing lands, as for every command.

The value stays in the view's own signal: never in a toast, a log, the `Session` or the parked
workspace. `web-rs/tests/one_time_values.rs` derives which bindings return one from the
`<redacted>` `Debug` impls in the shared crates and fails on a call outside `mint`, or on a new one
that does not say why nothing is lost. The exemptions it names: `kv_get_secret` (the vault keeps the
value), `create_application` (no view asks it for a secret), `get_sso_config` (reads an existing
app) and `restore_tenant`, whose card is kept alive across pages and guards itself through
`dr_unsaved_secrets` (backup-and-restore.md). A Key Vault rotation shows no value, and the vault
holds the new one. Behaviour: `tests/gui/one_time_values.rs`.

## Tenant-scoped UI state: `TenantScopedUi`

Per-list filter state that an outside surface can seed — or that would silently narrow the next
tenant's list if it survived a switch (the lists stay mounted via `util::keep_alive`) — lives on
`Session.tenant_ui` (the `TenantScopedUi` substruct) — the front-end mirror of the backend's cross-tenant cache-leakage
footgun, with the reset enforced **by structure, not vigilance**:

- **What lives there** — `background_work` (the long-running jobs in flight — audit, backup,
  restore, the two Resource Access sweeps — mirrored from each job's own running flag through
  `Session::set_background_work`; the shell marks the nav row of the page that owns one with
  `Session::view_is_busy`, which also counts a bulk run for Bulk Actions, and
  `Session::notify_background_done` toasts a "View" link when one finishes while another page is
  on screen); the searches (`apps_search` / `enterprise_search` / `mi_search`); the
  facet of every drill target (`enterprise_facet`, `mi_facet`, `credentials_facet`, the audit's
  `audit_severity`, the Findings pane's `audit_expanded_group`); the two lists' creation-date
  ranges (`apps_created_*` / `enterprise_created_*`); both bulk selections
  (`selected_app_ids`, `selected_audit_ids`); the pending deep-link tabs; the shell dialog
  flags (`cache_open` / `create_open` / `sso_wizard_open`); and the two the shell's Sign Out
  confirms on, because it would discard one-time values: `dr_unsaved_secrets`, which the DR view's
  `RestoreCard` keeps set while a restore runs or its report holds unsaved secret values (see
  backup-and-restore.md), and `one_time_holds` (see "One-time values").
- **Who seeds it** — Global Search seeds the list search; the Home dashboard's clickable metrics
  seed the facet via `open_enterprise_with_facet` / `open_managed_identities_with_facet` /
  `open_posture_with_facet` / `open_credentials_with_facet` before navigating.
  `open_posture_with_facet` routes severity keys (`critical|high|medium|low`) to the All-apps
  pane's `audit_severity` and every finding key to `audit_expanded_group` + the Findings pane.
  A view binds its chip signal *to* the session field
  (`let ent_filter = session.tenant_ui.enterprise_facet;`).
- **The structural reset** — `set_active_tenant` calls `TenantScopedUi::reset()`, whose body sits
  directly under the field declarations, and the
  `tenant_switch_resets_every_tenant_scoped_field` pinning test asserts every field resets. A new
  tenant-scoped signal goes INTO `TenantScopedUi` with a `reset()` line + a test assertion —
  never as a bare `Session` field with a hand-added reset.
- **Exceptions/nuances** — the App Registrations credential facet (`apps_facet`) keeps its
  historical `"any"` show-all sentinel so saved views stay valid; Home's "With secrets" / "With
  certs" drill into it via `open_apps_with_facet`. Drilling into the App Registrations or
  Enterprise list also trips the one-shot `pending_open_filters`, which names its destination
  (`Some(ActiveView::Apps | EnterpriseApps)`) because both lists stay mounted and a bare flag
  would be consumed by whichever list's effect ran first; the named list expands its collapsed
  filter drawer once to reveal the active chip.

## Security workbench layout

Filtering **the audit scan** has exactly **two** homes: the Findings accordion and the All-apps
`audit_severity` control. Anything else that filters is a third home and will
drift out of step with them.

`BulkActionBar` is the single home of bulk command-calling. There is **no Grant
consent on audit surfaces** — consent is a Permissions-tab action, and offering
it beside a finding invites granting the very permission the finding is about.

A row shows only its own section's Fix and tab (`GroupSpec`); `on_remediated`
clears just that remediation kind, so fixing one finding does not blank the row's
unrelated findings.

**Load-bearing asymmetry:** `scoped_mailbox` matches
`.contains(SCOPED_VIA_RBAC)` while its siblings use `.starts_with`. That is
deliberate, not an oversight — pinned by the `filter.rs` tests.


The Security tab is a findings-first workbench: one controller, one strip, six keep-alive
sub-tabs (the two audit panes plus four inventory lenses). (Finding
*semantics* — the group catalog, key matching, and bulk-action pairing — live in
[audit-findings-and-remediation.md](./audit-findings-and-remediation.md#finding-groups-filters--bulk-action-pairing); this section is the view structure.)

- **One controller** — `SecurityView` constructs a single `audit_view::AuditController`
  (run/cancel/export/progress/consent + the cached-run hydration with its tenant-race guard) and
  provides it via context to every pane.
- **Read-only posture strip** — one row: the severity counts, "Scanned … ago", and the audit's
  actions (Run audit / Cancel / Export). It is the *audit's* header, so it is shown only on the
  two audit tabs (hidden, not unmounted, on the four lenses, which read their own data and have
  their own Export). It renders severity counts, never filter controls. Do not
  reintroduce a severity TabBar, finding-chip drawer, or clickable scorecard as filters, and no
  `SavedViews` on the two audit panes (Findings / All apps) — filtering the scan has exactly two
  homes (below). The four inventory lenses (Credential expiry, SSO certificates, Delegated grants,
  Application permissions) keep their own facets + `SavedViews` via
  `components::audit_dashboard::AuditDashboard`, because they filter their own datasets, not the
  scan. The strip also carries the run's coverage caveats (cancelled / truncated / degraded) as
  non-interactive callouts, above both audit panes and in the export's `coverage_sentences` wording;
  the Findings pane keeps only the empty-state qualification of a partial run.
- **Sub-tabs** — `security_tab` holds a `state::SecurityTab::value()` (`"findings" | "apps" |
  "credentials" | "sso-certificates" | "grants" | "app-permissions"`); writers deep-link through
  `open_security(SecurityTab)`, the strip and the panes iterate `SecurityTab::ALL`, keep-alive.
  **Findings** (default) renders the grouped accordion; expansion state is
  `Session.tenant_ui.audit_expanded_group`. **All apps** is the ranked table with ONE severity
  control (`audit_severity`) + search (`filter_indices(items, severity, "all", query)`).
- **One shared selection** — `tenant_ui.selected_audit_ids` (distinct from `selected_app_ids`;
  both live in `TenantScopedUi`, so the tenant-switch reset is structural), cleared on
  group-expansion change and on the findings↔apps tab switch.
- **One bulk-action home** — `components/bulk_action_bar.rs::BulkActionBar` owns all
  selection-driven bulk command-calling logic. It mounts per expanded Findings group (actions
  from the finding catalog), on the All-apps pane (`[RemoveExpired, Delete]`), on the App
  Registrations list, and on the Bulk Actions page. **No bulk admin consent (`BulkAction::Grant`)
  on audit surfaces** — consent is a Permissions-tab action, and offering it beside a finding
  invites granting the very permission the finding is about; the operator's own AuditLog.Read.All
  consent on the posture strip (`grant_reports_consent`) is not that. Pinned by
  `groups.rs::no_audit_surface_offers_bulk_admin_consent`.
  "Fix all N" ("Fix N of M" when some rows can't join a bulk fix) only seeds `selected_audit_ids` with the group's *eligible* (Application-kind) ids —
  the bar's typed-confirm / target forms still gate execution.
  **One run at a time:** `TenantScopedUi.bulk_running` is set by every bar's run and Undo and by
  the Bulk Actions Create, and cleared by the landing on every exit; every bar's chips, confirm and
  Undo wait on it (`blocked = busy || bulk_running`) and the Create buttons disable. The bars share
  their selection and the backend's single `bulk_cancel` flag, and the App Registrations list and
  the Bulk Actions page both stay mounted, so a second run on the very same ids was one click away.
  **Footgun (App Registrations list):** the bar mounts in `ApplicationList` *above* the
  `<Suspense>` body, not inside `LoadedApps`. The bar's own `on_done` bumps `apps_reload`, whose
  refetch remounts the whole Suspense body — a bar mounted inside it wipes its run summary (and
  the post-delete Undo state) on the very refetch the run triggers. Its app-name map therefore
  reads `tenant_ui.app_names` (published per fetch by `LoadedApps`) instead of a local signal.

## Guides

The Guides page (`views/guides_view/`) is written help, not a tour: it highlights nothing and tracks no
progress. To add a guide, append a `Guide` to `GUIDES` in `content.rs`.

- **`**label**` marks on-screen text, never emphasis.** `tests/guide_labels.rs` requires each one to be a
  whole string literal elsewhere in `src/`, so renaming a control fails until its guide follows. It
  can't tell whether the control is on the screen the step describes: walk the guide in the demo.
- **Links call the `Session` navigation helpers**, and roles come from the capability catalog (`needs`).
- **`changes` says what following the guide does to the tenant**, including any change made before the
  wizard's last button (adding mailboxes writes to Exchange on step 2). `None` shows "Read-only".
- **A guide being followed lives on `Session::guide`** and shows in `panel.rs`, mounted once by the shell
  beside the page: any step button, or **Keep open beside the app**, moves it there. It names nothing in a
  tenant, so a tenant switch keeps it.
- **One markup, two layouts, chosen by window width in `styles.css`.** From 1200px it is a 320px column
  (the nav drops to its icon rail below 1440px, and list and dashboard columns wait for a wider window);
  below that, a strip along the bottom with one step and Back / Next.
- **Dialogs and toasts stop at its edge** through `--guide-w` / `--guide-h`, so anything new that is
  `position: fixed` must subtract them. Behind a dialog the panel is for reading: its step buttons do
  nothing. A dialog keeps Tab to itself, so the strip's Back / Next need the mouse until it closes.

## Browser GUI tests: sharding and its constraints

`just web-itest` mounts real Leptos views in a headless browser with the Tauri
IPC mocked. It is the frontend's only behavioural gate, and CI runs it
unconditionally.

Tests are `tests/gui/<view>.rs` **modules**, grouped into shard binaries
(`tests/gui_N.rs`) via `#[path] mod`; the harness lives in
`web-rs/src/test_support/`. A command mocked with `mock_pending` stays in flight
until `resolve_pending` settles it, for a test that acts mid-run (a Cancel, an
unmount).

**Why shards.** Each served test wasm must stay under the ceiling headless Chrome
will instantiate (at opt-level 0 one merged binary exceeded it), and each binary
gets its own 60 s runner budget (`WASM_BINDGEN_TEST_TIMEOUT`, justfile).
`just web-itest-size` enforces the per-shard wasm ceiling and prints how to
split when a shard grows past it. It runs in CI and in `just verify-full`
(Unix; the Windows variant loud-skips).

**Grouping rule.** Group modules by the **view subtree they mount**, not by
count — the linker keeps only referenced views, so a shard's size tracks the
subtree it pulls in rather than the number of tests in it.

**What makes the ceiling reachable.** `[profile.test] strip = "debuginfo"` plus
`opt-level = 1`. Never `strip = true`: it removes the `name` section, and every
panic trace becomes anonymous.

**Do NOT make `test_support::reset()` clear `document.body`.** The runner
scrapes results from the page DOM, so wiping it makes the shard report nothing —
a green run that tested nothing.

**Renaming breaks tests silently at edit time.** A CSS class, `aria-label`, or
on-screen string a GUI test references is part of that test's contract.
`web-test-strings-check.sh` warns when an edit removes one; `just verify`
catches it locally given a browser, `just verify-ui` always.
