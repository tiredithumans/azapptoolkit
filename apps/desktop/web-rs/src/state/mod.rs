//! Application-wide reactive state. Replaces the React-side Zustand store
//! with Leptos `RwSignal`s provided through context. Components consume
//! state via `use_session()` and call setter helpers that preserve the
//! original cross-field semantics (e.g. switching tenant clears the selected
//! app and resets the view).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use jiff::civil::Date;
use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::bindings::TenantContext;
use crate::components::toast::{Toast, ToastAction, ToastKind};

// The `Session` impl is split by concern rather than living as one ~440-line
// block with 53 methods. It mixed tenant lifecycle, bulk selection, the
// open-items working set, navigation, toasts and error reporting — and the
// tenant-reset footgun (clear `open_items`/`shown_items` or leak the previous
// tenant's data) sat in the middle of it, where it is hardest to see.
//
// Rust allows several `impl Session` blocks in one crate, so this costs nothing
// at the type level: `Session` is still one struct with one API.
pub(crate) mod auth_hints;
mod errors;
mod navigation;
mod open_items;
mod tenant;
mod toasts;

pub use navigation::SecurityTab;
pub use open_items::{PendingClose, Unsaved};

/// A long-running job that keeps going when the operator leaves its page.
///
/// Each one has a progress row and a Cancel on its own view and nothing
/// anywhere else, so a scan started and then navigated away from was invisible
/// until someone went back to look. The shell marks the nav row of
/// [`Self::view`] while any is in flight (`TenantScopedUi::background_work`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackgroundWork {
    /// The security audit scan.
    Audit,
    /// A tenant backup.
    Backup,
    /// A restore into this tenant.
    Restore,
    /// The Resource Access site sweep.
    SiteSweep,
    /// The Resource Access Key Vault sweep.
    VaultSweep,
}

impl BackgroundWork {
    /// The nav destination that owns the job's progress and Cancel.
    pub fn view(self) -> ActiveView {
        match self {
            Self::Audit => ActiveView::Security,
            Self::Backup | Self::Restore => ActiveView::DisasterRecovery,
            Self::SiteSweep | Self::VaultSweep => ActiveView::ResourceAccess,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActiveView {
    Home,
    Apps,
    EnterpriseApps,
    ManagedIdentities,
    /// Unified tenant-wide security surface: the Findings/All-apps audit panes
    /// plus the four inventory lenses (Credential expiry, SSO certificates,
    /// Delegated grants, Application permissions), switched by an internal
    /// sub-tab (`security_tab`). Replaces sibling nav destinations.
    Security,
    PermissionTester,
    /// Tenant-wide resource → identities reverse lookups, one tab per plane:
    /// Sites (sweep every site's app permissions — "which sites can this app
    /// reach?" / "which apps can touch this site?"), Mailboxes (probe every
    /// mail-permission holder against one mailbox — "who can read it?") and
    /// Vault access (sweep every reachable Key Vault's Azure RBAC assignments —
    /// "who can touch this vault?").
    ResourceAccess,
    /// Bulk actions over the app-registration multi-selection (a page, not a
    /// modal — the modal used to cover the very list selection it operates on).
    BulkActions,
    /// Key Vault secret browser (a page). A revealed secret lives only while
    /// this is the active view; a view-watch wipes it on navigate-away.
    KeyVault,
    /// Live role/scope readiness checklist for the signed-in user — what they
    /// currently hold vs. what each feature needs, across the three auth planes.
    Readiness,
    /// Disaster-recovery backup & restore: back up the tenant's app estate to a
    /// portable manifest, plan a restore against the current tenant, and restore
    /// it (app registrations, enterprise apps, managed-identity permissions) —
    /// typically into a new tenant (`backup_tenant` / `plan_restore` /
    /// `restore_tenant`).
    DisasterRecovery,
    /// Per-tenant operator defaults (default owners, SSO notification emails,
    /// scope-name pattern). An account-scoped page, not org data.
    Settings,
    /// Written walkthroughs of common tasks (`views::guides_view`).
    Guides,
}

impl ActiveView {
    /// The nav group this view is filed under — the top bar's crumb.
    pub fn section(self) -> &'static str {
        match self {
            Self::Home | Self::Apps | Self::EnterpriseApps | Self::ManagedIdentities => "Inventory",
            Self::Security | Self::PermissionTester | Self::ResourceAccess => "Security",
            Self::Readiness | Self::Settings => "Account",
            Self::BulkActions | Self::DisasterRecovery | Self::KeyVault => "Operations",
            Self::Guides => "Help",
        }
    }

    /// The view's one name: its nav label, the top bar's title, the page's
    /// (visually hidden) heading and the "Back to …" link of an open item. The
    /// Home page used to be "Home" in the nav, "Overview" as its title and
    /// "Inventory" in the crumb.
    pub fn title(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Apps => "App Registrations",
            Self::EnterpriseApps => "Enterprise Applications",
            Self::ManagedIdentities => "Managed Identities",
            Self::Security => "Security",
            Self::PermissionTester => "Permission Tester",
            Self::ResourceAccess => "Resource Access",
            Self::Readiness => "Access Readiness",
            Self::Settings => "Settings",
            Self::BulkActions => "Bulk Actions",
            Self::DisasterRecovery => "Disaster Recovery",
            Self::KeyVault => "Key Vault",
            Self::Guides => "Guides",
        }
    }
}

/// Which entity surface an [`OpenItem`] points at — the three list views whose
/// rows can be opened into the shared workspace.
///
/// `Serialize`/`Deserialize` because the working set is parked in
/// `localStorage` between launches; the variant names are therefore a stored
/// format — renaming one drops (not corrupts) an operator's parked dock, since
/// a snapshot that fails to decode is discarded whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenItemKind {
    AppReg,
    Enterprise,
    ManagedIdentity,
}

/// One entry in the cross-entity "working set" — an item the admin has opened
/// into the workspace dock. Modeled on the toast stack: a `Vec` of these on
/// `Session` with a monotonic `open_seq` id source, capped + evict-least-
/// recently-focused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenItem {
    /// Monotonic id from `open_seq` — the stable `<For>` key for this item's
    /// window, so closing/reordering siblings never remounts (and discards the
    /// live state of) another window.
    pub id: u64,
    pub kind: OpenItemKind,
    /// App object id / SP id / MI service-principal id, per `kind`.
    pub entity_id: String,
    /// Dock chip label. Best-effort at open time (the clicked row's name); the
    /// window calls [`Session::set_open_item_title`] once its detail resolves so
    /// deep-link / global-search opens that lacked a name self-correct.
    pub title: String,
    /// Logical clock tick (from the same monotonic `open_seq` that mints `id`,
    /// **not** a wall clock) of the last time this item was focused. The cap
    /// evicts the smallest, i.e. the least recently *read* item — drain-oldest
    /// threw away the first thing you opened, which is usually the reference
    /// app you keep coming back to while triaging.
    pub focused_at: u64,
}

/// Every lifted search / facet / selection / dialog signal that would leak one
/// tenant's context into the next if it survived a tenant switch — the
/// front-end mirror of the backend's tenant-scoped-cache footgun. Grouped so
/// the reset is structural: [`Self::reset`] lives DIRECTLY below the field
/// declarations, and **every field added here must be reset in `reset()` —
/// that adjacency is the point** (the old flat-on-`Session` shape relied on
/// remembering to extend `set_active_tenant`, and drifted twice).
///
/// All fields are `Copy` `RwSignal`s, so this struct (and `Session`) stay
/// `Copy`. Deliberately NOT here: state that must survive a tenant switch
/// (`last_*_tab`, `security_tab`, reload bumps, toasts, `open_seq`) and the
/// open-items working set (`open_items`/`shown_items` — reset in
/// `set_active_tenant` next to their own footgun comment, but owned by
/// `Session` because their helper API (`open_item`, `focus_item`, …) and the
/// monotonic `open_seq` form one model).
#[derive(Clone, Copy)]
pub struct TenantScopedUi {
    // Per-list "Filter this list" query. Lifted to the session (rather than a
    // local view signal) so the top-bar Global Search can seed it when a record
    // is picked — jumping to a record lands the user on a visibly-filtered list
    // with that record's detail open.
    pub apps_search: RwSignal<String>,
    pub enterprise_search: RwSignal<String>,
    pub mi_search: RwSignal<String>,
    // Facet selection for each surface the Home dashboard drills INTO: a metric
    // click seeds it via `open_*_with_facet` so the destination lands
    // pre-filtered to that subset. Defaults are each surface's "show all"
    // sentinel — "all", except the App Registrations credential facet, whose
    // sentinel has always been "any" (kept so saved views stay valid). Home's
    // "With secrets" / "With certs" metrics drill into `apps_facet`.
    pub apps_facet: RwSignal<String>,
    pub enterprise_facet: RwSignal<String>,
    pub mi_facet: RwSignal<String>,
    // The All-apps audit pane's ONE filter dimension (risk severity); Home's
    // Critical/High/Medium drills seed it via `open_posture_with_facet`. (The
    // old second dimension, `audit_finding`, is gone — finding-shaped browsing
    // lives in the Findings pane's groups, driven by `audit_expanded_group`
    // below.)
    pub audit_severity: RwSignal<String>,
    // Which finding group the Findings pane has expanded (accordion — one at a
    // time; `None` = all collapsed). Holds a `groups::GROUP_CATALOG` key.
    // Lifted so Home's finding drills land with the right group open.
    pub audit_expanded_group: RwSignal<Option<String>>,
    pub credentials_facet: RwSignal<String>,
    // Creation-date range of the App Registrations / Enterprise filter drawers
    // (`None` leaves that side open). Nothing outside the views seeds them, but
    // the lists stay mounted across a tenant switch (`util::keep_alive`), so a
    // range set in one tenant would silently keep narrowing the next tenant's
    // list — with the drawer collapsed and only the badge hinting why rows are
    // missing.
    pub apps_created_after: RwSignal<Option<Date>>,
    pub apps_created_before: RwSignal<Option<Date>>,
    pub enterprise_created_after: RwSignal<Option<Date>>,
    pub enterprise_created_before: RwSignal<Option<Date>>,
    // One-shot "open the filter drawer on arrival" flag, naming the list it is
    // for. The App Registrations and Enterprise lists keep their facet chips in
    // a drawer collapsed by default, so a drill would land filtered with the
    // active chip hidden; `open_apps_with_facet` / `open_enterprise_with_facet`
    // set this and the named list consumes it once to expand its drawer. It
    // carries the destination because both lists stay mounted (keep-alive): a
    // bare flag would be taken by whichever list's effect ran first, opening
    // the wrong drawer and leaving the drilled one shut. (MI shows its chips
    // unconditionally and the audit/credentials surfaces show tabs, so neither
    // needs this.)
    pub pending_open_filters: RwSignal<Option<ActiveView>>,
    // One-shot "start a scan on arrival" flag. Home's Security Posture card is
    // the only writer: its call to action used to *navigate* to the Security
    // tab and leave the operator to find and press "Run audit" a second time.
    // The audit controller consumes this once on mount so one click both
    // navigates and runs.
    pub pending_audit_run: RwSignal<bool>,
    // Seed for the Permission Tester's principal field. Set by the "Test
    // access…" affordance beside an org-wide/unknown scope badge — the badge
    // states the reach is not enumerable and this is how the operator gets an
    // answer — and consumed once by the tester on mount.
    pub tester_app_id: RwSignal<Option<String>>,
    // Multi-select set of application object ids — distinct from the
    // workspace's open-items working set; this set is what the bulk-actions
    // dialog operates on.
    pub selected_app_ids: RwSignal<HashSet<String>>,
    // Separate multi-select set for the Security Audit table's inline bulk bar.
    // Kept distinct from `selected_app_ids` so checking rows in the audit
    // doesn't surface a stale selection in the App Registrations list (and vice
    // versa) — both hold app-registration object ids but they're independent
    // working sets.
    pub selected_audit_ids: RwSignal<HashSet<String>>,
    // Multi-select set for the SSO-certificate board's bulk-stage bar. Holds
    // **service principal** ids, not app-registration object ids — SAML signing
    // certificates live on the SP — so it must stay distinct from the two sets
    // above rather than sharing one: feeding these ids to an app-registration
    // bulk command would target the wrong objects entirely.
    pub selected_sso_cert_ids: RwSignal<HashSet<String>>,
    // True while a bulk run — any `BulkActionBar` run or Undo, the Bulk Actions
    // page's Create — is in flight for this tenant. Session-wide rather than
    // per bar because the bars share their selection AND the backend's one
    // `bulk_cancel` flag: the App Registrations list and the Bulk Actions page
    // both stay mounted, so a Delete started in one left the other's chips
    // live over the very same ids, and a second run on them was one click
    // away. Every runner refuses to start while it is set and the chips
    // disable; the landing clears it on every exit. Tenant-scoped so a run
    // cut off by sign-out releases it with the rest of the tenant's state.
    pub bulk_running: RwSignal<bool>,
    // Deep-link target tab for the app detail pane. Set by `open_app_on_tab`
    // (e.g. the credential dashboard's "Open" action) and consumed once by the
    // detail pane on mount so it opens directly on that tab instead of
    // Overview. Set only when a new pane will mount to consume it — a
    // deep-link to an already-open app queues nothing (see `open_app_on_tab`).
    pub pending_app_tab: RwSignal<Option<String>>,
    // Same deep-link mechanism for the enterprise-app detail pane (e.g. a
    // consent-grant "Open" jumping straight to its Permissions tab). Consumed
    // once by the enterprise pane on mount, and likewise set only when a new
    // pane will mount.
    pub pending_enterprise_tab: RwSignal<Option<String>>,
    // Shell-owned tool dialog flag. Lifted here so the dialog can be mounted by
    // the persistent shell and triggered from the nav rail no matter which view
    // is on screen. (Key Vault and Bulk actions are now pages — ActiveView
    // variants — not modals; only Cache diagnostics remains a modal.)
    pub cache_open: RwSignal<bool>,
    // Create-app dialog open flag (also lifted to shell so it survives view
    // switches — the old approach re-mounted the dialog and lost state).
    pub create_open: RwSignal<bool>,
    // "New SSO application" wizard open flag. Lifted to the shell (like
    // `create_open`) so it survives view switches and is triggered from the
    // Enterprise Apps view header.
    pub sso_wizard_open: RwSignal<bool>,
    // "New application" chooser (Browse the gallery / Create your own) open flag,
    // and the gallery-browse modal open flag it routes to. Both lifted to the
    // shell like the wizard so they survive view switches.
    pub new_app_chooser_open: RwSignal<bool>,
    pub gallery_open: RwSignal<bool>,
    // "Recently deleted" (recycle bin) dialog open flag. Lifted to the shell
    // like `create_open`; the tenant it shows is read at open time, so it
    // resets on a tenant switch with everything else tenant-scoped.
    pub deleted_open: RwSignal<bool>,
    // `object_id -> display name` for every app registration in the tenant,
    // published by the App Registrations list when it loads. The bulk commands
    // take object ids and their outcomes carry only ids, so without this a
    // failure list is a column of raw GUIDs. The list already had this map for
    // its own inline bar; lifting it here lets the standalone Bulk Actions page
    // — which owns no rows — label failures the same way. Tenant-scoped by
    // nature: these ids belong to one tenant's directory.
    pub app_names: RwSignal<Arc<HashMap<String, String>>>,
    // Scroll offset of the App Registrations / Enterprise lists. Those lists
    // remount on every refetch (their `<Suspense>` bodies re-run after a
    // delete, a "Fix" or Refresh), so the offset is carried here to survive
    // that — and, being here, resets on a tenant switch by structure instead
    // of scrolling the next tenant's list to the previous one's row.
    pub apps_scroll_top: RwSignal<f64>,
    pub enterprise_scroll_top: RwSignal<f64>,
    // True while the DR view's restore runs, or while its report holds
    // one-time secret values nobody has saved. That report lives in the DR
    // view under the tenant-gated shell, so sign-out discards it — and the
    // values cannot be shown again — while the backend restore keeps minting
    // until the session fence stops it. The shell's Sign Out asks first while
    // this is set. Kept by `RestoreCard`, which clears it on unmount;
    // tenant-scoped so it never outlives the tenant whose report it guards.
    pub dr_unsaved_secrets: RwSignal<bool>,
    // One id per view that is creating a credential or showing the secret or
    // private key Entra returned for it, which nothing can show again. Written
    // only by `hooks::one_time::use_one_time_value`; read through
    // `Session::holds_one_time_value`. Ids, never a value.
    pub one_time_holds: RwSignal<HashSet<u64>>,
    // The long-running jobs in flight for this tenant, so the nav can mark the
    // page that owns each while the operator is somewhere else. Written only
    // through `Session::set_background_work`, by the job's own view (which
    // stays mounted, keep-alive). Tenant-scoped: a job cut off by sign-out
    // must not leave its mark on the next tenant's nav.
    pub background_work: RwSignal<HashSet<BackgroundWork>>,
}

impl TenantScopedUi {
    fn new() -> Self {
        Self {
            apps_search: RwSignal::new(String::new()),
            enterprise_search: RwSignal::new(String::new()),
            mi_search: RwSignal::new(String::new()),
            apps_facet: RwSignal::new(String::from("any")),
            enterprise_facet: RwSignal::new(String::from("all")),
            mi_facet: RwSignal::new(String::from("all")),
            audit_severity: RwSignal::new(String::from("all")),
            audit_expanded_group: RwSignal::new(None),
            credentials_facet: RwSignal::new(String::from("all")),
            apps_created_after: RwSignal::new(None),
            apps_created_before: RwSignal::new(None),
            enterprise_created_after: RwSignal::new(None),
            enterprise_created_before: RwSignal::new(None),
            pending_open_filters: RwSignal::new(None),
            pending_audit_run: RwSignal::new(false),
            tester_app_id: RwSignal::new(None),
            selected_app_ids: RwSignal::new(HashSet::new()),
            selected_audit_ids: RwSignal::new(HashSet::new()),
            selected_sso_cert_ids: RwSignal::new(HashSet::new()),
            bulk_running: RwSignal::new(false),
            pending_app_tab: RwSignal::new(None),
            pending_enterprise_tab: RwSignal::new(None),
            cache_open: RwSignal::new(false),
            create_open: RwSignal::new(false),
            sso_wizard_open: RwSignal::new(false),
            new_app_chooser_open: RwSignal::new(false),
            gallery_open: RwSignal::new(false),
            deleted_open: RwSignal::new(false),
            app_names: RwSignal::new(Arc::new(HashMap::new())),
            apps_scroll_top: RwSignal::new(0.0),
            enterprise_scroll_top: RwSignal::new(0.0),
            dr_unsaved_secrets: RwSignal::new(false),
            one_time_holds: RwSignal::new(HashSet::new()),
            background_work: RwSignal::new(HashSet::new()),
        }
    }

    /// Reset every field to its "show all"/empty/closed sentinel. Called by
    /// `Session::set_active_tenant` — a leftover search, facet, selection,
    /// pending deep-link, or open dialog from another tenant silently applied
    /// to the next tenant's data is cross-tenant leakage (this repo's #1
    /// footgun). Every field declared above MUST have a line here; the
    /// `tenant_switch_resets_every_tenant_scoped_field` test pins it.
    pub fn reset(&self) {
        self.apps_search.set(String::new());
        self.enterprise_search.set(String::new());
        self.mi_search.set(String::new());
        self.apps_facet.set(String::from("any"));
        self.enterprise_facet.set(String::from("all"));
        self.mi_facet.set(String::from("all"));
        self.audit_severity.set(String::from("all"));
        self.audit_expanded_group.set(None);
        self.credentials_facet.set(String::from("all"));
        self.apps_created_after.set(None);
        self.apps_created_before.set(None);
        self.enterprise_created_after.set(None);
        self.enterprise_created_before.set(None);
        self.pending_open_filters.set(None);
        self.pending_audit_run.set(false);
        self.tester_app_id.set(None);
        self.selected_app_ids.update(HashSet::clear);
        self.selected_audit_ids.update(HashSet::clear);
        self.selected_sso_cert_ids.update(HashSet::clear);
        self.bulk_running.set(false);
        self.pending_app_tab.set(None);
        self.pending_enterprise_tab.set(None);
        self.cache_open.set(false);
        self.create_open.set(false);
        self.sso_wizard_open.set(false);
        self.new_app_chooser_open.set(false);
        self.gallery_open.set(false);
        self.deleted_open.set(false);
        self.app_names.set(Arc::new(HashMap::new()));
        self.apps_scroll_top.set(0.0);
        self.enterprise_scroll_top.set(0.0);
        self.dr_unsaved_secrets.set(false);
        self.one_time_holds.update(HashSet::clear);
        self.background_work.update(HashSet::clear);
    }
}

/// A guide being followed: its index in `GUIDES`, and the step a narrow window
/// shows (one past the last step is its "Check the result").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenGuide {
    pub guide: usize,
    pub step: usize,
}

#[derive(Clone, Copy)]
pub struct Session {
    pub active_tenant: RwSignal<Option<TenantContext>>,
    // The shared, cross-entity "working set": every item the admin has opened
    // into the workspace dock, across all three list views. Modeled on the
    // toast stack below (`Vec` + a monotonic `open_seq` id source, capped +
    // evict-least-recently-focused). `shown_items` names the 1–2 currently
    // displayed by id (left, right). Plain `RwSignal` (not `LocalStorage`) —
    // `OpenItem` is `Send`, unlike `Toast`'s `Rc<dyn Fn()>` retry action.
    // CROSS-TENANT FOOTGUN: both `open_items` and `shown_items` MUST reset in
    // `set_active_tenant` (an open item from another tenant is stale + leaks),
    // and the `localStorage` snapshot that survives a restart is keyed by
    // tenant id for exactly the same reason. They live on `Session` (not
    // `TenantScopedUi`) because the working-set helpers + monotonic `open_seq`
    // form one model.
    pub open_items: RwSignal<Vec<OpenItem>>,
    pub open_seq: RwSignal<u64>,
    pub shown_items: RwSignal<Vec<u64>>,
    // Open items whose pane would lose something: edits that were never saved
    // (set by the pane's own tabs through `hooks::use_unsaved_marker`) or a
    // one-time value (`hooks::one_time`). Never persisted — a parked
    // chip remounts from live data. Closing one asks first: `pending_close` is
    // the close awaiting that answer, rendered once by `shell.rs`. Both reset
    // with the working set in `set_active_tenant`.
    pub dirty_items: RwSignal<HashMap<u64, Unsaved>>,
    pub pending_close: RwSignal<Option<PendingClose>>,
    // Every tenant-scoped search/facet/selection/dialog signal, grouped so the
    // tenant-switch reset is structural — see the type's doc for the invariant.
    pub tenant_ui: TenantScopedUi,
    pub view: RwSignal<ActiveView>,
    // Bumped to force the app-registrations list to refetch — e.g. after a
    // bulk delete / remove-expired sweep invalidates the backend cache.
    pub apps_reload: RwSignal<u32>,
    // Enterprise-app reload bump (analogous to `apps_reload`).
    pub enterprise_apps_reload: RwSignal<u32>,
    // Bumped when a security audit completes, so surfaces that cache the audit
    // result independently of the audit view — chiefly the Home dashboard's
    // "Security Posture" tile, which stays mounted (keep-alive) across view
    // switches — refetch the freshly cached run instead of showing stale state.
    pub audit_reload: RwSignal<u32>,
    // Bumped after a token refresh (re-applying roles activated since sign-in)
    // or any in-place re-authentication (`Session::reauth_in_place`), so a
    // mounted Access Readiness checklist re-runs its check in place. There is no
    // separate Re-check button.
    pub readiness_reload: RwSignal<u32>,
    // In-flight flags of the one in-place token refresh
    // (`Session::spawn_refresh_token`), shared by its two triggers — the top-bar
    // "Refresh token" button and the 401 toast's action — so neither a
    // double-click nor several 401 toasts can race concurrent refreshes (or,
    // on a dead session, concurrent interactive re-auth browser flows).
    // `token_reauthing` is held while that browser flow is open; the top bar
    // relabels itself on both, whichever trigger started the refresh.
    pub token_refreshing: RwSignal<bool>,
    pub token_reauthing: RwSignal<bool>,
    // Last-viewed detail tab per resource type, so switching between items keeps
    // the admin's working tab (e.g. stay on Permissions across apps) instead of
    // snapping back to Overview. A deep-link via `pending_app_tab` overrides it.
    pub last_app_tab: RwSignal<String>,
    pub last_enterprise_tab: RwSignal<String>,
    pub last_mi_tab: RwSignal<String>,
    // Active tab of the Settings view ("app-reg" | "enterprise" | "naming" |
    // "connection"). Lifted to the session for the same reason `security_tab`
    // is: the callouts that tell an operator to configure a tenant default
    // ("No default owners configured — set them in Settings.") deep-link
    // straight to the tab that holds it, rather than dropping them on Settings'
    // first tab to hunt for it.
    pub settings_tab: RwSignal<String>,
    // The colour scheme the operator chose in Settings → Appearance: `"system"`
    // (follow the OS, the default), `"light"` or `"dark"`. A device
    // preference, not tenant state — it is read from `localStorage` at start
    // and survives sign-out and a tenant switch. A `String` because `TabBar`
    // binds one; `lib.rs` applies it (the `data-theme` attribute the
    // stylesheet keys on) and writes it back.
    pub theme_pref: RwSignal<String>,
    // The guide kept open beside the app, if any (`views::guides_view::panel`).
    // Built-in text that names nothing in a tenant, so a switch keeps it.
    pub guide: RwSignal<Option<OpenGuide>>,
    // Active sub-tab of the Security workbench (`SecurityTab::value`; typed
    // writers go through `open_security`).
    // Lifted to the session so the Home cards and command palette can
    // deep-link straight to a sub-tab, and so the choice survives navigating
    // away and back.
    pub security_tab: RwSignal<String>,
    // Active tab of the Resource Access reverse lookups ("mailboxes" | "sites"
    // | "keyvault"). Lifted to the session for the same reason `security_tab`
    // is — Global Search's "Go to" group addresses the three planes by name —
    // and because the panels stay mounted across tab switches, so a local
    // signal was unreachable from outside the view.
    pub resource_access_tab: RwSignal<String>,
    // In-app toast stack + a monotonic id source. Rendered once by
    // `ToastHost` near the shell root; pushed via the helpers below.
    // `LocalStorage`-backed because `Toast` carries a non-`Send` `Rc<dyn Fn()>`
    // retry action — fine for this CSR-only (single-threaded wasm) frontend.
    pub toasts: RwSignal<Vec<Toast>, LocalStorage>,
    pub toast_seq: RwSignal<u64>,
}

/// Provide a fresh `Session` into the current Leptos context. Call once at
/// the root.
pub fn provide_session() {
    let session = Session {
        active_tenant: RwSignal::new(None),
        open_items: RwSignal::new(Vec::new()),
        open_seq: RwSignal::new(0),
        shown_items: RwSignal::new(Vec::new()),
        dirty_items: RwSignal::new(HashMap::new()),
        pending_close: RwSignal::new(None),
        tenant_ui: TenantScopedUi::new(),
        apps_reload: RwSignal::new(0),
        view: RwSignal::new(ActiveView::Home),
        last_app_tab: RwSignal::new(String::from("overview")),
        last_enterprise_tab: RwSignal::new(String::from("overview")),
        last_mi_tab: RwSignal::new(String::from("overview")),
        settings_tab: RwSignal::new(String::from("app-reg")),
        theme_pref: RwSignal::new(stored_theme_pref()),
        guide: RwSignal::new(None),
        security_tab: RwSignal::new(SecurityTab::Findings.value().to_string()),
        resource_access_tab: RwSignal::new(String::from("mailboxes")),
        enterprise_apps_reload: RwSignal::new(0),
        audit_reload: RwSignal::new(0),
        readiness_reload: RwSignal::new(0),
        token_refreshing: RwSignal::new(false),
        token_reauthing: RwSignal::new(false),
        toasts: RwSignal::new_local(Vec::new()),
        toast_seq: RwSignal::new(0),
    };
    provide_context(session);
}

/// `localStorage` key of the colour-scheme choice. Unkeyed by tenant on
/// purpose: it describes this screen, not a directory.
pub const THEME_PREF_KEY: &str = "azapptoolkit:theme";

/// The stored colour-scheme choice, or `"system"` when none (or an unknown
/// value) is stored. Always `"system"` off-wasm: the native unit tests have no
/// `localStorage`.
fn stored_theme_pref() -> String {
    #[cfg(target_arch = "wasm32")]
    if let Some(stored) = crate::util::ls_get(THEME_PREF_KEY)
        && matches!(stored.as_str(), "light" | "dark")
    {
        return stored;
    }
    String::from("system")
}

/// Pull the session out of context. Panics if `provide_session()` was not
/// called by an ancestor — same trade-off as React Context's mandatory
/// provider.
pub fn use_session() -> Session {
    use_context::<Session>().expect("Session not provided — wrap your tree in <App />")
}

#[cfg(test)]
mod tests {
    use super::*;
    use azapptoolkit_dto::UiError;

    // `Session` holds `RwSignal`s, so a reactive owner must be active.
    fn with_session<R>(f: impl FnOnce(Session) -> R) -> R {
        Owner::new().with(|| {
            provide_session();
            f(use_session())
        })
    }

    #[test]
    fn report_command_error_offers_reauth_on_dead_session() {
        // Both `refresh_missing` (expired/revoked or absent refresh token) and
        // `not_signed_in` are the wire codes that mean "interactive re-auth
        // required"; each must surface a "Re-authenticate" toast action.
        for code in ["refresh_missing", "not_signed_in"] {
            with_session(|session| {
                session.report_command_error(&UiError::new(code, "boom", false));
                session.toasts.with_untracked(|list| {
                    assert_eq!(list.len(), 1, "code {code}");
                    let t = &list[0];
                    assert!(matches!(t.kind, ToastKind::Error));
                    assert_eq!(t.action_label.as_deref(), Some("Re-authenticate"));
                    assert!(
                        t.action.is_some(),
                        "code {code} should carry a re-auth action"
                    );
                });
            });
        }
    }

    #[test]
    fn report_if_session_dead_ignores_ordinary_errors() {
        with_session(|session| {
            // An ordinary command failure is the caller's to surface (inline
            // banner / contextual toast) — no toast from the helper.
            assert!(!session.report_if_session_dead(&UiError::new("graph_error", "boom", true)));
            session
                .toasts
                .with_untracked(|list| assert!(list.is_empty()));
        });
    }

    #[test]
    fn tenant_switch_resets_every_tenant_scoped_field() {
        // Pins the `TenantScopedUi` invariant: every field must return to its
        // "show all"/empty/closed sentinel on tenant switch — a survivor is
        // cross-tenant leakage (a stale search/facet silently narrowing the
        // next tenant's list, a selection targeting the wrong tenant's apps, a
        // create-app form or SSO wizard floating over the new tenant's Home).
        // Adding a field to `TenantScopedUi` without a `reset()` line (and an
        // assertion here) is the drift this structure exists to prevent.
        with_session(|session| {
            let ui = session.tenant_ui;
            ui.apps_search.set("query".into());
            ui.enterprise_search.set("query".into());
            ui.mi_search.set("query".into());
            ui.apps_facet.set("secrets".into());
            ui.enterprise_facet.set("disabled".into());
            ui.mi_facet.set("user".into());
            ui.audit_severity.set("critical".into());
            ui.audit_expanded_group.set(Some("ownership".into()));
            ui.credentials_facet.set("expired".into());
            let date = |d| Date::new(2024, 1, d).unwrap();
            ui.apps_created_after.set(Some(date(1)));
            ui.apps_created_before.set(Some(date(2)));
            ui.enterprise_created_after.set(Some(date(3)));
            ui.enterprise_created_before.set(Some(date(4)));
            ui.pending_open_filters.set(Some(ActiveView::Apps));
            ui.pending_audit_run.set(true);
            ui.tester_app_id
                .set(Some("11111111-2222-3333-4444-555555555555".into()));
            ui.selected_app_ids.update(|s| {
                s.insert("app-1".into());
            });
            ui.selected_audit_ids.update(|s| {
                s.insert("app-2".into());
            });
            ui.selected_sso_cert_ids.update(|s| {
                s.insert("sp-1".into());
            });
            ui.bulk_running.set(true);
            ui.pending_app_tab.set(Some("credentials".into()));
            ui.pending_enterprise_tab.set(Some("permissions".into()));
            ui.cache_open.set(true);
            ui.create_open.set(true);
            ui.sso_wizard_open.set(true);
            ui.new_app_chooser_open.set(true);
            ui.gallery_open.set(true);
            ui.deleted_open.set(true);
            ui.app_names.set(Arc::new(HashMap::from([(
                "app-1".to_string(),
                "App One".to_string(),
            )])));
            ui.apps_scroll_top.set(5200.0);
            ui.enterprise_scroll_top.set(5200.0);
            ui.dr_unsaved_secrets.set(true);
            ui.one_time_holds.update(|h| {
                h.insert(1);
            });
            ui.background_work.update(|w| {
                w.insert(BackgroundWork::Audit);
            });

            session.set_active_tenant(None);

            assert_eq!(ui.apps_search.get_untracked(), "");
            assert_eq!(ui.enterprise_search.get_untracked(), "");
            assert_eq!(ui.mi_search.get_untracked(), "");
            assert_eq!(ui.apps_facet.get_untracked(), "any");
            assert_eq!(ui.enterprise_facet.get_untracked(), "all");
            assert_eq!(ui.mi_facet.get_untracked(), "all");
            assert_eq!(ui.audit_severity.get_untracked(), "all");
            assert_eq!(ui.audit_expanded_group.get_untracked(), None);
            assert_eq!(ui.credentials_facet.get_untracked(), "all");
            assert_eq!(ui.apps_created_after.get_untracked(), None);
            assert_eq!(ui.apps_created_before.get_untracked(), None);
            assert_eq!(ui.enterprise_created_after.get_untracked(), None);
            assert_eq!(ui.enterprise_created_before.get_untracked(), None);
            assert_eq!(ui.pending_open_filters.get_untracked(), None);
            assert!(!ui.pending_audit_run.get_untracked());
            assert_eq!(ui.tester_app_id.get_untracked(), None);
            ui.selected_app_ids
                .with_untracked(|s| assert!(s.is_empty()));
            ui.selected_audit_ids
                .with_untracked(|s| assert!(s.is_empty()));
            ui.selected_sso_cert_ids
                .with_untracked(|s| assert!(s.is_empty()));
            assert!(!ui.bulk_running.get_untracked());
            assert_eq!(ui.pending_app_tab.get_untracked(), None);
            assert_eq!(ui.pending_enterprise_tab.get_untracked(), None);
            assert!(!ui.cache_open.get_untracked());
            assert!(!ui.create_open.get_untracked());
            assert!(!ui.sso_wizard_open.get_untracked());
            assert!(!ui.new_app_chooser_open.get_untracked());
            assert!(!ui.gallery_open.get_untracked());
            assert!(!ui.deleted_open.get_untracked());
            ui.app_names.with_untracked(|m| assert!(m.is_empty()));
            assert_eq!(ui.apps_scroll_top.get_untracked(), 0.0);
            assert_eq!(ui.enterprise_scroll_top.get_untracked(), 0.0);
            assert!(!ui.dr_unsaved_secrets.get_untracked());
            assert!(!session.holds_one_time_value());
            ui.background_work.with_untracked(|w| assert!(w.is_empty()));
            // And the Session-owned resets still happen alongside.
            assert_eq!(session.view.get_untracked(), ActiveView::Home);
        });
    }

    #[test]
    fn deselect_object_drops_the_id_from_every_selection() {
        with_session(|session| {
            session.toggle_app_selected("app-1".into());
            session.toggle_app_selected("app-2".into());
            session.toggle_audit_selected("app-1".into());
            session.tenant_ui.selected_sso_cert_ids.update(|s| {
                s.insert("sp-1".into());
                s.insert("sp-2".into());
            });
            session.deselect_object("app-1");
            session.deselect_object("sp-1");
            assert!(!session.is_app_selected("app-1"));
            assert!(
                session.is_app_selected("app-2"),
                "only the deleted id leaves"
            );
            assert!(!session.is_audit_selected("app-1"));
            session.tenant_ui.selected_sso_cert_ids.with_untracked(|s| {
                assert!(!s.contains("sp-1"));
                assert!(s.contains("sp-2"));
            });
        });
    }

    #[test]
    fn reopening_by_id_keeps_the_resolved_title() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "Contoso");
            // A deep link / pairing jump knows only the id.
            session.open_app_on_tab("app-1".to_string(), "credentials");
            session.open_item(OpenItemKind::AppReg, "app-1", "app-1");
            session.open_items.with_untracked(|list| {
                let item = list.iter().find(|it| it.id == a).unwrap();
                assert_eq!(
                    item.title, "Contoso",
                    "an id placeholder never replaces a name"
                );
            });
        });
    }

    #[test]
    fn open_item_dedupes_and_refocuses() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "Contoso");
            session.open_item(OpenItemKind::Enterprise, "sp-1", "Fabrikam");
            // Re-opening the same (kind, entity) returns the same id, no dup.
            let a2 = session.open_item(OpenItemKind::AppReg, "app-1", "Contoso (renamed)");
            assert_eq!(a, a2, "dedupe by (kind, entity_id)");
            session.open_items.with_untracked(|list| {
                assert_eq!(list.len(), 2);
                let item = list.iter().find(|it| it.id == a).unwrap();
                assert_eq!(
                    item.title, "Contoso (renamed)",
                    "title refreshed on re-open"
                );
            });
            // Re-opening focuses it (1-up).
            session
                .shown_items
                .with_untracked(|shown| assert_eq!(shown, &vec![a]));
        });
    }

    #[test]
    fn deep_linking_an_open_item_queues_no_tab_for_the_next_pane() {
        with_session(|session| {
            let ui = session.tenant_ui;
            // A new app: the tab is queued for the pane that will mount.
            session.open_app_on_tab("app-1".into(), "credentials");
            assert_eq!(
                ui.pending_app_tab.get_untracked().as_deref(),
                Some("credentials")
            );
            // ...which the mounted pane consumes.
            ui.pending_app_tab.set(None);
            // Already open: no pane mounts, so nothing may be queued — it
            // would land the NEXT app opened from a list on this tab.
            session.open_app_on_tab("app-1".into(), "permissions");
            assert_eq!(ui.pending_app_tab.get_untracked(), None);

            // Opened plainly (from a list), then deep-linked: still nothing.
            session.open_item(OpenItemKind::AppReg, "app-2", "Contoso");
            session.open_app_on_tab("app-2".into(), "credentials");
            assert_eq!(ui.pending_app_tab.get_untracked(), None);

            // The enterprise pane's signal behaves the same.
            session.open_enterprise_on_tab("sp-1".into(), "permissions");
            assert_eq!(
                ui.pending_enterprise_tab.get_untracked().as_deref(),
                Some("permissions")
            );
            ui.pending_enterprise_tab.set(None);
            session.open_enterprise_on_tab("sp-1".into(), "overview");
            assert_eq!(ui.pending_enterprise_tab.get_untracked(), None);
        });
    }

    #[test]
    fn open_item_cap_evicts_the_least_recently_focused() {
        with_session(|session| {
            // Fill the dock, then go back to the FIRST item — the reference app
            // an operator parks while working down a finding group. Under the
            // old drain-oldest rule that is exactly the one the next open threw
            // away.
            for i in 0..8 {
                session.open_item(OpenItemKind::AppReg, format!("app-{i}"), format!("App {i}"));
            }
            let reference = session.is_open(OpenItemKind::AppReg, "app-0").unwrap();
            session.focus_item(reference, false);

            session.open_item(OpenItemKind::AppReg, "app-8", "App 8");
            session.open_items.with_untracked(|list| {
                assert_eq!(list.len(), 8, "capped at MAX_OPEN_ITEMS");
                assert!(
                    list.iter().any(|it| it.entity_id == "app-0"),
                    "the re-read reference item survives"
                );
                assert!(
                    list.iter().all(|it| it.entity_id != "app-1"),
                    "the least recently focused item is the one evicted"
                );
            });

            // And the eviction is announced with a way back, not silent.
            let action = session.toasts.with_untracked(|list| {
                let t = list.last().expect("an overflow toast");
                assert!(matches!(t.kind, ToastKind::Info));
                assert!(
                    t.message.contains("App 1"),
                    "the toast names what was dropped: {}",
                    t.message
                );
                assert!(t.message.contains('8'), "and the cap that dropped it");
                assert_eq!(t.action_label.as_deref(), Some("Reopen"));
                t.action.clone().expect("a Reopen action")
            });
            action();
            assert!(
                session.is_open(OpenItemKind::AppReg, "app-1").is_some(),
                "Reopen puts the evicted item back"
            );
        });
    }

    #[test]
    fn restore_open_items_never_crosses_tenants() {
        // The read-side half of the tenant footgun: the parked working set is
        // keyed by tenant id, so a switch can only ever restore the ARRIVING
        // tenant's own items. An unkeyed snapshot would hand the new tenant the
        // previous one's dock — precisely the leak the clear above it prevents.
        // (The host-target snapshot store is per-thread, so this test owns the
        // two tenant ids below.)
        with_session(|session| {
            let tenant = |id: &str| TenantContext {
                tenant_id: id.to_string(),
                account_oid: "00000000-0000-0000-0000-000000000001".to_string(),
                username: None,
                display_name: None,
            };

            session.set_active_tenant(Some(tenant("restore-test-contoso")));
            session.open_item(OpenItemKind::AppReg, "app-c", "Contoso App");

            // Fabrikam has parked nothing, so it arrives with an empty dock.
            session.set_active_tenant(Some(tenant("restore-test-fabrikam")));
            session
                .open_items
                .with_untracked(|list| assert!(list.is_empty(), "no item crosses tenants"));
            session.open_item(OpenItemKind::Enterprise, "sp-f", "Fabrikam SP");

            // Back to Contoso: its own item, and only its own.
            session.set_active_tenant(Some(tenant("restore-test-contoso")));
            session.open_items.with_untracked(|list| {
                assert_eq!(list.len(), 1, "exactly the items this tenant parked");
                assert_eq!(list[0].entity_id, "app-c");
                assert_eq!(list[0].kind, OpenItemKind::AppReg);
            });
            // The dock comes back; the overlay does not.
            session
                .shown_items
                .with_untracked(|s| assert!(s.is_empty(), "restore never re-opens a pane"));
            // A fresh open can't collide with a restored id — the clock was
            // advanced past the snapshot.
            let fresh = session.open_item(OpenItemKind::AppReg, "app-new", "New");
            assert_ne!(
                fresh,
                session.is_open(OpenItemKind::AppReg, "app-c").unwrap()
            );

            // Signing out restores nothing at all.
            session.set_active_tenant(None);
            session
                .open_items
                .with_untracked(|list| assert!(list.is_empty()));
        });
    }

    #[test]
    fn focus_item_split_caps_shown_at_two() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            let b = session.open_item(OpenItemKind::AppReg, "app-2", "B");
            let c = session.open_item(OpenItemKind::AppReg, "app-3", "C");
            session.focus_item(a, false);
            session.focus_item(b, true);
            session
                .shown_items
                .with_untracked(|s| assert_eq!(s, &vec![a, b]));
            // A third pinned pane evicts the oldest shown (a).
            session.focus_item(c, true);
            session
                .shown_items
                .with_untracked(|s| assert_eq!(s, &vec![b, c]));
        });
    }

    #[test]
    fn close_item_clears_from_both_sets() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            let b = session.open_item(OpenItemKind::AppReg, "app-2", "B");
            session.focus_item(a, false);
            session.focus_item(b, true);
            session.close_item(a);
            session.open_items.with_untracked(|list| {
                assert_eq!(list.len(), 1);
                assert_eq!(list[0].id, b);
            });
            session
                .shown_items
                .with_untracked(|s| assert_eq!(s, &vec![b]));
            // close_item_by_entity resolves the synthetic id from (kind, entity).
            session.close_item_by_entity(OpenItemKind::AppReg, "app-2");
            session
                .open_items
                .with_untracked(|list| assert!(list.is_empty()));
            session
                .shown_items
                .with_untracked(|s| assert!(s.is_empty()));
        });
    }

    /// An operator close of a pane with unsaved edits parks on `pending_close`
    /// instead of closing; a clean one closes at once. `close_item` itself stays
    /// unconditional (a deleted entity's pane has nothing worth keeping).
    #[test]
    fn closing_a_dirty_item_asks_first() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            let b = session.open_item(OpenItemKind::AppReg, "app-2", "B");
            session.set_item_dirty(a, true);

            session.request_close_item(b);
            assert!(session.is_open(OpenItemKind::AppReg, "app-2").is_none());
            assert_eq!(session.pending_close.get_untracked(), None);

            session.request_close_item(a);
            assert_eq!(
                session.pending_close.get_untracked(),
                Some(PendingClose::One(a))
            );
            assert!(session.is_open(OpenItemKind::AppReg, "app-1").is_some());

            session.confirm_pending_close();
            assert!(session.is_open(OpenItemKind::AppReg, "app-1").is_none());
            assert_eq!(session.pending_close.get_untracked(), None);
            assert!(!session.has_unsaved_items(), "a closed item is not dirty");
        });
    }

    #[test]
    fn close_all_asks_when_any_item_is_dirty() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            session.open_item(OpenItemKind::AppReg, "app-2", "B");
            session.set_item_dirty(a, true);
            session.request_close_all_items();
            assert_eq!(
                session.pending_close.get_untracked(),
                Some(PendingClose::All)
            );
            session
                .open_items
                .with_untracked(|l| assert_eq!(l.len(), 2));
            session.confirm_pending_close();
            session.open_items.with_untracked(|l| assert!(l.is_empty()));
            assert!(!session.has_unsaved_items());
        });
    }

    /// The dock cap evicts the least recently focused item WITHOUT unsaved
    /// edits — it must never silently discard a pane the operator was editing.
    #[test]
    fn the_cap_spares_an_item_with_unsaved_edits() {
        with_session(|session| {
            let first = session.open_item(OpenItemKind::AppReg, "app-0", "A0");
            session.set_item_dirty(first, true);
            for i in 1..=8 {
                session.open_item(OpenItemKind::AppReg, format!("app-{i}"), format!("A{i}"));
            }
            assert!(
                session.is_open(OpenItemKind::AppReg, "app-0").is_some(),
                "the dirty item (the oldest) survives the cap"
            );
            assert!(
                session.is_open(OpenItemKind::AppReg, "app-1").is_none(),
                "the oldest clean item is evicted instead"
            );
            session
                .open_items
                .with_untracked(|l| assert_eq!(l.len(), 8));
        });
    }

    /// With every item holding something, the cap takes one with mere edits
    /// before one with a secret on screen, however long ago it was focused.
    #[test]
    fn the_cap_evicts_edits_before_a_one_time_value() {
        with_session(|session| {
            for i in 0..8 {
                let id =
                    session.open_item(OpenItemKind::AppReg, format!("app-{i}"), format!("A{i}"));
                let held = if i == 0 {
                    Unsaved::OneTimeValue
                } else {
                    Unsaved::Edits
                };
                session.set_item_unsaved(id, Some(held));
            }
            session.open_item(OpenItemKind::AppReg, "app-8", "A8");
            assert!(
                session.is_open(OpenItemKind::AppReg, "app-0").is_some(),
                "the pane holding a one-time value survives, though it is the oldest"
            );
            assert!(session.is_open(OpenItemKind::AppReg, "app-1").is_none());
        });
    }

    /// The close dialog's words follow what the close would lose, and "Close
    /// all" speaks for the costliest item.
    #[test]
    fn a_pending_close_names_the_costliest_loss() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            let b = session.open_item(OpenItemKind::AppReg, "app-2", "B");
            session.set_item_dirty(a, true);
            session.set_item_unsaved(b, Some(Unsaved::OneTimeValue));
            assert_eq!(session.pending_close_loses(), None, "nothing is closing");

            session.request_close_item(a);
            assert_eq!(session.pending_close_loses(), Some(Unsaved::Edits));
            session.request_close_item(b);
            assert_eq!(session.pending_close_loses(), Some(Unsaved::OneTimeValue));
            session.request_close_all_items();
            assert_eq!(session.pending_close_loses(), Some(Unsaved::OneTimeValue));
        });
    }

    /// Unsaved-edit state is per tenant's working set, so it resets with it.
    #[test]
    fn a_tenant_switch_clears_unsaved_state() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            session.set_item_dirty(a, true);
            session.request_close_item(a);
            session.set_active_tenant(None);
            assert!(!session.has_unsaved_items());
            assert_eq!(session.pending_close.get_untracked(), None);
        });
    }

    #[test]
    fn close_all_items_empties_the_working_set() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            let b = session.open_item(OpenItemKind::Enterprise, "sp-1", "B");
            session.focus_item(a, false);
            session.focus_item(b, true);
            session.close_all_items();
            session
                .open_items
                .with_untracked(|list| assert!(list.is_empty()));
            session
                .shown_items
                .with_untracked(|s| assert!(s.is_empty()));
        });
    }

    #[test]
    fn set_view_collapses_workspace_but_keeps_the_dock() {
        with_session(|session| {
            let a = session.open_item(OpenItemKind::AppReg, "app-1", "A");
            session.focus_item(a, false);
            session
                .shown_items
                .with_untracked(|s| assert_eq!(s, &vec![a]));
            // Navigating dismisses the overlay (shown cleared) but the item stays
            // in the dock and the view changes.
            session.set_view(ActiveView::ManagedIdentities);
            session
                .shown_items
                .with_untracked(|s| assert!(s.is_empty()));
            session
                .open_items
                .with_untracked(|list| assert_eq!(list.len(), 1));
            assert_eq!(session.view.get_untracked(), ActiveView::ManagedIdentities);
        });
    }

    #[test]
    fn set_active_tenant_clears_working_set() {
        with_session(|session| {
            session.open_item(OpenItemKind::AppReg, "app-1", "A");
            session.open_item(OpenItemKind::Enterprise, "sp-1", "B");
            session.set_active_tenant(None);
            session
                .open_items
                .with_untracked(|list| assert!(list.is_empty()));
            session
                .shown_items
                .with_untracked(|s| assert!(s.is_empty()));
        });
    }

    #[test]
    fn report_command_error_plain_toast_for_other_codes() {
        // A failure with no out-of-band recovery — a transient one the caller
        // re-runs itself (the sink never holds the closure to replay it), or a
        // permanent one no single round trip fixes — stays a plain toast.
        for code in ["network", "network_error", "forbidden", "token_error"] {
            with_session(|session| {
                session.report_command_error(&UiError::new(code, "down", true));
                session.toasts.with_untracked(|list| {
                    assert_eq!(list.len(), 1);
                    let t = &list[0];
                    assert!(matches!(t.kind, ToastKind::Error));
                    assert_eq!(t.message, "down");
                    assert!(
                        t.action_label.is_none(),
                        "`{code}`: a failure with no out-of-band recovery gets a plain toast"
                    );
                    assert!(t.action.is_none());
                });
            });
        }
        // The counter-case: a rejected token (401) used to land here too, as a
        // bare "unauthorized (401)" with no way forward. It now has a lever.
        with_session(|session| {
            session.report_command_error(&UiError::new(
                "unauthorized",
                "unauthorized (401)",
                false,
            ));
            session.toasts.with_untracked(|list| {
                assert_eq!(list.len(), 1);
                assert_eq!(list[0].action_label.as_deref(), Some("Refresh token"));
                assert!(list[0].action.is_some());
            });
        });
    }
}
