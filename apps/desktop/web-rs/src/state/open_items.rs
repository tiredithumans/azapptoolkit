//! The cross-entity open-items working set.
//!
//! One shared set of chips, deduped by `(kind, entity_id)`, capped and 1-up (or
//! 2-up when split). There is no side detail pane and no `selected_*_id`
//! signal — this IS the selection model.
//!
//! The set is parked in `localStorage` between launches, under a **tenant-keyed**
//! key. That keying is not a nicety: an unkeyed snapshot restored into the next
//! tenant would reintroduce exactly the cross-tenant leak `set_active_tenant`'s
//! clear exists to prevent — the repo's #1 documented footgun. Every write to
//! `open_items` therefore goes through [`Session::update_open_items`], so the
//! snapshot cannot drift from the signal, and the only read is
//! [`Session::restore_open_items`], called from `set_active_tenant` *after* the
//! clear.

use super::*;

/// How many items the dock holds before the least recently focused is evicted.
const MAX_OPEN_ITEMS: usize = 8;

/// The snapshot store behind [`Session::restore_open_items`].
///
/// In the browser it is `localStorage`, via the shared [`crate::util`] helpers.
/// On the host target — where `just web-test` runs these unit tests —
/// `web_sys::window()` *panics*, so the store is a plain in-memory map. A
/// no-op stub would have been shorter and would have left the one invariant
/// worth pinning here (a restore never crosses tenants) untestable.
#[cfg(target_arch = "wasm32")]
mod store {
    pub(super) fn load(key: &str) -> Option<String> {
        crate::util::ls_get(key)
    }
    pub(super) fn save(key: &str, value: &str) {
        crate::util::ls_set(key, value);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod store {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        // Per-thread, so tests running in parallel can't see each other's
        // snapshots — the same isolation each test's own `Owner` gives.
        static MEM: RefCell<HashMap<String, String>> = RefCell::new(HashMap::new());
    }

    pub(super) fn load(key: &str) -> Option<String> {
        MEM.with_borrow(|m| m.get(key).cloned())
    }
    pub(super) fn save(key: &str, value: &str) {
        MEM.with_borrow_mut(|m| m.insert(key.to_string(), value.to_string()));
    }
}

/// Position of the least recently focused item — what the cap evicts. The one
/// definition of that rule, shared by `open_item` and the restore clamp.
fn lru_position(list: &[OpenItem]) -> Option<usize> {
    lru_position_sparing(list, &HashMap::new())
}

/// [`lru_position`], passing over the items in `spare` (panes that would lose
/// something) while any other item is left to evict, and one holding a one-time
/// value while any with mere edits is. With every item spared alike it falls
/// back to the plain rule, so the cap still holds.
fn lru_position_sparing(list: &[OpenItem], spare: &HashMap<u64, Unsaved>) -> Option<usize> {
    list.iter()
        .enumerate()
        // `None` (nothing to lose) sorts before any `Some`.
        .min_by_key(|(_, it)| (spare.get(&it.id).copied(), it.focused_at))
        .map(|(pos, _)| pos)
}

/// What closing an open item would lose, cheapest first: the derived order is
/// what the dock cap and a pane with several reports go by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unsaved {
    /// Edits the operator typed and has not saved.
    Edits,
    /// A one-time secret or private key, on screen or still being created
    /// (`hooks::one_time`). Losing it leaves a live credential nobody can use.
    OneTimeValue,
}

/// A close the operator asked for that would discard unsaved edits — held on
/// `Session.pending_close` until they answer the one dialog `shell.rs` mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingClose {
    /// One item (a dock chip's ×, or Cmd/Ctrl-W).
    One(u64),
    /// The dock's "Close all".
    All,
}

/// Make a decoded snapshot satisfy the invariants `open_item` maintains for the
/// live set: one entry per `(kind, entity_id)` (the survivor keeps the higher
/// `focused_at`, in the first occurrence's slot), one entry per `id` (the
/// `<For>` key and `close_item`'s target), and at most `MAX_OPEN_ITEMS`
/// entries, dropping the least recently focused. Entries are removed, never
/// sorted: `Vec` order is the dock order `[`/`]` stepping walks. No toast —
/// this repairs a foreign or corrupt snapshot, not an operator action.
fn sanitize_restored(list: Vec<OpenItem>) -> Vec<OpenItem> {
    let mut out: Vec<OpenItem> = Vec::with_capacity(list.len());
    let mut ids = HashSet::new();
    for item in list {
        if let Some(kept) = out
            .iter_mut()
            .find(|it| it.kind == item.kind && it.entity_id == item.entity_id)
        {
            if item.focused_at > kept.focused_at {
                let slot_id = kept.id;
                *kept = OpenItem {
                    id: slot_id,
                    ..item
                };
            }
            continue;
        }
        if !ids.insert(item.id) {
            continue;
        }
        out.push(item);
    }
    while out.len() > MAX_OPEN_ITEMS
        && let Some(pos) = lru_position(&out)
    {
        out.remove(pos);
    }
    out
}

impl Session {
    /// Open `entity_id` into the shared working set and focus it (1-up).
    /// Deduped by `(kind, entity_id)`: re-opening an already-open item just
    /// re-focuses it (and refreshes its chip title, unless the caller only had
    /// the id to offer) instead of stacking a duplicate. Returns the
    /// `OpenItem.id` (existing or freshly minted).
    pub fn open_item(
        &self,
        kind: OpenItemKind,
        entity_id: impl Into<String>,
        title: impl Into<String>,
    ) -> u64 {
        let entity_id = entity_id.into();
        let title = title.into();
        if let Some(existing) = self.is_open(kind, &entity_id) {
            // A deep link or pairing jump knows only the id and passes it as a
            // placeholder title. On a fresh open the pane replaces it once the
            // detail loads; on a re-open the pane is already loaded and never
            // reports again, so the placeholder would stick — and be parked.
            if title != entity_id {
                self.set_open_item_title(existing, title);
            }
            self.focus_item(existing, false);
            return existing;
        }
        let id = self.tick();
        // Cap the working set so it can't grow unbounded. Exactly one item is
        // pushed, so at most one can be over the cap.
        let mut evicted: Option<OpenItem> = None;
        // The cap must not silently throw away a pane the operator was editing:
        // evict the least recently focused item WITHOUT unsaved edits.
        let unsaved = self.dirty_items.get_untracked();
        self.update_open_items(|list| {
            list.push(OpenItem {
                id,
                kind,
                entity_id,
                title,
                focused_at: id,
            });
            if list.len() > MAX_OPEN_ITEMS
                && let Some(pos) = lru_position_sparing(&list[..list.len() - 1], &unsaved)
            {
                evicted = Some(list.remove(pos));
            }
        });
        if let Some(item) = evicted {
            self.forget_dirty(&[item.id]);
            self.shown_items
                .update(|shown| shown.retain(|s| *s != item.id));
            // Dropping the operator's parked reference app with no toast, no
            // cue and no way back is the whole of the complaint — so name what
            // left and offer it straight back. `Info`, not an error: the cap
            // did its job.
            let session = *self;
            let OpenItem {
                kind,
                entity_id,
                title,
                ..
            } = item;
            let message = format!("Open dock is full ({MAX_OPEN_ITEMS}) — closed \"{title}\".");
            self.push_toast(
                ToastKind::Info,
                message,
                Some("Reopen".to_string()),
                Some(std::rc::Rc::new(move || {
                    session.open_item(kind, entity_id.clone(), title.clone());
                })),
            );
        }
        self.focus_item(id, false);
        id
    }

    /// Show `id` in the workspace. `split = false` replaces the shown set (1-up);
    /// `split = true` pins it alongside the current pane for side-by-side
    /// compare, capped at two (drops the oldest pane on overflow).
    ///
    /// Also stamps the item as most-recently-focused, which is what the cap's
    /// eviction reads — and what makes `shown_items.last()` the pane the
    /// operator is reading, for Cmd/Ctrl-W and the dock's `[`/`]` stepping.
    pub fn focus_item(&self, id: u64, split: bool) {
        const MAX_SHOWN: usize = 2;
        // Skip the stamp when `id` is already the most recently focused — the
        // same no-op rule `set_open_item_title` follows, and for the same
        // reason: re-clicking the active chip is routine, and `open_items` is
        // read by every visible list row's "open" highlight.
        let stale = self.open_items.with_untracked(|list| {
            list.iter().max_by_key(|it| it.focused_at).map(|it| it.id) != Some(id)
        });
        if stale {
            let now = self.tick();
            self.update_open_items(|list| {
                if let Some(it) = list.iter_mut().find(|it| it.id == id) {
                    it.focused_at = now;
                }
            });
        }
        self.shown_items.update(|shown| {
            if split {
                if !shown.contains(&id) {
                    shown.push(id);
                }
                while shown.len() > MAX_SHOWN {
                    shown.remove(0);
                }
            } else {
                shown.clear();
                shown.push(id);
            }
        });
    }

    /// Close one open item (and drop it from the shown set if present).
    ///
    /// Unconditional — for callers that already know the pane's edits are moot
    /// (the entity was deleted) or that the operator confirmed. An operator
    /// gesture goes through [`Session::request_close_item`].
    pub fn close_item(&self, id: u64) {
        self.update_open_items(|list| list.retain(|it| it.id != id));
        self.shown_items.update(|shown| shown.retain(|s| *s != id));
        self.forget_dirty(&[id]);
    }

    /// Close `id` on the operator's say-so (a dock chip's ×, Cmd/Ctrl-W): at
    /// once when its pane is clean, otherwise park the close on
    /// `pending_close` so the shell's dialog can ask before the edits go.
    pub fn request_close_item(&self, id: u64) {
        if self.dirty_items.with_untracked(|d| d.contains_key(&id)) {
            self.pending_close.set(Some(PendingClose::One(id)));
        } else {
            self.close_item(id);
        }
    }

    /// "Close all" on the operator's say-so — asks first when any pane holds
    /// unsaved edits.
    pub fn request_close_all_items(&self) {
        if self.dirty_items.with_untracked(|d| !d.is_empty()) {
            self.pending_close.set(Some(PendingClose::All));
        } else {
            self.close_all_items();
        }
    }

    /// The operator chose "Discard" on the pending close.
    pub fn confirm_pending_close(&self) {
        match self.pending_close.get_untracked() {
            Some(PendingClose::One(id)) => self.close_item(id),
            Some(PendingClose::All) => self.close_all_items(),
            None => {}
        }
        self.pending_close.set(None);
    }

    /// Mark (or clear) `id` as holding unsaved edits: [`Self::set_item_unsaved`]
    /// for the common kind.
    pub fn set_item_dirty(&self, id: u64, dirty: bool) {
        self.set_item_unsaved(id, dirty.then_some(Unsaved::Edits));
    }

    /// Record what closing `id` would lose (`None`: nothing). A no-op when
    /// nothing changes, and for an id that is no longer open — a pane's cleanup
    /// can run after its item was closed.
    pub fn set_item_unsaved(&self, id: u64, unsaved: Option<Unsaved>) {
        let open = self
            .open_items
            .with_untracked(|l| l.iter().any(|it| it.id == id));
        let want = unsaved.filter(|_| open);
        if self.dirty_items.with_untracked(|d| d.get(&id).copied()) != want {
            self.dirty_items.update(|d| {
                if let Some(unsaved) = want {
                    d.insert(id, unsaved);
                } else {
                    d.remove(&id);
                }
            });
        }
    }

    /// What the close waiting on `pending_close` would lose, for the words of
    /// the dialog that asks (tracked). The costliest kind when several items
    /// are closing.
    pub fn pending_close_loses(&self) -> Option<Unsaved> {
        let pending = self.pending_close.get()?;
        self.dirty_items.with(|d| match pending {
            PendingClose::One(id) => d.get(&id).copied(),
            PendingClose::All => d.values().max().copied(),
        })
    }

    /// Whether any view is creating or showing a one-time value (tracked). The
    /// holds are reported by `hooks::one_time::use_one_time_value`; the DR
    /// restore keeps its own flag (`TenantScopedUi::dr_unsaved_secrets`).
    pub fn holds_one_time_value(&self) -> bool {
        self.tenant_ui.one_time_holds.with(|h| !h.is_empty())
    }

    /// Whether any open pane holds edits the operator typed and has not saved
    /// (untracked: asked once, at the Sign Out click). A pane that also shows a
    /// one-time value reports only that, the costlier loss.
    pub fn has_unsaved_edits(&self) -> bool {
        self.dirty_items
            .with_untracked(|d| d.values().any(|u| *u == Unsaved::Edits))
    }

    /// Whether any open pane holds unsaved edits — what a restart would lose.
    pub fn has_unsaved_items(&self) -> bool {
        self.dirty_items.with(|d| !d.is_empty())
    }

    fn forget_dirty(&self, ids: &[u64]) {
        if self
            .dirty_items
            .with_untracked(|d| ids.iter().any(|id| d.contains_key(id)))
        {
            self.dirty_items.update(|d| {
                for id in ids {
                    d.remove(id);
                }
            });
        }
    }

    /// Close the entire working set — empties the dock and the workspace. (Tenant
    /// switch does the same via `set_active_tenant`; this is the explicit, in-
    /// tenant "Close all".)
    pub fn close_all_items(&self) {
        self.update_open_items(|list| list.clear());
        self.shown_items.set(Vec::new());
        self.dirty_items.set(HashMap::new());
    }

    /// Close the open item identified by `(kind, entity_id)` — for detail-pane
    /// delete handlers, which know the entity id but not the synthetic open id.
    pub fn close_item_by_entity(&self, kind: OpenItemKind, entity_id: &str) {
        if let Some(id) = self.is_open(kind, entity_id) {
            self.close_item(id);
        }
    }

    /// Refresh an open item's chip label once its detail resolves (no-op if it
    /// was closed meanwhile, or the title is unchanged — so it doesn't needlessly
    /// re-render the dock).
    pub fn set_open_item_title(&self, id: u64, title: String) {
        let changed = self
            .open_items
            .with_untracked(|list| list.iter().any(|it| it.id == id && it.title != title));
        if changed {
            self.update_open_items(|list| {
                if let Some(it) = list.iter_mut().find(|it| it.id == id) {
                    it.title = title;
                }
            });
        }
    }

    /// The open-item id for `(kind, entity_id)` if it's in the working set —
    /// drives the list-row "open" highlight and `open_item` dedupe.
    pub fn is_open(&self, kind: OpenItemKind, entity_id: &str) -> Option<u64> {
        self.open_items.with(|list| {
            list.iter()
                .find(|it| it.kind == kind && it.entity_id == entity_id)
                .map(|it| it.id)
        })
    }

    /// Restore this tenant's parked working set. Called by `set_active_tenant`
    /// **after** it clears the previous tenant's, so the two halves of the
    /// footgun sit together: clear unconditionally, then read back only what
    /// this tenant id stored.
    ///
    /// `shown_items` is deliberately left empty — the dock comes back, the
    /// overlay does not. Launching straight into a detail pane over a list the
    /// operator has not seen yet contradicts the Home landing `set_active_tenant`
    /// just chose.
    ///
    /// The snapshot is not trusted to satisfy the in-memory model: it goes
    /// through [`sanitize_restored`] first (deduped, capped), so a snapshot from
    /// a build with a larger cap, or a hand-edited one, can't leave the dock
    /// stuck over `MAX_OPEN_ITEMS` — `open_item` evicts only one per push.
    pub(super) fn restore_open_items(&self) {
        let Some(key) = self.workspace_key() else {
            return;
        };
        let Some(restored) = store::load(&key)
            .and_then(|raw| serde_json::from_str::<Vec<OpenItem>>(&raw).ok())
            .map(sanitize_restored)
            .filter(|list| !list.is_empty())
        else {
            return;
        };
        // The ids and stamps in a snapshot came from the *previous* launch's
        // `open_seq`, which restarts at 0 — advance the clock past them so a
        // freshly opened item can't mint an id a restored chip already holds
        // (two `<For>` rows with one key, and `close_item` hitting both).
        let high = restored.iter().map(|it| it.focused_at.max(it.id)).max();
        if let Some(high) = high {
            self.open_seq
                .update(|seq| *seq = (*seq).max(high.wrapping_add(1)));
        }
        self.open_items.set(restored);
    }

    /// Next tick of the working set's monotonic clock. One sequence mints ids
    /// *and* stamps focus, so "smallest stamp = least recently touched" holds
    /// across both without a second counter to keep in step.
    fn tick(&self) -> u64 {
        let n = self.open_seq.get_untracked();
        self.open_seq.set(n.wrapping_add(1));
        n
    }

    /// The one write path into `open_items`, so the parked snapshot can't drift
    /// from the signal — the same "make it structural, not vigilant" trade as
    /// `TenantScopedUi::reset`.
    fn update_open_items(&self, f: impl FnOnce(&mut Vec<OpenItem>)) {
        // Before the write: a close disposes that item's pane, and a field
        // still holding focus inside it would blur into a disposed callback
        // (`util::blur_focus_within`). Harmless for an open or a retitle —
        // focus is on the row or chip that asked, outside the workspace.
        #[cfg(target_arch = "wasm32")]
        crate::util::blur_focus_within_selector(".workspace");
        self.open_items.update(f);
        if let Some(key) = self.workspace_key()
            && let Ok(raw) = serde_json::to_string(&self.open_items.get_untracked())
        {
            store::save(&key, &raw);
        }
    }

    /// `localStorage` key for the active tenant's parked working set, or `None`
    /// when signed out (nothing to park, and nothing to read back into).
    /// **Tenant-scoped by construction** — see the module doc.
    fn workspace_key(&self) -> Option<String> {
        self.active_tenant.with_untracked(|t| {
            t.as_ref()
                .map(|t| format!("azapptoolkit:workspace:{}", t.tenant_id))
        })
    }
}

#[cfg(test)]
mod tests {
    // Here rather than in `state::tests`: the snapshot `store` is private to
    // this module, and these tests seed it with a snapshot no in-session write
    // path could produce.
    use super::*;

    fn with_session<R>(f: impl FnOnce(Session) -> R) -> R {
        Owner::new().with(|| {
            provide_session();
            f(use_session())
        })
    }

    fn tenant(id: &str) -> TenantContext {
        TenantContext {
            tenant_id: id.to_string(),
            account_oid: "00000000-0000-0000-0000-000000000001".to_string(),
            username: None,
            display_name: None,
        }
    }

    fn item(id: u64, entity_id: &str, focused_at: u64) -> OpenItem {
        OpenItem {
            id,
            kind: OpenItemKind::AppReg,
            entity_id: entity_id.to_string(),
            title: entity_id.to_string(),
            focused_at,
        }
    }

    fn park(tenant_id: &str, list: &[OpenItem]) {
        let raw = serde_json::to_string(list).unwrap();
        store::save(&format!("azapptoolkit:workspace:{tenant_id}"), &raw);
    }

    fn entities(session: Session) -> Vec<String> {
        session
            .open_items
            .with_untracked(|l| l.iter().map(|it| it.entity_id.clone()).collect())
    }

    #[test]
    fn restore_clamps_an_oversized_snapshot_to_the_cap() {
        with_session(|session| {
            // Nine items (a build with a larger cap, or a hand-edited
            // snapshot); the least recently focused sits mid-dock.
            let snapshot: Vec<OpenItem> = (0..9u64)
                .map(|i| item(i, &format!("app-{i}"), if i == 4 { 0 } else { 10 + i }))
                .collect();
            park("clamp-test", &snapshot);

            session.set_active_tenant(Some(tenant("clamp-test")));

            let expected: Vec<String> = (0..9)
                .filter(|i| *i != 4)
                .map(|i| format!("app-{i}"))
                .collect();
            assert_eq!(
                entities(session),
                expected,
                "clamped to MAX_OPEN_ITEMS by dropping the least recently focused, dock order kept"
            );

            // And the dock is no longer stuck over the cap: a fresh open
            // evicts one and stays at the cap.
            session.open_item(OpenItemKind::AppReg, "app-new", "New");
            session
                .open_items
                .with_untracked(|l| assert_eq!(l.len(), MAX_OPEN_ITEMS));
        });
    }

    #[test]
    fn restore_dedupes_by_kind_and_entity_and_by_id() {
        with_session(|session| {
            park(
                "dedupe-test",
                &[
                    item(1, "app-x", 3),
                    item(2, "app-y", 4),
                    item(5, "app-x", 7),
                    // Same id as the first entry, different entity: a second
                    // `<For>` row with one key, and `close_item` hitting both.
                    item(1, "app-z", 9),
                ],
            );

            session.set_active_tenant(Some(tenant("dedupe-test")));

            session.open_items.with_untracked(|l| {
                assert_eq!(l.len(), 2, "one entry per (kind, entity_id) and per id");
                assert_eq!(l[0].entity_id, "app-x", "survivor keeps the first slot");
                assert_eq!(l[0].focused_at, 7, "survivor is the more recently focused");
                assert_eq!(l[1].entity_id, "app-y");
                let mut ids: Vec<u64> = l.iter().map(|it| it.id).collect();
                ids.dedup();
                assert_eq!(ids.len(), 2, "ids stay unique");
            });
        });
    }
}
