# In-app Guides page — design

Date: 2026-12-16. Status: approved.

## Context

The app has no guidance beyond "What's new" and the shortcuts sheet, and useful flows are hard to
discover (comparing two apps needs a Cmd/Ctrl-click on a dock chip). The goal: a user opens **Guides**,
picks a common task, and follows numbered steps that name the real buttons and jump to the right page.

## Approaches considered

- **A. Guided tour**: a docked panel highlights controls and tracks progress. The most hands-on, but it
  needs simulated changes in the web demo and ties tours to the markup of every screen.
- **B. Written guides inside the app, with "Take me there" buttons. Picked by the user.**
- **C. Markdown docs in the repo only.** Can't link into the app, and most users would never find them.

Non-goals: highlighting, progress tracking, simulated demo changes, screenshots (they go stale).

## What the user sees

- A new **Help** group at the bottom of the left nav with one row, **Guides**. Global search also finds it
  ("guide", "tutorial", "how to", "walkthrough").
- The page opens on a card grid: title, one-line summary, and a badge, **Read-only** or
  **Makes changes**.
- Opening a card shows the guide, with an **All guides** button back:

```
< All guides
Limit an app to specific mailboxes                 [Makes changes]
Why: mail permissions reach every mailbox unless you scope them.
You need: Exchange mailbox scoping (RBAC for Applications) ...
1. Open App Registrations and pick the app.        [Take me there]
2. On the API permissions tab, choose Grant access.
3. ...
Check it worked: ...                               [Open Permission Tester]
```

- The open guide is still there when the user comes back from another page (pages stay mounted).
- The wizards are dialogs, so a guide can't be read while one is open. Each guide therefore describes a
  whole wizard in consecutive steps and says which button makes the change.

## The guides

Draft flows below; confirm each against the running app before finalising the wording.

| Guide | Flow | Badge |
|---|---|---|
| Limit an app to specific mailboxes | App Registrations → app → **API permissions** → **Grant access** → pick only mailbox permissions → **Next** → **Specific mailboxes** → **Add mailboxes** → **Next** → review → **Grant access**. Warn: this removes the app's matching org-wide grant; Exchange can take about 2 hours. Check: **Permission Tester**, **Exchange mailbox** | Makes changes |
| Limit an app to specific SharePoint sites | Same wizard with only `Sites.*` permissions → **Specific sites** → site URLs, read or write → review → **Grant access**. Same org-wide removal warning. Check: **Permission Tester**, **SharePoint resource** | Makes changes |
| Set up single sign-on | Enterprise Applications → **New application** → **Create your own application** → SAML or OIDC, name → Entity ID + Reply URL (or redirect URIs) → **Create** → save the values (an OIDC secret is shown once) → **Open application** → **Access** tab to assign users. Mentions the gallery route | Makes changes |
| Compare two apps side by side | Open the first app, go back, open the second, then Cmd/Ctrl-click the first one's chip in the bottom dock. Works across app registrations, enterprise apps and managed identities. Covers returning to one pane | Read-only |
| Run an audit and fix a finding | Security → **Run audit** → open a group in **Findings** → read the detail → the row's fix, or **Open** to handle it by hand → re-run | Makes changes |
| Replace an expiring secret | Security → **Credential expiry** → **Open** → **+ New secret** → copy the value now (shown once) → update the workload → check **Last used** → **Remove** the old one. Mentions **Rotate into Key Vault…** | Makes changes |
| Find out who can reach a mailbox or site | Resource Access → **Mailboxes** → **Check mailbox**, or **Sites** → **Scan sites**; then **Permission Tester** for one app | Read-only |
| Back up the tenant and preview a restore | Disaster Recovery → **Back up this tenant** → **Save backup file…** → **Load backup file…** → read the plan and stop there. Secrets are not in the file | Read-only |

## Implementation

Branch `feat/guides-page`. First commit the approved design as
`docs/superpowers/specs/2026-12-16-guides-page-design.md` (repo convention).

1. **Content**: new `apps/desktop/web-rs/src/views/guides_view/content.rs`, plain `const` data:
   - `Guide { title, summary, why, needs, makes_changes, steps, check }` and
     `Step { text, link: Option<Link> }`, with `Link { label, go: fn(Session) }`.
   - `go` only calls existing `Session` helpers in `state/navigation.rs` (`set_view`, `open_security`,
     `open_credentials_with_facet`, `open_resource_access`, `open_new_app_chooser` after `set_view`).
   - `needs` holds capability keys (`exchange_rbac`, `sharepoint_sites_selected`, `app_registrations`,
     …) resolved through `azapptoolkit_core::capabilities::capability`, so roles aren't written twice.
     Reuse `components/requires_role.rs` if its output fits.
   - On-screen labels in the text are marked `**label**`; a small helper renders them as `<strong>`.
     The Cmd/Ctrl-click wording comes from `util::accel_click()`, not a literal.
2. **View**: new `views/guides_view/mod.rs`. A local `RwSignal<Option<usize>>` picks grid or guide (the
   page stays mounted, so no `Session` field). Use `SectionHeader`, `Button`, `Badge`, `Callout` (for the
   "this changes your tenant" warning) and an `<ol>`. Move focus to the guide heading on open and back to
   the card on return.
3. **Wiring**: follow how `ActiveView::DisasterRecovery` is wired:
   - `state/mod.rs`: `ActiveView::Guides`, section "Help", title "Guides".
   - `lib.rs`: a `keep_alive` entry. `views/mod.rs`: the module.
   - `views/shell.rs`: the "Help" nav group and row; add the view and group to its two unit tests.
   - `components/icon.rs`: a `BookOpen` icon.
   - `components/global_search.rs`: one `Destination`. Use help words only as keywords, not "sso" or
     "mailbox", which would push real pages out of the two-row keyword limit.
4. **Styles**: a few `.guide-*` rules in `styles.css` using existing tokens; an auto-fit grid, and no
   container queries.
5. **Docs**: one `### Added` line in `CHANGELOG.md`, a short README mention, and a paragraph in
   `docs/architecture/frontend-workspace.md` on adding a guide and the label test.

No backend command, IPC, cache or dependency changes, so no new demo fixtures. The page also works in
the web demo, where the existing banner already says changes are disabled.

## Tests

- **Labels can't go stale**: a native test, `web-rs/tests/guide_labels.rs`, takes every `**label**` in
  `content.rs` and requires it as a string literal elsewhere in `src/`, excluding comments and the guides
  themselves. Renaming a button then fails `just web-test` until the guide is updated.
- **Content unit tests**: titles are unique, every guide has steps and a check, every `needs` key
  resolves, and `**` markers are balanced.
- **Browser tests**: new `tests/gui/guides.rs` in shard 4. All eight cards render, a card opens its guide,
  **All guides** returns, and a "Take me there" button changes `session.view`. Extend the nav-section
  test in `tests/gui/shell.rs` with "Help".

## Verification

1. `just verify`, then `just web-itest-size` (shard 4 must stay under its ceiling).
2. `just web-build-pages /`, then walk all eight guides in the demo: every label is where the guide says,
   and every button lands on the right page. Check 900 px and wide windows, light and dark.
3. The demo refuses changes, so it can't prove what happens after the final click. Check that wording
   against the code, and list anything that still needs a real tenant.

Nothing is merged or released as part of this plan; landing goes through `/land` when asked.
