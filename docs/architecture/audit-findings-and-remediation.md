# Security audit: scoring, findings & remediation

Deep-dive companion to the audit gotchas in [AGENTS.md](../../AGENTS.md). Read this before editing
`azapptoolkit-core::audit`, `commands::audit`, `commands::remediation`, `commands::bulk`, the
`ScopeWizard`, or the Security workbench's findings/filters. The scoping mechanisms the audit reasons
about are in [exchange-scoping.md](./exchange-scoping.md) and
[sharepoint-selected.md](./sharepoint-selected.md).

## Rule catalog

`score_application` folds the numbered rules in this order (helpers in `audit/scoring.rs`, markers
in `audit::issue`, finding keys in `audit/finding.rs`, weights in `audit/permissions.rs`). A rule
that is "advisory" adds issues/recommendations but no score. Provenance says only what the code or
tests cite — the legacy PowerShell module is not vendored here (see `audit/mod.rs`).

| Rule | Helper | Score | Issue marker | Finding key | Fix | Provenance |
|---|---|---|---|---|---|---|
| 21 | `rule_disabled_by_microsoft` | +15 flat (folded **first**, despite the number: alone it reaches High) | `DISABLED_BY_MICROSOFT` | `disabled_by_microsoft` | — (delete/disable is admin-judged) | net-new |
| 22 | `apply_service_principal_risk` (runner post-pass, **before** the unused post-pass) | +20 flat (alone it reaches High; stacks any other finding to Critical) | `RISKY_SERVICE_PRINCIPAL` | `risky_service_principal` | `DisableSignIn`, never on a managed identity (shared with the unused post-pass — deduped to one per row) | net-new |
| 1 | `rule_app_permission_risk` | +25 per tier-0 grant (`TIER0_APP_PERMISSIONS`: one alone is Critical, scored INSTEAD of high — the lists are disjoint); +10 per org-wide high-risk grant (+3 if mailbox-confined) | `HIGH_RISK_APP_PERMS` (the tier-0 line carries it too, worded "tier-0 (a direct path to Global Administrator)") | `high_risk_perms` | — | `Constants.ps1:104-115`; the tier-0 tier is net-new (three of its entries are promoted ported high entries); net-new entries marked in `permissions.rs` |
| 2 | same | +5 per org-wide medium-risk grant (+2 if confined) | none | — | — | `Constants.ps1:123-130`; net-new entries marked |
| 3 | `rule_admin_consent` | +5 flat | none | — | — | not cited |
| 4 | `rule_sp_disabled` | +2 | none | — | — | not cited |
| 5 / 6 | `rule_credentials` | +8 all expired / +4 mixed | none (structured `credential_status`) | `expired` | `RemoveExpiredCredentials` | not cited |
| 7 | same | +3 flat (secrets and certificates) — lifetime past 365 days in WHOLE days with one day of grace (`> 366`), so a one-year credential backdated an hour or spanning 29 February is not long-lived; a credential with a start but no end date is | none | — | — | `Credential-Analysis.ps1:169` (whole-day grace and no-end-date are net-new) |
| 8 / 9 | same | +3 all expiring / +2 mixed (only when none expired) | none | — | — | threshold `Constants.ps1:202` |
| 10 | `rule_stale_app` | +2 (older than `STALE_APP_DAYS`) | none | — | — | `MaxAuditHistoryDays` in `Constants.ps1` |
| 11 | `rule_mailbox_advisory` | advisory | `ORG_WIDE_MAILBOX`, `LEGACY_MAILBOX_POLICY`, `UNSCOPABLE_LEGACY_MAILBOX`, `UNCONFINABLE_MAILBOX`, `SCOPED_VIA_RBAC` (contains) | `orgwide_mailbox`, `legacy_mailbox_scope`, `unscopable_legacy_mailbox`, `unconfinable_orgwide`, `scoped_mailbox` | `ScopeMailboxAccess`, `MigrateApplicationAccessPolicy` | `Resource-Analysis.ps1::Add-ExchangePermissionAnalysis` |
| 12 | `rule_sharepoint_advisory` | advisory | `ORG_WIDE_SHAREPOINT`, `UNCONFINABLE_SHAREPOINT`, `ORG_WIDE_FILES`, `SCOPED_SHAREPOINT` | `orgwide_sharepoint`, `unconfinable_orgwide`, `orgwide_files`, `scoped_sites` | `ScopeSharePointAccess` (Sites only — the Files advisory has no fix) | not cited |
| 13 | `rule_high_risk_delegated` | advisory | `HIGH_RISK_DELEGATED_PERMS` | `high_risk_delegated` | — | list `Constants.ps1:104-130`; the broad-prefix half (`is_risky_delegated_scope`, every Selected scope excluded) is net-new |
| 23 | `rule_granted_undeclared` | advisory (the grants themselves are weighted by Rules 1/2 — the runner merges them into `app_role_grants`) | `GRANTED_NOT_DECLARED` | `granted_undeclared` | — (revoking a deliberate grant is admin-judged) | net-new |
| 24 | `rule_unscopable_privileged` (+ the runner's `apply_network_locks` post-pass) | advisory (the grants are weighted by Rules 1/2) | `UNSCOPABLE_PRIVILEGED` (structured `unscopable_grants`) | `unscopable_privileged` | — (removing a permission is admin-judged) | net-new; see [No built-in scoping](#no-built-in-scoping-rule-24) |
| 25 | the runner's `apply_grant_expiries_with` post-pass (names from `resolve_expiry_names`) | advisory | `GRANT_EXPIRED` (structured `expired_grants`) | `expired_grants` | `RevokeExpiredGrants` → `remediate_revoke_expired_grants` | net-new; see [Expiring grants](#expiring-grants-b3) |
| 26 | `rule_directory_write` (+ the runner's `prefetch_directory_roles`) | advisory for the org-wide line; the limited line scores `PTS_SCOPED_HIGH_RISK_DIRECTORY` (3) per role | `ORG_WIDE_DIRECTORY_WRITE` / `SCOPED_DIRECTORY_WRITE` | `orgwide_directory_write` / `scoped_directory_write` (healthy) | `ScopeDirectoryWrite` → `scope_directory_write` | net-new; see [Admin-unit scoping](#admin-unit-scoping-c1) |
| 27 | `rule_privileged_directory_roles` (roles from `prefetch_directory_roles`) | per role held tenant-wide: +25 tier 0, +10 other write role, +5 read-only (`PRIVILEGED_DIRECTORY_ROLES`) | `PRIVILEGED_DIRECTORY_ROLES` | `privileged_directory_roles` | — (removing a role is admin-judged) | net-new; see [Tenant-wide admin roles](#tenant-wide-admin-roles-rule-27) |
| 29 | `rule_unit_limited_admin_roles` (same roles) | per role held over admin units only, once however many units: +10 tier 0 (`PTS_HIGH_RISK_APP_PERM`), +3 other write role (`PTS_SCOPED_HIGH_RISK_DIRECTORY`) | `UNIT_LIMITED_ADMIN_ROLES` | `unit_limited_admin_roles` | — (removing a role is admin-judged) | net-new; see [Admin roles over an admin unit](#admin-roles-over-an-admin-unit-rule-29) |
| 28 | `apply_direct_sp_credentials` (runner post-pass; holders from `direct_sp_credentials`) | +10 once per principal (`PTS_DIRECT_SP_CREDENTIAL`), however many credentials | `DIRECT_SP_CREDENTIALS` | `direct_sp_credentials` | — (what signs in with one is admin-judged) | net-new; see [Credentials on the service principal](#credentials-on-the-service-principal-rule-28) |
| 14 | `rule_app_hygiene` | advisory | `NO_OWNERS`, `SINGLE_OWNER` | `ownership` | `AddOwner` | not cited |
| 15–17 | same | advisory | `INSTANCE_LOCK_DISABLED`, `PUBLIC_CLIENT_CREDENTIALS`, `PREFER_CERT_OVER_SECRET` | — | — | net-new (tests' "Tier-2 advisory rules") |
| 18 | `rule_redundant_permissions` | advisory (the narrower grant keeps its Rule 1/2 weight) | `REDUNDANT_APP_PERMS` | `redundant_perms` | `RemoveRedundantPermissions` | not cited |
| 19 / 20 | `rule_external_exposure` | +3 audience / +2 unverified publisher | `MULTITENANT_AUDIENCE`, `UNVERIFIED_PUBLISHER` | `external_exposure` | — | not cited |
| — | `rule_downgrade_pointers` | recommendation only | none | — | — (Downgrade… is admin-judged) | not cited |
| runner | `unused_app_advisory` (sign-in post-pass) | advisory | none (structured `unused`) | `unused` | `DisableSignIn` | net-new |
| runner | `unused_credential_advisory` (credential-usage post-pass, **Application rows only**) | advisory | `UNUSED_CREDENTIAL` | `unused_credential` | — (removing a credential is admin-judged) | net-new |
| per-app | `secret_lifetime_advisory` (against the app-management policy cap, **Application rows only**) | recommendation only (no marker, key or score) | none | — | — | net-new (rides beside the Rule 7 floor; no ranking change) |

Risk levels: Critical ≥ 25, High ≥ 15, Medium ≥ 8 (`Constants.ps1:207-213`).

**Tier-0 vs high.** `TIER0_APP_PERMISSIONS` holds the grants that are, alone, a path to Global
Administrator or tenant takeover (PIM and role writes, `AppRoleAssignment.ReadWrite.All`,
`Application.ReadWrite.All`, `Policy.ReadWrite.PermissionGrant` / `.ConditionalAccess`,
`Domain.ReadWrite.All`, `Domain-InternalFederation.ReadWrite.All`, which can swap a federated
domain's signing certificate, and `UserAuthenticationMethod.ReadWrite.All`). The federation one is the
exception to "alone": its path is known only on a tenant that already has a federated domain, and it
is tier 0 to match the admin roles with the same path. Borderline values stay in the high list with
the reason written on the constant — `Directory.ReadWrite.All` and the
user/group writers can't touch role membership (their remaining path detours through Azure RBAC on
an ordinary group), `Application.ReadWrite.OwnedBy` is limited to owned apps, and the rest need a
precondition or another grant. `risk_level_for_app_permission` answers `Critical` for tier-0, so the
per-permission badge reads "Tier-0"; the consent-grants view folds it into its `high` facet.

**Granted, not just declared (Rule 23).** An app registration is scored on what its SP *holds*:
`score_one` merges the SP's granted roles from the run's tenant-wide matrices
(`ScoreCtx::granted_roles_by_sp` — Graph plus Office 365 Exchange Online and SharePoint Online,
each carrying its resource) into `app_role_grants` via the pure `merge_granted_roles`, before the
mailbox-scope probe and every rule. The undeclared ones also land in
`AppPermissions::undeclared_grants`, which drives the Rule 23 advisory naming each with its
resource. Undeclared grants are **scored only**: Rules 11/12/18 and the downgrade pointers read
`AppPermissions::declared_view()` (undeclared grants taken back out), because their Fixes
re-plan from the live manifest — an undeclared grant there offered a Remove-redundant Fix that
removed nothing, or a Scope Fix that refused (`no_scopable_permission`) or scoped the declared half
while the undeclared org-wide grant kept its reach. Rule 23's revoke-or-declare advice is their
one home. A grant on a declared resource whose permission index failed to resolve is merged for
scoring but never labelled undeclared (its declarations were what failed — the run already
carries `PermissionResolution`).

SP-only rows run
Rules 1–4, 11–13, 21–22, 24, 26–27 and 29 plus the risky-SP, direct-credential (28) and sign-in
post-passes (not the credential-usage one, which judges an app registration's credentials; see
[SP-only principals](#sp-only-principals-in-the-audit-no-local-application)).

## Scope-aware audit risk

Mail/calendar/contacts application permissions are scopable via Exchange RBAC for Applications, so
their *effective* risk depends on whether they're confined to specific mailboxes.
The two-resource permission mapping, the legacy-AAP migration and the Exchange grant core are in
[exchange-scoping.md](./exchange-scoping.md).

**The `mail_scopes` map.** `score_application` reads `AppPermissions.mail_scopes` (a
`value → MailPermissionScope` map in `azapptoolkit-core::audit`): a permission confirmed `Scoped`
earns a reduced weight (high 10→3, medium 5→2) and a positive Rule-11 note instead of the org-wide
advisory. An **empty** map (the default) means scoping wasn't resolved — every mail permission
scores at its full org-wide weight, i.e. byte-for-byte the pre-scope behavior, so the non-mail
rules keep PowerShell parity.

**Unresolved scoping is said, not hidden (`mailbox_scoping_resolved`).** The degrade below never
under-reports, but it leaves apps Exchange already confines listed under "Org-wide mailbox
access" with a Scope fix that needs the same Exchange access. So the run records
`AuditRunResult.mailbox_scoping_resolved = false` when there was no Exchange client, the legacy
AAP read failed (`prefetch_legacy_access_policies` reports it), or any app declaring a scopable
mail permission went unprobed (the breaker was open or its probe failed — `ScoreCtx`'s
`mail_scoping_unresolved`). It is **not** a `degraded` gap: the fallback over-reports, so the run
is still cached (the sign-in-report precedent) and `is_complete()` ignores it — but the flag rides
the cache entry (`CachedAuditRun`), the export coverage and every export format, and the one
sentence `dto::audit::MAILBOX_SCOPING_UNRESOLVED` is shared by the export's coverage notes and the
Callout on the org-wide mailbox group.

**Bulk vs. detail resolution.** `run_audit` resolves the map on **every** run (best-effort — it
degrades to the empty-map org-wide scoring when the signed-in user lacks Exchange-admin rights, so
no toggle is needed). The resolver (`commands::exchange::resolve_mail_scopes`, authoritative via
`Test-ServicePrincipalAuthorization`) **returns `Result`**:

- The bulk-audit caller (`enrich == false`) swallows any error (empty map → scored org-wide,
  never under-reported). An **auth** failure (401/403) additionally trips a run-wide circuit
  breaker — it would recur for every remaining mail app, each a doomed 1-5s cmdlet POST — so the
  rest of the run skips the probes; scoring is identical to the swallowed-error path, and the
  next run probes afresh ("resolved on every run" still holds).
- The per-app detail commands (`get_mail_permission_scopes` / `get_mail_scopes_for_principal`,
  `enrich == true`) instead *resolve* most probe failures rather than propagating them: a
  **missing-principal** error (a managed identity — or any SP never registered in Exchange RBAC —
  isn't in Exchange's SP store, so the cmdlet can't resolve it) means the SP has no RBAC scope ⇒
  `OrgWide`, unless a `RestrictAccess` legacy AAP confines it ⇒
  `Scoped { LegacyApplicationAccessPolicy }`. Only a *genuine* 403/consent failure (the user holds
  the Entra Exchange-Admin role but lacks the effective EXO "Role Management" RBAC role — see
  `ExchangeError::ui_hint`) **propagates**, so the UI shows the reason + a "Grant consent / Retry"
  affordance (the app-reg Permissions tab **and** the MI detail view) instead of silently painting
  every row "Unknown".

**Org-wide-grant reconciliation.** `Test-ServicePrincipalAuthorization` sees **only the Exchange
RBAC layer** — it deliberately excludes app-role grants made in Entra. A scoped RBAC verdict
coexisting with an un-stripped org-wide Entra grant still reaches every mailbox, so verdicts are
reconciled against `held_orgwide_mail_grants` (`reconcile_orgwide_grant` in
`commands::exchange`): scoped-RBAC + surviving org-wide grant ⇒ `OrgWide`. The one exemption is a
legacy AAP, which genuinely confines an org-wide grant. This is what catches "scope created but
org-wide grant never removed".

**Legacy Application Access Policies (AAP).** The detail path resolves the legacy AAP up front
(`enrich`-gated, so the *per-app probe* never pays the extra call) — keyed only on appId via an
independent cmdlet, so it overrides an org-wide RBAC verdict **and** answers when the probe itself
errors (the MI case, where the old code propagated before the AAP was ever read) — in both cases
only for the `aap_confinable` permissions (see exchange-scoping.md). A
`RestrictAccess` AAP yields `Scoped { mechanism: LegacyApplicationAccessPolicy }` (`DenyAccess` is
a blocklist → still org-wide). The missing-principal→`OrgWide` vs. propagate decision is the pure
`scope_from_rbac_error`, with `ExchangeError::is_missing_object` distinguishing the two failure
modes. `MailPermissionScope::Scoped` carries a `ScopeMechanism`
(`Rbac` | `LegacyApplicationAccessPolicy`) so the badge can label legacy scopes and nudge
migration.

**The audit gets the same verdict from ONE tenant-wide read, not N per-app ones.** A policy gates a
whole application, so `Get-ApplicationAccessPolicy` answers for every app in the tenant at once:
`run_audit` fetches it alongside its other tenant-wide reads (`prefetch_legacy_access_policies`,
best-effort — Exchange unavailable ⇒ empty map ⇒ today's org-wide scoring) and folds it in with the
pure `apply_legacy_policy_verdict`. Three invariants:

- **It is applied by the caller, after `resolve_mail_scopes_audit_cached`**, so that cache keeps
  holding the *pure RBAC* verdict and the audit's cache warmth still can't leak into the Permissions
  tab's (the reason the two use separate keys in the first place).
- **It fills `OrgWide` and *missing* verdicts, never a `Scoped { Rbac }` one, and only for a grant
  a policy could govern** (`is_aap_confinable_permission`, resource-aware) — an app that already
  migrated keeps its RBAC verdict, and an RBAC-only grant (`MailboxItem.*`, `Mail-Advanced.*`, …) on a
  policy-confined app stays org-wide at full weight. Filling a missing verdict is the same call `scope_from_rbac_error`
  makes: a policy keyed on this exact appId is stronger evidence than a probe that failed or never ran
  (breaker open, Exchange down, MI absent from the Exchange SP store), which is why it is applied
  *outside* the per-app Exchange block.
- **Phase 2 (SP-only rows) gets it too, and only it.** Their RBAC verdict is deliberately never
  resolved (a held mail value there IS an un-stripped org-wide grant, and grant ∪ RBAC is always
  org-wide), but an AAP *does* constrain that Entra grant — so a confined foreign app / managed
  identity would otherwise be reported org-wide.

Rule 11 then splits its scoped bucket by mechanism (`AppPermissions::scope_mechanism`, the single
read of `mail_scopes`): RBAC keeps the positive `SCOPED_VIA_RBAC` advisory, legacy gets
`issue::LEGACY_MAILBOX_POLICY` plus the `MigrateApplicationAccessPolicy` remediation. **Rules 1 & 2
split the same way** (`push_scoped_risk_issue`) — the score is identical (both mechanisms genuinely
confine, so both earn the reduced weight), but the *wording* must differ: that advisory also carries
`SCOPED_VIA_RBAC`, and the UI matches it mid-string to fill the **healthy** "Mailbox access scoped"
group. Emitting it for a legacy policy files the row under a positive signal and buries the
migration finding raised for the very same permission.

## The scope registry + the mechanism-dispatched wizard

Scoping is a **family of independent authorities**, unified behind one classifier and one UI shell:

- **Registry** (`azapptoolkit-core::scoping`): `ScopeKind` (Exchange / SharePoint / SharePointItem,
  room to grow) + `scope_kind_for(resource, value) -> Option<ScopeKind>` (the single, resource-aware
  "what mechanism, if any?" decision) + metadata (`capability_key` / `admin_applicable`).
  `admin_applicable() == false` is reserved as the seam for future owner-consented mechanisms
  (Teams/Chat RSC), where the UI should render guidance instead of an apply — **the wizard does not
  read it yet**, so a mechanism that returns `false` must wire that in first.
- **Wizard** (`web-rs/components/scope_wizard.rs`) — the single **"Grant access"** button on every
  principal's Permissions surface. It **subsumes the old inline "Add permission" picker** — there is
  no separate single-grant picker. Uniform shell: **select permissions → choose access → review &
  grant**. Step 1 is the **full live catalog** (the reusable multi-select `PermissionPicker`, every
  resource + Application/Delegated; **`ApplicationOnly` for a bare SP**, whose org-wide grant is
  app-role-only) used as a cart — the wizard owns `selected: Vec<PickerSelection>` and the picker
  emits toggles. `mechanism` is `Some(kind)` only when the cart is non-empty *and* every item is an
  Application permission mapping to the **same** `ScopeKind`; delegated / mixed / non-scopable ⇒
  `None` ⇒ org-wide only. Step 2 **dispatches the target panel and the apply by `ScopeKind`**.
  **One mechanism per run**; a held org-wide row's **"Scope…"** opens it *pre-seeded* with the full
  `PickerSelection`. The de-emphasized **org-wide** path falls back to `grant_single_permission` per
  item (app reg) / `grant_managed_identity_permission` grouped by resource (bare SP).

Per-mechanism apply (each does grant-before-strip, so a failure never strands the principal):

- **Exchange** — declare-only: `declare_app_permission` per permission using the cart's id
  (manifest only, **no** runtime grant) then `grant_exchange_mailbox_access(Some([…]))` /
  `grant_managed_identity_scoped_exchange_access` with `remove_unscoped=true` and
  `permissions_picked=true` (the wizard only; the audit's Fix leaves it unset). RBAC for
  Applications authorizes independently of the Entra grant — reach is the **union**, so leaving an
  org-wide Entra grant in place defeats the scoping. Targets: `ManagedScopeGroupPanel` (mailbox
  group membership) or existing groups.
- **SharePoint** — `commands::sharepoint::convert_site_access_to_selected` (works for an app SP *and*
  an MI — caller passes the SP object id + app id): grant `Sites.Selected` (idempotent) → grant
  per-site access, once per site → **only if ≥1 site grant landed** strip Graph's broad `Sites.*`
  grant (`should_remove_orgwide`) → report any org-wide SharePoint reach still held (a SharePoint
  Online `Sites.*`, a Graph `Files.*.All`) as a "Scoping is NOT effective" warning, which keeps the
  audit Fix open and the wizard on its review step (see
  [sharepoint-selected.md](./sharepoint-selected.md#what-the-sitesselected-conversion-reports)).
  Targets: `SiteSelectionPanel` (site URLs + read/write). Graph has **no reverse `appId → sites`
  lookup**, so the site URL(s) are user-supplied.
- **SharePoint item** — `commands::sharepoint::grant_selected_item_access`: grant the Selected
  appRole (idempotent) → resolve each target URL → reject any whose level the scope cannot reach →
  grant per resource. Strips nothing (see [sharepoint-selected.md](./sharepoint-selected.md#the-selected-family-is-four-levels-not-one)). Targets: `ItemSelectionPanel`, which resolves each
  URL as you type and renders what it found, so a level mismatch is a correctable typo rather than a
  post-hoc warning. The cart must be level-**homogeneous** as well as mechanism-homogeneous:
  `Lists.*` and `Files.*` address different securables, so a cart holding both has no single target
  panel and falls back to org-wide, exactly as a mixed-mechanism cart does.

Graph appRole id↔value resolution lives in `commands::graph_roles::graph_role_index` (shared by
exchange + sharepoint); SharePoint org-wide detection is name-based (`is_sharepoint_orgwide`, defined
once in `azapptoolkit-core::scoping`). Org-wide **Files** reach is the opposite shape — an explicit
two-value list (`is_files_orgwide_permission` / `FILES_ORGWIDE_PERMISSIONS`, also in `scoping`) —
because the `Files.` family contains scopes that are *not* tenant-wide file reach
(`Files.SelectedOperations.Selected`, app-folder scopes), so a prefix rule would misclassify them.

**To teach the app a new mechanism**, touch:

1. **Core** — the `ScopeKind` variant, its arms in `capability_key` / `admin_applicable`, its
   predicate in `scope_kind_for`, and a capabilities-catalog entry for its key.
2. **Wizard** — the `ScopeMode` variant(s) and the `mode_options` row(s). The first row is the
   mechanism's default; org-wide is appended for every mechanism, so no choice is a one-way door.
   Everything that describes or runs the grant reads `effective_mode`, which forces org-wide when
   the cart has no mechanism.
3. **Compiler-enforced** — every per-mechanism branch in `scope_wizard.rs` is an exhaustive match
   with no `_` arm, so the compiler then demands `mode_panel` (the target panel), the `Plan` arm in
   `run_apply`, `consent_scope`, and `targets_label` / `review_targets` / `strip_warning` /
   `review_line`.
4. **Not compiler-checked** — the step-2 "can't be scoped together" hint and the step-1 intro copy;
   mechanism-specific cart state in `anchor` / `reset` (like the SharePoint read/write default);
   and the per-row "Scope…" entry gates `permissions_tab::row_scope_kind` and
   `held_permissions_panel::is_held_scopable`.

**Discoverability**: the enterprise-app and managed-identity Permissions tabs render the shared
`OrgwideScopeCallout` (`web-rs/components/orgwide_scope_callout.rs`) above the held-permissions
table when the principal holds org-wide access — a scopable mail value whose verdict is not
`Scoped` (unresolved counts, never-under-report) or any broad `Sites.*`. It names the values and
its "Scope…" opens the wizard pre-seeded to the first one, same contract as a held row's "Scope…".
This is the front door for scoping a **foreign-tenant** enterprise app (no local app registration
⇒ no App Registrations surface, and the scoping sections only render further down the tab).

## Audit remediations (one-click "Fix")

Only for findings whose fix maps to a **safe, existing** mutation. Add a `RemediationKind` variant
in `azapptoolkit-core::audit` and populate a `RemediationAction` in `score_application` from the
same data the issue uses (so the button appears exactly when the finding does). Each kind maps 1:1
to a `commands/remediation.rs` handler that **re-resolves live state** before acting — the audit
snapshot is advisory, never the source of truth for what gets mutated (e.g. remove-expired
recomputes the expired set from a fresh `get_application` using the *same* whole-day rule the
scorer uses — `azapptoolkit_core::audit::is_expired`, the single definition shared by the scorer,
the one-click remediation, the per-app `remove_expired_passwords`, and the bulk sweep, so no
removal path can delete a credential the audit never flagged).

On success the command busts caches (`invalidate_app_lists`) — and, unlike most mutations, a
**partial** success still invalidates, because credentials were really removed. The audit view's
`result` signal is a snapshot; drop **the kind that just succeeded** from the item's `remediations`
(that button gone) and re-run for fresh scores. Only that kind: `AuditController::on_remediated`
takes `(object_id, RemediationKind)` and `retain`s the rest, because one item routinely carries a
fix per rule it tripped and the others are still unfixed.

**What a row renders is a property of the surface, not the item.** An `AuditItem` carries every
remediation the scorer attached and is listed under every finding group it matches, so
`AuditRowActions` takes a `section: Option<&'static GroupSpec>` — the Findings pane passes the
group's spec, the All-apps pane passes nothing (not grouped by rule). It decides two things:

- **Which Fixes show** — `groups::group_remediation_kinds(spec.key)`, that section's rule only
  (advisory and Healthy groups own none, so their rows are "Open"-only); no section ⇒ every fix.
  A new `RemediationKind` must be claimed by exactly one group key;
  `every_remediation_kind_is_owned_by_exactly_one_group` fails until it is. Without this, one
  section rendered another's button — and firing it cleared the section's own Fix.
- **Where "Open" lands** — `GroupSpec::tab`, so the deep-link opens the tab where *this* finding
  is acted on. `row::scan_item_for_tab` (the item-wide scan) is the no-section fallback only: it
  ranks a scoping finding above a credential one, so an app tripping both opened on Permissions
  even from the Expired-credentials section. `target_tab` then clamps managed identities to
  Overview/Permissions — their pane has no Owners or Credentials tab, and an unmatched deep-link
  renders an empty tab body rather than failing loudly.

Two kinds vary the pattern:

- **`AddOwner`** (Rule 14 ownership gap) has **no dedicated handler** — the guided user-picker
  modal (`views/dialogs/add_owner.rs`) calls the existing `add_application_owner`, which already
  busts the detail + audit caches. Safe because it's purely additive. `build_remediations` takes
  the owner count (`app.owners.as_ref().map(Vec::len)` — the same data Rule 14 keys off); `None`
  (owners not fetched, incl. every SP-only row) attaches nothing.
- **`MigrateApplicationAccessPolicy`** (Rule 11's legacy bucket) also has **no dedicated handler**:
  the modal (`views/dialogs/migrate_legacy_scope.rs`) drives the existing
  `migrate_application_access_policies` command scoped to one app, which already re-resolves every
  input live and carries the three guards in [exchange-scoping.md](./exchange-scoping.md#migrating-a-legacy-application-access-policy). Two consequences to preserve: it is keyed on the
  **appId** (a policy names an application, not a directory object) and works from *granted* roles,
  so it needs **no `ScopeFixTarget` split** — one call serves an app registration, a foreign
  enterprise app and an MI alike; and it is **plan-first** — opening the modal runs the dry run and
  the commit stays disabled until that plan returns, because the fail-closed outcomes (scope left on
  the legacy group, policy kept) are only visible there. Both surfaces render the report through
  `components::aap_migration_report::AapMigrationReportView`, whose one job is that a `partial`
  status never reads as success. The command busts `invalidate_app_detail_state` on a **non-dry** run
  that attempted any app (partial included — the grants really were removed, and no list row
  changes); a dry run busts nothing.
- **`DisableSignIn`** is attached by **two runner post-passes**, deduped to one Fix per row: the
  risky-SP pass (`apply_service_principal_risk`) attaches it first for a risky *enabled* principal,
  and the sign-in pass (`unused` app) skips when that already happened — or when the SP is already
  disabled or absent. Neither attaches it inside `score_application` — both flags (`sp_risk_state`,
  `unused`) are post-pass facts. Safe because it's reversible: the handler
  (`remediate_disable_sign_in`) re-resolves the SP from the live application and sets
  `accountEnabled: false`; the enterprise app's Overview toggle re-enables. SP-only unused rows
  don't get it (an enterprise app's Open lands on the detail that has the toggle) — SP-only
  *risky* rows do, since that finding is about live abuse, not staleness. Theirs calls
  `set_enterprise_app_account_enabled` on the row's own SP: there is no application to start from.
  A risky managed identity gets no Fix and different advice (Microsoft: it can't be disabled like an
  app). Its Azure role assignments go, a user-assigned one can also be detached from its resource,
  and tokens already issued can keep working for up to 24 hours. The item's recommendation reaches
  exports only, so the `risky_service_principal` group's text says the same on screen.

## Redundant application permissions (Rule 18)

`subsuming_app_permissions` in `azapptoolkit-core::audit` is the table of "broader permission
fully covers narrower one" relationships (transitive closure flattened, e.g. `Sites.Read.All` →
all three broader `Sites.*` tiers). Rule 18 flags a held narrower permission whose broader sibling
is also held — advisory, **no score** (the broader permission already carries the risk weight).
The covered narrower grant still keeps its own Rule 1/2 weight: the risk rules measure surface area
(every held risk-listed grant), not effective reach, so `Mail.ReadWrite` + `Mail.Read` scores 15
where `Mail.ReadWrite` alone scores 10. That is deliberate — Rules 1/2 are the ported per-grant
weights, and dropping covered grants would re-rank apps; the one-click removal is what pays the
difference back. Pinned by `redundant_permissions_rule_is_advisory_with_remediation`.
Constraints baked into the table; keep them when extending it:

- **Application permissions only.** Graph authorizes app-only calls by the union of `roles` in the
  token (a client-credentials token always carries every granted role), so a covered narrower role
  is pure surface area and removing it can never break a call. Delegated scopes are matched
  *literally* in token requests — removing a narrower consented scope can break an app that
  requests it by name — so delegated redundancy is deliberately not flagged.
- **Only documented full-coverage pairs.** `Mail.Send` is not covered by `Mail.ReadWrite`;
  `Directory.ReadWrite.All` does not cover `User.ReadWrite.All`/`Group.ReadWrite.All` (no user
  delete / password reset).
- **`Sites.Selected` is never the narrower value** — it's the least-privilege model Rule 12 pushes
  *toward*; calling it redundant would invert that guidance.
- **A scoped broader doesn't cover.** `score_application` vetoes a broader mail permission whose
  `mail_scopes` verdict is `Scoped` — confined `Mail.ReadWrite` no longer reaches everything an
  org-wide `Mail.Read` does, so the pair isn't redundant.

The one-click fix (`RemediationKind::RemoveRedundantPermissions` →
`commands::remediation::remediate_remove_redundant_permissions`) re-plans from a fresh manifest +
live `appRoleAssignments` (`plan_redundant_removals`, pure + unit-tested), with three rules
**stricter than the scorer** (the scorer also pairs on `(resource, value)`, but reads an empty
`mail_scopes` as org-wide):

- The covering broader permission must be declared on the **same resource** (Graph's
  `Mail.ReadWrite` doesn't cover Exchange Online's `Mail.Read` appRole of the same name).
- A **granted** narrower permission is removed only while a covering broader **grant** is live;
  if the broader grant has since been revoked or scoped away (Exchange RBAC strips the org-wide
  Entra grant), the value is reported `skipped`, never removed. An ungranted declaration is
  removable whenever the broader is declared — declarations authorize nothing.
- The covering broader permission must be **confirmed org-wide** from live `mail_scopes`. A
  `Scoped`/`Unknown` verdict, or Exchange being unreachable (including an operator who isn't an
  Exchange admin), vetoes it and the value is reported `skipped` — fail closed, whereas the scorer
  reads an empty `mail_scopes` as org-wide. The Fix stays on the row while anything is `skipped`.

Per removal: revoke the narrower `appRoleAssignment` (when granted), then drop all affected
declarations in **one** trailing `requiredResourceAccess` patch. A revocation error stops further
revocations but already-revoked grants still get their declarations patched out (a revoked grant
with a lingering declaration is the inconsistent state to avoid), and caches are busted on any
partial success — the same exception remove-expired-credentials makes.

## Least-privilege downgrades (the inverse direction)

`downgrade_alternatives` is the **inverse scan of the same coverage table** (broader → narrowers,
ordered closest-tier-first by subsumer count), so Rule 18 and the downgrade suggestions can never
disagree about what covers what. It drives three surfaces:

- the permission picker's grant-time "Narrower alternative: …" note (closest tier only);
- an audit *recommendation* (never an issue, never a score) naming concrete swaps for
  risk-flagged application permissions, capped at three alternatives;
- the Permissions tab's per-row **"Downgrade…"** action →
  `commands::permissions::downgrade_application_permission`.

**A downgrade is NOT safe by construction** — the narrower permission only suffices if the app
genuinely never uses the broader capability — so it is *never* offered as a one-click audit
remediation; every surface presents it as an admin-judged choice. The command re-validates the
pair against the table, then swaps non-strandingly: grant the narrower `appRoleAssignment`
**before** revoking the broad one (grant-before-strip, matching the Exchange/SharePoint scoping
cores), then swap the declaration in one `requiredResourceAccess` patch (`swap_declared_role`,
pure — note `remove_declared_access` prunes an emptied resource entry, so a broad-only resource is
recreated to carry the narrow role). Idempotent: a broad permission already gone is a no-op
success with every `DowngradeOutcome` flag `false`.

## No built-in scoping (Rule 24)

Some Graph application permissions have no Microsoft-provided way to narrow them —
`CallRecords.Read.All` is the canonical one (Microsoft's call-records FAQ: tenant-wide by
design). Rule 24 names them; it never changes the score (their tier weight is Rules 1/2's), and
nothing it reports is a scope.

- **One classifier**, `audit::is_unscopable_privileged` (`audit/unscopable.rs`), read by Rule 24,
  the Permissions-tab / held-permissions "No built-in scoping" badge (`scope_badge.rs`), the
  picker note (`permission_picker::scope_hint_note`) and the Grant access wizard's review
  warning. True for a risk-weighted **Microsoft Graph** application permission (an unresolved
  resource is treated as Graph; the Graph appId compares case-insensitively) that is not a
  directory read (`DIRECTORY_READ_EXCLUSIONS`), not mailbox-reaching / SharePoint site access /
  org-wide Files (Rules 11/12 own those, with different advice), and has no mechanism the toolkit
  applies (`scope_kind_for`) or swaps to (`least_privilege_alternative_for`, or
  `Application.ReadWrite.All` → `Application.ReadWrite.OwnedBy`). `Application.ReadWrite.OwnedBy`
  is itself the narrowed form and is never flagged.
- **Microsoft mechanisms the toolkit doesn't manage** (`UnmanagedMechanism`: Teams meeting access
  policy, resource-specific consent, admin-unit-scoped roles) still flag — the toolkit can't apply
  them — and the copy says Microsoft can narrow the permission that way. Graph only.
- **Network lock, per grant.** The run reads Conditional Access policies once
  (`prefetch_conditional_access`, `Policy.Read.All`) and `apply_network_locks` fills each grant's
  `NetworkLock` via `conditional_access::network_lock_for`: an enabled policy whose client axis
  names the service principal (or every workload identity, `ServicePrincipalsInMyTenant`
  included), whose resource axis covers the **grant's** resource (exclude wins; `Office365` / an
  application filter only "may"; an attribute filter in any mode, on either axis, may exempt the app
  or resource (Microsoft doesn't document how an `include` filter combines with a list), so it caps
  even an explicit or `All` match at "may", and one in any mode but `exclude` beside a list of others
  may add it, so that is a "may" too), that
  includes every location (`All`, trusted ones excluded) with a `block` control and no
  `servicePrincipalRiskLevels` gate — a block on a deny-list of places or on `AllTrusted` is not a
  lock. Report-only and may-apply policies get their own verdicts. `NotPossible` covers what
  Conditional Access for workload identities can't target (managed identities, apps owned by
  another tenant, multi-tenant apps, apps without a service principal —
  `lock_ineligibility_for_app` / `_sp`), and wins over `Unknown`: it is known without the read.
- **Usage, per grant** (`audit/usage.rs`): one static table of Graph request-path families for
  the communications permissions (call records, online meetings and their transcripts /
  recordings / attendance reports, calls, channel messages, chats), most specific first, renders
  the audit's single 90-day KQL query (a whole-term `has_any` prefilter, repeated slashes
  collapsed) and a Rust matcher; a test compiles the generated regexes and checks they agree with
  the matcher path by path. The run spawns the query (`prefetch_graph_usage`: the usage panel's
  Log Analytics consent and cached workspace) as it starts, beside the prefetch and the fan-out;
  `run::await_usage` waits only while some row holds a tracked grant, never past one 90 s deadline
  from the spawn or a Cancel, and `apply_graph_usage` fills each tracked grant's `GrantUsage`: `Seen` (a call the permission *could* have authorized), `NotSeen { since }`
  (the start of the logs actually read — the only evidence about the grant itself; the checklist
  advises removal only past `USAGE_MIN_EVIDENCE_DAYS`, 30, so an export switched on two days ago
  says "too few to judge"), `NotTracked`
  (directory and other untracked permissions), or `Unknown { reason }`. The table mapper fails
  CLOSED — no logs in the window (`NoLogs`), a newest row older than a day (`Stale`, the export
  stopped), a missing column or an unreadable cell (`Failed`) are never `NotSeen`. Usage never
  degrades the run: every failure is a reason, never an `AuditCoverageGap`; a missing consent at
  any step (Log Analytics, or the ARM consent workspace discovery needs) is `NoConsent`
  (`usage_reason`). Workspace discovery stops and caches nothing when a probe or a subscription
  listing can't get a token (`probe_outcome`: `Abort`), treats a transient failure as inconclusive,
  and stores its answer behind a `generation_for` watch. The usage panel's consent button asks for
  Log Analytics first and ARM on the next click. A tenant that moved
  `MicrosoftGraphActivityLogs` to a pay-per-query log plan pays for one scan per audit.
- **Unavailable vs gap** follows the sign-in report: no consent, license or policy-reading role →
  every lock `Unknown`, no gap (the run still caches); a transient read failure on a tenant that
  can read policies → `AuditCoverageGap::ConditionalAccess`, dropped after scoring when the run saw
  every principal and no grant's lock is `Unknown` (`retain_needed_ca_gap`: nothing needed the
  read). `Unknown` is never shown as "no lock".
- **The checklist** (`views/audit_view/unscopable_checklist.rs`) is the group's Detail cell:
  per grant the lock line and any Microsoft mechanism, then credentials, owners and the instance
  property lock (application
  rows only — an SP-only row's registration is in its home tenant) and the last sign-in. No line says
  "scoped", "confined" or "limited to" (the lock, usage, mechanism and expiry lines are pinned by
  test). Not a posture bucket.

## Teams meeting access policy (C3)

Online-meeting, transcript, recording, artifact and virtual-event application permissions reach only
the meetings of users the app's **Teams application access policy** covers (with none granted, the
calls fail). Teams has no API for these policies, so a **Meeting policy…** action on those permission
rows (`core::teams_meeting_policy::is_meeting_policy_permission`: the Permissions tab and both
held-permission panels) opens a dialog that writes the PowerShell (`teams_meeting_policy::script`): a
new policy, or the app added to an existing one (a user holds ONE policy, so the new-policy mode
warns), granted to picked users or one group — never `-Global`, which covers every user without
their own policy — plus checks, after every change: the policies that include the app, then who
holds it (one row per user naming the user and the effective policy, "(none found)", or why that
user's check failed, each in its own `try`; for a group, its assignment row and how to check one
member, since a large group takes 24 hours or more to reach every member). A group rank is 1 to 64
(`parse_rank`; Microsoft renumbers ranks and caps a policy type at 64 groups), never a typo read as
"last". Every value is a single-quoted literal with each of PowerShell's five
single-quote characters doubled (`'` and the typographic U+2018–U+201B, which PowerShell also ends a
string at), comment text is stripped of control, bidi and invisible format characters (so a name can't
make its line display as something else; the zero-width joiners stay), and ids are GUIDs, so a vendor's display
name can't inject. The `Global` policy is refused as a name, the default name carries the app id's
first 8 characters (two apps never share one), and the script is one `& { … }` block with
`$ErrorActionPreference = 'Stop'`, so it stops at the first failed change: a `New-` that fails on an
existing name never goes on to grant that other policy. The dialog's warning follows the target: a user grant replaces that user's policy
(in either mode); a group grant reaches direct members only and loses to a user's own policy or a
better-ranked group. Nothing is run or read: the toolkit can't see which policies exist.

## Network lock (B2)

The checklist's network-lock line is set up from the app registration's **Conditional Access tab**
(the audit's advisory group keeps offering no row Fix). `commands::network_lock`:

- **One toolkit lock per app**, identified by `conditional_access::toolkit_lock_for` — the display
  name prefix `azapptoolkit network lock — `, `includeServicePrincipals` exactly this service
  principal, and the exact shape (`includeApplications: ["All"]`, `includeLocations: ["All"]` with
  excluded named locations, `block`, no risk gate). It finds the lock in any state, `disabled`
  included. Turn on and remove act only on that policy, re-read live first (`not_a_toolkit_lock`
  otherwise); another policy's lock is shown, never offered for change.
- **Created report-only** (`lock_policy_body`, which `network_lock_for` reads back as `ReportOnly`,
  then `Enforced`). Before "Turn on", the tab shows, of the app's service-principal sign-ins in the
  last 7 days that the policy produced a result for, how many it would have blocked (beta
  `auditLogs/signIns`, whole-second filter, `Prefer: include-unknown-enum-members`,
  `reportOnlyFailure`, on the `audit_log` consent). It never reassures without evidence: none
  evaluated yet says so, a read past the 1 000-row cap is "at least", and an unreadable log is
  "unknown"; the read is bounded (`READOUT_BUDGET`, 15 s), past which it is unknown too. The shape
  check also refuses a lock whose client or app side gained an exclusion or a
  filter, or whose controls are more than `block` — an "unbreak it for now" edit is not a lock.
- **Named locations the toolkit creates are untrusted** — a trusted range joins `AllTrusted`, which
  relaxes user MFA policies and Identity Protection risk. CIDRs are validated and stored canonical
  (`parse_cidr`: `/0` refused, `/+8` → `/8`, IPv6 compressed and lower-case, and the live side
  canonicalised before a reuse compares); chosen ids must be GUIDs naming live IP locations. A retried create reuses a live
  location with the same name and ranges (same name, other ranges → `location_name_taken`), so a
  failed policy create never leaks duplicates. A policy create that may have committed (5xx, a
  dropped connection) sweeps the cached audit and says the lock may exist
  (`create_policy_failed`). A refusal (`not_a_toolkit_lock`, `lock_exists`) reloads the section. Remove leaves locations in place. Reads degrade like
  the Conditional Access tab (`map_ca_err`); only writes use the lock's error mapping.
- **Eligibility** is `lock_ineligibility_for_app` on the live app and service principal: only
  single-tenant app registrations with a service principal can be locked. An app that became
  ineligible after it was locked (it went multi-tenant) still shows the toolkit's lock, with Remove
  only: Conditional Access ignores it now, but it is back in force if the app returns to
  single-tenant.
- **Licence:** a refusal that names workload identities maps to `workload_identity_license_required`
  (Graph doesn't document the exact error). Scopes: `conditional_access_write` (Policy.Read.All +
  Policy.ReadWrite.ConditionalAccess); capability `conditional_access_lock`.

## Expiring grants (B3)

An application grant can carry an **expiry date**, set with an **Expiry…** button (granted
Application rows on the Permissions tab; an enterprise app's and a managed identity's held
permissions, which show each date, read live with `get_grant_expiries`) or in the Grant access
wizard's org-wide path (**Expires**: never / 7 / 30 / 90 days, one write per holding service
principal after the grants land; "Never" clears a date an earlier grant left; a failed write is a
warning; a grant that fails partway through the cart stops it there with a warning, and the grants
already landed are still dated — with nothing landed the error returns, so consent-and-retry
works). The dialog says dates are UTC and its picker starts at today. Nothing happens on the day: the next audit lists the grant, and its Fix revokes it.

- **Storage:** one tag per grant on the holding service principal,
  `azapptoolkit:grantExpiry:v1|{resourceAppId}|{appRoleId}|{YYYY-MM-DD}`
  (`audit::grant_expiry`: `encode_expiry_tag` / `decode_expiry_tag` / `expiries_in` /
  `with_expiry`). Tags are untrusted input: GUIDs lower-cased and shape-checked, an unknown
  version or a malformed tag is ignored, never guessed at — and the audit row says so
  (`UNREADABLE_GRANT_EXPIRY`, quoting the tags; `unreadable_expiry_tags` also admits an SP-only
  candidate). `with_expiry` replaces every v1 tag for its pair whatever the date says, so setting
  the date again clears a mistyped one. Two tags for one grant read as one, the earliest date
  (fails closed). A grant **expires at the end of its day,
  UTC** (`expiry_has_passed`); today is not yet expired.
- **Writers** (`set_grant_expiry`, which takes every pair in one read-modify-write, the Fix, the
  revoke-path prune, the scoping strip's `end_expiries` and the HideApp toggle) re-read the live tags and write the whole collection
  back under one per-SP gate, `sp_tags_gate_key` — pinned by
  `repo_invariants::every_sp_tag_writer_holds_the_shared_gate` (the DR restore is exempt: it writes
  the tags of a service principal it has just created). A landed write calls `record_sp_tags`,
  which patches the SP index row; the expiry writers also drop the cached audit run (a HideApp
  toggle doesn't).
- **An expiry ends with its grant.** Every revoke path prunes the expiries the SP no longer holds a
  grant for (`prune_unheld_expiries`, best-effort, run after any manifest write). One past its date
  stays while the app registration still declares the permission: it is what has the audit list it
  and the Fix undeclare it. Only such an expiry costs a read of the app, and an unreadable app keeps
  it; removing the declaration on the Permissions tab prunes it. A downgrade moves the expiry onto the
  narrower grant it made (`carry_expiry`) — pinned by
  `every_app_role_revoke_prunes_unheld_expiries`. A narrower grant already held keeps its own date or
  none. One made here is dated even when a later step failed, as a retry finds it already held; a
  grant whose reply was lost is looked for and counts as made if it is there. The downgrade
  drops the broad grant's expiry only once the permission is neither held (after a 404 on the revoke,
  only if a new list no longer has it) nor declared. A prune after some other revoke still drops an
  expiry not yet past its date while the permission is declared; that is accepted.
  A scoping ends the expiry of each org-wide grant it removes, whatever its date
  (`end_expiries`, called by `graph_roles::strip_app_role_grants` itself, so the Exchange grant, the
  legacy-policy migration, the SharePoint conversion and the admin-unit command all do it). It
  matches the resource and the role id, leaves every other tag alone, and is best-effort. A prune
  would not do: a scoping leaves the permission declared, so a passed expiry would stay and the audit
  would list access the app no longer has. The date does not pass to the scoped access, so the
  result's warnings name it and say where to end that access (a role assignment in Exchange or on an
  admin unit can't be dated; `Sites.Selected` can). Those lines say nothing against the scoping, so
  the mailbox and SharePoint results count them (`expiries_ended`), and `limited_as_asked` is true
  when there is no other warning: a bulk row then counts the app as scoped and still lists the date.
- **Rule 25** reads every row's tags from the run's SP index (which selects `tags`), so it costs
  no Graph call per app; an SP past the index cap gets no expiry check. Names come from the cached
  resource-SP read, **not** the run's `ResourceResolver`: a tag naming a deleted resource or a role
  it no longer defines shows the role id and never degrades the run; a resource other than Graph
  is named too ("Mail.Read on Office 365 Exchange Online": Graph and Exchange Online both define
  it). One clock serves every expiry judgement in a run. SP-only candidates are admitted on a
  passed expiry alone. The checklist matches a grant to the run's list by resource and date, and
  says "re-run the audit" for one that passed after the run. Every expiry also dates its Rule 24 grant
  (`UnscopableGrant.expires_on`) for the checklist.
- **The Fix** (`remediate_revoke_expired_grants`, click-confirm naming the app and grants) acts
  only on the pairs the confirm named (`AuditItem.expired_grants`), re-reading the tags and held
  assignments live. It revokes each still-held grant past its date. Every one no longer held —
  revoked now, answered 404 (a replayed delete that had landed), or gone already (an earlier run's
  revoke whose PATCH failed) — leaves an app registration's manifest in one PATCH, built from a
  re-read just before it (`update_declared_access`, which the downgrade and the redundant-permissions
  Fix use too; so the portal's "Grant admin consent" can't quietly restore it), and its
  tag clears only once that PATCH landed or nothing was declared. If the PATCH fails the tags stay,
  and the Fix, run again, finishes the job.
  One declaration stays on purpose: the Exchange-scoped path strips the org-wide grant and keeps the
  permission declared, which is how the Permissions tab and the audit see the scoped access. So a
  mailbox permission no longer granted is first looked up in Exchange (`held_in_exchange`): still given
  there, it stays declared and only its tag clears (`kept_in_exchange`; the toast says that "Grant
  admin consent" would now grant it org-wide, undated); Exchange unreadable, or a permission on
  either mailbox resource whose name can't be read, both stay, with a warning naming it. Exchange's
  error rides the result only when the session is dead, and never over a Graph one. A mailbox grant
  revoked in this same run is looked up the same way, since the app can hold a limited Exchange role
  beside it that only the declaration shows; the revoke itself never waits on
  Exchange. A grant created after its date had passed is a re-grant, kept (`regranted`); a pair no longer past its date is left alone
  (`unchanged`); a pair whose resource didn't resolve while some assignment still holds its role is
  never called gone — it keeps its tag and is reported failed with a warning (`unresolved`); a
  revoke refused, or whose outcome Graph never reported, keeps its tag and its declaration, and its
  error rides `RevokeExpiredResult.error`, stopping on a re-auth-fatal code.
  Anything unfinished keeps the row's Fix and an error toast.

## Admin-unit scoping (C1)

`ScopeKind::AdministrativeUnit` replaces a tenant-wide Microsoft Graph `User.ReadWrite.All`,
`Group.ReadWrite.All` or `Device.ReadWrite.All` with the matching Entra admin role (User, Groups or
Cloud Device Administrator) **assigned at administrative-unit scope**, so the app's writes reach
only the unit's members. Microsoft lets a service principal hold these roles, vendor apps included.

- **One table** (`core::scoping::admin_unit::DIRECTORY_WRITE_MAPPINGS`, Graph only): the role, its
  template id, the tenant-wide read it needs (the role is unusable without tenant-wide read, which
  can't be limited to a unit), the kind of member the unit must hold, and what the role also allows
  and what the app can no longer do — both shown before the operator confirms (verified against
  Microsoft's built-in roles reference; Cloud Device Administrator also reads BitLocker keys and
  local admin passwords).
- **The apply** (`commands::admin_units::scope_directory_write_core`, both principal kinds) reads
  everything first, assigns the role at `/administrativeUnits/{id}` (idempotent; the Graph client
  builds the scope, so it can't assign tenant-wide), makes sure the app can read tenant-wide (the
  mapped read or `Directory.Read(Write).All`, else granted and declared), and only then strips the
  tenant-wide write and its declaration — **kept**, with the reason, when the unit was created in
  this run, has no members of the right kind, or its rule is paused (the wizard's review says so for
  a unit just created or paused, and that an app registration's declaration goes too). Anything
  else held tenant-wide that voids the limit is reported, all of it (`covering_names`), and never
  shown healthy: a tenant-scope copy of the same role or a broader one, `Directory.ReadWrite.All`,
  or a way for the app to give itself the write back (Privileged Role Administrator,
  `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`). `covering_warning` /
  `covering_note` word it, telling "its writes still reach everyone" from "it can give itself
  tenant-wide write access again". An expiry on the stripped write (Rule 25) can't carry to a role
  assignment: the result warns with the date and the command prunes the stale tag.
- **Admin units** are picked (a dynamic unit is refused for a group permission: dynamic rules
  can't add groups) or created by rule (a users-whose-attribute-equals builder over properties
  Microsoft documents for dynamic rules, pinned by test; `"` escaped with a backtick, a backtick
  refused; or an advanced rule). A unit created in the panel stays "just created" when re-picked.
  One permission per wizard run: each needs a different role and kind of unit. The audit's Fix for
  several writes loses each one as it is limited (in the run itself, so a remount keeps it) and
  goes once none is left.
- **Rule 26** reads the direct, active role assignments once per run (sign-in `Directory.Read.All`;
  unreadable → unknown; a refusal is no gap, a transient failure is
  `AuditCoverageGap::DirectoryRoles`). Org-wide holders get the Scope fix; a limited principal gets the
  healthy line and the reduced scoped weight, so limiting never reads as all-clear. Beside a role or
  permission that voids the limit it gets neither; a privileged role is then Rule 29's.
- **The Directory roles section** lists a principal's direct, active roles; only admin-unit-scoped
  ones have Remove (re-read live; `not_admin_unit_scoped` otherwise).
- **Limitation:** roles inherited through a role-assignable group and PIM-eligible roles are not
  read. Writes ride the on-demand `admin_unit_roles` consent (`RoleManagement.ReadWrite.Directory`
  + `AdministrativeUnit.ReadWrite.All`); capability `admin_unit_roles` (Privileged Role
  Administrator).

## Tenant-wide admin roles (Rule 27)

A service principal can be a Global Administrator and hold no application permission at all, so no
permission rule sees it. Rule 27 scores the roles `prefetch_directory_roles` already reads for
Rule 26, on both row kinds, and one of them admits an SP-only row by itself. A role held over an
admin unit instead is [Rule 29's](#admin-roles-over-an-admin-unit-rule-29).

- **One table:** `core::audit::PRIVILEGED_DIRECTORY_ROLES`, the 35 built-in roles Microsoft labels
  privileged on
  [Microsoft Entra built-in roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
  (template id, name, tier). `tenant_wide_privileged_roles` is the one classifier; admission and
  scoring both call it, so no role can admit a row that then says nothing.
- **Tiers follow the permissions of the same reach.** Tier 0 = Microsoft documents that the role can
  do what a `TIER0_APP_PERMISSIONS` entry grants; the reason for each is in the table's comments.
  The role page alone is not enough: it gives External Identity Provider Administrator only a
  federation update, while
  [Create internalDomainFederation](https://learn.microsoft.com/en-us/graph/api/domain-post-federationconfiguration)
  lists it as a role that can federate a domain.
  Points add up per role, as they do per permission.
- **Not scored:** a role outside the table (custom roles included), a role limited to one object, and
  the two kinds the read never returns: roles inherited through a role-assignable group and
  PIM-eligible ones. The finding group says on screen that the last two aren't checked.
- **A refused read is unknown, never "no roles".** It stays "unavailable" rather than a gap (a
  re-run with the same account changes nothing, so the run is cached), but it hides a finding, so
  `AuditRunResult::directory_roles_unavailable` makes `AuditExportCoverage::is_complete` false and
  the strip, the Home card and every export carry `DIRECTORY_ROLES_UNREAD`. The Home card then never
  says "the tenant looks healthy". A transient failure is `AuditCoverageGap::DirectoryRoles`.
- **Advice only.** Removing a role somebody assigned on purpose is admin-judged; Open lands on the
  Permissions tab, whose Directory roles section lists them. The advice suggests an administrative
  unit only for a role
  [Microsoft lets one limit](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/manage-roles-portal)
  (`fits_admin_unit`: 6 of the 35, one of them tier 0).

## Admin roles over an admin unit (Rule 29)

An app that is a Helpdesk Administrator over one administrative unit can reset passwords there and
hold no application permission (another role, such as Directory Readers, can give it the directory
read it needs), so no permission rule sees it. Rule 29 names every role of
`PRIVILEGED_DIRECTORY_ROLES` held over one or more units and not across the tenant
(`unit_limited_privileged_roles`), with the units.

- **One rule names each held role.** Tenant-wide is Rule 27's, a limited User or Cloud Device
  Administrator whose limit nothing voids is Rule 26's healthy line, and the rest are Rule 29's: it
  leaves out what `limited_directory_writes`, the helper Rule 26 words its line from, returns. So a
  limited User Administrator beside `Directory.ReadWrite.All` moves from the healthy line to this one.
  Pinned over the whole table by `a_held_privileged_role_is_named_by_exactly_one_rule`.
- **Actionable, never healthy.** The role reaches only the unit's members, but the audit doesn't read
  who they are, and an administrator can be one. The text says that and what to check, and never calls
  the app safe or scoped.
- **Weight** (`PrivilegedRoleTier::unit_limited_points`): a write role scores what a limited directory
  write does; a tier 0 one keeps +10. Microsoft lets only one tier 0 role be limited to a unit,
  Privileged Authentication Administrator, and it resets any member's sign-in methods, an
  administrator's included.
- **Admission** uses the same classifier, before Rule 26 takes its share, so an SP-only principal whose
  only reach is a limited User Administrator has a row too, with the healthy line.
- **Advice only.** The Directory roles section on the Permissions tab, where Open lands, has Remove for
  a unit-scoped role. The finding isn't on Home, whose card is about reach across the tenant.
- A refused or failed read is the one Rule 27 describes above. Roles limited to a single object are
  still shown by no rule.

## Credentials on the service principal (Rule 28)

A secret or certificate can be added to a service principal directly. It signs in as the app, the
Entra admin center doesn't list it, and it keeps working after the app registration's own
credentials are replaced, so it is a known way to keep access. This applies to apps registered here,
to other tenants' apps and to Microsoft's own, which are **not** excluded: that is where an attacker
puts one.

- **One audit-only read** (`list_service_principal_credentials`), never cached and kept out of
  `SP_INDEX_SELECT`, where it would make every SP credential write bust the index. It pages one
  request at a time: Microsoft limits a `$select` of `keyCredentials` to
  [150 requests a minute per tenant](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list)
  and serves at most 100 rows a page, so `SP_INDEX_MAX` rows cost about 100 requests, while the
  index's 16 parallel slices with their serial fallback could pass the limit.
- **Any failure, a refusal included, is `AuditCoverageGap::ServicePrincipalCredentials`**, and so is
  a scan that stopped at the cap (its rows still count), or a row without one of its two
  collections. Both are `Nullable="false"` in the v1.0 metadata, so a principal without credentials
  answers `[]`; a missing or null one was not read and is never "none".
- **AI agent principals are the exception** (`AGENT_TYPES`). The
  [list](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list) returns them, and
  properties that don't apply to one "return `null` or default values"
  ([agentIdentityBlueprintPrincipal](https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprintprincipal),
  whose table lists neither collection), so one agent would leave every run of its tenant incomplete
  and uncached. They are known by `@odata.type`, never by `servicePrincipalType`: a blueprint
  principal's is `Application`. Graph sends the annotation because the client asks for no `metadata`
  level, and at the default `minimal` it is
  [required on a derived type](https://docs.oasis-open.org/odata/odata-json-format/v4.01/odata-json-format-v4.01.html#sec_ControlInformationtypeodatatype).
  Without it the row is a gap, as before. Credentials an agent does come with are judged.
- **The row types hold no key material:** `key`, `hint` and `secretText` have no field to land in.
- **Not findings** (`audit::sp_credentials`): a managed identity's credentials (Azure rotates them),
  expired ones (the shared whole-day rule), `Encrypt` keys
  ([token encryption](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/howto-saml-token-encryption)),
  and a live token-signing set (next point). A `Verify` certificate with no live `Sign` twin signs in,
  so it is a finding, and so is a key whose usage is missing or unknown.
- **What makes a signing set.** The password belongs to a live `Sign` key with the same `keyId` and
  the same `customKeyIdentifier`; none on both counts as the same, none on one does not. The `Verify`
  key belongs to it when it shares a real `customKeyIdentifier` and that password is there; its own
  `keyId` matches nothing. That is what
  [addTokenSigningCertificate](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addtokensigningcertificate)
  describes ("All the objects have the same value of customKeyIdentifier") and how portal and API sets
  look in real tenants: the identifier is 32 bytes for a portal certificate and 20 for an API one, the
  `Sign` key's `type` reads back as `AsymmetricX509Cert`, and a rollover leaves two sets side by side.
  **"P2P Server"**, which Microsoft creates in tenants with Entra-joined devices, has a `Sign` key and
  its password but **no `Verify` key**, and such a pair can have no identifier at all. Admins report
  they can't remove those, so the pair alone is excused. An uploaded .pfx was not seen in real output:
  its shape is assumed from Microsoft's documentation. When two certificates or two passwords claim
  one place, neither is excused.
- **Limitation:** the label and the key id are free text, so two things are excused whoever made
  them: a `Sign` key with its password, `Verify` key or not, and a `Verify` key or password that
  replaced the one in a live set and copies its labels. Leaving the `Verify` key out gives an attacker
  nothing new: whoever can write the pair can write that too. The SSO certificates lens lists a set
  only when the app is set up for SAML.
- **Advice only, and it must not cost a certificate somebody meant to keep.**
  `Remove-MgServicePrincipalPassword` needs just the key id. `Remove-MgServicePrincipalKey` needs a
  proof signed with the private key of a certificate already on the service principal, which an
  admin cleaning up rarely has, so for a certificate the advice gives two commands instead: read all
  but that one into `$keep`, then `Update-MgServicePrincipal -KeyCredentials $keep`, which replaces
  the whole list. Graph returns `key` only when `keyCredentials` is
  selected on one object ([keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential):
  "otherwise, it's always `null`"), so writing back a plain `Get-MgServicePrincipal` would wipe the
  live certificates (the same trap as `live_key_credentials`); the command therefore reads with
  `-Property KeyCredentials`. If that read fails there is nothing in `$keep`, so the advice says to
  stop. It also says to check afterwards: the cmdlet's page doesn't say an empty list is sent, and
  version 2.26.1 of the module
  [dropped empty lists](https://github.com/microsoftgraph/msgraph-sdk-powershell/issues/3240). A
  command gets the real key id only when it can mean one credential and is a GUID, because it is
  directory data on its way into a shell.
- **A contested set lists the app's real SAML certificate too**, so the advice and the group's text
  say one entry may be it and to check single sign-on first. Every credential is printed with its
  key id: a planted one can copy a real one's name and dates, and both cmdlets take the id.
- **The pane shows no recommendations**, and neither does the HTML export; only the CSV and JSON
  ones do. The group's text says so.

## The risky-service-principal signal (Rule 22)

The run's tenant-wide Identity Protection read — ONE `GET /identityProtection/riskyServicePrincipals`
per audit, paged with `$top = 500` (the maximum Microsoft states for `riskyUsers` and
`riskDetections`; it states none for this list), each page on `scoped_get_retried` like the two
sign-in reports (a 429/5xx/network failure is replayed with `Retry-After` honored, a 403 or 404 is
terminal, and a first-page 404 is an empty answer). It was the one-shot `scoped_get`, so a single
throttled page cost the whole run its risky-SP check. Only
`confirmedCompromised` / `atRisk` rows are kept (`RiskyPrincipals`) and joined onto audit rows in
BOTH phases (`score_one` and `score_sp_only`), never via a per-principal read. Deliberately
**uncached**: a compromise flag must be re-read by every run, and the payload is one row per flagged
principal.

- **Join:** a row matches a principal when its `id` is the SP's object id OR its `appId` is the
  principal's, ignoring case. The resource has no `servicePrincipalId`; the model read one until this
  was found, so every row was dropped and the rule never fired. Microsoft calls `id` "the unique
  identifier assigned to the service principal at risk" and never says it is the directory object id,
  hence the second key, which also keeps an app registration's flag when the SP index failed or was
  capped. Of several rows for one principal the worse wins: `confirmedCompromised` over `atRisk`,
  then the higher level (`hidden` or absent last).
- **Rows that match nothing** are counted, never named (`AuditRunResult.unmatched_risky_principals`,
  from `RiskyPrincipals::unmatched`). With the whole index read, such a row is a principal deleted
  since it was flagged, or one whose `id` is not the object id and that carries no `appId`. One
  created since the index was cached has a row: `refresh_outdated_sp_index` runs before the count
  (pinned by `the_audit_uses_the_index_only_once_it_is_current`). A `riskState` this build doesn't know adds
  to the same count and is not flagged; the log tells the causes apart. It is **not** a coverage
  gap: a deleted principal can stay in the report, and a gap would mark every run of that tenant
  incomplete. A failed or capped index is its own gap. Like `mailbox_scoping_resolved`, the count
  rides the cached run, the export coverage and every export format, and `is_complete()` ignores it.
  Unlike that flag it hides a finding, so above 0 the run is never an all-clear
  (`AuditExportCoverage::is_all_clear`): the posture strip says so above both panes, the Findings
  pane drops its green callout, and Home's card drops "the tenant looks healthy". All of them use the
  one sentence `dto::audit::risky_principals_unmatched`.
- **Auth:** an on-demand `ScopedTokenAdapter` token for `IdentityRiskyServicePrincipal.Read.All`
  (CAE), capability `identity_protection_risk`. Audit surfaces carry no Grant-consent button, so
  consent arrives only through the readiness checklist's silent probe of every `scope_feature`.
- **Unavailable ≠ gap:** no consent or no Workload Identities premium license (the endpoint 403s
  `Authentication_RequestFromNonPremiumTenantOrB2CTenant`) means the check reads as *unavailable* —
  no coverage gap, no degraded banner, following the sign-in-report precedent that most tenants
  are not entitled. A genuine failed read on an entitled tenant (one its retries did not clear) IS
  `AuditCoverageGap::RiskyServicePrincipals`: a failed risky read means the security check
  silently stopped working, so the run is degraded — never cached, never shown as an all-clear. So is
  a token pre-acquire the sign-in service never answered (`risky_pre_acquire_outcome`), which used to
  read as "unavailable" like every other token failure. `prefetch::pre_acquire_gap` is the one
  classifier of a failed pre-acquire, shared with the sign-in report and Conditional Access.
  `repo_invariants/cache.rs` holds every audit pre-acquire to it except two, whose loss is never a
  gap: the per-credential last-used report (`prefetch_credential_activity`) and the Graph activity
  logs (`prefetch_graph_usage`).
  While unavailable, `ScoreCtx::risk_for` answers `None` even for a principal the report flagged;
  Rule 22 never fires on an unchecked assumption. The sign-in report follows the same split
  (`prefetch_sign_in_activity` → `sign_in_activity_outcome`): no consent / license / role is
  unavailable; a transient failure — the report throttled, failing (5xx) or unreachable once
  `scoped_get_retried`'s budget is spent, or a token endpoint that was unreachable, busy
  (`service_unavailable`) or answered by a proxy (`unexpected_responder`) — is
  `AuditCoverageGap::SignInActivity`, and the Findings pane's unused-detection notes (and the
  export's coverage note) then say to re-run rather than to grant consent.
- **Scoring:** `apply_service_principal_risk` adds +20 (alone ⇒ High; stacks any other finding to
  Critical — a CHANGELOG-gated ranking shift), the `RISKY_SERVICE_PRINCIPAL` marker issue, and a
  `DisableSignIn` Fix while the SP is still enabled, except on a managed identity. It runs BEFORE the
  unused post-pass, which then skips its own Fix — one Fix per row either way.
- **UI:** the `risky_service_principal` finding group is advisory (no `group_bulk_actions`, no
  `group_remediation_kinds` entry — `DisableSignIn` stays solely owned by the `unused` group, which
  the exactly-one-owner test pins); risky rows still render their Fix in the All-apps pane, where
  no per-group kinds filter narrows the row buttons.

## The per-credential last-used signal (credential-usage post-pass)

One tenant-wide read per audit — `GET /beta/reports/appCredentialSignInActivities` (beta preview,
**Global cloud only**, `AuditLog.Read.All`) — returns the last observed sign-in use of every
credential, per origin. Same transport shape as the sign-in report (`$top = MAX_PAGE_SIZE`,
origin-checked paging, each page on `scoped_get_retried`), but unlike the risky read it IS
read-through cached
(`{tenant}|app_credential_sign_in_activities` under `CacheKind::Permissions`): last-used moves on
a days-scale, and the identical read backs the Credentials tab's `list_credential_usage`, so a
fresh audit warms the tab and vice versa. Rows fold into one `"appId|keyId" → CredentialActivity`
map with the newest date winning (one credential can appear under both the `application` and the
`servicePrincipal` origin); the Credentials tab re-applies the fold client-side because the join
happens there too. Application rows only — `score_sp_only` never runs it.

- **Unknown is never unused.** A credential with no report row resolves to `Unknown` and is never
  flagged — absence from the report is not evidence of no use (the report covers only some sign-in
  flows). Only a `Never` credential older than the window, or a `LastSeen` one whose last use is
  past 90 days (`UNUSED_CREDENTIAL_DAYS`), becomes the advisory. The never-false-positive contract;
  pinned by `unused_credential_advisory_never_flags_unknown`.
- **Scope of the judgment:** only still-valid credentials are considered (an expired one is the
  `expired` finding's job, which keeps the sole `RemoveExpiredCredentials` Fix), age counts from
  each credential's `start_date_time` (falling back to the app's creation date — the unused-app
  rule's brand-new guard, per credential), and one issue line names up to three stale credentials
  ("and N more") per the mixed-credential-status line precedent. Advisory only: no score —
  last-used is operator context on top of the expiry signals, not a new severity — and no Fix;
  removal stays admin-judged.
- **Unavailable disables, never degrades:** a failed read, a missing `AuditLog.Read.All` consent or
  a non-global cloud sets `ScoreCtx.credential_usage_available = false` and the advisory is simply
  off — no coverage gap, no degraded banner (the sign-in-report precedent: most tenants can never
  see this report, and it only feeds an advisory). `list_credential_usage` degrades the same way
  (`available: false` + empty rows) rather than failing the command.
- **UI:** the `unused_credential` finding group sits in the Actionable section with a
  Credentials-tab deep link, and deliberately has no `group_bulk_actions` /
  `group_remediation_kinds` entry (pinned by `advisory_and_healthy_groups_offer_no_row_fix`). The
  Credentials tab shows a **Last used** column on both tables, three-state by construction:
  dated → the day, tracked-with-no-use → "No use recorded", unknown → "—". "—" is a real answer
  ("we don't know"), never rendered as "unused"; when the report is unavailable the whole column
  reads "—" under one info `Callout`.

## The credential-lifetime policy (app-management policies, v1.0)

Two v1.0 reads per audit (`prefetch_app_management_policy`): `policies/defaultAppManagementPolicy` and
`policies/appManagementPolicies?$expand=appliesTo`, joined in one pair on the shared `policy` bearer
(`Policy.Read.All`, acquired on demand like Conditional Access — these are v1.0, not beta, so there is no
preview/sovereign caveat to carry). Either read failing makes the WHOLE pair unavailable: without the
`appliesTo` target map a default-policy cap could mis-flag an app that adopted an override, so partial
policy data is no data. That is an unavailable advisory, not a coverage gap — the lifetime signal is
operator context on top of the expiry findings, its absence hides no finding, and a tenant that never
consented `Policy.Read.All` must not carry a permanent degraded banner (the sign-in-report precedent).
The Credentials tab's per-app `get_app_credential_policy` (three reads joined, same token) degrades the
same way: `available: false`, `Ok` never `Err`.

- **One cap rule, two surfaces.** `ScoreCtx::secret_cap_for` + `enforced_secret_max_days` (core) resolve
  the cap enforced ON one principal: an assigned per-app override REPLACES the tenant default — even
  disabled or holding no lifetime rule, so the default must not leak onto an app that adopted an override
  either; ≥2 assigned overrides is a shape Graph does not document → no verdict; a disabled policy enforces
  no cap; an app predating a date-gated restriction is grandfathered → no cap. `credential_over_cap(end,
  start, cap)` is the ONE over-cap predicate, shared by the audit advisory and the Credentials-tab markers
  (expiry-state filtering stays with the caller: expired secrets keep their single Expired signal), so the
  two surfaces can never name different secrets for one app. `None` is "no verdict", never "compliant".
  Application rows only — it judges the registration's own secrets, and the join starts from
  `app.password_credentials`.
- **Recommendation-only.** The audit emits one per-app recommendation line when a cap is knowable — no
  issue marker, no finding key, no score, no `groups.rs` entry; the 365-day Rule 7 floor is untouched and
  this compares ALONGSIDE it (replacing the floor would be a CHANGELOG-gated ranking change). The tab
  shows a section `Callout` only for a known cap (info tone, warn while violations exist), an "Over cap"
  `Badge` on valid provably-over secrets only, and the add-secret dialog warns — never clamps or blocks,
  for a chosen lifetime over the cap ("the add would be rejected"); only Graph decides.
- **Never "no cap enforced."** Unknown (pair unavailable) and known-capless both render NOTHING on every
  surface — the same never-flag-on-unknown contract as the Last-used column, and a permanent notice on
  every healthy tenant trains operators to ignore it. Home's one-line
  "Tenant policy caps secret lifetimes at N days." comes from `tenant_secret_max_days` (the gate-ignoring
  tenant lens, paired with `credential_policy_available` on `CachedAuditSummary`), not from any per-app
  verdict.

## Structured audit signals over issue-text parsing

The Security workbench's finding groups and filters key off structured `AuditItem` fields
(`risk_level`, `credential_status`, `unused`, `last_sign_in`, `sign_in_report_available`) rather
than `starts_with(...)` on free-text issues — `score_one` populates the sign-in fields after
`score_application` (which stays sign-in-agnostic, defaulting them). When adding a new finding
group or filter, prefer a structured flag on `AuditItem` over matching an advisory string.

## Finding groups, filters & bulk-action pairing

The Findings pane renders `groups::group_findings` — the `GROUP_CATALOG`, keyed by the **same**
finding keys `azapptoolkit_core::audit::matches_finding` understands (core, not the workbench,
because the backend's Home summary classifies with it too). Classification delegates to
`matches_finding`, so each marker predicate lives exactly once. Actionable groups are ranked by
their own **worst severity**, then affected-principal count, then catalog order (the sort is stable);
healthy positives (`scoped_mailbox` / `scoped_sites`) are demoted to a collapsed disclosure.

> Ranking used to be Σ `risk_score` over the group's members — each member's *total* score from every
> rule, not what this rule contributed. Because the ownership rule carries no points of its own and
> matches a large fraction of any tenant, "Missing or single owner" led a findings-first workbench
> while a twelve-app Critical org-wide-mailbox group sat below the fold. If a group ever needs a
> scalar "how much risk sits here" again, compute it at the call site: a field named `impact` that
> nothing ranks by is what produced the bug.

- **`expired` matches only `CredentialStatus::Expired`** — expiring-soon lives in the
  Credential-expiry lens, not this finding.
- **The three mailbox findings are mutually exclusive by construction.** `legacy_mailbox_scope` is
  neither `orgwide_mailbox` (the access IS confined) nor `scoped_mailbox` (that group is the healthy
  end state it migrates toward); the separation rests entirely on the scorer keeping
  `SCOPED_VIA_RBAC` out of *both* legacy advisories. It is Actionable with **no bulk action**: the
  migration is per-app and plan-first, so a uniform bulk form would have nothing to show (the same
  shape as `high_risk_perms` / `no_local_app`).
- **Unconfinable org-wide reach has advisory homes:** `unscopable_legacy_mailbox`
  (`UNSCOPABLE_LEGACY_MAILBOX` — legacy Office 365 Exchange Online mail roles; advice is remove) and
  `unconfinable_orgwide` (`UNCONFINABLE_MAILBOX` + `UNCONFINABLE_SHAREPOINT`; advice is review /
  re-declare on Graph). Both are Actionable with no bulk action and no row Fix, kept out of
  `orgwide_mailbox` / `orgwide_sharepoint` (whose Fix can't apply to them) and apart from each other
  because the recommendations differ. `every_reach_marker_has_a_group` pins that every reach/risk
  marker the scorer emits lands in some group; the three hygiene notes (instance lock, public
  client, secret-over-cert) are deliberately left to the All-apps issue column.
- **Org-wide Files reach is advisory with its own group.** `orgwide_files` (`ORG_WIDE_FILES`)
  fires for the two tenant-wide file grants on Microsoft Graph (`Files.Read.All`,
  `Files.ReadWrite.All`). Actionable with **no bulk action and no row Fix**: the wizard scopes
  `Files.SelectedOperations.Selected` to chosen files/libraries, but no handler converts a held
  `Files.*.All`, so removal stays admin-judged — the same reason it is kept out of
  `orgwide_sharepoint`, whose Sites.Selected bulk Fix cannot apply to a Files grant. The picker
  hint, this rule's recommendation and the wizard all name the one scoped value; its single source
  is `audit::least_privilege_alternative_for`, whose Files arm must stay worded off the helper.
- **Load-bearing asymmetry:** `scoped_mailbox` matches with `.contains(SCOPED_VIA_RBAC)` while
  every sibling finding uses `.starts_with` — the marker sits mid-issue, not at the front. The
  core `audit/finding.rs` tests pin this; a "normalize everything to `starts_with`" sweep silently empties
  the finding.
- **Shared counts, one source:** `azapptoolkit_core::audit::posture_counts` (+ `finding_worst`)
  feeds both the Security tab's posture strip (over the run it holds) and the Home posture card
  (severity row + Top-findings counts), so the numbers can't disagree. Home never pulls the run:
  it reads `get_cached_audit_summary`, a `dto::audit::CachedAuditSummary` of counts and per-finding
  worst severity the backend computes from the cached entry — the run is up to 10k items, and Home
  used to ship it over IPC on every audit reload. The buckets classify through `matches_finding`,
  so a count can't diverge from the group it summarizes (pinned by
  `posture_counts_agree_with_finding_groups`); `PostureCounts::finding(key)` is the one key→bucket
  map. The Home card counts the two unconfinable-reach groups and the org-wide Files finding too.
  Its "the tenant looks healthy" needs more than an empty list: no Critical, High or Medium app at
  all, whichever rule scored it, so a rule without a bucket can't put "High 1" above it. A group the
  card leaves out is named in `every_actionable_finding_is_listed_on_home_or_left_out_on_purpose`.
  `groups::tone` is the one
  `RiskLevel` → tone map (group dots, risk badges, the Home card). The Home card's ranked
  Top-findings list goes through `groups::ranked_actionable_findings`, which ranks the summary's
  tallies with the same `rank_key` as `group_findings`, so the finding *order* and tone can't
  disagree either (pinned by `summary_ranking_matches_the_workbench_ranking`).
- **Bulk-action pairing:** `groups::group_bulk_actions(key)` pairs each finding group with the
  fix that addresses **that rule**: Expired → RemoveExpired, Org-wide mailbox/SharePoint → Scope,
  Redundant → RemoveRedundant, Ownership → AddOwner, Unused → DisableSignIn + Delete. Advisory
  groups (`high_risk_perms`, `high_risk_delegated`, `external_exposure`, `no_local_app`,
  `unscopable_legacy_mailbox`, `unconfinable_orgwide`) get none — the old Over-privileged → RemoveRedundant cross-rule mapping is retired; do
  not reintroduce it. **No bulk admin consent (`BulkAction::Grant`) on audit surfaces** — the
  operator's own AuditLog.Read.All consent on the strip is a different thing; pinned by
  `groups.rs::no_audit_surface_offers_bulk_admin_consent` over the group catalog and the All-apps
  set. "Fix all N" only seeds
  `selected_audit_ids` with the group's *eligible* (Application-kind) ids — the
  `BulkActionBar`'s typed-confirm / target forms still gate execution.

## Bulk remediations reuse the single-app cores, sequentially

Eight bulk commands (`commands/bulk.rs`) loop a per-app path through the sequential driver
`run_bulk_seq`:

| Command | Per-app path |
|---|---|
| `bulk_create_applications` | `applications::create_application_core_with` |
| `bulk_remove_redundant_permissions` | `remediation::remediate_remove_redundant_permissions_core` |
| `bulk_scope_mailbox_access` | `exchange::scope_all_mailbox_access` (every declared mail permission) |
| `bulk_scope_sharepoint_access` | `remediation::remediate_scope_sharepoint_access` |
| `bulk_add_owner` | the live owner pre-read + `add_owner` the per-app path uses |
| `bulk_disable_sign_in` | `remediation::remediate_disable_sign_in` |
| `bulk_restore_deleted` | `restore_deleted_item` on the app, then its paired deleted SPs |
| `bulk_stage_sso_certificates` | `sso::stage_if_not_already` (the shared `mint_signing_certificate`) |

They stay **sequential** — **not** a `dispatch_capped` spawn fan-out — because most of those cores
take `State` or borrow the command's locals (not `Send + 'static` into a spawn) and the selection
is a small admin-chosen set. (The three bulk writes whose work is `Send` — delete, consent grant,
the expired-secret sweep — fan out through `run_bulk_capped` instead; see
`caching-and-search.md`.) They `claim()` a `bulk_cancel` token once, before the first await, and
poll it, emit `bulk-progress` (no `in_flight_cap`), and degrade to a per-app `error` rather than
aborting; each per-app core busts its own cache (or the command busts once after the loop). The
scope targets (mailbox groups / site URLs + role) are **uniform across the selection**.

The two scoping commands build their rows through `bulk::scoped_outcome`: a core that answered `Ok`
with warnings did not confine the app as asked, so its row carries them under
`SCOPED_WITH_WARNINGS`, unless all they say is that an expiry date ended with the org-wide grant
(`limited_as_asked`): that app is scoped, and its row carries the date under `SCOPED_EXPIRY_ENDED`.
The bulk bar counts the first kind as "not fully scoped", apart from the scoped apps and the
failures, and the second as scoped, listed for its date. Its "Select only the N …" button names both
kinds it selects, the failures and the not fully scoped; a dated row has nothing left to run.

## SP-only principals in the audit (no local application)

The audit run has **two phases**. Phase 1 scores every `/applications` entry
(`score_application`). Phase 2 scores service principals with **no local application object** —
foreign-tenant (OIDC/multi-tenant) enterprise apps, managed identities, orphaned SPs — via
`score_service_principal`, from their *granted* state instead of a manifest.

- **The index is read again once when it is out of date** (`refresh_outdated_sp_index`). It can be an
  hour old, while grants, roles and credentials are read live, so a service principal added since
  could be a Global Administrator and have no row. The credential read lists every live principal; an
  id the index lacks brings one fresh scan (`sp_index_reread`), and an id neither copy holds, or a
  scan that fails, is the `ServicePrincipalIndex` gap. An id only the old copy held was deleted
  during the run and is no gap. An app registered here counts as well: its per-app lookup caches "no
  service principal" for the same hour. This runs before anything joins on the index.
- **Candidates** (`sp_audit_candidates`, pure + unit-tested): shared `{tenant}|sp_index` rows whose
  `appId` joins to no scanned application AND that hold ≥1 application grant in the run's
  combined matrix (`combine_granted_roles`: the Microsoft Graph `appRoleAssignedTo` read plus one
  read each on Office 365 Exchange Online and SharePoint Online — `prefetch_office365_role_grants`
  keeps EVERY role value with its resource, not just EWS `full_access_as_app`), OR are flagged
  risky by the run's Identity Protection map. So an SP holding only `Exchange.ManageAsApp`, the EWS
  scope or SharePoint Online `Sites.*` is scored (high-risk weight, plus `UNCONFINABLE_SHAREPOINT`
  for the SharePoint ones). A failed Exchange Online read is `AuditCoverageGap::EwsFullAccessGrants`,
  a failed SharePoint Online read `SharePointOnlineGrants`; a resource with no SP in the tenant is
  an empty answer, not a gap. The third path is an **AllPrincipals delegated scope that
  `is_risky_delegated_scope` flags**: a foreign app with only tenant-wide `Mail.ReadWrite` holds no
  app role, yet reaches the mail of every user who signs in to it. That is the consent-grant
  audit's classifier and the one Rule 13 reads for an AllPrincipals scope, so an admitted row always
  names the scope that admitted it; `User.Read`, a Selected scope or a scope one user consented to
  never admits. The fourth is a grant-expiry tag that has passed or can't be read (Rule 25), the
  fifth a privileged directory role, held tenant-wide (Rule 27) or over an admin unit (Rule 29), the
  sixth an active credential on the service principal itself (Rule 28). Each path is a field of
  `SpAdmission` (tags come from the index row). Requiring one of them is the noise
  filter (grantless first-party Microsoft SPs vanish); disabled SPs stay in (Rule 4). The risky
  admission path is deliberate: a compromised managed identity or foreign SP often holds no
  *enumerable* grant, and "no grants ⇒ skip it" is exactly the wrong inference when Identity
  Protection says the principal is compromised. Known limitation: roles held only on resources
  other than these three (a third-party or custom API) aren't in any matrix, so an *unflagged* SP
  holding only those isn't scored.
- **Zero extra per-item Graph traffic.** Phase 2 reuses the run's tenant-wide reads — the Graph
  `appRoleAssignedTo` matrix (now fetched regardless of Exchange availability; its mail-scopable
  subset still feeds `score_one`'s reconciliation) and the `oauth2PermissionGrants` read (which now
  also keeps AllPrincipals scope strings per client for Rule 13). A failed grants read is
  `AuditCoverageGap::DelegatedConsentGrants`: it drops every admin-consent flag (Rule 3) and the
  SP rows' delegated scopes (an SP holding only those is not scored at all), so the run is degraded —
  never cached, never an all-clear. Phase 1 uses the same map: an app row's broad-prefix delegated
  scopes (`Mail.`, `Files.`, `Sites.`, …) are reported by Rule 13 only when they are in its SP's
  AllPrincipals set (`AppPermissions::admin_consented_scopes`), falling back to the declared scopes
  when the grants read failed; the ported pair (`Directory.AccessAsUser.All`, `user_impersonation`)
  is reported whenever requested. Scoring is pure CPU — a plain sequential loop, no `dispatch_capped`
  fan-out.
- **Applicable rules only**: permission risk (1 & 2), admin consent (3), disabled SP (4),
  mailbox/SharePoint advisories (11, 12), high-risk delegated (13), plus the sign-in post-pass.
  Credential rules (5–9) and manifest rules (10, 14–18, downgrades) are deliberately absent —
  they judge the app registration, in its home tenant. Credentials on the service principal itself
  are visible here and are Rule 28's. No **RBAC** verdict is resolved, **on purpose**: a
  held mail value here IS an un-stripped org-wide Entra grant, so the reconciliation would force
  `OrgWide` regardless of any RBAC probe — skipping it scores identically without the 1–5s Exchange
  probe per SP. (A properly scoped principal no longer holds the grant and drops out of the
  candidate set; its RBAC-only access is not surfaced — under-reporting an advisory, never risk.)
  The **legacy AAP verdict is the one exception**, and it costs nothing extra (see
  `apply_legacy_policy_verdict` above): unlike an RBAC scope, a policy *does* constrain the org-wide
  Entra grant these rows are scored from.
- **Wire shape**: two additive fields. `AuditItem.principal_kind`
  (`application` | `service_principal` | `managed_identity`, `#[serde(default)]` so pre-field
  cached runs deserialize as `Application`), and `AuditItem.app_owner_organization_id`
  (`#[serde(default)]`): the SP's home tenant, exported as the last CSV column `AppOwnerOrgId`
  (named as in the Enterprise Applications export). `publisher` is `None` on SP rows — it is an
  application's verified publisher domain, never a tenant GUID. For SP rows `object_id` is the
  **SP object id**.
- **Frontend routing keys off `principal_kind`** (structured-signals rule): the `no_local_app`
  finding group; Open → enterprise / MI detail (`open_enterprise_on_tab` /
  `open_managed_identity_on_tab`); scope Fixes carry a `ScopeFixTarget` — `AppReg` rows call the
  `remediation::remediate_scope_*` wrappers (which `get_application` first), SP rows call the
  SP-only cores (`grant_managed_identity_scoped_exchange_access` /
  `convert_site_access_to_selected`) that a foreign principal needs. **SP rows are non-selectable**
  — the bulk commands loop app-registration cores and would 404 on an SP object id.
- **Invalidation**: the SP-only scoping/revoke paths already bust the audit transitively
  (`invalidate_app_lists` / `invalidate_app_detail_state`); `grant_managed_identity_permission`
  busts it explicitly (its old "audit scans only app registrations" rationale died with this).

