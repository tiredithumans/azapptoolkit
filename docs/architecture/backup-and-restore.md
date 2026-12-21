# Disaster-recovery backup & restore

This subsystem lets an operator capture a tenant's app estate to a portable file
and rebuild it in a **new** tenant — for DR, a tenant-compromise recovery, or a
forced migration. Read this before touching `commands/backup.rs`,
`commands/restore.rs` (and its per-phase modules under `commands/restore/`), or
`azapptoolkit-dto/src/backup.rs`.

## The shape: file-bridged, two single-tenant instances

The app is **single-tenant-bound** — `EntraAuthService::sign_in` rejects any
token whose `tid` claim ≠ the configured `AZAPPTOOLKIT_TENANT_ID`
(`crates/azapptoolkit-auth/src/service/mod.rs`). A running instance therefore can
**never** touch two tenants. We do not change that. Instead:

```
[source-tenant build]                         [destination-tenant build]
  backup_tenant ──► TenantBackup (JSON) ──►  plan_restore ──► restore_tenant
                    (config only,                (dry-run:        (replay + bulk
                     NO secret values)            remap + warns)   credential regen)
                                                                       │
                                                                       ▼
                                                              RestoreReport
                                                              new ids + show-once
                                                              secrets + unresolved
```

The JSON manifest is the only thing that crosses the boundary. Backup runs on a
build pointed at the source tenant; restore on a build pointed at the
destination. This preserves the single-tenant security invariant and needs no
multi-authority auth.

> The Microsoft Entra **Backup & Recovery API** (beta) is *same-tenant* rollback
> only (daily snapshots, 5-day retention) — it does **not** do cross-tenant DR,
> which is why we carry our own portable manifest.

## Three hard constraints the design is built around

1. **Secret/cert values are unrecoverable.** Graph returns `secretText` only
   once at `addPassword` ("There is no way to retrieve this password in the
   future"); certificate private keys are never stored (only the thumbprint).
   So the manifest captures credential **metadata** only — `CredentialMeta` has
   no value field, and that absence is the structural guarantee that secrets
   never reach the backup file. **Restore regenerates** fresh secrets/certs and
   emits a redistribution report. **Federated identity credentials** carry no
   secret, so they are the DR-friendly credential type — but restore still
   validates each one through `core::federation` and reports every one it
   creates (see below).

2. **`appId`/`objectId` change in a new tenant** (Graph auto-assigns them).
   - First-party Microsoft resource appIds (Graph `00000003-…`) and their
     permission GUIDs are **stable** and survive verbatim.
   - Custom in-tenant resource appIds, `api://{appId}` identifier URIs, and
     user/group/owner object ids must be **remapped by a stable key**
     (identifierUri / displayName / UPN). The DTOs store these resource-relative
     (`AppRoleGrantRef.resource_app_id` + `app_role_value`) or by principal key
     (`PrincipalRef.user_principal_name` / `display_name`) for exactly this
     reason.

3. **Managed identities can't be restored or moved cross-tenant.** Moving a
   subscription to another directory *breaks* both system- and user-assigned
   MIs; soft-deleted MI service principals can't be recovered. So MIs are a
   **redeploy runbook + permission re-bind**, never a restorable object: the
   infra team recreates them (ARM/Bicep) with new principal ids, then the
   restore re-binds their Graph app-roles, matched by `display_name` and sub-type, and lists
   their Azure RBAC as a runbook item.

## The manifest (`azapptoolkit-dto/src/backup.rs`)

`TenantBackup` is versioned (`schema_version` / `BACKUP_SCHEMA_VERSION`) and
records the source `cloud` (`CloudEnvironment::as_str()`); restore rejects a
**cross-cloud** manifest (endpoints and well-known appIds differ) and *warns* on
a tenant mismatch (that mismatch is the expected DR case).

Restore also refuses a manifest whose `schema_version` is **newer** than this
build's (`check_manifest_schema`). A restore is not a read — it mutates the
tenant before anyone can inspect the result — so a manifest carrying fields this
build cannot interpret must be rejected, not partially applied. Only the future
direction is refused: every field is `serde(default)` and additive, so an older
manifest restores correctly, which is the DR case the version field exists for.
The same rule (`schema_too_new`) also feeds the dry-run, so a too-new manifest
is shown as blocked in the plan, before Confirm, rather than refused only after.

It refuses a manifest whose app registrations are not individually addressable,
too (`validate_manifest`): every `source_app_id` must be a GUID, and no two may
match (case-insensitively). That id is the restore tag, the adoption key and the
remap key, so a repeated one would be adopted against the app Pass 1 had just
created for its first copy and wired twice (two sets of fresh secrets), and an
empty one would tag the app with a bare prefix. One rule (`manifest_problems`)
feeds both the plan's `invalid_manifest` blocker and the refusal.

The file itself is read through the shared `export::read_capped_utf8`, capped at
`MAX_BACKUP_BYTES` (256 MiB — far above a large tenant's manifest) by the read,
not by a size check the file could outgrow; a non-UTF-8 file is refused with an
error naming its encoding. A file that does not parse is re-read as plain JSON
(`not_a_backup`) to say what it is when it can: a `schemaVersion` above this
build's gets the restore's own `check_manifest_schema` refusal (`schema_too_new`
— its new fields are what failed), and an object with `apps` and `manualItems`
is a restore report picked by mistake.

Three object classes:

- `AppRegistrationBackup` — full config: manifest (`required_resource_access`),
  Expose-an-API (`identifier_uris`, `api_scopes`, `pre_authorized_applications`),
  authentication (redirect URIs + implicit-grant flags), `federated_credentials`
  (see below), `owners` (by `PrincipalRef`), credential **metadata**,
  and an `admin_consent_granted` flag (drives re-consent).
- `EnterpriseAppBackup` — identity + flags + foreign-tenant info + paired
  app-registration ref; assignees and held app-roles are resource-relative.
- `ManagedIdentityBackup` — identity + subtype + ARM resource id + held Graph
  app-roles. Azure RBAC is not captured — it is runbook-only on restore. (Builds
  before this carried never-populated `azureRoles` / `azureRoleCoverage` keys;
  those manifests still load, the keys are ignored.)

## Backup (`commands/backup.rs`) — shipped

`backup_tenant` is read-only (never invalidates a cache) and runs three passes
over the estate. The estate is enumerated up front from the two shared
tenant-wide indexes (`indexes_cached`: the cached `app_name_index` and
`sp_index`, reused from the lists — same per-tenant scans, not re-pulled) +
`list_managed_identities`.

The per-object reads are **batched** via Graph JSON batching to keep round-trips
(and the throttling they trigger) low. Each pass chunks its objects into groups
of `BATCH_CHUNK` (20, Graph's `$batch` cap); Passes 1 and 2 `dispatch_capped`
the chunks, and Pass 3 reads them four at a time:

- **Pass 1 — app registrations:** per chunk, `batch_get_applications_backup_json`
  (one consolidated `$expand=owners` doc per app — app + auth + Expose-an-API +
  owners) and `batch_list_federated_credentials`, fired together. `has_sp` comes
  from the index. `admin_consent_granted` is only seeded here, from the declared
  permissions; once every app is read, `record_granted_consent` replaces it with
  what each app's service principal holds: any app-role assignment
  (`batch_list_app_role_assignments`), or a delegated grant that is admin consent
  (`list_admin_consent_grants`, `OAuth2PermissionGrant::is_admin_consent`:
  `consentType` `AllPrincipals`). One user's own consent (`Principal`), or a type
  that is missing or unknown, does not count. Backups written by 0.38.0 and
  earlier counted every delegated grant, so an app only some users had consented
  to is flagged in them; restore does not repair that, and the plan says the
  original app may not have had consent for everything listed. Where the grants
  can't be read, the seeded value stays and `skipped` says so
  (`applicationConsent`).
- **Pass 2 — enterprise apps:** per chunk, the full SP read
  (`batch_get_service_principals` — the lean index lacks `appRoles`/`tags`/
  `appRoleAssignmentRequired`), `batch_list_app_role_assigned_to`, and
  `batch_list_service_principal_groups` (the advanced `memberOf` query rides a
  per-sub-request `ConsistencyLevel` header). A group/assignee read failure still
  captures the SP, without that part, and is recorded in `TenantBackup.skipped`
  as a partial entry (`enterpriseAppAssignments` / `enterpriseAppGroups`); a
  vanished SP is left out.
- **Pass 3 — managed identities:** `batch_list_app_role_assignments` per chunk,
  then one batched prewarm of each **distinct** resource SP (seeding
  `ResourceLookup`), then assembly with no further round trips. Azure RBAC isn't
  scanned (runbook-only on restore). A per-MI assignment read failure captures
  the MI without its app-roles and is recorded as a `managedIdentity` skip; like
  Passes 1 and 2, every failure is classified through `SessionDead`, so a dead
  session aborts the backup. The chunks go out in groups of
  `MI_CHUNKS_IN_FLIGHT` (four, one `join_all` per group, the batch helper's own
  concurrency) rather than under the adaptive cap, with the backup's token and
  the session checked before each group and progress ticked as each group
  lands. The pass used to read every MI in one batched call: one failed `$batch`
  POST then sent every MI down the one-at-a-time fallback, which nothing could
  cancel.

Each batched read returns `Vec<Result<T>>` in input order; a **whole-batch
failure degrades to per-object reads** for that chunk (never failing the backup),
and a per-object failure skips (or partially captures) just that object,
recorded in `skipped`. A chunk *task* that panicked or was aborted is different:
its objects are gone with no `skipped` entry, so `collect_chunk` latches it and
the backup fails (`lost_task`, the bulk runs' `LOST_TASK` code: "nothing was
captured — run the backup again")
rather than reading as complete. Concurrency is **adaptive**: a
shared `ConcurrencyThrottle` (`commands/throttle.rs`, the audit's tracker)
wired as the Graph client's `ThrottleObserver` halves the chunk cap on each 429
and recovers it when quiet; the cap is fed to `dispatch_capped` and emitted as
`BulkProgress.in_flight_cap` so the DR view can show it (and a back-off notice).

It is long-running, so it claims (once, before the first await) its own
`backup_cancel` token (cancelled only by `cancel_backup`, so neither a restore
nor an audit/bulk run can stop it; checked at chunk boundaries) and emits
`backup-progress` (`BulkProgress` shape) events the DR view renders — the first
one, `0/0`, before the index enumeration, which on a cold cache is a full
directory scan; the view shows a total of 0 as "Reading the tenant's app and
service-principal lists…". A cancelled
run is an **error**, not a truncated success — a partial backup is a dangerous DR
artifact. `save_backup_to_file` writes JSON only (the manifest is a structured
restore artifact, not a spreadsheet) via the shared `save_export_via_dialog`.

## Restore (`commands/restore.rs` + `commands/restore/`) — shipped (app registrations, enterprise apps, managed identities)

`plan_restore` is a dry-run, no writes (mirrors the `bulk_create` validate-only
pattern). It computes the counts for all five passes — including the Pass 4
split into enterprise apps to re-apply vs. runbook items (foreign, or no paired
app registration with an SP in this backup), the MIs to re-bind, and the
backup's own `skipped` gaps — and surfaces the hard blockers, a cross-cloud
manifest, a too-new `schema_version` and a malformed or repeated source appId
(`RestorePlan::is_blocked`, the one definition the view reads; `restore_tenant`
still enforces each itself), plus
the tenant-change note and, when the destination is the source tenant, a
warning that restoring duplicates every app rather than rolling anything back.
The frontend shows it before the operator confirms.

**The plan shows what the file grants, and standing access needs a per-item
opt-in.** For an unblocked manifest, `plan_restore` also reads the destination
(read-only) to fill `RestorePlan.privileged` (`privileged_restore_items`).
Per app: the admin consent Pass 3 would re-grant, each declared permission
resolved to its value via `resolve_resource_sp` (one batched prewarm) and
risk-ranked by `core::audit::risk_level_for_app_permission` (delegated scopes by
`is_risky_delegated_scope`) — a permission nobody can resolve is shown by id as
`Unknown`, except on an API this backup recreates (`restored_api`, whose values
don't exist yet); each federated credential's issuer + subject (with the
validation refusal, if any); its owners; its reply URLs and public-client flag (the ones
Pass 2 would write); the groups Pass 4 adds its service
principal to; and, shown only, pre-authorized client appIds the backup does not
recreate and the users/groups assigned to its roles. Per managed identity: its
held app roles.

An item **requires approval** (`requires_approval`) when it would gain standing
access from the file:

- an app whose consent covers **any application permission** (the risk lists
  are a short denylist, not proof a permission is harmless), or a delegated
  one that is broad (`is_risky_delegated_scope`) or `Unknown`;
- an app the file both consents (any consent, low-risk delegated included) and names
  owners, reply URLs or the public-client flag for — an owner can add a secret, and a
  reply URL is where consented tokens are delivered, so a file that both consents an
  app and chooses where its tokens go is not applied unseen;
- an app with a federated credential validation accepts;
- an app whose service principal joins a group (the file chooses it, and a
  role-assignable group carries a directory role) — classified whether or not
  the backup says the app had an SP, since Pass 3's consent or an adopted app
  can supply one; Pass 4 adds memberships only for an app in `approvals`,
  decided from the approvals themselves rather than the classification;
- a managed identity with any app role.

Low-risk delegated consent (`User.Read`), a refused credential, foreign
pre-authorized clients and role assignees never need approval on their own, and
neither do owners, reply URLs or the public-client flag without consent — all are
shown on the item either way.

The DR view lists the items under the counts, each that needs approval with a
checkbox (none ticked by default; an "Approve all listed" button after the list
ticks them all, for a large honest restore). Confirm stays enabled: an unticked item still restores, it just gets
no standing access, and the confirm dialog says how many are left out. The confirm is a
`ConfirmDialog` with `require_keyword="RESTORE"` (a restore creates objects tenant-wide and
cannot be rolled back as a unit), so it is typed, not clicked.
`restore_tenant` takes the ticked items as `approvals: Vec<RestoreApproval>` —
**keyed by kind and source appId**, so approving an app never approves a managed
identity with the same id (`manifest_problems` also requires MI source ids to be
unique GUIDs) — and **enforces the gate itself**: `run_restore` recomputes the
classification before Pass 1 (`unapproved_apps`, skipped when every app is
approved). For an unapproved app, Pass 2 adds no federated credential and no
owner, Pass 3 grants no consent, and Pass 4 adds no group membership; for an
unapproved MI, Pass 5 re-binds no role. Each withheld set is a `ManualItem`
("not approved in the plan"); the app is still created and wired (permissions
declared, URIs, secrets, role assignments). A classification read that fails
makes the permission `Unknown`, so a transient error withholds rather than
grants — and when that failed read is the only reason the app needs approval
(the plan may never have asked about it), its consent's runbook item says a
permission could not be identified when the restore ran
(`Withheld::lookup_failed`) rather than "not approved in the plan". A dead
session while planning is an error, not a plan of unknowns.

**Consent grants only what the plan showed.** `grant_admin_consent_core`
consents the *live* app's `requiredResourceAccess`, and the plan classified the
backup's. Those differ when Pass 2's PATCH failed or was skipped (an empty
manifest list sends none) — or on an adopted app someone pre-planted with its
own permissions. So Pass 3 (`reconsent`) re-reads the app and consents only when
its list equals the remapped backup list (order- and case-insensitive), through
`grant_admin_consent_to_app_core` with that same read; a mismatch or a failed
read is a warning and a `ManualItem`, never a consent. Where the consented tokens go
is held the same way, one pass earlier: Pass 1 never adopts an app whose reply
URLs, implicit-grant or public-client flags, identifier URIs, scopes or
pre-authorized clients go beyond what Pass 2 writes from the backup (below), so
consent never reaches a reply URL the plan did not show.

`restore_tenant` replays the manifest in five passes so inter-app dependencies
resolve:

1. **Create shells** — `create_application_core_with` per app (+ paired SP,
   when the app's entry records one or the backup lists it as disabled:
   `needs_service_principal`, which the plan's Pass 4 counts ask too), or
   adoption of the app an earlier run created (below); build the
   `source_app_id → new_app_id` remap. An app the source had sign-in disabled
   for is disabled here, as soon as its service principal exists (below).
2. **Wire references** — declared permissions (`remap_required_resource_access`:
   first-party appIds survive, custom ones remapped, permission ids preserved),
   identifier URIs (`rewrite_identifier_uris`: every `api://` segment naming
   the source appId or source tenant → the new appId / destination tenant —
   Microsoft rejects a GUID segment matching neither, and the URIs share one
   PATCH with the scopes and pre-authorized apps),
   Expose-an-API scopes (ids preserved) + pre-authorized apps
   (`plan_pre_authorized`, matching appIds ignoring case and listing each
   client once: a client this backup recreated is remapped, one from outside
   it is written as listed — the plan's shown-only foreign clients — and one
   this backup owns that Pass 1 failed or refused is left out with a warning,
   never written under its appId from the backup's source tenant; the list is
   written even when that empties it, so the full-replace PATCH clears what an
   earlier run wrote, and a re-run that recreates the client adopts this app
   and re-applies the PATCH with it),
   authentication (each redirect URI through `core::redirect`, the logout URL
   through its stricter `validate_logout_url`, a rejected one dropped with a
   warning), federated credentials (validated + reported, below), owners (`resolve_principal`
   by UPN / display name — unresolved are reported, see below), and secret regeneration
   (`add_password`, show-once values into the report). Every step is
   best-effort: a failure is a per-app warning, not a run failure.
3. **Re-consent** — `grant_admin_consent_core` per app that had consent, run
   *after* all apps are wired so a custom resource's SP + scopes already exist —
   only for an approved (or approval-free) app whose live declared permissions
   still match the backup (above). `RestoredApp.consent_granted` is true only
   when nothing was refused: the consent core collects a refused grant in
   `GrantResult.failures` and still returns `Ok`, so `reconsent` reads those,
   notes each one's code on the session latch (a session that died there flags
   the app `incomplete`), and leaves a `ManualItem` naming the app.
4. **Enterprise applications** and 5. **Managed identities** — below.

**An app the source had disabled is disabled before it gets anything.** A
service principal is created enabled, so an app whose enterprise app the backup
records as `accountEnabled: false` can sign in here until something disables it.
Pass 1 makes sure such an app has a service principal even when its own entry
records none, since a later step (Pass 3's consent) would create a missing one
enabled. It sends that PATCH right after the service principal is created or, for an
adopted app, found (a pending adoption: once it is taken), with no cancel check
in between, waiting out a "not found" as replication lag. It was once Pass 4's
first step, so a cancel or a dead session after Pass 2 left the app enabled with
fresh secrets and its consent, and nothing in the report said so.
`SourceDisabled` (`restore/sign_in.rs`) tracks each such app from "not reached",
and `holds` is true until the PATCH has worked. While it is, Pass 2 adds no
secret, federated credential or owner, Pass 3 no consent and Pass 4 no group
membership, and the app is flagged `RestoredApp.incomplete`
(`trust.rs::every_restore_grant_asks_whether_the_app_is_still_enabled`). Pass 4
tries a failed one once more. However the run ends, `SourceDisabled::report`
adds a `ManualItem` for each one not proved disabled: one that failed (why, and
to treat it as enabled), one Pass 4 disabled in the end (finish it with a
re-run), and one the run stopped before reaching, since an earlier run may have
created it. An app Pass 1 refused to adopt says so in its own item. The PATCH
changes a field the service-principal index selects; it only ever follows a
create or an adoption, so `RestoreEffects.created_any` already drops the list
tier for it. Adopted apps are disabled like created ones, as before.

The passes run in `run_restore(client, &impl ProgressSink, CancelToken,
RestoreRun)`; `restore_tenant` is the shell (manifest refusals, cloud check,
claim, cache bust), so the pass loop is tested against wiremock like
`restore_managed_identities`. Each pass's loop is its own function, which
`run_restore` calls in order with the same token: `pass1_create_or_adopt`,
`pass2_wire`, `pass3_reconsent`, `pass4_enterprise`, then
`restore_managed_identities` for Pass 5. Every one takes the `CancelToken` and
checks `is_cancelled()` and `is_dead()` in its own loop, which is how the repo
invariants derive them as cancel runners (`sources::cancel_runners`) and as
dead-gated (`fanout.rs`).

`commands/restore.rs` keeps the four commands, `run_restore` and its run
structs; the rest is split by phase under `commands/restore/`: `manifest.rs`
(the schema and source-appId checks, the echo and report bounds), `plan.rs`
(`build_restore_plan`, `privileged_restore_items`, `unapproved_apps`),
`adoption.rs` (Pass 1: create or adopt), `wire.rs` (Pass 2's
`wire_application`, with the redirect and logout-URL checks it calls),
`reconsent.rs` (Pass 3), `enterprise.rs` (Pass 4), `managed_identities.rs`
(Pass 5), `sign_in.rs` (the apps the source had disabled) and `principals.rs`
(`resolve_principal` and its memo). The tests live in `restore/tests.rs`.

**Principals resolve only on exactly one match.** A UPN is looked up exactly
(`find_user_by_upn`, `userPrincipalName eq`). A display name is looked up
exactly (`find_users_by_display_name` / `find_groups_by_display_name`:
`displayName eq '<escaped>'`, `$top` page size, every page followed) in the
collection `PrincipalRef.principal_type` names (an owner's `@odata.type` or an
assignment's `principalType`): users or groups, never the other as a fallback; a
type with no name lookup (a service principal) stays unresolved; with no
recorded type (older backups) both are searched and exactly one match across
them is required. Every match is counted — two same-named principals are `ambiguous: N matches` in the report, never the first
one found; names are compared ignoring case, as `eq` does, so "Ops" and "OPS"
are two — and a failed search is "lookup failed", never a reason to try the
other collection. The run's memo caches the reason too, a failed lookup is noted on `SessionDead` like
every other read, and the adoption owner allow-list takes only resolved ids.

**Re-running a restore adopts what an earlier run created.** Pass 1 has no
natural key that survives the tenant move — the appId changes and `api://{new}`
is not in the manifest — so every app is created with the tag
`azapptoolkit:restoredFrom:<source appId>` (`restore_marker`), written in the
create POST itself so no restored app can exist untagged. Before creating, Pass 1
looks the tag up (`find_applications_by_tag`, a basic `tags/any` filter) and
`adoption_for` decides:

- **no hit** → create;
- **one renamed hit, or several** → a `ManualItem`, nothing created;
- **one hit whose `createdDateTime` is missing or precedes `TenantBackup.created_at`**
  → a `ManualItem`: no restore of this backup can have created it;
- **exactly one hit with the manifest's exact display name, created after the
  backup** → a provisional adopt, which `decide_adoption` then checks.

**Adoption must prove provenance, not just match.** The tag and the display name
are both writable by anyone allowed to register apps (the tenant default), and
source appIds are not secret — while an adopted app goes on to receive the
manifest's `requiredResourceAccess`, fresh secrets and, in Pass 3, tenant-wide
admin consent, and Pass 2 never removes owners. So `decide_adoption` reads the
hit's owners and adopts only when every one is either the signed-in operator
(`TenantContext.account_oid`) or one of the manifest's owners resolved in the
destination (through the run's principal memo, which Pass 2 reuses). Any other
owner is a `ManualItem` that names them; the operator removes them and re-runs,
or deletes the app to have it recreated. A re-run by a *different* admin than the
first run is refused the same way — fail closed, and the item says who owns it.
The tag lookup's credential lists (`foreign_certificates`, `foreign_secrets`) and a
separate `list_federated_credentials` read refuse a hit holding a certificate whose
thumbprint the manifest does not list (a restore uploads none; the runbook's own
re-upload is known by thumbprint), a secret the manifest does not name or more
same-named ones than it lists (a multiset of the non-expired names), or a federated
credential the manifest does not name on name, issuer, subject and audiences
(`fic_key`, the same tuple Pass 2 skips "already exists" on; a flexible credential,
with no subject, can never be matched and is foreign): the standing access an
owner check cannot see. A credential the operator added after an earlier run is
refused the same way — the item says to finish the app by hand or remove it and
re-run. A same-named secret is the one residue; Pass 2 reports it rather than
keeping it silently, naming the live secret's key id, start date and hint
(carried from the tag lookup as `LiveSecret`) so the operator can compare it
with the earlier run's report. Last, the hit's existing **service principal** is
checked (`check_service_principal`), whether or not the manifest says the app had
one: it is the other half of the app, Pass 1 only ensures it exists, and Pass 3
consents onto it. It is read live — `get_service_principal_credentials_by_app_id`,
never the SP cache, since a cached copy could predate a planted credential — with
its owners (`list_service_principal_owners`). Any password or certificate on it
refuses (a restore never adds one, so one the operator added after an earlier run
is refused too, with the same two ways out), and so does an owner outside the set
the app's own owners are held to (the operator and the manifest's resolved
owners); a failed read of either refuses like the rest. Only then does the app
join the remap: its SP is ensured (the earlier run may have died between the two
POSTs) and Pass 2 finishes it (`RestoredApp.adopted`).

**An adopted app's sign-in and Expose-an-API settings must be ones Pass 2 would
write.** Pass 2 replaces an adopted app's authentication and Expose-an-API
settings only when the manifest has some (`preAuthorizedApplications` only when
it lists a client), and a failed PATCH is only a warning, so whatever a planter
set first would outlive the restore: a reply URL that receives the tokens Pass
3's consent covers, the public-client flag that lets anyone obtain them through
a public client flow (device code, say) with no secret, or a pre-authorized
client that gets the restored API's scopes with no consent at all. So the tag
lookup also selects the `web`/`spa`/`publicClient`/`isFallbackPublicClient` and
`identifierUris`/`api` blocks, read the way a backup captures them
(`TagHit::from_json`). The typed
app and the Expose-an-API block (`ApplicationExposeApi`) fail the lookup when
they do not parse. The authentication blocks go through `extract_auth_fields`,
which never fails: a missing or malformed redirect list reads as empty and a
missing or non-boolean flag as off, as in the backup. `adoption_for` then
refuses a hit holding a setting Pass 2 would not write (`foreign_settings`,
built on Pass 2's own helpers): a redirect URI on a platform the manifest does
not list it for, or one `core::redirect` rejects; a logout URL other than the
manifest's; an implicit-grant or public-client flag the manifest has off; an
identifier URI outside the manifest's as `rewrite_identifier_uris` maps them; a
scope that differs from the manifest's in any field (its id ignoring case, an
empty text as absent). Each list compares as a set and only extras count: what
the hit lacks is what an earlier run that stopped before Pass 2 left, and Pass
2 writes it now. `signInAudience` is neither compared nor written on an adopted
app (Pass 1 sets it only on a create), a known gap tracked as a follow-up.

Pre-authorized clients wait for the end of Pass 1, since a client this backup
recreates has its destination appId only once Pass 1 reaches it, and the client
can come after its API in the file. An adoption whose hit pre-authorizes any is
pending until then, with no write (not even its SP). It is then refused when its
live list names a client, or a scope for one, outside Pass 2's own
`plan_pre_authorized` over the final remap (`refuse_foreign_pre_authorized`,
ignoring case). A refusal takes that app's appId out of the remap, which can
leave another pending app's client unaccounted for, so the check repeats until
nothing changes. The check stays strict about a stale entry as well: one an
earlier run wrote for a client since deleted, or deleted and recreated as the
runbook advises, names a dead appId that cannot be told from a planted one, so
it refuses the API too, and its item says to remove that entry from the app's
Expose an API tab and run the restore again. A run that is cancelled, or whose
session dies, during Pass 1 (on its last app too: the cancel token and the
session latch decide, not the loop) takes no pending adoption and reports none;
its re-run decides them. A setting the operator changed after an earlier run is
refused like a credential they added, with the same two ways out.

A failed lookup — of the tag, of the owners, of the federated credentials or of the service principal — **fails closed** into a
`ManualItem` too: creating blind is how a re-run duplicates the estate, and
adopting blind is how someone else's app is granted this one's consent. For an adopted app Pass 2 re-applies the
full-replace PATCHes as-is and skips what is already there among the additive
writes: federated credentials by `fic_key`, owners by resolved id, secrets by display
name (as a multiset). Pass 3 updates existing grants, so it needs nothing. Known
limitation: Pass 4 does not de-duplicate, so a re-run's repeated app-role
assignments and group memberships come back as per-app warnings. Apps restored by
builds before the tag existed carry none and are not recognised.

**Secrets already expired at backup time are not re-issued.** A backed-up secret
whose `end_date_time` precedes `TenantBackup.created_at` (`expired_at_backup`)
cannot have been in use, so Pass 2 names it in a warning instead of minting a
fresh 180-day credential, and `plan_restore` counts it in
`RestorePlan.expired_secrets_skipped`. The cutoff is the backup's time, never
"now": a secret that expired during the outage is the one a recovering client
still holds.

**Federated identity credentials are the one thing a manifest can carry that
grants standing access with no secret at all**: whoever controls the named
issuer can mint tokens as the restored app, indefinitely, and there is no
expiry to notice. A manifest is a *file*, and the operator restoring it may not
be the person who wrote it. So pass 2 treats each one as untrusted input:

- It is validated through `core::federation::validate_federated_credential` —
  the same check the interactive editor uses, and the reason that check lives in
  `core` rather than in one command. A rejected credential becomes a per-app
  warning naming why; the rest of the app still restores.
- Each one that *is* created is reported as a `ManualItem` naming its issuer and
  subject. Graph never validates a federated identity credential (Microsoft
  documents that a wrong issuer "is created successfully without error", failing
  only later at token exchange), so a planted trust is otherwise invisible.
  `wire_application` returns these alongside the `RestoredApp` for that reason.
- A *flexible* credential (no subject; matched by a `claimsMatchingExpression`,
  which only Graph beta exposes, so the v1.0 read never sees it) is backed up
  as-is with `subject: null`. Restore does not recreate it: `restorable_fic_subject`
  turns it into a "was NOT restored" warning, and `build_restore_plan` leaves it out of
  `RestorePlan.federated_credentials_to_restore`.

It refuses a **cross-cloud** manifest outright, claims its own `restore_cancel`
(stopped only by `cancel_restore`, never by a backup's Cancel; a cancel stops at
the next item in whichever pass is running — including inside each pass's
per-item loops (owners, secrets, federated credentials, assignees, group
memberships, managed identities) and the report flags the run
cancelled, so a re-run adopts the already-created, tagged apps and finishes
them; the report still lists every app Pass 1 created or adopted, with its new
ids: one Pass 2 never reached is a "not wired" entry, and one whose federated
credential, owner or secret loop was cut short says how many were left, both
flagged `RestoredApp.incomplete` (the DR view's Not finished), which keeps
`report.apps` index-aligned with `created`; a consenting app Pass 3 did not
reach, and an app whose session died in a step that is not a loop, are flagged
the same way), emits `restore-progress` across
all five passes (`RestoreProgress`: the total is each app twice — create, wire —
plus each consenting app, enterprise app and managed identity; every pass ticks
as it settles an item, and the DR view reads "Restoring done/total"), and
busts the destination's list
caches (`invalidate_app_lists`) when anything was created. The `RestoreReport`
carries the new ids, the show-once regenerated secrets, unresolved owners,
certificates needing manual re-upload, per-app warnings, and hard failures.

The remap helpers (`remap_required_resource_access`, `rewrite_identifier_uris`,
`plan_pre_authorized`) are pure and unit-tested (first-party-survives vs
custom-remap, the `api://` rewrite across Microsoft's four supported forms —
`api://<appId>`, `api://<tenantId>/<appId>`, `api://<tenantId>/<string>`,
`api://<string>/<appId>` — and a backup client Pass 1 never recreated left out
rather than kept by its source appId).

**Enterprise applications** restore in Pass 4. For an SP that was recreated by
its paired app registration (it's in the `app_id_remap` and not foreign), the
restore tries again to disable one Pass 1 could not (above), then re-applies
settings (tags, `appRoleAssignmentRequired`), **app-role
assignments** (each principal remapped by display name via `resolve_principal`;
the role remapped by `map_assignee_role_id` — the default-access role passes
through, a custom role is matched by `value` on the new SP), and **group
memberships** (each group remapped by display name). Foreign/gallery apps and
paired apps that weren't restored become `ManualItem` runbook entries
(re-consent / re-instantiate from the gallery). So does an app whose service
principal is missing here; its item says the backup had none only when that is
so, and otherwise that creating it failed. Custom app-role *definitions*
aren't restored, so an assignment to an unmatched custom role is reported, not
applied. The backup captures this detail in its batched Pass 2
(`backup_enterprise_chunk`, above).

**Managed identities** restore in Pass 5. MIs can't be created via Graph
(they're Azure resources), so `restore_managed_identities` matches each
backed-up MI to one **already recreated** in the destination — by display name
and, where both sides know it, sub-type (`MiSubtype` from `alternativeNames`; an
identity with none is `Unknown` and still matches)
— and re-binds its held Graph app-roles to the new principal (grouped by
resource appId, granted by value via the shared
`grant_managed_identity_roles_core`; a name that matches several destination
MIs re-binds none of them and is a `ManualItem` naming them). Two things are always runbook items
(`ManualItem`): MIs not yet recreated (recreate via ARM/Bicep, then run the
restore again with the same backup — the apps it already created are adopted by
their restore tag, not duplicated), and
**Azure RBAC** — source role scopes are subscription/resource-specific and don't
exist in the destination, so the operator re-creates them at the equivalent
scopes. The backup captures MI held Graph app-roles (resource-relative, via a
cached `ResourceLookup`); it deliberately does **not** scan Azure RBAC (it's
runbook-only and the MI detail view already surfaces it for DR planning).

**A failed read in passes 4-5 is reported as a failure, not as an absence.** A
failed destination MI listing becomes one `ManualItem` saying so — never a "not
found" item per MI — and a failed SP read is not reported as "the app had none
in the backup". Every failure in these passes is noted through `SessionDead`, as
in Pass 2, so a session that dies there stops the restore with
`session_expired` set.

### Security posture

**Every string the plan and the report echo from the file is bounded.** The plan
shows each manifest value as an 80-character `excerpt`, and a federated
credential's refusal at most `MAX_REPORT_VALUE_CHARS` (1024) — `core::federation`
checks a value's length before any refusal quotes it. `run_restore` ends with
`bound_report_text`, which caps every name and label in the report (and the
progress events' app name) at 1024 characters and every warning and runbook
reason, which compose several values, at `MAX_REPORT_LINE_CHARS` (32 KiB). Both
sit above what Entra accepts, so a legitimate report is never cut, while a
hostile manifest's multi-megabyte display name or issuer is. It skips ids and a
regenerated secret's `key_id` and value, and destructures the report
exhaustively, so a new field does not compile until it is decided there.

The backup manifest carries configuration but **no secret values** — still treat
it as sensitive (it enumerates permissions, owners, identifier URIs). The restore
**report** *does* carry show-once regenerated secret values: handle it with the
same discipline as the in-app secret reveal (`PasswordCredential` is
`Debug`-redacted and never logged; `SelfSignedCertificate.key` likewise). The
report file is the only place those values land, and the operator is warned it is
secret-bearing. The DR view is keep-alive, so it holds the report, values
included, until the operator presses **Done — clear secrets** — the reveal
dialog's Done for a restore — which drops it, after a confirmation while the
report is unsaved. **Load backup file…** waits while an unsaved report is on
screen, and clears a saved one only once a file is chosen; a new restore and
sign-out also drop it. It is never cleared on navigation, because the values
cannot be shown again. Sign-out is the one way to drop it without the view's own
confirmation, and the backend restore keeps running until the session fence stops
it — so while a restore runs, or its report holds secret values nobody saved,
`RestoreCard` sets `TenantScopedUi::dr_unsaved_secrets` and the shell's Sign Out
asks first (confirm, not block: a dead restore's secrets are reissued either way).
A restore that lands after its card is gone — signed out and back in to the same
tenant while it ran — cannot keep its report (`report.try_set` hands it back): its
toast says the report was lost and the secrets need reissuing, never "save the
report"; a backup that lands that way says to back up again. Each card's Cancel
reads "Cancelling…" and stays disabled until the run ends (a backup stops only
at its next chunk boundary), and a cloud-mismatch block names the
`AZAPPTOOLKIT_CLOUD` value to relaunch with (and a client ID registered in that
cloud) beside using a build configured for it.
