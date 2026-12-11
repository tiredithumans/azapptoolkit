//! The toolkit-managed scope group: create + membership commands, consolidating
//! a scope source onto it, and the fail-closed management-scope repoint.

use futures_util::StreamExt;

use super::*;

// ---------------- Managed scope group (create + membership) ----------------
//
// The toolkit-managed mail-enabled security group (the tenant's
// `group_name_pattern`, default `app_scope_group_<app_id>` — resolved via
// `TenantDefaults::group_name_for`, never hardcoded) is the recommended scope
// source: a scoped grant points its management scope at
// this group's stable DN, so callers adjust *who* is in scope by editing the
// group's membership here — never by rewriting the (immutable) management-scope
// filter. These three commands create the group on first use, list its members,
// and add/remove members.
//
// None of them invalidate caches: membership changes don't alter the cached
// scope verdict (it keys off the scope name / MemberOfGroup-clause count, not
// the member set), the member list is fetched live, and a distribution group is
// absent from the app/SP pairing + name indexes. The grant command that wires
// the scope to this group busts the list tier itself when it created the SP,
// and the detail tier otherwise.

/// State of the managed scope group for `app_id` — whether it exists, how to
/// reference it, and its current direct members. Degrades like the other
/// Exchange reads: a not-yet-admin caller surfaces `consent_required` / a 403
/// hint rather than crashing the view.
#[tauri::command]
pub async fn list_exchange_scope_group(
    state: State<'_, AppState>,
    tenant_id: String,
    app_id: String,
) -> Result<ExchangeScopeGroupDto, UiError> {
    let exo = exchange_client_checked(&state, &tenant_id).await?;
    let group_name = load_tenant_defaults(&tenant_id).group_name_for(&app_id);
    let Some(group) = exo.get_distribution_group(&group_name).await? else {
        return Ok(ExchangeScopeGroupDto {
            group_name,
            exists: false,
            primary_smtp_address: None,
            distinguished_name: None,
            members: Vec::new(),
        });
    };
    let members = exo
        .list_group_members(&group_name)
        .await?
        .into_iter()
        .map(|m| ExchangeGroupMemberDto {
            display_name: m.display_name,
            primary_smtp_address: m.primary_smtp_address,
            recipient_type: m.recipient_type,
        })
        .collect();
    Ok(ExchangeScopeGroupDto {
        group_name,
        exists: true,
        primary_smtp_address: group.primary_smtp_address,
        distinguished_name: group.distinguished_name,
        members,
    })
}

/// Adds one or more mailboxes to the managed scope group, creating the group
/// (mail-enabled security) on first use. Per-mailbox failures are collected so
/// one bad identifier never aborts the batch. Adding an existing member is a
/// no-op success.
#[tauri::command]
pub async fn add_exchange_scope_group_members(
    state: State<'_, AppState>,
    tenant_id: String,
    app_id: String,
    mailboxes: Vec<String>,
) -> Result<ExchangeMemberMutationResult, UiError> {
    let exo = exchange_client_checked(&state, &tenant_id).await?;
    let group_name = load_tenant_defaults(&tenant_id).group_name_for(&app_id);
    let (_, group_created) = exo
        .ensure_security_group_reporting(&group_name, &sanitize_alias(&group_name))
        .await?;
    let (succeeded, failed) = mutate_members(&mailboxes, |mailbox| {
        exo.add_group_member(&group_name, mailbox)
    })
    .await;
    Ok(ExchangeMemberMutationResult {
        group_name,
        group_created,
        succeeded,
        failed,
    })
}

/// Runs one membership cmdlet per non-blank mailbox, collecting the outcomes,
/// and stops at the first sign the session is dead: every mailbox after that
/// is reported "not attempted" rather than failed N identical times (the
/// same latch `copy_members` uses). A pasted list is a bounded, operator-sized
/// loop, so it carries no Cancel flag.
async fn mutate_members<'a, F, Fut>(
    mailboxes: &'a [String],
    mut op: F,
) -> (Vec<String>, Vec<ExchangeMemberFailure>)
where
    F: FnMut(&'a str) -> Fut,
    Fut: std::future::Future<Output = Result<(), ExchangeError>>,
{
    let session = SessionDead::new();
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for mailbox in mailboxes {
        let mailbox = mailbox.trim();
        if mailbox.is_empty() {
            continue;
        }
        if session.is_dead() {
            failed.push(ExchangeMemberFailure {
                mailbox: mailbox.to_string(),
                reason: "not attempted: the sign-in session ended; sign in again and retry"
                    .to_string(),
            });
            continue;
        }
        match op(mailbox).await {
            Ok(()) => succeeded.push(mailbox.to_string()),
            Err(err) => {
                session.note_code(err.ui_code());
                failed.push(ExchangeMemberFailure {
                    mailbox: mailbox.to_string(),
                    reason: err.to_string(),
                });
            }
        }
    }
    (succeeded, failed)
}

/// Removes one or more mailboxes from the managed scope group. Removing a
/// non-member is a no-op success; per-mailbox failures are collected.
#[tauri::command]
pub async fn remove_exchange_scope_group_members(
    state: State<'_, AppState>,
    tenant_id: String,
    app_id: String,
    mailboxes: Vec<String>,
) -> Result<ExchangeMemberMutationResult, UiError> {
    let exo = exchange_client_checked(&state, &tenant_id).await?;
    let group_name = load_tenant_defaults(&tenant_id).group_name_for(&app_id);
    let (succeeded, failed) = mutate_members(&mailboxes, |mailbox| {
        exo.remove_group_member(&group_name, mailbox)
    })
    .await;
    Ok(ExchangeMemberMutationResult {
        group_name,
        group_created: false,
        succeeded,
        failed,
    })
}

// ---------------- Consolidate a scope source onto the managed group ---------
//
// One core, two callers: the legacy-AAP migration (source = the policies'
// groups) and `move_exchange_scope_to_managed_group` (source = the groups the
// app's existing management scope already references). Both end at the same
// place — the scope's `MemberOfGroup` filter naming the toolkit-managed group
// alone — so an operator adjusts reach by editing ONE group's membership.
//
// The whole design point is fail-closed. Everything here exists so a
// consolidation that can't be *proved* complete leaves the scope on its
// original groups instead of narrowing what the app can reach: an integration
// that silently stops seeing a mailbox reports "not found", not "denied", which
// is the hardest kind of outage to trace back to a permission change.

/// Outcome of consolidating `source_dns`' membership onto the managed group.
pub(super) struct ScopeGroupConsolidation {
    pub(super) group_name: String,
    /// Mailboxes copied in (dry run: that *would* be copied).
    pub(super) copied: Vec<String>,
    /// Source members that could not be verified present in the managed group.
    /// Non-empty ⇒ the scope stays on its source groups.
    pub(super) unverified: Vec<String>,
    /// The group DNs the scope filter should reference — the managed group's DN
    /// alone on a fully-verified copy, else `source_dns` unchanged.
    pub(super) scope_dns: Vec<String>,
    /// `true` when `scope_dns` is the managed group (i.e. the move is on).
    pub(super) consolidated: bool,
    /// `true` when Cancel (or a dead session) stopped the member copy. The scope
    /// stays on its source groups, exactly as for an unverified copy.
    pub(super) incomplete: bool,
    /// Why the move is refused, when that is already known from reads alone —
    /// an unreadable source, or a managed group holding mailboxes the source
    /// doesn't. Lets a dry run say "this would be refused" instead of
    /// presenting a plan that cannot succeed. Also pushed to `warnings`.
    pub(super) refusal: Option<String>,
}

impl ScopeGroupConsolidation {
    /// The scope stays exactly where it is: nothing copied, nothing verified.
    fn kept(group_name: String, source_dns: &[String], unverified: Vec<String>) -> Self {
        Self {
            group_name,
            copied: Vec::new(),
            unverified,
            scope_dns: source_dns.to_vec(),
            consolidated: false,
            incomplete: false,
            refusal: None,
        }
    }
}

/// How many `Add-DistributionGroupMember` calls a consolidation keeps in flight.
/// Serial adds made a several-thousand-member group a many-minute wait with no
/// way out; a small fixed width keeps it well inside Exchange's per-tenant
/// throttling, and the gateway's own retry/backoff absorbs a 429.
const MEMBER_COPY_CONCURRENCY: usize = 4;

/// In-flight width for the per-group READS around a consolidation (source
/// membership, resolving each retired group). Read-only, so the same small
/// width as the copy keeps them inside Exchange's per-tenant throttling.
const EXO_READ_CONCURRENCY: usize = 4;

/// Inputs to [`consolidate_scope_group`], named at the call site (several are
/// `&str`/`&[String]`, easy to transpose positionally).
#[derive(Clone, Copy)]
pub(super) struct ConsolidateParams<'a> {
    pub(super) exo: &'a ExchangeClient,
    pub(super) app_id: &'a str,
    /// The groups whose membership is copied: the policies' groups, or the
    /// groups the app's scope names today.
    pub(super) source_dns: &'a [String],
    pub(super) tenant_defaults: &'a TenantDefaults,
    pub(super) dry_run: bool,
    /// The app's management-scope filter as Exchange has it now, if the scope
    /// exists. When it already names the managed group alone, extra members in
    /// that group are the app's CURRENT reach, not a widening.
    pub(super) live_filter: Option<&'a str>,
    /// The caller's run token (claimed once, before its first await).
    pub(super) cancel: &'a CancelToken,
}

/// Copies every member of `source_dns`' groups into the toolkit-managed group
/// and decides — fail-closed — which DNs the scope filter should name.
/// `dry_run` reads only: it enumerates and reports, and creates/copies nothing.
///
/// The copy stops on Cancel or a dead session, and a stopped copy keeps the
/// source — the verify step would refuse a partial copy anyway, and repointing
/// after the operator pressed Cancel is not what they asked for.
pub(super) async fn consolidate_scope_group(
    params: ConsolidateParams<'_>,
    warnings: &mut Vec<String>,
) -> ScopeGroupConsolidation {
    let ConsolidateParams {
        exo,
        app_id,
        source_dns,
        tenant_defaults,
        dry_run,
        live_filter,
        cancel,
    } = params;
    let group_name = tenant_defaults.group_name_for(app_id);
    let keep_source = |warnings: &mut Vec<String>, why: String| {
        warnings.push(format!(
            "{why} — the management scope was left pointing at its current group(s); \
             nothing this app can reach has changed."
        ));
    };

    // 1. Enumerate the source membership. An EMPTY source group is treated as
    //    unreadable, not as "no mailboxes": `Get-DistributionGroupMember` also
    //    returns nothing for a Microsoft 365 group (its members need
    //    `Get-UnifiedGroupLinks`), and consolidating that onto an empty managed
    //    group would cut the app off from every mailbox at once.
    //    Fetch, then plan: the enumeration is the only part that needs a client,
    //    and `plan_source_membership` owns every rule about what the results
    //    mean — including the load-bearing "an empty list is unreadable, not
    //    empty" one — so those rules are unit-testable without a session.
    //
    //    Read [`EXO_READ_CONCURRENCY`] groups at a time rather than one after
    //    another (each read is a proxied cmdlet of seconds). `buffered`, not
    //    `buffer_unordered`: the reads come back in `source_dns` order, so the
    //    plan — and the member order it hands the copy — is the same as a
    //    serial walk's. Every read's outcome is kept; an error stays a per-group
    //    `Err` the planner refuses on.
    //    (The futures are built into a `Vec` first: a stream `.map` closure
    //    returning a borrowing `async` block trips rustc's higher-ranked `Send`
    //    inference at the `#[tauri::command]` boundary.)
    let pending: Vec<_> = source_dns
        .iter()
        .map(|dn| async move {
            let result = exo
                .list_group_members(dn)
                .await
                .map_err(|err| err.to_string());
            (dn, result)
        })
        .collect();
    let reads: Vec<(&String, Result<Vec<ExoGroupMember>, String>)> =
        futures_util::stream::iter(pending)
            .buffered(EXO_READ_CONCURRENCY)
            .collect()
            .await;
    let planned = plan_source_membership(
        &reads
            .iter()
            .map(|(dn, result)| SourceGroupRead {
                dn: dn.as_str(),
                members: match result {
                    Ok(list) => Ok(list.as_slice()),
                    Err(err) => Err(err.clone()),
                },
            })
            .collect::<Vec<_>>(),
    );
    let members = match planned {
        Ok(members) => members,
        Err(unreadable) => {
            let why = Refusal::UnreadableSourceGroups(unreadable).to_string();
            keep_source(warnings, why.clone());
            return ScopeGroupConsolidation {
                refusal: Some(why),
                ..ScopeGroupConsolidation::kept(group_name, source_dns, Vec::new())
            };
        }
    };

    let copied: Vec<String> = members.iter().map(|m| m.identity.clone()).collect();

    // 1b. What the managed group ALREADY holds, read once for two uses.
    //
    //     The extras check. The move means "the managed group equals the
    //     source", so a member the source doesn't have would be a widening, not
    //     a copy (`Refusal::ExtraManagedMembers` — e.g. a G1 copy left by an
    //     earlier refused run, before the policy moved to G2). A missing group
    //     reads as empty (`invoke_optional`). A real run refuses here, before
    //     writing anything into a group it would not repoint at; the post-copy
    //     re-read in step 3 is still the authoritative check. Not applied when
    //     the live scope ALREADY names the managed group alone: its members are
    //     then the app's current reach, so nothing can widen, and refusing would
    //     block every re-run once an operator edits the managed group (which is
    //     how reach is meant to be edited).
    //
    //     The skip set. A source member already in the group is not added again
    //     in step 2 (`copy_members`). Every such add used to go out anyway — one
    //     proxied cmdlet of seconds that changed nothing — and re-runs are
    //     routine: a cancelled copy, a KEPT policy, a refused repoint. So a REAL
    //     run reads the group even when the live scope already names it; a plan
    //     copies nothing, so it reads only for the extras check.
    let managed_is_live = match live_filter {
        Some(filter) => matches!(
            exo.get_distribution_group(&group_name).await,
            Ok(Some(g)) if g
                .distinguished_name
                .as_deref()
                .is_some_and(|dn| filter_names_only_group(filter, dn))
        ),
        None => false,
    };
    let mut refusal = None;
    let mut already_in: HashSet<String> = HashSet::new();
    if !(managed_is_live && dry_run) {
        match exo.list_group_members(&group_name).await {
            Ok(existing) => {
                let extras = if managed_is_live {
                    Vec::new()
                } else {
                    extra_members(&members, &existing)
                };
                if !extras.is_empty() {
                    let why = Refusal::ExtraManagedMembers(extras).to_string();
                    if !dry_run {
                        keep_source(warnings, why.clone());
                        return ScopeGroupConsolidation {
                            refusal: Some(why),
                            ..ScopeGroupConsolidation::kept(group_name, source_dns, Vec::new())
                        };
                    }
                    warnings.push(format!("the move would be refused: {why}"));
                    refusal = Some(why);
                }
                already_in = existing
                    .iter()
                    .filter_map(source_member)
                    .map(|m| m.key)
                    .collect();
            }
            Err(err) if dry_run => warnings.push(format!(
                "could not read '{group_name}' to check it holds no mailbox beyond the source \
                 ({err}); the move re-checks before repointing"
            )),
            // A real run re-reads the group after the copy, and that read
            // decides; an unread group only means no add is skipped.
            Err(_) => {}
        }
    }

    if dry_run {
        return ScopeGroupConsolidation {
            group_name,
            copied,
            unverified: Vec::new(),
            // A plan mutates nothing, so the live filter is still the source's.
            scope_dns: source_dns.to_vec(),
            consolidated: false,
            incomplete: false,
            refusal,
        };
    }

    // 2. Create the managed group if needed and copy the membership in.
    //    Individual failures are collected, not fatal — step 3 is what decides.
    if cancel.is_cancelled() {
        keep_source(
            warnings,
            format!("stopped before anything was copied into '{group_name}'"),
        );
        return ScopeGroupConsolidation {
            incomplete: true,
            ..ScopeGroupConsolidation::kept(group_name, source_dns, copied)
        };
    }
    let managed_dn = match exo
        .ensure_security_group(&group_name, &sanitize_alias(&group_name))
        .await
    {
        Ok(g) => g.distinguished_name,
        Err(err) => {
            keep_source(warnings, format!("could not create '{group_name}' ({err})"));
            return ScopeGroupConsolidation::kept(group_name, source_dns, copied);
        }
    };
    let session = SessionDead::new();
    let copy = copy_members(exo, &group_name, &members, &already_in, cancel, &session).await;
    for (identity, err) in &copy.failed {
        warnings.push(format!("could not add {identity} to {group_name}: {err}"));
    }
    if copy.not_attempted > 0 || cancel.is_cancelled() || session.is_dead() {
        let why = if session.is_dead() {
            "the session ended"
        } else {
            "the run was cancelled"
        };
        keep_source(
            warnings,
            format!(
                "{why} while copying mailboxes into '{group_name}' ({} of {} not copied)",
                members.len() - copy.landed.len(),
                members.len()
            ),
        );
        let (landed, not_landed): (Vec<&SourceMember>, Vec<&SourceMember>) = members
            .iter()
            .partition(|m| copy.landed.contains(m.key.as_str()));
        return ScopeGroupConsolidation {
            copied: landed.iter().map(|m| m.identity.clone()).collect(),
            incomplete: true,
            ..ScopeGroupConsolidation::kept(
                group_name,
                source_dns,
                not_landed.iter().map(|m| m.identity.clone()).collect(),
            )
        };
    }

    // 3. Verify against the group's ACTUAL membership rather than trusting the
    //    adds: EXO accepts some recipient types and then doesn't list them. The
    //    same read names any member the source does not have (moot when the
    //    live scope is already the managed group — see step 1b).
    let skip_extras = managed_is_live
        || live_filter
            .zip(managed_dn.as_deref())
            .is_some_and(|(filter, dn)| filter_names_only_group(filter, dn));
    let (present, extras): (HashSet<String>, Vec<String>) =
        match exo.list_group_members(&group_name).await {
            Ok(list) => (
                list.iter()
                    .filter_map(source_member)
                    .map(|m| m.key)
                    .collect(),
                if skip_extras {
                    Vec::new()
                } else {
                    extra_members(&members, &list)
                },
            ),
            Err(err) => {
                keep_source(
                    warnings,
                    format!("could not re-read '{group_name}' to verify the copy ({err})"),
                );
                return ScopeGroupConsolidation::kept(group_name, source_dns, copied);
            }
        };
    let present_keys: Vec<String> = present.iter().cloned().collect();
    let unverified = unverified_members(&members, &present_keys);

    // 4. The decision itself is pure and lives in `azapptoolkit-exchange`, where
    //    it is unit-testable without a signed-in session. It re-parses the
    //    filter it is about to replace, so the plan can never disagree with what
    //    gets overwritten. Sources were proved readable above, hence `&[]`.
    let source_filter = member_of_group_filter(source_dns);
    let plan = plan_consolidation(
        &source_filter,
        managed_dn.as_deref(),
        &[],
        unverified.len(),
        &extras,
    );
    let (scope_dns, consolidated) = match plan {
        Ok(plan) => (plan.scope_dns, true),
        Err(why) => {
            keep_source(
                warnings,
                match why {
                    // Name the mailboxes: this is the refusal an operator can act on.
                    Refusal::UnverifiedMembers(n) => format!(
                        "{n} of {} mailbox(es) could not be verified in '{group_name}' ({})",
                        members.len(),
                        unverified.join(", ")
                    ),
                    other => other.to_string(),
                },
            );
            (source_dns.to_vec(), false)
        }
    };
    ScopeGroupConsolidation {
        group_name,
        copied: members
            .iter()
            .filter(|m| present.contains(&m.key))
            .map(|m| m.identity.clone())
            .collect(),
        unverified,
        scope_dns,
        consolidated,
        incomplete: false,
        refusal: None,
    }
}

/// What [`copy_members`] did: the keys that landed (the ones the group already
/// held included), the adds that failed for good (identity, error), and how
/// many never started.
struct MemberCopy {
    landed: HashSet<String>,
    failed: Vec<(String, ExchangeError)>,
    not_attempted: usize,
}

/// Adds `members` to `group_name`, [`MEMBER_COPY_CONCURRENCY`] at a time, each
/// add gated on Cancel and on a dead session (a dead session fails every
/// remaining add identically). Then retries each failed add ONCE, serially,
/// under the same gates: concurrent adds to one group can collide on Exchange's
/// "object was modified" conflict, which a second, uncontended attempt clears.
///
/// A member whose key is in `already_in` (the group as the caller read it just
/// before the copy) gets no add: it counts as landed as it stands, so a stopped
/// copy still reports it copied and its "N of M not copied" count stays right.
/// The client would swallow the add's "already a member" reply anyway, but only
/// after a proxied cmdlet per mailbox — the whole cost of a re-run. Nothing
/// here is trusted for the repoint: the caller's post-copy re-read decides.
///
/// Owned items (not `members.iter()`): a stream of borrowed items trips the
/// higher-ranked `Send` check `#[tauri::command]` futures must pass.
async fn copy_members(
    exo: &ExchangeClient,
    group_name: &str,
    members: &[SourceMember],
    already_in: &HashSet<String>,
    cancel: &CancelToken,
    session: &SessionDead,
) -> MemberCopy {
    let (present, missing): (Vec<SourceMember>, Vec<SourceMember>) = members
        .iter()
        .cloned()
        .partition(|m| already_in.contains(&m.key));
    let outcomes: Vec<(SourceMember, Option<Result<(), ExchangeError>>)> =
        futures_util::stream::iter(missing)
            .map(|m| {
                let (group_name, session) = (group_name.to_string(), session.clone());
                async move {
                    if cancel.is_cancelled() || session.is_dead() {
                        return (m, None);
                    }
                    let result = exo.add_group_member(&group_name, &m.identity).await;
                    if let Err(err) = &result {
                        session.note_code(err.ui_code());
                    }
                    (m, Some(result))
                }
            })
            .buffer_unordered(MEMBER_COPY_CONCURRENCY)
            .collect()
            .await;

    let mut copy = MemberCopy {
        landed: present.into_iter().map(|m| m.key).collect(),
        failed: Vec::new(),
        not_attempted: 0,
    };
    let mut retry: Vec<(SourceMember, ExchangeError)> = Vec::new();
    for (m, outcome) in outcomes {
        match outcome {
            None => copy.not_attempted += 1,
            Some(Ok(())) => {
                copy.landed.insert(m.key);
            }
            Some(Err(err)) => retry.push((m, err)),
        }
    }
    for (m, first) in retry {
        if cancel.is_cancelled() || session.is_dead() {
            copy.failed.push((m.identity, first));
            continue;
        }
        match exo.add_group_member(group_name, &m.identity).await {
            Ok(()) => {
                copy.landed.insert(m.key);
            }
            Err(err) => {
                session.note_code(err.ui_code());
                copy.failed.push((m.identity, err));
            }
        }
    }
    copy
}

/// Resolves the groups a repoint left behind and reports what still references
/// them, so the result can name the cleanup candidate instead of saying "the
/// previous group".
///
/// Best-effort by design: a group that no longer resolves, or a reference read
/// that fails, yields `reference_check_complete: false` — the operator still
/// sees the DN (which is what they need to find it), but no delete affordance
/// is offered on an unknown.
pub(super) async fn retired_scope_groups(
    exo: &ExchangeClient,
    source_dns: &[String],
) -> Vec<RetiredScopeGroupDto> {
    retired_scope_groups_per_app(exo, &[source_dns])
        .await
        .pop()
        .unwrap_or_default()
}

/// [`retired_scope_groups`] for several repoints at once: one list per entry
/// of `per_app`, in order, each holding exactly what a lone call would report
/// against the same tenant state — on ONE read of each reference authority
/// and one `Get-Group` per distinct DN, however many apps retired it.
///
/// The whole-tenant AAP migration names every consolidated app's retired
/// groups through this after its last app (`aap_migration::name_retired_groups`).
/// Asking per app read every management scope and every policy in the tenant
/// once per app, and the scope list grows by one per migrated app.
pub(super) async fn retired_scope_groups_per_app(
    exo: &ExchangeClient,
    per_app: &[&[String]],
) -> Vec<Vec<RetiredScopeGroupDto>> {
    // Each DN once, first-seen order; an app's own list keeps its order below.
    let mut seen: HashSet<&str> = HashSet::new();
    let distinct: Vec<&String> = per_app
        .iter()
        .flat_map(|dns| dns.iter())
        .filter(|dn| seen.insert(dn.as_str()))
        .collect();
    if distinct.is_empty() {
        return vec![Vec::new(); per_app.len()];
    }
    // Both reads are org-wide and independent of the per-group loop below.
    let (scopes, policies) = futures_util::join!(
        exo.list_management_scopes(),
        exo.get_application_access_policies(),
    );
    let readable = scopes.is_ok() && policies.is_ok();
    let scopes = scopes.unwrap_or_default();
    let policies = policies.unwrap_or_default();

    // Resolved EXO_READ_CONCURRENCY at a time, in `distinct` order (`buffered`)
    // so each answer pairs with its DN by position.
    // (Futures collected first — see the source-membership read.)
    let pending: Vec<_> = distinct
        .iter()
        .map(|dn| async move { exo.get_group(dn).await.ok().flatten() })
        .collect();
    let resolved: Vec<Option<_>> = futures_util::stream::iter(pending)
        .buffered(EXO_READ_CONCURRENCY)
        .collect()
        .await;

    // One answer per group, handed to every app that retired it.
    let answers: HashMap<&str, RetiredScopeGroupDto> = distinct
        .iter()
        .zip(resolved)
        .map(|(dn, resolved)| {
            let group = GroupIdentity {
                distinguished_name: (*dn).clone(),
                name: resolved.as_ref().and_then(|g| g.name.clone()),
                primary_smtp_address: resolved
                    .as_ref()
                    .and_then(|g| g.primary_smtp_address.clone()),
            };
            let still_referenced_by = references_to_group(&group, &scopes, &policies);
            let answer = RetiredScopeGroupDto {
                display_name: group.name.clone(),
                primary_smtp_address: group.primary_smtp_address.clone(),
                distinguished_name: group.distinguished_name,
                still_referenced_by,
                // A group we couldn't resolve can't be matched by name either,
                // so its policy check is unreliable — report the whole check
                // as incomplete rather than a clean bill of health.
                reference_check_complete: readable && resolved.is_some(),
            };
            (dn.as_str(), answer)
        })
        .collect();
    per_app
        .iter()
        .map(|dns| dns.iter().map(|dn| answers[dn.as_str()].clone()).collect())
        .collect()
}

/// Deletes a group a consolidation retired — the explicit, separately confirmed
/// cleanup step, never a side effect of the move.
///
/// **`Remove-DistributionGroup` is not reversible**, so every guard is re-checked
/// against live state here rather than trusted from the caller's snapshot:
///
/// 1. the group must still exist *as a distribution / mail-enabled security
///    group* (so a mistyped identity can't match something else);
/// 2. it must not be this app's toolkit-managed scope group — that is the group
///    the scope was just repointed *onto*, and deleting it would cut the app off
///    from every mailbox;
/// 3. nothing the toolkit can enumerate may still reference it, and that check
///    must have completed — an unknown is refused, not assumed clean.
///
/// The residual risk the toolkit cannot check for (mail flow, transport rules,
/// nesting, non-Exchange consumers) is stated in the UI; this command is the
/// last gate, not the only one.
#[tauri::command]
pub async fn delete_exchange_scope_group(
    state: State<'_, AppState>,
    tenant_id: String,
    app_id: String,
    group_identity: String,
) -> Result<(), UiError> {
    let exo = exchange_client_checked(&state, &tenant_id).await?;
    let defaults = load_tenant_defaults(&tenant_id);

    let Some(group) = exo.get_distribution_group(&group_identity).await? else {
        return Err(UiError::not_found(
            "group",
            format!(
                "no distribution or mail-enabled security group matches '{group_identity}' — it \
                 may already have been deleted."
            ),
        ));
    };
    let identity = GroupIdentity {
        distinguished_name: group
            .distinguished_name
            .clone()
            .unwrap_or_else(|| group_identity.clone()),
        name: group.name.clone(),
        primary_smtp_address: group.primary_smtp_address.clone(),
    };

    let managed = defaults.group_name_for(&app_id);
    if identity.matches(&managed) {
        return Err(UiError::validation(
            "managed_group",
            format!(
                "'{managed}' is the toolkit-managed scope group this app's management scope now \
                 points at. Deleting it would remove the app's mailbox access entirely."
            ),
        ));
    }

    // Re-check references live; the caller's snapshot is advisory. The two
    // org-wide reads are independent, so they run concurrently — and under
    // `try_join!`, so EITHER failing still refuses the delete (fail closed).
    let (scopes, policies) = futures_util::try_join!(
        exo.list_management_scopes(),
        exo.get_application_access_policies(),
    )?;
    let references = references_to_group(&identity, &scopes, &policies);
    if !references.is_empty() {
        return Err(UiError::validation(
            "group_in_use",
            format!(
                "'{}' is still referenced by {}. Repoint or remove those first.",
                identity
                    .name
                    .as_deref()
                    .unwrap_or(&identity.distinguished_name),
                references.join(", ")
            ),
        ));
    }

    exo.remove_distribution_group(&identity.distinguished_name)
        .await?;
    // Nothing to invalidate: a distribution group is absent from the app/SP
    // pairing + name indexes, and both the scope-group listing and the scope
    // verdict are read live (the verdict keys off the scope's own filter, which
    // this doesn't touch) — the same reasoning as the membership mutators.
    Ok(())
}

/// Reads this app's management scope before anything access-affecting
/// happens, and refuses unless what is there is something the caller can
/// reason about. The one existing-scope guard for both paths that assign roles
/// against a scope and then strip org-wide grants: the scoped grant
/// (`apply_exchange_mailbox_scope`) and the legacy-policy migration
/// (`migrate_one`). Each then decides agreement with [`scope_filter_agrees`].
///
/// Returns the existing recipient filter, or `None` when no scope exists yet —
/// the clean path, where the caller's `ensure_management_scope` creates it with
/// exactly the filter the caller computed.
///
/// FAIL CLOSED on a scope that exists with **no** `RecipientRestrictionFilter`
/// (`scope_filter_unreadable`). Such a scope confines nothing, and
/// `ensure_management_scope` is create-only, so it is kept rather than
/// replaced. Proceeding assigns this app's roles against an unrestricted scope
/// and then strips its org-wide Entra grants (and, migrating, deletes the
/// legacy policy) — leaving the app reaching every mailbox in the tenant while
/// the report says it was confined, the one outcome this whole flow exists to
/// prevent. `consequence` is the caller's sentence for what proceeding would
/// have done, so each path's refusal names its own stakes.
///
/// A failed read refuses too, never "no scope yet": `ensure_management_scope`
/// re-reads and aborts on a *persistent* failure anyway, so this closes the
/// transient case where the first read errs, the second succeeds, and the
/// pre-existing scope is never compared at all. Refusing is safe because the
/// caller runs this BEFORE any role, scope, grant or policy write, so the app
/// is left exactly as it was — the status quo, not a half-applied state.
/// AGENTS.md: "Repointing a management scope is an explicit action, and
/// fail-closed."
pub(super) async fn existing_scope_filter_checked(
    exo: &ExchangeClient,
    scope_name: &str,
    consequence: &str,
) -> Result<Option<String>, UiError> {
    let read = exo.get_management_scope(scope_name).await?;
    scope_filter_decision(read, scope_name, consequence)
}

/// The decision half of [`existing_scope_filter_checked`], split out so the
/// fail-closed rule is unit-testable without an Exchange round trip.
pub(super) fn scope_filter_decision(
    read: Option<ExoManagementScope>,
    scope_name: &str,
    consequence: &str,
) -> Result<Option<String>, UiError> {
    match read {
        None => Ok(None),
        Some(scope) => match scope.recipient_filter {
            Some(filter) => Ok(Some(filter)),
            None => Err(UiError::validation(
                "scope_filter_unreadable",
                format!(
                    "a management scope “{scope_name}” already exists for this app but has no \
                     recipient restriction filter, so it confines nothing — and Exchange keeps the \
                     existing scope rather than replacing it. {consequence} Nothing was changed. \
                     Review the scope in Exchange, or use “Move to managed group” to consolidate \
                     onto the toolkit-managed group."
                ),
            )),
        },
    }
}

/// Whether `current` confines access to exactly the groups `wanted` names.
///
/// Compares what each filter PROVES, not raw strings: Exchange normalizes OPATH
/// whitespace, quoting and parenthesization, so a byte comparison would call an
/// identical filter divergent. A `current` this parser cannot fully read is
/// NEVER agreement — an unstatable reach cannot be asserted equal to an intended
/// one, and treating "cannot read" as "matches" is exactly how a stale scope
/// would slip past the guard below.
///
/// DNs are case-FOLDED (`targets::exact_scope_dns`), like the post-write proof
/// in `set_management_scope_filter`: Exchange echoes DNs in its own casing, so
/// a raw comparison refused a scope that had just been repointed correctly.
/// And it is a PROOF, not a DN-set comparison: a current filter that names the
/// wanted groups but also carries an `-or`/`-and`/`-not` clause used to compare
/// equal, and the migration then bound the app's roles to a scope reaching
/// other mailboxes. `wanted` must be a pure OR-chain too —
/// `member_of_group_filter` output always is.
pub(super) fn scope_filter_agrees(current: &str, wanted: &str) -> bool {
    exact_scope_dns(current).is_some_and(|c| Some(c) == exact_scope_dns(wanted))
}

/// Establishes the recipient filter Exchange **actually has** on `scope_name`,
/// repointing it when permitted, and refusing when it diverges and we may not.
///
/// This is the guard that makes the migration fail closed on a stale scope.
/// `ensure_management_scope` is create-only, so a scope left by an earlier
/// partial migration — or made by hand — keeps its own filter. Previously the
/// repoint was gated on `consolidated && scope_override.is_none()`, and when
/// that gate was false the flow simply carried on: `assign_scoped_roles` bound
/// the app's Exchange roles to that stale scope, `remove_unscoped_grants`
/// stripped its org-wide Entra grants, and the legacy policy was deleted. The
/// app's live mailbox reach silently became whatever the stale scope covered —
/// wider, narrower or simply *different* — while the report printed the filter
/// this run had computed. A migration that reports success while redirecting an
/// application's mailbox access is the exact outcome this product exists to
/// prevent, so a divergence we cannot correct is fatal for that app.
///
/// Returns the filter in force, which the caller reports instead of its own.
pub(super) async fn reconcile_scope_filter(
    exo: &ExchangeClient,
    scope_name: &str,
    existing_filter: Option<&str>,
    wanted_filter: &str,
    may_repoint: bool,
    warnings: &mut Vec<String>,
) -> Result<String, UiError> {
    // No pre-existing scope: `ensure_management_scope` just created it with
    // exactly this filter, so that is what is live.
    let Some(current) = existing_filter else {
        return Ok(wanted_filter.to_string());
    };

    // Compare what the filters prove, not the raw strings: Exchange normalizes
    // OPATH whitespace, quoting and parenthesization, so a byte comparison
    // would call an identical filter divergent. An unreadable or compound
    // current filter is treated as divergent — we cannot claim it confines
    // what we intend.
    if scope_filter_agrees(current, wanted_filter) {
        return Ok(current.to_string());
    }

    if !may_repoint {
        return Err(UiError::validation(
            "scope_filter_mismatch",
            format!(
                "a management scope “{scope_name}” already exists for this app and either confines a \
                 different set of groups than this migration computed or has a filter that does more \
                 than name groups. Exchange keeps the \
                 existing scope rather than replacing it, and this run is not permitted to repoint \
                 it — either the group consolidation could not be verified, or an explicit scope \
                 name was supplied that may be shared with other applications. Assigning roles \
                 against it and then removing the org-wide grants would change what this app \
                 reaches in a way that was not asked for, so nothing was changed. Review the scope \
                 in Exchange, or use “Move to managed group” to consolidate onto the \
                 toolkit-managed group."
            ),
        ));
    }

    repoint_scope_if_stale(exo, scope_name, current, wanted_filter, warnings).await;

    // PROVE the repoint landed. `repoint_scope_if_stale` is documented as never
    // fatal — it warns and leaves the scope as it was, which is the safe
    // direction for a caller that stops there. This caller does not stop: it
    // goes on to assign roles and strip grants, so a warning is not enough.
    let after = exo
        .get_management_scope(scope_name)
        .await?
        .and_then(|s| s.recipient_filter);
    match after.as_deref() {
        Some(f) if scope_filter_agrees(f, wanted_filter) => Ok(f.to_string()),
        _ => Err(UiError::validation(
            "scope_filter_mismatch",
            format!(
                "management scope “{scope_name}” does not confine access to exactly the groups this \
                 migration computed (its filter could not be rewritten, or the rewrite did not \
                 land), so the app's roles were NOT \
                 assigned and its org-wide grants were left in place. Nothing this app can reach \
                 has changed. Inspect the scope in Exchange."
            ),
        )),
    }
}

/// Points an existing management scope at `wanted_filter` when its current
/// filter names a different group set. A no-op when the scope is already right.
/// Never fatal: a failed repoint leaves the scope as it was, which is the
/// wider-or-equal side, so it warns rather than erroring out mid-flow.
///
/// `current` comes from [`existing_scope_filter_checked`], which the caller has
/// already run — so by the time this is reached the scope is known to exist and
/// to carry a filter. It is deliberately not re-read here: the unfiltered case
/// is fatal and belongs to that guard, not to a function documented as never
/// fatal.
pub(super) async fn repoint_scope_if_stale(
    exo: &ExchangeClient,
    scope_name: &str,
    current: &str,
    wanted_filter: &str,
    warnings: &mut Vec<String>,
) {
    // Refuse to overwrite a filter a rebuild would not reproduce: Exchange
    // applies a scope's filter to EVERY role assignment on it, so dropping an
    // `-and` restriction or a `-not` exclusion here widens mailbox reach
    // silently. Leaving the scope alone is the safe direction — the app keeps
    // exactly the access it has.
    let current_dns = match rewritable_scope_dns(current) {
        Ok(dns) => dns,
        Err(why) => {
            warnings.push(format!(
                "management scope '{scope_name}' was left as it is: {why}. Its filter is \
                 ({current}) — repoint it in Exchange if this app should use the \
                 toolkit-managed group."
            ));
            return;
        }
    };
    // Case-folded: a scope Exchange echoes in its own casing already names the
    // wanted groups, and a redundant `Set-ManagementScope` is a write to every
    // role assignment on it. `current_dns` is proven rewritable; `wanted` must
    // prove the same, or this is not agreement.
    if exact_scope_dns(wanted_filter).is_some_and(|w| {
        w == current_dns
            .iter()
            .map(|d| fold_dn(d))
            .collect::<HashSet<_>>()
    }) {
        return;
    }
    match exo
        .set_management_scope_filter(scope_name, wanted_filter)
        .await
    {
        Ok(_) => warnings.push(format!(
            "management scope '{scope_name}' already existed and pointed at a different group set; \
             it now points at the toolkit-managed group. Exchange applies this to every role \
             assignment using the scope, and can take 30 min–2 h to propagate."
        )),
        Err(err) => warnings.push(format!(
            "management scope '{scope_name}' still points at its previous group set — the repoint \
             failed ({err}). Nothing this app can reach has changed."
        )),
    }
}

/// Moves an already-scoped app onto the toolkit-managed group: copies the
/// mailboxes its management scope reaches today into `app_scope_group_<appId>`
/// and repoints the scope at that group.
///
/// The counterpart to the legacy-AAP migration for apps that have already
/// migrated (their policy is gone, so the migration has nothing to find) or
/// that were scoped to a hand-made group. Same fail-closed core: unless every
/// mailbox is verified present in the managed group, the scope keeps its
/// current filter.
///
/// `dry_run` reads only — it reports the mailboxes it would copy and changes
/// nothing.
///
/// The member copy is a write loop as long as the source group, so it claims
/// `scope_move_cancel` (stopped by [`cancel_scope_move`]) before its first
/// await; a stopped copy keeps the scope where it was and reports `incomplete`.
#[tauri::command]
pub async fn move_exchange_scope_to_managed_group(
    state: State<'_, AppState>,
    tenant_id: String,
    app_id: String,
    dry_run: bool,
) -> Result<ExchangeScopeConsolidationResult, UiError> {
    let cancel = state.scope_move_cancel.claim();
    let exo = exchange_client_checked(&state, &tenant_id).await?;
    let defaults = load_tenant_defaults(&tenant_id);
    let scope_name = defaults.scope_name_for(&app_id);
    let group_name = defaults.group_name_for(&app_id);
    let mut warnings = Vec::new();

    let Some(scope) = exo.get_management_scope(&scope_name).await? else {
        return Err(UiError::validation(
            "no_management_scope",
            format!(
                "no management scope named '{scope_name}' exists for this app, so there is \
                 nothing to move. Use “Grant scoped access” to scope it to the managed group."
            ),
        ));
    };
    let previous_filter = scope.recipient_filter.clone();
    let Some(current_filter) = previous_filter.as_deref() else {
        return Err(UiError::validation(
            "no_scope_filter",
            format!(
                "management scope '{scope_name}' has no recipient filter to read, so the \
                 mailboxes it covers can't be determined."
            ),
        ));
    };
    // The move rewrites this filter from a DN list, so it may only proceed when
    // a rebuild would reproduce the filter exactly. A clause we can't reproduce
    // — an `-and` recipient-type restriction, a `-not` exclusion — would be
    // dropped by the rewrite and widen what every role assignment on this scope
    // reaches. Refusing is the outcome, not a fallback.
    let source_dns = rewritable_scope_dns(current_filter).map_err(|why| {
        UiError::validation(
            match why {
                UnrewritableFilter::NoGroupClauses => "no_scope_group",
                _ => "unsupported_scope_filter",
            },
            format!(
                "management scope '{scope_name}' can't be moved onto the toolkit-managed \
                 group because {why} (filter: {current_filter}). Nothing was changed — edit \
                 the scope in Exchange if this app should use the managed group."
            ),
        )
    })?;

    // Already on the managed group: nothing to do. Resolving the group by name
    // (rather than trusting the filter's DN) keeps this honest if the group was
    // recreated and its DN changed. Case-folded: the filter's DNs are Exchange's
    // echo, `dn` comes from the group object, and the two can differ only in
    // casing — a raw compare repointed the scope again and then listed the
    // managed group itself as a retired cleanup candidate.
    if let Ok(Some(managed)) = exo.get_distribution_group(&group_name).await
        && let Some(dn) = managed.distinguished_name.as_deref()
        && source_dns.iter().all(|s| same_dn(s, dn))
    {
        return Ok(ExchangeScopeConsolidationResult {
            app_id,
            scope_name,
            group_name,
            previous_filter: previous_filter.clone(),
            scope_filter: previous_filter,
            members_copied: Vec::new(),
            members_unverified: Vec::new(),
            repointed: false,
            retired_groups: Vec::new(),
            dry_run,
            incomplete: false,
            refused: None,
            warnings: vec!["already scoped to the toolkit-managed group".into()],
        });
    }

    let consolidation = consolidate_scope_group(
        ConsolidateParams {
            exo: &exo,
            app_id: &app_id,
            source_dns: &source_dns,
            tenant_defaults: &defaults,
            dry_run,
            live_filter: Some(current_filter),
            cancel: &cancel,
        },
        &mut warnings,
    )
    .await;

    // The refusal is the plan's headline; don't repeat it as a note below it.
    if let Some(why) = &consolidation.refusal {
        warnings.retain(|w| !w.contains(why.as_str()));
    }
    if dry_run || !consolidation.consolidated {
        return Ok(ExchangeScopeConsolidationResult {
            app_id,
            scope_name,
            group_name: consolidation.group_name,
            previous_filter: previous_filter.clone(),
            scope_filter: previous_filter,
            members_copied: consolidation.copied,
            members_unverified: consolidation.unverified,
            repointed: false,
            // The scope still points at these groups, so nothing is retired —
            // reporting a cleanup candidate here would invite deleting a group
            // the app is still scoped to.
            retired_groups: Vec::new(),
            dry_run,
            incomplete: consolidation.incomplete,
            refused: consolidation.refusal,
            warnings,
        });
    }

    let wanted_filter = member_of_group_filter(&consolidation.scope_dns);
    exo.set_management_scope_filter(&scope_name, &wanted_filter)
        .await?;
    // Resolved AFTER the repoint, so this app's own scope is read in its new
    // state rather than assumed to have moved.
    let retired_groups = retired_scope_groups(&exo, &source_dns).await;
    warnings.push(format!(
        "{} Exchange can take 30 min–2 h to apply the change (the permission tester bypasses \
         that cache).",
        retired_groups_note(&retired_groups),
    ));
    // The scope's group set (and so the resolved verdict, its filter and its
    // group count) really changed — detail + audit state, not the app/SP set.
    invalidate_app_detail_state(&state.cache, &tenant_id);

    Ok(ExchangeScopeConsolidationResult {
        app_id,
        scope_name,
        group_name: consolidation.group_name,
        previous_filter,
        scope_filter: Some(wanted_filter),
        members_copied: consolidation.copied,
        members_unverified: consolidation.unverified,
        repointed: true,
        retired_groups,
        dry_run,
        incomplete: false,
        refused: None,
        warnings,
    })
}

/// Stops an in-progress [`move_exchange_scope_to_managed_group`] member copy.
/// Adds already in flight finish; none start after it, and the scope keeps its
/// current filter (a partial copy is never repointed at).
#[tauri::command]
pub fn cancel_scope_move(state: State<'_, AppState>) {
    state.scope_move_cancel.cancel();
}

/// The warning line for the group(s) a repoint retired — **named**, because "the
/// previous group can be cleaned up" left operators hunting through Exchange for
/// which one it meant. Falls back to the DN when a group no longer resolves by
/// name, since that is still enough to find it.
///
/// The claim tracks the check: "can be cleaned up" only when every group came
/// back with no reference *and* a completed check. Anything else says review,
/// because a scope the migration deliberately did not repoint (an operator-set
/// `scope_name` override that other apps may share) still points here.
pub(crate) fn retired_groups_note(groups: &[RetiredScopeGroupDto]) -> String {
    if groups.is_empty() {
        return "The previous group(s) are no longer this app's scope source.".to_string();
    }
    let names: Vec<&str> = groups
        .iter()
        .map(|g| {
            g.display_name
                .as_deref()
                .or(g.primary_smtp_address.as_deref())
                .unwrap_or(&g.distinguished_name)
        })
        .collect();
    let list = format!("'{}'", names.join("', '"));
    let verb = if names.len() == 1 { "is" } else { "are" };
    let clean = groups
        .iter()
        .all(|g| g.reference_check_complete && g.still_referenced_by.is_empty());
    if clean {
        format!(
            "{list} {verb} no longer referenced by any management scope or Application Access \
             Policy the toolkit can see, and can be cleaned up."
        )
    } else {
        format!(
            "{list} {verb} this app's previous scope source — review the notes before deleting."
        )
    }
}
