//! Per-original row locks for direct authorization under read-committed SQL.
//!
//! Eligibility predicates run after these checked no-op updates. Referenced
//! authority rows remain locked through commit. Session progress shares reads;
//! target and accounting mutations acquire exclusive locks from the outset.
//! Sorted distinct keys bound the work to the original, rather than its parts.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash as _, Hasher as _};

use anyhow::{Context as _, Result, ensure};

use super::super::{Database, DirectSqlOwner, DirectUploadSessionRecord};
use crate::backend::CheckedStatement;
use crate::direct_upload::DirectActorKind;
use crate::direct_upload::DirectActorSlot;
use crate::direct_upload::DirectPhysicalContext;
use crate::direct_upload::DirectPlacement;
use crate::direct_upload::DirectUploadTarget;
use crate::value::Value;

fn shared_lock(table: &str, column: &str, predicate: &str, values: Vec<Value>) -> CheckedStatement {
    // Most selectors bind a complete primary key. The authority selector uses
    // desired topology instead, so retain its independent set-lock snapshot.
    let mut statement = if table == "surface_write_authorities" {
        CheckedStatement::row_lock(table, column, predicate, values, 1)
    } else {
        CheckedStatement::point_lock(table, column, predicate, values)
    };
    statement.share_postgres_authority();
    statement
}

/// Locks an optional authority row without inventing an existence requirement.
fn optional_lock(
    table: &str,
    column: &str,
    predicate: &str,
    values: Vec<Value>,
) -> CheckedStatement {
    let mut statement = CheckedStatement::row_lock(table, column, predicate, values, 0);
    statement.expected_rows = None;
    statement
}

fn shared_optional_lock(
    table: &str,
    column: &str,
    predicate: &str,
    values: Vec<Value>,
) -> CheckedStatement {
    let mut statement = optional_lock(table, column, predicate, values);
    statement.share_postgres_authority();
    statement
}

impl Database {
    /// Locks the current credential and one exact granting membership before IAM eligibility.
    ///
    /// Shared owner locks are deduplicated by the direct transaction runner.
    /// No provider material or cross-request permission cache participates.
    ///
    /// # Errors
    /// Rejects missing actor, current granting membership, malformed claims or SQL failure.
    pub async fn direct_iam_statements(
        &self,
        claims: &aos_hub_model::auth::jwt::Claims,
        scope: &str,
        permission: aos_hub_model::domain::Permission,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        use aos_hub_model::domain::Role;
        use aos_hub_model::domain::iam::role_grants;
        let eligibility = self
            .direct_iam_fence(claims, scope, permission, now)
            .await?;
        let kind = match claims.owner_kind.as_str() {
            "user" => DirectActorKind::User,
            "service_account" => DirectActorKind::ServiceAccount,
            _ => anyhow::bail!("direct actor kind differs"),
        };
        let actor = DirectActorSlot {
            kind,
            numeric_id: crate::direct_upload::WireInteger::new(u64::try_from(claims.owner_id)?),
            incarnation: claims
                .owner_incarnation
                .clone()
                .context("direct actor incarnation absent")?,
        };
        let mut result = self.direct_owner_locks(scope, &actor).await?;
        if let Some(session) = &claims.browser_session_id_hash {
            result.push(shared_lock(
                "sessions",
                "last_seen_at",
                "id_hash = ?1 AND user_id = ?2 AND owner_incarnation = ?3",
                vals![session, claims.owner_id, &actor.incarnation],
            ));
        } else {
            result.push(shared_lock(
                "tokens",
                "last_used_at",
                "id = ?1 AND owner_kind = ?2 AND owner_id = ?3 AND owner_incarnation = ?4",
                vals![
                    &claims.sub,
                    &claims.owner_kind,
                    claims.owner_id,
                    &actor.incarnation
                ],
            ));
        }
        let roles = [
            Role::Owner,
            Role::Admin,
            Role::Maintainer,
            Role::Developer,
            Role::Viewer,
        ]
        .into_iter()
        .filter(|role| role_grants(*role).contains(&permission))
        .map(|role| format!("'{}'", role.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
        let grant = self.backend.query_opt(&format!(
            "SELECT membership.id, membership.scope_key, membership.role FROM memberships membership
             JOIN authorization_scope_ancestors ancestry ON ancestry.ancestor_scope_key = membership.scope_key
             JOIN authorization_scopes granted ON granted.scope_key = membership.scope_key
             LEFT JOIN orgs org ON org.id = granted.org_id
             WHERE ancestry.descendant_scope_key = ?1 AND membership.principal_kind = ?2 AND membership.principal_id = ?3
               AND membership.role IN ({roles}) AND granted.retired_at IS NULL AND (granted.org_id IS NULL OR org.deleted_at IS NULL)
             ORDER BY membership.id LIMIT 1"), &vals![scope, &claims.owner_kind, claims.owner_id],
        ).await?.context("direct current granting membership absent")?;
        result.push(shared_lock("memberships", "role", "id = ?1 AND principal_kind = ?2 AND principal_id = ?3 AND scope_key = ?4 AND role = ?5",
            vals![grant.get::<i64>(0)?, &claims.owner_kind, claims.owner_id, grant.get::<String>(1)?, grant.get::<String>(2)?]));
        result.push(eligibility);
        Ok(result)
    }

    pub(crate) async fn direct_owner_locks(
        &self,
        scope: &str,
        actor: &DirectActorSlot,
    ) -> Result<Vec<CheckedStatement>> {
        self.direct_owner_locks_inner(scope, actor, true, false)
            .await
    }

    async fn direct_owner_locks_inner(
        &self,
        scope: &str,
        actor: &DirectActorSlot,
        pin_incarnation: bool,
        lock_usage: bool,
    ) -> Result<Vec<CheckedStatement>> {
        let rows = self.backend.query(
            "SELECT scope.scope_key, scope.org_id FROM authorization_scopes scope
             JOIN authorization_scope_ancestors ancestry ON ancestry.ancestor_scope_key = scope.scope_key
             WHERE ancestry.descendant_scope_key = ?1 ORDER BY scope.scope_key LIMIT 9", &vals![scope],
        ).await?;
        ensure!(
            !rows.is_empty() && rows.len() <= 8,
            "direct scope ancestry is absent or unbounded"
        );
        let mut orgs = BTreeSet::new();
        let mut scopes = BTreeSet::new();
        for row in rows {
            scopes.insert(row.get::<String>(0)?);
            if let Some(org) = row.get::<Option<i64>>(1)? {
                orgs.insert(org);
            }
        }
        let actor_id = i64::try_from(actor.numeric_id.get())?;
        let table = match actor.kind {
            DirectActorKind::User => "users",
            DirectActorKind::ServiceAccount => {
                let row = self
                    .backend
                    .query_opt(
                        "SELECT org_id FROM service_accounts WHERE id = ?1",
                        &vals![actor_id],
                    )
                    .await?
                    .context("direct actor is absent")?;
                orgs.insert(row.get::<i64>(0)?);
                "service_accounts"
            }
        };
        // Check which orgs already have `org_quotas` and `org_usage` rows so
        // steady-state transactions skip the unconditional `INSERT INTO
        // org_quotas` statement that breaks PostgreSQL CTE lock grouping.
        let mut org_state: HashMap<i64, (bool, bool)> = HashMap::with_capacity(orgs.len());
        if !orgs.is_empty() {
            let placeholders = (0..orgs.len())
                .map(|index| format!("?{}", index + 1))
                .collect::<Vec<_>>()
                .join(", ");
            let params: Vec<Value> = orgs.iter().copied().map(Value::Int).collect();
            let sql = format!(
                "SELECT o.id, q.org_id, u.org_id
                   FROM orgs o
                   LEFT JOIN org_quotas q ON q.org_id = o.id
                   LEFT JOIN org_usage u ON u.org_id = o.id
                  WHERE o.id IN ({placeholders})"
            );
            for row in self.backend.query(&sql, &params).await? {
                let id: i64 = row.get(0)?;
                let has_quota = row.get::<Option<i64>>(1)?.is_some();
                let has_usage = row.get::<Option<i64>>(2)?.is_some();
                org_state.insert(id, (has_quota, has_usage));
            }
        }
        let mut result = Vec::new();
        for id in orgs {
            result.push(shared_lock("orgs", "updated_at", "id = ?1", vals![id]));
            // Absence means unlimited, but must not permit a concurrent cap
            // insertion to race a successful reservation. Materialize only when
            // the quota row does not yet exist.
            if matches!(org_state.get(&id), Some((false, _))) {
                result.push(CheckedStatement::unchecked(
                    "INSERT INTO org_quotas(org_id) VALUES (?1) ON CONFLICT(org_id) DO NOTHING",
                    vals![id],
                ));
            }
            result.push(shared_lock(
                "org_quotas",
                "max_bytes",
                "org_id = ?1",
                vals![id],
            ));
            if lock_usage {
                if matches!(org_state.get(&id), Some((_, true))) {
                    result.push(CheckedStatement::point_lock(
                        "org_usage",
                        "used_bytes",
                        "org_id = ?1",
                        vals![id],
                    ));
                } else {
                    result.push(optional_lock(
                        "org_usage",
                        "used_bytes",
                        "org_id = ?1",
                        vals![id],
                    ));
                }
            }
        }
        for scope in scopes {
            result.push(shared_lock(
                "authorization_scopes",
                "retired_at",
                "scope_key = ?1",
                vals![scope],
            ));
        }
        if pin_incarnation {
            result.push(shared_lock(
                table,
                "principal_incarnation",
                "id = ?1 AND principal_incarnation = ?2",
                vals![actor_id, &actor.incarnation],
            ));
        } else {
            result.push(shared_lock(
                table,
                "principal_incarnation",
                "id = ?1",
                vals![actor_id],
            ));
        }
        Ok(result)
    }

    pub(crate) async fn direct_topology_locks(
        &self,
        placements: &[DirectPlacement],
    ) -> Result<Vec<CheckedStatement>> {
        ensure!(
            !placements.is_empty() && placements.len() <= 64,
            "direct original placement set is unbounded"
        );
        let mut bindings = BTreeMap::new();
        let mut writes = BTreeSet::new();
        let mut heads = BTreeMap::new();
        let mut credentials = BTreeSet::new();
        let mut selected = BTreeMap::new();
        for placement in placements {
            let binding = i64::try_from(placement.binding_id.get())?;
            let version = i64::try_from(placement.binding_resource_version.get())?;
            ensure!(
                bindings
                    .insert(binding, version)
                    .is_none_or(|old| old == version),
                "direct original binding versions disagree"
            );
            writes.insert((
                binding,
                i64::try_from(placement.binding_write_revision.get())?,
            ));
            ensure!(
                selected
                    .insert(i64::try_from(placement.placement_id.get())?, placement)
                    .is_none(),
                "direct original placement is duplicated"
            );
            if matches!(placement.physical, DirectPhysicalContext::External { .. }) {
                for credential in [
                    &placement.write_credential,
                    &placement.read_credential,
                    &placement.presign_credential,
                ] {
                    let key = (binding, credential.purpose.clone());
                    let generation = i64::try_from(credential.generation.get())?;
                    ensure!(
                        heads
                            .insert(key, Some(generation))
                            .is_none_or(|old| old == Some(generation)),
                        "direct original credential heads disagree"
                    );
                    credentials.insert((binding, credential.purpose.clone(), generation));
                }
            }
        }
        // The managed public credential refs are runtime identities. Lock the
        // real immutable SQL writer credential as well, without replacing those
        // refs with synthetic provider material or requiring an external head.
        let mut writer_rows = Vec::new();
        for &(binding, revision) in &writes {
            let row = self.backend.query_opt(
                "SELECT write_credential_purpose, write_credential_generation FROM binding_write_revisions WHERE binding_id = ?1 AND revision = ?2",
                &vals![binding, revision],
            ).await?.context("direct original writer revision disappeared")?;
            let purpose: String = row.get(0)?;
            let generation: i64 = row.get(1)?;
            credentials.insert((binding, purpose.clone(), generation));
            writer_rows.push((binding, revision, purpose, generation));
        }
        let mut result = Vec::new();
        for (id, version) in bindings {
            result.push(shared_lock(
                "bindings",
                "updated_at",
                "id = ?1 AND resource_version = ?2",
                vals![id, version],
            ));
        }
        for ((binding, purpose), generation) in heads {
            result.push(shared_lock(
                "binding_credential_heads",
                "updated_at",
                "binding_id = ?1 AND purpose = ?2 AND current_generation = ?3",
                vals![binding, purpose, generation],
            ));
        }
        for (binding, purpose, generation) in credentials {
            result.push(shared_lock(
                "binding_credential_revisions",
                "validated_at",
                "binding_id = ?1 AND purpose = ?2 AND generation = ?3",
                vals![binding, purpose, generation],
            ));
        }
        for binding in writes
            .iter()
            .map(|(binding, _)| *binding)
            .collect::<BTreeSet<_>>()
        {
            result.push(shared_optional_lock(
                "binding_write_state",
                "updated_at",
                "binding_id = ?1",
                vals![binding],
            ));
        }
        for (binding, revision, purpose, generation) in writer_rows {
            result.push(shared_lock("binding_write_revisions", "created_at", "binding_id = ?1 AND revision = ?2 AND write_credential_purpose = ?3 AND write_credential_generation = ?4", vals![binding, revision, purpose, generation]));
            result.push(shared_lock(
                "binding_write_observations",
                "validated_at",
                "binding_id = ?1 AND revision = ?2",
                vals![binding, revision],
            ));
        }
        for (&id, placement) in &selected {
            result.push(shared_lock(
                "surface_write_authorities",
                "updated_at",
                "desired_placement_id = ?1 AND desired_binding_write_revision = ?2",
                vals![id, i64::try_from(placement.binding_write_revision.get())?],
            ));
        }
        for (id, placement) in selected {
            result.push(shared_lock(
                "surface_placements",
                "updated_at",
                "id = ?1 AND resource_version = ?2",
                vals![
                    id,
                    i64::try_from(placement.placement_resource_version.get())?
                ],
            ));
            result.push(shared_lock(
                "surface_placement_observations",
                "observed_at",
                "placement_id = ?1",
                vals![id],
            ));
            result.push(shared_lock("surface_placement_write_capabilities", "created_at", "placement_id = ?1 AND placement_write_spec_version = ?2 AND binding_write_revision = ?3", vals![id, i64::try_from(placement.write_spec_version.get())?, i64::try_from(placement.binding_write_revision.get())?]));
        }
        Ok(result)
    }

    /// Locks the physical placement and binding rows for post-permit settlement
    /// or abort without re-asserting mutable placement/binding/credential pins.
    pub(crate) async fn direct_settlement_topology_locks(
        &self,
        placements: &[DirectPlacement],
    ) -> Result<Vec<CheckedStatement>> {
        ensure!(
            !placements.is_empty() && placements.len() <= 64,
            "direct original placement set is unbounded"
        );
        let mut binding_ids = BTreeSet::new();
        let mut placement_ids = BTreeSet::new();
        for placement in placements {
            binding_ids.insert(i64::try_from(placement.binding_id.get())?);
            ensure!(
                placement_ids.insert(i64::try_from(placement.placement_id.get())?),
                "direct original placement is duplicated"
            );
        }
        let mut result = Vec::new();
        for id in binding_ids {
            result.push(shared_lock("bindings", "updated_at", "id = ?1", vals![id]));
        }
        for id in placement_ids {
            result.push(shared_lock(
                "surface_placements",
                "updated_at",
                "id = ?1",
                vals![id],
            ));
        }
        Ok(result)
    }

    pub(crate) fn direct_batch<'a>(
        &'a self,
        record: &'a DirectUploadSessionRecord,
    ) -> DirectAuthorityBatch<'a> {
        DirectAuthorityBatch { db: self, record }
    }
}

pub(crate) struct DirectAuthorityBatch<'a> {
    db: &'a Database,
    record: &'a DirectUploadSessionRecord,
}

impl DirectAuthorityBatch<'_> {
    /// Retains per-session progress while sharing read-only authority rows.
    ///
    /// No target or accounting mutation may be supplied. Referenced authority
    /// rows remain protected against every writer through commit; independent
    /// upload sessions for publications, caches, and OCI blobs hold shared
    /// authority concurrently without serializing on `orgs` or parent rows.
    pub(crate) async fn checked_session_batch(
        &self,
        statements: &[CheckedStatement],
    ) -> Result<()> {
        self.run(statements, true, false).await
    }

    pub(crate) async fn checked_batch(&self, statements: &[CheckedStatement]) -> Result<()> {
        self.run(statements, false, false).await
    }

    /// Executes a post-permit commit or abort transaction without re-asserting
    /// mutable placement/binding/credential version pins.
    pub(crate) async fn checked_settlement_batch(
        &self,
        statements: &[CheckedStatement],
    ) -> Result<()> {
        self.run(statements, false, true).await
    }

    async fn run(
        &self,
        statements: &[CheckedStatement],
        shared: bool,
        settlement: bool,
    ) -> Result<()> {
        let group = [(self.record, statements.to_vec())];
        let built = self
            .db
            .build_direct_group_plan(&group, shared, settlement)
            .await?;
        self.db
            .run_direct_plan(&built.plan, &built.provenance_publications)
            .await
    }
}

/// Finds where `statements` evaluate `record`'s publication pointer barrier.
///
/// The immutable dependency set is locked only to hold the barrier's inputs
/// still between its evaluation and commit. A transaction that never evaluates
/// the barrier relies on none of those rows, so it does not lock every
/// immutable object of the publication. The barrier is recognized by its exact
/// fence statement for this original's publication.
fn pointer_barrier_position(
    record: &DirectUploadSessionRecord,
    statements: &[CheckedStatement],
) -> Result<Option<usize>> {
    let DirectUploadTarget::PublicationObject { publication_id, .. } =
        &record.admission.intent.target
    else {
        return Ok(None);
    };
    let barrier = Database::direct_publication_phase_fence(publication_id, true)?;
    Ok(statements.iter().position(|statement| {
        statement.statement.sql == barrier.statement.sql
            && statement.statement.params == barrier.statement.params
    }))
}

/// Hashable key capturing every placement field read by topology lock builders.
#[derive(PartialEq, Eq, Hash)]
struct TopologyLockKey {
    placement_id: u64,
    binding_id: u64,
    placement_resource_version: u64,
    write_spec_version: u64,
    binding_resource_version: u64,
    binding_write_revision: u64,
    external: bool,
    credentials: [(String, u64); 3],
}

fn topology_lock_key(placements: &[DirectPlacement], settlement: bool) -> Vec<TopologyLockKey> {
    placements
        .iter()
        .map(|placement| {
            if settlement {
                TopologyLockKey {
                    placement_id: placement.placement_id.get(),
                    binding_id: placement.binding_id.get(),
                    placement_resource_version: 0,
                    write_spec_version: 0,
                    binding_resource_version: 0,
                    binding_write_revision: 0,
                    external: false,
                    credentials: [(String::new(), 0), (String::new(), 0), (String::new(), 0)],
                }
            } else {
                let external = matches!(placement.physical, DirectPhysicalContext::External { .. });
                let credentials = if external {
                    [
                        (
                            placement.write_credential.purpose.clone(),
                            placement.write_credential.generation.get(),
                        ),
                        (
                            placement.read_credential.purpose.clone(),
                            placement.read_credential.generation.get(),
                        ),
                        (
                            placement.presign_credential.purpose.clone(),
                            placement.presign_credential.generation.get(),
                        ),
                    ]
                } else {
                    [(String::new(), 0), (String::new(), 0), (String::new(), 0)]
                };
                TopologyLockKey {
                    placement_id: placement.placement_id.get(),
                    binding_id: placement.binding_id.get(),
                    placement_resource_version: placement.placement_resource_version.get(),
                    write_spec_version: placement.write_spec_version.get(),
                    binding_resource_version: placement.binding_resource_version.get(),
                    binding_write_revision: placement.binding_write_revision.get(),
                    external,
                    credentials,
                }
            }
        })
        .collect()
}

fn actor_kind_tag(kind: DirectActorKind) -> u8 {
    match kind {
        DirectActorKind::User => 0,
        DirectActorKind::ServiceAccount => 1,
    }
}

/// Reports whether `statement` is an identical read-only authority, placement,
/// or owner row-lock fence that may be evaluated once per transaction.
///
/// Per-object condition fences, session guards, and every mutation are
/// excluded so each original's preconditions and writes always run.
fn is_deduplicable_read_fence(statement: &CheckedStatement) -> bool {
    if statement.postgres_lock_sql.is_none() {
        return false;
    }
    let sql = statement.statement.sql.as_str();
    sql.starts_with("UPDATE tokens SET last_used_at = last_used_at WHERE ")
        || sql.starts_with("UPDATE sessions SET last_seen_at = last_seen_at WHERE ")
        || sql.starts_with("UPDATE memberships SET role = role WHERE ")
        || sql.starts_with("UPDATE authorization_scopes SET retired_at = retired_at WHERE ")
        || sql
            .starts_with("UPDATE surface_placements SET resource_version = resource_version WHERE ")
        || sql.starts_with("UPDATE org_usage SET used_bytes = used_bytes WHERE ")
}

/// Reports whether a failed checked transaction could reflect stale cached
/// provenance rather than a strictly per-item post-barrier refusal.
///
/// Dependency locks, provenance locks, and `IMMUTABLE_BARRIER` run before every
/// per-item condition fence and target write. A row-count mismatch on a
/// post-barrier per-item statement proves every provenance lock and the
/// barrier already passed in that transaction, so discarding the shared
/// provenance plan would only trigger redundant full rebuilds during bisection.
fn should_invalidate_provenance_plan(error: &anyhow::Error) -> bool {
    if crate::backend::is_temporary_connection_error(error) {
        return false;
    }
    let message = error.to_string();
    if !message.starts_with("checked batch expected ") {
        return true;
    }
    // Never skip invalidation when a publication barrier or cardinality fence fails.
    if message.contains("registry_publications") {
        return true;
    }
    let per_item_refusal = message.contains("direct_inline_objects")
        || (message.contains("surface_objects")
            && message.contains("AND NOT EXISTS (SELECT 1 FROM object_placements presence"))
        || message.contains("AND state = 'present' AND etag = ")
        || message.contains("UPDATE org_usage SET used_bytes = used_bytes +")
        || message.contains("UPDATE surface_object_usage SET accounted_bytes =")
        || message.contains("INSERT INTO surface_object_usage")
        || message.contains("UPDATE object_placements SET observed_placement_resource_version =")
        || message.contains("INSERT INTO direct_upload_baselines")
        || (message.contains("UPDATE direct_upload_sessions")
            && !message.contains("SET updated_at = updated_at")
            && (message.contains("SET state =") || message.contains("SET promotion_state =")))
        || message.contains("INSERT INTO direct_upload_completion_receipts");
    !per_item_refusal
}

/// One original's authority locks and its eligibility and mutation statements.
#[cfg_attr(not(test), allow(dead_code))]
struct DirectPlan {
    locks: Vec<CheckedStatement>,
    statements: Vec<CheckedStatement>,
    /// The exact pointer-barrier fence among `statements`, when evaluated.
    barrier: Option<CheckedStatement>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl DirectPlan {
    /// Appends this plan to a transaction, keeping each exact row lock once.
    ///
    /// Native authority plans use these same lock builders, and originals of
    /// one group share their owner, parent and dependency rows. A statement
    /// identical to a lock already held earlier in the transaction is skipped,
    /// so shared rows keep their first, globally consistent position.
    ///
    /// Identical read-only authority, placement, and owner fences (such as
    /// `tokens`/`sessions`, `memberships`, `direct_iam_fence`,
    /// `direct_placement_fence`, and `org_usage` point locks) and the
    /// publication pointer barrier are evaluated once at their first position.
    /// Per-object condition fences and target mutations are never deduplicated.
    fn append_to(self, transaction: &mut DirectTransaction) {
        // A single original keeps its complete lock prefix, as before.
        let first = transaction.plan.is_empty();
        for lock in self.locks {
            if first {
                let index = transaction.plan.len();
                transaction.plan.push(lock);
                transaction.locks.record_index(&transaction.plan, index);
            } else {
                transaction.push_lock(lock);
            }
        }
        transaction.append_statements(self.statements, self.barrier);
    }
}

/// Statements of one transaction and the authority it already holds.
#[derive(Default)]
struct DirectTransaction {
    plan: Vec<CheckedStatement>,
    /// Row locks already acquired earlier in `plan`.
    locks: StatementSet,
    /// Identical read-only authority/placement/owner fences already evaluated.
    fences: StatementSet,
    /// Pointer-barrier fences already evaluated earlier in `plan`.
    barriers: StatementSet,
}

impl DirectTransaction {
    fn push_lock(&mut self, lock: CheckedStatement) {
        self.locks.push_unique(&mut self.plan, lock);
    }

    fn append_statements(
        &mut self,
        statements: Vec<CheckedStatement>,
        barrier: Option<CheckedStatement>,
    ) {
        for statement in statements {
            if self.locks.contains(&self.plan, &statement) {
                continue;
            }
            if statement.statement.sql
                == "INSERT INTO org_quotas(org_id) VALUES (?1) ON CONFLICT(org_id) DO NOTHING"
                && let [Value::Int(org_id)] = statement.statement.params.as_slice()
            {
                let held_quota_lock =
                    shared_lock("org_quotas", "max_bytes", "org_id = ?1", vals![*org_id]);
                if self.locks.contains(&self.plan, &held_quota_lock) {
                    continue;
                }
            }
            if is_deduplicable_read_fence(&statement) {
                self.fences.push_unique(&mut self.plan, statement);
                continue;
            }
            let is_barrier = barrier
                .as_ref()
                .is_some_and(|expected| same_statement(expected, &statement));
            if is_barrier {
                self.barriers.push_unique(&mut self.plan, statement);
                continue;
            }
            self.plan.push(statement);
        }
    }
}

/// A set of exact checked statements indexed into `plan` with O(1) lookup.
///
/// Storing indices into `DirectTransaction::plan` avoids cloning large
/// statements into hash buckets while still confirming every bucket entry with
/// [`same_statement`], so a hash collision never merges two different
/// statements.
#[derive(Default)]
struct StatementSet {
    buckets: HashMap<u64, Vec<usize>>,
}

impl StatementSet {
    fn contains(&self, plan: &[CheckedStatement], statement: &CheckedStatement) -> bool {
        self.buckets
            .get(&statement_key(statement))
            .is_some_and(|bucket| {
                bucket
                    .iter()
                    .any(|&index| same_statement(&plan[index], statement))
            })
    }

    /// Appends `statement` to `plan` and records its index if absent.
    fn push_unique(
        &mut self,
        plan: &mut Vec<CheckedStatement>,
        statement: CheckedStatement,
    ) -> bool {
        let bucket = self.buckets.entry(statement_key(&statement)).or_default();
        if bucket
            .iter()
            .any(|&index| same_statement(&plan[index], &statement))
        {
            return false;
        }
        let index = plan.len();
        plan.push(statement);
        bucket.push(index);
        true
    }

    fn record_index(&mut self, plan: &[CheckedStatement], index: usize) {
        let bucket = self.buckets.entry(statement_key(&plan[index])).or_default();
        if !bucket
            .iter()
            .any(|&held| same_statement(&plan[held], &plan[index]))
        {
            bucket.push(index);
        }
    }
}

/// Compiled transaction plan and which publications consumed cached provenance locks.
struct BuiltGroupPlan {
    plan: Vec<CheckedStatement>,
    provenance_publications: BTreeSet<String>,
}

/// Reports whether two statements are the same exact lock or fence.
///
/// SQL, bound values, the required row count and the PostgreSQL lock form
/// (including shared mode) must all agree.
fn same_statement(left: &CheckedStatement, right: &CheckedStatement) -> bool {
    left.statement.sql == right.statement.sql
        && left.statement.params == right.statement.params
        && left.expected_rows == right.expected_rows
        && left.postgres_lock_sql == right.postgres_lock_sql
}

/// Hashes every field [`same_statement`] compares.
///
/// Equal statements always hash equally. `Value` has no `Hash`, so each
/// parameter is hashed by variant and content; floats hash their bit pattern
/// with both zeros normalized, matching `f64` equality.
fn statement_key(statement: &CheckedStatement) -> u64 {
    let mut hasher = DefaultHasher::new();
    statement.statement.sql.hash(&mut hasher);
    statement.statement.params.len().hash(&mut hasher);
    for value in &statement.statement.params {
        match value {
            Value::Null => 0_u8.hash(&mut hasher),
            Value::Int(value) => {
                1_u8.hash(&mut hasher);
                value.hash(&mut hasher);
            }
            Value::Real(value) => {
                2_u8.hash(&mut hasher);
                let bits = if *value == 0.0 { 0 } else { value.to_bits() };
                bits.hash(&mut hasher);
            }
            Value::Text(value) => {
                3_u8.hash(&mut hasher);
                value.hash(&mut hasher);
            }
            Value::Bytes(value) => {
                4_u8.hash(&mut hasher);
                value.hash(&mut hasher);
            }
        }
    }
    statement.expected_rows.hash(&mut hasher);
    statement.postgres_lock_sql.hash(&mut hasher);
    hasher.finish()
}

impl Database {
    async fn run_direct_plan(
        &self,
        plan: &[CheckedStatement],
        provenance_publications: &BTreeSet<String>,
    ) -> Result<()> {
        let result = self.backend.checked_batch(plan).await;
        if let Err(error) = &result
            && !provenance_publications.is_empty()
            && should_invalidate_provenance_plan(error)
        {
            for publication in provenance_publications {
                self.invalidate_direct_dependency_plan_for(publication);
            }
        }
        result
    }

    /// Builds one transaction plan for several originals.
    ///
    /// Each original contributes exactly the plan its own single-original
    /// transaction would run in the same lock mode. Rows shared by the group,
    /// such as owner, publication and immutable dependency locks, appear once,
    /// as does each publication's pointer barrier and identical read-only
    /// authority/placement fences.
    ///
    /// # Errors
    /// Returns the first lock or plan construction failure.
    #[cfg(all(test, feature = "postgres", not(target_arch = "wasm32")))]
    pub(crate) async fn direct_group_plan(
        &self,
        group: &[(&DirectUploadSessionRecord, Vec<CheckedStatement>)],
        shared: bool,
    ) -> Result<Vec<CheckedStatement>> {
        Ok(self
            .build_direct_group_plan(group, shared, false)
            .await?
            .plan)
    }

    async fn build_direct_group_plan(
        &self,
        group: &[(&DirectUploadSessionRecord, Vec<CheckedStatement>)],
        shared: bool,
        settlement: bool,
    ) -> Result<BuiltGroupPlan> {
        if group.is_empty() {
            return Ok(BuiltGroupPlan {
                plan: Vec::new(),
                provenance_publications: BTreeSet::new(),
            });
        }

        // Locate pointer barriers and batch-load `object_kind` once per
        // distinct publication instead of querying once per original.
        let mut barrier_positions = Vec::with_capacity(group.len());
        let mut barrier_objects: BTreeMap<&str, BTreeSet<i64>> = BTreeMap::new();
        for (record, statements) in group {
            let position = pointer_barrier_position(record, statements)?;
            if position.is_some()
                && let DirectUploadTarget::PublicationObject {
                    publication_id,
                    surface_object_id,
                    ..
                } = &record.admission.intent.target
            {
                barrier_objects
                    .entry(publication_id.as_str())
                    .or_default()
                    .insert(i64::try_from(surface_object_id.get())?);
            }
            barrier_positions.push(position);
        }

        let mut object_kinds: HashMap<&str, HashMap<i64, String>> =
            HashMap::with_capacity(barrier_objects.len());
        for (publication_id, object_ids) in &barrier_objects {
            let kinds = self
                .direct_publication_object_kinds_batch(publication_id, object_ids)
                .await?;
            for &object_id in object_ids {
                ensure!(
                    kinds.contains_key(&object_id),
                    "direct publication original disappeared"
                );
            }
            object_kinds.insert(*publication_id, kinds);
        }

        let mut transaction = DirectTransaction::default();
        let mut provenance_publications: BTreeSet<String> = BTreeSet::new();

        // Phase 1a: deduplicate owner lock construction per distinct
        // `(owner_scope_key, actor)` so N items with one actor run 1 query.
        let mut seen_owners: HashSet<(&str, u8, u64, &str)> = HashSet::new();
        for (record, _) in group {
            let actor = &record.admission.actor_slot;
            let key = (
                record.owner_scope_key.as_str(),
                actor_kind_tag(actor.kind),
                actor.numeric_id.get(),
                if settlement {
                    ""
                } else {
                    actor.incarnation.as_str()
                },
            );
            if seen_owners.insert(key) {
                for mut lock in self
                    .direct_owner_locks_inner(&record.owner_scope_key, actor, !settlement, !shared)
                    .await?
                {
                    if shared {
                        lock.share_postgres_authority();
                    }
                    transaction.push_lock(lock);
                }
            }
        }

        // Phase 1b: deduplicate shared publication parent locks per distinct
        // publication and acquire per-object `surface_objects` locks in sorted
        // `(registry_id, surface_object_id)` order so PostgreSQL groups them
        // into one CTE and overlapping batches never deadlock.
        let mut publication_registries: HashMap<&str, i64> = HashMap::new();
        let mut publication_objects: BTreeSet<(i64, i64)> = BTreeSet::new();
        for (record, _) in group {
            match (&record.owner, &record.admission.intent.target) {
                (
                    DirectSqlOwner::Publication,
                    DirectUploadTarget::PublicationObject {
                        publication_id,
                        surface_object_id,
                        ..
                    },
                ) => {
                    let registry = match publication_registries.get(publication_id.as_str()) {
                        Some(&registry) => registry,
                        None => {
                            let registry =
                                self.direct_publication_registry_id(publication_id).await?;
                            publication_registries.insert(publication_id.as_str(), registry);
                            for mut lock in
                                super::publication::shared_parent_locks(publication_id, registry)
                            {
                                if shared {
                                    lock.share_postgres_authority();
                                }
                                transaction.push_lock(lock);
                            }
                            registry
                        }
                    };
                    publication_objects.insert((registry, i64::try_from(surface_object_id.get())?));
                }
                _ => {
                    for mut lock in self.direct_target_parent_locks(record).await? {
                        if shared {
                            lock.share_postgres_authority();
                        }
                        transaction.push_lock(lock);
                    }
                }
            }
        }
        for (registry, object_id) in publication_objects {
            let mut lock = super::publication::object_parent_lock(object_id, registry);
            if shared {
                lock.share_postgres_authority();
            }
            transaction.push_lock(lock);
        }

        // Phase 1c: deduplicate topology lock construction per distinct
        // placement set.
        let mut seen_topologies: HashSet<Vec<TopologyLockKey>> = HashSet::new();
        for (record, _) in group {
            let key = topology_lock_key(&record.admission.placements, settlement);
            if seen_topologies.insert(key) {
                let locks = if settlement {
                    self.direct_settlement_topology_locks(&record.admission.placements)
                        .await?
                } else {
                    self.direct_topology_locks(&record.admission.placements)
                        .await?
                };
                for mut lock in locks {
                    if shared {
                        lock.share_postgres_authority();
                    }
                    transaction.push_lock(lock);
                }
            }
        }

        // Phase 1d: emit immutable dependency and cached provenance locks once
        // per distinct publication needing a mutable-pointer barrier, without
        // deep-cloning or hashing the provenance plan per item.
        let mut seen_dependencies: BTreeSet<&str> = BTreeSet::new();
        for ((record, _), barrier_position) in group.iter().zip(&barrier_positions) {
            if barrier_position.is_none() {
                continue;
            }
            let DirectUploadTarget::PublicationObject {
                publication_id,
                surface_object_id,
                ..
            } = &record.admission.intent.target
            else {
                continue;
            };
            let object_id = i64::try_from(surface_object_id.get())?;
            let is_pointer = object_kinds
                .get(publication_id.as_str())
                .and_then(|kinds| kinds.get(&object_id))
                .is_some_and(|kind| kind == "mutable_pointer");
            if !is_pointer || !seen_dependencies.insert(publication_id.as_str()) {
                continue;
            }
            provenance_publications.insert(publication_id.clone());
            let parts = self
                .direct_publication_dependency_locks_parts(publication_id)
                .await?;
            for mut lock in parts.prefix {
                if shared {
                    lock.share_postgres_authority();
                }
                transaction.push_lock(lock);
            }
            transaction.plan.reserve(parts.provenance.len());
            for statement in parts.provenance.iter() {
                let mut lock = statement.clone();
                if shared {
                    lock.share_postgres_authority();
                }
                transaction.plan.push(lock);
            }
            for mut lock in parts.suffix {
                if shared {
                    lock.share_postgres_authority();
                }
                transaction.push_lock(lock);
            }
        }

        // Phase 2: append each original's statements, skipping locks already
        // held and deduplicating identical read-only fences and barriers.
        for ((_, statements), barrier_position) in group.iter().zip(barrier_positions) {
            let mut statements = statements.clone();
            if shared {
                for statement in &mut statements {
                    statement.share_postgres_authority();
                }
            }
            let barrier = barrier_position.and_then(|index| statements.get(index).cloned());
            transaction.append_statements(statements, barrier);
        }

        Ok(BuiltGroupPlan {
            plan: transaction.plan,
            provenance_publications,
        })
    }

    /// Commits several originals' plans in one transaction.
    ///
    /// With `shared` unset, each original contributes the plan its own
    /// [`DirectAuthorityBatch::checked_batch`] would run. With it set, each
    /// contributes the shared-read plan of
    /// [`DirectAuthorityBatch::checked_session_batch`] for a publication
    /// original, which must carry no target or accounting mutation. Rows
    /// shared by the group are locked and checked once, so the transaction
    /// holds them for one lock acquisition rather than one per original. The
    /// group commits or rolls back as a whole.
    ///
    /// # Errors
    /// Returns the first plan, eligibility or SQL failure; nothing commits.
    pub(crate) async fn checked_direct_group(
        &self,
        group: &[(&DirectUploadSessionRecord, Vec<CheckedStatement>)],
        shared: bool,
    ) -> Result<()> {
        let built = self.build_direct_group_plan(group, shared, false).await?;
        self.run_direct_plan(&built.plan, &built.provenance_publications)
            .await
    }

    /// Commits several post-permit settlement plans in one transaction without
    /// re-asserting mutable placement/binding/credential pins.
    pub(crate) async fn checked_direct_settlement_group(
        &self,
        group: &[(&DirectUploadSessionRecord, Vec<CheckedStatement>)],
    ) -> Result<()> {
        let built = self.build_direct_group_plan(group, false, true).await?;
        self.run_direct_plan(&built.plan, &built.provenance_publications)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(id: i64) -> CheckedStatement {
        CheckedStatement::point_lock("orgs", "updated_at", "id = ?1", vals![id])
    }

    fn mutation(id: i64) -> CheckedStatement {
        CheckedStatement::exact(
            "UPDATE direct_upload_sessions SET updated_at = ?2 WHERE session_id = ?1",
            vals![format!("session-{id}"), id],
            1,
        )
    }

    fn pointer_plan(id: i64, barrier: &CheckedStatement) -> DirectPlan {
        DirectPlan {
            locks: vec![lock(1), lock(2), lock(100 + id)],
            statements: vec![lock(1), barrier.clone(), mutation(id)],
            barrier: Some(barrier.clone()),
        }
    }

    fn count(plan: &[CheckedStatement], wanted: &CheckedStatement) -> usize {
        plan.iter()
            .filter(|statement| same_statement(statement, wanted))
            .count()
    }

    fn position(plan: &[CheckedStatement], wanted: &CheckedStatement) -> Option<usize> {
        plan.iter()
            .position(|statement| same_statement(statement, wanted))
    }

    #[test]
    fn statement_key_matches_exact_statement_equality() {
        let mut plan = Vec::new();
        let mut set = StatementSet::default();
        assert!(set.push_unique(&mut plan, lock(1)));
        assert!(!set.push_unique(&mut plan, lock(1)));
        assert!(set.contains(&plan, &lock(1)));
        assert_eq!(statement_key(&lock(1)), statement_key(&lock(1)));

        // Bound values, row counts and the PostgreSQL lock mode all matter.
        assert!(!set.contains(&plan, &lock(2)));
        let mut counted = lock(1);
        counted.expected_rows = Some(2);
        assert!(!set.contains(&plan, &counted));
        let mut shared = lock(1);
        shared.share_postgres_authority();
        assert!(!set.contains(&plan, &shared));
        assert!(set.push_unique(&mut plan, shared));

        // Float zeros compare equal, so they must share a key.
        let zero = CheckedStatement::unchecked("SELECT ?1", vec![Value::Real(0.0)]);
        let negative = CheckedStatement::unchecked("SELECT ?1", vec![Value::Real(-0.0)]);
        assert_eq!(statement_key(&zero), statement_key(&negative));
        assert!(set.push_unique(&mut plan, zero));
        assert!(!set.push_unique(&mut plan, negative));
    }

    #[test]
    fn pointer_group_evaluates_barrier_and_dependency_locks_once() {
        let barrier = Database::direct_publication_phase_fence("publication", true).unwrap();
        let other = Database::direct_publication_phase_fence("other", true).unwrap();
        let mut transaction = DirectTransaction::default();
        for id in 0..5 {
            pointer_plan(id, &barrier).append_to(&mut transaction);
        }
        DirectPlan {
            locks: vec![lock(1)],
            statements: vec![other.clone(), mutation(9)],
            barrier: Some(other.clone()),
        }
        .append_to(&mut transaction);
        let plan = &transaction.plan;

        assert_eq!(count(plan, &barrier), 1);
        assert_eq!(count(plan, &other), 1);
        assert_eq!(count(plan, &lock(1)), 1);
        assert_eq!(count(plan, &lock(2)), 1);
        for id in 0..5 {
            assert_eq!(count(plan, &lock(100 + id)), 1);
            assert_eq!(count(plan, &mutation(id)), 1);
        }
        assert_eq!(count(plan, &mutation(9)), 1);

        // The fence keeps its first position: after the first original's
        // locks and before every mutation.
        assert!(position(plan, &lock(100)) < position(plan, &barrier));
        assert!(position(plan, &barrier) < position(plan, &mutation(0)));
    }

    #[test]
    fn single_original_keeps_its_complete_lock_prefix() {
        let mut transaction = DirectTransaction::default();
        DirectPlan {
            locks: vec![lock(1), lock(1)],
            statements: vec![lock(1), mutation(1), mutation(1)],
            barrier: None,
        }
        .append_to(&mut transaction);
        assert_eq!(transaction.plan.len(), 4);
    }

    #[test]
    fn deduplicates_identical_read_fences_but_keeps_condition_fences_and_mutations() {
        let token_lock = CheckedStatement::point_lock(
            "tokens",
            "last_used_at",
            "id = ?1 AND owner_kind = ?2",
            vals!["tok-1", "user"],
        );
        let membership_lock = CheckedStatement::point_lock(
            "memberships",
            "role",
            "id = ?1 AND role = ?2",
            vals![10_i64, "owner"],
        );
        let iam_fence = CheckedStatement::row_lock(
            "authorization_scopes",
            "retired_at",
            "scope_key = ?1 AND retired_at IS NULL",
            vals!["registry:1"],
            1,
        );
        let placement_fence = CheckedStatement::row_lock(
            "surface_placements",
            "resource_version",
            "id = ?1 AND resource_version = ?2",
            vals![2_i64, 1_i64],
            1,
        );
        let org_usage_lock =
            CheckedStatement::point_lock("org_usage", "used_bytes", "org_id = ?1", vals![1_i64]);
        let condition_absent = CheckedStatement::row_lock(
            "surface_objects",
            "updated_at",
            "id = ?1 AND NOT EXISTS (SELECT 1 FROM object_placements presence WHERE presence.surface_object_id = ?1 AND presence.placement_id = ?2)",
            vals![99_i64, 2_i64],
            1,
        );
        let condition_match = CheckedStatement::row_lock(
            "object_placements",
            "etag",
            "surface_object_id = ?1 AND placement_id = ?2 AND state = 'present' AND etag = ?3",
            vals![99_i64, 2_i64, "\"etag\""],
            1,
        );
        let usage_update = CheckedStatement::exact(
            "UPDATE org_usage SET used_bytes = used_bytes + ?2 WHERE org_id = ?1",
            vals![1_i64, 64_i64],
            1,
        );

        let mut transaction = DirectTransaction::default();
        for id in 0..3 {
            DirectPlan {
                locks: vec![lock(1)],
                statements: vec![
                    token_lock.clone(),
                    membership_lock.clone(),
                    iam_fence.clone(),
                    placement_fence.clone(),
                    org_usage_lock.clone(),
                    condition_absent.clone(),
                    condition_match.clone(),
                    usage_update.clone(),
                    mutation(id),
                ],
                barrier: None,
            }
            .append_to(&mut transaction);
        }

        let plan = &transaction.plan;
        assert_eq!(count(plan, &token_lock), 1);
        assert_eq!(count(plan, &membership_lock), 1);
        assert_eq!(count(plan, &iam_fence), 1);
        assert_eq!(count(plan, &placement_fence), 1);
        assert_eq!(count(plan, &org_usage_lock), 1);
        // Condition fences and per-object mutations are never deduplicated.
        assert_eq!(count(plan, &condition_absent), 3);
        assert_eq!(count(plan, &condition_match), 3);
        assert_eq!(count(plan, &usage_update), 3);
        for id in 0..3 {
            assert_eq!(count(plan, &mutation(id)), 1);
        }
    }

    #[test]
    fn selective_provenance_invalidation_skips_per_item_refusals_and_invalidates_barriers() {
        let condition_match_err = anyhow::anyhow!(
            "checked batch expected 1 affected rows, got 0 for UPDATE object_placements SET etag = etag WHERE surface_object_id = ?1 AND placement_id = ?2 AND state = 'present' AND etag = ?3"
        );
        assert!(!should_invalidate_provenance_plan(&condition_match_err));

        let condition_absent_err = anyhow::anyhow!(
            "checked batch expected 1 affected rows, got 0 for SELECT 1 FROM surface_objects WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM object_placements presence WHERE presence.surface_object_id = $1 AND presence.placement_id = $2) FOR SHARE"
        );
        assert!(!should_invalidate_provenance_plan(&condition_absent_err));

        let inline_row_err = anyhow::anyhow!(
            "checked batch expected 1 affected rows, got 0 for UPDATE direct_inline_objects SET state = 'committed' WHERE session_id = $1"
        );
        assert!(!should_invalidate_provenance_plan(&inline_row_err));

        // Barrier, provenance, and unknown failures must always invalidate.
        let barrier_err = anyhow::anyhow!(
            "checked batch expected 1 affected rows, got 0 for SELECT 1 FROM registry_publications WHERE publication_id = $1 AND NOT EXISTS (SELECT 1 FROM object_placements presence ...)"
        );
        assert!(should_invalidate_provenance_plan(&barrier_err));

        let provenance_copy_err = anyhow::anyhow!(
            "checked batch expected 10 affected rows, got 9 for SELECT 1 FROM object_placements presence WHERE presence.state = 'present' AND EXISTS (SELECT 1 FROM (VALUES ...) AS expected ...)"
        );
        assert!(should_invalidate_provenance_plan(&provenance_copy_err));

        // SQLite/MySQL provenance source locks use a no-op UPDATE on
        // `direct_upload_sessions` and must invalidate the cached plan.
        let portable_provenance_source_err = anyhow::anyhow!(
            "checked batch expected 2 affected rows, got 1 for UPDATE direct_upload_sessions SET updated_at = updated_at WHERE state = 'committed' AND ((session_id = ?1 AND logical_fingerprint = ?2 AND resource_version = ?3))"
        );
        assert!(should_invalidate_provenance_plan(
            &portable_provenance_source_err
        ));

        let db_err = anyhow::anyhow!("connection reset by peer");
        assert!(should_invalidate_provenance_plan(&db_err));

        #[cfg(not(target_arch = "wasm32"))]
        {
            let pool_timeout = anyhow::Error::new(sqlx::Error::PoolTimedOut);
            assert!(
                !should_invalidate_provenance_plan(&pool_timeout),
                "temporary pool timeout must not discard a valid cached provenance plan"
            );
        }
    }

    #[tokio::test]
    async fn direct_owner_locks_skips_org_quotas_insert_once_present_and_shares_authority() {
        use aos_hub_model::domain::Principal;

        let db = Database::open_in_memory().await.unwrap();
        let org_id = db.create_org("lock-org", "Lock Org").await.unwrap();
        let user_id = db.create_user("owner@example.test", None).await.unwrap();
        let incarnation = db
            .principal_incarnation(Principal::user(user_id))
            .await
            .unwrap()
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let actor = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: crate::direct_upload::WireInteger::new(user_id as u64),
            incarnation,
        };

        // Ensure an org_quotas row exists; steady-state owner locks must NOT
        // emit `INSERT INTO org_quotas` so PostgreSQL groups the point locks
        // into one CTE.
        db.set_org_quota(org_id, &crate::db::OrgQuota::default())
            .await
            .unwrap();

        let shared_locks = db
            .direct_owner_locks_inner(&org.stable_id, &actor, true, false)
            .await
            .unwrap();
        assert!(
            !shared_locks
                .iter()
                .any(|s| s.statement.sql.starts_with("INSERT INTO org_quotas")),
            "existing org_quotas row must not emit redundant INSERT"
        );
        assert!(
            !shared_locks
                .iter()
                .any(|s| s.statement.sql.starts_with("UPDATE org_usage")),
            "lock_usage=false must omit org_usage lock"
        );
        for stmt in &shared_locks {
            assert!(
                format!("{:?}", stmt.postgres_lock_sql).contains("shared_read: true"),
                "read-only owner lock must use FOR SHARE: {}",
                stmt.statement.sql
            );
            assert!(
                format!("{:?}", stmt.postgres_lock_sql).contains("groupable_point: true"),
                "owner lock must stay CTE-groupable: {}",
                stmt.statement.sql
            );
        }

        let commit_locks = db
            .direct_owner_locks_inner(&org.stable_id, &actor, true, true)
            .await
            .unwrap();
        let usage_lock = commit_locks
            .iter()
            .find(|s| s.statement.sql.starts_with("UPDATE org_usage"))
            .expect("lock_usage=true must include org_usage lock");
        assert!(
            format!("{:?}", usage_lock.postgres_lock_sql).contains("shared_read: false"),
            "org_usage must stay FOR UPDATE when lock_usage=true"
        );
        assert!(
            format!("{:?}", usage_lock.postgres_lock_sql).contains("groupable_point: true"),
            "existing org_usage row must be CTE-groupable point lock"
        );
    }
}
