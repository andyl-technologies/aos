//! Retained inline Visibility pointer originals and their grouped transactions.
//!
//! An inline original has no staged session. InlineAuthorize retains its
//! admission together with the destination condition first issued for each
//! required placement; InlineCommit records the guard receipts and the
//! publication presence they establish. Both phases run every original of a
//! request in one transaction through the shared Direct group runner, so the
//! owner, parent, topology and immutable dependency locks and the publication
//! pointer barrier are taken once per transaction. A group refused as a whole
//! isolates ineligible pointers through binary-split bisection in
//! `run_direct_inline_plans`, so one ineligible pointer never refuses its
//! neighbors.
//!
//! ```text
//! (absent) --InlineAuthorize--> authorized --InlineCommit--> committed
//! ```
//!
//! A retained condition is never recomputed: the original's guard may already
//! have written the destination, so only the first observation names the
//! identity the conditional write was authorized against.
//!
//! ```json
//! [{"placementId":"2","condition":{"kind":"match","etag":"\"6f1e\""}}]
//! ```

use std::collections::{BTreeSet, HashMap};

use serde::Deserialize;

use super::*;
use crate::db::direct_target::DirectPublicationCopy;
use crate::db::registry_accounting::{PublicationAccountingOwner, SurfaceObjectAccountingSnapshot};

/// Logical state of a retained inline original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectInlineState {
    /// Permissions may be issued; no receipt is recorded yet.
    Authorized,
    /// Receipts and publication presence are committed.
    Committed,
}

impl DirectInlineState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::Committed => "committed",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "authorized" => Ok(Self::Authorized),
            "committed" => Ok(Self::Committed),
            _ => anyhow::bail!("invalid retained inline state"),
        }
    }
}

/// Destination condition first issued for one required placement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlinePlacementCondition {
    /// Required placement the condition applies to.
    pub placement_id: WireInteger,
    /// Identity Native recorded for the destination when first authorized.
    pub condition: DirectInlineCondition,
}

/// Native's recorded copy of a pointer object on one placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectInlinePresence<'a> {
    /// Catalogue state of the copy row.
    pub state: &'a str,
    /// Recorded provider ETag, when any.
    pub etag: Option<&'a str>,
}

/// Derives the destination condition from Native's recorded copy.
///
/// No row means Native records no copy, so the write must create the object.
/// A present row with a strong ETag names that exact object. Any other row,
/// such as a missing, deleting or unverified copy, or a present copy without a
/// strong ETag, cannot be named safely and returns `None`: the item must take
/// the staged lifecycle, whose guarded baseline observes the destination.
#[must_use]
pub fn direct_inline_condition(
    presence: Option<DirectInlinePresence<'_>>,
) -> Option<DirectInlineCondition> {
    match presence {
        None => Some(DirectInlineCondition::Absent {}),
        Some(DirectInlinePresence {
            state: "present",
            etag: Some(etag),
        }) if valid_direct_etag(etag) => Some(DirectInlineCondition::Match {
            etag: etag.to_owned(),
        }),
        Some(_) => None,
    }
}

/// Reports whether two receipt sets record the same writes.
///
/// A replayed InlineCommit may carry receipts that name a re-signed
/// permission, so the permission digest is informational and ignored. Every
/// other field, including the observed ETag and version, must be identical.
#[must_use]
pub fn direct_inline_receipts_match(
    retained: &[DirectInlineReceipt],
    submitted: &[DirectInlineReceipt],
) -> bool {
    let normalized = |receipt: &DirectInlineReceipt| DirectInlineReceipt {
        permission_digest: String::new(),
        ..receipt.clone()
    };
    retained.len() == submitted.len()
        && retained
            .iter()
            .zip(submitted)
            .all(|(left, right)| normalized(left) == normalized(right))
}

/// One retained inline original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectInlineObjectRecord {
    /// Exact immutable admission, including every required placement.
    pub admission: DirectUploadAdmission,
    /// Stable publication authorization scope.
    pub owner_scope_key: String,
    /// First issued condition of each required placement, in placement order.
    pub conditions: Vec<DirectInlinePlacementCondition>,
    /// Current logical state.
    pub state: DirectInlineState,
    /// Committed guard receipts in placement order; empty until committed.
    pub receipts: Vec<DirectInlineReceipt>,
    /// Unix seconds at which the original was retained.
    pub created_at: i64,
    /// Unix seconds at which the original committed.
    pub committed_at: Option<i64>,
}

impl DirectInlineObjectRecord {
    /// Builds a new authorized original from its resolved admission.
    ///
    /// # Errors
    /// Returns an error when the conditions do not name each required
    /// placement once, in placement order, or a condition is malformed.
    pub fn authorized(
        admission: DirectUploadAdmission,
        owner_scope_key: String,
        conditions: Vec<DirectInlinePlacementCondition>,
        now: i64,
    ) -> Result<Self> {
        let record = Self {
            admission,
            owner_scope_key,
            conditions,
            state: DirectInlineState::Authorized,
            receipts: Vec::new(),
            created_at: now,
            committed_at: None,
        };
        record.validate_conditions()?;
        Ok(record)
    }

    /// Returns the retained condition of `placement_id`.
    #[must_use]
    pub fn condition(&self, placement_id: WireInteger) -> Option<&DirectInlineCondition> {
        self.conditions
            .iter()
            .find(|item| item.placement_id == placement_id)
            .map(|item| &item.condition)
    }

    /// Projects the original onto the session shape the Direct authority uses.
    ///
    /// The authority and lock builders read the admission, owner and scope
    /// only. An authorized original is projected as a creating session and a
    /// committed one as committed; no staged progress exists.
    #[must_use]
    pub fn session_record(&self) -> DirectUploadSessionRecord {
        DirectUploadSessionRecord {
            admission: self.admission.clone(),
            owner_scope_key: self.owner_scope_key.clone(),
            owner: DirectSqlOwner::Publication,
            state: match self.state {
                DirectInlineState::Authorized => DirectSessionState::Creating,
                DirectInlineState::Committed => DirectSessionState::Committed,
            },
            resource_version: WireInteger::new(1),
            final_dependency_phase: Some(DirectDependencyPhase::Visibility),
            complete_intent: None,
            abort_intent: None,
            baselines: Vec::new(),
            stage_evidence: None,
            completion_evidence: None,
            final_guards: Vec::new(),
            promotion_deadline: None,
        }
    }

    /// Projects the committed public status of this original.
    ///
    /// # Errors
    /// Returns an error for an original that has not committed or an
    /// invalid placement projection.
    pub fn committed_status(&self, deployment: &str) -> Result<DirectSessionStatus> {
        ensure!(
            self.state == DirectInlineState::Committed,
            "inline original has not committed"
        );
        let mut status = self.session_record().status(deployment)?;
        // An inline original never delegates a part grant.
        status.outstanding_grants = false;
        status.validate()?;
        Ok(status)
    }

    fn validate_conditions(&self) -> Result<()> {
        ensure!(
            self.conditions.len() == self.admission.placements.len(),
            "inline condition required set differs"
        );
        for (item, placement) in self.conditions.iter().zip(&self.admission.placements) {
            item.condition.validate()?;
            ensure!(
                item.placement_id == placement.placement_id,
                "inline condition placement order differs"
            );
        }
        Ok(())
    }

    /// Checks the original's immutable shape for `deployment`.
    fn validate(&self, deployment: &str) -> Result<()> {
        self.admission.validate(deployment)?;
        self.validate_conditions()?;
        let intent = &self.admission.intent;
        ensure!(
            matches!(intent.target, DirectUploadTarget::PublicationObject { .. })
                && intent.dependency_phase == DirectDependencyPhase::Visibility
                && intent.byte_size.get() <= MAX_DIRECT_INLINE_OBJECT_BYTES
                && !self.owner_scope_key.is_empty(),
            "inline original is not a bounded Visibility pointer"
        );
        Ok(())
    }

    fn publication(&self) -> Result<(&str, i64)> {
        let DirectUploadTarget::PublicationObject {
            publication_id,
            surface_object_id,
            ..
        } = &self.admission.intent.target
        else {
            anyhow::bail!("inline original is not a publication object");
        };
        Ok((publication_id, integer(*surface_object_id)?))
    }
}

/// One original to retain, or to re-authorize from its retained row.
pub struct DirectInlineAuthorization<'a> {
    /// New or retained authorized original.
    pub record: &'a DirectInlineObjectRecord,
    /// Whether the original is already retained, so only its fences run.
    pub retained: bool,
    /// Current credential and IAM fences from the configured authority.
    pub authority_statements: Vec<CheckedStatement>,
}

/// One authorized original ready to commit with its verified receipts.
pub struct DirectInlineCommit<'a> {
    /// Retained original.
    pub record: &'a DirectInlineObjectRecord,
    /// Authenticated receipts, one per required placement in placement order.
    pub receipts: &'a [DirectInlineReceipt],
    /// Current credential and IAM fences from the configured authority.
    pub authority_statements: Vec<CheckedStatement>,
}

/// One validated original's statements, awaiting its transaction.
struct InlinePlan {
    index: usize,
    session: DirectUploadSessionRecord,
    statements: Vec<CheckedStatement>,
}

impl Database {
    /// Loads one retained inline original.
    ///
    /// # Errors
    /// Returns an error for SQL failure or a row whose scalars disagree with
    /// its retained documents.
    pub async fn direct_inline_object(
        &self,
        deployment: &str,
        session_id: &str,
    ) -> Result<Option<DirectInlineObjectRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT principal_id, client_operation_id, logical_fingerprint, publication_id,
                        surface_object_id, owner_scope_key, admission_json, conditions_json,
                        state, receipts_json, created_at, committed_at
                 FROM direct_inline_objects WHERE deployment_id = ?1 AND session_id = ?2",
                &vals![deployment, session_id],
            )
            .await?
        else {
            return Ok(None);
        };

        let admission: DirectUploadAdmission = document(&row.get::<String>(6)?)?;
        let receipts = match row.get::<Option<String>>(9)? {
            Some(receipts) => document(&receipts)?,
            None => Vec::new(),
        };
        let record = DirectInlineObjectRecord {
            admission,
            owner_scope_key: row.get(5)?,
            conditions: document(&row.get::<String>(7)?)?,
            state: DirectInlineState::parse(&row.get::<String>(8)?)?,
            receipts,
            created_at: row.get(10)?,
            committed_at: row.get(11)?,
        };
        record.validate(deployment)?;
        let (publication, object) = record.publication()?;
        ensure!(
            record.admission.session_id == session_id
                && row.get::<String>(0)? == record.admission.principal_id
                && row.get::<String>(1)? == record.admission.intent.client_operation_id
                && row.get::<String>(2)? == record.admission.logical_fingerprint
                && row.get::<String>(3)? == publication
                && row.get::<i64>(4)? == object
                && (record.state == DirectInlineState::Committed)
                    == (record.receipts.len() == record.admission.placements.len()),
            "inline retained scalar mismatch"
        );
        Ok(Some(record))
    }

    /// Reads the condition of each required placement of a new pointer original.
    ///
    /// Returns `None` when the target is not a declared mutable pointer of its
    /// publication, or when any placement's recorded copy cannot be named as a
    /// condition (see [`direct_inline_condition`]); the item then takes the
    /// staged lifecycle.
    ///
    /// # Errors
    /// Returns an error for a non-publication target or SQL failure.
    pub async fn direct_inline_conditions(
        &self,
        admission: &DirectUploadAdmission,
    ) -> Result<Option<Vec<DirectInlinePlacementCondition>>> {
        let DirectUploadTarget::PublicationObject {
            publication_id,
            surface_object_id,
            ..
        } = &admission.intent.target
        else {
            anyhow::bail!("inline original is not a publication object");
        };
        let object = integer(*surface_object_id)?;
        let declared = self
            .registry_publication_upload_object(publication_id, object)
            .await?
            .context("inline publication object absent")?;
        if declared.object_kind != "mutable_pointer" {
            return Ok(None);
        }

        let mut conditions = Vec::with_capacity(admission.placements.len());
        for placement in &admission.placements {
            let rows = self
                .backend
                .query(
                    "SELECT state, etag FROM object_placements
                     WHERE surface_object_id = ?1 AND placement_id = ?2 LIMIT 2",
                    &vals![object, integer(placement.placement_id)?],
                )
                .await?;
            let presence = match rows.as_slice() {
                [] => None,
                [row] => Some((row.get::<String>(0)?, row.get::<Option<String>>(1)?)),
                _ => return Ok(None),
            };
            let presence = presence.as_ref().map(|(state, etag)| DirectInlinePresence {
                state,
                etag: etag.as_deref(),
            });
            let Some(condition) = direct_inline_condition(presence) else {
                return Ok(None);
            };
            conditions.push(DirectInlinePlacementCondition {
                placement_id: placement.placement_id,
                condition,
            });
        }
        Ok(Some(conditions))
    }

    /// Retains or re-authorizes several originals, sharing one transaction.
    ///
    /// Every original runs under shared publication authority reads: it
    /// writes only its own inline row. The pointer barrier and dependency
    /// locks run once for the group. A new original also fences each
    /// condition against Native's current record, so no concurrent commit can
    /// change the destination identity between the read and retention. A
    /// retained original re-checks its row and current authority only; its
    /// condition is never re-derived. Results are returned in input order; if
    /// the group is refused, binary-split bisection in
    /// `run_direct_inline_plans` isolates refused items without re-running
    /// every healthy original alone.
    pub async fn authorize_direct_inline_objects(
        &self,
        deployment: &str,
        items: &[DirectInlineAuthorization<'_>],
        now: i64,
    ) -> Vec<Result<()>> {
        let mut results: Vec<Option<Result<()>>> = items.iter().map(|_| None).collect();
        let mut plans = Vec::new();
        for (index, item) in items.iter().enumerate() {
            match self.direct_inline_authorize_plan(deployment, item, now) {
                Ok(statements) => plans.push(InlinePlan {
                    index,
                    session: item.record.session_record(),
                    statements,
                }),
                Err(error) => results[index] = Some(Err(error)),
            }
        }
        self.run_direct_inline_plans(plans, true, &mut results)
            .await;
        collect_inline_results(results)
    }

    /// Commits several originals with their receipts in one exclusive transaction.
    ///
    /// Each original contributes its accounting and publication locks, current
    /// authority, placement fences, the pointer barrier, presence, evidence
    /// and usage writes for every receipt, and its own state transition. A
    /// committed original with identical receipts confirms without SQL; other
    /// receipts conflict. Results are returned in input order; if the group is
    /// refused, binary-split bisection isolates refused items without
    /// re-running every healthy original alone.
    pub async fn commit_direct_inline_objects(
        &self,
        deployment: &str,
        commits: &[DirectInlineCommit<'_>],
        now: i64,
    ) -> Vec<Result<()>> {
        let mut results: Vec<Option<Result<()>>> = commits.iter().map(|_| None).collect();

        // Batch-load publication billing parents and object accounting/usage
        // metadata once for all pending commits before planning any item.
        let mut publications = BTreeSet::new();
        let mut object_ids = BTreeSet::new();
        for commit in commits {
            if commit.record.state == DirectInlineState::Committed {
                continue;
            }
            if let Ok((publication, object)) = commit.record.publication() {
                publications.insert(publication);
                object_ids.insert(object);
            }
        }
        let owners = match self
            .batch_publication_accounting_owners(&publications)
            .await
        {
            Ok(owners) => owners,
            Err(error) => {
                let message = format!("{error:#}");
                return commits
                    .iter()
                    .map(|_| Err(anyhow::anyhow!("{message}")))
                    .collect();
            }
        };
        let snapshots = match self.batch_surface_object_accounting(&object_ids).await {
            Ok(snapshots) => snapshots,
            Err(error) => {
                let message = format!("{error:#}");
                return commits
                    .iter()
                    .map(|_| Err(anyhow::anyhow!("{message}")))
                    .collect();
            }
        };

        let mut plans = Vec::new();
        for (index, commit) in commits.iter().enumerate() {
            match Self::direct_inline_commit_plan_with_context(
                deployment, commit, now, &owners, &snapshots,
            ) {
                Ok(Some(statements)) => plans.push(InlinePlan {
                    index,
                    session: commit.record.session_record(),
                    statements,
                }),
                Ok(None) => results[index] = Some(Ok(())),
                Err(error) => results[index] = Some(Err(error)),
            }
        }
        self.run_direct_inline_plans(plans, false, &mut results)
            .await;
        collect_inline_results(results)
    }

    /// Validates one authorization and builds its statements.
    ///
    /// The pointer barrier follows the authority and placement fences and
    /// precedes the original's own row, so the group runner adds the
    /// publication's dependency locks and keeps one barrier per transaction.
    pub(crate) fn direct_inline_authorize_plan(
        &self,
        deployment: &str,
        item: &DirectInlineAuthorization<'_>,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        let record = item.record;
        record.validate(deployment)?;
        ensure!(
            record.state == DirectInlineState::Authorized
                && record.receipts.is_empty()
                && now > 0
                && integer(record.admission.expires_at)? > now,
            "inline original cannot be authorized"
        );
        let (publication, object) = record.publication()?;

        let mut statements = item.authority_statements.clone();
        for placement in &record.admission.placements {
            statements.push(Database::direct_placement_fence(placement)?);
        }
        statements.push(Database::direct_publication_phase_fence(publication, true)?);

        if item.retained {
            statements.push(CheckedStatement::row_lock(
                "direct_inline_objects",
                "created_at",
                "deployment_id = ?1 AND session_id = ?2 AND logical_fingerprint = ?3
                   AND state = 'authorized'",
                vals![
                    deployment,
                    record.admission.session_id,
                    record.admission.logical_fingerprint
                ],
                1,
            ));
            return Ok(statements);
        }

        for item in &record.conditions {
            statements.push(condition_fence(object, item)?);
        }
        statements.push(
            Statement::new(
                "INSERT INTO direct_inline_objects
                   (session_id, deployment_id, principal_id, client_operation_id,
                    logical_fingerprint, publication_id, surface_object_id, owner_scope_key,
                    admission_json, conditions_json, state, receipts_json, created_at, committed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, NULL)",
                vals![
                    record.admission.session_id,
                    deployment,
                    record.admission.principal_id,
                    record.admission.intent.client_operation_id,
                    record.admission.logical_fingerprint,
                    publication,
                    object,
                    record.owner_scope_key,
                    canonical(&record.admission)?,
                    canonical(&record.conditions)?,
                    record.state.as_str(),
                    record.created_at
                ],
            )
            .expecting(1),
        );
        Ok(statements)
    }

    /// Validates one commit and builds its statements.
    ///
    /// Returns `None` for an exact replay of a committed original.
    #[cfg(all(test, feature = "postgres", not(target_arch = "wasm32")))]
    pub(crate) async fn direct_inline_commit_plan(
        &self,
        deployment: &str,
        commit: &DirectInlineCommit<'_>,
        now: i64,
    ) -> Result<Option<Vec<CheckedStatement>>> {
        let mut publications = BTreeSet::new();
        let mut object_ids = BTreeSet::new();
        if commit.record.state != DirectInlineState::Committed
            && let Ok((publication, object)) = commit.record.publication()
        {
            publications.insert(publication);
            object_ids.insert(object);
        }
        let owners = self
            .batch_publication_accounting_owners(&publications)
            .await?;
        let snapshots = self.batch_surface_object_accounting(&object_ids).await?;
        Self::direct_inline_commit_plan_with_context(deployment, commit, now, &owners, &snapshots)
    }

    fn direct_inline_commit_plan_with_context(
        deployment: &str,
        commit: &DirectInlineCommit<'_>,
        now: i64,
        owners: &HashMap<String, PublicationAccountingOwner>,
        snapshots: &HashMap<i64, SurfaceObjectAccountingSnapshot>,
    ) -> Result<Option<Vec<CheckedStatement>>> {
        let record = commit.record;
        record.validate(deployment)?;
        ensure!(
            commit.receipts.len() == record.admission.placements.len(),
            "inline receipt required set differs"
        );
        for (receipt, placement) in commit.receipts.iter().zip(&record.admission.placements) {
            receipt.validate_for(&record.admission, deployment)?;
            ensure!(
                receipt.placement_id == placement.placement_id,
                "inline receipt placement order differs"
            );
        }
        if record.state == DirectInlineState::Committed {
            ensure!(
                direct_inline_receipts_match(&record.receipts, commit.receipts),
                DirectUploadRefusal {
                    code: DirectItemErrorCode::Conflict
                }
            );
            return Ok(None);
        }
        ensure!(
            !commit.authority_statements.is_empty() && now > 0,
            "inline commit authority unavailable"
        );

        let (publication, object) = record.publication()?;
        let owner = owners
            .get(publication)
            .context("direct publication billing parent absent")?;
        let snapshot = snapshots
            .get(&object)
            .context("direct publication accounting owner absent")?;
        ensure!(
            snapshot.registry_id == Some(owner.registry_id)
                && snapshot.cache_id.is_none()
                && snapshot.lifecycle_state == "active",
            "direct publication accounting owner absent"
        );

        let mut statements = Self::direct_publication_accounting_prefix_from_owner(
            publication,
            object,
            owner.registry_id,
            owner.org_id,
        );
        statements.extend(commit.authority_statements.iter().cloned());
        for placement in &record.admission.placements {
            statements.push(Database::direct_placement_fence(placement)?);
        }
        statements.push(Database::direct_publication_phase_fence(publication, true)?);

        let copies = commit
            .receipts
            .iter()
            .zip(&record.admission.placements)
            .map(|(receipt, placement)| DirectPublicationCopy {
                placement_id: placement.placement_id,
                placement_resource_version: placement.placement_resource_version,
                write_spec_version: placement.write_spec_version,
                binding_resource_version: placement.binding_resource_version,
                final_etag: &receipt.final_etag,
                provider_version: receipt.provider_version.as_deref(),
            })
            .collect::<Vec<_>>();
        statements.extend(Self::direct_publication_copy_statements_from_context(
            publication,
            object,
            owner.org_id,
            Some(snapshot.accounting_origin_version),
            snapshot.prior_usage.as_ref(),
            &record.admission.intent.expected_sha256,
            record.admission.intent.byte_size.get(),
            &copies,
            None,
            now,
        )?);
        statements.push(CheckedStatement::exact(
            "UPDATE direct_inline_objects SET state = 'committed', receipts_json = ?4,
               committed_at = ?5
             WHERE deployment_id = ?1 AND session_id = ?2 AND logical_fingerprint = ?3
               AND state = 'authorized'",
            vals![
                deployment,
                record.admission.session_id,
                record.admission.logical_fingerprint,
                canonical(&commit.receipts)?,
                now.max(record.created_at)
            ],
            1,
        ));
        Ok(Some(statements))
    }

    /// Runs validated plans as one group, bisecting on refusal to isolate
    /// ineligible originals in O(log N) transactions instead of retrying every
    /// item individually.
    async fn run_direct_inline_plans(
        &self,
        plans: Vec<InlinePlan>,
        shared: bool,
        results: &mut [Option<Result<()>>],
    ) {
        if plans.is_empty() {
            return;
        }
        let mut pending: Vec<&[InlinePlan]> = vec![&plans];
        while let Some(chunk) = pending.pop() {
            if chunk.len() == 1 {
                let plan = &chunk[0];
                let result = if shared {
                    self.direct_batch(&plan.session)
                        .checked_session_batch(&plan.statements)
                        .await
                } else {
                    self.direct_batch(&plan.session)
                        .checked_batch(&plan.statements)
                        .await
                };
                if let Some(slot) = results.get_mut(plan.index) {
                    *slot = Some(result);
                }
                continue;
            }
            let group: Vec<_> = chunk
                .iter()
                .map(|plan| (&plan.session, plan.statements.clone()))
                .collect();
            if self.checked_direct_group(&group, shared).await.is_ok() {
                for plan in chunk {
                    if let Some(slot) = results.get_mut(plan.index) {
                        *slot = Some(Ok(()));
                    }
                }
            } else {
                let mid = chunk.len() / 2;
                let (left, right) = chunk.split_at(mid);
                // Process the left half first to preserve input order.
                pending.push(right);
                pending.push(left);
            }
        }
    }
}

/// Fences one placement's condition against Native's current copy record.
fn condition_fence(object: i64, item: &DirectInlinePlacementCondition) -> Result<CheckedStatement> {
    let placement = integer(item.placement_id)?;
    Ok(match &item.condition {
        DirectInlineCondition::Absent {} => CheckedStatement::row_lock(
            "surface_objects",
            "updated_at",
            "id = ?1 AND NOT EXISTS (SELECT 1 FROM object_placements presence
               WHERE presence.surface_object_id = ?1 AND presence.placement_id = ?2)",
            vals![object, placement],
            1,
        ),
        DirectInlineCondition::Match { etag } => CheckedStatement::row_lock(
            "object_placements",
            "etag",
            "surface_object_id = ?1 AND placement_id = ?2 AND state = 'present' AND etag = ?3",
            vals![object, placement, etag],
            1,
        ),
    })
}

fn collect_inline_results(results: Vec<Option<Result<()>>>) -> Vec<Result<()>> {
    results
        .into_iter()
        .map(|result| result.unwrap_or_else(|| Err(anyhow::anyhow!("inline original unplanned"))))
        .collect()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
