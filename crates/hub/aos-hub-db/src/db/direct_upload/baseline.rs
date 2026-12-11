//! Immutable first destination observations and atomic accounting activation.
//!
//! Originals of one Promote request may retain their baselines in a shared
//! transaction, singly or grouped by lock mode, with the same fallback as
//! grouped target commits: a refused group retries each original alone.

use super::*;

impl Database {
    pub(super) async fn load_direct_baselines(
        &self,
        deployment: &str,
        admission: &DirectUploadAdmission,
        complete: Option<&DirectCompleteRequest>,
    ) -> Result<Vec<DirectDestinationBaselineEvidence>> {
        let rows = self.backend.query(
            "SELECT placement_id, complete_operation_id, baseline_digest, evidence_json, activated_at
             FROM direct_upload_baselines WHERE deployment_id = ?1 AND session_id = ?2
             ORDER BY placement_id", &vals![deployment, admission.session_id],
        ).await?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let complete = complete.context("direct baseline Complete original unavailable")?;
        ensure!(
            rows.len() == admission.placements.len(),
            "direct baseline required set changed"
        );
        rows.iter()
            .zip(&admission.placements)
            .map(|(row, placement)| {
                let evidence: DirectDestinationBaselineEvidence = document(&row.get::<String>(3)?)?;
                evidence.validate()?;
                evidence.binding.validate_for(
                    admission,
                    complete,
                    deployment,
                    &placement.protected_profile_digest,
                )?;
                ensure!(
                    evidence.binding.placement == placement.public_ref(deployment)?
                        && row.get::<i64>(0)? == integer(placement.placement_id)?
                        && row.get::<String>(1)? == complete.operation_id
                        && row.get::<String>(2)? == evidence.fingerprint()?
                        && row.get::<i64>(4)? > 0,
                    "direct baseline retained scalar mismatch"
                );
                Ok(evidence)
            })
            .collect()
    }

    /// Retains first destination observations with target accounting activation.
    ///
    /// The configured authority independently verifies each held reservation and
    /// current witness before calling this method. Exact retries supply the same
    /// immutable full set and no activation SQL, preventing duplicate quota.
    ///
    /// # Errors
    /// Returns an error for changed originals, incomplete sets, stale SQL fences
    /// or database failure. No provider work occurs inside this transaction.
    pub async fn retain_direct_baselines(
        &self,
        deployment: &str,
        record: &DirectUploadSessionRecord,
        evidence: &[DirectDestinationBaselineEvidence],
        authority_statements: Vec<CheckedStatement>,
        activation_statements: Vec<CheckedStatement>,
        now: i64,
    ) -> Result<()> {
        let retention = DirectBaselineRetention {
            record,
            evidence,
            authority_statements,
            activation_statements,
        };
        let plan = self.direct_baseline_plan(deployment, &retention, now)?;
        self.run_direct_baseline_plan(record, &plan).await
    }

    /// Retains several originals' baselines, sharing transactions when possible.
    ///
    /// The result for each original is returned in input order. Originals
    /// whose plans share a lock mode run as one transaction, so their owner,
    /// publication and immutable dependency rows are locked once and each
    /// publication's pointer barrier is evaluated once. Exact replays
    /// contribute only their guards and authority fences, never a write. If a
    /// group is refused, each of its originals retries alone, so one
    /// ineligible original never refuses its neighbors.
    pub async fn retain_direct_baselines_grouped(
        &self,
        deployment: &str,
        retentions: &[DirectBaselineRetention<'_>],
        now: i64,
    ) -> Vec<Result<()>> {
        let mut results: Vec<Option<Result<()>>> = retentions.iter().map(|_| None).collect();
        let mut shared = Vec::new();
        let mut exclusive = Vec::new();
        for (index, retention) in retentions.iter().enumerate() {
            match self.direct_baseline_plan(deployment, retention, now) {
                Ok(plan) if plan.shared => shared.push((index, retention.record, plan)),
                Ok(plan) => exclusive.push((index, retention.record, plan)),
                Err(error) => results[index] = Some(Err(error)),
            }
        }

        for (lock_mode, planned) in [(true, shared), (false, exclusive)] {
            let grouped = if planned.len() > 1 {
                let group: Vec<_> = planned
                    .iter()
                    .map(|(_, record, plan)| (*record, plan.statements.clone()))
                    .collect();
                self.checked_direct_group(&group, lock_mode).await.is_ok()
            } else {
                false
            };
            for (index, record, plan) in planned {
                let result = if grouped {
                    Ok(())
                } else {
                    self.run_direct_baseline_plan(record, &plan).await
                };
                results[index] = Some(result);
            }
        }

        results
            .into_iter()
            .map(|result| {
                result
                    .unwrap_or_else(|| Err(anyhow::anyhow!("direct baseline retention unplanned")))
            })
            .collect()
    }

    /// Validates one original's baselines and builds its retention statements.
    fn direct_baseline_plan(
        &self,
        deployment: &str,
        retention: &DirectBaselineRetention<'_>,
        now: i64,
    ) -> Result<BaselinePlan> {
        let DirectBaselineRetention {
            record,
            evidence,
            authority_statements,
            activation_statements,
        } = retention;
        ensure!(
            matches!(
                record.state,
                DirectSessionState::StagedVerified | DirectSessionState::Promoting
            ) && evidence.len() == record.admission.placements.len(),
            "direct baseline logical phase or required set mismatch"
        );
        let complete = record
            .complete_intent
            .as_ref()
            .context("direct baseline Complete original unavailable")?;
        for (item, placement) in evidence.iter().zip(&record.admission.placements) {
            item.validate()?;
            item.binding.validate_for(
                &record.admission,
                complete,
                deployment,
                &placement.protected_profile_digest,
            )?;
            ensure!(
                item.binding.placement == placement.public_ref(deployment)?,
                "direct baseline original destination mismatch"
            );
        }
        let publication = matches!(record.owner, DirectSqlOwner::Publication);

        // An exact replay re-checks current authority without writing.
        if !record.baselines.is_empty() {
            ensure!(
                record.baselines == *evidence && activation_statements.is_empty(),
                "direct baseline original or accounting replay changed"
            );
            let mut statements = vec![current_guard(record, now)?];
            statements.extend(authority_statements.iter().cloned());
            return Ok(BaselinePlan {
                statements,
                shared: publication,
            });
        }

        if matches!(record.owner, DirectSqlOwner::Cache { .. }) {
            ensure!(
                activation_statements
                    .iter()
                    .any(|statement| statement.expected_rows == Some(1)),
                "direct cache baseline accounting activation unavailable"
            );
        }
        integer(record.resource_version)?
            .checked_add(1)
            .context("direct resource version exhausted")?;
        let promotion_deadline = now.saturating_add(DEFAULT_PROMOTION_DEADLINE_SECS);
        let mut statements = vec![
            current_guard(record, now)?,
            // Advance resource_version atomically with baseline retention and
            // transition `promotion_state` into `'promoting'` with a bounded
            // promotion deadline so any concurrent abort or reaper fails CAS.
            Statement::new(
                "UPDATE direct_upload_sessions
                 SET promotion_state = 'promoting',
                     promotion_deadline = ?5,
                     updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                     resource_version = resource_version + 1
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state = 'staged_verified'
                   AND promotion_state IN ('none', 'rolled_back')
                   AND expires_at > ?4
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_baselines
                     WHERE deployment_id = ?1 AND session_id = ?2
                   )",
                vals![
                    deployment,
                    record.admission.session_id,
                    integer(record.resource_version)?,
                    now,
                    promotion_deadline
                ],
            )
            .expecting(1),
        ];
        statements.extend(authority_statements.iter().cloned());
        for item in evidence.iter() {
            statements.push(
                Statement::new(
                    "INSERT INTO direct_upload_baselines
                   (deployment_id, session_id, placement_id, complete_operation_id,
                    baseline_digest, evidence_json, activated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    vals![
                        deployment,
                        record.admission.session_id,
                        integer(item.binding.placement.placement_id)?,
                        complete.operation_id,
                        item.fingerprint()?,
                        canonical(item)?,
                        now
                    ],
                )
                .expecting(1),
            );
        }

        // Session-only progress shares publication authority reads; target
        // accounting activation takes exclusive locks from the outset.
        let session_only = activation_statements.is_empty();
        statements.extend(activation_statements.iter().cloned());
        Ok(BaselinePlan {
            statements,
            shared: session_only && publication,
        })
    }

    /// Runs one original's retention plan in its own transaction.
    async fn run_direct_baseline_plan(
        &self,
        record: &DirectUploadSessionRecord,
        plan: &BaselinePlan,
    ) -> Result<()> {
        if plan.shared {
            self.direct_batch(record)
                .checked_session_batch(&plan.statements)
                .await
        } else {
            self.direct_batch(record)
                .checked_batch(&plan.statements)
                .await
        }
    }

    /// Rolls back a baseline-latched direct-upload session whose promotion
    /// never ran, using a guard `notPerformed` / unpromoted evidence digest and
    /// matching `expected_resource_version`.
    ///
    /// Clears `direct_upload_baselines` and advances `resource_version` inside
    /// one settlement batch so the session returns to an abortable
    /// `staged_verified` state while fencing any concurrent commit that
    /// observed the pre-rollback version.
    ///
    /// # Errors
    ///
    /// Returns an error if the deployment identity, timestamp, or evidence
    /// digest is invalid, the session is not in a baseline-latched
    /// `staged_verified` state without abort or completion records,
    /// `expected_resource_version` does not match, or the database transaction
    /// fails.
    pub async fn rollback_unpromoted_direct_upload_session(
        &self,
        deployment: &str,
        record: &DirectUploadSessionRecord,
        expected_resource_version: WireInteger,
        unpromoted_evidence_digest: &str,
        now: i64,
    ) -> Result<DirectUploadSessionRecord> {
        ensure!(
            valid_direct_identity(deployment)
                && valid_direct_digest(unpromoted_evidence_digest)
                && now > 0,
            "invalid direct upload promotion rollback parameters"
        );
        ensure!(
            matches!(
                record.state,
                DirectSessionState::Promoting | DirectSessionState::StagedVerified
            ) && !record.baselines.is_empty()
                && record.abort_intent.is_none()
                && record.completion_evidence.is_none()
                && record.resource_version == expected_resource_version,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Conflict
            }
        );
        let expected_version = integer(record.resource_version)?;
        expected_version
            .checked_add(1)
            .context("direct resource version exhausted")?;
        let baseline_count = u64::try_from(record.baselines.len())?;

        // Bind the verified guard `notPerformed` digest into the settlement
        // batch via a deterministic guard check, record `rolled_back` promotion
        // state, and clear baselines atomically with the session version bump.
        let statements = [
            session_identity_guard(record, now)?,
            Statement::new(
                "UPDATE direct_upload_sessions
                 SET promotion_state = 'rolled_back',
                     promotion_deadline = NULL,
                     updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                     resource_version = resource_version + 1
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state = 'staged_verified'
                   AND promotion_state IN ('promoting', 'none')
                   AND EXISTS (
                     SELECT 1 FROM direct_upload_baselines b
                     WHERE b.deployment_id = direct_upload_sessions.deployment_id
                       AND b.session_id = direct_upload_sessions.session_id
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_abort_intents a
                     WHERE a.deployment_id = direct_upload_sessions.deployment_id
                       AND a.session_id = direct_upload_sessions.session_id
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_completion_receipts r
                     WHERE r.deployment_id = direct_upload_sessions.deployment_id
                       AND r.session_id = direct_upload_sessions.session_id
                   )",
                vals![
                    deployment,
                    record.admission.session_id,
                    expected_version,
                    now
                ],
            )
            .expecting(1),
            Statement::new(
                "DELETE FROM direct_upload_baselines
                 WHERE deployment_id = ?1 AND session_id = ?2",
                vals![deployment, record.admission.session_id],
            )
            .expecting(baseline_count),
        ];

        self.direct_batch(record)
            .checked_settlement_batch(&statements)
            .await?;
        self.direct_upload_session(deployment, &record.admission.session_id)
            .await?
            .context("rolled back direct upload session disappeared")
    }
}

/// One original's verified baselines, ready to share a retention transaction.
pub struct DirectBaselineRetention<'a> {
    /// Retained original whose baselines are activated or replayed.
    pub record: &'a DirectUploadSessionRecord,
    /// Complete immutable baseline set, in placement order.
    pub evidence: &'a [DirectDestinationBaselineEvidence],
    /// Current IAM and target dependency fences from the configured authority.
    pub authority_statements: Vec<CheckedStatement>,
    /// Target accounting activation; empty for replays and session-only progress.
    pub activation_statements: Vec<CheckedStatement>,
}

/// A validated retention plan and the lock mode its own transaction uses.
struct BaselinePlan {
    statements: Vec<CheckedStatement>,
    /// Whether the plan shares publication authority reads, as session
    /// progress does: only publication originals without accounting share.
    shared: bool,
}
