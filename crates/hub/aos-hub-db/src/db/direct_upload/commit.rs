//! Atomic DirectUpload target commits, singly or grouped in one transaction.
//!
//! Every original commits its target mutation, terminal receipt and session
//! state together. Originals of one Commit request may share a transaction:
//! their owner, publication and immutable dependency rows are then locked and
//! checked once instead of once per original. A group refused as a whole
//! retries each original alone, so one ineligible original never refuses its
//! neighbors.

use crate::application_body_observation::sql_projection::dynamic::Started;

use super::*;

/// One independently verified original ready for its atomic target commit.
pub struct DirectCommit<'a> {
    /// Retained original being committed.
    pub record: &'a DirectUploadSessionRecord,
    /// Fresh final evidence for every placement of the original.
    pub evidence: &'a DirectCompletionEvidence,
    /// Authenticated final guard receipts, in placement order.
    pub final_guards: &'a [DirectFinalGuardRecord],
    /// Target fences and mutations from the Native target adapter.
    pub target_statements: Vec<CheckedStatement>,
}

/// A prepared original whose plan still has to run.
struct PreparedCommit<'a> {
    index: usize,
    commit: &'a DirectCommit<'a>,
    statements: Vec<CheckedStatement>,
    observation: Option<Started>,
}

impl Database {
    /// Commits one verified original, or confirms its exact retained receipt.
    ///
    /// # Errors
    /// Rejects changed originals, replay conflicts, unavailable target plans
    /// and any eligibility or SQL failure; nothing commits on error.
    pub async fn commit_direct_upload(
        &self,
        deployment: &str,
        record: &DirectUploadSessionRecord,
        evidence: &DirectCompletionEvidence,
        final_guards: &[DirectFinalGuardRecord],
        target_statements: Vec<CheckedStatement>,
        now: i64,
    ) -> Result<()> {
        let commit = DirectCommit {
            record,
            evidence,
            final_guards,
            target_statements,
        };
        let observation = Started::new();
        let statements = self.direct_commit_plan(deployment, &commit, now).await?;
        if let Some(statements) = &statements {
            self.direct_batch(record)
                .checked_settlement_batch(statements)
                .await?;
        }
        if let Some(observation) = observation {
            observation.direct_commit(
                deployment,
                record,
                evidence,
                final_guards,
                statements.as_deref(),
            );
        }
        Ok(())
    }

    /// Commits several verified originals, sharing one transaction when possible.
    ///
    /// The result for each original is returned in input order. Exact replays
    /// confirm without SQL writes. Two or more remaining originals first commit
    /// as one group; if the group is refused, each retries alone.
    pub async fn commit_direct_uploads(
        &self,
        deployment: &str,
        commits: &[DirectCommit<'_>],
        now: i64,
    ) -> Vec<Result<()>> {
        let mut results: Vec<Option<Result<()>>> = commits.iter().map(|_| None).collect();
        let mut prepared = Vec::new();
        for (index, commit) in commits.iter().enumerate() {
            let observation = Started::new();
            match self.direct_commit_plan(deployment, commit, now).await {
                Ok(Some(statements)) => prepared.push(PreparedCommit {
                    index,
                    commit,
                    statements,
                    observation,
                }),
                Ok(None) => {
                    if let Some(observation) = observation {
                        observation.direct_commit(
                            deployment,
                            commit.record,
                            commit.evidence,
                            commit.final_guards,
                            None,
                        );
                    }
                    results[index] = Some(Ok(()));
                }
                Err(error) => results[index] = Some(Err(error)),
            }
        }

        let grouped = if prepared.len() > 1 {
            let group: Vec<_> = prepared
                .iter()
                .map(|item| (item.commit.record, item.statements.clone()))
                .collect();
            self.checked_direct_settlement_group(&group).await.is_ok()
        } else {
            false
        };
        for item in prepared {
            let result = if grouped {
                Ok(())
            } else {
                self.direct_batch(item.commit.record)
                    .checked_settlement_batch(&item.statements)
                    .await
            };
            if result.is_ok()
                && let Some(observation) = item.observation
            {
                observation.direct_commit(
                    deployment,
                    item.commit.record,
                    item.commit.evidence,
                    item.commit.final_guards,
                    Some(&item.statements),
                );
            }
            results[item.index] = Some(result);
        }

        results
            .into_iter()
            .map(|result| result.unwrap_or_else(|| Err(anyhow::anyhow!("direct commit unplanned"))))
            .collect()
    }

    /// Validates one original and builds its commit statements.
    ///
    /// Returns `None` for an exact replay of the retained receipt.
    async fn direct_commit_plan(
        &self,
        deployment: &str,
        commit: &DirectCommit<'_>,
        now: i64,
    ) -> Result<Option<Vec<CheckedStatement>>> {
        let DirectCommit {
            record,
            evidence,
            final_guards,
            target_statements,
        } = commit;
        evidence.validate_against(&record.admission, deployment)?;
        let complete = record
            .complete_intent
            .as_ref()
            .context("direct complete original unavailable")?;
        ensure!(
            complete.operation_id == evidence.operation_id,
            "direct commit original operation mismatch"
        );
        validate_final_guards(
            &record.admission,
            complete,
            evidence,
            final_guards,
            deployment,
        )?;
        if let Some(original) = &record.completion_evidence {
            ensure!(
                original == *evidence && record.final_guards == *final_guards,
                DirectUploadRefusal {
                    code: DirectItemErrorCode::Conflict
                }
            );
            return Ok(None);
        }
        ensure!(
            matches!(
                record.state,
                DirectSessionState::Promoting | DirectSessionState::StagedVerified
            ) && record.stage_evidence.is_some()
                && !target_statements.is_empty()
                && record.baselines.len() == record.admission.placements.len()
                && target_statements
                    .iter()
                    .any(|statement| statement.expected_rows == Some(1)),
            "direct atomic target commit unavailable"
        );
        for (guard, baseline) in final_guards.iter().zip(&record.baselines) {
            ensure!(
                guard.reservation == baseline.binding,
                "direct final original reservation changed"
            );
        }
        let stage = record
            .stage_evidence
            .as_ref()
            .context("direct stage original unavailable")?;
        ensure!(
            stage.projection == evidence.projection
                && stage.placements.len() == evidence.placements.len(),
            "direct final projection changed"
        );
        for (source, final_object) in stage.placements.iter().zip(&evidence.placements) {
            ensure!(
                source.manifest == final_object.manifest
                    && source.staging_incarnation == final_object.staging_incarnation,
                "direct final original stage changed"
            );
        }

        // Fresh independent final verification settles promoted originals
        // without re-asserting mutable placement/binding/actor pins or expiry.
        let mut statements = self.direct_publication_accounting_prefix(record).await?;
        statements.push(session_identity_guard(record, now)?);
        statements.extend(target_statements.iter().cloned());
        statements.push(Statement::new(
            "INSERT INTO direct_upload_completion_receipts
               (deployment_id, session_id, operation_id, logical_fingerprint,
                evidence_digest, evidence_json, final_guards_json, committed_at, resulting_resource_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            vals![deployment, evidence.session_id, evidence.operation_id,
                evidence.logical_fingerprint, digest(evidence)?, canonical(evidence)?,
                canonical(final_guards)?, now,
                integer(record.resource_version)?.checked_add(1)
                    .context("direct resource version exhausted")?],
        ).expecting(1));
        statements.push(
            Statement::new(
                "UPDATE direct_upload_sessions
                 SET state = 'committed',
                     promotion_state = 'committed',
                     promotion_deadline = NULL,
                     completed_at = ?4,
                     updated_at = ?4,
                     resource_version = resource_version + 1
                 WHERE deployment_id = ?1 AND session_id = ?2 AND resource_version = ?3
                   AND state = 'staged_verified'
               AND NOT EXISTS (
                 SELECT 1 FROM direct_upload_abort_intents a
                 WHERE a.deployment_id = direct_upload_sessions.deployment_id
                   AND a.session_id = direct_upload_sessions.session_id
               )
               AND EXISTS (
                 SELECT 1 FROM direct_upload_baselines b
                 WHERE b.deployment_id = direct_upload_sessions.deployment_id
                   AND b.session_id = direct_upload_sessions.session_id
               )",
                vals![
                    deployment,
                    evidence.session_id,
                    integer(record.resource_version)?,
                    now
                ],
            )
            .expecting(1),
        );
        Ok(Some(statements))
    }
}

pub(super) fn validate_final_guards(
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    evidence: &DirectCompletionEvidence,
    guards: &[DirectFinalGuardRecord],
    deployment: &str,
) -> Result<()> {
    ensure!(
        guards.len() == admission.placements.len(),
        "direct final receipt required set changed"
    );
    for (guard, placement) in guards.iter().zip(&admission.placements) {
        guard.validate_for(admission, complete, evidence, deployment)?;
        ensure!(
            guard.selected.manifest.placement == placement.public_ref(deployment)?,
            "direct final receipt destination order changed"
        );
    }
    Ok(())
}
