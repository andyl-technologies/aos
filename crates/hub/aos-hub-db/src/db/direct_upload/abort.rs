//! Original Abort CAS retention and explicit outcome progress without expiry inference.

use super::*;

impl Database {
    /// Freezes the first Abort operation and original CAS before provider abort.
    ///
    /// Unknown effect progress cannot replace this intent or reopen the session.
    /// Current actor and target authorization are checked independently by Native.
    ///
    /// # Errors
    /// Returns an error for changed intent, stale initial CAS, a committed session,
    /// changed physical revisions or database failure. Cleanup may retain an
    /// overdue original without renewing its ordinary upload eligibility.
    pub async fn retain_direct_abort(
        &self,
        deployment: &str,
        intent: &DirectAbortRequest,
        now: i64,
    ) -> Result<DirectUploadSessionRecord> {
        intent.session.validate()?;
        ensure!(
            valid_direct_digest(&intent.operation_id)
                && integer(intent.expected_resource_version)? > 0,
            "invalid direct abort intent"
        );
        let record = self
            .direct_upload_session(deployment, &intent.session.session_id)
            .await?
            .context("direct abort session unavailable")?;
        ensure!(
            record.admission.logical_fingerprint == intent.session.logical_fingerprint,
            "direct abort original session mismatch"
        );
        if let Some(original) = &record.abort_intent {
            ensure!(
                original == intent,
                DirectUploadRefusal {
                    code: DirectItemErrorCode::Conflict
                }
            );
            self.direct_batch(&record)
                .checked_settlement_batch(&[session_identity_guard(&record, now)?])
                .await?;
            return Ok(record);
        }
        ensure!(
            matches!(
                record.state,
                DirectSessionState::Creating | DirectSessionState::StagedVerified
            ) && record.baselines.is_empty()
                && record.resource_version == intent.expected_resource_version,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Conflict
            }
        );
        integer(record.resource_version)?
            .checked_add(1)
            .context("direct resource version exhausted")?;
        self.direct_batch(&record)
            .checked_settlement_batch(&[
                session_identity_guard(&record, now)?,
                Statement::new(
                    "INSERT INTO direct_upload_abort_intents
                   (deployment_id, session_id, operation_id, expected_resource_version,
                    intent_digest, intent_json, admitted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    vals![
                        deployment,
                        intent.session.session_id,
                        intent.operation_id,
                        integer(intent.expected_resource_version)?,
                        digest(intent)?,
                        canonical(intent)?,
                        now
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE direct_upload_sessions SET state = 'abort_pending', updated_at = ?4,
                   resource_version = resource_version + 1
                 WHERE deployment_id = ?1 AND session_id = ?2 AND resource_version = ?3
                   AND state IN('admitted', 'staged_verified')
                   AND promotion_state <> 'promoting'
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_baselines b
                     WHERE b.deployment_id = direct_upload_sessions.deployment_id
                       AND b.session_id = direct_upload_sessions.session_id
                   )",
                    vals![
                        deployment,
                        intent.session.session_id,
                        integer(intent.expected_resource_version)?,
                        now
                    ],
                )
                .expecting(1),
            ])
            .await?;
        self.direct_upload_session(deployment, &intent.session.session_id)
            .await?
            .context("retained direct abort disappeared")
    }

    #[cfg(test)]
    pub(crate) async fn report_direct_abort(
        &self,
        deployment: &str,
        record: &DirectUploadSessionRecord,
        evidence: &DirectAbortEvidence,
        now: i64,
    ) -> Result<()> {
        self.report_direct_abort_checked(deployment, record, evidence, Vec::new(), now)
            .await
    }

    pub async fn report_direct_abort_checked(
        &self,
        deployment: &str,
        record: &DirectUploadSessionRecord,
        evidence: &DirectAbortEvidence,
        target_statements: Vec<CheckedStatement>,
        now: i64,
    ) -> Result<()> {
        ensure!(
            evidence.outcome == DirectAbortOutcome::Aborted || target_statements.is_empty(),
            "nonterminal abort cannot settle target accounting"
        );
        let intent = record
            .abort_intent
            .as_ref()
            .context("direct abort original unavailable")?;
        ensure!(
            evidence.session == intent.session
                && evidence.operation_id == intent.operation_id
                && (evidence.outcome == DirectAbortOutcome::Aborted)
                    == evidence.receipt_digest.is_some()
                && evidence
                    .receipt_digest
                    .as_ref()
                    .is_none_or(|digest| valid_direct_digest(digest)),
            "direct abort evidence original mismatch"
        );
        let (state, current) = match evidence.outcome {
            DirectAbortOutcome::Pending => ("abort_pending", DirectSessionState::Aborting),
            DirectAbortOutcome::Unknown => ("abort_unknown", DirectSessionState::BlockedUnknown),
            DirectAbortOutcome::Aborted => ("aborted", DirectSessionState::Aborted),
        };
        if record.state == current {
            ensure!(
                target_statements.is_empty(),
                "abort replay cannot repeat settlement"
            );
            if current == DirectSessionState::Aborted {
                let row = self
                    .backend
                    .query_opt(
                        "SELECT terminal_receipt_digest FROM direct_upload_abort_intents
                     WHERE deployment_id = ?1 AND session_id = ?2 AND operation_id = ?3",
                        &vals![deployment, intent.session.session_id, intent.operation_id],
                    )
                    .await?
                    .context("direct abort receipt unavailable")?;
                ensure!(
                    row.get::<Option<String>>(0)? == evidence.receipt_digest,
                    "direct abort terminal receipt changed"
                );
            }
            return Ok(());
        }
        ensure!(
            matches!(
                record.state,
                DirectSessionState::Aborting | DirectSessionState::BlockedUnknown
            ) && !(record.state == DirectSessionState::BlockedUnknown
                && evidence.outcome == DirectAbortOutcome::Pending),
            "direct abort outcome cannot reopen unknown or terminal state"
        );
        integer(record.resource_version)?
            .checked_add(1)
            .context("direct resource version exhausted")?;
        // Once an abort intent is retained, settlement must remain possible even
        // after mutable placement/binding versions bump or expiry passes.
        let mut statements = vec![session_identity_guard(record, now)?];
        statements.extend(target_statements);
        statements.extend([
            Statement::new(
                "UPDATE direct_upload_abort_intents SET terminal_receipt_digest = CAST(?4 AS VARCHAR),
                   settled_at = CASE WHEN CAST(?4 AS VARCHAR) IS NOT NULL
                     THEN CAST(?5 AS BIGINT) ELSE NULL END
                 WHERE deployment_id = ?1 AND session_id = ?2 AND operation_id = ?3
                   AND terminal_receipt_digest IS NULL",
                vals![
                    deployment,
                    intent.session.session_id,
                    intent.operation_id,
                    evidence.receipt_digest,
                    now
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE direct_upload_sessions SET state = ?4, updated_at = ?5,
                   resource_version = resource_version + 1
                 WHERE deployment_id = ?1 AND session_id = ?2 AND resource_version = ?3
                   AND state IN('abort_pending', 'abort_unknown')",
                vals![
                    deployment,
                    intent.session.session_id,
                    integer(record.resource_version)?,
                    state,
                    now
                ],
            )
            .expecting(1),
        ]);
        self.direct_batch(record)
            .checked_settlement_batch(&statements)
            .await
    }

    /// Atomically settles an `abort_unknown` direct-upload session to terminal
    /// `aborted` once provider/guard cleanup evidence confirms disposal,
    /// releasing its held cache write slot, OCI upload claims, and reserved
    /// organization quota in one checked batch.
    ///
    /// Returns `Ok(true)` if this call settled the session to `aborted`, or
    /// `Ok(false)` if another settlement already advanced the row concurrently.
    ///
    /// # Errors
    ///
    /// Returns an error if `now`, `receipt_digest`, or `candidate` is invalid,
    /// if the session is not in `abort_unknown` with a retained abort intent,
    /// or if the database transaction fails while the row remains unresolved.
    pub async fn settle_abort_unknown_direct_upload_session(
        &self,
        candidate: &ExpiredDirectUploadSession,
        receipt_digest: &str,
        now: i64,
    ) -> Result<bool> {
        ensure!(
            now > 0 && valid_direct_digest(receipt_digest),
            "direct upload abort_unknown settlement parameters are invalid"
        );
        ensure!(
            candidate.state == "abort_unknown",
            "direct upload settlement requires abort_unknown state"
        );
        ensure!(
            candidate.resource_version > 0 && candidate.resource_version.checked_add(1).is_some(),
            "direct upload abort_unknown resource version is invalid"
        );
        let existing_op_id = candidate
            .existing_abort_operation_id
            .as_deref()
            .context("abort_unknown direct upload lacks retained abort operation")?;

        let mut statements = Vec::new();
        statements.push(
            Statement::new(
                "UPDATE direct_upload_sessions SET updated_at = updated_at
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state = 'abort_unknown'
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_baselines b
                     WHERE b.deployment_id = direct_upload_sessions.deployment_id
                       AND b.session_id = direct_upload_sessions.session_id
                   )",
                vals![
                    &candidate.deployment_id,
                    &candidate.session_id,
                    candidate.resource_version
                ],
            )
            .expecting(1),
        );

        match candidate.target_kind.as_str() {
            "cache_object" => {
                if let Some(ticket_id) = &candidate.cache_ticket_id
                    && let Some(ticket) = self.cache_write_ticket(ticket_id).await?
                    && matches!(ticket.state.as_str(), "observing" | "active" | "completing")
                {
                    statements.extend(Self::reap_cache_write_ticket_statements(
                        ticket_id,
                        ticket.resource_version,
                        now,
                    ));
                }
            }
            "oci_blob" => {
                if let Some(upload_id) = &candidate.oci_upload_id {
                    let active_oci = self
                        .backend
                        .query_opt(
                            "SELECT state FROM oci_upload_sessions WHERE id = ?1",
                            &vals![upload_id],
                        )
                        .await?
                        .map(|row| row.get::<String>(0))
                        .transpose()?;
                    if matches!(active_oci.as_deref(), Some("active" | "completing")) {
                        statements.extend(Self::reap_direct_oci_upload_statements(upload_id, now));
                    }
                }
            }
            "publication_object" => {}
            other => anyhow::bail!("unknown direct upload target kind '{other}'"),
        }

        statements.push(
            Statement::new(
                "UPDATE direct_upload_abort_intents
                 SET terminal_receipt_digest = ?4,
                     settled_at = CASE WHEN ?5 >= admitted_at THEN ?5 ELSE admitted_at END
                 WHERE deployment_id = ?1 AND session_id = ?2 AND operation_id = ?3
                   AND terminal_receipt_digest IS NULL",
                vals![
                    &candidate.deployment_id,
                    &candidate.session_id,
                    existing_op_id,
                    receipt_digest,
                    now
                ],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "UPDATE direct_upload_sessions
                 SET state = 'aborted',
                     updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                     resource_version = resource_version + 1
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state = 'abort_unknown'
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_baselines b
                     WHERE b.deployment_id = direct_upload_sessions.deployment_id
                       AND b.session_id = direct_upload_sessions.session_id
                   )",
                vals![
                    &candidate.deployment_id,
                    &candidate.session_id,
                    candidate.resource_version,
                    now
                ],
            )
            .expecting(1),
        );

        match self.backend.checked_batch(&statements).await {
            Ok(()) => Ok(true),
            Err(error) => {
                let still_unknown = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM direct_upload_sessions
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state = 'abort_unknown'",
                        &vals![
                            &candidate.deployment_id,
                            &candidate.session_id,
                            candidate.resource_version
                        ],
                    )
                    .await?
                    .is_some();
                if still_unknown {
                    Err(error).context("settling abort_unknown direct upload session")
                } else {
                    Ok(false)
                }
            }
        }
    }
}
