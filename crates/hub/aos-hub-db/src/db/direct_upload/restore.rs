//! Guard-led post-restore reconciliation for direct-upload sessions (`UP-17`).
//!
//! After a database restore, the physical object guard's book is authoritative
//! and restored SQL rows follow it:
//! - If the guard book records the session's bytes as promoted/committed at the
//!   final key, the restored row adopts that promotion rather than aborting and
//!   stranding final bytes.
//! - If the guard book is closed as aborted (with no final publication), any
//!   restored `promoting` latch/baselines are rolled back, target accounting
//!   (cache write tickets, OCI blob upload claims) is released, canonical abort
//!   intent/receipt records are written, and the session settles to `aborted`.
//! - If the guard book is still open with no promotion recorded, live sessions
//!   remain open for continuation or token reissue.
//! - If the guard state is unknown/unreachable, reconciliation fails closed and
//!   refuses to abort the session.

use super::*;

/// Key prefix in `instance_config` recording guard-adopted commits discovered
/// during post-restore reconciliation (`UP-17`).
pub const RESTORE_ADOPTED_DIRECT_COMMIT_KEY_PREFIX: &str = "restore_adopted_direct_commit:";

/// Authoritative external guard-book state observed for one restored
/// `direct_upload_sessions` row (`UP-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectUploadGuardBookOutcome {
    /// Guard book is open (or never reserved) with no final publication recorded.
    OpenNoPromotion,
    /// Guard book records the session's bytes as published/committed at the final key.
    CommittedAtGuard {
        /// Verified SHA-256 of the promoted object observed at the guard.
        final_sha256: String,
        /// Optional strong ETag of the promoted object.
        final_etag: Option<String>,
        /// Canonical 64-hex digest of the guard's publication/closure evidence.
        evidence_digest: String,
    },
    /// Guard book closed as aborted/refused with no final publication.
    ClosedAbortedAtGuard {
        /// Canonical 64-hex settlement receipt digest from the guard closure.
        receipt_digest: String,
    },
    /// Guard state is unreachable or holds an unsettled pending effect; fail closed.
    Unknown,
}

/// Action taken by [`Database::reconcile_restored_direct_upload_session`] for
/// one restored non-terminal direct-upload session (`UP-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectUploadRestoreAction {
    /// Guard confirmed promotion landed; row adopted `promotion_state = 'committed'`
    /// and MUST NOT be aborted by post-restore quarantine exit.
    AdoptedCommitted,
    /// Guard confirmed no promotion occurred; row rolled back any baselines,
    /// released target accounting, and settled cleanly to `aborted`.
    SettledAborted,
    /// Guard book remains open with no promotion; row stays open for completion
    /// or `promoting` token reissue.
    KeptOpen,
    /// Guard state is unknown; row stays protected (never aborted).
    DeferredUnknown,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreAdoptedDirectCommit {
    deployment_id: String,
    session_id: String,
    final_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    final_etag: Option<String>,
    evidence_digest: String,
    adopted_at: i64,
}

fn restore_adopted_commit_key(deployment_id: &str, session_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"aos.direct-upload.restore-adopted-commit.v1\0");
    hasher.update(deployment_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(session_id.as_bytes());
    format!(
        "{RESTORE_ADOPTED_DIRECT_COMMIT_KEY_PREFIX}{}",
        hex::encode(hasher.finalize())
    )
}

impl Database {
    /// Lists one bounded page of non-terminal `direct_upload_sessions` rows
    /// (`state NOT IN ('committed', 'aborted')`) across all deployments in
    /// deterministic `session_id` order for post-restore guard reconciliation (`UP-17`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid page limits (`1..=256`), database failure,
    /// or malformed persisted session rows.
    pub async fn list_non_terminal_direct_upload_sessions(
        &self,
        after_session_id: &str,
        limit: u32,
    ) -> Result<Vec<DirectUploadSessionRecord>> {
        ensure!(
            (1..=MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "direct upload restore scan page limit is invalid"
        );
        let rows = self
            .backend
            .query(
                "SELECT deployment_id, session_id
                 FROM direct_upload_sessions
                 WHERE state NOT IN ('committed', 'aborted')
                   AND session_id > ?1
                 ORDER BY session_id ASC
                 LIMIT ?2",
                &vals![after_session_id, i64::from(limit)],
            )
            .await?;

        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let deployment_id: String = row.get(0)?;
            let session_id: String = row.get(1)?;
            if let Some(record) = self
                .direct_upload_session(&deployment_id, &session_id)
                .await?
            {
                records.push(record);
            }
        }
        Ok(records)
    }

    /// Reconciles one restored non-terminal `direct_upload_sessions` row against
    /// its authoritative external guard book (`UP-17`).
    ///
    /// - [`DirectUploadGuardBookOutcome::CommittedAtGuard`]: verifies that the
    ///   guard's promoted SHA-256 matches `record.admission.intent.expected_sha256`,
    ///   records `promotion_state = 'committed'` in SQL plus durable adoption
    ///   metadata in `instance_config`, and never aborts the row (preventing
    ///   stranded final bytes).
    /// - [`DirectUploadGuardBookOutcome::ClosedAbortedAtGuard`]: atomically
    ///   clears any restored `direct_upload_baselines`, sets
    ///   `promotion_state = 'rolled_back'`, releases held cache write tickets
    ///   and OCI upload claims, writes or settles `direct_upload_abort_intents`
    ///   with `receipt_digest`, and transitions the session to `aborted`.
    /// - [`DirectUploadGuardBookOutcome::OpenNoPromotion`]: leaves the session
    ///   open (`KeptOpen`) so live uploads or `promoting` token reissue continue.
    /// - [`DirectUploadGuardBookOutcome::Unknown`]: fails closed
    ///   (`DeferredUnknown`), refusing to abort while guard truth is unknown.
    ///
    /// # Errors
    ///
    /// Returns an error if `now <= 0`, if guard evidence digests or SHA-256 do
    /// not match the restored session's original admission, or if SQL execution
    /// fails.
    pub async fn reconcile_restored_direct_upload_session(
        &self,
        record: &DirectUploadSessionRecord,
        guard_outcome: &DirectUploadGuardBookOutcome,
        now: i64,
    ) -> Result<DirectUploadRestoreAction> {
        ensure!(
            now > 0,
            "direct upload restore reconciliation timestamp must be positive"
        );
        if matches!(
            record.state,
            DirectSessionState::Committed | DirectSessionState::Aborted
        ) {
            return Ok(if record.state == DirectSessionState::Committed {
                DirectUploadRestoreAction::AdoptedCommitted
            } else {
                DirectUploadRestoreAction::SettledAborted
            });
        }

        let deployment_id = self
            .direct_upload_deployment_id(&record.admission.session_id)
            .await?;
        let current_version = integer(record.resource_version)?;
        current_version
            .checked_add(1)
            .context("direct resource version exhausted")?;

        match guard_outcome {
            DirectUploadGuardBookOutcome::Unknown => Ok(DirectUploadRestoreAction::DeferredUnknown),
            DirectUploadGuardBookOutcome::OpenNoPromotion => {
                Ok(DirectUploadRestoreAction::KeptOpen)
            }
            DirectUploadGuardBookOutcome::CommittedAtGuard {
                final_sha256,
                final_etag,
                evidence_digest,
            } => {
                ensure!(
                    valid_direct_digest(evidence_digest),
                    "direct upload restore commit evidence digest is invalid"
                );
                ensure!(
                    final_sha256 == &record.admission.intent.expected_sha256,
                    "guard committed SHA-256 disagrees with restored direct upload admission"
                );
                let adopted_key =
                    restore_adopted_commit_key(&deployment_id, &record.admission.session_id);
                let adopted_json = serde_json::to_string(&RestoreAdoptedDirectCommit {
                    deployment_id: deployment_id.clone(),
                    session_id: record.admission.session_id.clone(),
                    final_sha256: final_sha256.clone(),
                    final_etag: final_etag.clone(),
                    evidence_digest: evidence_digest.clone(),
                    adopted_at: now,
                })?;

                let statements = [
                    Statement::new(
                        "UPDATE direct_upload_sessions
                         SET promotion_state = 'committed',
                             promotion_deadline = NULL,
                             updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                             resource_version = resource_version + 1
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state NOT IN ('committed', 'aborted')",
                        vals![
                            &deployment_id,
                            &record.admission.session_id,
                            current_version,
                            now
                        ],
                    )
                    .expecting(1),
                    Statement::new(
                        "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
                         ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                        vals![adopted_key, adopted_json],
                    )
                    .unchecked(),
                ];
                self.backend.checked_batch(&statements).await?;
                Ok(DirectUploadRestoreAction::AdoptedCommitted)
            }
            DirectUploadGuardBookOutcome::ClosedAbortedAtGuard { receipt_digest } => {
                ensure!(
                    valid_direct_digest(receipt_digest),
                    "direct upload restore abort receipt digest is invalid"
                );
                let mut statements = Vec::new();
                // Lock the exact session revision before releasing target rows.
                statements.push(
                    Statement::new(
                        "UPDATE direct_upload_sessions SET updated_at = updated_at
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state NOT IN ('committed', 'aborted')",
                        vals![
                            &deployment_id,
                            &record.admission.session_id,
                            current_version
                        ],
                    )
                    .expecting(1),
                );

                // Release any restored baselines from a forgotten pre-rollback promotion.
                if !record.baselines.is_empty() {
                    statements.push(
                        Statement::new(
                            "DELETE FROM direct_upload_baselines
                             WHERE deployment_id = ?1 AND session_id = ?2",
                            vals![&deployment_id, &record.admission.session_id],
                        )
                        .expecting(u64::try_from(record.baselines.len())?),
                    );
                }

                // Release target logical accounting (cache write ticket or OCI upload).
                match &record.owner {
                    DirectSqlOwner::Cache { ticket_id, .. } => {
                        if let Some(ticket) = self.cache_write_ticket(ticket_id).await?
                            && matches!(
                                ticket.state.as_str(),
                                "observing" | "active" | "completing"
                            )
                        {
                            statements.extend(Self::reap_cache_write_ticket_statements(
                                ticket_id,
                                ticket.resource_version,
                                now,
                            ));
                        }
                    }
                    DirectSqlOwner::Oci => {
                        if let DirectUploadTarget::OciBlob { upload_id } =
                            &record.admission.intent.target
                        {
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
                                statements.extend(Self::reap_direct_oci_upload_statements(
                                    upload_id, now,
                                ));
                            }
                        }
                    }
                    DirectSqlOwner::Publication => {}
                }

                // Preserve `direct_upload_session()` invariants: every `aborted`
                // row must carry a settled `direct_upload_abort_intents` record.
                if let Some(existing_abort) = &record.abort_intent {
                    statements.push(
                        Statement::new(
                            "UPDATE direct_upload_abort_intents
                             SET terminal_receipt_digest = ?4,
                                 settled_at = CASE WHEN ?5 >= admitted_at THEN ?5 ELSE admitted_at END
                             WHERE deployment_id = ?1 AND session_id = ?2 AND operation_id = ?3
                               AND terminal_receipt_digest IS NULL",
                            vals![
                                &deployment_id,
                                &record.admission.session_id,
                                &existing_abort.operation_id,
                                receipt_digest,
                                now
                            ],
                        )
                        .expecting(1),
                    );
                } else {
                    let operation_id = digest(&(
                        "aos-direct-upload-restore-reconcile-abort-v1",
                        &deployment_id,
                        &record.admission.session_id,
                        current_version,
                    ))?;
                    let intent = DirectAbortRequest {
                        session: DirectSessionRef {
                            session_id: record.admission.session_id.clone(),
                            logical_fingerprint: record.admission.logical_fingerprint.clone(),
                        },
                        operation_id: operation_id.clone(),
                        expected_resource_version: record.resource_version,
                    };
                    statements.push(
                        Statement::new(
                            "INSERT INTO direct_upload_abort_intents
                             (deployment_id, session_id, operation_id, expected_resource_version,
                              intent_digest, intent_json, admitted_at, terminal_receipt_digest,
                              settled_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)",
                            vals![
                                &deployment_id,
                                &record.admission.session_id,
                                &operation_id,
                                current_version,
                                digest(&intent)?,
                                canonical(&intent)?,
                                now,
                                receipt_digest
                            ],
                        )
                        .expecting(1),
                    );
                }

                let next_promotion_state = if !record.baselines.is_empty()
                    || record.state == DirectSessionState::Promoting
                {
                    "rolled_back"
                } else {
                    "none"
                };
                statements.push(
                    Statement::new(
                        "UPDATE direct_upload_sessions
                         SET state = 'aborted',
                             promotion_state = ?5,
                             promotion_deadline = NULL,
                             reaper_owner = NULL,
                             reaper_lease_expires_at = NULL,
                             updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                             resource_version = resource_version + 1
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state NOT IN ('committed', 'aborted')",
                        vals![
                            &deployment_id,
                            &record.admission.session_id,
                            current_version,
                            now,
                            next_promotion_state
                        ],
                    )
                    .expecting(1),
                );
                self.backend.checked_batch(&statements).await?;
                Ok(DirectUploadRestoreAction::SettledAborted)
            }
        }
    }

    async fn direct_upload_deployment_id(&self, session_id: &str) -> Result<String> {
        let row = self
            .backend
            .query_opt(
                "SELECT deployment_id FROM direct_upload_sessions WHERE session_id = ?1",
                &vals![session_id],
            )
            .await?
            .context("restored direct upload session absent")?;
        row.get(0)
    }
}
