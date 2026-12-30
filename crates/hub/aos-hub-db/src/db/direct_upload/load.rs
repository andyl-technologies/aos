//! Cross-checks retained Complete and receipt rows against the original admission.

use std::collections::{HashMap, HashSet};

use super::baseline::validate_direct_baseline_rows;
use super::*;
use crate::value::Value;

mod documents;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

// Worker/SQLite/MySQL stay below the 96-parameter bound (`1 + 64 = 65`);
// native PostgreSQL loads a full 512-row provenance page in one chunk (`513 <= 32,768`).
const PORTABLE_SESSION_BATCH_SIZE: usize = 64;
const POSTGRES_SESSION_BATCH_SIZE: usize = 512;

const SESSION_SELECT_PREFIX: &str = "SELECT session.session_id, session.deployment_id, session.principal_id, session.client_operation_id,
               session.target_kind, session.cache_id, session.cache_identifier, session.publication_id,
               session.surface_object_id, session.oci_upload_id, session.object_path, session.owner_scope_key,
               session.intent_json, session.admission_json, session.logical_fingerprint, session.source_sha256,
               session.declared_size, session.part_size, session.declared_dependency_phase,
               session.final_dependency_phase, session.cache_ticket_id, session.state, session.expires_at,
               session.created_at, session.updated_at, session.resource_version, session.completed_at,
               complete.operation_id, complete.expected_resource_version, complete.intent_digest,
               complete.intent_json, complete.admitted_at,
               abort.operation_id, abort.expected_resource_version, abort.intent_digest,
               abort.intent_json, abort.admitted_at, abort.terminal_receipt_digest, abort.settled_at, session.state,
               stage.operation_id, stage.logical_fingerprint, stage.evidence_digest, stage.evidence_json, stage.verified_at,
               receipt.operation_id, receipt.logical_fingerprint, receipt.evidence_digest, receipt.evidence_json,
               receipt.committed_at, receipt.resulting_resource_version, receipt.final_guards_json,
               complete.session_id, abort.session_id, stage.session_id, receipt.session_id,
               session.promotion_state, session.promotion_deadline
             FROM direct_upload_sessions session
             LEFT JOIN direct_upload_completion_intents complete
               ON complete.deployment_id = session.deployment_id AND complete.session_id = session.session_id
             LEFT JOIN direct_upload_abort_intents abort
               ON abort.deployment_id = session.deployment_id AND abort.session_id = session.session_id
             LEFT JOIN direct_upload_stage_receipts stage
               ON stage.deployment_id = session.deployment_id AND stage.session_id = session.session_id
             LEFT JOIN direct_upload_completion_receipts receipt
               ON receipt.deployment_id = session.deployment_id AND receipt.session_id = session.session_id";

const PLACEMENT_SELECT_COLUMNS: &str =
    "placement_id, placement_resource_version, write_spec_version,
               binding_id, binding_resource_version, binding_write_revision,
               placement_fingerprint, placement_json";

const BASELINE_SELECT_COLUMNS: &str =
    "placement_id, complete_operation_id, baseline_digest, evidence_json, activated_at";

fn session_in_clause(count: usize) -> String {
    (0..count)
        .map(|index| format!("?{}", index + 2))
        .collect::<Vec<_>>()
        .join(", ")
}

fn assemble_direct_upload_session(
    deployment: &str,
    session_id: &str,
    row: &Row,
    placements: &[Row],
    baseline_rows: &[Row],
) -> Result<DirectUploadSessionRecord> {
    let admission: DirectUploadAdmission = document(&row.get::<String>(13)?)?;
    admission.validate(deployment)?;
    ensure!(
        admission.session_id == session_id
            && row.get::<String>(0)? == session_id
            && row.get::<String>(1)? == deployment
            && row.get::<String>(2)? == admission.principal_id
            && row.get::<String>(3)? == admission.intent.client_operation_id
            && document::<DirectUploadIntent>(&row.get::<String>(12)?)? == admission.intent
            && row.get::<String>(14)? == admission.logical_fingerprint
            && row.get::<String>(15)? == admission.intent.expected_sha256
            && integer(admission.intent.byte_size)? == row.get::<i64>(16)?
            && integer(admission.intent.part_size)? == row.get::<i64>(17)?
            && phase_name(admission.intent.dependency_phase) == row.get::<String>(18)?
            && integer(admission.expires_at)? == row.get::<i64>(22)?,
        "retained direct admission scalar mismatch"
    );
    let owner = load_owner(row, &admission.intent.target)?;
    let promotion_state = row.get::<String>(56)?;
    ensure!(
        matches!(
            promotion_state.as_str(),
            "none" | "promoting" | "committed" | "rolled_back"
        ),
        "invalid retained direct promotion state"
    );
    let promotion_deadline: Option<i64> = row.get(57)?;
    ensure!(
        promotion_deadline.is_none_or(|deadline| deadline >= 0),
        "invalid retained direct promotion deadline"
    );
    let state = match (row.get::<String>(21)?.as_str(), promotion_state.as_str()) {
        ("admitted", _) => DirectSessionState::Creating,
        ("staged_verified", "promoting") => DirectSessionState::Promoting,
        ("staged_verified", _) => DirectSessionState::StagedVerified,
        ("committed", _) => DirectSessionState::Committed,
        ("abort_pending", _) => DirectSessionState::Aborting,
        ("abort_unknown", _) => DirectSessionState::BlockedUnknown,
        ("aborted", _) => DirectSessionState::Aborted,
        _ => anyhow::bail!("invalid retained direct state"),
    };
    let created: i64 = row.get(23)?;
    let version: i64 = row.get(25)?;
    let completed: Option<i64> = row.get(26)?;
    ensure!(
        created > 0
            && integer(admission.expires_at)? > created
            && row.get::<i64>(24)? >= created
            && version > 0
            && (state == DirectSessionState::Committed) == completed.is_some(),
        "invalid retained direct session progress"
    );
    let final_dependency_phase = row
        .get::<Option<String>>(19)?
        .map(|phase| parse_phase(&phase))
        .transpose()?;

    ensure!(
        placements.len() == admission.placements.len(),
        "retained direct required placement count changed"
    );
    for (placement_row, original) in placements.iter().zip(&admission.placements) {
        ensure!(
            document::<DirectPlacement>(&placement_row.get::<String>(7)?)? == *original
                && placement_row.get::<String>(6)? == original.fingerprint(deployment)?,
            "retained direct placement original changed"
        );
        for (index, value) in [
            original.placement_id,
            original.placement_resource_version,
            original.write_spec_version,
            original.binding_id,
            original.binding_resource_version,
            original.binding_write_revision,
        ]
        .iter()
        .enumerate()
        {
            ensure!(
                placement_row.get::<i64>(index)? == integer(*value)?,
                "retained direct placement scalar changed"
            );
        }
    }

    // Single-row originals share the selected session snapshot. Required
    // placement and baseline sets keep their independent complete readers.
    let retained = documents::RetainedDocuments::from_joined(row)?;
    let complete_intent = documents::complete(retained.complete.as_ref(), deployment, &admission)?;
    let abort_intent = documents::abort(retained.abort.as_ref(), &admission)?;
    let baselines = validate_direct_baseline_rows(
        deployment,
        &admission,
        complete_intent.as_ref(),
        baseline_rows,
    )?;
    let stage_evidence = documents::stage(retained.stage.as_ref(), deployment, &admission)?;
    let completion_evidence =
        documents::completion(retained.completion.as_ref(), deployment, &admission)?;
    let final_guards = documents::final_guards(
        retained.completion.as_ref(),
        row,
        deployment,
        &admission,
        complete_intent.as_ref(),
        completion_evidence.as_ref(),
    )?;
    for operation in stage_evidence
        .iter()
        .map(|proof| &proof.operation_id)
        .chain(completion_evidence.iter().map(|proof| &proof.operation_id))
    {
        ensure!(
            complete_intent
                .as_ref()
                .is_some_and(|intent| &intent.operation_id == operation),
            "retained direct evidence original operation missing"
        );
    }
    ensure!(
        (!matches!(
            state,
            DirectSessionState::StagedVerified | DirectSessionState::Promoting
        ) || stage_evidence.is_some())
            && (state != DirectSessionState::Promoting || !baselines.is_empty())
            && (state != DirectSessionState::Committed || completion_evidence.is_some()),
        "retained direct progress has no original receipt"
    );
    ensure!(
        (stage_evidence.is_some() == final_dependency_phase.is_some())
            && (state != DirectSessionState::Creating || stage_evidence.is_none())
            && (abort_intent.is_some()
                == matches!(
                    state,
                    DirectSessionState::Aborting
                        | DirectSessionState::BlockedUnknown
                        | DirectSessionState::Aborted
                )),
        "retained direct intent or stage progress mismatch"
    );
    if state == DirectSessionState::Committed {
        ensure!(
            baselines.len() == admission.placements.len()
                && final_guards
                    .iter()
                    .map(|guard| &guard.reservation)
                    .eq(baselines.iter().map(|baseline| &baseline.binding)),
            "retained direct final original reservations changed"
        );
    }
    Ok(DirectUploadSessionRecord {
        admission,
        owner_scope_key: row.get(11)?,
        owner,
        state,
        resource_version: WireInteger::new(u64::try_from(version)?),
        final_dependency_phase,
        complete_intent,
        abort_intent,
        baselines,
        stage_evidence,
        completion_evidence,
        final_guards,
        promotion_deadline,
    })
}

impl Database {
    /// Loads and cross-checks all original documents and duplicated SQL pins.
    ///
    /// # Errors
    /// Returns an error for malformed retained originals, scalar inconsistencies,
    /// missing required placements/receipts, or database failure.
    pub async fn direct_upload_session(
        &self,
        deployment: &str,
        session_id: &str,
    ) -> Result<Option<DirectUploadSessionRecord>> {
        ensure!(
            valid_direct_identity(deployment) && valid_direct_identity(session_id),
            "invalid direct session lookup"
        );
        let session_sql = format!(
            "{SESSION_SELECT_PREFIX}
             WHERE session.deployment_id = ?1 AND session.session_id = ?2"
        );
        let Some(row) = self
            .backend
            .query_opt(&session_sql, &vals![deployment, session_id])
            .await?
        else {
            return Ok(None);
        };
        let placements = self
            .backend
            .query(
                &format!(
                    "SELECT {PLACEMENT_SELECT_COLUMNS}
                     FROM direct_upload_session_placements
                     WHERE deployment_id = ?1 AND session_id = ?2 ORDER BY placement_id"
                ),
                &vals![deployment, session_id],
            )
            .await?;
        let baselines = self
            .backend
            .query(
                &format!(
                    "SELECT {BASELINE_SELECT_COLUMNS}
                     FROM direct_upload_baselines
                     WHERE deployment_id = ?1 AND session_id = ?2 ORDER BY placement_id"
                ),
                &vals![deployment, session_id],
            )
            .await?;
        assemble_direct_upload_session(deployment, session_id, &row, &placements, &baselines)
            .map(Some)
    }

    /// Batch-loads and cross-checks canonical retained direct-upload sessions.
    ///
    /// Every returned record runs the exact same scalar, document, placement,
    /// baseline, and final-guard validation as [`Database::direct_upload_session`].
    /// Missing sessions are omitted from the returned map; duplicate IDs in
    /// `session_ids` are deduplicated before querying.
    ///
    /// # Errors
    /// Returns an error for invalid identities, malformed retained originals,
    /// scalar inconsistencies, missing required placements/receipts, or database
    /// failure.
    pub async fn direct_upload_sessions_batch(
        &self,
        deployment: &str,
        session_ids: &[&str],
    ) -> Result<HashMap<String, DirectUploadSessionRecord>> {
        ensure!(
            valid_direct_identity(deployment),
            "invalid direct session lookup"
        );
        let mut seen = HashSet::with_capacity(session_ids.len());
        let mut unique_ids = Vec::with_capacity(session_ids.len());
        for &session_id in session_ids {
            ensure!(
                valid_direct_identity(session_id),
                "invalid direct session lookup"
            );
            if seen.insert(session_id) {
                unique_ids.push(session_id);
            }
        }
        if unique_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let chunk_size = if self.backend.dialect() == crate::dialect::Dialect::Postgres {
            POSTGRES_SESSION_BATCH_SIZE
        } else {
            PORTABLE_SESSION_BATCH_SIZE
        };
        let mut records = HashMap::with_capacity(unique_ids.len());
        for chunk in unique_ids.chunks(chunk_size) {
            let placeholders = session_in_clause(chunk.len());
            let mut params = Vec::with_capacity(chunk.len() + 1);
            params.push(Value::Text(deployment.to_owned()));
            params.extend(chunk.iter().map(|id| Value::Text((*id).to_owned())));

            let session_sql = format!(
                "{SESSION_SELECT_PREFIX}
                 WHERE session.deployment_id = ?1 AND session.session_id IN ({placeholders})"
            );
            let session_rows = self.backend.query(&session_sql, &params).await?;
            if session_rows.is_empty() {
                continue;
            }

            let placement_rows = self
                .backend
                .query(
                    &format!(
                        "SELECT {PLACEMENT_SELECT_COLUMNS}, session_id
                         FROM direct_upload_session_placements
                         WHERE deployment_id = ?1 AND session_id IN ({placeholders})
                         ORDER BY session_id, placement_id"
                    ),
                    &params,
                )
                .await?;
            let mut placements_by_session: HashMap<String, Vec<Row>> =
                HashMap::with_capacity(session_rows.len());
            for row in placement_rows {
                let id: String = row.get(8)?;
                placements_by_session.entry(id).or_default().push(row);
            }

            let baseline_rows = self
                .backend
                .query(
                    &format!(
                        "SELECT {BASELINE_SELECT_COLUMNS}, session_id
                         FROM direct_upload_baselines
                         WHERE deployment_id = ?1 AND session_id IN ({placeholders})
                         ORDER BY session_id, placement_id"
                    ),
                    &params,
                )
                .await?;
            let mut baselines_by_session: HashMap<String, Vec<Row>> =
                HashMap::with_capacity(session_rows.len());
            for row in baseline_rows {
                let id: String = row.get(5)?;
                baselines_by_session.entry(id).or_default().push(row);
            }

            for row in session_rows {
                let session_id: String = row.get(0)?;
                let placements = placements_by_session
                    .remove(&session_id)
                    .unwrap_or_default();
                let baselines = baselines_by_session.remove(&session_id).unwrap_or_default();
                let record = assemble_direct_upload_session(
                    deployment,
                    &session_id,
                    &row,
                    &placements,
                    &baselines,
                )?;
                ensure!(
                    records.insert(session_id, record).is_none(),
                    "duplicate direct upload session row"
                );
            }
        }
        Ok(records)
    }
}
