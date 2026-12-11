//! Durable Native-only signed multipart progress in the main Hub database.
//!
//! A journal update and its logical target writes share one checked transaction.
//! The caller owns provider execution and typed state validation. The journal
//! contains public identifiers and progress, never credentials or signed URLs.

use anyhow::{Context, Result, ensure};

use super::Database;
use crate::backend::CheckedStatement;
use crate::backend::Statement;
use crate::value::Row;

const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
const COLUMNS: &str = "session_id, deployment_id, principal_id, client_operation_id, \
    oci_upload_id, state, source_sha256, declared_size, verified_sha256, verified_size, \
    materialization_placement_id, materialization_binding_id, state_json, resource_version";

/// Stores one Native-owned direct-upload original and its durable progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDirectUploadRecord {
    /// Globally unique server-assigned session identity.
    pub session_id: String,
    /// Deployment that owns this session.
    pub deployment_id: String,
    /// Immutable authenticated account identity.
    pub principal_id: String,
    /// Caller-selected idempotency identity scoped to deployment and account.
    pub client_operation_id: String,
    /// Original OCI allocation, when this upload supplies an OCI blob.
    pub oci_upload_id: Option<String>,
    /// Durable provider and publication phase.
    pub state: String,
    /// Original declared SHA-256, as lowercase hexadecimal.
    pub source_sha256: String,
    /// Original declared object length.
    pub declared_size: i64,
    /// Full object SHA-256 computed by the configured verifier.
    pub verified_sha256: Option<String>,
    /// Full object length counted by the configured verifier.
    pub verified_size: Option<i64>,
    /// Placement positively materialized for OCI completion.
    pub materialization_placement_id: Option<i64>,
    /// Binding positively materialized for OCI completion.
    pub materialization_binding_id: Option<i64>,
    /// Typed owner, provider and part progress without secret material or URLs.
    pub state_json: String,
    /// Journal CAS revision, distinct from public logical request versions.
    pub resource_version: i64,
}

impl NativeDirectUploadRecord {
    fn validate(&self) -> Result<()> {
        for (identity, maximum) in [
            (&self.session_id, 64),
            (&self.deployment_id, 255),
            (&self.principal_id, 255),
            (&self.client_operation_id, 64),
        ] {
            ensure!(
                !identity.is_empty()
                    && identity.len() <= maximum
                    && !identity.chars().any(char::is_control),
                "Native direct upload identity is invalid"
            );
        }
        if let Some(id) = &self.oci_upload_id {
            ensure!(
                !id.is_empty() && id.len() <= 64,
                "Native OCI upload identity is invalid"
            );
        }
        ensure!(
            matches!(
                self.state.as_str(),
                "creating"
                    | "uploading"
                    | "completing"
                    | "verified"
                    | "committed"
                    | "aborting"
                    | "aborted"
                    | "blocked_unknown"
            ) && crate::direct_upload::valid_direct_digest(&self.source_sha256)
                && (0..=i64::try_from(crate::direct_upload::MAX_DIRECT_OBJECT_BYTES)?)
                    .contains(&self.declared_size)
                && self.resource_version > 0,
            "Native direct upload state is invalid"
        );
        ensure!(
            match (&self.verified_sha256, self.verified_size) {
                (None, None) => self.state != "committed",
                (Some(hash), Some(size)) =>
                    hash == &self.source_sha256 && size == self.declared_size,
                _ => false,
            },
            "Native direct upload verification differs from its original"
        );
        ensure!(
            match (
                self.materialization_placement_id,
                self.materialization_binding_id
            ) {
                (None, None) => self.state != "committed" || self.oci_upload_id.is_none(),
                (Some(placement), Some(binding)) => placement > 0 && binding > 0,
                _ => false,
            },
            "Native direct upload materialization is incomplete"
        );
        ensure!(
            !self.state_json.is_empty() && self.state_json.len() <= MAX_STATE_BYTES,
            "Native direct upload progress exceeds its bound"
        );
        let state: serde_json::Value = serde_json::from_str(&self.state_json)
            .map_err(|_| anyhow::anyhow!("Native direct upload progress is malformed"))?;
        ensure!(
            state.is_object(),
            "Native direct upload progress is not an object"
        );
        Ok(())
    }
}

fn decode(row: &Row) -> Result<NativeDirectUploadRecord> {
    let record = NativeDirectUploadRecord {
        session_id: row.get(0)?,
        deployment_id: row.get(1)?,
        principal_id: row.get(2)?,
        client_operation_id: row.get(3)?,
        oci_upload_id: row.get(4)?,
        state: row.get(5)?,
        source_sha256: row.get(6)?,
        declared_size: row.get(7)?,
        verified_sha256: row.get(8)?,
        verified_size: row.get(9)?,
        materialization_placement_id: row.get(10)?,
        materialization_binding_id: row.get(11)?,
        state_json: row.get(12)?,
        resource_version: row.get(13)?,
    };
    record.validate()?;
    Ok(record)
}

impl Database {
    /// Reads a session only within its owning deployment.
    ///
    /// # Errors
    /// Returns an error for database failure or malformed retained progress.
    pub async fn native_direct_upload(
        &self,
        deployment: &str,
        session: &str,
    ) -> Result<Option<NativeDirectUploadRecord>> {
        self.backend
            .query_opt(
                &format!(
                    "SELECT {COLUMNS} FROM native_direct_uploads \
            WHERE deployment_id = ?1 AND session_id = ?2"
                ),
                &vals![deployment, session],
            )
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    /// Finds a retained caller operation within the original account and deployment.
    ///
    /// # Errors
    /// Returns an error for database failure or malformed retained progress.
    pub async fn native_direct_upload_by_operation(
        &self,
        deployment: &str,
        principal: &str,
        operation: &str,
    ) -> Result<Option<NativeDirectUploadRecord>> {
        self.backend
            .query_opt(
                &format!(
                    "SELECT {COLUMNS} FROM native_direct_uploads \
            WHERE deployment_id = ?1 AND principal_id = ?2 AND client_operation_id = ?3"
                ),
                &vals![deployment, principal, operation],
            )
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    /// Reserves a new original, replaying only an exact unchanged initial row.
    ///
    /// # Errors
    /// Rejects invalid progress, conflicting session or operation identities,
    /// changed replays, a noninitial revision, or database failure.
    pub async fn create_native_direct_upload(
        &self,
        record: &NativeDirectUploadRecord,
    ) -> Result<NativeDirectUploadRecord> {
        record.validate()?;
        ensure!(
            record.resource_version == 1,
            "Native direct upload must start at revision one"
        );
        let mut statements = Vec::new();
        if let Some(upload) = &record.oci_upload_id {
            // Both runtime journals lock this allocation before their separate
            // ownership check. The later statement gets a fresh SQL snapshot
            // after a concurrent owner's transaction releases the row lock.
            statements.push(Statement::new(
                "UPDATE oci_upload_sessions SET resource_version = resource_version WHERE id = ?1",
                vals![upload],
            ).expecting(1));
        }
        // This nullable identity also appears against a legacy text column.
        // Type it explicitly before PostgreSQL infers the two SQL contexts.
        statements.push(
            Statement::new(
                format!(
                    "INSERT INTO native_direct_uploads ({COLUMNS}) \
                SELECT ?1, ?2, ?3, ?4, CAST(?5 AS TEXT), ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14 \
                WHERE NOT EXISTS (SELECT 1 FROM direct_upload_sessions legacy \
                    WHERE legacy.state <> 'aborted' \
                      AND (legacy.session_id = ?1 OR legacy.oci_upload_id = CAST(?5 AS TEXT))) \
                ON CONFLICT(deployment_id, principal_id, client_operation_id) DO NOTHING"
                ),
                vals![
                    &record.session_id,
                    &record.deployment_id,
                    &record.principal_id,
                    &record.client_operation_id,
                    record.oci_upload_id.as_deref(),
                    &record.state,
                    &record.source_sha256,
                    record.declared_size,
                    record.verified_sha256.as_deref(),
                    record.verified_size,
                    record.materialization_placement_id,
                    record.materialization_binding_id,
                    &record.state_json,
                    record.resource_version
                ],
            )
            .unchecked(),
        );
        self.backend.checked_batch(&statements).await?;
        let retained = self
            .native_direct_upload_by_operation(
                &record.deployment_id,
                &record.principal_id,
                &record.client_operation_id,
            )
            .await?
            .context("Native direct upload original is unavailable")?;
        ensure!(
            &retained == record,
            "Native direct upload original conflicts with replay"
        );
        Ok(retained)
    }

    /// Replaces progress and commits target writes under one journal CAS.
    ///
    /// The journal CAS precedes target statements so OCI completion can check
    /// the verified scalar fields inside the same transaction. A failed target
    /// or stale CAS rolls back every statement, including the journal update.
    ///
    /// # Errors
    /// Rejects invalid progress, changed originals, stale or overflowing revisions,
    /// target row-count failures, or database failure.
    pub async fn replace_native_direct_upload(
        &self,
        record: &NativeDirectUploadRecord,
        expected_version: i64,
        targets: Vec<CheckedStatement>,
    ) -> Result<NativeDirectUploadRecord> {
        record.validate()?;
        ensure!(
            expected_version > 0
                && expected_version.checked_add(1) == Some(record.resource_version),
            "Native direct upload revision is invalid"
        );
        let update = Statement::new(
            "UPDATE native_direct_uploads SET state = ?1, verified_sha256 = ?2, verified_size = ?3,
                materialization_placement_id = ?4, materialization_binding_id = ?5,
                state_json = ?6, resource_version = ?7
             WHERE deployment_id = ?8 AND session_id = ?9 AND resource_version = ?10
                AND principal_id = ?11 AND client_operation_id = ?12
                AND source_sha256 = ?13 AND declared_size = ?14
                AND (oci_upload_id = ?15 OR (oci_upload_id IS NULL AND ?15 IS NULL))",
            vals![
                &record.state,
                record.verified_sha256.as_deref(),
                record.verified_size,
                record.materialization_placement_id,
                record.materialization_binding_id,
                &record.state_json,
                record.resource_version,
                &record.deployment_id,
                &record.session_id,
                expected_version,
                &record.principal_id,
                &record.client_operation_id,
                &record.source_sha256,
                record.declared_size,
                record.oci_upload_id.as_deref()
            ],
        )
        .expecting(1);

        let mut statements = vec![update];
        statements.extend(targets);
        self.backend.checked_batch(&statements).await?;
        Ok(record.clone())
    }

    /// Lists one bounded, cursor-ordered page of reap-eligible non-terminal
    /// `native_direct_uploads` rows after `after_session_id`.
    ///
    /// Terminal rows (`committed`, `aborted`) and unresolved `blocked_unknown`
    /// rows are excluded so background reaping never touches unknown provider
    /// outcomes. Pass `""` for the initial page, then advance using the last
    /// returned record's `session_id`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid page limit (`1..=256`), database
    /// failure, or malformed persisted progress.
    pub async fn list_non_terminal_native_direct_uploads(
        &self,
        after_session_id: &str,
        limit: u32,
    ) -> Result<Vec<NativeDirectUploadRecord>> {
        ensure!(
            (1..=super::MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "Native direct upload page limit must be between 1 and 256"
        );
        self.backend
            .query(
                &format!(
                    "SELECT {COLUMNS} FROM native_direct_uploads \
                     WHERE state NOT IN ('committed', 'aborted', 'blocked_unknown') \
                       AND session_id > ?1 \
                     ORDER BY session_id \
                     LIMIT ?2"
                ),
                &vals![after_session_id, i64::from(limit)],
            )
            .await?
            .iter()
            .map(decode)
            .collect()
    }

    /// Returns the dialect-appropriate SQL expression extracting
    /// `$.original.expires_at` as an integer from `native_direct_uploads.state_json`.
    fn native_direct_upload_expires_at_sql(&self) -> &'static str {
        match self.backend.dialect() {
            crate::dialect::Dialect::Sqlite => {
                "CAST(json_extract(state_json, '$.original.expires_at') AS INTEGER)"
            }
            crate::dialect::Dialect::Postgres => {
                "CASE WHEN jsonb_typeof(state_json::jsonb->'original') = 'object' \
                      AND (state_json::jsonb->'original'->>'expires_at') ~ '^-?[0-9]+$' \
                 THEN (state_json::jsonb->'original'->>'expires_at')::bigint \
                 ELSE NULL END"
            }
            crate::dialect::Dialect::Mysql => {
                "CAST(JSON_UNQUOTE(JSON_EXTRACT(state_json, '$.original.expires_at')) AS SIGNED)"
            }
        }
    }

    /// Lists one bounded, expiry-ordered page of reap-eligible non-terminal
    /// `native_direct_uploads` rows with `expires_at <= pass_horizon` after
    /// `(after_expires_at, after_session_id)`.
    ///
    /// Orders strictly by `(expires_at ASC, session_id ASC)` so long-lived
    /// uploads with earlier primary keys can never starve due expired uploads,
    /// and freezes the candidate set to the current pass's `pass_horizon`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid pass horizon or page limit (`1..=256`),
    /// database failure, or malformed persisted progress.
    pub async fn list_expired_native_direct_uploads(
        &self,
        pass_horizon: i64,
        after_expires_at: i64,
        after_session_id: &str,
        limit: u32,
    ) -> Result<Vec<NativeDirectUploadRecord>> {
        ensure!(
            pass_horizon > 0 && (1..=super::MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "Native direct upload expiry page bounds are invalid"
        );
        let expires_expr = self.native_direct_upload_expires_at_sql();
        self.backend
            .query(
                &format!(
                    "SELECT {COLUMNS} FROM native_direct_uploads \
                     WHERE state NOT IN ('committed', 'aborted', 'blocked_unknown') \
                       AND ({expires_expr}) IS NOT NULL \
                       AND ({expires_expr}) <= ?1 \
                       AND (({expires_expr}) > ?2 OR (({expires_expr}) = ?2 AND session_id > ?3)) \
                     ORDER BY ({expires_expr}) ASC, session_id ASC \
                     LIMIT ?4"
                ),
                &vals![
                    pass_horizon,
                    after_expires_at,
                    after_session_id,
                    i64::from(limit)
                ],
            )
            .await?
            .iter()
            .map(decode)
            .collect()
    }

    /// Lists one bounded, cursor-ordered page of `blocked_unknown`
    /// `native_direct_uploads` rows after `after_session_id` for background
    /// read-back settlement.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid page limit (`1..=256`), database
    /// failure, or malformed persisted progress.
    pub async fn list_blocked_unknown_native_direct_uploads(
        &self,
        after_session_id: &str,
        limit: u32,
    ) -> Result<Vec<NativeDirectUploadRecord>> {
        ensure!(
            (1..=super::MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "Native direct upload blocked_unknown page limit must be between 1 and 256"
        );
        self.backend
            .query(
                &format!(
                    "SELECT {COLUMNS} FROM native_direct_uploads \
                     WHERE state = 'blocked_unknown' \
                       AND session_id > ?1 \
                     ORDER BY session_id ASC \
                     LIMIT ?2"
                ),
                &vals![after_session_id, i64::from(limit)],
            )
            .await?
            .iter()
            .map(decode)
            .collect()
    }

    /// Atomically fences one expired non-terminal `native_direct_uploads` row
    /// into `'aborting'` and increments `resource_version` before any external
    /// provider cleanup hook executes.
    ///
    /// Refuses `blocked_unknown` rows and rows with an active `pending`
    /// provider mutation or latched final-key promotion (`baseline_checked`,
    /// `final_upload`, or `final_object`) so background reaping never wipes an
    /// uncertain fence or aborts mid-copy.
    ///
    /// Returns `Ok(Some(claimed))` with the updated state and incremented
    /// `resource_version` when this call won the CAS fence, or `Ok(None)` if a
    /// concurrent commit, abort, promotion latch, pending mutation, unknown
    /// outcome, or sibling reaper already modified or excluded the row.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs, malformed journal JSON, or an
    /// unrecoverable database failure while the row remains unmodified.
    pub async fn claim_expired_native_direct_upload_for_abort(
        &self,
        record: &NativeDirectUploadRecord,
    ) -> Result<Option<NativeDirectUploadRecord>> {
        self.claim_expired_native_direct_upload_for_abort_inner(record, None)
            .await
    }

    /// Atomically fences one expired non-terminal `native_direct_uploads` row
    /// into `'aborting'`, acquires a durable owner-fenced claim lease
    /// (`reaper_owner`, `reaper_lease_expires_at`), and increments
    /// `resource_version` before external cleanup executes.
    ///
    /// A sibling reaper cannot steal the row while another owner's lease is
    /// active (`reaper_lease_expires_at > now`); once the lease expires, a
    /// healthy reaper can reclaim it.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs, invalid lease owner/duration,
    /// malformed journal JSON, or an unrecoverable database failure.
    pub async fn claim_expired_native_direct_upload_for_abort_leased(
        &self,
        record: &NativeDirectUploadRecord,
        now: i64,
        owner: &str,
        lease_seconds: i64,
    ) -> Result<Option<NativeDirectUploadRecord>> {
        ensure!(
            now > 0 && !owner.is_empty() && owner.len() <= 128 && lease_seconds > 0,
            "Native direct upload reaper lease parameters are invalid"
        );
        let lease_expires_at = now
            .checked_add(lease_seconds)
            .context("Native direct upload reaper lease expiry overflowed")?;
        self.claim_expired_native_direct_upload_for_abort_inner(
            record,
            Some((now, owner, lease_expires_at)),
        )
        .await
    }

    async fn claim_expired_native_direct_upload_for_abort_inner(
        &self,
        record: &NativeDirectUploadRecord,
        lease: Option<(i64, &str, i64)>,
    ) -> Result<Option<NativeDirectUploadRecord>> {
        record.validate()?;
        ensure!(
            !matches!(record.state.as_str(), "committed" | "aborted"),
            "Native direct upload is already terminal"
        );
        if record.state == "blocked_unknown" {
            return Ok(None);
        }
        let next_version = record
            .resource_version
            .checked_add(1)
            .context("Native direct upload revision exhausted")?;

        let mut json: serde_json::Value = serde_json::from_str(&record.state_json)
            .context("Native direct upload progress is malformed")?;
        if native_journal_blocks_reap(&json) {
            return Ok(None);
        }
        if let Some(object) = json.as_object_mut()
            && object.contains_key("state")
        {
            object.insert("state".into(), serde_json::Value::String("aborting".into()));
        }
        let next_state_json = serde_json::to_string(&json)?;
        ensure!(
            next_state_json.len() <= MAX_STATE_BYTES,
            "Native direct upload claimed abort progress exceeds bound"
        );

        let statements = match lease {
            Some((now, owner, lease_expires_at)) => [Statement::new(
                "UPDATE native_direct_uploads
                 SET state = 'aborting',
                     state_json = ?4,
                     resource_version = ?5,
                     reaper_owner = ?7,
                     reaper_lease_expires_at = ?8
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                   AND (reaper_lease_expires_at IS NULL
                        OR reaper_lease_expires_at <= ?6
                        OR reaper_owner = ?7)",
                vals![
                    &record.deployment_id,
                    &record.session_id,
                    record.resource_version,
                    &next_state_json,
                    next_version,
                    now,
                    owner,
                    lease_expires_at
                ],
            )
            .expecting(1)],
            None => [Statement::new(
                "UPDATE native_direct_uploads
                 SET state = 'aborting', state_json = ?4, resource_version = ?5
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                   AND reaper_lease_expires_at IS NULL",
                vals![
                    &record.deployment_id,
                    &record.session_id,
                    record.resource_version,
                    &next_state_json,
                    next_version
                ],
            )
            .expecting(1)],
        };

        match self.backend.checked_batch(&statements).await {
            Ok(()) => {
                let mut claimed = record.clone();
                claimed.state = "aborting".to_owned();
                claimed.state_json = next_state_json;
                claimed.resource_version = next_version;
                Ok(Some(claimed))
            }
            Err(error) => {
                let still_same = match lease {
                    Some((now, owner, _)) => self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM native_direct_uploads
                             WHERE deployment_id = ?1 AND session_id = ?2
                               AND resource_version = ?3
                               AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                               AND (reaper_lease_expires_at IS NULL
                                    OR reaper_lease_expires_at <= ?4
                                    OR reaper_owner = ?5)",
                            &vals![
                                &record.deployment_id,
                                &record.session_id,
                                record.resource_version,
                                now,
                                owner
                            ],
                        )
                        .await?
                        .is_some(),
                    None => self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM native_direct_uploads
                             WHERE deployment_id = ?1 AND session_id = ?2
                               AND resource_version = ?3
                               AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                               AND reaper_lease_expires_at IS NULL",
                            &vals![
                                &record.deployment_id,
                                &record.session_id,
                                record.resource_version
                            ],
                        )
                        .await?
                        .is_some(),
                };
                if still_same {
                    Err(error).context("claiming expired Native direct upload for abort")
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Atomically transitions one expired non-terminal `native_direct_uploads`
    /// row to `aborted` and releases its held cache write ticket or OCI upload
    /// reservation inside one checked batch.
    ///
    /// Refuses `blocked_unknown` rows and rows with an active `pending`
    /// provider mutation or latched final-key promotion so background reaping
    /// never wipes an uncertain fence or aborts mid-copy.
    ///
    /// Returns `Ok(true)` if this call transitioned the upload to `aborted`,
    /// or `Ok(false)` if a concurrent commit, abort, promotion latch, pending
    /// mutation, or `blocked_unknown` transition won the CAS race.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs, malformed journal JSON, or an
    /// unrecoverable database failure when the row remains non-terminal.
    pub async fn reap_expired_native_direct_upload(
        &self,
        record: &NativeDirectUploadRecord,
        cache_ticket_id: Option<&str>,
        now: i64,
    ) -> Result<bool> {
        self.reap_expired_native_direct_upload_leased(record, cache_ticket_id, now, None)
            .await
    }

    /// Atomically transitions one expired non-terminal `native_direct_uploads`
    /// row to `aborted`, enforcing `expected_owner`'s durable lease when
    /// supplied and clearing `reaper_owner` / `reaper_lease_expires_at` upon
    /// terminal settlement.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs, invalid owner, malformed journal
    /// JSON, or an unrecoverable database failure when the row remains
    /// non-terminal and owned by `expected_owner`.
    pub async fn reap_expired_native_direct_upload_leased(
        &self,
        record: &NativeDirectUploadRecord,
        cache_ticket_id: Option<&str>,
        now: i64,
        expected_owner: Option<&str>,
    ) -> Result<bool> {
        record.validate()?;
        ensure!(now > 0, "Native direct upload reap time is invalid");
        if let Some(owner) = expected_owner {
            ensure!(
                !owner.is_empty() && owner.len() <= 128,
                "Native direct upload reaper lease owner is invalid"
            );
        }
        ensure!(
            !matches!(record.state.as_str(), "committed" | "aborted"),
            "Native direct upload is already terminal"
        );
        if record.state == "blocked_unknown" {
            return Ok(false);
        }
        let next_version = record
            .resource_version
            .checked_add(1)
            .context("Native direct upload revision exhausted")?;

        let mut json: serde_json::Value = serde_json::from_str(&record.state_json)
            .context("Native direct upload progress is malformed")?;
        if native_journal_blocks_reap(&json) {
            return Ok(false);
        }
        if let Some(object) = json.as_object_mut()
            && object.contains_key("state")
        {
            object.insert("state".into(), serde_json::Value::String("aborted".into()));
        }
        let next_state_json = serde_json::to_string(&json)?;
        ensure!(
            next_state_json.len() <= MAX_STATE_BYTES,
            "Native direct upload reaped progress exceeds bound"
        );

        let update_stmt = match expected_owner {
            Some(owner) => Statement::new(
                "UPDATE native_direct_uploads
                 SET state = 'aborted',
                     state_json = ?4,
                     resource_version = ?5,
                     reaper_owner = NULL,
                     reaper_lease_expires_at = NULL
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                   AND reaper_owner = ?7
                   AND (reaper_lease_expires_at IS NULL OR reaper_lease_expires_at >= ?6)",
                vals![
                    &record.deployment_id,
                    &record.session_id,
                    record.resource_version,
                    &next_state_json,
                    next_version,
                    now,
                    owner
                ],
            )
            .expecting(1),
            None => Statement::new(
                "UPDATE native_direct_uploads
                 SET state = 'aborted',
                     state_json = ?4,
                     resource_version = ?5,
                     reaper_owner = NULL,
                     reaper_lease_expires_at = NULL
                 WHERE deployment_id = ?1 AND session_id = ?2
                   AND resource_version = ?3
                   AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                   AND (reaper_lease_expires_at IS NULL OR reaper_lease_expires_at <= ?6)",
                vals![
                    &record.deployment_id,
                    &record.session_id,
                    record.resource_version,
                    &next_state_json,
                    next_version,
                    now
                ],
            )
            .expecting(1),
        };
        let mut statements = vec![update_stmt];

        if let Some(ticket_id) = cache_ticket_id
            && let Some(ticket) = self.cache_write_ticket(ticket_id).await?
            && matches!(ticket.state.as_str(), "observing" | "active" | "completing")
        {
            statements.extend(Self::reap_cache_write_ticket_statements(
                ticket_id,
                ticket.resource_version,
                now,
            ));
        }

        if let Some(upload_id) = &record.oci_upload_id {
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

        match self.backend.checked_batch(&statements).await {
            Ok(()) => Ok(true),
            Err(error) => {
                let still_same = match expected_owner {
                    Some(owner) => self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM native_direct_uploads
                             WHERE deployment_id = ?1 AND session_id = ?2
                               AND resource_version = ?3
                               AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                               AND reaper_owner = ?5
                               AND (reaper_lease_expires_at IS NULL OR reaper_lease_expires_at >= ?4)",
                            &vals![
                                &record.deployment_id,
                                &record.session_id,
                                record.resource_version,
                                now,
                                owner
                            ],
                        )
                        .await?
                        .is_some(),
                    None => self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM native_direct_uploads
                             WHERE deployment_id = ?1 AND session_id = ?2
                               AND resource_version = ?3
                               AND state NOT IN ('committed', 'aborted', 'blocked_unknown')
                               AND (reaper_lease_expires_at IS NULL OR reaper_lease_expires_at <= ?4)",
                            &vals![
                                &record.deployment_id,
                                &record.session_id,
                                record.resource_version,
                                now
                            ],
                        )
                        .await?
                        .is_some(),
                };
                if still_same {
                    Err(error).context("reaping expired Native direct upload")
                } else {
                    Ok(false)
                }
            }
        }
    }
}

/// Reports whether a `native_direct_uploads.state_json` document carries an
/// active pending provider mutation or a latched final-key promotion that
/// must never be reaped or wiped by background expiration.
pub fn native_direct_upload_journal_blocks_reap(state_json: &str) -> bool {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(state_json) else {
        return true;
    };
    native_journal_blocks_reap(&json)
}

fn native_journal_blocks_reap(json: &serde_json::Value) -> bool {
    let Some(object) = json.as_object() else {
        return true;
    };
    if object.get("pending").is_some_and(|value| !value.is_null()) {
        return true;
    }
    if matches!(
        object.get("state").and_then(serde_json::Value::as_str),
        Some("blocked_unknown" | "promoting" | "committed" | "aborted")
    ) {
        return true;
    }
    if object
        .get("baseline_checked")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return true;
    }
    if let Some(destinations) = object
        .get("destinations")
        .and_then(serde_json::Value::as_array)
    {
        for destination in destinations {
            if destination
                .get("final_upload")
                .is_some_and(|value| !value.is_null())
                || destination
                    .get("final_object")
                    .is_some_and(|value| !value.is_null())
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests;
