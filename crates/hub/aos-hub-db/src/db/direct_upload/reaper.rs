//! Bounded SQL queries and atomic logical reaping for expired direct uploads.
//!
//! Legacy cache-ticket and OCI-upload expiry sweepers explicitly skip rows
//! owned by non-terminal `direct_upload_sessions`. This module lists overdue
//! direct sessions in cursor-ordered pages and atomically transitions each
//! abandoned session to `aborted` while releasing its held cache write slot,
//! OCI blob claim, and organization quota reservation in one checked batch.

use super::*;

/// Maximum number of expired direct upload sessions returned per reaper page.
pub const MAX_DIRECT_UPLOAD_REAP_PAGE: u32 = 256;

/// Default durable claim lease duration (seconds) held by a reaper worker
/// between claiming a session into `abort_pending` and finalizing `aborted`.
pub const DEFAULT_REAP_LEASE_SECONDS: i64 = 120;

const DEFAULT_REAP_OWNER: &str = "default-reaper";

/// Key prefix in `instance_config` for durable direct-upload staging leak records (`UP-19`).
pub const DIRECT_UPLOAD_STAGING_LEAK_KEY_PREFIX: &str = "direct_upload_staging_leak:";

/// Durable sized record of a direct-upload staging upload or object whose
/// immediate removal was deferred (unqualified wait horizon) or failed (`UP-8` / `UP-19`).
///
/// Persisted in `instance_config` under [`DIRECT_UPLOAD_STAGING_LEAK_KEY_PREFIX`]
/// so staging objects are never silently orphaned across restarts and can only
/// be swept once the owning session is terminal and `safe_sweep_at` has passed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectUploadStagingLeak {
    /// Owning Hub deployment identifier.
    pub deployment_id: String,
    /// Direct upload session identifier.
    pub session_id: String,
    /// Runtime owning the session (`"native"` or `"hybrid"`).
    pub runtime_kind: String,
    /// Storage binding identifier hosting the leaked staging resource.
    pub binding_id: i64,
    /// Surface placement identifier hosting the leaked staging resource.
    pub placement_id: i64,
    /// Staging key or placement-relative path of the leaked upload/object.
    pub staging_path: String,
    /// Optional open multipart upload identifier to abort on sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_upload: Option<String>,
    /// Optional strong ETag of a materialized staging object to delete on sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_etag: Option<String>,
    /// Exact declared byte size of the leaked staging object (`UP-8` / `UP-19`).
    pub leaked_bytes: u64,
    /// Unix timestamp (seconds) when the leak was recorded.
    pub recorded_at: i64,
    /// Earliest Unix timestamp (seconds) when background sweeping may remove it.
    pub safe_sweep_at: i64,
    /// Static reason code explaining why immediate removal did not complete.
    pub reason: String,
    /// Unix timestamp (seconds) when positive provider removal completed, if swept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swept_at: Option<i64>,
}

fn direct_upload_staging_leak_key(
    deployment_id: &str,
    session_id: &str,
    placement_id: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"aos.direct-upload.staging-leak.v1\0");
    hasher.update(deployment_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(session_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(placement_id.to_be_bytes());
    format!(
        "{DIRECT_UPLOAD_STAGING_LEAK_KEY_PREFIX}{}",
        hex::encode(hasher.finalize())
    )
}

/// Summary of one overdue non-terminal `direct_upload_sessions` row eligible
/// for background reaping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredDirectUploadSession {
    /// Owning Hub deployment identifier.
    pub deployment_id: String,
    /// Server-assigned direct upload session identifier.
    pub session_id: String,
    /// Logical fingerprint of the original admission.
    pub logical_fingerprint: String,
    /// Target kind: `cache_object`, `publication_object`, or `oci_blob`.
    pub target_kind: String,
    /// Owning binary cache id, when `target_kind == "cache_object"`.
    pub cache_id: Option<i64>,
    /// Retained cache write ticket id, when `target_kind == "cache_object"`.
    pub cache_ticket_id: Option<String>,
    /// Retained OCI upload session id, when `target_kind == "oci_blob"`.
    pub oci_upload_id: Option<String>,
    /// Current reap-eligible non-terminal SQL state (`admitted`,
    /// `staged_verified`, or `abort_pending`). Sessions in `abort_unknown` or
    /// latched into promotion (`promoting` / retained baselines) are never reaped.
    pub state: String,
    /// Original Unix expiry timestamp of the admission.
    pub expires_at: i64,
    /// Current optimistic-concurrency revision of the session row.
    pub resource_version: i64,
    /// Existing retained abort operation id when an abort intent row already
    /// exists (for example, `abort_pending`).
    pub existing_abort_operation_id: Option<String>,
    /// Durable reaper owner holding an active or expired claim lease, if any.
    pub reaper_owner: Option<String>,
    /// Unix timestamp when `reaper_owner`'s claim lease expires, if any.
    pub reaper_lease_expires_at: Option<i64>,
}

impl Database {
    /// Lists one bounded, cursor-ordered page of expired non-terminal
    /// `direct_upload_sessions` whose `expires_at <= cutoff`, excluding
    /// `abort_unknown` rows and promotion-latched rows with retained baselines.
    ///
    /// Pass `(0, "")` for the initial page, then advance using the last row's
    /// `(expires_at, session_id)`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid cutoff or page limit (`1..=256`),
    /// database failure, or malformed persisted columns.
    pub async fn list_expired_direct_upload_sessions(
        &self,
        cutoff: i64,
        after_expires_at: i64,
        after_session_id: &str,
        limit: u32,
    ) -> Result<Vec<ExpiredDirectUploadSession>> {
        ensure!(
            cutoff > 0 && (1..=MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "direct upload reaper page bounds are invalid"
        );
        // Frozen sessions (`direct_upload_completion_intents` present) receive
        // the bounded settlement grace window past `expires_at` before reaping,
        // unless they are already in `abort_pending`.
        let settlement_cutoff = cutoff.saturating_sub(DIRECT_UPLOAD_SETTLEMENT_GRACE_SECS_I64);
        let rows = self
            .backend
            .query(
                "SELECT s.deployment_id, s.session_id, s.logical_fingerprint, s.target_kind,
                        s.cache_id, s.cache_ticket_id, s.oci_upload_id, s.state,
                        s.expires_at, s.resource_version, abort.operation_id,
                        s.reaper_owner, s.reaper_lease_expires_at
                 FROM direct_upload_sessions s
                 LEFT JOIN direct_upload_abort_intents abort
                   ON abort.deployment_id = s.deployment_id
                  AND abort.session_id = s.session_id
                 WHERE s.state IN ('admitted', 'staged_verified', 'abort_pending')
                   AND s.promotion_state <> 'promoting'
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_baselines b
                     WHERE b.deployment_id = s.deployment_id
                       AND b.session_id = s.session_id
                   )
                   AND (
                     s.expires_at <= ?5
                     OR (
                       s.expires_at <= ?1
                       AND (
                         s.state = 'abort_pending'
                         OR NOT EXISTS (
                           SELECT 1 FROM direct_upload_completion_intents ci
                           WHERE ci.deployment_id = s.deployment_id
                             AND ci.session_id = s.session_id
                         )
                       )
                     )
                   )
                   AND (s.expires_at > ?2 OR (s.expires_at = ?2 AND s.session_id > ?3))
                 ORDER BY s.expires_at, s.session_id
                 LIMIT ?4",
                &vals![
                    cutoff,
                    after_expires_at,
                    after_session_id,
                    i64::from(limit),
                    settlement_cutoff
                ],
            )
            .await?;

        rows.iter()
            .map(|row| {
                Ok(ExpiredDirectUploadSession {
                    deployment_id: row.get(0)?,
                    session_id: row.get(1)?,
                    logical_fingerprint: row.get(2)?,
                    target_kind: row.get(3)?,
                    cache_id: row.get(4)?,
                    cache_ticket_id: row.get(5)?,
                    oci_upload_id: row.get(6)?,
                    state: row.get(7)?,
                    expires_at: row.get(8)?,
                    resource_version: row.get(9)?,
                    existing_abort_operation_id: row.get(10)?,
                    reaper_owner: row.get(11)?,
                    reaper_lease_expires_at: row.get(12)?,
                })
            })
            .collect()
    }

    /// Lists one bounded, cursor-ordered page of `abort_unknown`
    /// `direct_upload_sessions` eligible for evidence-driven settlement.
    ///
    /// Pass `""` for the initial page, then advance using the last returned
    /// row's `session_id`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid page limit (`1..=256`), database
    /// failure, or malformed persisted columns.
    pub async fn list_abort_unknown_direct_upload_sessions(
        &self,
        after_session_id: &str,
        limit: u32,
    ) -> Result<Vec<ExpiredDirectUploadSession>> {
        ensure!(
            (1..=MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "direct upload abort_unknown settlement page limit is invalid"
        );
        let rows = self
            .backend
            .query(
                "SELECT s.deployment_id, s.session_id, s.logical_fingerprint, s.target_kind,
                        s.cache_id, s.cache_ticket_id, s.oci_upload_id, s.state,
                        s.expires_at, s.resource_version, abort.operation_id,
                        s.reaper_owner, s.reaper_lease_expires_at
                 FROM direct_upload_sessions s
                 LEFT JOIN direct_upload_abort_intents abort
                   ON abort.deployment_id = s.deployment_id
                  AND abort.session_id = s.session_id
                 WHERE s.state = 'abort_unknown'
                   AND s.promotion_state <> 'promoting'
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_baselines b
                     WHERE b.deployment_id = s.deployment_id
                       AND b.session_id = s.session_id
                   )
                   AND s.session_id > ?1
                 ORDER BY s.session_id ASC
                 LIMIT ?2",
                &vals![after_session_id, i64::from(limit)],
            )
            .await?;

        rows.iter()
            .map(|row| {
                Ok(ExpiredDirectUploadSession {
                    deployment_id: row.get(0)?,
                    session_id: row.get(1)?,
                    logical_fingerprint: row.get(2)?,
                    target_kind: row.get(3)?,
                    cache_id: row.get(4)?,
                    cache_ticket_id: row.get(5)?,
                    oci_upload_id: row.get(6)?,
                    state: row.get(7)?,
                    expires_at: row.get(8)?,
                    resource_version: row.get(9)?,
                    existing_abort_operation_id: row.get(10)?,
                    reaper_owner: row.get(11)?,
                    reaper_lease_expires_at: row.get(12)?,
                })
            })
            .collect()
    }

    /// Atomically fences one expired non-terminal `direct_upload_sessions` row
    /// into `abort_pending` and advances `resource_version` before any external
    /// provider cleanup hook executes.
    ///
    /// Refuses rows in `abort_unknown` (unresolved outcomes require explicit
    /// settlement) and rows latched into promotion (`direct_upload_baselines`
    /// present). Once this claim commits, no concurrent commit can succeed
    /// against the session. If a subsequent provider cleanup hook fails, the
    /// row remains `abort_pending` and retryable on later sweeps.
    ///
    /// Returns `Ok(Some(claimed))` with the updated state and incremented
    /// `resource_version` when this call won the CAS fence, or `Ok(None)` if a
    /// concurrent commit, abort, promotion latch, unknown outcome, or sibling
    /// reaper already modified or excluded the row.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or an unrecoverable database
    /// failure while the row remains overdue and eligible.
    pub async fn claim_expired_direct_upload_session_for_abort(
        &self,
        candidate: &ExpiredDirectUploadSession,
        cutoff: i64,
        now: i64,
    ) -> Result<Option<ExpiredDirectUploadSession>> {
        self.claim_expired_direct_upload_session_for_abort_leased(
            candidate,
            cutoff,
            now,
            DEFAULT_REAP_OWNER,
            DEFAULT_REAP_LEASE_SECONDS,
        )
        .await
    }

    /// Atomically fences one expired non-terminal `direct_upload_sessions` row
    /// into `abort_pending`, acquires a durable owner-fenced reaper claim lease
    /// (`reaper_owner`, `reaper_lease_expires_at`), and advances
    /// `resource_version` before any external provider cleanup hook executes.
    ///
    /// A sibling reaper cannot steal the row while another owner's lease is
    /// unexpired (`reaper_lease_expires_at > now`); once the lease expires, a
    /// healthy reaper can reclaim it. Refuses `abort_unknown` and `promoting`
    /// (baseline-latched) rows.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds, invalid owner/lease parameters, or
    /// an unrecoverable database failure while the row remains overdue and
    /// claimable by `owner`.
    pub async fn claim_expired_direct_upload_session_for_abort_leased(
        &self,
        candidate: &ExpiredDirectUploadSession,
        cutoff: i64,
        now: i64,
        owner: &str,
        lease_seconds: i64,
    ) -> Result<Option<ExpiredDirectUploadSession>> {
        ensure!(
            cutoff > 0 && now > 0 && now >= cutoff && candidate.expires_at <= cutoff,
            "direct upload reap timestamp or cutoff is invalid"
        );
        ensure!(
            !owner.is_empty() && owner.len() <= 128 && lease_seconds > 0,
            "direct upload reaper lease owner or duration is invalid"
        );
        let lease_expires_at = now
            .checked_add(lease_seconds)
            .context("direct upload reaper lease expiry overflowed")?;
        if candidate.state == "abort_unknown" {
            return Ok(None);
        }
        let next_version = candidate
            .resource_version
            .checked_add(1)
            .filter(|_| candidate.resource_version > 0)
            .context("direct upload reap resource version is invalid")?;
        let settlement_cutoff = cutoff.saturating_sub(DIRECT_UPLOAD_SETTLEMENT_GRACE_SECS_I64);

        let mut statements = Vec::new();
        let (next_state, abort_operation_id) = match &candidate.existing_abort_operation_id {
            Some(existing_op_id) => {
                // Already in `abort_pending` (e.g., retry after an earlier hook
                // failure or expired lease). Enforce owner/expiry lease fence
                // and bump `resource_version`; never claim `abort_unknown` or
                // `promoting` sessions.
                statements.push(
                    Statement::new(
                        "UPDATE direct_upload_sessions
                         SET updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                             resource_version = resource_version + 1,
                             reaper_owner = ?6,
                             reaper_lease_expires_at = ?7
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state = 'abort_pending'
                           AND promotion_state <> 'promoting'
                           AND NOT EXISTS (
                             SELECT 1 FROM direct_upload_baselines b
                             WHERE b.deployment_id = direct_upload_sessions.deployment_id
                               AND b.session_id = direct_upload_sessions.session_id
                           )
                           AND (reaper_lease_expires_at IS NULL
                                OR reaper_lease_expires_at <= ?4
                                OR reaper_owner = ?6)
                           AND expires_at <= ?5",
                        vals![
                            &candidate.deployment_id,
                            &candidate.session_id,
                            candidate.resource_version,
                            now,
                            cutoff,
                            owner,
                            lease_expires_at
                        ],
                    )
                    .expecting(1),
                );
                (candidate.state.clone(), existing_op_id.clone())
            }
            None => {
                let operation_id = digest(&(
                    "aos-direct-upload-reaper-abort-v1",
                    &candidate.deployment_id,
                    &candidate.session_id,
                    candidate.resource_version,
                ))?;
                let intent = DirectAbortRequest {
                    session: DirectSessionRef {
                        session_id: candidate.session_id.clone(),
                        logical_fingerprint: candidate.logical_fingerprint.clone(),
                    },
                    operation_id: operation_id.clone(),
                    expected_resource_version: WireInteger::new(u64::try_from(
                        candidate.resource_version,
                    )?),
                };
                statements.push(
                    Statement::new(
                        "INSERT INTO direct_upload_abort_intents
                         (deployment_id, session_id, operation_id, expected_resource_version,
                          intent_digest, intent_json, admitted_at, terminal_receipt_digest,
                          settled_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL)",
                        vals![
                            &candidate.deployment_id,
                            &candidate.session_id,
                            &operation_id,
                            candidate.resource_version,
                            digest(&intent)?,
                            canonical(&intent)?,
                            now
                        ],
                    )
                    .expecting(1),
                );
                statements.push(
                    Statement::new(
                        "UPDATE direct_upload_sessions
                         SET state = 'abort_pending',
                             updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                             resource_version = resource_version + 1,
                             reaper_owner = ?6,
                             reaper_lease_expires_at = ?7
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state IN ('admitted', 'staged_verified')
                           AND promotion_state <> 'promoting'
                           AND NOT EXISTS (
                             SELECT 1 FROM direct_upload_baselines b
                             WHERE b.deployment_id = direct_upload_sessions.deployment_id
                               AND b.session_id = direct_upload_sessions.session_id
                           )
                           AND (reaper_lease_expires_at IS NULL
                                OR reaper_lease_expires_at <= ?4
                                OR reaper_owner = ?6)
                           AND (
                             expires_at <= ?8
                             OR (
                               expires_at <= ?5
                               AND NOT EXISTS (
                                 SELECT 1 FROM direct_upload_completion_intents ci
                                 WHERE ci.deployment_id = direct_upload_sessions.deployment_id
                                   AND ci.session_id = direct_upload_sessions.session_id
                               )
                             )
                           )",
                        vals![
                            &candidate.deployment_id,
                            &candidate.session_id,
                            candidate.resource_version,
                            now,
                            cutoff,
                            owner,
                            lease_expires_at,
                            settlement_cutoff
                        ],
                    )
                    .expecting(1),
                );
                ("abort_pending".to_owned(), operation_id)
            }
        };

        match self.backend.checked_batch(&statements).await {
            Ok(()) => {
                let mut claimed = candidate.clone();
                claimed.state = next_state;
                claimed.resource_version = next_version;
                claimed.existing_abort_operation_id = Some(abort_operation_id);
                claimed.reaper_owner = Some(owner.to_owned());
                claimed.reaper_lease_expires_at = Some(lease_expires_at);
                Ok(Some(claimed))
            }
            Err(error) => {
                let still_same_due = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM direct_upload_sessions
                         WHERE deployment_id = ?1 AND session_id = ?2
                           AND resource_version = ?3
                           AND state IN ('admitted', 'staged_verified', 'abort_pending')
                           AND promotion_state <> 'promoting'
                           AND NOT EXISTS (
                             SELECT 1 FROM direct_upload_baselines b
                             WHERE b.deployment_id = direct_upload_sessions.deployment_id
                               AND b.session_id = direct_upload_sessions.session_id
                           )
                           AND (reaper_lease_expires_at IS NULL
                                OR reaper_lease_expires_at <= ?5
                                OR reaper_owner = ?6)
                           AND (
                             expires_at <= ?7
                             OR (
                               expires_at <= ?4
                               AND (
                                 state = 'abort_pending'
                                 OR NOT EXISTS (
                                   SELECT 1 FROM direct_upload_completion_intents ci
                                   WHERE ci.deployment_id = direct_upload_sessions.deployment_id
                                     AND ci.session_id = direct_upload_sessions.session_id
                                 )
                               )
                             )
                           )",
                        &vals![
                            &candidate.deployment_id,
                            &candidate.session_id,
                            candidate.resource_version,
                            cutoff,
                            now,
                            owner,
                            settlement_cutoff
                        ],
                    )
                    .await?
                    .is_some();
                if still_same_due {
                    Err(error).context("claiming expired direct upload session for abort")
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Atomically transitions one expired non-terminal `direct_upload_sessions`
    /// row to `aborted` and releases its held cache write slot, OCI upload
    /// claims, and reserved organization quota inside one checked batch.
    ///
    /// Refuses `abort_unknown` rows (which require explicit settlement) and
    /// promotion-latched rows (`promoting` / `direct_upload_baselines` present).
    ///
    /// Returns `Ok(true)` if this call transitioned the session to `aborted`,
    /// or `Ok(false)` if a concurrent commit, abort, promotion latch, or
    /// `abort_unknown` transition won the CAS race.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds, inconsistent target state, or an
    /// unrecoverable database failure when the session remains overdue and
    /// reap-eligible.
    pub async fn reap_expired_direct_upload_session(
        &self,
        candidate: &ExpiredDirectUploadSession,
        cutoff: i64,
        now: i64,
    ) -> Result<bool> {
        self.reap_expired_direct_upload_session_with_evidence(candidate, cutoff, now, None, None)
            .await
    }

    /// Atomically transitions one expired non-terminal `direct_upload_sessions`
    /// row to `aborted`, enforcing the caller's durable reaper lease when
    /// `expected_owner` is supplied and recording a verified settlement receipt
    /// digest when `receipt_digest` is supplied.
    ///
    /// Clears `reaper_owner` and `reaper_lease_expires_at` upon terminal
    /// transition. Returns `Ok(false)` if another reaper took over an expired
    /// lease or a concurrent commit/abort/promotion race modified the row.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds, invalid owner or receipt digest,
    /// inconsistent target state, or an unrecoverable database failure while
    /// the session remains overdue and owned by `expected_owner`.
    pub async fn reap_expired_direct_upload_session_with_evidence(
        &self,
        candidate: &ExpiredDirectUploadSession,
        cutoff: i64,
        now: i64,
        expected_owner: Option<&str>,
        receipt_digest: Option<&str>,
    ) -> Result<bool> {
        ensure!(
            cutoff > 0 && now > 0 && now >= cutoff && candidate.expires_at <= cutoff,
            "direct upload reap timestamp or cutoff is invalid"
        );
        ensure!(
            candidate.resource_version > 0 && candidate.resource_version.checked_add(1).is_some(),
            "direct upload reap resource version is invalid"
        );
        if let Some(owner) = expected_owner {
            ensure!(
                !owner.is_empty() && owner.len() <= 128,
                "direct upload reaper lease owner is invalid"
            );
        }
        if let Some(digest) = receipt_digest {
            ensure!(
                valid_direct_digest(digest),
                "direct upload reaper settlement receipt digest is invalid"
            );
        }
        if candidate.state == "abort_unknown" {
            return Ok(false);
        }

        let (owner_fence_sql, fence_owner) = match expected_owner {
            Some(owner) => (
                "AND reaper_owner = ?6 AND (reaper_lease_expires_at IS NULL OR reaper_lease_expires_at >= ?5)",
                owner,
            ),
            None => (
                "AND (reaper_lease_expires_at IS NULL OR reaper_lease_expires_at <= ?5 OR reaper_owner = ?6)",
                DEFAULT_REAP_OWNER,
            ),
        };
        let settlement_cutoff = cutoff.saturating_sub(DIRECT_UPLOAD_SETTLEMENT_GRACE_SECS_I64);
        let due_predicate_sql = "AND (
            expires_at <= ?7
            OR (
              expires_at <= ?4
              AND (
                state = 'abort_pending'
                OR NOT EXISTS (
                  SELECT 1 FROM direct_upload_completion_intents ci
                  WHERE ci.deployment_id = direct_upload_sessions.deployment_id
                    AND ci.session_id = direct_upload_sessions.session_id
                )
              )
            )
          )";

        let mut statements = Vec::new();
        // Lock and fence the exact session revision and lease owner before
        // touching target accounting rows so a concurrent commit, promotion
        // latch, explicit abort, lease takeover, or unknown-outcome transition
        // wins cleanly.
        statements.push(
            Statement::new(
                format!(
                    "UPDATE direct_upload_sessions SET updated_at = updated_at
                     WHERE deployment_id = ?1 AND session_id = ?2
                       AND resource_version = ?3
                       AND state IN ('admitted', 'staged_verified', 'abort_pending')
                       AND promotion_state <> 'promoting'
                       AND NOT EXISTS (
                         SELECT 1 FROM direct_upload_baselines b
                         WHERE b.deployment_id = direct_upload_sessions.deployment_id
                           AND b.session_id = direct_upload_sessions.session_id
                       )
                       {due_predicate_sql}
                       {owner_fence_sql}"
                ),
                vals![
                    &candidate.deployment_id,
                    &candidate.session_id,
                    candidate.resource_version,
                    cutoff,
                    now,
                    fence_owner,
                    settlement_cutoff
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

        // Persist the caller-supplied provider/guard settlement receipt digest
        // when verified by a cleanup hook, falling back to a canonical SQL-only
        // settlement digest only when no provider hook is attached.
        let receipt_digest = match receipt_digest {
            Some(verified) => verified.to_owned(),
            None => digest(&(
                "aos-direct-upload-reaper-settled-v1",
                &candidate.deployment_id,
                &candidate.session_id,
                candidate.expires_at,
            ))?,
        };

        if let Some(existing_op_id) = &candidate.existing_abort_operation_id {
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
                        &receipt_digest,
                        now
                    ],
                )
                .expecting(1),
            );
        } else {
            let operation_id = digest(&(
                "aos-direct-upload-reaper-abort-v1",
                &candidate.deployment_id,
                &candidate.session_id,
                candidate.resource_version,
            ))?;
            let intent = DirectAbortRequest {
                session: DirectSessionRef {
                    session_id: candidate.session_id.clone(),
                    logical_fingerprint: candidate.logical_fingerprint.clone(),
                },
                operation_id: operation_id.clone(),
                expected_resource_version: WireInteger::new(u64::try_from(
                    candidate.resource_version,
                )?),
            };
            statements.push(
                Statement::new(
                    "INSERT INTO direct_upload_abort_intents
                     (deployment_id, session_id, operation_id, expected_resource_version,
                      intent_digest, intent_json, admitted_at, terminal_receipt_digest,
                      settled_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)",
                    vals![
                        &candidate.deployment_id,
                        &candidate.session_id,
                        &operation_id,
                        candidate.resource_version,
                        digest(&intent)?,
                        canonical(&intent)?,
                        now,
                        &receipt_digest
                    ],
                )
                .expecting(1),
            );
        }

        statements.push(
            Statement::new(
                format!(
                    "UPDATE direct_upload_sessions
                     SET state = 'aborted',
                         reaper_owner = NULL,
                         reaper_lease_expires_at = NULL,
                         updated_at = CASE WHEN ?5 >= created_at THEN ?5 ELSE created_at END,
                         resource_version = resource_version + 1
                     WHERE deployment_id = ?1 AND session_id = ?2
                       AND resource_version = ?3
                       AND state IN ('admitted', 'staged_verified', 'abort_pending')
                       AND promotion_state <> 'promoting'
                       AND NOT EXISTS (
                         SELECT 1 FROM direct_upload_baselines b
                         WHERE b.deployment_id = direct_upload_sessions.deployment_id
                           AND b.session_id = direct_upload_sessions.session_id
                       )
                       {due_predicate_sql}
                       {owner_fence_sql}"
                ),
                vals![
                    &candidate.deployment_id,
                    &candidate.session_id,
                    candidate.resource_version,
                    cutoff,
                    now,
                    fence_owner,
                    settlement_cutoff
                ],
            )
            .expecting(1),
        );

        match self.backend.checked_batch(&statements).await {
            Ok(()) => Ok(true),
            Err(error) => {
                let still_same_due = self
                    .backend
                    .query_opt(
                        &format!(
                            "SELECT 1 FROM direct_upload_sessions
                             WHERE deployment_id = ?1 AND session_id = ?2
                               AND resource_version = ?3
                               AND state IN ('admitted', 'staged_verified', 'abort_pending')
                               AND promotion_state <> 'promoting'
                               AND NOT EXISTS (
                                 SELECT 1 FROM direct_upload_baselines b
                                 WHERE b.deployment_id = direct_upload_sessions.deployment_id
                                   AND b.session_id = direct_upload_sessions.session_id
                               )
                               {due_predicate_sql}
                               {owner_fence_sql}"
                        ),
                        &vals![
                            &candidate.deployment_id,
                            &candidate.session_id,
                            candidate.resource_version,
                            cutoff,
                            now,
                            fence_owner,
                            settlement_cutoff
                        ],
                    )
                    .await?
                    .is_some();
                if still_same_due {
                    Err(error).context("reaping expired direct upload session")
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Persists a durable sized direct-upload staging leak record in
    /// `instance_config` so unremovable or wait-deferred staging uploads are
    /// tracked for background sweeping (`UP-8` / `UP-19`).
    ///
    /// # Errors
    ///
    /// Returns an error if leak metadata is invalid or persistence fails.
    pub async fn record_direct_upload_staging_leak(
        &self,
        leak: &DirectUploadStagingLeak,
    ) -> Result<()> {
        ensure!(
            !leak.deployment_id.is_empty()
                && !leak.session_id.is_empty()
                && matches!(leak.runtime_kind.as_str(), "native" | "hybrid")
                && leak.binding_id > 0
                && leak.placement_id > 0
                && !leak.staging_path.is_empty()
                && !leak.reason.is_empty()
                && leak.recorded_at > 0
                && leak.safe_sweep_at >= 0,
            "direct upload staging leak record is invalid"
        );
        let key = direct_upload_staging_leak_key(
            &leak.deployment_id,
            &leak.session_id,
            leak.placement_id,
        );
        let encoded = serde_json::to_string(leak)?;
        self.instance_config_set(&key, &encoded).await
    }

    /// Lists up to `limit` unswept [`DirectUploadStagingLeak`] records whose
    /// `safe_sweep_at <= now` AND whose owning upload session is terminal
    /// (`committed`, `aborted`, or absent), sparing all live sessions (`UP-19`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or database failure.
    pub async fn list_due_direct_upload_staging_leaks(
        &self,
        now: i64,
        limit: u32,
    ) -> Result<Vec<DirectUploadStagingLeak>> {
        ensure!(
            now > 0 && (1..=MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&limit),
            "direct upload staging leak sweep bounds are invalid"
        );
        let rows = self
            .backend
            .query(
                "SELECT value FROM instance_config
                  WHERE config_key LIKE 'direct_upload_staging_leak:%'
                  ORDER BY config_key ASC",
                &[],
            )
            .await?;
        let mut due = Vec::new();
        for row in rows {
            if due.len() >= limit as usize {
                break;
            }
            let raw: String = row.get(0)?;
            let Ok(leak) = serde_json::from_str::<DirectUploadStagingLeak>(&raw) else {
                continue;
            };
            if leak.swept_at.is_some() || leak.safe_sweep_at > now {
                continue;
            }
            if !self
                .is_direct_upload_session_terminal(
                    &leak.runtime_kind,
                    &leak.deployment_id,
                    &leak.session_id,
                )
                .await?
            {
                continue;
            }
            due.push(leak);
        }
        Ok(due)
    }

    /// Marks a recorded [`DirectUploadStagingLeak`] as positively swept at
    /// `swept_at` after verifying its owning session is terminal and
    /// `swept_at >= leak.safe_sweep_at` (`UP-19`).
    ///
    /// Returns `Ok(true)` if the record transitioned from unswept to swept, or
    /// `Ok(false)` if it was already swept or absent.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is still live, `swept_at` precedes
    /// `safe_sweep_at`, or persistence fails.
    pub async fn mark_direct_upload_staging_leak_swept(
        &self,
        deployment_id: &str,
        session_id: &str,
        placement_id: i64,
        swept_at: i64,
    ) -> Result<bool> {
        ensure!(
            swept_at > 0,
            "direct upload staging leak sweep timestamp must be positive"
        );
        let key = direct_upload_staging_leak_key(deployment_id, session_id, placement_id);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(false);
        };
        let mut leak: DirectUploadStagingLeak = serde_json::from_str(&raw)?;
        if leak.swept_at.is_some() {
            return Ok(false);
        }
        ensure!(
            swept_at >= leak.safe_sweep_at,
            "direct upload staging leak sweep window has not elapsed"
        );
        ensure!(
            self.is_direct_upload_session_terminal(
                &leak.runtime_kind,
                &leak.deployment_id,
                &leak.session_id,
            )
            .await?,
            "direct upload staging leak sweep refuses live session"
        );
        leak.swept_at = Some(swept_at);
        let encoded = serde_json::to_string(&leak)?;
        self.instance_config_set(&key, &encoded).await?;
        Ok(true)
    }

    async fn is_direct_upload_session_terminal(
        &self,
        runtime_kind: &str,
        deployment_id: &str,
        session_id: &str,
    ) -> Result<bool> {
        let state: Option<String> = match runtime_kind {
            "native" => self
                .backend
                .query_opt(
                    "SELECT state FROM native_direct_uploads
                      WHERE deployment_id = ?1 AND session_id = ?2",
                    &vals![deployment_id, session_id],
                )
                .await?
                .map(|row| row.get(0))
                .transpose()?,
            "hybrid" => self
                .backend
                .query_opt(
                    "SELECT state FROM direct_upload_sessions
                      WHERE deployment_id = ?1 AND session_id = ?2",
                    &vals![deployment_id, session_id],
                )
                .await?
                .map(|row| row.get(0))
                .transpose()?,
            other => anyhow::bail!("unknown direct upload leak runtime kind '{other}'"),
        };
        Ok(matches!(
            state.as_deref(),
            None | Some("committed" | "aborted")
        ))
    }
}
