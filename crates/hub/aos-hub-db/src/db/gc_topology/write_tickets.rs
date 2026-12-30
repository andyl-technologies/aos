//! Cache write-ticket admission, multipart part tracking, recovery, and completion.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};

use crate::backend::{CheckedStatement, Statement};
use crate::db::{Database, validate_key_bytes};

use super::deletion_jobs::CACHE_GC_CLOCK_SKEW_SECS;
use super::types::{
    CacheMultipartUploadRecord, CacheReplicationCopyContext, CacheReplicationCopyRecord,
    CacheWriteTicketRecord, WriteObjectIdentity, WriteTicketPartRecord,
    cache_replication_copy_config_key, cache_ticket_completed_attempt_config_key,
    quota_reservation_statements, validate_stable_key,
};

/// `instance_config` key holding the monotone 20-digit zero-padded cache
/// inventory attempt counter (`CACHE-3`).
pub(super) const CACHE_INVENTORY_ATTEMPT_COUNTER_KEY: &str = "cache_inventory_attempt_counter";

/// Initial zero value for the 20-digit zero-padded inventory attempt counter.
pub(super) const CACHE_INVENTORY_ATTEMPT_ZERO: &str = "00000000000000000000";

/// Returns a statement recording the active inventory attempt counter at the
/// moment `ticket_id` transitioned to `completed` (`CACHE-3`).
pub(super) fn record_ticket_completed_attempt_statement(ticket_id: &str) -> CheckedStatement {
    Statement::new(
        "INSERT INTO instance_config (config_key, value)
         VALUES (
           ?1,
           COALESCE(
             (SELECT value FROM instance_config WHERE config_key = ?2),
             ?3
           )
         )
         ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
        vals![
            cache_ticket_completed_attempt_config_key(ticket_id),
            CACHE_INVENTORY_ATTEMPT_COUNTER_KEY,
            CACHE_INVENTORY_ATTEMPT_ZERO
        ],
    )
    .unchecked()
}

/// Returns a statement deleting any coupled replication copy record when a
/// ticket leaves the `active` state (`CACHE-31`, `CACHE-36`).
pub(super) fn delete_replication_copy_record_statement(ticket_id: &str) -> CheckedStatement {
    Statement::new(
        "DELETE FROM instance_config WHERE config_key = ?1",
        vals![cache_replication_copy_config_key(ticket_id)],
    )
    .unchecked()
}

/// Signed provider request lifetime for cache multipart create/complete calls
/// (1 hour, matching `Hub.Cache.Multipart.Timing.standard.requestLifetime`).
pub const CACHE_MULTIPART_REQUEST_TTL_SECS: i64 = 3_600;

/// Reserved ticket-ID prefix identifying internal placement-replication writes.
///
/// Client upload endpoints must reject tickets carrying this prefix so no
/// client capability can write arbitrary bytes under a replication copy fence.
pub const CACHE_REPLICATION_WRITE_TICKET_PREFIX: &str = "repl:";

/// Returns whether `ticket_id` belongs to an internal placement-replication
/// write ticket rather than a client upload ticket.
#[must_use]
pub fn is_replication_cache_write_ticket_id(ticket_id: &str) -> bool {
    ticket_id.starts_with(CACHE_REPLICATION_WRITE_TICKET_PREFIX)
}

impl Database {
    /// Creates one durable cache-write fence pinned to reconciled physical identity.
    ///
    /// An in-progress inventory does not block admission. Admitting a ticket
    /// advances `cache_gc_state.epoch` atomically so any GC plan captured
    /// before this writer began is invalidated. When `nar_object_key` or
    /// `referenced_narinfo_keys` are supplied for a `.narinfo` upload, each
    /// required dependency key (excluding self-references) must already be
    /// stored on the target placement and must not have an active deletion job
    /// or in-flight deletion attempt.
    ///
    /// # Errors
    ///
    /// Returns an error for stale authority, invalid identity, a reserved
    /// replication ticket ID, missing or deleting `.narinfo` dependencies,
    /// another active cache write, an unvalidated credential, or database
    /// failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_cache_write_ticket(
        &self,
        ticket_id: &str,
        cache_id: i64,
        placement_id: i64,
        expected_placement_resource_version: i64,
        expected_binding_write_revision: i64,
        expected_write_credential_generation: i64,
        object_key: &str,
        declared_size: i64,
        upload_kind: &str,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        expires_at: i64,
        now: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
        nar_object_key: Option<&str>,
        referenced_narinfo_keys: &[String],
    ) -> Result<CacheWriteTicketRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        if is_replication_cache_write_ticket_id(ticket_id) {
            bail!("client cache write ticket cannot use the reserved replication prefix");
        }
        if prior_object.is_some() || intended_object_hash.is_some() {
            bail!("observing cache ticket cannot carry baseline identity");
        }
        if cache_id <= 0
            || placement_id <= 0
            || expected_placement_resource_version <= 0
            || expected_binding_write_revision <= 0
            || expected_write_credential_generation <= 0
            || object_key.is_empty()
            || declared_size < 0
            || !matches!(upload_kind, "single" | "multipart")
            || quota_delta_bytes != 0
            || quota_delta_objects != 0
            || (quota_org_id.is_none() && (quota_delta_bytes != 0 || quota_delta_objects != 0))
            || expires_at <= now
        {
            bail!("cache write ticket input is invalid");
        }

        let mut required_keys = BTreeSet::<&str>::new();
        if let Some(nar_key) = nar_object_key {
            if nar_key.is_empty() {
                bail!("cache write ticket NAR dependency key is empty");
            }
            required_keys.insert(nar_key);
        }
        for ref_key in referenced_narinfo_keys {
            if ref_key.is_empty() {
                bail!("cache write ticket referenced narinfo key is empty");
            }
            if ref_key.as_str() != object_key {
                required_keys.insert(ref_key.as_str());
            }
        }

        let mut insert_sql = String::from(
            "INSERT INTO cache_write_tickets
                 (ticket_id, cache_id, object_key, declared_size, upload_kind, placement_id,
                  prior_object_size, prior_object_hash, prior_object_etag, intended_object_hash,
                  placement_resource_version, placement_write_spec_version,
                  binding_id, binding_resource_version,
                  binding_write_revision, write_credential_purpose,
                  write_credential_generation, starting_inventory_generation,
                  quota_org_id, quota_delta_bytes, quota_delta_objects, quota_state,
                  state, active_cache_slot, expires_at, created_at)
                 SELECT ?1, ?2, ?4, ?11, ?5, placement.id, ?12, ?13, ?14, ?15,
                        placement.resource_version, placement.write_spec_version,
                        binding.id, binding.resource_version, revision.revision,
                        revision.write_credential_purpose,
                        revision.write_credential_generation,
                        state.inventory_generation, ?6, ?7, ?8,
                        CASE WHEN CAST(?6 AS BIGINT) IS NULL THEN 'none' ELSE 'pending' END,
                        'observing', 1, ?9, ?10
                 FROM surface_placement_effective placement
                 JOIN bindings binding
                   ON binding.id = placement.binding_id
                 JOIN binding_write_revisions revision
                   ON revision.binding_id = binding.id
                  AND revision.revision = placement.authority_observed_binding_write_revision
                 JOIN binding_credential_revisions credential
                   ON credential.binding_id = revision.binding_id
                  AND credential.purpose = revision.write_credential_purpose
                  AND credential.generation = revision.write_credential_generation
                 JOIN cache_gc_state state ON state.cache_id = placement.cache_id
                 WHERE placement.id = ?3 AND placement.cache_id = ?2
                   AND placement.resource_version = ?16
                   AND revision.revision = ?17
                   AND revision.write_credential_generation = ?18
                   AND placement.effective_write_enabled = 1
                   AND credential.validation_state = 'valid'
                   AND EXISTS (SELECT 1 FROM binary_caches owner
                     LEFT JOIN orgs org ON org.id = owner.org_id
                     WHERE owner.id = ?2
                       AND (owner.org_id IS NULL OR org.deleted_at IS NULL)
                       AND (owner.org_id = ?6
                         OR (owner.org_id IS NULL AND CAST(?6 AS BIGINT) IS NULL)))
                   AND NOT EXISTS (SELECT 1 FROM surface_write_authorities auth
                     WHERE auth.cache_id = ?2
                       AND auth.reconciliation_state <> 'ready')
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                     JOIN surface_objects object
                       ON object.id = job.surface_object_id
                      AND object.cache_id = job.cache_id
                     WHERE job.cache_id = ?2 AND job.active_slot = 1
                       AND object.object_key = ?4)
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.cache_id = ?2
                       AND receipt.object_key = ?4
                       AND (receipt.state IN ('requested', 'responded')
                         OR (receipt.settled_at IS NULL
                           AND receipt.settlement_expires_at IS NOT NULL
                           AND receipt.settlement_expires_at > ?10)))",
        );
        let mut insert_values = vals![
            ticket_id,
            cache_id,
            placement_id,
            object_key,
            upload_kind,
            quota_org_id,
            quota_delta_bytes,
            quota_delta_objects,
            expires_at,
            now,
            declared_size,
            prior_object.map(|identity| identity.size),
            prior_object.map(|identity| identity.sha256.as_str()),
            prior_object.and_then(|identity| identity.strong_etag.as_deref()),
            intended_object_hash,
            expected_placement_resource_version,
            expected_binding_write_revision,
            expected_write_credential_generation
        ];
        for (offset, dep_key) in required_keys.into_iter().enumerate() {
            let param = 19 + offset;
            insert_sql.push_str(&format!(
                " AND (
                     EXISTS (SELECT 1 FROM object_placements presence
                       JOIN surface_objects dep_object
                         ON dep_object.id = presence.surface_object_id
                        AND dep_object.cache_id = presence.cache_id
                       WHERE presence.cache_id = ?2
                         AND presence.placement_id = ?3
                         AND dep_object.object_key = ?{param}
                         AND presence.state = 'present')
                     OR EXISTS (SELECT 1 FROM cache_write_tickets completed_ticket
                       WHERE completed_ticket.cache_id = ?2
                         AND completed_ticket.placement_id = ?3
                         AND completed_ticket.object_key = ?{param}
                         AND ((completed_ticket.state = 'completed'
                               AND completed_ticket.covered_inventory_generation IS NULL)
                           OR (completed_ticket.upload_kind = 'presigned'
                               AND completed_ticket.state = 'active'
                               AND completed_ticket.direct_upload_acknowledged_at IS NOT NULL)))
                   )
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs dep_job
                     JOIN surface_objects dep_object
                       ON dep_object.id = dep_job.surface_object_id
                      AND dep_object.cache_id = dep_job.cache_id
                     WHERE dep_job.cache_id = ?2 AND dep_job.active_slot = 1
                       AND dep_object.object_key = ?{param})
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts dep_receipt
                     WHERE dep_receipt.cache_id = ?2
                       AND dep_receipt.object_key = ?{param}
                       AND (dep_receipt.state IN ('requested', 'responded')
                         OR (dep_receipt.settled_at IS NULL
                           AND dep_receipt.settlement_expires_at IS NOT NULL
                           AND dep_receipt.settlement_expires_at > ?10)))"
            ));
            insert_values.push(crate::value::Value::Text(dep_key.to_string()));
        }

        let mut statements = vec![
            CheckedStatement::exact(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?2,
                     resource_version = resource_version + 1
                 WHERE cache_id = ?1",
                vals![cache_id, ticket_id],
                1,
            ),
            Statement::new(insert_sql, insert_values).expecting(1),
        ];
        if upload_kind == "multipart" {
            statements.push(
                Statement::new(
                    "INSERT INTO cache_multipart_uploads
                       (ticket_id, cache_id, placement_id, object_key, state,
                        declared_size, created_at)
                     VALUES (?1, ?2, ?3, ?4, 'creating', ?5, ?6)",
                    vals![
                        ticket_id,
                        cache_id,
                        placement_id,
                        object_key,
                        declared_size,
                        now
                    ],
                )
                .expecting(1),
            );
        }
        self.backend.checked_batch(&statements).await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("created cache write ticket disappeared")
    }

    /// Verifies that a `.narinfo` upload's declared NAR archive and referenced
    /// store-path `.narinfo` keys are already stored on `placement_id` and are
    /// not actively deleting.
    ///
    /// Used on pre-admitted upload paths whose write ticket was minted before
    /// the `.narinfo` body arrived.
    ///
    /// # Errors
    ///
    /// Returns an error if any declared dependency key is absent, only
    /// uncompleted-ticketed, has an active deletion job, has an in-flight
    /// deletion receipt, or on database failure.
    pub async fn assert_cache_narinfo_dependencies_present(
        &self,
        cache_id: i64,
        placement_id: i64,
        object_key: &str,
        nar_object_key: Option<&str>,
        referenced_narinfo_keys: &[String],
    ) -> Result<()> {
        let mut required_keys = BTreeSet::<&str>::new();
        if let Some(nar_key) = nar_object_key {
            if nar_key.is_empty() {
                bail!("cache narinfo NAR dependency key is empty");
            }
            required_keys.insert(nar_key);
        }
        for ref_key in referenced_narinfo_keys {
            if ref_key.is_empty() {
                bail!("cache narinfo referenced dependency key is empty");
            }
            if ref_key.as_str() != object_key {
                required_keys.insert(ref_key.as_str());
            }
        }
        for dep_key in required_keys {
            let satisfied = self
                .backend
                .query_opt(
                    "SELECT 1 FROM cache_gc_state state
                     WHERE state.cache_id = ?1
                       AND (
                         EXISTS (SELECT 1 FROM object_placements presence
                           JOIN surface_objects dep_object
                             ON dep_object.id = presence.surface_object_id
                            AND dep_object.cache_id = presence.cache_id
                           WHERE presence.cache_id = ?1
                             AND presence.placement_id = ?2
                             AND dep_object.object_key = ?3
                             AND presence.state = 'present')
                         OR EXISTS (SELECT 1 FROM cache_write_tickets completed_ticket
                           WHERE completed_ticket.cache_id = ?1
                             AND completed_ticket.placement_id = ?2
                             AND completed_ticket.object_key = ?3
                             AND ((completed_ticket.state = 'completed'
                                   AND completed_ticket.covered_inventory_generation IS NULL)
                               OR (completed_ticket.upload_kind = 'presigned'
                                   AND completed_ticket.state = 'active'
                                   AND completed_ticket.direct_upload_acknowledged_at IS NOT NULL)))
                       )
                       AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs dep_job
                         JOIN surface_objects dep_object
                           ON dep_object.id = dep_job.surface_object_id
                          AND dep_object.cache_id = dep_job.cache_id
                         WHERE dep_job.cache_id = ?1 AND dep_job.active_slot = 1
                           AND dep_object.object_key = ?3)
                       AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts dep_receipt
                         WHERE dep_receipt.cache_id = ?1
                           AND dep_receipt.object_key = ?3
                           AND dep_receipt.state IN ('requested', 'responded'))",
                    &vals![cache_id, placement_id, dep_key],
                )
                .await?
                .is_some();
            if !satisfied {
                bail!(
                    "narinfo dependency '{dep_key}' is missing or actively deleting on placement {placement_id}"
                );
            }
        }
        Ok(())
    }

    /// Activates an observing cache-write fence after capturing its baseline.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid evidence or quota, stale observation state,
    /// quota exhaustion, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn activate_cache_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
        now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        let statements = Self::activate_cache_write_ticket_statements(
            ticket_id,
            expected_version,
            quota_org_id,
            quota_delta_bytes,
            quota_delta_objects,
            prior_object,
            intended_object_hash,
            now,
        )?;
        self.backend.checked_batch(&statements).await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("activated cache write ticket disappeared")
    }

    /// Builds exact baseline activation and quota reservation statements.
    ///
    /// Activates a cache write ticket owned by a frozen direct-upload session,
    /// permitting activation through the bounded post-freeze settlement grace
    /// window.
    ///
    /// # Errors
    /// Returns an error if the ticket is invalid, expired past the settlement
    /// window, or the database update fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn activate_direct_cache_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
        now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        let statements = Self::activate_direct_cache_write_ticket_statements(
            ticket_id,
            expected_version,
            quota_org_id,
            quota_delta_bytes,
            quota_delta_objects,
            prior_object,
            intended_object_hash,
            now,
        )?;
        self.backend.checked_batch(&statements).await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("activated direct cache write ticket disappeared")
    }

    /// # Errors
    /// Returns an error for invalid baseline identity or quota deltas.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_cache_write_ticket_statements(
        ticket_id: &str,
        expected_version: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        Self::activate_cache_write_ticket_statements_inner(
            ticket_id,
            expected_version,
            quota_org_id,
            quota_delta_bytes,
            quota_delta_objects,
            prior_object,
            intended_object_hash,
            now,
            false,
        )
    }

    /// Activates a cache write ticket owned by a frozen direct-upload session,
    /// permitting activation through the bounded post-freeze settlement grace
    /// window when SQL confirms a retained completion intent.
    ///
    /// # Errors
    /// Returns an error for invalid baseline identity or quota deltas.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_direct_cache_write_ticket_statements(
        ticket_id: &str,
        expected_version: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        Self::activate_cache_write_ticket_statements_inner(
            ticket_id,
            expected_version,
            quota_org_id,
            quota_delta_bytes,
            quota_delta_objects,
            prior_object,
            intended_object_hash,
            now,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn activate_cache_write_ticket_statements_inner(
        ticket_id: &str,
        expected_version: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
        now: i64,
        allow_direct_settlement_grace: bool,
    ) -> Result<Vec<CheckedStatement>> {
        validate_write_identities(prior_object, intended_object_hash)?;
        if quota_delta_objects < 0
            || (quota_org_id.is_none() && (quota_delta_bytes != 0 || quota_delta_objects != 0))
        {
            bail!("cache write activation quota is invalid");
        }
        let settlement_cutoff =
            now.saturating_sub(crate::direct_upload::DIRECT_UPLOAD_SETTLEMENT_GRACE_SECS_I64);
        let mut statements =
            quota_reservation_statements(quota_org_id, quota_delta_bytes, quota_delta_objects, now);
        statements.push(
            Statement::new(
                "UPDATE cache_write_tickets
             SET prior_object_size = ?6, prior_object_hash = ?7,
                 prior_object_etag = ?8, intended_object_hash = ?9,
                 quota_delta_bytes = ?4, quota_delta_objects = ?5,
                 quota_state = CASE WHEN CAST(?3 AS BIGINT) IS NULL THEN 'none' ELSE 'reserved' END,
                 state = 'active', resource_version = resource_version + 1
             WHERE ticket_id = ?1 AND resource_version = ?2
               AND state = 'observing' AND active_cache_slot = 1
               AND (quota_org_id = ?3 OR (quota_org_id IS NULL AND CAST(?3 AS BIGINT) IS NULL))
               AND (
                 expires_at > ?10
                 OR (
                   ?12 = 1
                   AND expires_at > ?11
                   AND (
                     EXISTS (
                       SELECT 1 FROM direct_upload_sessions s
                       JOIN direct_upload_completion_intents ci
                         ON ci.deployment_id = s.deployment_id
                        AND ci.session_id = s.session_id
                       WHERE s.cache_ticket_id = cache_write_tickets.ticket_id
                     )
                     OR EXISTS (
                       SELECT 1 FROM native_direct_uploads n
                       WHERE n.session_id = cache_write_tickets.ticket_id
                         AND n.state IN ('completing', 'verified')
                     )
                   )
                 )
               )
               AND EXISTS (SELECT 1 FROM surface_placement_effective placement
                 JOIN bindings binding
                   ON binding.id = placement.binding_id
                 JOIN binding_credential_revisions credential
                   ON credential.binding_id = binding.id
                  AND credential.purpose = cache_write_tickets.write_credential_purpose
                  AND credential.generation = cache_write_tickets.write_credential_generation
                 JOIN cache_gc_state cache_state
                   ON cache_state.cache_id = cache_write_tickets.cache_id
                 WHERE placement.id = cache_write_tickets.placement_id
                   AND placement.cache_id = cache_write_tickets.cache_id
                   AND placement.resource_version
                     = cache_write_tickets.placement_resource_version
                   AND placement.write_spec_version
                     = cache_write_tickets.placement_write_spec_version
                   AND placement.binding_id
                     = cache_write_tickets.binding_id
                   AND placement.authority_observed_binding_write_revision
                     = cache_write_tickets.binding_write_revision
                   AND placement.effective_write_enabled = 1
                   AND binding.resource_version
                     = cache_write_tickets.binding_resource_version
                   AND credential.validation_state = 'valid'
                   AND cache_state.inventory_generation
                     >= cache_write_tickets.starting_inventory_generation)",
                vals![
                    ticket_id,
                    expected_version,
                    quota_org_id,
                    quota_delta_bytes,
                    quota_delta_objects,
                    prior_object.map(|identity| identity.size),
                    prior_object.map(|identity| identity.sha256.as_str()),
                    prior_object.and_then(|identity| identity.strong_etag.as_deref()),
                    intended_object_hash,
                    now,
                    settlement_cutoff,
                    i64::from(allow_direct_settlement_grace)
                ],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?1,
                     resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = 'active'
                     AND resource_version = ?2 + 1)",
                vals![ticket_id, expected_version],
            )
            .expecting(1),
        );
        Ok(statements)
    }

    /// Creates a durable direct-origin PUT fence with exact write and presign pins.
    ///
    /// Inventory publication rejects an active ticket, so a scan can be
    /// discarded without delaying a client upload. Admitting a ticket advances
    /// `cache_gc_state.epoch` atomically so any GC plan captured beforehand is
    /// invalidated.
    ///
    /// # Errors
    ///
    /// Returns an error for stale authority, an invalid presign credential,
    /// a reserved replication ticket ID, deletion overlap, another same-key
    /// write, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_presigned_cache_write_ticket(
        &self,
        ticket_id: &str,
        cache_id: i64,
        placement_id: i64,
        expected_placement_resource_version: i64,
        expected_binding_write_revision: i64,
        expected_write_credential_generation: i64,
        object_key: &str,
        declared_size: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        expires_at: i64,
        now: i64,
        prior_object: Option<&WriteObjectIdentity>,
        intended_object_hash: Option<&str>,
    ) -> Result<CacheWriteTicketRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        if is_replication_cache_write_ticket_id(ticket_id) {
            bail!("presigned cache write ticket cannot use the reserved replication prefix");
        }
        if prior_object.is_some() || intended_object_hash.is_some() {
            bail!("observing presigned ticket cannot carry baseline identity");
        }
        if cache_id <= 0
            || placement_id <= 0
            || expected_placement_resource_version <= 0
            || expected_binding_write_revision <= 0
            || expected_write_credential_generation <= 0
            || object_key.is_empty()
            || declared_size < 0
            || quota_delta_bytes != 0
            || quota_delta_objects != 0
            || (quota_org_id.is_none() && (quota_delta_bytes != 0 || quota_delta_objects != 0))
            || expires_at <= now
        {
            bail!("presigned cache write ticket input is invalid");
        }
        let statements = vec![
            CheckedStatement::exact(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?2,
                     resource_version = resource_version + 1
                 WHERE cache_id = ?1",
                vals![cache_id, ticket_id],
                1,
            ),
            Statement::new(
                "INSERT INTO cache_write_tickets
             (ticket_id, cache_id, object_key, declared_size, upload_kind, placement_id,
              prior_object_size, prior_object_hash, prior_object_etag, intended_object_hash,
              placement_resource_version, placement_write_spec_version,
              binding_id, binding_resource_version, binding_write_revision,
              write_credential_purpose, write_credential_generation,
              presign_credential_purpose, presign_credential_generation,
              starting_inventory_generation, quota_org_id, quota_delta_bytes,
              quota_delta_objects, quota_state, state, active_cache_slot,
              expires_at, created_at)
             SELECT ?1, ?2, ?4, ?10, 'presigned', placement.id, ?11, ?12, ?13, ?14,
                    placement.resource_version, placement.write_spec_version,
                    binding.id, binding.resource_version, revision.revision,
                    revision.write_credential_purpose,
                    revision.write_credential_generation,
                    'presign', presign.generation, state.inventory_generation,
                    ?5, ?6, ?7, CASE WHEN CAST(?5 AS BIGINT) IS NULL THEN 'none' ELSE 'pending' END,
                    'observing', 1, ?8, ?9
             FROM surface_placement_effective placement
             JOIN bindings binding ON binding.id = placement.binding_id
             JOIN binding_write_revisions revision
               ON revision.binding_id = binding.id
              AND revision.revision = placement.authority_observed_binding_write_revision
             JOIN binding_credential_revisions write_credential
               ON write_credential.binding_id = revision.binding_id
              AND write_credential.purpose = revision.write_credential_purpose
              AND write_credential.generation = revision.write_credential_generation
             JOIN binding_credential_heads presign_head
               ON presign_head.binding_id = binding.id
              AND presign_head.purpose = 'presign'
             JOIN binding_credential_revisions presign
               ON presign.binding_id = presign_head.binding_id
              AND presign.purpose = presign_head.purpose
              AND presign.generation = presign_head.current_generation
             JOIN cache_gc_state state ON state.cache_id = placement.cache_id
             WHERE placement.id = ?3 AND placement.cache_id = ?2
               AND placement.resource_version = ?15
               AND revision.revision = ?16
               AND revision.write_credential_generation = ?17
               AND placement.effective_write_enabled = 1
               AND binding.kind IN ('s3', 'r2') AND binding.access_mode = 'private'
               AND write_credential.validation_state = 'valid'
               AND presign.validation_state = 'valid'
               AND EXISTS (SELECT 1 FROM binary_caches owner
                 LEFT JOIN orgs org ON org.id = owner.org_id
                 WHERE owner.id = ?2
                   AND (owner.org_id IS NULL OR org.deleted_at IS NULL)
                   AND (owner.org_id = ?5
                     OR (owner.org_id IS NULL AND CAST(?5 AS BIGINT) IS NULL)))
               AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                 JOIN surface_objects object ON object.id = job.surface_object_id
                   AND object.cache_id = job.cache_id
                 WHERE job.cache_id = ?2 AND job.active_slot = 1
                   AND object.object_key = ?4)
               AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                 WHERE receipt.cache_id = ?2
                   AND receipt.object_key = ?4
                   AND (receipt.state IN ('requested', 'responded')
                     OR (receipt.settled_at IS NULL
                       AND receipt.settlement_expires_at IS NOT NULL
                       AND receipt.settlement_expires_at > ?9)))",
                vals![
                    ticket_id,
                    cache_id,
                    placement_id,
                    object_key,
                    quota_org_id,
                    quota_delta_bytes,
                    quota_delta_objects,
                    expires_at,
                    now,
                    declared_size,
                    prior_object.map(|identity| identity.size),
                    prior_object.map(|identity| identity.sha256.as_str()),
                    prior_object.and_then(|identity| identity.strong_etag.as_deref()),
                    intended_object_hash,
                    expected_placement_resource_version,
                    expected_binding_write_revision,
                    expected_write_credential_generation
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("created presigned cache write ticket disappeared")
    }

    /// Returns one durable cache-write ticket.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed data.
    pub async fn cache_write_ticket(
        &self,
        ticket_id: &str,
    ) -> Result<Option<CacheWriteTicketRecord>> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        self.backend
            .query_opt(
                "SELECT ticket_id, cache_id, object_key, declared_size, observed_final_size, uploaded_size, upload_kind,
                        placement_id, placement_resource_version,
                        placement_write_spec_version, binding_id,
                        binding_resource_version, binding_write_revision,
                        write_credential_purpose, write_credential_generation,
                        presign_credential_purpose, presign_credential_generation,
                        starting_inventory_generation, covered_inventory_generation,
                        backend_upload_id,
                        state, expires_at, resource_version,
                        prior_object_size, prior_object_hash, prior_object_etag,
                        intended_object_hash
                 FROM cache_write_tickets WHERE ticket_id = ?1",
                &vals![ticket_id],
            )
            .await?
            .map(|row| row_to_cache_write_ticket(&row))
            .transpose()
    }

    /// Returns an active write ticket that is safe to hand back to a retrying client.
    ///
    /// The lookup pins the complete reconciled writer identity in addition to
    /// the request identity. An old ticket therefore cannot cross a placement,
    /// binding, credential, inventory, or authority transition merely because
    /// its object key still matches.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lifecycle state, database failure, or
    /// malformed persisted data.
    #[allow(clippy::too_many_arguments)]
    pub async fn reusable_cache_write_ticket(
        &self,
        cache_id: i64,
        object_key: &str,
        declared_size: i64,
        upload_kind: &str,
        state: &str,
        intended_object_hash: Option<&str>,
        placement_id: i64,
        expected_placement_resource_version: i64,
        expected_binding_write_revision: i64,
        expected_write_credential_generation: i64,
        now: i64,
    ) -> Result<Option<CacheWriteTicketRecord>> {
        if !matches!(
            (upload_kind, state),
            ("single", "observing")
                | ("single", "active")
                | ("multipart", "observing" | "active" | "completing")
        ) {
            bail!("reusable cache write ticket lifecycle is invalid");
        }
        self.backend
            .query_opt(
                "SELECT ticket.ticket_id, ticket.cache_id, ticket.object_key,
                        ticket.declared_size, ticket.observed_final_size,
                        ticket.uploaded_size, ticket.upload_kind,
                        ticket.placement_id, ticket.placement_resource_version,
                        ticket.placement_write_spec_version, ticket.binding_id,
                        ticket.binding_resource_version, ticket.binding_write_revision,
                        ticket.write_credential_purpose,
                        ticket.write_credential_generation,
                        ticket.presign_credential_purpose,
                        ticket.presign_credential_generation,
                        ticket.starting_inventory_generation,
                        ticket.covered_inventory_generation, ticket.backend_upload_id,
                        ticket.state, ticket.expires_at, ticket.resource_version,
                        ticket.prior_object_size, ticket.prior_object_hash,
                        ticket.prior_object_etag, ticket.intended_object_hash
                 FROM cache_write_tickets ticket
                 JOIN surface_placement_effective placement
                   ON placement.id = ticket.placement_id
                  AND placement.cache_id = ticket.cache_id
                 JOIN bindings binding
                   ON binding.id = ticket.binding_id
                 JOIN binding_credential_revisions credential
                   ON credential.binding_id = ticket.binding_id
                  AND credential.purpose = ticket.write_credential_purpose
                  AND credential.generation = ticket.write_credential_generation
                 JOIN cache_gc_state cache_state ON cache_state.cache_id = ticket.cache_id
                 WHERE ticket.cache_id = ?1 AND ticket.object_key = ?2
                   AND ticket.ticket_id NOT LIKE 'repl:%'
                   AND ticket.declared_size = ?3 AND ticket.upload_kind = ?4
                   AND ticket.state = ?5 AND ticket.active_cache_slot = 1
                   AND ticket.expires_at > ?6
                   AND ((ticket.intended_object_hash = ?7)
                     OR (ticket.intended_object_hash IS NULL AND CAST(?7 AS VARCHAR) IS NULL)
                     OR (?4 = 'single' AND ?5 = 'active' AND CAST(?7 AS VARCHAR) IS NULL
                       AND ticket.intended_object_hash IS NOT NULL))
                   AND ticket.placement_id = ?8
                   AND ticket.placement_resource_version = ?9
                   AND placement.resource_version = ticket.placement_resource_version
                   AND placement.write_spec_version = ticket.placement_write_spec_version
                   AND placement.binding_id = ticket.binding_id
                   AND placement.authority_observed_binding_write_revision
                     = ticket.binding_write_revision
                   AND ticket.binding_write_revision = ?10
                   AND ticket.write_credential_generation = ?11
                   AND placement.effective_write_enabled = 1
                   AND binding.resource_version = ticket.binding_resource_version
                   AND credential.validation_state = 'valid'
                   AND cache_state.inventory_generation
                     >= ticket.starting_inventory_generation
                   AND (?5 <> 'completing' OR ticket.backend_upload_id IS NOT NULL)",
                &vals![
                    cache_id,
                    object_key,
                    declared_size,
                    upload_kind,
                    state,
                    now,
                    intended_object_hash,
                    placement_id,
                    expected_placement_resource_version,
                    expected_binding_write_revision,
                    expected_write_credential_generation
                ],
            )
            .await?
            .map(|row| row_to_cache_write_ticket(&row))
            .transpose()
    }

    /// Lists expired active write tickets for durable backend recovery.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_expired_cache_write_tickets(
        &self,
        cache_id: i64,
        now: i64,
        after_expires_at: i64,
        after_ticket_id: &str,
        limit: i64,
    ) -> Result<Vec<CacheWriteTicketRecord>> {
        if !(1..=256).contains(&limit) {
            bail!("expired cache write ticket page limit must be between 1 and 256");
        }
        self.backend
            .query(
                "SELECT ticket_id, cache_id, object_key, declared_size, observed_final_size, uploaded_size, upload_kind,
                        placement_id, placement_resource_version,
                        placement_write_spec_version, binding_id,
                        binding_resource_version, binding_write_revision,
                        write_credential_purpose, write_credential_generation,
                        presign_credential_purpose, presign_credential_generation,
                        starting_inventory_generation, covered_inventory_generation,
                        backend_upload_id, state, expires_at, resource_version,
                        prior_object_size, prior_object_hash, prior_object_etag,
                        intended_object_hash
                 FROM cache_write_tickets
                 WHERE cache_id = ?1 AND state IN ('observing', 'active', 'completing')
                   AND active_cache_slot = 1 AND expires_at <= ?2
                   AND recovery_after <= ?2
                   AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                     WHERE session.cache_ticket_id = cache_write_tickets.ticket_id
                       AND session.state NOT IN ('committed', 'aborted'))
                   AND NOT EXISTS (SELECT 1 FROM native_direct_uploads native
                     WHERE native.session_id = cache_write_tickets.ticket_id
                       AND native.state NOT IN ('committed', 'aborted'))
                   AND (expires_at > ?3 OR (expires_at = ?3 AND ticket_id > ?4))
                 ORDER BY expires_at, ticket_id LIMIT ?5",
                &vals![cache_id, now, after_expires_at, after_ticket_id, limit],
            )
            .await?
            .iter()
            .map(row_to_cache_write_ticket)
            .collect()
    }

    /// Lists one global, cursor-ordered page of expired cache writes.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid page limit, database failure, or malformed data.
    pub async fn list_expired_cache_write_tickets_global(
        &self,
        now: i64,
        after_expires_at: i64,
        after_ticket_id: &str,
        limit: i64,
    ) -> Result<Vec<CacheWriteTicketRecord>> {
        if !(1..=256).contains(&limit) {
            bail!("expired cache write ticket page limit must be between 1 and 256");
        }
        self.backend
            .query(
                "SELECT ticket_id, cache_id, object_key, declared_size, observed_final_size, uploaded_size, upload_kind,
                        placement_id, placement_resource_version,
                        placement_write_spec_version, binding_id,
                        binding_resource_version, binding_write_revision,
                        write_credential_purpose, write_credential_generation,
                        presign_credential_purpose, presign_credential_generation,
                        starting_inventory_generation, covered_inventory_generation,
                        backend_upload_id, state, expires_at, resource_version,
                        prior_object_size, prior_object_hash, prior_object_etag,
                        intended_object_hash
                 FROM cache_write_tickets
                 WHERE state IN ('observing', 'active', 'completing') AND active_cache_slot = 1
                   AND expires_at <= ?1 AND recovery_after <= ?1
                   AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                     WHERE session.cache_ticket_id = cache_write_tickets.ticket_id
                       AND session.state NOT IN ('committed', 'aborted'))
                   AND NOT EXISTS (SELECT 1 FROM native_direct_uploads native
                     WHERE native.session_id = cache_write_tickets.ticket_id
                       AND native.state NOT IN ('committed', 'aborted'))
                   AND (expires_at > ?2 OR (expires_at = ?2 AND ticket_id > ?3))
                 ORDER BY expires_at, ticket_id LIMIT ?4",
                &vals![now, after_expires_at, after_ticket_id, limit],
            )
            .await?
            .iter()
            .map(row_to_cache_write_ticket)
            .collect()
    }

    /// Returns the durable global cache-write recovery cursor.
    ///
    /// # Errors
    ///
    /// Returns an error when the cursor is missing or the database fails.
    pub async fn cache_write_recovery_cursor(&self) -> Result<(i64, String, i64)> {
        let row = self
            .backend
            .query_opt(
                "SELECT after_expires_at, after_ticket_id, resource_version
                 FROM write_recovery_cursors WHERE recovery_kind = 'cache'",
                &[],
            )
            .await?
            .context("cache write recovery cursor is missing")?;
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    }

    /// Advances or wraps the durable global cache-write recovery cursor under CAS.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale cursor or database failure.
    pub async fn advance_cache_write_recovery_cursor(
        &self,
        expected_version: i64,
        after_expires_at: i64,
        after_ticket_id: &str,
        now: i64,
    ) -> Result<()> {
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE write_recovery_cursors
                 SET after_expires_at = ?2, after_ticket_id = ?3,
                     resource_version = resource_version + 1, updated_at = ?4
                 WHERE recovery_kind = 'cache' AND resource_version = ?1",
                vals![expected_version, after_expires_at, after_ticket_id, now],
            )
            .expecting(1)])
            .await
    }

    /// Records a cache recovery failure and schedules bounded exponential retry.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale ticket or database failure.
    pub async fn defer_cache_write_recovery(
        &self,
        ticket_id: &str,
        expected_version: i64,
        now: i64,
        error: &str,
    ) -> Result<()> {
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_tickets
             SET state = CASE WHEN state = 'completing' AND recovery_attempts >= 7
                   THEN 'completed' ELSE state END,
                 active_cache_slot = CASE
                   WHEN state = 'completing' AND recovery_attempts >= 7 THEN NULL
                   ELSE active_cache_slot END,
                 quota_state = CASE
                   WHEN state = 'completing' AND recovery_attempts >= 7
                     AND quota_state = 'reserved' THEN 'committed'
                   ELSE quota_state END,
                 finished_at = CASE
                   WHEN state = 'completing' AND recovery_attempts >= 7 THEN ?3
                   ELSE finished_at END,
                 recovery_attempts = recovery_attempts + 1,
                 recovery_after = ?3 + CASE recovery_attempts
                   WHEN 0 THEN 15 WHEN 1 THEN 30 WHEN 2 THEN 60
                   WHEN 3 THEN 120 WHEN 4 THEN 240 WHEN 5 THEN 480
                   WHEN 6 THEN 960 WHEN 7 THEN 1920 ELSE 3600 END,
                 recovery_error = ?4, resource_version = resource_version + 1
             WHERE ticket_id = ?1 AND resource_version = ?2
               AND state IN ('observing', 'active', 'completing') AND active_cache_slot = 1",
                    vals![ticket_id, expected_version, now, error],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_gc_state SET epoch = epoch + 1,
                   epoch_owner_token = ?1, resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = 'completed'
                     AND finished_at = ?2)",
                    vals![ticket_id, now],
                )
                .unchecked(),
            ])
            .await
    }

    /// Converts one backend-cleaned expired ticket into an uncovered delta.
    ///
    /// The linked full inventory must cover the delta before GC may plan. The
    /// epoch advance and slot release are atomic, so an old reviewed plan can
    /// never race the recovery scan. Multipart tickets with a dedicated
    /// `cache_multipart_uploads` row are refused until that row is settled
    /// (`CACHE-38`).
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/non-expired ticket, an unsettled multipart
    /// upload row, or database failure.
    pub async fn recover_expired_cache_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<()> {
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_tickets SET state = 'completed',
                   quota_state = CASE WHEN quota_state = 'reserved'
                     THEN 'committed' ELSE quota_state END,
                       active_cache_slot = NULL, finished_at = ?3,
                       resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND resource_version = ?2
                       AND state IN ('active', 'completing') AND active_cache_slot = 1
                       AND expires_at <= ?3
                       AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                         WHERE session.cache_ticket_id = cache_write_tickets.ticket_id
                           AND session.state NOT IN ('committed', 'aborted'))
                       AND NOT EXISTS (SELECT 1 FROM native_direct_uploads native
                         WHERE native.session_id = cache_write_tickets.ticket_id
                           AND native.state NOT IN ('committed', 'aborted'))
                       AND (upload_kind <> 'multipart' OR NOT EXISTS (
                         SELECT 1 FROM cache_multipart_uploads upload
                         WHERE upload.ticket_id = cache_write_tickets.ticket_id
                           AND upload.state NOT IN ('completed', 'aborted', 'leaked')
                       ))",
                    vals![ticket_id, expected_version, now],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_location_quota_charges
                       (cache_id, placement_id, object_key, org_id, charged_bytes, updated_at)
                     SELECT cache_id, placement_id, object_key, quota_org_id,
                            COALESCE(observed_final_size, declared_size), ?2
                     FROM cache_write_tickets
                     WHERE ticket_id = ?1 AND state = 'completed' AND finished_at = ?2
                       AND quota_org_id IS NOT NULL
                     ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                       org_id = excluded.org_id,
                       charged_bytes = excluded.charged_bytes,
                       updated_at = excluded.updated_at",
                    vals![ticket_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE cache_gc_state SET epoch = epoch + 1,
                       epoch_owner_token = ?1, resource_version = resource_version + 1
                     WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                       WHERE ticket_id = ?1 AND state = 'completed'
                         AND finished_at = ?2)",
                    vals![ticket_id, now],
                )
                .expecting(1),
                record_ticket_completed_attempt_statement(ticket_id),
                delete_replication_copy_record_statement(ticket_id),
            ])
            .await
    }

    /// Preserves an ambiguous cache write as an inventory-uncovered delta.
    ///
    /// The declaration remains charged, the cache epoch advances, and a later
    /// complete inventory must cover the ticket before GC may plan. Negative or
    /// delayed backend evidence can therefore never release an attempted write.
    /// Multipart tickets with a dedicated `cache_multipart_uploads` row are
    /// refused until that row is settled (`CACHE-38`).
    ///
    /// # Errors
    ///
    /// Returns an error for stale/non-attempted state, an unsettled multipart
    /// upload row, or database failure.
    pub async fn mark_cache_write_ticket_uncertain(
        &self,
        ticket_id: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<()> {
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_tickets SET state = 'completed',
                       quota_state = CASE WHEN quota_state = 'reserved'
                         THEN 'committed' ELSE quota_state END,
                       active_cache_slot = NULL, finished_at = ?3,
                       resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND resource_version = ?2
                       AND state IN ('active', 'completing') AND active_cache_slot = 1
                       AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                         WHERE session.cache_ticket_id = cache_write_tickets.ticket_id
                           AND session.state NOT IN ('committed', 'aborted'))
                       AND NOT EXISTS (SELECT 1 FROM native_direct_uploads native
                         WHERE native.session_id = cache_write_tickets.ticket_id
                           AND native.state NOT IN ('committed', 'aborted'))
                       AND (upload_kind <> 'multipart' OR NOT EXISTS (
                         SELECT 1 FROM cache_multipart_uploads upload
                         WHERE upload.ticket_id = cache_write_tickets.ticket_id
                           AND upload.state NOT IN ('completed', 'aborted', 'leaked')
                       ))",
                    vals![ticket_id, expected_version, now],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_location_quota_charges
                       (cache_id, placement_id, object_key, org_id, charged_bytes, updated_at)
                     SELECT cache_id, placement_id, object_key, quota_org_id,
                            COALESCE(observed_final_size, declared_size), ?2
                     FROM cache_write_tickets
                     WHERE ticket_id = ?1 AND state = 'completed' AND finished_at = ?2
                       AND quota_org_id IS NOT NULL
                     ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                       org_id = excluded.org_id,
                       charged_bytes = excluded.charged_bytes,
                       updated_at = excluded.updated_at",
                    vals![ticket_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE cache_gc_state SET epoch = epoch + 1,
                       epoch_owner_token = ?1, resource_version = resource_version + 1
                     WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                       WHERE ticket_id = ?1 AND state = 'completed'
                         AND finished_at = ?2)",
                    vals![ticket_id, now],
                )
                .expecting(1),
                record_ticket_completed_attempt_statement(ticket_id),
                delete_replication_copy_record_statement(ticket_id),
            ])
            .await
    }

    /// Reconciles an expired ambiguous cache write to current physical size.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid size, stale/non-expired state, or database failure.
    pub async fn observe_expired_cache_write_ticket_size(
        &self,
        ticket_id: &str,
        expected_version: i64,
        observed_size: i64,
        now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        if observed_size < 0 {
            bail!("observed cache write size is invalid");
        }
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE org_usage SET
                   used_bytes = CASE WHEN used_bytes + ?3 -
                     (SELECT declared_size FROM cache_write_tickets
                      WHERE ticket_id = ?1 AND resource_version = ?2) < 0
                     THEN 0 ELSE used_bytes + ?3 -
                     (SELECT declared_size FROM cache_write_tickets
                      WHERE ticket_id = ?1 AND resource_version = ?2) END,
                   updated_at = ?4
                 WHERE org_id = (SELECT quota_org_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND resource_version = ?2
                     AND state IN ('active', 'completing') AND quota_state = 'reserved')",
                    vals![ticket_id, expected_version, observed_size, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE cache_write_tickets SET observed_final_size = ?3,
                   quota_delta_bytes = quota_delta_bytes + CASE
                     WHEN quota_org_id IS NOT NULL THEN ?3 - declared_size ELSE 0 END,
                   resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state IN ('active', 'completing') AND expires_at <= ?4
                   AND observed_final_size IS NULL",
                    vals![ticket_id, expected_version, observed_size, now],
                )
                .expecting(1),
            ])
            .await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("observed cache ticket disappeared")
    }

    /// Records a placement observation for a direct upload without releasing its fence.
    ///
    /// A presigned URL remains replayable until expiry. Consequently this
    /// acknowledgement is evidence only; expiry recovery and a later complete
    /// inventory are still required before GC or topology changes may proceed.
    ///
    /// # Errors
    ///
    /// Returns an error for stale/expired/non-presigned state, changed pinned
    /// identity, invalid evidence, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn acknowledge_presigned_cache_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        observed_etag: Option<&str>,
        observed_hash: Option<&str>,
        observed_size: i64,
        now: i64,
    ) -> Result<()> {
        if observed_hash.is_some_and(str::is_empty) || observed_size < 0 {
            bail!("presigned cache write acknowledgement evidence is invalid");
        }
        self.backend.checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets
             SET direct_upload_acknowledged_at = ?6,
                 direct_upload_observed_etag = ?3,
                 direct_upload_observed_hash = ?4,
                 direct_upload_observed_size = ?5,
                 observed_final_size = ?5,
                 resource_version = resource_version + 1
             WHERE ticket_id = ?1 AND resource_version = ?2
               AND upload_kind = 'presigned' AND state = 'active'
               AND active_cache_slot = 1 AND expires_at > ?6
               AND declared_size = ?5
               AND direct_upload_acknowledged_at IS NULL
               AND EXISTS (SELECT 1 FROM surface_placement_effective placement
                 JOIN bindings binding ON binding.id = placement.binding_id
                 JOIN binding_credential_revisions write_credential
                   ON write_credential.binding_id = binding.id
                  AND write_credential.purpose = cache_write_tickets.write_credential_purpose
                  AND write_credential.generation = cache_write_tickets.write_credential_generation
                 JOIN binding_credential_revisions presign
                   ON presign.binding_id = binding.id
                  AND presign.purpose = cache_write_tickets.presign_credential_purpose
                  AND presign.generation = cache_write_tickets.presign_credential_generation
                 WHERE placement.id = cache_write_tickets.placement_id
                   AND placement.cache_id = cache_write_tickets.cache_id
                   AND placement.resource_version = cache_write_tickets.placement_resource_version
                   AND placement.write_spec_version = cache_write_tickets.placement_write_spec_version
                   AND placement.binding_id = cache_write_tickets.binding_id
                   AND placement.authority_observed_binding_write_revision = cache_write_tickets.binding_write_revision
                   AND binding.resource_version = cache_write_tickets.binding_resource_version
                   AND write_credential.validation_state = 'valid'
                   AND presign.validation_state = 'valid')",
            vals![
                ticket_id,
                expected_version,
                observed_etag,
                observed_hash,
                observed_size,
                now
            ],
        ).expecting(1)]).await
    }

    /// Reconciles a completed cache multipart upload to its backend-observed size.
    ///
    /// # Errors
    ///
    /// Returns an error for stale/non-active state, invalid size, or database failure.
    pub async fn reconcile_cache_write_ticket_size(
        &self,
        ticket_id: &str,
        expected_version: i64,
        observed_size: i64,
        _now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        if observed_size < 0 {
            bail!("observed cache write size is invalid");
        }
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE cache_write_tickets SET observed_final_size = ?3,
                   resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state = 'completing' AND upload_kind = 'multipart'
                   AND declared_size = ?3 AND uploaded_size = declared_size
                   AND observed_final_size IS NULL",
                vals![ticket_id, expected_version, observed_size],
            )
            .expecting(1)])
            .await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("reconciled cache ticket disappeared")
    }

    /// Claims the bounded provider-creation window for one multipart ticket.
    ///
    /// The provider operation itself cannot participate in the database
    /// transaction. This lease serializes attempts; a backend advertising
    /// multipart support must separately guarantee bounded cleanup of an
    /// incomplete provider upload whose response is lost.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale, expired, already-attached, or currently
    /// claimed ticket, invalid identity, or database failure.
    pub async fn claim_cache_write_backend_creation(
        &self,
        ticket_id: &str,
        expected_version: i64,
        create_token: &str,
        lease_expires_at: i64,
        now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        validate_stable_key(create_token, "cache backend creation token")?;
        if lease_expires_at <= now {
            bail!("cache backend creation lease is invalid");
        }
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_tickets
                     SET backend_create_token = ?3, backend_create_expires_at = ?4,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND resource_version = ?2
                       AND upload_kind = 'multipart' AND state = 'active'
                       AND active_cache_slot = 1 AND backend_upload_id IS NULL
                       AND expires_at > ?5
                       AND (backend_create_token IS NULL
                         OR backend_create_expires_at <= ?5)
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_multipart_uploads upload
                         WHERE upload.ticket_id = cache_write_tickets.ticket_id
                           AND upload.state <> 'creating'
                       )",
                    vals![
                        ticket_id,
                        expected_version,
                        create_token,
                        lease_expires_at,
                        now
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_multipart_uploads
                     SET create_token = ?2,
                         create_dispatched_at = ?4,
                         create_expires_at = ?3,
                         create_closed_at = NULL,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND state = 'creating'
                       AND backend_upload_id IS NULL",
                    vals![ticket_id, create_token, lease_expires_at, now],
                )
                .unchecked(),
            ])
            .await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("claimed cache backend creation ticket disappeared")
    }

    /// Attaches the opaque backend multipart id under ticket and creation-owner CAS.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/expired/non-multipart ticket or database failure.
    pub async fn attach_cache_write_backend_upload(
        &self,
        ticket_id: &str,
        expected_version: i64,
        expected_create_token: &str,
        backend_upload_id: &str,
        now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        validate_stable_key(expected_create_token, "cache backend creation token")?;
        if backend_upload_id.is_empty() {
            bail!("backend multipart upload id is empty");
        }
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_tickets
                     SET backend_upload_id = ?4, backend_create_token = NULL,
                         backend_create_expires_at = NULL,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND resource_version = ?2
                       AND upload_kind = 'multipart' AND state = 'active'
                       AND backend_upload_id IS NULL AND backend_create_token = ?3
                       AND backend_create_expires_at > ?5 AND expires_at > ?5
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_multipart_uploads upload
                         WHERE upload.ticket_id = cache_write_tickets.ticket_id
                           AND upload.state <> 'creating'
                       )",
                    vals![
                        ticket_id,
                        expected_version,
                        expected_create_token,
                        backend_upload_id,
                        now
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_multipart_uploads
                     SET state = 'ready',
                         backend_upload_id = ?3,
                         create_token = NULL,
                         create_closed_at = ?4,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND state = 'creating'
                       AND create_token = ?2 AND backend_upload_id IS NULL",
                    vals![ticket_id, expected_create_token, backend_upload_id, now],
                )
                .unchecked(),
            ])
            .await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("multipart cache write ticket disappeared")
    }

    /// Durably admits one cache multipart part without exceeding declared size.
    ///
    /// # Errors
    ///
    /// Returns an error for a negative part size, stale/non-active ticket,
    /// declared-size overflow, or database failure.
    pub async fn admit_cache_write_part(
        &self,
        ticket_id: &str,
        expected_version: i64,
        part_number: u32,
        part_size: i64,
        body_digest: &str,
    ) -> Result<CacheWriteTicketRecord> {
        validate_part_body_identity(part_number, part_size, body_digest)?;
        if part_number == 0 || part_size <= 0 {
            bail!("multipart part size is invalid");
        }
        if let Some(existing) = self.cache_write_ticket_part(ticket_id, part_number).await? {
            require_same_part_body(&existing, part_size, body_digest)?;
            let ticket = self
                .cache_write_ticket(ticket_id)
                .await?
                .context("multipart cache write ticket disappeared")?;
            if ticket.resource_version < expected_version || ticket.state != "active" {
                bail!("multipart cache write ticket is stale");
            }
            return Ok(ticket);
        }
        let admission = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "INSERT INTO cache_write_ticket_parts
                     (ticket_id, part_number, admitted_size, body_digest, state)
                     SELECT ticket_id, ?3, ?4, ?5, 'admitted'
                     FROM cache_write_tickets
                     WHERE ticket_id = ?1 AND resource_version >= ?2
                       AND state = 'active' AND upload_kind = 'multipart'
                       AND uploaded_size + ?4 <= declared_size",
                    vals![
                        ticket_id,
                        expected_version,
                        i64::from(part_number),
                        part_size,
                        body_digest
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_write_tickets
                     SET uploaded_size = uploaded_size + ?4,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND resource_version >= ?2
                       AND state = 'active' AND upload_kind = 'multipart'
                       AND EXISTS (SELECT 1 FROM cache_write_ticket_parts part
                         WHERE part.ticket_id = ?1 AND part.part_number = ?3
                           AND part.admitted_size = ?4 AND part.body_digest = ?5)
                       AND uploaded_size + ?4 <= declared_size",
                    vals![
                        ticket_id,
                        expected_version,
                        i64::from(part_number),
                        part_size,
                        body_digest
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_multipart_uploads
                     SET declared_parts_count = declared_parts_count + 1,
                         declared_parts_bytes = declared_parts_bytes + ?2,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND state = 'ready'
                       AND declared_parts_bytes + ?2 <= declared_size",
                    vals![ticket_id, part_size],
                )
                .unchecked(),
            ])
            .await;
        if let Err(error) = admission {
            // A simultaneous request for the same primary key can lose the
            // checked insert after the winner has committed its parent-size
            // increment. Reread that winner and accept only the exact body in
            // an admissible active ticket; a different identity is a hard
            // conflict and every other failure preserves the original error.
            for _ in 0..3 {
                let Ok(Some(existing)) = self.cache_write_ticket_part(ticket_id, part_number).await
                else {
                    continue;
                };
                if matches!(
                    existing.state.as_str(),
                    "admitted" | "ambiguous" | "confirmed"
                ) {
                    require_same_part_body(&existing, part_size, body_digest)?;
                    if let Ok(Some(ticket)) = self.cache_write_ticket(ticket_id).await
                        && ticket.state == "active"
                        && ticket.resource_version >= expected_version
                        && ticket.uploaded_size >= existing.admitted_size
                        && ticket.uploaded_size <= ticket.declared_size
                    {
                        return Ok(ticket);
                    }
                }
            }
            return Err(error);
        }
        self.cache_write_ticket(ticket_id)
            .await?
            .context("admitted cache multipart ticket disappeared")
    }

    /// Returns one durable cache multipart-part admission.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity, malformed persisted data, or database failure.
    pub async fn cache_write_ticket_part(
        &self,
        ticket_id: &str,
        part_number: u32,
    ) -> Result<Option<WriteTicketPartRecord>> {
        if part_number == 0 {
            bail!("multipart part number is invalid");
        }
        self.backend
            .query_opt(
                "SELECT part_number, admitted_size, body_digest, state, etag
                 FROM cache_write_ticket_parts
                 WHERE ticket_id = ?1 AND part_number = ?2",
                &vals![ticket_id, i64::from(part_number)],
            )
            .await?
            .map(|row| row_to_write_ticket_part(&row))
            .transpose()
    }

    /// Marks a cache multipart part as possibly accepted after an opaque backend error.
    pub async fn mark_cache_write_part_ambiguous(
        &self,
        ticket_id: &str,
        expected_version: i64,
        part_number: u32,
    ) -> Result<()> {
        self.transition_cache_write_part(
            ticket_id,
            expected_version,
            part_number,
            "ambiguous",
            None,
        )
        .await
    }

    /// Confirms a cache multipart part and stores its backend completion identity.
    pub async fn confirm_cache_write_part(
        &self,
        ticket_id: &str,
        expected_version: i64,
        part_number: u32,
        etag: &str,
    ) -> Result<()> {
        self.transition_cache_write_part(
            ticket_id,
            expected_version,
            part_number,
            "confirmed",
            Some(etag),
        )
        .await
    }

    async fn transition_cache_write_part(
        &self,
        ticket_id: &str,
        expected_version: i64,
        part_number: u32,
        state: &str,
        etag: Option<&str>,
    ) -> Result<()> {
        if part_number == 0 || !matches!(state, "ambiguous" | "confirmed") {
            bail!("multipart part transition is invalid");
        }
        // MariaDB and MySQL evaluate SET assignments from left to right. Keep
        // the etag decision against the persisted state, then transition the
        // state, matching sqlite and PostgreSQL's simultaneous-assignment result.
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_ticket_parts
                     SET etag = CASE WHEN state = 'confirmed' THEN etag ELSE ?5 END,
                         state = CASE WHEN state = 'confirmed' THEN state ELSE ?4 END
                     WHERE ticket_id = ?1 AND part_number = ?3
                       AND (state IN ('admitted', 'ambiguous')
                         OR (state = 'confirmed' AND ?4 = 'ambiguous')
                         OR (state = 'confirmed' AND ?4 = 'confirmed' AND etag = ?5))
                       AND EXISTS (SELECT 1 FROM cache_write_tickets ticket
                         WHERE ticket.ticket_id = ?1 AND ticket.resource_version >= ?2
                           AND ticket.state = 'active')",
                    vals![
                        ticket_id,
                        expected_version,
                        i64::from(part_number),
                        state,
                        etag
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_write_tickets SET resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND resource_version >= ?2 AND state = 'active'",
                    vals![ticket_id, expected_version],
                )
                .expecting(1),
            ])
            .await
    }

    /// Lists every cache multipart part in completion order.
    pub async fn cache_write_ticket_parts(
        &self,
        ticket_id: &str,
    ) -> Result<Vec<WriteTicketPartRecord>> {
        self.backend
            .query(
                "SELECT part_number, admitted_size, body_digest, state, etag
                 FROM cache_write_ticket_parts WHERE ticket_id = ?1 ORDER BY part_number",
                &vals![ticket_id],
            )
            .await?
            .iter()
            .map(row_to_write_ticket_part)
            .collect()
    }

    /// Durably records cache multipart completion intent before backend mutation.
    ///
    /// # Errors
    ///
    /// Returns an error unless the ticket is active, unexpired, fully uploaded,
    /// and owns exactly the contiguous confirmed part set `1..=N`.
    pub async fn begin_cache_multipart_completion(
        &self,
        ticket_id: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<CacheWriteTicketRecord> {
        let complete_expires_at = now.saturating_add(CACHE_MULTIPART_REQUEST_TTL_SECS);
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE cache_write_tickets SET state = 'completing',
                   resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state = 'active' AND active_cache_slot = 1
                   AND upload_kind = 'multipart' AND expires_at > ?3
                   AND uploaded_size = declared_size
                   AND NOT EXISTS (SELECT 1 FROM cache_multipart_uploads upload
                     WHERE upload.ticket_id = cache_write_tickets.ticket_id
                       AND upload.state NOT IN ('ready', 'completing'))
                   AND NOT EXISTS (SELECT 1 FROM cache_write_ticket_parts part
                     WHERE part.ticket_id = cache_write_tickets.ticket_id
                       AND part.state <> 'confirmed')
                   AND declared_size = (SELECT COALESCE(SUM(part.admitted_size), 0)
                     FROM cache_write_ticket_parts part
                     WHERE part.ticket_id = cache_write_tickets.ticket_id)
                   AND 1 = (SELECT COALESCE(MIN(part.part_number), 0)
                     FROM cache_write_ticket_parts part
                     WHERE part.ticket_id = cache_write_tickets.ticket_id)
                   AND (SELECT COUNT(*) FROM cache_write_ticket_parts part
                     WHERE part.ticket_id = cache_write_tickets.ticket_id)
                     = (SELECT COALESCE(MAX(part.part_number), 0)
                     FROM cache_write_ticket_parts part
                     WHERE part.ticket_id = cache_write_tickets.ticket_id)",
                    vals![ticket_id, expected_version, now],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_multipart_uploads
                     SET state = 'completing',
                         complete_dispatched_at = COALESCE(complete_dispatched_at, ?2),
                         complete_expires_at = COALESCE(complete_expires_at, ?3),
                         complete_closed_at = NULL,
                         resource_version = resource_version + 1
                     WHERE ticket_id = ?1 AND state = 'ready'
                       AND declared_parts_bytes = declared_size",
                    vals![ticket_id, now, complete_expires_at],
                )
                .unchecked(),
            ])
            .await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("completing cache ticket disappeared")
    }

    /// Resolves a live ticket only while every pinned topology identity matches.
    ///
    /// Callers may opt into a completing multipart ticket when replaying its
    /// immutable part set or deterministic provider completion. Other write
    /// paths continue to require `active`.
    ///
    /// # Errors
    ///
    /// Returns an error for expiry, retarget, credential rotation, path mismatch,
    /// stale inventory, or database failure.
    pub async fn validate_cache_write_ticket(
        &self,
        ticket_id: &str,
        cache_id: i64,
        object_key: &str,
        now: i64,
        allow_completing_multipart: bool,
    ) -> Result<CacheWriteTicketRecord> {
        if is_replication_cache_write_ticket_id(ticket_id) {
            bail!("replication write ticket cannot be used for client uploads");
        }
        let row = self
            .backend
            .query_opt(
                "SELECT ticket.ticket_id, ticket.cache_id, ticket.object_key,
                        ticket.declared_size, ticket.observed_final_size,
                        ticket.uploaded_size, ticket.upload_kind, ticket.placement_id,
                        ticket.placement_resource_version,
                        ticket.placement_write_spec_version,
                        ticket.binding_id, ticket.binding_resource_version,
                        ticket.binding_write_revision,
                        ticket.write_credential_purpose,
                        ticket.write_credential_generation,
                        ticket.presign_credential_purpose,
                        ticket.presign_credential_generation,
                        ticket.starting_inventory_generation,
                        ticket.covered_inventory_generation,
                        ticket.backend_upload_id, ticket.state,
                        ticket.expires_at, ticket.resource_version,
                        ticket.prior_object_size, ticket.prior_object_hash,
                        ticket.prior_object_etag, ticket.intended_object_hash
                 FROM cache_write_tickets ticket
                 JOIN surface_placement_effective placement
                   ON placement.id = ticket.placement_id
                  AND placement.cache_id = ticket.cache_id
                 JOIN bindings binding
                   ON binding.id = ticket.binding_id
                 JOIN binding_credential_revisions credential
                   ON credential.binding_id = ticket.binding_id
                  AND credential.purpose = ticket.write_credential_purpose
                  AND credential.generation = ticket.write_credential_generation
                 LEFT JOIN binding_credential_revisions presign
                   ON presign.binding_id = ticket.binding_id
                  AND presign.purpose = ticket.presign_credential_purpose
                  AND presign.generation = ticket.presign_credential_generation
                 JOIN cache_gc_state state ON state.cache_id = ticket.cache_id
                 WHERE ticket.ticket_id = ?1 AND ticket.cache_id = ?2
                   AND ticket.object_key = ?3
                   AND (ticket.state = 'active' OR (?5 = 1
                     AND ticket.upload_kind = 'multipart'
                     AND ticket.state = 'completing'))
                   AND ticket.active_cache_slot = 1 AND ticket.expires_at > ?4
                   AND placement.resource_version = ticket.placement_resource_version
                   AND placement.write_spec_version = ticket.placement_write_spec_version
                   AND placement.binding_id = ticket.binding_id
                   AND placement.authority_observed_binding_write_revision
                     = ticket.binding_write_revision
                   AND placement.effective_write_enabled = 1
                   AND binding.resource_version = ticket.binding_resource_version
                   AND credential.validation_state = 'valid'
                   AND (ticket.presign_credential_generation IS NULL
                     OR presign.validation_state = 'valid')
                   AND state.inventory_generation
                     >= ticket.starting_inventory_generation",
                &vals![
                    ticket_id,
                    cache_id,
                    object_key,
                    now,
                    allow_completing_multipart
                ],
            )
            .await?
            .context("cache write ticket is stale, expired, or retargeted")?;
        row_to_cache_write_ticket(&row)
    }

    /// Finalizes a write as an uncovered durable inventory delta.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/expired ticket, changed physical identity,
    /// invalid immutable credential revision, or database failure.
    pub async fn complete_cache_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<()> {
        self.backend
            .checked_batch(&Self::complete_cache_write_ticket_statements(
                ticket_id,
                expected_version,
                now,
            )?)
            .await
    }

    /// Builds the existing ticket settlement and cache epoch transaction.
    ///
    /// Callers append these statements to a larger checked transaction when
    /// logical upload completion must share its atomic visibility boundary.
    ///
    /// # Errors
    /// Returns an error for an invalid ticket, CAS version, or current time.
    pub fn complete_cache_write_ticket_statements(
        ticket_id: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        Self::cache_write_ticket_completion_statements(ticket_id, expected_version, now, false)
    }

    /// Builds accounting settlement for an independently verified DirectUpload final.
    ///
    /// Admission expiry blocks new effects. An exact held-positive final may still
    /// settle its original reservation after expiry; current writer and ticket CAS
    /// remain mandatory. The authority must freshly authenticate every final guard.
    ///
    /// # Errors
    /// Rejects absent retained positives, changed source/owner, invalid CAS or SQL pins.
    pub fn complete_direct_cache_write_ticket_statements(
        record: &crate::db::DirectUploadSessionRecord,
        evidence: &crate::direct_upload::DirectCompletionEvidence,
        deployment: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        evidence.validate_against(&record.admission, deployment)?;
        let crate::db::DirectSqlOwner::Cache { ticket_id, .. } = &record.owner else {
            bail!("direct cache settlement original owner differs");
        };
        anyhow::ensure!(
            matches!(
                record.state,
                crate::direct_upload::DirectSessionState::Promoting
                    | crate::direct_upload::DirectSessionState::StagedVerified
            ) && record.stage_evidence.is_some()
                && record.complete_intent.is_some()
                && record.baselines.len() == record.admission.placements.len(),
            "direct cache settlement positive originals absent"
        );
        Self::cache_write_ticket_completion_statements(ticket_id, expected_version, now, true)
    }

    /// Builds accounting settlement for an independently verified standalone
    /// `NativeDirectUpload` final.
    ///
    /// Mirrors [`Self::complete_direct_cache_write_ticket_statements`] for the
    /// standalone Native journal: once final bytes are verified and the journal
    /// CAS in the same transaction records `state = 'committed'` with matching
    /// verified hash and size, the original cache write ticket may settle even
    /// past `admission.expires_at` and without re-asserting mutable
    /// placement, binding, or credential pins.
    ///
    /// # Errors
    /// Rejects invalid deployment, ticket, hash, size, CAS version, or current time.
    pub fn complete_native_direct_cache_write_ticket_statements(
        deployment: &str,
        ticket_id: &str,
        expected_sha256: &str,
        expected_size: i64,
        expected_version: i64,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        validate_key_bytes(deployment, "deployment id", 128)?;
        validate_key_bytes(ticket_id, "cache write ticket id", 64)?;
        if expected_sha256.len() != 64
            || !expected_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || expected_size < 0
        {
            bail!("native direct cache settlement verified identity is invalid");
        }
        let mut statements = vec![
            Statement::new(
                "UPDATE native_direct_uploads
                 SET resource_version = resource_version
                 WHERE deployment_id = ?1
                   AND session_id = ?2
                   AND state = 'committed'
                   AND verified_sha256 = ?3
                   AND verified_size = ?4",
                vals![deployment, ticket_id, expected_sha256, expected_size],
            )
            .expecting(1),
        ];
        statements.extend(Self::cache_write_ticket_completion_statements(
            ticket_id,
            expected_version,
            now,
            true,
        )?);
        Ok(statements)
    }

    fn cache_write_ticket_completion_statements(
        ticket_id: &str,
        expected_version: i64,
        now: i64,
        held_positive: bool,
    ) -> Result<Vec<CheckedStatement>> {
        validate_key_bytes(ticket_id, "cache write ticket id", 64)?;
        if expected_version <= 0 || now <= 0 {
            bail!("cache write completion metadata is invalid");
        }
        Ok(vec![
            Statement::new(
                "UPDATE cache_write_tickets SET state = 'completed',
                       observed_final_size = CASE WHEN upload_kind = 'single'
                         THEN declared_size ELSE observed_final_size END,
                       quota_state = CASE WHEN quota_state = 'reserved'
                         THEN 'committed' ELSE quota_state END,
                   active_cache_slot = NULL, finished_at = ?3,
                   resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND ((upload_kind = 'single' AND state = 'active')
                     OR (upload_kind = 'multipart' AND state = 'completing'))
                   AND active_cache_slot = 1
                   AND upload_kind <> 'presigned'
                   AND (upload_kind = 'single' OR (upload_kind = 'multipart'
                     AND observed_final_size = declared_size
                     AND uploaded_size = declared_size
                     AND NOT EXISTS (SELECT 1 FROM cache_multipart_uploads upload
                       WHERE upload.ticket_id = cache_write_tickets.ticket_id
                         AND upload.state NOT IN ('completing', 'completed'))
                     AND NOT EXISTS (SELECT 1 FROM cache_write_ticket_parts part
                       WHERE part.ticket_id = cache_write_tickets.ticket_id
                         AND part.state <> 'confirmed')
                     AND declared_size = (SELECT COALESCE(SUM(part.admitted_size), 0)
                       FROM cache_write_ticket_parts part
                       WHERE part.ticket_id = cache_write_tickets.ticket_id
                         AND part.state = 'confirmed')))
                   AND (?4 = 1 OR expires_at > ?3)
                   AND EXISTS (SELECT 1 FROM surface_placement_effective placement
                     JOIN bindings binding
                       ON binding.id = placement.binding_id
                     JOIN binding_credential_revisions credential
                       ON credential.binding_id = binding.id
                      AND credential.purpose
                        = cache_write_tickets.write_credential_purpose
                      AND credential.generation
                        = cache_write_tickets.write_credential_generation
                     WHERE placement.id = cache_write_tickets.placement_id
                       AND placement.cache_id = cache_write_tickets.cache_id
                       AND placement.binding_id
                         = cache_write_tickets.binding_id
                       AND (?4 = 1 OR (
                         placement.resource_version
                           = cache_write_tickets.placement_resource_version
                         AND placement.write_spec_version
                           = cache_write_tickets.placement_write_spec_version
                         AND placement.authority_observed_binding_write_revision
                           = cache_write_tickets.binding_write_revision
                         AND binding.resource_version
                           = cache_write_tickets.binding_resource_version
                         AND credential.validation_state = 'valid')))",
                vals![ticket_id, expected_version, now, i64::from(held_positive)],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_multipart_uploads
                 SET state = 'completed',
                     settled_at = COALESCE(settled_at, ?2),
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND state = 'completing'",
                vals![ticket_id, now],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_location_quota_charges
                   (cache_id, placement_id, object_key, org_id, charged_bytes, updated_at)
                 SELECT cache_id, placement_id, object_key, quota_org_id,
                        COALESCE(observed_final_size, declared_size), ?2
                 FROM cache_write_tickets
                 WHERE ticket_id = ?1 AND state = 'completed' AND finished_at = ?2
                   AND quota_org_id IS NOT NULL
                 ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                   org_id = excluded.org_id,
                   charged_bytes = excluded.charged_bytes,
                   updated_at = excluded.updated_at",
                vals![ticket_id, now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_gc_state SET epoch = epoch + 1,
                       epoch_owner_token = ?1, resource_version = resource_version + 1
                     WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                       WHERE ticket_id = ?1 AND state = 'completed'
                         AND finished_at = ?2)",
                vals![ticket_id, now],
            )
            .expecting(1),
            record_ticket_completed_attempt_statement(ticket_id),
            delete_replication_copy_record_statement(ticket_id),
        ])
    }

    /// Releases a ticket after a backend-confirmed abort or pre-write failure.
    ///
    /// For multipart tickets backed by `cache_multipart_uploads`, refuses while
    /// a provider session or in-flight `create_multipart` request (within its
    /// signed expiry plus [`CACHE_GC_CLOCK_SKEW_SECS`]) may still exist unless
    /// the upload row is already settled (`CACHE-38`, `CACHE-39`).
    ///
    /// # Errors
    ///
    /// Returns an error for stale state, an unsettled multipart upload row, an
    /// in-flight create request within its expiry+skew window, or database
    /// failure.
    pub async fn abort_cache_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        state: &str,
        now: i64,
    ) -> Result<()> {
        let mut statements =
            Self::abort_cache_write_ticket_statements(ticket_id, expected_version, state, now)?;
        statements.insert(
            0,
            Statement::new(
                "UPDATE cache_write_tickets SET resource_version = resource_version
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                     WHERE session.cache_ticket_id = cache_write_tickets.ticket_id
                       AND session.state NOT IN ('committed', 'aborted'))
                   AND NOT (
                     upload_kind = 'multipart'
                     AND backend_upload_id IS NULL
                     AND backend_create_expires_at IS NOT NULL
                     AND backend_create_expires_at + ?4 > ?3
                   )
                   AND (upload_kind <> 'multipart' OR NOT EXISTS (
                     SELECT 1 FROM cache_multipart_uploads upload
                     WHERE upload.ticket_id = cache_write_tickets.ticket_id
                       AND upload.state NOT IN ('aborted', 'completed', 'leaked')
                       AND NOT (
                         upload.backend_upload_id IS NULL
                         AND upload.state IN ('creating', 'aborting')
                         AND (upload.create_dispatched_at IS NULL
                           OR upload.create_closed_at IS NOT NULL
                           OR (upload.create_expires_at IS NOT NULL
                             AND upload.create_expires_at + ?4 <= ?3))
                       )
                   ))",
                vals![ticket_id, expected_version, now, CACHE_GC_CLOCK_SKEW_SECS],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "UPDATE cache_multipart_uploads
                 SET state = 'aborted',
                     create_closed_at = CASE
                       WHEN create_dispatched_at IS NOT NULL AND create_closed_at IS NULL
                       THEN ?2 ELSE create_closed_at END,
                     settled_at = ?2,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1
                   AND backend_upload_id IS NULL
                   AND state IN ('creating', 'aborting')
                   AND (create_dispatched_at IS NULL
                     OR create_closed_at IS NOT NULL
                     OR (create_expires_at IS NOT NULL
                       AND create_expires_at + ?3 <= ?2))",
                vals![ticket_id, now, CACHE_GC_CLOCK_SKEW_SECS],
            )
            .unchecked(),
        );
        self.backend.checked_batch(&statements).await
    }

    /// Builds quota release for an independently settled direct cache abort.
    ///
    /// The caller must atomically retain the authenticated terminal receipt.
    /// Ordinary failure recovery uses the guarded asynchronous wrapper above.
    ///
    /// # Errors
    /// Returns an error for an invalid terminal state.
    pub fn abort_cache_write_ticket_statements(
        ticket_id: &str,
        expected_version: i64,
        state: &str,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        if !matches!(state, "aborted" | "failed") {
            bail!("cache write terminal state is invalid");
        }
        Ok(vec![
            Statement::new(
                "UPDATE org_usage
                     SET used_bytes = CASE
                           WHEN used_bytes - (SELECT quota_delta_bytes
                             FROM cache_write_tickets WHERE ticket_id = ?1) < 0
                           THEN 0 ELSE used_bytes - (SELECT quota_delta_bytes
                             FROM cache_write_tickets WHERE ticket_id = ?1) END,
                         object_count = CASE
                           WHEN object_count - (SELECT quota_delta_objects
                             FROM cache_write_tickets WHERE ticket_id = ?1) < 0
                           THEN 0 ELSE object_count - (SELECT quota_delta_objects
                             FROM cache_write_tickets WHERE ticket_id = ?1) END,
                         updated_at = ?4
                     WHERE org_id = (SELECT quota_org_id FROM cache_write_tickets
                       WHERE ticket_id = ?1 AND resource_version = ?2
                         AND state IN ('observing', 'active') AND quota_state = 'reserved')",
                vals![ticket_id, expected_version, state, now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_write_tickets SET state = ?3,
                   quota_state = CASE WHEN quota_state IN ('pending', 'reserved')
                     THEN 'released' ELSE quota_state END,
                   active_cache_slot = NULL, finished_at = ?4,
                   resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state IN ('observing', 'active') AND active_cache_slot = 1",
                vals![ticket_id, expected_version, state, now],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?1,
                     resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = ?3
                     AND resource_version = ?2 + 1)",
                vals![ticket_id, expected_version, state],
            )
            .expecting(1),
            delete_replication_copy_record_statement(ticket_id),
        ])
    }

    /// Builds quota and slot release statements for background reaping of an
    /// abandoned direct cache upload, including tickets left in `completing`.
    ///
    /// The caller must fence the owning `direct_upload_sessions` or
    /// `native_direct_uploads` row in the same checked batch.
    pub(crate) fn reap_cache_write_ticket_statements(
        ticket_id: &str,
        expected_version: i64,
        now: i64,
    ) -> Vec<CheckedStatement> {
        vec![
            Statement::new(
                "UPDATE org_usage
                     SET used_bytes = CASE
                           WHEN used_bytes - (SELECT quota_delta_bytes
                             FROM cache_write_tickets WHERE ticket_id = ?1) < 0
                           THEN 0 ELSE used_bytes - (SELECT quota_delta_bytes
                             FROM cache_write_tickets WHERE ticket_id = ?1) END,
                         object_count = CASE
                           WHEN object_count - (SELECT quota_delta_objects
                             FROM cache_write_tickets WHERE ticket_id = ?1) < 0
                           THEN 0 ELSE object_count - (SELECT quota_delta_objects
                             FROM cache_write_tickets WHERE ticket_id = ?1) END,
                         updated_at = ?3
                     WHERE org_id = (SELECT quota_org_id FROM cache_write_tickets
                       WHERE ticket_id = ?1 AND resource_version = ?2
                         AND state IN ('observing', 'active', 'completing')
                         AND quota_state = 'reserved')",
                vals![ticket_id, expected_version, now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_write_tickets SET state = 'aborted',
                   quota_state = CASE WHEN quota_state IN ('pending', 'reserved')
                     THEN 'released' ELSE quota_state END,
                   active_cache_slot = NULL, finished_at = ?3,
                   resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state IN ('observing', 'active', 'completing')
                   AND active_cache_slot = 1",
                vals![ticket_id, expected_version, now],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?1,
                     resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = 'aborted'
                     AND resource_version = ?2 + 1)",
                vals![ticket_id, expected_version],
            )
            .expecting(1),
            delete_replication_copy_record_statement(ticket_id),
        ]
    }

    /// Acquires a destination `cache_write_tickets` fence for placement replication.
    ///
    /// Unlike client writes, replication targets a non-authoritative destination
    /// placement that is being populated before becoming selectable. When the
    /// destination binding has a validated write revision, this inserts an active
    /// `cache_write_tickets` row pinned to that placement, fences against active
    /// `object_deletion_jobs` for the same key, and reserves `org_usage` quota.
    /// Returns active `(referrer_store_hash, referenced_store_hash)` dependency
    /// edges for `cache_id` so replication can copy `.narinfo` metadata in
    /// references-first topological order.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn cache_object_reference_edges(
        &self,
        cache_id: i64,
    ) -> Result<Vec<(String, String)>> {
        let rows = self
            .backend
            .query(
                "SELECT referrer.store_hash, ref_edge.referenced_store_hash
                 FROM cache_object_references ref_edge
                 JOIN cache_objects referrer
                   ON referrer.id = ref_edge.cache_object_id
                  AND referrer.cache_id = ref_edge.cache_id
                 WHERE ref_edge.cache_id = ?1
                   AND referrer.lifecycle_state = 'active'",
                &vals![cache_id],
            )
            .await?;
        let mut edges = Vec::with_capacity(rows.len());
        for row in rows {
            edges.push((row.get::<String>(0)?, row.get::<String>(1)?));
        }
        Ok(edges)
    }

    /// Returns active catalogued `(nar_object_key, referenced_narinfo_keys)`
    /// dependencies for `store_hash` in `cache_id`, when the store path is
    /// already catalogued in `cache_objects`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn cache_narinfo_dependencies(
        &self,
        cache_id: i64,
        store_hash: &str,
    ) -> Result<Option<(String, Vec<String>)>> {
        let Some(nar_row) = self
            .backend
            .query_opt(
                "SELECT object.id, nar.object_key
                 FROM cache_objects object
                 JOIN surface_objects nar
                   ON nar.id = object.nar_surface_object_id
                  AND nar.cache_id = object.cache_id
                 WHERE object.cache_id = ?1
                   AND object.store_hash = ?2
                   AND object.lifecycle_state = 'active'",
                &vals![cache_id, store_hash],
            )
            .await?
        else {
            return Ok(None);
        };
        let cache_object_id: i64 = nar_row.get(0)?;
        let nar_key: String = nar_row.get(1)?;
        let ref_rows = self
            .backend
            .query(
                "SELECT referenced_store_hash
                 FROM cache_object_references
                 WHERE cache_id = ?1 AND cache_object_id = ?2
                 ORDER BY referenced_store_hash",
                &vals![cache_id, cache_object_id],
            )
            .await?;
        let mut refs = Vec::with_capacity(ref_rows.len());
        for row in ref_rows {
            let referenced_hash: String = row.get(0)?;
            if referenced_hash != store_hash {
                refs.push(format!("{referenced_hash}.narinfo"));
            }
        }
        Ok(Some((nar_key, refs)))
    }

    /// Returns object keys already known present in SQL on `placement_id` for
    /// `cache_id` (either `object_placements.state = 'present'` or an uncovered
    /// completed write ticket on the same placement).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn cache_placement_known_present_keys(
        &self,
        cache_id: i64,
        placement_id: i64,
    ) -> Result<BTreeSet<String>> {
        let rows = self
            .backend
            .query(
                "SELECT object.object_key
                 FROM object_placements presence
                 JOIN surface_objects object
                   ON object.id = presence.surface_object_id
                  AND object.cache_id = presence.cache_id
                 WHERE presence.cache_id = ?1
                   AND presence.placement_id = ?2
                   AND presence.state = 'present'
                 UNION
                 SELECT ticket.object_key
                 FROM cache_write_tickets ticket
                 WHERE ticket.cache_id = ?1
                   AND ticket.placement_id = ?2
                   AND ((ticket.state = 'completed'
                         AND ticket.covered_inventory_generation IS NULL)
                     OR (ticket.upload_kind = 'presigned'
                         AND ticket.state = 'active'
                         AND ticket.direct_upload_acknowledged_at IS NOT NULL))",
                &vals![cache_id, placement_id],
            )
            .await?;
        let mut keys = BTreeSet::new();
        for row in rows {
            keys.insert(row.get::<String>(0)?);
        }
        Ok(keys)
    }

    /// Reads the active replication-copy record coupled to `ticket_id`, if any
    /// (`CACHE-31`, `CACHE-36`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted JSON.
    pub async fn cache_replication_copy_record(
        &self,
        ticket_id: &str,
    ) -> Result<Option<CacheReplicationCopyRecord>> {
        let key = cache_replication_copy_config_key(ticket_id);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(None);
        };
        let record: CacheReplicationCopyRecord =
            serde_json::from_str(&raw).context("decoding cache replication copy record")?;
        Ok(Some(record))
    }

    /// Creates one active replication write ticket on a destination placement
    /// while fencing against active deletion jobs, enforcing `.narinfo`
    /// destination dependency presence (`CACHE-32`), reserving org quota, and
    /// optionally persisting a coupled active copy record (`CACHE-31`, `CACHE-36`).
    ///
    /// Fails closed when the destination placement lacks a valid write revision,
    /// valid credential, or GC state, or when any required `.narinfo` NAR
    /// archive or referenced `.narinfo` dependency is missing or actively
    /// deleting on the destination placement. When the destination placement
    /// already has a `present` copy of `object_key`, only the positive byte
    /// delta above the existing present size is reserved so overwrites are
    /// never double-charged.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity, an active deletion job or
    /// unsettled deletion receipt overlapping the key or its dependencies,
    /// missing destination `.narinfo` dependencies, missing destination write
    /// revision or GC state, quota exhaustion, stale placement topology, or
    /// database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_cache_replication_write_ticket(
        &self,
        ticket_id: &str,
        cache_id: i64,
        placement_id: i64,
        expected_placement_resource_version: i64,
        object_key: &str,
        declared_size: i64,
        quota_org_id: Option<i64>,
        quota_delta_bytes: i64,
        quota_delta_objects: i64,
        expires_at: i64,
        now: i64,
        intended_object_hash: Option<&str>,
        nar_object_key: Option<&str>,
        referenced_narinfo_keys: &[String],
        copy_context: Option<&CacheReplicationCopyContext>,
    ) -> Result<CacheWriteTicketRecord> {
        validate_stable_key(ticket_id, "cache replication write ticket id")?;
        if !is_replication_cache_write_ticket_id(ticket_id) {
            bail!(
                "cache replication write ticket id must use the '{CACHE_REPLICATION_WRITE_TICKET_PREFIX}' prefix"
            );
        }
        validate_write_identities(None, intended_object_hash)?;
        if cache_id <= 0
            || placement_id <= 0
            || expected_placement_resource_version <= 0
            || object_key.is_empty()
            || declared_size < 0
            || quota_delta_bytes < 0
            || quota_delta_objects < 0
            || (quota_org_id.is_none() && (quota_delta_bytes != 0 || quota_delta_objects != 0))
            || expires_at <= now
        {
            bail!("cache replication write ticket input is invalid");
        }
        if let Some(ctx) = copy_context
            && (ctx.operation_id.trim().is_empty() || ctx.source_placement_id <= 0)
        {
            bail!("cache replication copy context is invalid");
        }

        let mut required_keys = BTreeSet::<String>::new();
        if let Some(nar_key) = nar_object_key {
            if nar_key.is_empty() {
                bail!("cache replication write ticket NAR dependency key is empty");
            }
            required_keys.insert(nar_key.to_string());
        }
        for ref_key in referenced_narinfo_keys {
            if ref_key.is_empty() {
                bail!("cache replication write ticket referenced narinfo key is empty");
            }
            if ref_key.as_str() != object_key {
                required_keys.insert(ref_key.clone());
            }
        }
        if let Some(store_hash) = object_key.strip_suffix(".narinfo")
            && !store_hash.contains('/')
            && let Some((catalog_nar_key, catalog_refs)) = self
                .cache_narinfo_dependencies(cache_id, store_hash)
                .await?
        {
            required_keys.insert(catalog_nar_key);
            for ref_key in catalog_refs {
                if ref_key.as_str() != object_key {
                    required_keys.insert(ref_key);
                }
            }
        }

        let deletion_active = self
            .backend
            .query_opt(
                "SELECT 1 FROM object_deletion_jobs job
                 JOIN surface_objects object
                   ON object.id = job.surface_object_id
                  AND object.cache_id = job.cache_id
                 WHERE job.cache_id = ?1 AND job.active_slot = 1
                   AND object.object_key = ?2",
                &vals![cache_id, object_key],
            )
            .await?
            .is_some();
        if deletion_active {
            bail!("cache replication destination key has an active deletion job");
        }
        let Some(write_pin) = self
            .backend
            .query_opt(
                "SELECT revision.revision, revision.write_credential_generation
                 FROM surface_placements placement
                 JOIN binding_write_state write_state
                   ON write_state.binding_id = placement.binding_id
                 JOIN binding_write_revisions revision
                   ON revision.binding_id = write_state.binding_id
                  AND revision.revision = write_state.current_write_revision
                 JOIN binding_credential_revisions credential
                   ON credential.binding_id = revision.binding_id
                  AND credential.purpose = revision.write_credential_purpose
                  AND credential.generation = revision.write_credential_generation
                 JOIN cache_gc_state gc_state ON gc_state.cache_id = placement.cache_id
                 WHERE placement.id = ?1 AND placement.cache_id = ?2
                   AND placement.resource_version = ?3
                   AND placement.desired_state <> 'offline'
                   AND credential.validation_state = 'valid'",
                &vals![placement_id, cache_id, expected_placement_resource_version],
            )
            .await?
        else {
            bail!(
                "cache replication destination placement lacks a validated write revision or GC state"
            );
        };
        let binding_write_revision: i64 = write_pin.get(0)?;
        let write_credential_generation: i64 = write_pin.get(1)?;

        // Subtract any already-present size on this destination placement so
        // overwriting an existing key never double-charges `org_usage`.
        let existing_present = self
            .backend
            .query_opt(
                "SELECT COALESCE(op.observed_size, so.size, 0),
                        COALESCE(op.observed_hash, so.content_hash),
                        op.etag
                 FROM object_placements op
                 JOIN surface_objects so
                   ON so.id = op.surface_object_id
                  AND so.cache_id = op.cache_id
                 WHERE op.cache_id = ?1
                   AND op.placement_id = ?2
                   AND so.object_key = ?3
                   AND op.state = 'present'
                 LIMIT 1",
                &vals![cache_id, placement_id, object_key],
            )
            .await?;
        let (existing_present_size, prior_object_size, prior_object_hash, prior_object_etag) =
            if let Some(row) = existing_present {
                let size = row.get::<i64>(0)?.max(0);
                let hash: Option<String> = row.get(1)?;
                let etag: Option<String> = row.get(2)?;
                if size > 0
                    && let Some(hash) = hash
                {
                    (size, Some(size), Some(hash), etag)
                } else {
                    (size, None, None, None)
                }
            } else {
                (0, None, None, None)
            };
        let net_quota_delta_bytes = if quota_org_id.is_some() {
            quota_delta_bytes.saturating_sub(existing_present_size)
        } else {
            0
        };

        // Reserve `org_usage` first (`org_usage` < `state` < guarded tickets).
        let mut statements = quota_reservation_statements(
            quota_org_id,
            net_quota_delta_bytes,
            quota_delta_objects,
            now,
        );
        statements.push(CheckedStatement::exact(
            "UPDATE cache_gc_state
             SET epoch = epoch + 1,
                 epoch_owner_token = ?2,
                 resource_version = resource_version + 1
             WHERE cache_id = ?1",
            vals![cache_id, ticket_id],
            1,
        ));

        let mut insert_sql = String::from(
            "INSERT INTO cache_write_tickets
                 (ticket_id, cache_id, object_key, declared_size, upload_kind, placement_id,
                  prior_object_size, prior_object_hash, prior_object_etag, intended_object_hash,
                  placement_resource_version, placement_write_spec_version,
                  binding_id, binding_resource_version,
                  binding_write_revision, write_credential_purpose,
                  write_credential_generation, starting_inventory_generation,
                  quota_org_id, quota_delta_bytes, quota_delta_objects, quota_state,
                  state, active_cache_slot, expires_at, created_at)
                 SELECT ?1, ?2, ?4, ?11, 'single', placement.id, ?15, ?16, ?17, ?18,
                        placement.resource_version, placement.write_spec_version,
                        binding.id, binding.resource_version, revision.revision,
                        revision.write_credential_purpose,
                        revision.write_credential_generation,
                        state.inventory_generation, ?6, ?7, ?8,
                        CASE WHEN CAST(?6 AS BIGINT) IS NULL THEN 'none' ELSE 'reserved' END,
                        'active', 1, ?9, ?10
                 FROM surface_placements placement
                 JOIN bindings binding
                   ON binding.id = placement.binding_id
                 JOIN binding_write_revisions revision
                   ON revision.binding_id = binding.id
                  AND revision.revision = ?13
                 JOIN binding_credential_revisions credential
                   ON credential.binding_id = revision.binding_id
                  AND credential.purpose = revision.write_credential_purpose
                  AND credential.generation = ?14
                 JOIN cache_gc_state state ON state.cache_id = placement.cache_id
                 WHERE placement.id = ?3 AND placement.cache_id = ?2
                   AND placement.resource_version = ?12
                   AND placement.desired_state <> 'offline'
                   AND credential.validation_state = 'valid'
                   AND EXISTS (SELECT 1 FROM binary_caches owner
                     LEFT JOIN orgs org ON org.id = owner.org_id
                     WHERE owner.id = ?2
                       AND (owner.org_id IS NULL OR org.deleted_at IS NULL)
                       AND (owner.org_id = ?6
                         OR (owner.org_id IS NULL AND CAST(?6 AS BIGINT) IS NULL)))
                   AND NOT EXISTS (SELECT 1 FROM surface_write_authorities auth
                     WHERE auth.cache_id = ?2
                       AND auth.reconciliation_state <> 'ready')
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                     JOIN surface_objects object
                       ON object.id = job.surface_object_id
                      AND object.cache_id = job.cache_id
                     WHERE job.cache_id = ?2 AND job.active_slot = 1
                       AND object.object_key = ?4)
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.cache_id = ?2
                       AND receipt.object_key = ?4
                       AND (receipt.state IN ('requested', 'responded')
                         OR (receipt.settled_at IS NULL
                           AND receipt.settlement_expires_at IS NOT NULL
                           AND receipt.settlement_expires_at > ?10)))",
        );
        let mut insert_values = vals![
            ticket_id,
            cache_id,
            placement_id,
            object_key,
            "single",
            quota_org_id,
            net_quota_delta_bytes,
            quota_delta_objects,
            expires_at,
            now,
            declared_size,
            expected_placement_resource_version,
            binding_write_revision,
            write_credential_generation,
            prior_object_size,
            prior_object_hash,
            prior_object_etag,
            intended_object_hash
        ];
        // CACHE-32: enforce destination NAR archive and declared/catalogued
        // `References` presence (and absence of active/unsettled deletions) in
        // SQL before admitting a replicated `.narinfo` write ticket.
        for (offset, dep_key) in required_keys.into_iter().enumerate() {
            let param = 19 + offset;
            insert_sql.push_str(&format!(
                " AND (
                     EXISTS (SELECT 1 FROM object_placements presence
                       JOIN surface_objects dep_object
                         ON dep_object.id = presence.surface_object_id
                        AND dep_object.cache_id = presence.cache_id
                       WHERE presence.cache_id = ?2
                         AND presence.placement_id = ?3
                         AND dep_object.object_key = ?{param}
                         AND presence.state = 'present')
                     OR EXISTS (SELECT 1 FROM cache_write_tickets completed_ticket
                       WHERE completed_ticket.cache_id = ?2
                         AND completed_ticket.placement_id = ?3
                         AND completed_ticket.object_key = ?{param}
                         AND ((completed_ticket.state = 'completed'
                               AND completed_ticket.covered_inventory_generation IS NULL)
                           OR (completed_ticket.upload_kind = 'presigned'
                               AND completed_ticket.state = 'active'
                               AND completed_ticket.direct_upload_acknowledged_at IS NOT NULL)))
                   )
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs dep_job
                     JOIN surface_objects dep_object
                       ON dep_object.id = dep_job.surface_object_id
                      AND dep_object.cache_id = dep_job.cache_id
                     WHERE dep_job.cache_id = ?2 AND dep_job.active_slot = 1
                       AND dep_object.object_key = ?{param})
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts dep_receipt
                     WHERE dep_receipt.cache_id = ?2
                       AND dep_receipt.object_key = ?{param}
                       AND (dep_receipt.state IN ('requested', 'responded')
                         OR (dep_receipt.settled_at IS NULL
                           AND dep_receipt.settlement_expires_at IS NOT NULL
                           AND dep_receipt.settlement_expires_at > ?10)))"
            ));
            insert_values.push(crate::value::Value::Text(dep_key));
        }

        statements.push(Statement::new(insert_sql, insert_values).expecting(1));
        if let Some(ctx) = copy_context {
            let copy_record = CacheReplicationCopyRecord {
                ticket_id: ticket_id.to_string(),
                cache_id,
                source_placement_id: ctx.source_placement_id,
                destination_placement_id: placement_id,
                object_key: object_key.to_string(),
                operation_id: ctx.operation_id.clone(),
                declared_size,
                intended_object_hash: intended_object_hash.map(ToString::to_string),
                source_expected_etag: ctx.source_expected_etag.clone(),
                started_at: now,
            };
            let encoded = serde_json::to_string(&copy_record)
                .context("encoding cache replication copy record")?;
            statements.push(
                Statement::new(
                    "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
                     ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                    vals![cache_replication_copy_config_key(ticket_id), encoded],
                )
                .unchecked(),
            );
        }
        self.backend.checked_batch(&statements).await?;
        self.cache_write_ticket(ticket_id)
            .await?
            .context("created cache replication write ticket disappeared")
    }

    /// Commits a replication write ticket, reconciles observed byte delta in
    /// `org_usage` against `org_quotas`, and advances `cache_gc_state.epoch`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid size, quota exhaustion when observed size
    /// exceeds the reserved size, stale ticket state, or database failure.
    pub async fn complete_cache_replication_write_ticket(
        &self,
        ticket_id: &str,
        expected_version: i64,
        observed_size: i64,
        now: i64,
    ) -> Result<()> {
        if !is_replication_cache_write_ticket_id(ticket_id) {
            bail!(
                "cache replication write ticket id must use the '{CACHE_REPLICATION_WRITE_TICKET_PREFIX}' prefix"
            );
        }
        if observed_size < 0 {
            bail!("replicated cache object size is negative");
        }
        let ticket_quota = self
            .backend
            .query_opt(
                "SELECT quota_org_id, quota_state, quota_delta_bytes,
                        COALESCE(prior_object_size, 0)
                 FROM cache_write_tickets
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state = 'active' AND active_cache_slot = 1",
                &vals![ticket_id, expected_version],
            )
            .await?
            .context("cache replication write ticket is missing or stale")?;
        let quota_org_id: Option<i64> = ticket_quota.get(0)?;
        let quota_state: String = ticket_quota.get(1)?;
        let reserved_bytes: i64 = ticket_quota.get(2)?;
        let prior_size: i64 = ticket_quota.get(3)?;
        let final_delta_bytes = if quota_org_id.is_some() {
            observed_size.saturating_sub(prior_size)
        } else {
            0
        };
        let adjustment_bytes = final_delta_bytes
            .checked_sub(reserved_bytes)
            .context("replicated cache quota delta overflowed")?;

        let mut statements = if quota_state == "reserved" {
            quota_reservation_statements(quota_org_id, adjustment_bytes, 0, now)
        } else {
            Vec::new()
        };
        statements.push(
            Statement::new(
                "UPDATE cache_write_tickets
                 SET state = 'completed',
                     quota_state = CASE WHEN quota_state = 'reserved'
                       THEN 'committed' ELSE quota_state END,
                     quota_delta_bytes = ?5,
                     observed_final_size = ?3,
                     uploaded_size = CASE WHEN ?3 <= declared_size
                       THEN ?3 ELSE declared_size END,
                     active_cache_slot = NULL,
                     finished_at = ?4,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND state = 'active' AND active_cache_slot = 1",
                vals![
                    ticket_id,
                    expected_version,
                    observed_size,
                    now,
                    final_delta_bytes
                ],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "INSERT INTO cache_location_quota_charges
                   (cache_id, placement_id, object_key, org_id, charged_bytes, updated_at)
                 SELECT cache_id, placement_id, object_key, quota_org_id,
                        COALESCE(observed_final_size, declared_size), ?2
                 FROM cache_write_tickets
                 WHERE ticket_id = ?1 AND state = 'completed' AND finished_at = ?2
                   AND quota_org_id IS NOT NULL
                 ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                   org_id = excluded.org_id,
                   charged_bytes = excluded.charged_bytes,
                   updated_at = excluded.updated_at",
                vals![ticket_id, now],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?1,
                     resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = 'completed'
                     AND finished_at = ?2)",
                vals![ticket_id, now],
            )
            .expecting(1),
        );
        statements.push(record_ticket_completed_attempt_statement(ticket_id));
        statements.push(delete_replication_copy_record_statement(ticket_id));
        self.backend.checked_batch(&statements).await
    }

    /// Returns the dedicated cache multipart upload row for `ticket_id`, if one
    /// exists (`CACHE-38`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity, database failure, or malformed data.
    pub async fn cache_multipart_upload(
        &self,
        ticket_id: &str,
    ) -> Result<Option<CacheMultipartUploadRecord>> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        self.backend
            .query_opt(
                "SELECT ticket_id, cache_id, placement_id, object_key, state,
                        backend_upload_id, create_token, create_dispatched_at,
                        create_expires_at, create_closed_at, complete_token,
                        complete_dispatched_at, complete_expires_at,
                        complete_closed_at, declared_size, declared_parts_count,
                        declared_parts_bytes, leaked_bytes, resource_version,
                        created_at, settled_at
                 FROM cache_multipart_uploads
                 WHERE ticket_id = ?1",
                &vals![ticket_id],
            )
            .await?
            .map(|row| row_to_cache_multipart_upload(&row))
            .transpose()
    }

    /// Transitions an unfinished cache multipart upload row into `aborting`
    /// (`CACHE-38`/`CACHE-39`). Idempotent if already `aborting`.
    ///
    /// # Errors
    ///
    /// Returns an error when the row is missing, already terminal, or on
    /// database failure.
    pub async fn begin_cache_multipart_abort(
        &self,
        ticket_id: &str,
    ) -> Result<CacheMultipartUploadRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE cache_multipart_uploads
                 SET state = 'aborting',
                     resource_version = CASE WHEN state = 'aborting'
                       THEN resource_version ELSE resource_version + 1 END
                 WHERE ticket_id = ?1
                   AND state IN ('creating', 'ready', 'completing', 'aborting')",
                vals![ticket_id],
            )
            .expecting(1)])
            .await?;
        self.cache_multipart_upload(ticket_id)
            .await?
            .context("aborting cache multipart upload disappeared")
    }

    /// Closes an in-flight `create_multipart` request once its signed expiry
    /// plus [`CACHE_GC_CLOCK_SKEW_SECS`] has elapsed (`CACHE-39`).
    ///
    /// # Errors
    ///
    /// Returns an error if no create request is open, the expiry+skew bound has
    /// not yet passed, or on database failure.
    pub async fn close_cache_multipart_create_request(
        &self,
        ticket_id: &str,
        now: i64,
    ) -> Result<CacheMultipartUploadRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE cache_multipart_uploads
                 SET create_closed_at = ?2,
                     create_token = NULL,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1
                   AND create_dispatched_at IS NOT NULL
                   AND create_closed_at IS NULL
                   AND create_expires_at IS NOT NULL
                   AND create_expires_at + ?3 <= ?2",
                vals![ticket_id, now, CACHE_GC_CLOCK_SKEW_SECS],
            )
            .expecting(1)])
            .await?;
        self.cache_multipart_upload(ticket_id)
            .await?
            .context("closed-create cache multipart upload disappeared")
    }

    /// Closes an in-flight `complete_multipart` request once its signed expiry
    /// plus [`CACHE_GC_CLOCK_SKEW_SECS`] has elapsed.
    ///
    /// # Errors
    ///
    /// Returns an error if no complete request is open, the expiry+skew bound
    /// has not yet passed, or on database failure.
    pub async fn close_cache_multipart_complete_request(
        &self,
        ticket_id: &str,
        now: i64,
    ) -> Result<CacheMultipartUploadRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE cache_multipart_uploads
                 SET complete_closed_at = ?2,
                     complete_token = NULL,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1
                   AND complete_dispatched_at IS NOT NULL
                   AND complete_closed_at IS NULL
                   AND complete_expires_at IS NOT NULL
                   AND complete_expires_at + ?3 <= ?2",
                vals![ticket_id, now, CACHE_GC_CLOCK_SKEW_SECS],
            )
            .expecting(1)])
            .await?;
        self.cache_multipart_upload(ticket_id)
            .await?
            .context("closed-complete cache multipart upload disappeared")
    }

    /// Marks a cache multipart upload row as `completed` after observing the
    /// assembled object on storage (`CACHE-38`).
    ///
    /// # Errors
    ///
    /// Returns an error when the row is missing or cannot settle as completed.
    pub async fn settle_cache_multipart_completed(
        &self,
        ticket_id: &str,
        now: i64,
    ) -> Result<CacheMultipartUploadRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE cache_multipart_uploads
                 SET state = 'completed',
                     settled_at = COALESCE(settled_at, ?2),
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1
                   AND state IN ('ready', 'completing', 'aborting', 'completed')",
                vals![ticket_id, now],
            )
            .expecting(1)])
            .await?;
        self.cache_multipart_upload(ticket_id)
            .await?
            .context("completed cache multipart upload disappeared")
    }

    /// Confirms a cache multipart abort and atomically releases its write
    /// ticket and quota reservation (`CACHE-38`/`CACHE-39`).
    ///
    /// When a `create_multipart` request was dispatched without attaching a
    /// provider session, confirmation is refused until `create_closed_at` is
    /// stamped or `create_expires_at + CACHE_GC_CLOCK_SKEW_SECS <= now`.
    ///
    /// # Errors
    ///
    /// Returns an error when the create request is still in flight within its
    /// expiry+skew window, the ticket version is stale, or persistence fails.
    pub async fn confirm_cache_multipart_abort(
        &self,
        ticket_id: &str,
        expected_ticket_version: i64,
        ticket_terminal_state: &str,
        now: i64,
    ) -> Result<()> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        if !matches!(ticket_terminal_state, "aborted" | "failed") {
            bail!("cache multipart abort terminal ticket state is invalid");
        }
        let statements = vec![
            Statement::new(
                "UPDATE org_usage
                 SET used_bytes = CASE
                       WHEN used_bytes - (SELECT quota_delta_bytes
                         FROM cache_write_tickets WHERE ticket_id = ?1) < 0
                       THEN 0 ELSE used_bytes - (SELECT quota_delta_bytes
                         FROM cache_write_tickets WHERE ticket_id = ?1) END,
                     object_count = CASE
                       WHEN object_count - (SELECT quota_delta_objects
                         FROM cache_write_tickets WHERE ticket_id = ?1) < 0
                       THEN 0 ELSE object_count - (SELECT quota_delta_objects
                         FROM cache_write_tickets WHERE ticket_id = ?1) END,
                     updated_at = ?3
                 WHERE org_id = (SELECT quota_org_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND resource_version = ?2
                     AND state IN ('observing', 'active', 'completing')
                     AND quota_state = 'reserved')",
                vals![ticket_id, expected_ticket_version, now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_multipart_uploads
                 SET state = 'aborted',
                     create_token = NULL,
                     create_closed_at = CASE
                       WHEN create_dispatched_at IS NOT NULL AND create_closed_at IS NULL
                       THEN ?2 ELSE create_closed_at END,
                     settled_at = ?2,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1
                   AND state IN ('creating', 'ready', 'completing', 'aborting')
                   AND (
                     create_dispatched_at IS NULL
                     OR create_closed_at IS NOT NULL
                     OR (create_expires_at IS NOT NULL
                       AND create_expires_at + ?3 <= ?2)
                   )",
                vals![ticket_id, now, CACHE_GC_CLOCK_SKEW_SECS],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_write_tickets
                 SET state = ?3,
                     quota_state = CASE WHEN quota_state IN ('pending', 'reserved')
                       THEN 'released' ELSE quota_state END,
                     active_cache_slot = NULL,
                     finished_at = ?4,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND upload_kind = 'multipart'
                   AND state IN ('observing', 'active', 'completing')
                   AND active_cache_slot = 1
                   AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                     WHERE session.cache_ticket_id = cache_write_tickets.ticket_id
                       AND session.state NOT IN ('committed', 'aborted'))",
                vals![
                    ticket_id,
                    expected_ticket_version,
                    ticket_terminal_state,
                    now
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?1,
                     resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = ?3
                     AND resource_version = ?2 + 1)",
                vals![ticket_id, expected_ticket_version, ticket_terminal_state],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Gives up an expired cache multipart upload whose provider abort could
    /// not be confirmed, recording a durable leak entry (`cache_gc_leaks`) and
    /// keeping the declared bytes charged while releasing the ticket
    /// (`CACHE-38`/`CACHE-18`).
    ///
    /// Refused unless the ticket has expired (`expires_at <= now`) and any
    /// dispatched create or complete requests are closed or past their
    /// `expires_at + CACHE_GC_CLOCK_SKEW_SECS` deadline.
    ///
    /// # Errors
    ///
    /// Returns an error when the ticket has not expired, a create/complete
    /// request is still open within its skew window, or persistence fails.
    pub async fn give_up_cache_multipart_upload(
        &self,
        ticket_id: &str,
        expected_ticket_version: i64,
        now: i64,
    ) -> Result<CacheMultipartUploadRecord> {
        validate_stable_key(ticket_id, "cache write ticket id")?;
        let statements = vec![
            Statement::new(
                "UPDATE cache_multipart_uploads
                 SET state = 'leaked',
                     leaked_bytes = declared_size,
                     create_token = NULL,
                     create_closed_at = CASE
                       WHEN create_dispatched_at IS NOT NULL AND create_closed_at IS NULL
                       THEN ?2 ELSE create_closed_at END,
                     complete_token = NULL,
                     complete_closed_at = CASE
                       WHEN complete_dispatched_at IS NOT NULL AND complete_closed_at IS NULL
                       THEN ?2 ELSE complete_closed_at END,
                     settled_at = ?2,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1
                   AND state IN ('creating', 'ready', 'completing', 'aborting')
                   AND (create_dispatched_at IS NULL
                     OR create_closed_at IS NOT NULL
                     OR (create_expires_at IS NOT NULL AND create_expires_at + ?3 <= ?2))
                   AND (complete_dispatched_at IS NULL
                     OR complete_closed_at IS NOT NULL
                     OR (complete_expires_at IS NOT NULL AND complete_expires_at + ?3 <= ?2))",
                vals![ticket_id, now, CACHE_GC_CLOCK_SKEW_SECS],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_leaks
                   (cache_id, placement_id, object_key, org_id, job_id,
                    leaked_bytes, reason, recorded_at)
                 SELECT ticket.cache_id, ticket.placement_id, ticket.object_key,
                        ticket.quota_org_id, ticket.ticket_id,
                        ticket.declared_size, 'multipart_abort_unconfirmed', ?2
                 FROM cache_write_tickets ticket
                 WHERE ticket.ticket_id = ?1
                 ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                   org_id = excluded.org_id,
                   job_id = excluded.job_id,
                   leaked_bytes = excluded.leaked_bytes,
                   reason = excluded.reason,
                   recorded_at = excluded.recorded_at",
                vals![ticket_id, now],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_write_tickets
                 SET state = 'completed',
                     quota_state = CASE WHEN quota_state = 'reserved'
                       THEN 'committed' ELSE quota_state END,
                     active_cache_slot = NULL,
                     finished_at = ?3,
                     resource_version = resource_version + 1
                 WHERE ticket_id = ?1 AND resource_version = ?2
                   AND upload_kind = 'multipart'
                   AND state IN ('active', 'completing')
                   AND active_cache_slot = 1
                   AND expires_at <= ?3",
                vals![ticket_id, expected_ticket_version, now],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_location_quota_charges
                   (cache_id, placement_id, object_key, org_id, charged_bytes, updated_at)
                 SELECT cache_id, placement_id, object_key, quota_org_id,
                        declared_size, ?2
                 FROM cache_write_tickets
                 WHERE ticket_id = ?1 AND state = 'completed' AND finished_at = ?2
                   AND quota_org_id IS NOT NULL
                 ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                   org_id = excluded.org_id,
                   charged_bytes = excluded.charged_bytes,
                   updated_at = excluded.updated_at",
                vals![ticket_id, now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1,
                     epoch_owner_token = ?1,
                     resource_version = resource_version + 1
                 WHERE cache_id = (SELECT cache_id FROM cache_write_tickets
                   WHERE ticket_id = ?1 AND state = 'completed'
                     AND finished_at = ?2)",
                vals![ticket_id, now],
            )
            .expecting(1),
            record_ticket_completed_attempt_statement(ticket_id),
        ];
        self.backend.checked_batch(&statements).await?;
        self.cache_multipart_upload(ticket_id)
            .await?
            .context("leaked cache multipart upload disappeared")
    }
}

row_decoder!(fn row_to_cache_multipart_upload -> CacheMultipartUploadRecord {
    ticket_id, cache_id, placement_id, object_key, state, backend_upload_id, create_token,
    create_dispatched_at, create_expires_at, create_closed_at, complete_token,
    complete_dispatched_at, complete_expires_at, complete_closed_at, declared_size,
    declared_parts_count, declared_parts_bytes, leaked_bytes, resource_version,
    created_at, settled_at,
});

row_decoder!(pub(in crate::db) fn row_to_cache_write_ticket(r) -> CacheWriteTicketRecord {
    ticket_id, cache_id, object_key, declared_size, observed_final_size, uploaded_size,
    upload_kind, placement_id, placement_resource_version, placement_write_spec_version,
    binding_id, binding_resource_version, binding_write_revision,
    write_credential_purpose, write_credential_generation, presign_credential_purpose,
    presign_credential_generation, starting_inventory_generation,
    covered_inventory_generation, backend_upload_id, state, expires_at, resource_version,
    prior_object = decode_write_object_identity(&mut r)?,
    intended_object_hash,
});

fn decode_write_object_identity(
    r: &mut crate::db::row_decode::RowReader<'_>,
) -> Result<Option<WriteObjectIdentity>> {
    let size: Option<i64> = r.next()?;
    let sha256: Option<String> = r.next()?;
    let strong_etag: Option<String> = r.next()?;
    match (size, sha256) {
        (None, None) if strong_etag.is_none() => Ok(None),
        (Some(size), Some(sha256)) => Ok(Some(WriteObjectIdentity {
            size,
            sha256,
            strong_etag,
        })),
        _ => bail!("persisted write ticket has an incomplete prior object identity"),
    }
}

row_decoder!(fn row_to_write_ticket_part(r) -> WriteTicketPartRecord {
    part_number = u32::try_from(r.next::<i64>()?)
        .context("multipart part number is outside the u32 range")?,
    admitted_size, body_digest, state, etag,
});

fn validate_part_body_identity(part_number: u32, part_size: i64, body_digest: &str) -> Result<()> {
    if !(1..=10_000).contains(&part_number)
        || part_size <= 0
        || body_digest.len() != 64
        || !body_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("multipart part body identity is invalid");
    }
    Ok(())
}

fn validate_write_identities(
    prior_object: Option<&WriteObjectIdentity>,
    intended_object_hash: Option<&str>,
) -> Result<()> {
    let valid_hash = |hash: &str| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    };
    if prior_object.is_some_and(|identity| identity.size < 0 || !valid_hash(&identity.sha256))
        || intended_object_hash.is_some_and(|hash| !valid_hash(hash))
    {
        bail!("write object identity is invalid");
    }
    Ok(())
}

pub(super) fn require_same_part_body(
    existing: &WriteTicketPartRecord,
    part_size: i64,
    body_digest: &str,
) -> Result<()> {
    if existing.admitted_size != part_size || existing.body_digest != body_digest {
        bail!("multipart part number was already admitted with different bytes");
    }
    Ok(())
}
