//! Operator cancellation of unapplied reviewed GC plans.
//!
//! A planned run is review state only. It holds no registry GC lock, no
//! delete-credential hold, and no tombstone: apply acquires all of those in
//! one transaction. Its frozen placement actions stay `pending` but no worker
//! can claim them, because claims require an `applying` run.
//!
//! Cancellation therefore performs exactly the transition the expiry sweep
//! performs, `planned` to the terminal `aborted` state, and records a distinct
//! reason. Once aborted, apply rejects the run and registry-deletion blockers
//! no longer count it or its never-claimable actions.
//!
//! ```text
//! planned --apply------> applying --finalize--> complete
//!    |
//!    +--expiry sweep---> aborted   (last_error: review expired before apply)
//!    +--cancel---------> aborted   (last_error: cancelled by operator before apply)
//! ```
//!
//! An `applying` run owns tombstoned candidates and physical provider work, so
//! cancellation fails closed for it; the requeue and finalization paths own
//! its recovery.

use anyhow::{Context, Result, bail};

use super::OciGcGenerationRecord;
use super::worker::OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS;
use crate::backend::Statement;
use crate::db::Database;
use crate::db::validate_key_bytes;

/// Durable failure detail recorded on a run an operator cancelled before apply.
pub const OCI_GC_CANCELLED_REASON: &str = "cancelled by operator before apply";

/// Durable failure detail recorded on stalled placement actions cancelled by an operator.
pub const OCI_GC_STALLED_CANCELLED_REASON: &str =
    "cancelled by operator after applying run stalled";

/// Exact identity of one reviewed GC run an operator wants to discard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelOciGc {
    /// Registry owning the run.
    pub registry_id: i64,
    /// Stable run id.
    pub generation_id: String,
    /// Resource version the operator reviewed. It is compared only while the
    /// run is still planned; a terminal run is returned unchanged.
    pub expected_resource_version: i64,
    /// Cancellation time in Unix seconds.
    pub now: i64,
}

impl Database {
    /// Moves one planned OCI GC run to the terminal `aborted` state.
    ///
    /// Cancellation is idempotent by state: a run that is already `aborted`,
    /// `complete`, or `failed` is returned unchanged, so a retried request
    /// whose first response was lost observes the same terminal run.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, an unknown run, an `applying` run,
    /// a stale resource version on a planned run, an unrecognized persisted
    /// state, or database failure.
    pub async fn cancel_oci_gc_plan(&self, input: &CancelOciGc) -> Result<OciGcGenerationRecord> {
        validate_key_bytes(&input.generation_id, "OCI GC generation id", 64)?;
        if input.registry_id <= 0 || input.expected_resource_version < 1 || input.now < 0 {
            bail!("OCI GC cancellation selector is invalid");
        }

        let run = self
            .oci_gc_generation(input.registry_id, &input.generation_id)
            .await?
            .context("OCI GC generation does not exist")?;
        if run.state == "applying" {
            return self.cancel_stalled_applying_oci_gc_run(&run, input).await;
        }
        if let Some(settled) = settled_cancellation(&run)? {
            return Ok(settled);
        }
        if run.resource_version != input.expected_resource_version {
            bail!("OCI GC generation resource version is stale");
        }

        // The CAS on state and version loses to a concurrent apply, expiry
        // sweep, or cancellation. Re-reading classifies that race exactly.
        // Retire never-claimable pending placement actions in the same
        // transaction so cancelled plans never leak pending rows (OCI-19).
        let cancelled = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE oci_gc_runs SET state = 'aborted', finished_at = ?4,
                         last_error = ?5, resource_version = resource_version + 1
                     WHERE id = ?1 AND registry_id = ?2 AND state = 'planned'
                       AND resource_version = ?3",
                    vals![
                        input.generation_id,
                        input.registry_id,
                        input.expected_resource_version,
                        input.now,
                        OCI_GC_CANCELLED_REASON
                    ],
                )
                .expecting(1),
                Statement::new(
                    "DELETE FROM oci_gc_placement_actions
                     WHERE run_id = ?1 AND registry_id = ?2 AND state = 'pending'",
                    vals![input.generation_id, input.registry_id],
                )
                .unchecked(),
            ])
            .await;

        let current = self
            .oci_gc_generation(input.registry_id, &input.generation_id)
            .await?
            .context("OCI GC generation disappeared during cancellation")?;
        match cancelled {
            Ok(()) => Ok(current),
            Err(error) => match settled_cancellation(&current)? {
                Some(settled) => Ok(settled),
                None => Err(error.context("OCI GC generation changed during cancellation")),
            },
        }
    }

    /// Cancels a stalled `applying` run when its registry lock has outlived the
    /// bounded recovery window and no placement action has a live worker claim.
    async fn cancel_stalled_applying_oci_gc_run(
        &self,
        run: &OciGcGenerationRecord,
        input: &CancelOciGc,
    ) -> Result<OciGcGenerationRecord> {
        let stall_cutoff = input
            .now
            .saturating_sub(OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS);
        let stalled_lock = input.now >= OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS
            && self
                .backend
                .query_opt(
                    "SELECT 1 FROM oci_gc_registry_locks registry_lock
                     WHERE registry_lock.run_id = ?1
                       AND registry_lock.registry_id = ?2
                       AND registry_lock.acquired_at <= ?3
                       AND NOT EXISTS (SELECT 1 FROM oci_gc_placement_actions action
                         WHERE action.run_id = ?1
                           AND action.state = 'claimed'
                           AND action.lease_expires_at > ?4)",
                    &vals![
                        input.generation_id,
                        input.registry_id,
                        stall_cutoff,
                        input.now
                    ],
                )
                .await?
                .is_some();
        if !stalled_lock {
            bail!(
                "OCI GC generation is applying and cannot be cancelled; physical recovery owns it"
            );
        }
        if run.resource_version != input.expected_resource_version {
            bail!("OCI GC generation resource version is stale");
        }

        // Fail any remaining pending or lease-expired actions atomically while
        // verifying that no worker concurrently acquired a live claim.
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE oci_gc_runs SET resource_version = resource_version
                     WHERE id = ?1 AND registry_id = ?2 AND state = 'applying'
                       AND resource_version = ?3
                       AND EXISTS (SELECT 1 FROM oci_gc_registry_locks registry_lock
                         WHERE registry_lock.run_id = ?1
                           AND registry_lock.registry_id = ?2
                           AND registry_lock.acquired_at <= ?4)
                       AND NOT EXISTS (SELECT 1 FROM oci_gc_placement_actions action
                         WHERE action.run_id = ?1
                           AND action.state = 'claimed'
                           AND action.lease_expires_at > ?5)",
                    vals![
                        input.generation_id,
                        input.registry_id,
                        input.expected_resource_version,
                        stall_cutoff,
                        input.now
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE oci_gc_placement_actions
                     SET state = 'failed',
                         worker_id = NULL,
                         claim_token = NULL,
                         lease_expires_at = NULL,
                         last_error = ?3,
                         resource_version = resource_version + 1
                     WHERE run_id = ?1
                       AND (state = 'pending'
                         OR (state = 'claimed' AND lease_expires_at <= ?2))",
                    vals![
                        input.generation_id,
                        input.now,
                        OCI_GC_STALLED_CANCELLED_REASON
                    ],
                )
                .unchecked(),
            ])
            .await?;

        let has_failed_action = self
            .backend
            .query_opt(
                "SELECT 1 FROM oci_gc_placement_actions
                 WHERE run_id = ?1 AND state = 'failed' LIMIT 1",
                &vals![input.generation_id],
            )
            .await?
            .is_some();
        if has_failed_action {
            self.finalize_failed_oci_gc_generation(&input.generation_id, input.now)
                .await
        } else {
            self.finalize_oci_gc_generation(&input.generation_id, input.now)
                .await
        }
    }
}

/// Classifies a run that cancellation must not transition.
///
/// Returns the run itself when it is already terminal, `None` when it is still
/// planned, and an error for an applying or unrecognized state.
fn settled_cancellation(run: &OciGcGenerationRecord) -> Result<Option<OciGcGenerationRecord>> {
    match run.state.as_str() {
        "planned" => Ok(None),
        "applying" => bail!(
            "OCI GC generation is applying and cannot be cancelled; physical recovery owns it"
        ),
        "aborted" | "complete" | "failed" => Ok(Some(run.clone())),
        _ => bail!("OCI GC generation has an unrecognized state"),
    }
}
