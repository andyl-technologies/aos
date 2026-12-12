//! Durable execution of reviewed OCI placement-deletion actions.
//!
//! The database claim is the deletion fence: it rechecks the active run,
//! candidate tombstone, hard roots, topology, credential, inventory, and
//! conditional-delete capability immediately before this controller performs
//! provider I/O. Provider adapters receive the frozen access fence; an exact
//! absence opener can also use the live claim to issue a bounded remote grant.
//! This module never selects a current writer or reconstructs an address from live
//! topology. Actions that were absent from the reviewed inventory still get a
//! live exact-address probe before absence evidence is persisted.

use std::sync::Arc;

use anyhow::Result;
use sha2::{Digest as _, Sha256};

use crate::fetch::SurfaceFetch;
use crate::fetch::SurfaceProvider;
use crate::jobs::redacted_job_failure;
use crate::surface_write::SurfaceDeleteOutcome;
use crate::surface_write::SurfaceDeletePrecondition;
use crate::surface_write::SurfaceWrite;
use crate::surface_write::SurfaceWriteProvider;
use aos_hub_db::db::Database;
use aos_hub_db::db::OciGcDeleteOutcome;
use aos_hub_db::db::OciGcPlacementActionClaim;
use aos_hub_db::db::OciUntrackedRepairClaim;
use aos_hub_db::db::RecordOciGcDeletionFailure;
use aos_hub_db::db::RecordOciGcDeletionSuccess;
use aos_hub_db::db::RecordOciUntrackedRepairFailure;
use aos_hub_db::db::RecordOciUntrackedRepairSuccess;

// LocalFS may hash, quarantine, unlink, and fsync one inventory-bounded 1 GiB
// object. The database's maximum one-hour lease keeps that bounded operation
// under one owner even on degraded storage.
const CLAIM_LEASE_SECONDS: i64 = 60 * 60;
const MAX_ACTIONS_PER_PASS: usize = 100;

/// Aggregate result of one bounded OCI GC controller pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OciGcControllerStats {
    /// Placement actions claimed from durable storage.
    pub claimed: u64,
    /// Provider absences durably confirmed.
    pub confirmed_absent: u64,
    /// Provider attempts durably retained for retry or operator repair.
    pub failed: u64,
    /// Candidates promoted after all frozen placements confirmed absence.
    pub finalized_candidates: u64,
    /// Applied runs whose catalog and quota identity was released.
    pub finalized_runs: u64,
    /// Unapplied reviewed plans expired by the pass.
    pub aborted_plans: u64,
    /// Snapshot lease-attribution holds released after lease drain.
    pub released_snapshot_holds: u64,
}

/// Executes exact placement actions from applied OCI GC runs.
pub struct OciGcDeletionController {
    db: Arc<Database>,
    surfaces: Arc<dyn SurfaceProvider>,
    writes: Arc<dyn SurfaceWriteProvider>,
}

impl OciGcDeletionController {
    /// Builds a controller over shared exact read/write provider ports.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        surfaces: Arc<dyn SurfaceProvider>,
        writes: Arc<dyn SurfaceWriteProvider>,
    ) -> Self {
        Self {
            db,
            surfaces,
            writes,
        }
    }

    /// Processes at most `limit` currently runnable placement actions.
    ///
    /// Transport failures are durably retried. Identity or topology failures
    /// move immediately to operator-visible repair because repeating the same
    /// frozen delete cannot make them safe. Neither path releases the candidate
    /// tombstone or registry deletion fence.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid bound or when claiming or recording a
    /// durable action fails. Provider failures are recorded and do not abort a
    /// pass.
    pub async fn run_due(
        &self,
        worker_id: &str,
        now: i64,
        limit: usize,
    ) -> Result<OciGcControllerStats> {
        anyhow::ensure!(
            now >= 0 && (1..=MAX_ACTIONS_PER_PASS).contains(&limit),
            "invalid OCI GC execution bound"
        );
        let mut stats = OciGcControllerStats::default();
        let maintenance_now = controller_now(now);
        let maintenance_limit = u32::try_from(limit)?;
        stats.aborted_plans = self
            .db
            .abort_expired_oci_gc_plans(maintenance_now, maintenance_limit)
            .await?;
        stats.released_snapshot_holds = self
            .db
            .release_drained_oci_gc_snapshot_holds(maintenance_now, maintenance_limit)
            .await?;
        for _ in 0..limit {
            let claim_now = controller_now(now);
            let claim_token = uuid::Uuid::new_v4().simple().to_string();
            let Some(claim) = self
                .db
                .claim_oci_gc_placement_action(
                    worker_id,
                    &claim_token,
                    claim_now,
                    CLAIM_LEASE_SECONDS,
                )
                .await?
            else {
                break;
            };
            stats.claimed = stats.claimed.saturating_add(1);

            match self.perform_provider_action(&claim).await {
                Ok(success) => {
                    let record = success_record(&claim, success, controller_now(claim_now))?;
                    self.db
                        .record_oci_gc_placement_action_success(&record)
                        .await?;
                    stats.confirmed_absent = stats.confirmed_absent.saturating_add(1);
                }
                Err(failure) => {
                    self.db
                        .record_oci_gc_placement_action_failure(&RecordOciGcDeletionFailure {
                            action_id: claim.action_id.clone(),
                            claim_token: claim.claim_token.clone(),
                            error: redacted_job_failure(&format!("{:#}", failure.error)),
                            // Identity/topology failures go directly to the
                            // maintenance requeue path. Transient I/O uses
                            // bounded retry. Neither releases the digest.
                            retryable: failure.retryable,
                            now: controller_now(claim_now),
                        })
                        .await?;
                    stats.failed = stats.failed.saturating_add(1);
                }
            }
        }
        let finalization = self
            .db
            .finalize_ready_oci_gc(controller_now(now), maintenance_limit)
            .await?;
        stats.finalized_candidates = finalization.finalized_candidates;
        stats.finalized_runs = finalization.finalized_generations;
        Ok(stats)
    }

    async fn perform_provider_action(
        &self,
        claim: &OciGcPlacementActionClaim,
    ) -> std::result::Result<ProviderSuccess, ProviderFailure> {
        let access = claim.frozen_access();
        access.validate().map_err(ProviderFailure::repair)?;

        if !claim.inventory_entry_present {
            let fetch = self
                .surfaces
                .claimed_placement_fetcher(&access, claim)
                .await
                .map_err(ProviderFailure::repair)?;
            return live_absence(fetch.as_ref(), &claim.object_key).await;
        }

        let expected_etag = claim.expected_strong_etag.clone().ok_or_else(|| {
            ProviderFailure::repair(anyhow::anyhow!(
                "reviewed present inventory entry has no strong ETag"
            ))
        })?;
        let expected_size = i64::try_from(claim.expected_size)
            .map_err(|error| ProviderFailure::repair(error.into()))?;
        let deleter = self
            .writes
            .claimed_placement_deleter(&access, claim)
            .await
            .map_err(ProviderFailure::repair)?;
        let expected_incarnation = match self
            .db
            .lookup_deletion_job_guard_incarnation(&claim.action_id)
            .await
        {
            Ok(Some(incarnation)) => Some(incarnation),
            Ok(None) => self
                .db
                .lookup_observed_guard_incarnation(
                    claim.placement_id,
                    &claim.object_key,
                    claim.expected_provider_version.as_deref(),
                    Some(&expected_etag),
                )
                .await
                .unwrap_or(None),
            Err(_) => None,
        };
        conditional_delete(
            deleter.as_ref(),
            &claim.object_key,
            SurfaceDeletePrecondition {
                expected_provider_version: claim.expected_provider_version.clone(),
                etag: Some(expected_etag.clone()),
                content_hash: Some(claim.expected_hash.to_string()),
                size: Some(expected_size),
                expected_incarnation,
            },
            &claim.action_id,
        )
        .await
    }
}

fn controller_now(floor: i64) -> i64 {
    aos_hub_model::clock::now_unix_secs().max(floor)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderSuccess {
    outcome: OciGcDeleteOutcome,
    conditional_etag: Option<String>,
}

#[derive(Debug)]
struct ProviderFailure {
    retryable: bool,
    error: anyhow::Error,
}

impl ProviderFailure {
    fn retry(error: anyhow::Error) -> Self {
        Self {
            retryable: true,
            error,
        }
    }

    fn repair(error: anyhow::Error) -> Self {
        Self {
            retryable: false,
            error,
        }
    }
}

async fn live_absence(
    fetch: &dyn SurfaceFetch,
    object_key: &str,
) -> std::result::Result<ProviderSuccess, ProviderFailure> {
    let size = fetch
        .size(object_key)
        .await
        .map_err(ProviderFailure::retry)?;
    if size.is_some() {
        return Err(ProviderFailure::repair(anyhow::anyhow!(
            "object appeared after the reviewed inventory; operator repair required"
        )));
    }
    Ok(ProviderSuccess {
        outcome: OciGcDeleteOutcome::AlreadyAbsent,
        conditional_etag: None,
    })
}

async fn conditional_delete(
    deleter: &dyn SurfaceWrite,
    object_key: &str,
    precondition: SurfaceDeletePrecondition,
    claim_id: &str,
) -> std::result::Result<ProviderSuccess, ProviderFailure> {
    let outcome = deleter
        .delete_if_matches_claimed(object_key, &precondition, claim_id)
        .await
        .map_err(ProviderFailure::retry)?;
    match outcome {
        SurfaceDeleteOutcome::Deleted {
            etag,
            content_hash,
            size,
        } => {
            if etag != precondition.etag
                || content_hash != precondition.content_hash
                || size != precondition.size
            {
                return Err(ProviderFailure::repair(anyhow::anyhow!(
                    "provider deletion evidence did not match the frozen object identity"
                )));
            }
            Ok(ProviderSuccess {
                outcome: OciGcDeleteOutcome::Deleted,
                // Persist independently observed backend evidence only after
                // exact comparison; never synthesize it from the request.
                conditional_etag: etag,
            })
        }
        SurfaceDeleteOutcome::ConditionalDeleteAcknowledged { etag } => {
            if precondition.etag.as_deref() != Some(etag.as_str())
                || precondition.content_hash.is_none()
                || precondition.size.is_none()
            {
                return Err(ProviderFailure::repair(anyhow::anyhow!(
                    "conditional delete acknowledgment did not bind the frozen inventory identity"
                )));
            }
            // S3 returns no deleted-object hash or size. The reviewed provider
            // inventory binds both to this strong ETag, while the exact
            // capability probe establishes atomic If-Match semantics for the
            // frozen binding revision.
            Ok(ProviderSuccess {
                outcome: OciGcDeleteOutcome::Deleted,
                conditional_etag: Some(etag),
            })
        }
        SurfaceDeleteOutcome::NotFound => Ok(ProviderSuccess {
            outcome: OciGcDeleteOutcome::AlreadyAbsent,
            conditional_etag: None,
        }),
        SurfaceDeleteOutcome::PreconditionFailed { .. } => Err(ProviderFailure::repair(
            anyhow::anyhow!("provider object identity changed; operator repair required"),
        )),
    }
}

fn success_record(
    claim: &OciGcPlacementActionClaim,
    success: ProviderSuccess,
    confirmed_at: i64,
) -> Result<RecordOciGcDeletionSuccess> {
    let response_idempotency_key = hex::encode(Sha256::digest(
        format!(
            "aos-oci-gc-provider-response-v1\0{}\0{}",
            claim.action_id, claim.claim_token
        )
        .as_bytes(),
    ));
    Ok(RecordOciGcDeletionSuccess {
        action_id: claim.action_id.clone(),
        claim_token: claim.claim_token.clone(),
        response_idempotency_key,
        outcome: success.outcome,
        conditional_etag: success.conditional_etag,
        provider_request_id: None,
        confirmed_at,
    })
}

/// Aggregate result of one bounded OCI untracked-repair controller pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OciUntrackedRepairControllerStats {
    /// Expired or stale repair plans automatically moved to `aborted`.
    pub aborted: u64,
    /// Pending delete repairs claimed from durable storage.
    pub claimed: u64,
    /// Untracked provider objects durably confirmed absent.
    pub confirmed_absent: u64,
    /// Repair attempts durably retained for retry or operator inspection.
    pub failed: u64,
}

/// Executes pending reviewed untracked-object deletion repairs.
pub struct OciUntrackedRepairController {
    db: Arc<Database>,
    writes: Arc<dyn SurfaceWriteProvider>,
}

impl OciUntrackedRepairController {
    /// Builds an untracked-repair controller over shared database and write ports.
    #[must_use]
    pub fn new(db: Arc<Database>, writes: Arc<dyn SurfaceWriteProvider>) -> Self {
        Self { db, writes }
    }

    /// Claims and executes at most `limit` pending untracked-object delete repairs.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid bound or when claiming or persisting a
    /// repair outcome fails. Provider errors are recorded on the repair plan
    /// and do not abort the pass.
    pub async fn run_due(
        &self,
        worker_id: &str,
        now: i64,
        limit: usize,
    ) -> Result<OciUntrackedRepairControllerStats> {
        anyhow::ensure!(
            now >= 0 && (1..=MAX_ACTIONS_PER_PASS).contains(&limit),
            "invalid OCI untracked-repair execution bound"
        );
        let mut stats = OciUntrackedRepairControllerStats {
            aborted: self
                .db
                .expire_stalled_oci_untracked_repair_plans(controller_now(now), limit)
                .await?,
            ..OciUntrackedRepairControllerStats::default()
        };
        for _ in 0..limit {
            let claim_now = controller_now(now);
            let claim_token = uuid::Uuid::new_v4().simple().to_string();
            let Some(claim) = self
                .db
                .claim_oci_untracked_repair(worker_id, &claim_token, claim_now, CLAIM_LEASE_SECONDS)
                .await?
            else {
                break;
            };
            stats.claimed = stats.claimed.saturating_add(1);

            match self.perform_repair_delete(&claim).await {
                Ok(success) => {
                    let response_idempotency_key = hex::encode(Sha256::digest(
                        format!(
                            "aos-oci-untracked-repair-response-v1\0{}\0{}",
                            claim.repair.id, claim.claim_token
                        )
                        .as_bytes(),
                    ));
                    self.db
                        .record_oci_untracked_repair_success(&RecordOciUntrackedRepairSuccess {
                            plan_id: claim.repair.id.clone(),
                            claim_token: claim.claim_token.clone(),
                            response_idempotency_key,
                            outcome: success.outcome,
                            conditional_etag: success.conditional_etag,
                            provider_request_id: None,
                            confirmed_at: controller_now(claim_now),
                        })
                        .await?;
                    stats.confirmed_absent = stats.confirmed_absent.saturating_add(1);
                }
                Err(failure) => {
                    self.db
                        .record_oci_untracked_repair_failure(&RecordOciUntrackedRepairFailure {
                            plan_id: claim.repair.id.clone(),
                            claim_token: claim.claim_token.clone(),
                            error: redacted_job_failure(&format!("{:#}", failure.error)),
                            retryable: failure.retryable,
                            backoff_seconds: 30,
                            failed_at: controller_now(claim_now),
                        })
                        .await?;
                    stats.failed = stats.failed.saturating_add(1);
                }
            }
        }
        Ok(stats)
    }

    async fn perform_repair_delete(
        &self,
        claim: &OciUntrackedRepairClaim,
    ) -> std::result::Result<ProviderSuccess, ProviderFailure> {
        let access = claim.frozen_access();
        access.validate().map_err(ProviderFailure::repair)?;
        let expected_size = i64::try_from(claim.repair.byte_size)
            .map_err(|error| ProviderFailure::repair(error.into()))?;
        let deleter = self
            .writes
            .frozen_placement_deleter(&access)
            .await
            .map_err(ProviderFailure::repair)?;
        let expected_incarnation = match self
            .db
            .lookup_deletion_job_guard_incarnation(&claim.repair.id)
            .await
        {
            Ok(Some(incarnation)) => Some(incarnation),
            Ok(None) => self
                .db
                .lookup_observed_guard_incarnation(
                    claim.repair.placement_id,
                    &claim.repair.object_key,
                    None,
                    Some(&claim.repair.strong_etag),
                )
                .await
                .unwrap_or(None),
            Err(_) => None,
        };
        conditional_delete(
            deleter.as_ref(),
            &claim.repair.object_key,
            SurfaceDeletePrecondition {
                expected_provider_version: None,
                etag: Some(claim.repair.strong_etag.clone()),
                content_hash: Some(claim.repair.observed_hash.to_string()),
                size: Some(expected_size),
                expected_incarnation,
            },
            &claim.repair.id,
        )
        .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;

    #[test]
    fn action_timestamps_never_predate_the_claim_floor() {
        let future_floor = i64::MAX - 1;
        assert_eq!(controller_now(future_floor), future_floor);
        assert!(controller_now(0) >= 0);
        assert_eq!(CLAIM_LEASE_SECONDS, 3_600);
    }

    #[derive(Default)]
    struct MemorySurface {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        delete_calls: Mutex<u64>,
        omit_deletion_evidence: bool,
        acknowledge_only: bool,
    }

    #[async_trait]
    impl SurfaceFetch for MemorySurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.objects.lock().unwrap().get(path).cloned())
        }

        async fn size(&self, path: &str) -> Result<Option<u64>> {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .get(path)
                .map(|bytes| bytes.len() as u64))
        }

        fn describe(&self) -> String {
            "memory OCI GC surface".into()
        }
    }

    #[async_trait]
    impl SurfaceWrite for MemorySurface {
        async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
            self.objects
                .lock()
                .unwrap()
                .insert(path.to_string(), bytes.to_vec());
            Ok(())
        }

        async fn delete(&self, path: &str) -> Result<()> {
            self.objects.lock().unwrap().remove(path);
            Ok(())
        }

        async fn delete_if_matches(
            &self,
            path: &str,
            expected: &SurfaceDeletePrecondition,
        ) -> Result<SurfaceDeleteOutcome> {
            *self.delete_calls.lock().unwrap() += 1;
            let mut objects = self.objects.lock().unwrap();
            let Some(bytes) = objects.get(path) else {
                return Ok(SurfaceDeleteOutcome::NotFound);
            };
            let actual = format!("\"{}\"", hex::encode(Sha256::digest(bytes)));
            if expected.etag.as_deref() != Some(actual.as_str()) {
                return Ok(SurfaceDeleteOutcome::PreconditionFailed {
                    detail: "changed".into(),
                });
            }
            let bytes = objects.remove(path).unwrap();
            if self.acknowledge_only {
                return Ok(SurfaceDeleteOutcome::ConditionalDeleteAcknowledged { etag: actual });
            }
            Ok(SurfaceDeleteOutcome::Deleted {
                etag: (!self.omit_deletion_evidence).then_some(actual),
                content_hash: (!self.omit_deletion_evidence)
                    .then(|| format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))),
                size: (!self.omit_deletion_evidence).then_some(bytes.len() as i64),
            })
        }
    }

    #[tokio::test]
    async fn conditional_etag_acknowledgment_uses_inventory_hash_and_size_proof() {
        let surface = MemorySurface {
            acknowledge_only: true,
            ..MemorySurface::default()
        };
        let bytes = b"provider bytes".to_vec();
        let etag = format!("\"{}\"", hex::encode(Sha256::digest(&bytes)));
        let hash = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        surface
            .objects
            .lock()
            .unwrap()
            .insert("oci/object".into(), bytes.clone());

        let success = conditional_delete(
            &surface,
            "oci/object",
            SurfaceDeletePrecondition {
                expected_provider_version: None,
                etag: Some(etag.clone()),
                content_hash: Some(hash),
                size: Some(bytes.len() as i64),
                expected_incarnation: None,
            },
            "probe-success",
        )
        .await
        .unwrap();
        assert_eq!(success.outcome, OciGcDeleteOutcome::Deleted);
        assert_eq!(success.conditional_etag, Some(etag));
        assert!(!surface.objects.lock().unwrap().contains_key("oci/object"));
    }

    #[tokio::test]
    async fn absent_inventory_requires_a_live_absence_proof() {
        let surface = MemorySurface::default();
        surface
            .objects
            .lock()
            .unwrap()
            .insert("oci/object".into(), b"created after inventory".to_vec());

        let error = live_absence(&surface, "oci/object").await.unwrap_err();
        assert!(error.error.to_string().contains("appeared after"));
        assert_eq!(*surface.delete_calls.lock().unwrap(), 0);
        assert!(surface.objects.lock().unwrap().contains_key("oci/object"));
    }

    #[tokio::test]
    async fn absent_inventory_records_only_live_provider_absence() {
        let surface = MemorySurface::default();
        assert_eq!(
            live_absence(&surface, "oci/object").await.unwrap(),
            ProviderSuccess {
                outcome: OciGcDeleteOutcome::AlreadyAbsent,
                conditional_etag: None,
            }
        );
        assert_eq!(*surface.delete_calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn conditional_mismatch_never_deletes_the_replacement() {
        let surface = MemorySurface::default();
        surface
            .objects
            .lock()
            .unwrap()
            .insert("oci/object".into(), b"replacement".to_vec());
        let result = conditional_delete(
            &surface,
            "oci/object",
            SurfaceDeletePrecondition {
                expected_provider_version: None,
                etag: Some("\"reviewed\"".into()),
                content_hash: None,
                size: None,
                expected_incarnation: None,
            },
            "probe-mismatch",
        )
        .await;
        assert!(result.is_err());
        assert!(surface.objects.lock().unwrap().contains_key("oci/object"));
    }

    #[tokio::test]
    async fn incomplete_provider_evidence_is_never_synthesized_from_the_request() {
        let surface = MemorySurface {
            omit_deletion_evidence: true,
            ..Default::default()
        };
        let bytes = b"reviewed";
        let etag = format!("\"{}\"", hex::encode(Sha256::digest(bytes)));
        let hash = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        surface
            .objects
            .lock()
            .unwrap()
            .insert("oci/object".into(), bytes.to_vec());

        let failure = conditional_delete(
            &surface,
            "oci/object",
            SurfaceDeletePrecondition {
                expected_provider_version: None,
                etag: Some(etag),
                content_hash: Some(hash),
                size: Some(bytes.len() as i64),
                expected_incarnation: None,
            },
            "probe-incomplete",
        )
        .await
        .unwrap_err();
        assert!(!failure.retryable);
        assert!(failure.error.to_string().contains("evidence"));
    }

    #[tokio::test]
    async fn untracked_repair_controller_claims_and_deletes_pending_repair() {
        use aos_hub_db::db::{
            AppendOciProviderInventoryPage, ApplyOciUntrackedRepair, BeginOciProviderInventory,
            CompleteOciProviderInventory, NewSurfacePlacementSpec, OciProviderInventoryEntryInput,
            OciUntrackedRepairKind, PlanOciUntrackedRepair, RecordOciConditionalDeleteCapability,
            SurfaceTarget,
        };
        use aos_oci_types::Sha256Digest;

        struct RepairWriteProvider {
            surface: Arc<MemorySurface>,
        }

        #[async_trait]
        impl SurfaceWriteProvider for RepairWriteProvider {
            async fn placement_writer(
                &self,
                _placement: &aos_hub_db::db::SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                anyhow::bail!("unused")
            }

            async fn placement_writer_at_revision(
                &self,
                _placement: &aos_hub_db::db::SurfacePlacementRecord,
                _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                anyhow::bail!("unused")
            }

            async fn placement_deleter(
                &self,
                _placement: &aos_hub_db::db::SurfacePlacementRecord,
                _expected_binding_resource_version: i64,
                _delete_credential_generation: i64,
            ) -> Result<Box<dyn SurfaceWrite>> {
                anyhow::bail!("unused")
            }

            async fn frozen_placement_deleter(
                &self,
                _access: &aos_hub_model::storage::FrozenSurfaceAccess,
            ) -> Result<Box<dyn SurfaceWrite>> {
                struct ArcMemorySurface(Arc<MemorySurface>);
                #[async_trait]
                impl SurfaceWrite for ArcMemorySurface {
                    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
                        self.0.write(path, bytes).await
                    }
                    async fn delete(&self, path: &str) -> Result<()> {
                        self.0.delete(path).await
                    }
                    async fn delete_if_matches(
                        &self,
                        path: &str,
                        expected: &SurfaceDeletePrecondition,
                    ) -> Result<SurfaceDeleteOutcome> {
                        self.0.delete_if_matches(path, expected).await
                    }
                }
                Ok(Box::new(ArcMemorySurface(Arc::clone(&self.surface))))
            }
        }

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("repair-ctrl", "Repair Ctrl").await.unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "reg", "private", &[], false)
            .await
            .unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "binding-repair-ctrl",
                &org.stable_id,
                "primary",
                "r2",
                None,
                Some("repair-bucket"),
                Some("objects"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let write_cred = db
            .set_binding_credential_revision(
                binding_id,
                "write",
                "secret://repair/write/v1",
                0,
                &"2".repeat(64),
                "test",
            )
            .await
            .unwrap();
        let write_cred = db
            .validate_binding_credential_revision(
                binding_id,
                "write",
                write_cred.generation,
                "valid",
                None,
                write_cred.head_resource_version,
            )
            .await
            .unwrap();
        let write_rev = db
            .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
                binding_id,
                write_credential_generation: write_cred.generation,
                writes_supported: true,
                conditional_writes_supported: true,
                revision_fingerprint: "wfp".into(),
                capability_fingerprint: "cfp".into(),
            })
            .await
            .unwrap();
        db.observe_binding_write_revision(binding_id, write_rev.revision, "valid", None, None)
            .await
            .unwrap();
        let write_state = db.binding_write_state(binding_id).await.unwrap().unwrap();
        db.set_current_binding_write_revision(
            binding_id,
            write_rev.revision,
            write_state.resource_version,
        )
        .await
        .unwrap();
        let delete_cred = db
            .set_binding_credential_revision(
                binding_id,
                "delete",
                "secret://repair/delete/v1",
                0,
                &"3".repeat(64),
                "test",
            )
            .await
            .unwrap();
        let delete_cred = db
            .validate_binding_credential_revision(
                binding_id,
                "delete",
                delete_cred.generation,
                "valid",
                None,
                delete_cred.head_resource_version,
            )
            .await
            .unwrap();
        let binding = db.binding(binding_id).await.unwrap().unwrap();
        let now = 1_000_i64;
        db.record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id,
            binding_write_revision: write_rev.revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".into()),
            delete_credential_generation: Some(delete_cred.generation),
            capability_fingerprint: "r2-conditional-delete".into(),
            state: "valid".into(),
            expected_resource_version: None,
            observed_at: now,
        })
        .await
        .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id,
                prefix: "reg".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: true,
            })
            .await
            .unwrap();
        let placement = db
            .observe_surface_placement(placement.id, "ready", "complete", 1)
            .await
            .unwrap();

        let bytes = b"orphaned-provider-blob".to_vec();
        let digest = Sha256Digest::digest(&bytes);
        let key = aos_hub_db::db::oci_blob_object_key(digest);
        let etag = format!("\"{}\"", hex::encode(Sha256::digest(&bytes)));

        let inv_gen = db
            .begin_oci_provider_inventory(&BeginOciProviderInventory {
                registry_id,
                placement_id: placement.id,
                expected_placement_resource_version: placement.resource_version,
                expected_placement_observation_version: placement.observation_version.unwrap(),
                collector_id: "collector".into(),
                collector_claim_token: "claim-1".into(),
                collector_lease_seconds: 100,
                idempotency_key: "inv-repair-ctrl".into(),
                now,
            })
            .await
            .unwrap();
        db.append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: inv_gen.id.clone(),
            collector_id: "collector".into(),
            collector_claim_token: "claim-1".into(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(key.clone()),
            entries: vec![OciProviderInventoryEntryInput {
                provider_version: None,
                object_key: key.clone(),
                object_digest: digest,
                observed_hash: digest,
                byte_size: u64::try_from(bytes.len()).unwrap(),
                strong_etag: etag.clone(),
            }],
            now: now + 1,
            lease_seconds: 100,
        })
        .await
        .unwrap();
        db.complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: inv_gen.id,
            collector_id: "collector".into(),
            collector_claim_token: "claim-1".into(),
            expected_checkpoint_ordinal: 1,
            observed_at: now + 1,
            now: now + 2,
        })
        .await
        .unwrap();

        let page = db
            .list_untracked_oci_provider_inventory(registry_id, None, 10)
            .await
            .unwrap();
        let entry = &page.items[0];
        let plan = db
            .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
                registry_id,
                placement_id: entry.placement_id,
                inventory_generation_id: entry.inventory_generation_id.clone(),
                object_key: entry.object_key.clone(),
                repair_kind: OciUntrackedRepairKind::Delete,
                adopt_media_type: None,
                actor_id: "op".into(),
                idempotency_key: "plan-repair-ctrl".into(),
                expected_mutation_epoch: page.captured_mutation_epoch,
                now: now + 3,
            })
            .await
            .unwrap();
        let applied = db
            .apply_oci_untracked_repair(&ApplyOciUntrackedRepair {
                plan_id: plan.id.clone(),
                actor_id: "op".into(),
                idempotency_key: "apply-repair-ctrl".into(),
                confirmation_hash: plan.confirmation_hash,
                expected_resource_version: plan.resource_version,
                now: now + 4,
            })
            .await
            .unwrap();
        assert_eq!(applied.state, "pending");

        let surface = Arc::new(MemorySurface::default());
        surface.objects.lock().unwrap().insert(key.clone(), bytes);
        let controller = OciUntrackedRepairController::new(
            Arc::clone(&db),
            Arc::new(RepairWriteProvider {
                surface: Arc::clone(&surface),
            }),
        );
        let stats = controller
            .run_due("native-oci-untracked-repair", now + 5, 10)
            .await
            .unwrap();
        assert_eq!(stats.claimed, 1);
        assert_eq!(stats.confirmed_absent, 1);
        assert_eq!(stats.failed, 0);
        assert!(!surface.objects.lock().unwrap().contains_key(&key));

        let settled = db
            .oci_untracked_repair_plan_for_actor(&plan.id, "op")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.state, "confirmed_absent");
    }
}
