//! The async job-queue port: deferred post-write propagation.
//!
//! A write (a publish, a config change) should commit its durable state fast and
//! defer the *expensive propagation* — regenerating the machine surface,
//! rebuilding the global directory projection, delivering webhooks, and
//! re-indexing — to an asynchronous worker. That
//! keeps the synchronous write latency low ("writes can be higher latency, but
//! the durable part is fast").
//!
//! [`Queue`] is the port both shells implement:
//!
//! - the **Cloudflare Worker** backs it with **Cloudflare Queues** (`WorkerQueue`
//!   producer + an `#[event(queue)]` consumer);
//! - the **native hub** backs it with an in-process runner ([`InMemoryQueue`]
//!   here records jobs; a durable native deployment drains a queue table on a
//!   tokio task).
//!
//! [`Job`] is the wire-free, JSON-serializable unit of deferred work, so the same
//! job list is produced on either shell and consumed by the same handlers.

use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use aos_hub_db::backend::BackendBounds;

/// Builds bounded, non-secret durable failure evidence for a background job.
///
/// Provider and transport errors can contain credential-bearing URLs, request
/// headers, or secret references. Durable job rows therefore retain only a
/// stable digest which operators can correlate with redacted runtime logs;
/// they never persist the original error string.
#[must_use]
pub fn redacted_job_failure(error: &str) -> String {
    redacted_failure("job", error)
}

/// Builds bounded, non-secret durable failure evidence for an operation.
///
/// Operation failures cross authorization boundaries through status APIs. The
/// original error can contain provider capabilities or credentials, so durable
/// state retains only a digest for correlation with similarly redacted logs.
#[must_use]
pub fn redacted_operation_failure(error: &str) -> String {
    redacted_failure("operation", error)
}

fn redacted_failure(kind: &str, error: &str) -> String {
    let fingerprint = hex::encode(Sha256::digest(error.as_bytes()));
    format!("{kind} failed; detail redacted; fingerprint={fingerprint}")
}

/// One deferred unit of post-write propagation.
///
/// Enqueued synchronously by a write handler and run asynchronously by the
/// queue consumer. Serializable so it crosses the Cloudflare Queues boundary and
/// is single-sourced between the shells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Job {
    /// Fans one periodic maintenance tick out into bounded resource jobs.
    DispatchMaintenance,
    /// Runs a bounded pass of durable topology-probe operations.
    RunTopologyProbes,
    /// Recovers one bounded page of expired cache writes and tombstones.
    RecoverCacheWrites,
    /// Expires OCI sessions and retries exact-placement staging cleanup.
    RecoverOciUploads,
    /// Runs one bounded page of due cache physical-deletion work.
    RunCacheGc,
    /// Runs one bounded page of exact OCI placement-deletion work.
    RunOciGc,
    /// Reconciles a bounded page of provider conditional-delete observations.
    ProbeOciConditionalDeletes,
    /// Enumerates provider OCI blobs into exact GC inventory heads.
    InventoryOciProviders,
    /// Regenerate a registry's machine surface (NAR/narinfo pointers) after a
    /// publish.
    RegenerateSurface {
        /// The registry whose surface to regenerate.
        registry_id: i64,
    },
    /// Rebuild the global registry/cache **directory** projection (the instance
    /// home's cached listing; see `crate::directory`).
    RebuildDirectory,
    /// Re-index a published registry's surface in `HubDb` (the event-driven
    /// counterpart to the Cron indexer).
    Reindex {
        /// The registry to re-index.
        registry_id: i64,
    },
    /// Reconciles one binary cache's provider inventory.
    RescanCache {
        /// The binary cache to reconcile.
        cache_id: i64,
    },
    /// Clears one registry's rebuildable derived index before an operator-led
    /// full re-index. Publication state and stored surface objects are retained.
    ResetIndex {
        /// The registry whose derived index is reset.
        registry_id: i64,
    },
    /// Re-attests one object declared by the current ready publication.
    RefreshPublicationObject {
        /// The registry whose current publication owns the object.
        registry_id: i64,
        /// The exact surface-relative object key to re-attest.
        object_key: String,
    },
    /// Deliver a webhook event to a configured endpoint.
    DeliverWebhook {
        /// Stable delivery identity; queue retries resolve and claim this row.
        delivery_id: String,
    },
    /// Execute one queued package assessment scan asynchronously.
    RunAssessmentScan {
        /// Owning registry ID.
        registry_id: i64,
        /// Stable scan identifier to claim and evaluate.
        scan_id: String,
    },
    /// Dispatch due recurring package assessment schedules into queued scans.
    DispatchAssessmentSchedules,
}

/// Current durable queue-envelope format.
pub const JOB_ENVELOPE_VERSION: u8 = 2;

/// Resume position carried by a bounded follow-up job.
///
/// The cursor is opaque to the queue. Its job handler defines the cursor's
/// meaning and must reject a cursor that does not belong to the enclosed job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobContinuation {
    /// Zero-based bounded-pass sequence, incremented for each follow-up.
    pub sequence: u32,
    /// Handler-owned opaque resume cursor.
    pub cursor: String,
}

/// Versioned durable queue message with a stable execution identity.
///
/// Cloudflare may deliver a message more than once. `operation_id` remains
/// unchanged across those deliveries and lets the database suppress a replay
/// after the first successful execution. Follow-up chunks receive a
/// deterministic child identity through [`JobEnvelope::continued`], so a
/// crash between enqueue and acknowledgement cannot create duplicate work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEnvelope {
    /// Queue wire-format version.
    pub version: u8,
    /// Stable identity for this exact bounded unit of work.
    pub operation_id: String,
    /// Deferred operation to execute.
    pub job: Job,
    /// Resume position for a bounded continuation, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<JobContinuation>,
}

impl JobEnvelope {
    /// Creates a root envelope with a fresh stable operation identity.
    #[must_use]
    pub fn new(job: Job) -> Self {
        Self {
            version: JOB_ENVELOPE_VERSION,
            operation_id: uuid::Uuid::new_v4().simple().to_string(),
            job,
            continuation: None,
        }
    }

    /// Wraps a legacy message using a deterministic transport identity.
    #[must_use]
    pub fn from_legacy(job: Job, transport_id: &str) -> Self {
        let operation_id = hex::encode(Sha256::digest(
            format!("aos-worker-job-legacy-v2\0{transport_id}").as_bytes(),
        ));
        Self {
            version: JOB_ENVELOPE_VERSION,
            operation_id,
            job,
            continuation: None,
        }
    }

    /// Builds the deterministic next bounded continuation.
    ///
    /// Repeating this call with the same parent, job, and cursor yields the
    /// same identity, which makes enqueue-after-commit retry safe.
    ///
    /// # Errors
    ///
    /// Returns an error when the parent envelope is invalid, the sequence
    /// overflows, the cursor is empty or oversized, or the job cannot be
    /// serialized for identity derivation.
    pub fn continued(&self, job: Job, cursor: String) -> Result<Self> {
        self.validate()?;
        if cursor.is_empty() || cursor.len() > 2_048 {
            bail!("job continuation cursor must contain 1 through 2048 bytes");
        }
        let sequence = self.continuation.as_ref().map_or(Ok(1), |continuation| {
            continuation
                .sequence
                .checked_add(1)
                .context("job continuation sequence overflowed")
        })?;
        let encoded_job = serde_json::to_vec(&job).context("serializing continuation job")?;
        let mut identity = Sha256::new();
        identity.update(b"aos-worker-job-continuation-v2\0");
        identity.update(self.operation_id.as_bytes());
        identity.update(b"\0");
        identity.update(sequence.to_be_bytes());
        identity.update(b"\0");
        identity.update(cursor.as_bytes());
        identity.update(b"\0");
        identity.update(encoded_job);

        Ok(Self {
            version: JOB_ENVELOPE_VERSION,
            operation_id: hex::encode(identity.finalize()),
            job,
            continuation: Some(JobContinuation { sequence, cursor }),
        })
    }

    /// Validates the bounded wire contract before execution.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported version, malformed operation
    /// identity, or invalid continuation cursor.
    pub fn validate(&self) -> Result<()> {
        if self.version != JOB_ENVELOPE_VERSION {
            bail!("unsupported job envelope version {}", self.version);
        }
        if self.operation_id.len() != 32 && self.operation_id.len() != 64 {
            bail!("job operation identity must contain 32 or 64 hexadecimal bytes");
        }
        if !self
            .operation_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            bail!("job operation identity must be lowercase hexadecimal");
        }
        if let Some(continuation) = &self.continuation {
            if continuation.sequence == 0
                || continuation.cursor.is_empty()
                || continuation.cursor.len() > 2_048
            {
                bail!("job continuation is invalid");
            }
        }
        Ok(())
    }

    /// Returns a stable digest of the operation payload and continuation.
    ///
    /// # Errors
    ///
    /// Returns an error if the envelope is invalid or cannot be serialized.
    pub fn payload_digest(&self) -> Result<String> {
        self.validate()?;
        let payload = serde_json::to_vec(&(&self.job, &self.continuation))
            .context("serializing job payload")?;
        Ok(hex::encode(Sha256::digest(payload)))
    }

    /// Returns the stable discriminator stored with deduplication state.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match &self.job {
            Job::DispatchMaintenance => "dispatch_maintenance",
            Job::RunTopologyProbes => "run_topology_probes",
            Job::RecoverCacheWrites => "recover_cache_writes",
            Job::RecoverOciUploads => "recover_oci_uploads",
            Job::RunCacheGc => "run_cache_gc",
            Job::RunOciGc => "run_oci_gc",
            Job::ProbeOciConditionalDeletes => "probe_oci_conditional_deletes",
            Job::InventoryOciProviders => "inventory_oci_providers",
            Job::RegenerateSurface { .. } => "regenerate_surface",
            Job::RebuildDirectory => "rebuild_directory",
            Job::Reindex { .. } => "reindex",
            Job::RescanCache { .. } => "rescan_cache",
            Job::ResetIndex { .. } => "reset_index",
            Job::RefreshPublicationObject { .. } => "refresh_publication_object",
            Job::DeliverWebhook { .. } => "deliver_webhook",
            Job::RunAssessmentScan { .. } => "run_assessment_scan",
            Job::DispatchAssessmentSchedules => "dispatch_assessment_schedules",
        }
    }
}

impl Job {
    /// Returns whether rollout policy permits this job's provider effects.
    #[must_use]
    pub fn enabled_for(&self, rollout: crate::container_rollout::ContainerRollout) -> bool {
        match self {
            Self::RunOciGc | Self::ProbeOciConditionalDeletes | Self::InventoryOciProviders => {
                rollout.garbage_collection
            }
            _ => true,
        }
    }
}

/// An async producer of deferred [`Job`]s.
///
/// A write handler `enqueue`s the propagation work and returns; the consumer
/// (Cloudflare Queues on the Worker, a tokio runner natively) drains and runs
/// it. The [`BackendBounds`] supertrait applies the same target-conditional
/// `Send + Sync` (native) / unbounded (wasm32) bound the rest of the ports use.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait Queue: BackendBounds {
    /// Enqueues one job for asynchronous processing.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying queue cannot accept the message.
    async fn enqueue(&self, job: &Job) -> Result<()>;

    /// Enqueues several jobs. The default sends them one at a time; an impl with
    /// a batch primitive (Cloudflare Queues) may override for fewer round-trips.
    ///
    /// # Errors
    ///
    /// Returns an error if any send fails.
    async fn enqueue_all(&self, jobs: &[Job]) -> Result<()> {
        for job in jobs {
            self.enqueue(job).await?;
        }
        Ok(())
    }
}

/// The native, in-process [`Queue`]: records enqueued jobs in a `Mutex<Vec>`.
///
/// The single-node native hub can drain these on a tokio task; the recorder form
/// is also what the tests assert against. A durable/multi-replica native
/// deployment swaps in a queue-table-backed runner behind the same port.
#[derive(Debug, Default)]
pub struct InMemoryQueue {
    jobs: Mutex<Vec<Job>>,
}

impl InMemoryQueue {
    /// Builds an empty queue.
    #[must_use]
    pub fn new() -> InMemoryQueue {
        InMemoryQueue::default()
    }

    /// Removes and returns all enqueued jobs, in enqueue order (for a drain loop
    /// or a test assertion).
    pub fn drain(&self) -> Vec<Job> {
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *jobs)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Queue for InMemoryQueue {
    async fn enqueue(&self, job: &Job) -> Result<()> {
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(job.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        redacted_job_failure, redacted_operation_failure, InMemoryQueue, Job, JobEnvelope, Queue,
    };

    #[test]
    fn durable_failure_evidence_is_bounded_deterministic_and_secret_free() {
        let error = "request https://user:password@example.test/object?token=secret failed; Authorization: Bearer abc";
        let first = redacted_job_failure(error);
        assert_eq!(first, redacted_job_failure(error));
        assert!(first.len() < 128);
        let operation = redacted_operation_failure(error);
        assert_eq!(operation, redacted_operation_failure(error));
        assert!(operation.len() < 128);
        for redacted in [first, operation] {
            for secret in ["user", "password", "example.test", "token", "secret"] {
                assert!(!redacted.contains(secret));
            }
        }
    }

    #[test]
    fn gc_provider_jobs_are_disabled_with_the_gc_rollout() {
        let disabled = crate::container_rollout::ContainerRollout::all_disabled();
        assert!(!Job::RunOciGc.enabled_for(disabled));
        assert!(!Job::ProbeOciConditionalDeletes.enabled_for(disabled));
        assert!(!Job::InventoryOciProviders.enabled_for(disabled));
        assert!(Job::RecoverOciUploads.enabled_for(disabled));

        let enabled = crate::container_rollout::ContainerRollout {
            garbage_collection: true,
            ..disabled
        };
        assert!(Job::RunOciGc.enabled_for(enabled));
        assert!(Job::ProbeOciConditionalDeletes.enabled_for(enabled));
        assert!(Job::InventoryOciProviders.enabled_for(enabled));
    }

    #[tokio::test]
    async fn records_jobs_in_order() {
        let q = InMemoryQueue::new();
        q.enqueue(&Job::RegenerateSurface { registry_id: 1 })
            .await
            .unwrap();
        q.enqueue_all(&[Job::RebuildDirectory, Job::Reindex { registry_id: 1 }])
            .await
            .unwrap();
        let drained = q.drain();
        assert_eq!(
            drained,
            vec![
                Job::RegenerateSurface { registry_id: 1 },
                Job::RebuildDirectory,
                Job::Reindex { registry_id: 1 },
            ]
        );
        assert!(q.drain().is_empty(), "drain empties the queue");
    }

    #[test]
    fn job_json_round_trips() {
        let job = Job::Reindex { registry_id: 7 };
        let json = serde_json::to_string(&job).unwrap();
        assert!(json.contains("\"kind\":\"reindex\""));
        let back: Job = serde_json::from_str(&json).unwrap();
        assert_eq!(back, job);

        let reset = Job::ResetIndex { registry_id: 7 };
        let json = serde_json::to_string(&reset).unwrap();
        assert!(json.contains("\"kind\":\"reset_index\""));
        assert_eq!(serde_json::from_str::<Job>(&json).unwrap(), reset);

        let refresh = Job::RefreshPublicationObject {
            registry_id: 7,
            object_key: "images/sha256/abc/disk".into(),
        };
        let json = serde_json::to_string(&refresh).unwrap();
        assert!(json.contains("\"kind\":\"refresh_publication_object\""));
        assert_eq!(serde_json::from_str::<Job>(&json).unwrap(), refresh);

        let delivery = Job::DeliverWebhook {
            delivery_id: "delivery_01HZX".into(),
        };
        let json = serde_json::to_string(&delivery).unwrap();
        assert!(!json.contains("webhook_id") && !json.contains("event\""));
        assert_eq!(serde_json::from_str::<Job>(&json).unwrap(), delivery);
    }

    #[test]
    fn versioned_envelopes_keep_stable_retry_and_continuation_identities() {
        let root = JobEnvelope::new(Job::Reindex { registry_id: 7 });
        root.validate().unwrap();
        let json = serde_json::to_string(&root).unwrap();
        let retried: JobEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(retried.operation_id, root.operation_id);
        assert_eq!(
            retried.payload_digest().unwrap(),
            root.payload_digest().unwrap()
        );

        let first = root
            .continued(Job::Reindex { registry_id: 7 }, "page-2".into())
            .unwrap();
        let duplicate = root
            .continued(Job::Reindex { registry_id: 7 }, "page-2".into())
            .unwrap();
        assert_eq!(first.operation_id, duplicate.operation_id);
        assert_eq!(first.continuation.as_ref().unwrap().sequence, 1);

        let second = first
            .continued(Job::Reindex { registry_id: 7 }, "page-3".into())
            .unwrap();
        assert_ne!(second.operation_id, first.operation_id);
        assert_eq!(second.continuation.as_ref().unwrap().sequence, 2);
    }

    #[test]
    fn legacy_envelopes_are_stable_per_transport_message() {
        let first = JobEnvelope::from_legacy(Job::RebuildDirectory, "transport-message-one");
        let retry = JobEnvelope::from_legacy(Job::RebuildDirectory, "transport-message-one");
        let other = JobEnvelope::from_legacy(Job::RebuildDirectory, "transport-message-two");
        assert_eq!(first.operation_id, retry.operation_id);
        assert_ne!(first.operation_id, other.operation_id);
        first.validate().unwrap();
    }
}
