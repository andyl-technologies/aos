//! The Cloudflare Queues implementation of the shared [`Queue`] port
//! (wasm32-only).
//!
//! The hub defers post-write propagation (surface regeneration, the directory
//! projection rebuild, read-model invalidation, webhook delivery, re-indexing)
//! to an asynchronous queue so the synchronous write stays fast. This is the
//! Worker's producer side: [`WorkerQueue`] implements
//! [`aos_hub_service::jobs::Queue`] over a bound Cloudflare Queue, wrapping
//! each [`Job`](aos_hub_service::jobs::Job) in a versioned, replay-safe
//! [`JobEnvelope`](aos_hub_service::jobs::JobEnvelope) message body.
//!
//! Every producer method follows the record-first contract (`RUN-8`, `CO-1`):
//! durable `worker_job_executions` rows are committed to SQL **before** any
//! Cloudflare Queue message is sent, so queue delivery always claims an
//! already-recorded row and never races duplicate row creation on delivery.

use std::sync::Arc;

use anyhow::anyhow;
use async_trait::async_trait;

use aos_hub_db::db::{Database, NewWorkerJob};
use aos_hub_service::jobs::Job;
use aos_hub_service::jobs::JobEnvelope;
use aos_hub_service::jobs::Queue;

/// A [`Queue`] backed by a bound Cloudflare Queue with record-first SQL
/// persistence in `worker_job_executions` (`RUN-8`).
///
/// Built per request from `env.queue(binding)` paired with the active
/// [`Database`] handle. Each [`Job`] is recorded in SQL first and then sent in
/// a JSON envelope the consumer validates and claims before execution.
pub struct WorkerQueue {
    queue: worker::Queue,
    db: Arc<Database>,
}

impl WorkerQueue {
    /// Wraps a bound Cloudflare Queue producer handle with the [`Database`]
    /// used to record durable `worker_job_executions` rows before send.
    #[must_use]
    pub fn new(queue: worker::Queue, db: Arc<Database>) -> WorkerQueue {
        WorkerQueue { queue, db }
    }

    /// Builds the producer from the Worker environment's queue binding using
    /// the remote `HubDb` SQL backend for record-first persistence.
    ///
    /// # Errors
    ///
    /// Returns an error if the named queue binding is absent.
    pub fn from_env(env: &worker::Env) -> worker::Result<WorkerQueue> {
        let db = Arc::new(Database::attach(Box::new(
            crate::remotebackend::RemoteHubBackend::new(env),
        )));
        Self::from_env_with_db(env, db)
    }

    /// Builds the producer from the Worker environment's queue binding reusing
    /// an existing [`Database`] handle (colocated `SqlDoBackend` or remote).
    ///
    /// # Errors
    ///
    /// Returns an error if the named queue binding is absent.
    pub fn from_env_with_db(env: &worker::Env, db: Arc<Database>) -> worker::Result<WorkerQueue> {
        Ok(WorkerQueue::new(
            env.queue(crate::handlers::bindings::QUEUE)?,
            db,
        ))
    }

    /// Durably records already-versioned envelopes in `worker_job_executions`
    /// and then enqueues them without replacing their identities (`RUN-8`).
    ///
    /// # Errors
    ///
    /// Returns an error if any envelope fails validation, if SQL record-first
    /// persistence fails, or if any Cloudflare batch cannot be accepted.
    pub async fn enqueue_envelopes(&self, envelopes: &[JobEnvelope]) -> anyhow::Result<()> {
        if envelopes.is_empty() {
            return Ok(());
        }
        let digests = validated_envelope_digests(envelopes)?;
        let descriptors = build_job_descriptors(envelopes, &digests);
        let now = aos_hub_model::clock::now_unix_secs();
        self.db.record_worker_jobs(&descriptors, now).await?;
        self.send_batches(envelopes).await
    }

    /// Atomically verifies the parent job's active claim fence, records child
    /// `worker_job_executions` rows in SQL, and then enqueues the child
    /// envelopes (`RUN-8`, `CO-1`).
    ///
    /// # Errors
    ///
    /// Returns an error if the parent claim is stale/expired/quarantined, if
    /// any child envelope fails validation or record-first persistence, or if
    /// Cloudflare Queues rejects the batch.
    pub async fn enqueue_envelopes_under_claim(
        &self,
        parent_operation_id: &str,
        parent_claim_token: &str,
        envelopes: &[JobEnvelope],
    ) -> anyhow::Result<()> {
        if envelopes.is_empty() {
            return Ok(());
        }
        let digests = validated_envelope_digests(envelopes)?;
        let descriptors = build_job_descriptors(envelopes, &digests);
        let now = aos_hub_model::clock::now_unix_secs();
        self.db
            .record_worker_jobs_under_claim(
                parent_operation_id,
                parent_claim_token,
                &descriptors,
                now,
            )
            .await?;
        self.send_batches(envelopes).await
    }

    async fn send_batches(&self, envelopes: &[JobEnvelope]) -> anyhow::Result<()> {
        for chunk in envelopes.chunks(100) {
            self.queue
                .send_batch(chunk.iter().cloned())
                .await
                .map_err(|err| anyhow!("queue send_batch: {err}"))?;
        }
        Ok(())
    }
}

fn validated_envelope_digests(envelopes: &[JobEnvelope]) -> anyhow::Result<Vec<String>> {
    let mut digests = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        envelope.validate()?;
        digests.push(envelope.payload_digest()?);
    }
    Ok(digests)
}

fn build_job_descriptors<'a>(
    envelopes: &'a [JobEnvelope],
    digests: &'a [String],
) -> Vec<NewWorkerJob<'a>> {
    envelopes
        .iter()
        .zip(digests.iter())
        .map(|(envelope, digest)| NewWorkerJob {
            operation_id: &envelope.operation_id,
            job_kind: envelope.kind(),
            payload_digest: digest,
        })
        .collect()
}

#[async_trait(?Send)]
impl Queue for WorkerQueue {
    async fn enqueue(&self, job: &Job) -> anyhow::Result<()> {
        // Record the durable execution row before sending the queue message so
        // at-least-once delivery always claims an already-recorded operation.
        let envelope = JobEnvelope::new(job.clone());
        self.enqueue_envelopes(&[envelope]).await
    }

    async fn enqueue_all(&self, jobs: &[Job]) -> anyhow::Result<()> {
        if jobs.is_empty() {
            return Ok(());
        }
        let envelopes = jobs
            .iter()
            .cloned()
            .map(JobEnvelope::new)
            .collect::<Vec<_>>();
        self.enqueue_envelopes(&envelopes).await
    }
}
