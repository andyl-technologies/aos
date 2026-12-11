//! Object-scoped R2 mutation coordination for the hybrid Worker.
//!
//! One Durable Object owns the visible mutations of one physical R2 key. It
//! serializes writes, multipart completion, and identity-checked deletion
//! without moving object bytes through the Native Hub. A durable delete
//! receipt prevents a retried claim from deleting a later write at the key.
//! Every visible provider mutation records its unknown-outcome fence before
//! dispatch and its terminal receipt before unlocking. Fences never expire;
//! HEAD absence cannot settle an outstanding mutation. External S3 and the
//! frozen cleanup route are not connected to this coordinator yet.
//!
//! The guard namespace and storage authority ID must remain stable for the
//! lifetime of a bucket/prefix. Rotating either while reusing that storage loses
//! its durable fences and receipts. An upload version cannot settle an already
//! dispatched unconditional R2 DELETE; authority rotation requires draining and
//! settling outstanding effects or moving to a never-reused bucket/prefix.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_hub_db::storage_work::StorageObjectIdentity;
use aos_hub_model::storage::PartTag;
use futures_util::lock::{Mutex, OwnedMutexGuard};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_bindgen::JsValue;
use worker::{
    DurableObject, Env, Headers, Method, Request, RequestInit, Response, State, durable_object,
};

const BINDING: &str = "HYBRID_OBJECT_GUARD";
const KEY_HEADER: &str = "x-aos-hybrid-object-key";
const DELIVERY_DEADLINE_HEADER: &str = "x-aos-guard-delivery-deadline";
const SESSION_ID_HEADER: &str = "x-aos-guard-session-id";
const NEXT_ATTEMPT_KEY: &str = "guard-next-attempt";
const INCARNATION_KEY: &str = "guard-incarnation";

use crate::hybrid_object_state::{
    DEFAULT_DELIVERY_DEADLINE_SECS, DEFAULT_DISPATCH_LAG_SECS, DeleteReceipt, Mutation,
    MutationKind, MutationOutcome, MutationReceipt, PendingIntent, ReadbackObservation,
    ReadbackSettlement, SessionClosureOutcome, SessionClosureRecord, StoredPending,
    check_delete_incarnation, check_delivery_deadline, check_session_not_closed,
    matches_delete_observation, observe_when_ready, recover_delete, recover_mutation,
    session_closure_storage_key, settle_unknown_pending_delete, settle_unknown_pending_mutation,
    validate_session_closure_write,
};
pub(crate) use crate::hybrid_object_state::{DeleteClaim, DeleteOutcome};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteRequest {
    operation_id: String,
    upload_id: String,
    parts: Vec<PartTag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_effect: Option<aos_hub_db::hybrid_ingress::OciDocumentEffect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_size: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationRequest {
    operation_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptCheckRequest {
    operation_id: String,
    expected_sha256: String,
    expected_size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseSessionRequest {
    session_id: String,
    outcome: SessionClosureOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadClosureRequest {
    session_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum GuardReply {
    Acknowledged,
    MultipartCompleted {
        etag: String,
    },
    Delete {
        outcome: DeleteOutcome,
    },
    Head {
        object: Option<StorageObjectIdentity>,
        /// Monotonic guard incarnation observed alongside this HEAD (`EFF-6`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guard_incarnation: Option<u64>,
    },
    Receipt {
        outcome: Option<MutationOutcome>,
    },
    Closure {
        closure: Option<SessionClosureRecord>,
    },
}

/// Coordinates visible writes and reviewed deletion for one R2 object key.
#[durable_object]
pub struct HybridObjectGuard {
    pub(crate) state: State,
    pub(crate) env: Env,
    gate: Arc<Mutex<()>>,
}

impl DurableObject for HybridObjectGuard {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            gate: Arc::new(Mutex::new(())),
        }
    }

    async fn fetch(&self, mut request: Request) -> worker::Result<Response> {
        let Some(key) = request.headers().get(KEY_HEADER)? else {
            return Response::error("object key is required", 400);
        };
        if !valid_key(&key) || !self.matches_key(&key)? {
            return Response::error("object key does not match its guard", 400);
        }
        // EFF-13: enforce caller-to-guard delivery deadline on entry against
        // the guard's own clock before touching guard storage or provider I/O.
        if let Some(raw_deadline) = request.headers().get(DELIVERY_DEADLINE_HEADER)? {
            let Ok(deadline) = raw_deadline.parse::<i64>() else {
                return Response::error("invalid guard delivery deadline", 400);
            };
            let now = aos_hub_model::clock::now_unix_secs();
            if check_delivery_deadline(Some(deadline), now).is_err() {
                return Response::error("guard request delivery deadline expired", 408);
            }
        }

        let path = request.url()?.path().to_owned();
        if path == crate::oci_cleanup::PHYSICAL_PATH {
            return crate::oci_cleanup::physical_fetch(
                self,
                &key,
                &mut request,
                Arc::clone(&self.gate),
            )
            .await;
        }
        if path == crate::oci_sdk_emulation::anchor::PHYSICAL_PATH {
            return crate::oci_sdk_emulation::anchor::physical_fetch(
                self,
                &key,
                &mut request,
                Arc::clone(&self.gate),
            )
            .await;
        }
        if path == crate::oci_projection::PHYSICAL_PATH {
            return crate::oci_projection::physical_fetch(
                self,
                &key,
                &mut request,
                Arc::clone(&self.gate),
            )
            .await;
        }
        let _permit = acquire_gate(Arc::clone(&self.gate)).await;
        #[cfg(feature = "do-e2e")]
        if path == "/_e2e/managed-gc-state" {
            return crate::managed_gc_sdk_observer::inspect_guard(self, &key, &mut request).await;
        }
        if key.starts_with(crate::mirror_import::inventory::CACHE_PREFIX) {
            if matches!(
                path.as_str(),
                crate::mirror_import::membership::PHYSICAL_PATH
                    | crate::mirror_import::membership::CANDIDATE_PHYSICAL_PATH
            ) {
                return crate::mirror_import::membership::physical_fetch(self, &key, &mut request)
                    .await;
            }
            if path == crate::mirror_import::inventory::PHYSICAL_PATH {
                return crate::mirror_import::inventory::physical_fetch(self, &key, &mut request)
                    .await;
            }
            return Response::error("semantic cache keys admit no provider operations", 403);
        }
        if matches!(
            path.as_str(),
            "/mirror-final-guard-batch" | "/mirror-candidate-final-guard-batch"
        ) {
            return crate::mirror_import::guard_proof::batch::physical_fetch(
                self,
                &key,
                &mut request,
                path == "/mirror-candidate-final-guard-batch",
            )
            .await;
        }
        if matches!(
            path.as_str(),
            "/mirror-final-guard" | "/mirror-candidate-final-guard"
        ) {
            return crate::mirror_import::guard_proof::physical_fetch(
                self,
                &key,
                &mut request,
                path == "/mirror-candidate-final-guard",
            )
            .await;
        }
        if matches!(
            path.as_str(),
            "/mirror-transfer"
                | "/mirror-source"
                | "/mirror-stage-ack"
                | "/mirror-candidate-transfer"
                | "/mirror-candidate-source"
                | "/mirror-candidate-stage-ack"
        ) {
            return crate::mirror_import::runtime::fetch(self, &key, &mut request).await;
        }
        #[cfg(feature = "do-e2e")]
        if path == "/_e2e/direct-guard" {
            return crate::direct_guard::conformance_physical_fetch(
                &mut request,
                &self.env,
                &self.state,
            )
            .await;
        }
        if path == "/direct-guard-turn" {
            return crate::direct_guard::physical_fetch(&mut request, &self.env, &self.state).await;
        }
        if path == crate::direct_guard::INLINE_TURN_PATH {
            return crate::direct_guard::inline_physical_fetch(
                &mut request,
                &self.env,
                &self.state,
            )
            .await;
        }
        if matches!(
            path.as_str(),
            aos_hub_db::direct_upload::DIRECT_FINAL_GUARD_PATH
                | aos_hub_db::direct_upload::DIRECT_AUTHORITY_LOOKUP_PATH
        ) {
            return crate::direct_guard::physical_lookup(&mut request, &self.env, &self.state)
                .await;
        }
        crate::direct_guard::deny_legacy(&self.state.storage())
            .await
            .map_err(storage_error)?;
        crate::mirror_import::runtime::deny_other_owner(&self.state.storage())
            .await
            .map_err(storage_error)?;
        let bucket = self
            .env
            .bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
        // UP-21: deterministically reject delayed or replayed mutations/reads
        // carrying a session header whose book has already been closed.
        if let Some(session_id) = request.headers().get(SESSION_ID_HEADER)?
            && !matches!(path.as_str(), "/close-session" | "/read-closure")
        {
            let closure = self
                .state
                .storage()
                .get::<SessionClosureRecord>(&session_closure_storage_key(&session_id))
                .await?;
            if check_session_not_closed(closure.as_ref()).is_err() {
                return Response::error("guard session already closed", 409);
            }
        }
        // Automatically repair any stale pending fence whose receipt already
        // exists, and settle undispatched or post-lag unknown intents before
        // admitting any operation on this key.
        self.repair_pending_state(Some(&bucket), &key).await?;
        let result = match request.url()?.path() {
            "/check-receipt" if request.method() == Method::Post => {
                let check: ReceiptCheckRequest = request.json().await?;
                let mutation = mutation(
                    &key,
                    &check.operation_id,
                    MutationKind::MultipartCompletion,
                    &(&check.expected_sha256, check.expected_size),
                )?;
                let receipt = self
                    .state
                    .storage()
                    .get::<MutationReceipt>(&receipt_key(&mutation))
                    .await?;
                let outcome = match receipt {
                    Some(receipt) => {
                        let pending = self.pending_mutation().await?;
                        let legacy = self.pending_delete().await?;
                        recover_mutation(
                            &mutation,
                            Some(&receipt),
                            pending.as_ref().map(|item| &item.intent),
                            legacy.as_ref().map(|item| &item.intent),
                        )
                        .map_err(storage_error)?
                    }
                    None => None,
                };
                GuardReply::Receipt { outcome }
            }
            // This is an internal metadata RPC: POST preserves its JSON reply,
            // unlike HTTP HEAD, whose response body may be stripped.
            "/head" if request.method() == Method::Post => {
                let pending = self.pending_mutation().await?;
                let legacy = self.pending_delete().await?;
                let object = observe_when_ready(
                    pending.as_ref().map(|item| &item.intent),
                    legacy.as_ref().map(|item| &item.intent),
                    || crate::surface::hybrid_r2_head(bucket, &key),
                )
                .await
                .map_err(storage_error)?;
                let guard_incarnation = Some(self.current_incarnation().await?);
                GuardReply::Head {
                    object: object.map(|head| StorageObjectIdentity {
                        key,
                        size: head.size,
                        etag: head.etag,
                        provider_version: Some(head.version),
                    }),
                    guard_incarnation,
                }
            }
            "/put" if request.method() == Method::Put => {
                let operation: OperationRequest = request.json().await?;
                let mutation =
                    mutation(&key, &operation.operation_id, MutationKind::EmptyPut, &())?;
                match self
                    .begin_mutation_with_expectation(&mutation, None, Some(0))
                    .await?
                {
                    Some(MutationOutcome::Acknowledged) => {}
                    Some(MutationOutcome::NotPerformed) => {
                        return Response::error("empty put settled as not performed", 409);
                    }
                    Some(_) => {
                        return Response::error("invalid empty put receipt", 500);
                    }
                    None => {
                        let attempt = self.pending_mutation_attempt().await?;
                        self.mark_mutation_dispatched(&mutation).await?;
                        if let Some(attempt) = attempt {
                            crate::surface::hybrid_r2_put_with_attempt(bucket, &key, &[], attempt)
                                .await
                                .map_err(storage_error)?;
                        } else {
                            crate::surface::hybrid_r2_put(bucket, &key, &[])
                                .await
                                .map_err(storage_error)?;
                        }
                        self.finish_mutation(mutation, MutationOutcome::Acknowledged)
                            .await?;
                    }
                }
                GuardReply::Acknowledged
            }
            "/complete" if request.method() == Method::Post => {
                let completion: CompleteRequest = request.json().await?;
                if completion.upload_id.is_empty()
                    || completion.upload_id.len() > 2048
                    || completion.parts.is_empty()
                    || completion.parts.len() > 10_000
                {
                    return Response::error("invalid multipart completion", 400);
                }
                let mutation = if let Some(effect) = &completion.managed_effect {
                    mutation(
                        &key,
                        &completion.operation_id,
                        MutationKind::MultipartCompletion,
                        &(&completion.upload_id, &completion.parts, effect),
                    )?
                } else if let (Some(sha256), Some(size)) = (
                    completion.expected_sha256.as_ref(),
                    completion.expected_size,
                ) {
                    mutation(
                        &key,
                        &completion.operation_id,
                        MutationKind::MultipartCompletion,
                        &(sha256, size),
                    )?
                } else {
                    mutation(
                        &key,
                        &completion.operation_id,
                        MutationKind::MultipartCompletion,
                        &(&completion.upload_id, &completion.parts),
                    )?
                };
                let outcome = match self
                    .begin_mutation_with_expectation(
                        &mutation,
                        completion.expected_sha256.clone(),
                        completion.expected_size,
                    )
                    .await?
                {
                    Some(outcome) => outcome,
                    None => {
                        let (etag, settled_owner) = if let Some(effect) = &completion.managed_effect
                        {
                            // The full-key turn and pending intent are already retained.
                            // Failed permission leaves that unknown fence intact.
                            crate::oci_document_effect::dispatch_after(
                                crate::oci_sdk_emulation::OciProviderConfig::load(&self.env),
                                |accepted| accepted.check_effect(&self.env, effect),
                                |accepted| {
                                    let key = &key;
                                    let upload_id = &completion.upload_id;
                                    let parts = &completion.parts;
                                    let mutation = &mutation;
                                    async move {
                                        accepted
                                            .verify_anchor(&self.env, Some(effect.expires_at))
                                            .await?;
                                        self.mark_mutation_dispatched(mutation)
                                            .await
                                            .map_err(|err| anyhow::anyhow!("{err}"))?;
                                        complete_document_sdk(
                                            &self.state,
                                            _permit,
                                            &self.env,
                                            key,
                                            upload_id,
                                            parts,
                                            effect,
                                            &accepted,
                                        )
                                        .await
                                    }
                                },
                            )
                            .await
                            .map(|(etag, owner)| (etag, Some(owner)))
                            .map_err(storage_error)?
                        } else {
                            self.mark_mutation_dispatched(&mutation).await?;
                            (
                                crate::surface::hybrid_r2_complete(
                                    bucket,
                                    &key,
                                    &completion.upload_id,
                                    &completion.parts,
                                )
                                .await
                                .map_err(storage_error)?,
                                None,
                            )
                        };
                        let outcome = MutationOutcome::MultipartCompleted { etag };
                        self.finish_mutation(mutation, outcome.clone()).await?;
                        drop(settled_owner);
                        outcome
                    }
                };
                let MutationOutcome::MultipartCompleted { etag } = outcome else {
                    return Response::error("invalid completion receipt", 500);
                };
                GuardReply::MultipartCompleted { etag }
            }
            "/delete" if request.method() == Method::Post => {
                let claim: DeleteClaim = request.json().await?;
                let outcome = self.delete_if_matches(bucket, &key, claim).await?;
                GuardReply::Delete { outcome }
            }
            "/delete-staging" if request.method() == Method::Delete => {
                let operation: OperationRequest = request.json().await?;
                let mutation = mutation(
                    &key,
                    &operation.operation_id,
                    MutationKind::StagingDelete,
                    &(),
                )?;
                match self
                    .begin_mutation_with_expectation(&mutation, None, None)
                    .await?
                {
                    Some(MutationOutcome::Acknowledged) => {}
                    Some(MutationOutcome::NotPerformed) => {
                        return Response::error("staging delete settled as not performed", 409);
                    }
                    Some(_) => {
                        return Response::error("invalid staging delete receipt", 500);
                    }
                    None => {
                        self.mark_mutation_dispatched(&mutation).await?;
                        crate::surface::hybrid_r2_delete(bucket, &key)
                            .await
                            .map_err(storage_error)?;
                        self.finish_mutation(mutation, MutationOutcome::Acknowledged)
                            .await?;
                    }
                }
                GuardReply::Acknowledged
            }
            "/close-session" if request.method() == Method::Post => {
                let close: CloseSessionRequest = request.json().await?;
                let ckey = session_closure_storage_key(&close.session_id);
                let existing = self
                    .state
                    .storage()
                    .get::<SessionClosureRecord>(&ckey)
                    .await?;
                let incarnation = Some(self.current_incarnation().await?);
                let candidate = SessionClosureRecord {
                    session_id: close.session_id,
                    outcome: close.outcome,
                    closed_at: aos_hub_model::clock::now_unix_secs(),
                    incarnation,
                    reason: close.reason,
                };
                validate_session_closure_write(existing.as_ref(), &candidate)
                    .map_err(storage_error)?;
                let persisted = match existing {
                    Some(prior) => prior,
                    None => {
                        self.state.storage().put(&ckey, &candidate).await?;
                        candidate
                    }
                };
                GuardReply::Closure {
                    closure: Some(persisted),
                }
            }
            "/read-closure" if request.method() == Method::Post => {
                let query: ReadClosureRequest = request.json().await?;
                let closure = self
                    .state
                    .storage()
                    .get::<SessionClosureRecord>(&session_closure_storage_key(&query.session_id))
                    .await?;
                GuardReply::Closure { closure }
            }
            _ => return Response::error("not found", 404),
        };
        Response::from_json(&result)
    }

    async fn alarm(&self) -> worker::Result<Response> {
        let _permit = acquire_gate(Arc::clone(&self.gate)).await;
        if let Some(key) = self.state.storage().get::<String>("pending-key").await? {
            if let Ok(bucket) = self
                .env
                .bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)
            {
                self.repair_pending_state(Some(&bucket), &key).await?;
            }
            let still_pending =
                self.pending_mutation().await?.is_some() || self.pending_delete().await?.is_some();
            if still_pending {
                self.schedule_recovery_alarm().await?;
            } else {
                let _ = self.state.storage().delete("pending-key").await;
            }
        }
        if self
            .state
            .storage()
            .get::<bool>(crate::mirror_import::membership::MARKER)
            .await?
            == Some(true)
        {
            return crate::mirror_import::membership::expire(self).await;
        }
        crate::mirror_import::inventory::expire(self).await
    }
}

impl HybridObjectGuard {
    fn matches_key(&self, key: &str) -> worker::Result<bool> {
        let binding = self.env.durable_object(BINDING)?;
        let expected = binding.id_from_name(&guard_name(&self.env, key)?)?;
        Ok(expected.to_string() == self.state.id().to_string())
    }

    async fn pending_delete(&self) -> worker::Result<Option<PendingIntent<DeleteClaim>>> {
        Ok(self
            .state
            .storage()
            .get::<StoredPending<DeleteClaim>>("pending-delete")
            .await?
            .map(StoredPending::into_pending_intent))
    }

    async fn pending_mutation(&self) -> worker::Result<Option<PendingIntent<Mutation>>> {
        Ok(self
            .state
            .storage()
            .get::<StoredPending<Mutation>>("pending-mutation")
            .await?
            .map(StoredPending::into_pending_intent))
    }

    async fn pending_mutation_attempt(&self) -> worker::Result<Option<u64>> {
        Ok(self
            .pending_mutation()
            .await?
            .and_then(|pending| pending.attempt))
    }

    /// Allocates and durably persists the next strictly monotonic attempt
    /// number (`1, 2, ...`); this counter is never pruned (`EFF-3`).
    async fn allocate_next_attempt(&self) -> worker::Result<u64> {
        let current = self
            .state
            .storage()
            .get::<u64>(NEXT_ATTEMPT_KEY)
            .await?
            .unwrap_or(0);
        let next = current
            .checked_add(1)
            .ok_or_else(|| worker::Error::RustError("guard attempt counter exhausted".into()))?;
        self.state.storage().put(NEXT_ATTEMPT_KEY, next).await?;
        Ok(next)
    }

    /// Reads the guard's current monotonic incarnation counter (`EFF-6`).
    async fn current_incarnation(&self) -> worker::Result<u64> {
        Ok(self
            .state
            .storage()
            .get::<u64>(INCARNATION_KEY)
            .await?
            .unwrap_or(0))
    }

    /// Advances and durably persists the guard's monotonic incarnation counter
    /// after a committed visible PUT/COMPLETE/DELETE (`EFF-6`).
    async fn advance_incarnation(&self) -> worker::Result<u64> {
        let current = self.current_incarnation().await?;
        let next = current.checked_add(1).ok_or_else(|| {
            worker::Error::RustError("guard incarnation counter exhausted".into())
        })?;
        self.state.storage().put(INCARNATION_KEY, next).await?;
        Ok(next)
    }

    async fn schedule_recovery_alarm(&self) -> worker::Result<()> {
        let delay = u64::try_from(DEFAULT_DISPATCH_LAG_SECS.saturating_add(1)).unwrap_or(16);
        self.state
            .storage()
            .set_alarm(Duration::from_secs(delay))
            .await
    }

    /// Repairs stale pending fences on entry to every operation and alarm turn.
    ///
    /// 1. If a terminal receipt for `pending` already exists (crash between
    ///    `write_receipt` and `clear_pending`), clears `pending` immediately.
    /// 2. If `pending` is still `Reserved` (never dispatched), records a
    ///    durable `NotPerformed` receipt and clears `pending`.
    /// 3. If `pending` is `Dispatched` and `bucket` is available, attempts
    ///    bounded `dispatch_lag` read-back settlement via
    ///    [`settle_unknown_pending_mutation`] / [`settle_unknown_pending_delete`].
    async fn repair_pending_state(
        &self,
        bucket: Option<&worker::Bucket>,
        key: &str,
    ) -> worker::Result<()> {
        let now = aos_hub_model::clock::now_unix_secs();

        if let Some(pending) = self.pending_mutation().await? {
            let rkey = receipt_key(&pending.intent);
            if let Some(receipt) = self.state.storage().get::<MutationReceipt>(&rkey).await? {
                if receipt.mutation == pending.intent {
                    self.state.storage().delete("pending-mutation").await?;
                }
            } else if pending.can_clear_undispatched() {
                self.finish_mutation(pending.intent, MutationOutcome::NotPerformed)
                    .await?;
            } else if let Some(bucket) = bucket {
                let observed = readback_observation(bucket, key, pending.expected_sha256.is_some())
                    .await
                    .map_err(storage_error)?;
                let settlement = settle_unknown_pending_mutation(
                    &pending,
                    observed.as_ref(),
                    now,
                    DEFAULT_DISPATCH_LAG_SECS,
                )
                .map_err(storage_error)?;
                if let ReadbackSettlement::Settled(outcome) = settlement {
                    self.finish_mutation(pending.intent, outcome).await?;
                }
            }
        }

        if let Some(pending) = self.pending_delete().await? {
            let rkey = format!("delete-receipt:{}", pending.intent.claim_id);
            if let Some(receipt) = self.state.storage().get::<DeleteReceipt>(&rkey).await? {
                if receipt.claim == pending.intent {
                    self.state.storage().delete("pending-delete").await?;
                }
            } else if pending.can_clear_undispatched() {
                self.finish_delete(pending.intent, DeleteOutcome::NotPerformed)
                    .await?;
            } else if let Some(bucket) = bucket
                && pending.dispatch_lag_elapsed(now, DEFAULT_DISPATCH_LAG_SECS)
            {
                let head = crate::surface::hybrid_r2_head(bucket.clone(), key)
                    .await
                    .map_err(storage_error)?;
                if let ReadbackSettlement::Settled(outcome) = settle_unknown_pending_delete(
                    &pending,
                    head.as_ref(),
                    now,
                    DEFAULT_DISPATCH_LAG_SECS,
                ) {
                    self.finish_delete(pending.intent, outcome).await?;
                }
            }
        }

        Ok(())
    }

    pub(crate) async fn begin_mutation(
        &self,
        mutation: &Mutation,
    ) -> worker::Result<Option<MutationOutcome>> {
        self.begin_mutation_with_expectation(mutation, None, None)
            .await
    }

    pub(crate) async fn begin_mutation_with_expectation(
        &self,
        mutation: &Mutation,
        expected_sha256: Option<String>,
        expected_size: Option<u64>,
    ) -> worker::Result<Option<MutationOutcome>> {
        if let Ok(bucket) = self
            .env
            .bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)
        {
            self.repair_pending_state(Some(&bucket), &mutation.key)
                .await?;
        } else {
            self.repair_pending_state(None, &mutation.key).await?;
        }
        let receipt = self
            .state
            .storage()
            .get::<MutationReceipt>(&receipt_key(mutation))
            .await?;
        let pending = self.pending_mutation().await?;
        let legacy = self.pending_delete().await?;
        let replay = recover_mutation(
            mutation,
            receipt.as_ref(),
            pending.as_ref().map(|item| &item.intent),
            legacy.as_ref().map(|item| &item.intent),
        )
        .map_err(storage_error)?;
        if replay.is_some() {
            if pending.as_ref().map(|item| &item.intent) == Some(mutation) {
                self.state.storage().delete("pending-mutation").await?;
            }
        } else {
            let attempt = self.allocate_next_attempt().await?;
            let intent = PendingIntent::reserved(mutation.clone())
                .with_expected_content(expected_sha256, expected_size)
                .with_attempt(attempt);
            // Persist before dispatch: process eviction must not unlock a late effect.
            self.state
                .storage()
                .put("pending-key", &mutation.key)
                .await?;
            self.state
                .storage()
                .put("pending-mutation", &intent)
                .await?;
            self.schedule_recovery_alarm().await?;
        }
        Ok(replay)
    }

    /// Marks an already-reserved pending mutation as dispatched with the
    /// current Unix timestamp immediately before initiating provider I/O.
    pub(crate) async fn mark_mutation_dispatched(&self, mutation: &Mutation) -> worker::Result<()> {
        let Some(mut pending) = self.pending_mutation().await? else {
            return Err(worker::Error::RustError(
                "pending mutation disappeared before dispatch".into(),
            ));
        };
        if pending.intent != *mutation {
            return Err(worker::Error::RustError(
                "pending mutation changed before dispatch".into(),
            ));
        }
        pending.mark_dispatched_at(aos_hub_model::clock::now_unix_secs());
        self.state.storage().put("pending-mutation", &pending).await
    }

    pub(crate) async fn finish_mutation(
        &self,
        mutation: Mutation,
        outcome: MutationOutcome,
    ) -> worker::Result<()> {
        let pending = self.pending_mutation().await?;
        let attempt = pending
            .as_ref()
            .filter(|item| item.intent == mutation)
            .and_then(|item| item.attempt);
        let incarnation = if !matches!(outcome, MutationOutcome::NotPerformed) {
            Some(self.advance_incarnation().await?)
        } else {
            Some(self.current_incarnation().await?)
        };
        let receipt = MutationReceipt {
            mutation,
            outcome,
            attempt,
            incarnation,
        };
        self.state
            .storage()
            .put(&receipt_key(&receipt.mutation), &receipt)
            .await?;
        // A crash between these writes is repaired automatically on the next
        // entry by `repair_pending_state`. Never clear another operation's fence.
        if pending.as_ref().map(|item| &item.intent) == Some(&receipt.mutation) {
            self.state.storage().delete("pending-mutation").await?;
        }
        Ok(())
    }

    async fn finish_delete(
        &self,
        claim: DeleteClaim,
        outcome: DeleteOutcome,
    ) -> worker::Result<()> {
        let pending = self.pending_delete().await?;
        let attempt = pending
            .as_ref()
            .filter(|item| item.intent == claim)
            .and_then(|item| item.attempt);
        let incarnation = if matches!(outcome, DeleteOutcome::Deleted { .. }) {
            Some(self.advance_incarnation().await?)
        } else {
            Some(self.current_incarnation().await?)
        };
        let rkey = format!("delete-receipt:{}", claim.claim_id);
        self.state
            .storage()
            .put(
                &rkey,
                DeleteReceipt {
                    claim: claim.clone(),
                    outcome,
                    attempt,
                    incarnation,
                },
            )
            .await?;
        if pending.as_ref().map(|item| &item.intent) == Some(&claim) {
            self.state.storage().delete("pending-delete").await?;
        }
        Ok(())
    }

    async fn delete_if_matches(
        &self,
        bucket: worker::Bucket,
        key: &str,
        claim: DeleteClaim,
    ) -> worker::Result<DeleteOutcome> {
        if !valid_claim(&claim) {
            return Err(worker::Error::RustError("invalid delete claim".into()));
        }

        #[cfg(feature = "do-e2e")]
        let trace = crate::managed_gc_sdk_observer::from_env(
            &self.env,
            crate::managed_gc_sdk_observer::Scope::ManagedGcGuard,
            key,
            &claim.claim_id,
        );

        // Keep receipts per claim so a frequently reused object key never
        // grows one storage value past Durable Object limits.
        let rkey = format!("delete-receipt:{}", claim.claim_id);
        let receipt = self.state.storage().get::<DeleteReceipt>(&rkey).await?;
        let pending = self.pending_delete().await?;

        // Recovery runs before any provider call. A pending claim without a
        // terminal receipt may still have an outstanding R2 request.
        if let Some(outcome) = recover_delete(
            &claim,
            receipt.as_ref(),
            pending.as_ref().map(|item| &item.intent),
        )
        .map_err(storage_error)?
        {
            if pending.as_ref().map(|item| &item.intent) == Some(&claim) {
                self.state.storage().delete("pending-delete").await?;
            }
            #[cfg(feature = "do-e2e")]
            if let Some(trace) = &trace {
                trace.finish();
            }
            return Ok(outcome);
        }

        // EFF-6: when the caller supplies `expected_incarnation`, refuse stale
        // deletions immediately if the guard's incarnation counter has moved past it.
        let current_incarnation = self.current_incarnation().await?;
        if !check_delete_incarnation(&claim, current_incarnation) {
            let outcome = DeleteOutcome::PreconditionFailed;
            self.finish_delete(claim, outcome.clone()).await?;
            #[cfg(feature = "do-e2e")]
            if let Some(trace) = &trace {
                trace.finish();
            }
            return Ok(outcome);
        }

        // GC observation shares the mutation boundary. A provider HEAD (even
        // absence) cannot authorize GC while an older write/delete may finish.
        let mutation = self.pending_mutation().await?;
        let head = observe_when_ready(
            mutation.as_ref().map(|item| &item.intent),
            pending.as_ref().map(|item| &item.intent),
            || async {
                #[cfg(feature = "do-e2e")]
                let call = trace
                    .as_ref()
                    .and_then(|trace| trace.call(crate::managed_gc_sdk_observer::Method::Head));
                let result = crate::surface::hybrid_r2_head(bucket.clone(), key).await;
                #[cfg(feature = "do-e2e")]
                if let Some(call) = call {
                    use crate::managed_gc_sdk_observer::Outcome;
                    let outcome = match &result {
                        Ok(Some(head)) => Outcome::Object {
                            size: head.size,
                            etag: head.etag.clone(),
                            version: head.version.clone(),
                        },
                        Ok(None) => Outcome::Absent,
                        Err(_) => Outcome::Unknown,
                    };
                    call.finish(outcome);
                }
                result
            },
        )
        .await
        .map_err(storage_error)?;
        let outcome = match head {
            None => DeleteOutcome::NotFound,
            Some(head) if !matches_delete_observation(&claim, &head) => {
                DeleteOutcome::PreconditionFailed
            }
            Some(_) => {
                let attempt = self.allocate_next_attempt().await?;
                let mut intent = PendingIntent::reserved(claim.clone()).with_attempt(attempt);
                self.state.storage().put("pending-key", &key).await?;
                self.state.storage().put("pending-delete", &intent).await?;
                self.schedule_recovery_alarm().await?;
                intent.mark_dispatched_at(aos_hub_model::clock::now_unix_secs());
                self.state.storage().put("pending-delete", &intent).await?;
                #[cfg(feature = "do-e2e")]
                let call = trace
                    .as_ref()
                    .and_then(|trace| trace.call(crate::managed_gc_sdk_observer::Method::Delete));
                let result = crate::surface::hybrid_r2_delete(bucket, key).await;
                #[cfg(feature = "do-e2e")]
                if let Some(call) = call {
                    use crate::managed_gc_sdk_observer::Outcome;
                    call.finish(if result.is_ok() {
                        Outcome::Resolved
                    } else {
                        Outcome::Unknown
                    });
                }
                result.map_err(storage_error)?;
                DeleteOutcome::Deleted {
                    etag: claim.expected_etag.clone(),
                }
            }
        };

        self.finish_delete(claim, outcome.clone()).await?;
        #[cfg(feature = "do-e2e")]
        if let Some(trace) = &trace {
            trace.finish();
        }
        Ok(outcome)
    }
}

/// Reads bounded provider metadata (and full SHA-256 when required for
/// `MultipartCompletion` read-back settlement).
async fn readback_observation(
    bucket: &worker::Bucket,
    key: &str,
    verify_sha256: bool,
) -> Result<Option<ReadbackObservation>> {
    let Some(head) = crate::surface::hybrid_r2_head(bucket.clone(), key).await? else {
        return Ok(None);
    };
    let verified_sha256 = if verify_sha256
        && head.size <= aos_hub_db::hybrid_ingress::MAX_HYBRID_OCI_CHUNK_BYTES as u64
    {
        if let Some(object) = bucket.get(key).execute().await? {
            if let Some(body) = object.body() {
                let bytes = body.bytes().await?;
                if bytes.len() as u64 == head.size {
                    Some(hex::encode(Sha256::digest(&bytes)))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    Ok(Some(ReadbackObservation {
        size: head.size,
        etag: head.etag,
        version: head.version,
        verified_sha256,
        guard_attempt: head.guard_attempt,
    }))
}

fn mutation<T: Serialize>(
    key: &str,
    operation_id: &str,
    kind: MutationKind,
    payload: &T,
) -> worker::Result<Mutation> {
    Mutation::new(key, operation_id, kind, payload).map_err(storage_error)
}

pub(crate) fn receipt_key(mutation: &Mutation) -> String {
    format!("mutation-receipt:{}", mutation.operation_id)
}

pub(crate) async fn acquire_gate(gate: Arc<Mutex<()>>) -> OwnedMutexGuard<()> {
    loop {
        if let Some(permit) = gate.try_lock_owned() {
            return permit;
        }
        // Workerd needs a runtime event while a request waits on local state.
        worker::Delay::from(Duration::from_millis(25)).await;
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 2048
        && !key.starts_with('/')
        && !key.chars().any(char::is_control)
        && key.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn valid_claim(claim: &DeleteClaim) -> bool {
    !claim.claim_id.is_empty()
        && claim.claim_id.len() <= 128
        && claim
            .claim_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        && aos_hub_model::delivery_http::strong_if_match_etag(&claim.expected_etag).is_ok()
        && claim
            .expected_provider_version
            .as_deref()
            .is_none_or(aos_hub_db::storage_work::valid_provider_version)
        && claim
            .expected_hash
            .as_ref()
            .is_none_or(|hash| !hash.is_empty() && hash.len() <= 128)
}

pub(crate) fn guard_name(env: &Env, key: &str) -> worker::Result<String> {
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    Ok(format!("{deployment}:{}", hex::encode(Sha256::digest(key))))
}

fn storage_error(error: anyhow::Error) -> worker::Error {
    worker::Error::RustError(format!("hybrid R2 mutation failed: {error:#}"))
}

async fn call(
    env: &Env,
    key: &str,
    path: &str,
    method: Method,
    body: JsValue,
) -> Result<GuardReply> {
    if !valid_key(key) {
        bail!("invalid hybrid R2 object key");
    }
    let namespace = env.durable_object(BINDING)?;
    let stub = namespace.id_from_name(&guard_name(env, key)?)?.get_stub()?;
    let headers = Headers::new();
    headers.set(KEY_HEADER, key)?;
    let delivery_deadline =
        aos_hub_model::clock::now_unix_secs().saturating_add(DEFAULT_DELIVERY_DEADLINE_SECS);
    headers.set(DELIVERY_DEADLINE_HEADER, &delivery_deadline.to_string())?;
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_body(Some(body));
    let request = Request::new_with_init(&format!("https://hybrid-object{path}"), &init)?;
    let mut response = stub.fetch_with_request(request).await?;
    if !(200..300).contains(&response.status_code()) {
        bail!(
            "hybrid object guard returned status {}",
            response.status_code()
        );
    }
    response.json::<GuardReply>().await.map_err(Into::into)
}

/// Observes metadata while denying unknown mutation outcomes before provider I/O.
///
/// # Errors
/// Returns an error while any mutation is fenced, for an invalid exact key,
/// or for failed guard/provider access. Absence never retires a fence or receipt.
pub(crate) async fn head(env: &Env, key: &str) -> Result<Option<crate::r2_adapter::R2HeadObject>> {
    let reply = call(env, key, "/head", Method::Post, JsValue::NULL).await?;
    match reply {
        GuardReply::Head {
            object,
            guard_incarnation,
        } => object
            .map(|object| {
                anyhow::ensure!(
                    object.key == key,
                    "guard HEAD returned a different object key"
                );
                Ok(crate::r2_adapter::R2HeadObject {
                    size: object.size,
                    etag: object.etag,
                    version: object
                        .provider_version
                        .context("guard HEAD returned no upload version")?,
                    guard_attempt: None,
                    guard_incarnation,
                })
            })
            .transpose(),
        _ => bail!("unexpected object HEAD reply"),
    }
}

/// Stages bytes in R2 and commits the visible object through its guard.
///
/// Each invocation allocates a fresh operation ID. Callers needing receipt-cache
/// replay on retries should use [`put_with_operation`] with a stable ID.
pub(crate) async fn put(env: &Env, key: &str, bytes: &[u8]) -> Result<()> {
    put_with_operation(env, key, bytes, &uuid::Uuid::new_v4().to_string()).await
}

/// Stages bytes in R2 and commits the visible object with a caller-supplied
/// deterministic `operation_id` so retries hit the durable receipt cache.
///
/// # Errors
///
/// Returns an error for oversized payloads, an unknown prior mutation, a
/// conflicting receipt payload, or provider/storage failures.
pub(crate) async fn put_with_operation(
    env: &Env,
    key: &str,
    bytes: &[u8],
    operation_id: &str,
) -> Result<()> {
    if bytes.is_empty() {
        return put_empty_with_operation(env, key, operation_id).await;
    }
    anyhow::ensure!(
        bytes.len() <= aos_hub_db::hybrid_ingress::MAX_HYBRID_OCI_CHUNK_BYTES,
        "hybrid object body exceeds the upload limit"
    );
    let expected_sha256 = hex::encode(Sha256::digest(bytes));
    let expected_size = bytes.len() as u64;
    let check_body = serde_json::to_string(&ReceiptCheckRequest {
        operation_id: operation_id.into(),
        expected_sha256: expected_sha256.clone(),
        expected_size,
    })?;
    if let GuardReply::Receipt {
        outcome: Some(outcome),
    } = call(
        env,
        key,
        "/check-receipt",
        Method::Post,
        JsValue::from_str(&check_body),
    )
    .await?
    {
        return match outcome {
            MutationOutcome::MultipartCompleted { .. } => Ok(()),
            MutationOutcome::NotPerformed => {
                bail!("hybrid object put settled as not performed")
            }
            _ => bail!("unexpected cached put receipt outcome"),
        };
    }

    let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
    let upload_id = crate::surface::hybrid_r2_create_multipart(bucket.clone(), key).await?;
    let staged =
        crate::surface::hybrid_r2_upload_part(bucket.clone(), key, &upload_id, 1, bytes).await;
    let result = match staged {
        Ok(etag) => complete_effect(
            env,
            key,
            operation_id,
            &upload_id,
            &[PartTag {
                part_number: 1,
                etag,
            }],
            None,
            Some(expected_sha256),
            Some(expected_size),
        )
        .await
        .map(|_| ()),
        Err(error) => Err(error),
    };
    if result.is_err() {
        let _ = crate::surface::hybrid_r2_abort_multipart(bucket, key, &upload_id).await;
    }
    result
}

/// Stages a document while retaining its original SDK permission through awaits.
///
/// Failed or expired effects retain their provider upload and guard journal.
/// Cleanup needs independently current cleanup authority; this path never guesses
/// that a failed SDK acknowledgement proves rollback.
pub(crate) async fn put_oci_document(
    env: &Env,
    key: &str,
    bytes: &[u8],
    accepted: &crate::oci_sdk_emulation::OciProviderConfig,
    effect: &aos_hub_db::hybrid_ingress::OciDocumentEffect,
    context: &worker::Context,
    memory: std::rc::Rc<crate::mirror_import::buffers::Permit>,
) -> Result<()> {
    anyhow::ensure!(
        !bytes.is_empty()
            && bytes.len() <= aos_hub_db::hybrid_ingress::MAX_HYBRID_OCI_MANIFEST_BYTES,
        "OCI document size is invalid"
    );
    use crate::oci_document_effect::sdk::{self, Retainer};
    let bucket = crate::direct_upload::managed::bucket(env)?;
    let check = || accepted.check_effect(env, effect);
    crate::oci_document_effect::stage(
        &check,
        || async {
            let result = sdk::invoke(
                Retainer::Request(context),
                std::rc::Rc::clone(&memory),
                &bucket,
                "createMultipartUpload",
                &[JsValue::from_str(key)],
                effect,
                &check,
            )
            .await?;
            sdk::text(&result.value, "uploadId")
        },
        |upload| {
            let bucket = &bucket;
            let check = &check;
            let memory = std::rc::Rc::clone(&memory);
            async move {
                let multipart = sdk::multipart(bucket, key, &upload)?;
                let result = sdk::invoke(
                    Retainer::Request(context),
                    memory,
                    &multipart,
                    "uploadPart",
                    &[JsValue::from(1), js_sys::Uint8Array::from(bytes).into()],
                    effect,
                    check,
                )
                .await?;
                sdk::text(&result.value, "etag")
            }
        },
        |upload, etag| async move {
            complete_oci_document(
                env,
                key,
                &upload,
                &[PartTag {
                    part_number: 1,
                    etag,
                }],
                effect,
            )
            .await
            .map(|_| ())
        },
    )
    .await
}

/// Completes a Managed document with its immutable guarded effect original.
pub(crate) async fn complete_oci_document(
    env: &Env,
    key: &str,
    upload_id: &str,
    parts: &[PartTag],
    effect: &aos_hub_db::hybrid_ingress::OciDocumentEffect,
) -> Result<String> {
    let operation_id = format!("complete:{}", hex::encode(Sha256::digest(upload_id)));
    complete_effect(
        env,
        key,
        &operation_id,
        upload_id,
        parts,
        Some(effect),
        None,
        None,
    )
    .await
}

/// Commits an empty object with a caller-retained replay identity.
///
/// # Errors
/// Returns an error for changed operation identity, an unknown prior mutation,
/// or a provider/storage failure. The caller must reuse this ID only for the
/// same operation; a later intentional write needs a new ID.
pub(crate) async fn put_empty_with_operation(
    env: &Env,
    key: &str,
    operation_id: &str,
) -> Result<()> {
    let body = serde_json::to_string(&OperationRequest {
        operation_id: operation_id.into(),
    })?;
    let reply = call(env, key, "/put", Method::Put, JsValue::from_str(&body)).await?;
    anyhow::ensure!(
        matches!(reply, GuardReply::Acknowledged),
        "unexpected put reply"
    );
    Ok(())
}

/// Completes multipart storage while serializing the new visible object.
pub(crate) async fn complete(
    env: &Env,
    key: &str,
    upload_id: &str,
    parts: &[PartTag],
) -> Result<String> {
    // Excluding parts from the ID lets the guard reject changed parts rather
    // than treating them as a new operation for the same provider upload.
    let operation_id = format!("complete:{}", hex::encode(Sha256::digest(upload_id)));
    complete_with_operation(env, key, &operation_id, upload_id, parts).await
}

/// Completes one exact upload/parts payload with a caller-retained identity.
///
/// # Errors
/// Returns an error for a changed payload, unknown prior mutation, or failed
/// provider/storage operation. A matching receipt replays without provider I/O.
pub(crate) async fn complete_with_operation(
    env: &Env,
    key: &str,
    operation_id: &str,
    upload_id: &str,
    parts: &[PartTag],
) -> Result<String> {
    complete_effect(env, key, operation_id, upload_id, parts, None, None, None).await
}

async fn complete_effect(
    env: &Env,
    key: &str,
    operation_id: &str,
    upload_id: &str,
    parts: &[PartTag],
    managed_effect: Option<&aos_hub_db::hybrid_ingress::OciDocumentEffect>,
    expected_sha256: Option<String>,
    expected_size: Option<u64>,
) -> Result<String> {
    let body = serde_json::to_string(&CompleteRequest {
        managed_effect: managed_effect.cloned(),
        operation_id: operation_id.into(),
        upload_id: upload_id.to_owned(),
        parts: parts.to_vec(),
        expected_sha256,
        expected_size,
    })?;
    let reply = call(
        env,
        key,
        "/complete",
        Method::Post,
        JsValue::from_str(&body),
    )
    .await?;
    match reply {
        GuardReply::MultipartCompleted { etag } => Ok(etag),
        _ => bail!("unexpected multipart completion reply"),
    }
}

/// Deletes a terminal staging key without crossing the Native byte boundary.
///
/// Each invocation allocates a fresh attempt ID. An unknown previous attempt
/// remains fenced; callers needing receipt replay must retain an explicit ID.
pub(crate) async fn delete_staging(env: &Env, key: &str) -> Result<()> {
    delete_staging_with_operation(env, key, &uuid::Uuid::new_v4().to_string()).await
}

/// Deletes a staging key with a caller-retained replay identity.
///
/// # Errors
/// Returns an error for a changed identity, unknown prior mutation, or failed
/// provider/storage operation. Receipts do not expire or authorize settlement
/// of any other operation.
pub(crate) async fn delete_staging_with_operation(
    env: &Env,
    key: &str,
    operation_id: &str,
) -> Result<()> {
    let body = serde_json::to_string(&OperationRequest {
        operation_id: operation_id.into(),
    })?;
    let reply = call(
        env,
        key,
        "/delete-staging",
        Method::Delete,
        JsValue::from_str(&body),
    )
    .await?;
    anyhow::ensure!(
        matches!(reply, GuardReply::Acknowledged),
        "unexpected delete reply"
    );
    Ok(())
}

/// Executes one reviewed physical deletion with an exact durable claim.
pub(crate) async fn delete_if_matches(
    env: &Env,
    key: &str,
    claim: &DeleteClaim,
) -> Result<DeleteOutcome> {
    let body = serde_json::to_string(claim).context("encoding hybrid delete claim")?;
    let reply = call(env, key, "/delete", Method::Post, JsValue::from_str(&body)).await?;
    match reply {
        GuardReply::Delete { outcome } => Ok(outcome),
        _ => bail!("unexpected conditional deletion reply"),
    }
}

// The generic legacy completion remains unchanged. This SDK boundary retains
// both its actual full-key turn and aggregate provider slot through settlement.
async fn complete_document_sdk(
    state: &State,
    gate: OwnedMutexGuard<()>,
    env: &Env,
    key: &str,
    upload_id: &str,
    parts: &[PartTag],
    effect: &aos_hub_db::hybrid_ingress::OciDocumentEffect,
    accepted: &crate::oci_sdk_emulation::OciProviderConfig,
) -> Result<(
    String,
    crate::oci_projection::lifetime::Scope<(
        OwnedMutexGuard<()>,
        crate::direct_upload::provider_capacity::Permit,
    )>,
)> {
    use crate::oci_document_effect::sdk::{self, Retainer};
    let bucket = crate::direct_upload::managed::bucket(env)?;
    let multipart = sdk::multipart(&bucket, key, upload_id)?;
    let array = js_sys::Array::new();
    for part in parts {
        let encoded = js_sys::Object::new();
        js_sys::Reflect::set(
            &encoded,
            &JsValue::from_str("partNumber"),
            &JsValue::from(part.part_number),
        )
        .map_err(|_| anyhow::anyhow!("OCI multipart part is unavailable"))?;
        js_sys::Reflect::set(
            &encoded,
            &JsValue::from_str("etag"),
            &JsValue::from_str(&part.etag),
        )
        .map_err(|_| anyhow::anyhow!("OCI multipart part is unavailable"))?;
        array.push(&encoded);
    }
    let result = sdk::invoke(
        Retainer::Guard(state),
        gate,
        &multipart,
        "complete",
        &[array.into()],
        effect,
        || accepted.check_effect(env, effect),
    )
    .await?;
    Ok((sdk::text(&result.value, "etag")?, result.hold))
}
