//! Restartable Native completion work outside public control request deadlines.

use aos_hub_db::hybrid_ingress::HybridNarinfoProjection;
use aos_hub_db::hybrid_ingress::HybridObjectProjection;

use super::*;
use crate::direct_upload::native_provider::NativeBaseline;
use crate::direct_upload::native_targets::NativeVerifiedPlacement;

/// Bounded wait (seconds) after provider dispatch before read-back settlement
/// may conclude that an unobserved mutation was not performed.
pub(crate) const DEFAULT_DISPATCH_LAG_SECS: i64 = 15;

impl NativeDirectUpload {
    pub(super) async fn schedule(self: &Arc<Self>, claims: Claims, session_id: &str) -> Result<()> {
        let mut jobs = self.jobs.lock().await;
        jobs.retain(|_, task| !task.is_finished());
        if jobs.contains_key(session_id) {
            return Ok(());
        }
        ensure!(jobs.len() < 64, "Native completion queue is full");
        let runtime = Arc::clone(self);
        let session = session_id.to_owned();
        let handle = tokio::spawn(async move {
            let Ok(_permit) = Arc::clone(&runtime.verification).acquire_owned().await else {
                return;
            };
            // Read errors and expired user permissions leave known completed
            // objects restartable. A dispatched write retains a pending marker.
            let _ = runtime.advance(&claims, &session).await;
        });
        jobs.insert(session_id.to_owned(), handle);
        Ok(())
    }

    async fn advance(&self, claims: &Claims, session_id: &str) -> Result<()> {
        let record = self
            .db
            .native_direct_upload(&self.deployment, session_id)
            .await?
            .context("Native completion original absent")?;
        let state: NativeUploadState = serde_json::from_str(&record.state_json)?;
        let (mut record, mut state) = self.load_for_settlement(claims, &state.session).await?;
        if state.state == DirectSessionState::Committed {
            return self.cleanup(&mut record, &mut state).await;
        }
        if state.state == DirectSessionState::BlockedUnknown {
            if !self.settle_unknown(&mut record, &mut state).await? {
                return Ok(());
            }
        }
        if state.complete.is_none() {
            if state.state == DirectSessionState::Creating && state.pending.is_none() {
                let now = aos_hub_model::clock::now_unix_secs();
                self.targets.authorize(claims, &state.original, now).await?;
                self.ensure_staging_uploads(&mut record, &mut state, now)
                    .await?;
            }
            return Ok(());
        }
        if !promotion_latched(&state) {
            self.targets
                .authorize(
                    claims,
                    &state.original,
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await?;
        }
        ensure!(
            state.complete.is_some() && state.pending.is_none() && !terminal(state.state),
            "Native completion cannot resume an uncertain write"
        );
        if !promotion_latched(&state) {
            for index in 0..state.destinations.len() {
                let pin = state.original.placements[index].clone();
                let provider = self.provider(&pin, "write").await?;
                let path = state.destinations[index].staging_path.clone();
                let parts = state.manifest(index)?;
                if state.destinations[index].staging_object.is_none() {
                    self.before_write(
                        claims,
                        &mut record,
                        &mut state,
                        format!("complete-stage-{index}"),
                    )
                    .await?;
                    let result = if state.original.intent.byte_size.get() == 0 {
                        provider
                            .empty(&path, None, aos_hub_model::clock::now_unix_secs())
                            .await
                    } else {
                        let upload = state.destinations[index]
                            .staging_upload
                            .as_deref()
                            .context("Native staging upload absent")?;
                        provider
                            .complete(
                                &path,
                                upload,
                                &state.original.intent,
                                &state.destinations[index].placement,
                                &parts,
                                aos_hub_model::clock::now_unix_secs(),
                            )
                            .await
                    };
                    match result {
                        Ok(object) => {
                            state.destinations[index].staging_object = Some(object);
                            state.pending = None;
                            state.pending_dispatched_at = None;
                        }
                        Err(error) => {
                            self.unknown(&mut record, &mut state).await?;
                            return Err(error);
                        }
                    }
                    self.save(&mut record, &state, Vec::new()).await?;
                }
                if !state.destinations[index].verified {
                    let provider = self.provider(&pin, "read").await?;
                    let object = state.destinations[index]
                        .staging_object
                        .as_ref()
                        .context("Native closed stage absent")?;
                    let narinfo = matches!(&state.original.intent.target, DirectUploadTarget::CacheObject { path, .. } if path.ends_with(".narinfo"));
                    let result = provider
                        .verify(
                            &path,
                            object,
                            &state.original.intent,
                            narinfo,
                            aos_hub_model::clock::now_unix_secs(),
                        )
                        .await;
                    let result = match result {
                        Ok(result) => result,
                        Err(error)
                            if error.is::<crate::direct_upload::native_provider::NativeIntegrityMismatch>() =>
                        {
                            state.integrity_failed = true;
                            self.save(&mut record, &state, Vec::new()).await?;
                            return Err(error);
                        }
                        Err(error) => return Err(error),
                    };
                    if narinfo {
                        let projection = HybridObjectProjection::Narinfo(
                            HybridNarinfoProjection::from_bytes(&result.metadata)?,
                        );
                        ensure!(
                            state
                                .projection
                                .as_ref()
                                .is_none_or(|prior| prior == &projection),
                            "Native metadata differs across destinations"
                        );
                        state.projection = Some(projection);
                    }
                    state.destinations[index].verified = true;
                    state.verified_sha256 = Some(result.sha256);
                    state.verified_size = Some(result.byte_size);
                    self.save(&mut record, &state, Vec::new()).await?;
                }
            }
            state.state = DirectSessionState::StagedVerified;
            self.save(&mut record, &state, Vec::new()).await?;

            let mut pending_baseline: Option<Option<NativeBaseline>> = None;
            if matches!(state.original.owner, NativeTargetOwner::Cache { .. }) {
                let baseline = if state.baseline_checked {
                    state.baseline.clone()
                } else {
                    let provider = self.provider(&state.original.placements[0], "read").await?;
                    provider
                        .inspect(&state.original.path, aos_hub_model::clock::now_unix_secs())
                        .await?
                };
                let prior = baseline
                    .as_ref()
                    .map(|baseline| aos_hub_db::db::WriteObjectIdentity {
                        size: baseline.size,
                        sha256: baseline.sha256.clone(),
                        strong_etag: Some(baseline.etag.clone()),
                    });
                self.targets
                    .activate_cache(
                        claims,
                        &state.original,
                        prior.as_ref(),
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .await?;
                pending_baseline = Some(baseline);
            }

            // Final pre-promotion authority and pin check: persist `baseline_checked`
            // ONLY atomically with the promotion latch so pre-permit quota or pin
            // failures remain cleanly abortable and reapable.
            self.permit_promotion(claims, &mut record, &mut state, pending_baseline)
                .await?;
        }

        for index in 0..state.destinations.len() {
            if state.destinations[index].final_object.is_some() {
                continue;
            }
            let pin = state.original.placements[index].clone();
            let final_path = state.original.path.clone();
            // Serialize concurrent standalone final-key writes/aborts for the
            // same `(binding_id, placement_id, final_path)` (`UP-13`).
            let _final_key_guard = self
                .final_key_guards
                .lock(pin.binding_id, pin.placement_id, &final_path)
                .await;
            let provider = self.provider_for_settlement(&pin, "write").await?;
            let parts = state.manifest(index)?;
            if state.original.intent.byte_size.get() == 0 {
                let prior = self
                    .provider_for_settlement(&pin, "read")
                    .await?
                    .head(&final_path, aos_hub_model::clock::now_unix_secs())
                    .await?;
                let attempt = NativeFinalKeyGuards::next_attempt(
                    &self.db,
                    pin.binding_id,
                    pin.placement_id,
                    &final_path,
                )
                .await?;
                state.destinations[index].final_attempt = Some(attempt);
                state.pending_attempt = Some(attempt);
                self.before_settlement_write(
                    &mut record,
                    &mut state,
                    format!("empty-final-{index}"),
                )
                .await?;
                match provider
                    .empty_with_attempt(
                        &final_path,
                        prior.as_ref().map(|object| object.etag.as_str()),
                        Some(attempt),
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .await
                {
                    Ok(object) => {
                        state.destinations[index].final_object = Some(object);
                        state.pending = None;
                        state.pending_dispatched_at = None;
                        state.pending_attempt = None;
                    }
                    Err(error) => {
                        self.unknown(&mut record, &mut state).await?;
                        return Err(error);
                    }
                }
                self.save(&mut record, &state, Vec::new()).await?;
            } else {
                if state.destinations[index].final_upload.is_none() {
                    let attempt = NativeFinalKeyGuards::next_attempt(
                        &self.db,
                        pin.binding_id,
                        pin.placement_id,
                        &final_path,
                    )
                    .await?;
                    state.destinations[index].final_attempt = Some(attempt);
                    state.pending_attempt = Some(attempt);
                    self.before_settlement_write(
                        &mut record,
                        &mut state,
                        format!("create-final-{index}"),
                    )
                    .await?;
                    match provider
                        .create_with_attempt(
                            &final_path,
                            Some(attempt),
                            aos_hub_model::clock::now_unix_secs(),
                        )
                        .await
                    {
                        Ok(upload) => {
                            state.destinations[index].final_upload = Some(upload);
                            state.pending = None;
                            state.pending_dispatched_at = None;
                            state.pending_attempt = None;
                        }
                        Err(error) => {
                            self.unknown(&mut record, &mut state).await?;
                            return Err(error);
                        }
                    }
                    self.save(&mut record, &state, Vec::new()).await?;
                }
                for part in parts {
                    if state.destinations[index].copied_parts.len()
                        >= part.part.part_number as usize
                    {
                        continue;
                    }
                    self.before_settlement_write(
                        &mut record,
                        &mut state,
                        format!("copy-final-{index}-{}", part.part.part_number),
                    )
                    .await?;
                    let destination = &state.destinations[index];
                    let result = provider
                        .copy_part(
                            &destination.staging_path,
                            &final_path,
                            destination
                                .final_upload
                                .as_deref()
                                .context("Native final upload absent")?,
                            &part.part,
                            aos_hub_model::clock::now_unix_secs(),
                        )
                        .await;
                    match result {
                        Ok(etag) => {
                            state.destinations[index]
                                .copied_parts
                                .push(DirectManifestPart {
                                    part: part.part,
                                    etag,
                                });
                            state.pending = None;
                            state.pending_dispatched_at = None;
                        }
                        Err(error) => {
                            self.unknown(&mut record, &mut state).await?;
                            return Err(error);
                        }
                    }
                    self.save(&mut record, &state, Vec::new()).await?;
                }
                state.pending_attempt = state.destinations[index].final_attempt;
                self.before_settlement_write(
                    &mut record,
                    &mut state,
                    format!("complete-final-{index}"),
                )
                .await?;
                let destination = &state.destinations[index];
                let result = provider
                    .complete(
                        &final_path,
                        destination
                            .final_upload
                            .as_deref()
                            .context("Native final upload absent")?,
                        &state.original.intent,
                        &destination.placement,
                        &destination.copied_parts,
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .await;
                match result {
                    Ok(object) => {
                        state.destinations[index].final_object = Some(object);
                        state.pending = None;
                        state.pending_dispatched_at = None;
                        state.pending_attempt = None;
                    }
                    Err(error) => {
                        self.unknown(&mut record, &mut state).await?;
                        return Err(error);
                    }
                }
                self.save(&mut record, &state, Vec::new()).await?;
            }
        }

        // Provider copy checksums can be composite. Verify each actual final
        // object's complete SHA before publishing catalogue or OCI metadata.
        let mut finals = Vec::new();
        for (pin, destination) in state.original.placements.iter().zip(&state.destinations) {
            let object = destination
                .final_object
                .as_ref()
                .context("Native final object absent")?;
            let verification = self
                .provider_for_settlement(pin, "read")
                .await?
                .verify(
                    &state.original.path,
                    object,
                    &state.original.intent,
                    false,
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await;
            if let Err(error) = verification {
                if error.is::<crate::direct_upload::native_provider::NativeIntegrityMismatch>() {
                    state.integrity_failed = true;
                    self.save(&mut record, &state, Vec::new()).await?;
                }
                return Err(error);
            }
            finals.push(NativeVerifiedPlacement {
                placement_id: pin.placement_id,
                etag: object.etag.clone(),
                provider_version: object.provider_version.clone(),
            });
        }
        let statements = self
            .targets
            .final_statements(
                &state.original,
                &finals,
                state.projection.as_ref(),
                aos_hub_model::clock::now_unix_secs(),
            )
            .await?;
        state.state = DirectSessionState::Committed;
        state.resource_version = WireInteger::new(state.resource_version.get() + 1);
        self.save(&mut record, &state, statements).await?;
        self.cleanup(&mut record, &mut state).await
    }

    async fn cleanup(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
    ) -> Result<()> {
        for index in 0..state.destinations.len() {
            let Some(object) = state.destinations[index].staging_object.clone() else {
                continue;
            };
            self.provider_for_settlement(&state.original.placements[index], "write")
                .await?
                .delete(
                    &state.destinations[index].staging_path,
                    &object.etag,
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await?;
            state.destinations[index].staging_object = None;
            self.save(record, state, Vec::new()).await?;
        }
        Ok(())
    }

    async fn before_write(
        &self,
        claims: &Claims,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
        operation: String,
    ) -> Result<()> {
        ensure!(
            state.pending.is_none(),
            "Native provider operation remains uncertain"
        );
        valid_claims(claims)?;
        let now = aos_hub_model::clock::now_unix_secs();
        ensure!(now < state.original.expires_at, "Native upload expired");
        self.targets.authorize(claims, &state.original, now).await?;
        state.pending = Some(format!("{}:{operation}", self.process_id));
        state.pending_dispatched_at = Some(now);
        let fences = self
            .targets
            .authority_statements(
                claims,
                &state.original,
                aos_hub_model::clock::now_unix_secs(),
            )
            .await?;
        self.save(record, state, fences).await
    }

    /// Latches promotion permission under current pins before any final-key write.
    ///
    /// Persists `baseline_checked` atomically with `Promoting` so pre-permit
    /// quota or pin failures never wedge the session against abort or reap.
    async fn permit_promotion(
        &self,
        claims: &Claims,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
        baseline: Option<Option<NativeBaseline>>,
    ) -> Result<()> {
        ensure!(
            state.pending.is_none(),
            "Native provider operation remains uncertain"
        );
        valid_claims(claims)?;
        let now = aos_hub_model::clock::now_unix_secs();
        ensure!(now < state.original.expires_at, "Native upload expired");
        self.targets.authorize(claims, &state.original, now).await?;
        let fences = self
            .targets
            .authority_statements(claims, &state.original, now)
            .await?;
        if let Some(baseline) = baseline {
            state.baseline = baseline;
            state.baseline_checked = true;
        }
        state.state = DirectSessionState::Promoting;
        self.save(record, state, fences).await
    }

    /// Records a post-permit or abort provider write without re-asserting
    /// mutable placement/binding/actor pins or session expiry.
    async fn before_settlement_write(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
        operation: String,
    ) -> Result<()> {
        ensure!(
            state.pending.is_none(),
            "Native provider operation remains uncertain"
        );
        state.pending = Some(format!("{}:{operation}", self.process_id));
        state.pending_dispatched_at = Some(aos_hub_model::clock::now_unix_secs());
        self.save(record, state, Vec::new()).await
    }

    async fn unknown(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
    ) -> Result<()> {
        state.state = DirectSessionState::BlockedUnknown;
        self.save(record, state, Vec::new()).await
    }

    /// Attempts read-back settlement for a `BlockedUnknown` write using the
    /// default bounded [`DEFAULT_DISPATCH_LAG_SECS`] wait.
    ///
    /// Returns `Ok(true)` when uncertainty was resolved and persisted so the
    /// caller can resume settlement, or `Ok(false)` when the outcome remains
    /// unverified (failing closed in `BlockedUnknown`).
    pub(crate) async fn settle_unknown(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
    ) -> Result<bool> {
        self.settle_unknown_with_lag(record, state, DEFAULT_DISPATCH_LAG_SECS)
            .await
    }

    /// Attempts read-back settlement for a `BlockedUnknown` write after enforcing
    /// a bounded `dispatch_lag_secs` wait since `pending_dispatched_at`.
    pub(crate) async fn settle_unknown_with_lag(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
        dispatch_lag_secs: i64,
    ) -> Result<bool> {
        settle_native_upload_unknown_with_lag(
            &self.db,
            &self.credentials,
            &self.http,
            record,
            state,
            dispatch_lag_secs,
            aos_hub_model::clock::now_unix_secs(),
        )
        .await
    }

    pub(super) async fn abort(
        &self,
        claims: &Claims,
        item: &DirectAbortRequest,
    ) -> Result<DirectSessionStatus> {
        let _control = self
            .control(&item.session.session_id)
            .await
            .lock_owned()
            .await;
        let (mut record, mut state) = self.load_for_settlement(claims, &item.session).await?;
        if let Some(original) = &state.abort {
            ensure!(original == item, conflict());
            if state.state == DirectSessionState::Aborted {
                return state.status(None);
            }
            if state.state == DirectSessionState::BlockedUnknown
                && !self.settle_unknown(&mut record, &mut state).await?
            {
                return state.status(None);
            }
        } else {
            ensure!(
                state.complete.is_none()
                    && state.pending.is_none()
                    && state.state == DirectSessionState::Active
                    && state.resource_version == item.expected_resource_version,
                conflict()
            );
            state.abort = Some(item.clone());
            state.state = DirectSessionState::Aborting;
            state.resource_version = WireInteger::new(state.resource_version.get() + 1);
            self.save(&mut record, &state, Vec::new()).await?;
        }
        for index in 0..state.destinations.len() {
            let Some(upload) = state.destinations[index].staging_upload.clone() else {
                continue;
            };
            self.before_settlement_write(&mut record, &mut state, format!("abort-stage-{index}"))
                .await?;
            let result = self
                .provider_for_settlement(&state.original.placements[index], "write")
                .await?
                .abort(
                    &state.destinations[index].staging_path,
                    &upload,
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await;
            if let Err(error) = result {
                self.unknown(&mut record, &mut state).await?;
                return Err(error);
            }
            state.destinations[index].staging_upload = None;
            state.pending = None;
            state.pending_dispatched_at = None;
            self.save(&mut record, &state, Vec::new()).await?;
        }
        let statements = self
            .targets
            .abort_statements(&state.original, aos_hub_model::clock::now_unix_secs())
            .await?;
        state.state = DirectSessionState::Aborted;
        self.save(&mut record, &state, statements).await?;
        state.status(None)
    }
}

/// Shared read-back settlement for a `BlockedUnknown` native direct upload
/// after enforcing a bounded `dispatch_lag_secs` wait since
/// `pending_dispatched_at`.
///
/// Used by both client-polled `StatusBatch` (`NativeDirectUpload`) and the
/// background `DirectUploadReaper` recovery hook so abandoned sessions with
/// unknown writes settle without waiting for a client poll.
pub(crate) async fn settle_native_upload_unknown_with_lag(
    db: &Database,
    credentials: &DatabaseStorageCredentialResolver,
    http: &reqwest::Client,
    record: &mut NativeDirectUploadRecord,
    state: &mut NativeUploadState,
    dispatch_lag_secs: i64,
    now: i64,
) -> Result<bool> {
    if state.state != DirectSessionState::BlockedUnknown {
        return Ok(false);
    }
    let Some(pending) = state.pending.as_deref() else {
        return Ok(false);
    };
    let Some(operation) = parse_pending_operation(pending) else {
        return Ok(false);
    };
    if state
        .pending_dispatched_at
        .is_some_and(|ts| now.saturating_sub(ts) < dispatch_lag_secs)
    {
        return Ok(false);
    }
    let lag_elapsed = state
        .pending_dispatched_at
        .is_some_and(|ts| now.saturating_sub(ts) >= dispatch_lag_secs);
    match operation {
        NativePendingOperation::CreateStage(index) => {
            if !lag_elapsed {
                return Ok(false);
            }
            let Some(pin) = state.original.placements.get(index).cloned() else {
                return Ok(false);
            };
            let Some(destination) = state.destinations.get(index) else {
                return Ok(false);
            };
            if destination.staging_object.is_some() {
                return Ok(false);
            }
            let staging_path = destination.staging_path.clone();
            let provider = resolve_settlement_provider(db, credentials, http, &pin, "read").await?;
            if provider.head(&staging_path, now).await?.is_some() {
                return Ok(false);
            }
            state.pending = None;
            state.pending_dispatched_at = None;
            state.state = DirectSessionState::Creating;
            persist_native_upload_state(db, record, state).await?;
            Ok(true)
        }
        NativePendingOperation::CompleteStage(index) => {
            let Some(pin) = state.original.placements.get(index).cloned() else {
                return Ok(false);
            };
            let Some(destination) = state.destinations.get(index) else {
                return Ok(false);
            };
            let staging_path = destination.staging_path.clone();
            let provider = resolve_settlement_provider(db, credentials, http, &pin, "read").await?;
            let Some(head) = provider.head(&staging_path, now).await? else {
                if !lag_elapsed {
                    return Ok(false);
                }
                state.pending = None;
                state.pending_dispatched_at = None;
                state.state = DirectSessionState::CompletingStaging;
                persist_native_upload_state(db, record, state).await?;
                return Ok(true);
            };
            if provider
                .verify(&staging_path, &head, &state.original.intent, false, now)
                .await
                .is_err()
            {
                return Ok(false);
            }
            state.destinations[index].staging_object = Some(head);
            state.pending = None;
            state.pending_dispatched_at = None;
            state.state = DirectSessionState::CompletingStaging;
            persist_native_upload_state(db, record, state).await?;
            Ok(true)
        }
        NativePendingOperation::EmptyFinal(index)
        | NativePendingOperation::CompleteFinal(index) => {
            let Some(pin) = state.original.placements.get(index).cloned() else {
                return Ok(false);
            };
            if index >= state.destinations.len() {
                return Ok(false);
            }
            let expected_attempt = state
                .pending_attempt
                .or(state.destinations[index].final_attempt);
            let final_path = state.original.path.clone();
            let provider = resolve_settlement_provider(db, credentials, http, &pin, "read").await?;
            let Some(head) = provider.head(&final_path, now).await? else {
                if !lag_elapsed {
                    return Ok(false);
                }
                state.pending = None;
                state.pending_dispatched_at = None;
                state.pending_attempt = None;
                state.state = DirectSessionState::Promoting;
                persist_native_upload_state(db, record, state).await?;
                return Ok(true);
            };
            let verified_bytes = provider
                .verify(&final_path, &head, &state.original.intent, false, now)
                .await
                .is_ok();
            let baseline_matches = state
                .baseline
                .as_ref()
                .is_some_and(|baseline| baseline.etag == head.etag);
            match classify_final_readback(
                expected_attempt,
                head.guard_attempt,
                verified_bytes,
                baseline_matches,
                lag_elapsed,
            ) {
                FinalReadbackDecision::Performed => {
                    state.destinations[index].final_object = Some(head);
                    state.pending = None;
                    state.pending_dispatched_at = None;
                    state.pending_attempt = None;
                    state.state = DirectSessionState::Promoting;
                    persist_native_upload_state(db, record, state).await?;
                    return Ok(true);
                }
                FinalReadbackDecision::NotPerformed => {
                    state.pending = None;
                    state.pending_dispatched_at = None;
                    state.pending_attempt = None;
                    state.state = DirectSessionState::Promoting;
                    persist_native_upload_state(db, record, state).await?;
                    return Ok(true);
                }
                FinalReadbackDecision::StillUnknown => return Ok(false),
            }
        }
        NativePendingOperation::CreateFinal(index) => {
            if !lag_elapsed {
                return Ok(false);
            }
            let Some(destination) = state.destinations.get(index) else {
                return Ok(false);
            };
            if destination.final_object.is_some() {
                return Ok(false);
            }
            state.pending = None;
            state.pending_dispatched_at = None;
            state.pending_attempt = None;
            state.state = DirectSessionState::Promoting;
            persist_native_upload_state(db, record, state).await?;
            Ok(true)
        }
        NativePendingOperation::CopyFinal { index, .. } => {
            if !lag_elapsed {
                return Ok(false);
            }
            let Some(destination) = state.destinations.get(index) else {
                return Ok(false);
            };
            if destination.final_object.is_some() || destination.final_upload.is_none() {
                return Ok(false);
            }
            state.pending = None;
            state.pending_dispatched_at = None;
            state.state = DirectSessionState::Promoting;
            persist_native_upload_state(db, record, state).await?;
            Ok(true)
        }
        NativePendingOperation::AbortStage(index) => {
            let Some(pin) = state.original.placements.get(index).cloned() else {
                return Ok(false);
            };
            let Some(destination) = state.destinations.get(index) else {
                return Ok(false);
            };
            if let Some(upload) = destination.staging_upload.clone() {
                let staging_path = destination.staging_path.clone();
                if resolve_settlement_provider(db, credentials, http, &pin, "write")
                    .await?
                    .abort(&staging_path, &upload, now)
                    .await
                    .is_err()
                {
                    return Ok(false);
                }
                state.destinations[index].staging_upload = None;
            }
            state.pending = None;
            state.pending_dispatched_at = None;
            state.state = DirectSessionState::Aborting;
            persist_native_upload_state(db, record, state).await?;
            Ok(true)
        }
    }
}

async fn resolve_settlement_provider(
    db: &Database,
    credentials: &DatabaseStorageCredentialResolver,
    http: &reqwest::Client,
    pin: &NativePlacementPin,
    purpose: &str,
) -> Result<NativeS3Upload> {
    let row = db
        .surface_placement(pin.placement_id)
        .await?
        .context("Native upload placement absent")?;
    ensure!(
        row.binding_id == pin.binding_id,
        "Native upload placement binding changed"
    );
    let binding = db
        .binding(pin.binding_id)
        .await?
        .context("Native upload binding absent")?;
    let generation = match purpose {
        "write" => pin.write_credential_generation,
        "read" => pin.read_credential_generation,
        "presign" => pin.presign_credential_generation,
        _ => anyhow::bail!("invalid upload credential purpose"),
    };
    let material = credentials
        .resolve_exact(pin.binding_id, purpose, generation)
        .await?;
    let surface = S3Surface::from_binding(&binding, &row.prefix, Some(material.secret()?))?
        .context("Native upload backend cannot sign multipart requests")?;
    Ok(NativeS3Upload::new(surface, http.clone()))
}

async fn persist_native_upload_state(
    db: &Database,
    record: &mut NativeDirectUploadRecord,
    state: &NativeUploadState,
) -> Result<()> {
    let expected = record.resource_version;
    let mut next = record.clone();
    next.resource_version = expected
        .checked_add(1)
        .context("Native journal version overflow")?;
    next.state_json = serde_json::to_string(state)?;
    next.state = super::phase(state.state).to_owned();
    next.verified_sha256 = state.verified_sha256.clone();
    next.verified_size = state.verified_size.map(i64::try_from).transpose()?;
    *record = db
        .replace_native_direct_upload(&next, expected, Vec::new())
        .await?;
    Ok(())
}

/// Parsed pending provider operation recorded before dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativePendingOperation {
    CreateStage(usize),
    CompleteStage(usize),
    EmptyFinal(usize),
    CreateFinal(usize),
    CopyFinal { index: usize, part_number: u32 },
    CompleteFinal(usize),
    AbortStage(usize),
}

/// Parses `<process_id>:<operation>` into a typed pending provider operation.
pub(crate) fn parse_pending_operation(pending: &str) -> Option<NativePendingOperation> {
    let (_, operation) = pending.split_once(':')?;
    if let Some(index) = operation.strip_prefix("create-stage-") {
        return index.parse().ok().map(NativePendingOperation::CreateStage);
    }
    if let Some(index) = operation.strip_prefix("complete-stage-") {
        return index
            .parse()
            .ok()
            .map(NativePendingOperation::CompleteStage);
    }
    if let Some(index) = operation.strip_prefix("empty-final-") {
        return index.parse().ok().map(NativePendingOperation::EmptyFinal);
    }
    if let Some(index) = operation.strip_prefix("create-final-") {
        return index.parse().ok().map(NativePendingOperation::CreateFinal);
    }
    if let Some(rest) = operation.strip_prefix("copy-final-") {
        let (index, part) = rest.split_once('-')?;
        return Some(NativePendingOperation::CopyFinal {
            index: index.parse().ok()?,
            part_number: part.parse().ok()?,
        });
    }
    if let Some(index) = operation.strip_prefix("complete-final-") {
        return index
            .parse()
            .ok()
            .map(NativePendingOperation::CompleteFinal);
    }
    if let Some(index) = operation.strip_prefix("abort-stage-") {
        return index.parse().ok().map(NativePendingOperation::AbortStage);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalReadbackDecision {
    Performed,
    NotPerformed,
    StillUnknown,
}

/// Classifies a final-key read-back observation using the monotonic
/// `x-amz-meta-aos-guard-attempt` stamp (`EFF-3` / `UP-27`) when present so
/// identical-byte writes from an earlier attempt or sibling writer are never
/// falsely attributed to the pending attempt.
fn classify_final_readback(
    expected_attempt: Option<u64>,
    observed_attempt: Option<u64>,
    verified_bytes: bool,
    baseline_matches: bool,
    lag_elapsed: bool,
) -> FinalReadbackDecision {
    match expected_attempt {
        Some(expected) => {
            if observed_attempt == Some(expected) && verified_bytes {
                return FinalReadbackDecision::Performed;
            }
            if lag_elapsed
                && (observed_attempt.is_some_and(|observed| observed != expected)
                    || baseline_matches)
            {
                return FinalReadbackDecision::NotPerformed;
            }
            FinalReadbackDecision::StillUnknown
        }
        None => {
            if verified_bytes {
                FinalReadbackDecision::Performed
            } else if lag_elapsed && baseline_matches {
                FinalReadbackDecision::NotPerformed
            } else {
                FinalReadbackDecision::StillUnknown
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pending_operation_handles_all_operation_kinds() {
        assert_eq!(
            parse_pending_operation("proc-1:create-stage-0"),
            Some(NativePendingOperation::CreateStage(0))
        );
        assert_eq!(
            parse_pending_operation("proc-1:complete-stage-2"),
            Some(NativePendingOperation::CompleteStage(2))
        );
        assert_eq!(
            parse_pending_operation("proc-1:empty-final-1"),
            Some(NativePendingOperation::EmptyFinal(1))
        );
        assert_eq!(
            parse_pending_operation("proc-1:create-final-0"),
            Some(NativePendingOperation::CreateFinal(0))
        );
        assert_eq!(
            parse_pending_operation("proc-1:copy-final-1-7"),
            Some(NativePendingOperation::CopyFinal {
                index: 1,
                part_number: 7
            })
        );
        assert_eq!(
            parse_pending_operation("proc-1:complete-final-3"),
            Some(NativePendingOperation::CompleteFinal(3))
        );
        assert_eq!(
            parse_pending_operation("proc-1:abort-stage-0"),
            Some(NativePendingOperation::AbortStage(0))
        );
        assert_eq!(parse_pending_operation("no-prefix"), None);
        assert_eq!(parse_pending_operation("proc-1:unknown-0"), None);
    }

    #[test]
    fn classify_final_readback_disambiguates_identical_bytes_by_attempt_stamp() {
        // Identical bytes from an earlier attempt (stamp 1) must NOT settle
        // pending attempt 2 as performed.
        assert_eq!(
            classify_final_readback(Some(2), Some(1), true, false, false),
            FinalReadbackDecision::StillUnknown
        );
        assert_eq!(
            classify_final_readback(Some(2), Some(1), true, false, true),
            FinalReadbackDecision::NotPerformed
        );
        // Unstamped object with identical bytes also fails closed when an
        // attempt stamp was expected and does not match baseline.
        assert_eq!(
            classify_final_readback(Some(2), None, true, false, true),
            FinalReadbackDecision::StillUnknown
        );
        // Exact attempt stamp + verified bytes settles as performed.
        assert_eq!(
            classify_final_readback(Some(2), Some(2), true, false, false),
            FinalReadbackDecision::Performed
        );
    }

    #[tokio::test]
    async fn native_final_key_guard_serializes_same_key_and_allocates_monotonic_attempts() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let guards = Arc::new(NativeFinalKeyGuards::default());

        let first_lock = guards.lock(10, 20, "nar/abc").await;
        let a1 = NativeFinalKeyGuards::next_attempt(&db, 10, 20, "nar/abc")
            .await
            .unwrap();
        assert_eq!(a1, 1);

        // Concurrent waiter on the same key must block until first_lock drops.
        let guards_clone = Arc::clone(&guards);
        let db_clone = Arc::clone(&db);
        let waiter = tokio::spawn(async move {
            let _second_lock = guards_clone.lock(10, 20, "nar/abc").await;
            NativeFinalKeyGuards::next_attempt(&db_clone, 10, 20, "nar/abc")
                .await
                .unwrap()
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        // Different key proceeds without blocking.
        let _other = guards.lock(10, 20, "nar/other").await;
        assert_eq!(
            NativeFinalKeyGuards::next_attempt(&db, 10, 20, "nar/other")
                .await
                .unwrap(),
            1
        );

        drop(first_lock);
        let a2 = waiter.await.unwrap();
        assert_eq!(a2, 2);

        // Durable counter survives a fresh guard instance (simulated restart).
        let restarted = NativeFinalKeyGuards::default();
        let _restarted_lock = restarted.lock(10, 20, "nar/abc").await;
        let a3 = NativeFinalKeyGuards::next_attempt(&db, 10, 20, "nar/abc")
            .await
            .unwrap();
        assert_eq!(a3, 3);
    }
}
