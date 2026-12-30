//! Permanent physical-key journal and positively acknowledged managed effects.
//!
//! The caller holds the existing physical guard's gate. Durable writes precede
//! each provider dispatch, and no failed request or provider HEAD clears an
//! unresolved effect. Final receipts remain held until authenticated Native commit.

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use worker::{Env, Method, Request, Response, ResponseBody, State, Storage};

#[cfg(feature = "do-e2e")]
pub(super) use super::effects::effect;
use super::effects::{managed_promote, recover_known_pending, recover_publication};

use super::{
    state::{Reservation, Source},
    transport::{self, OWNER, Operation, Reply, TURN_DOMAIN, TURN_HEADER, TURN_PATH, Turn},
};
use crate::direct_upload::{
    config::QualifiedConfig,
    journal::{self, Effect},
    managed, storage as original,
    verification::{self, ClosedStage, VerifiedPlacement},
};

/// Serves independently authenticated turns while the physical guard gate is held.
///
/// # Errors
/// Returns a Worker error when a bounded response cannot be constructed.
pub(crate) async fn physical_fetch(
    request: &mut Request,
    env: &Env,
    state: &State,
) -> worker::Result<Response> {
    match handle(request, env, state).await {
        Ok(reply) => {
            let body = encode_direct_control(&reply).map_err(error)?;
            let headers = worker::Headers::new();
            headers.set("content-type", "application/json")?;
            headers.set("cache-control", "private, no-store")?;
            Ok(Response::ok(String::from_utf8(body).map_err(error)?)?.with_headers(headers))
        }
        Err(error) => {
            let reason = super::diagnostics::refusal_reason(&error);
            worker::console_error!(
                "direct_physical_guard_refused phase={} reason={reason}",
                super::diagnostics::refusal_phase(&error),
            );
            // Only the fixed label crosses the boundary, never the error text.
            let headers = worker::Headers::new();
            headers.set(super::diagnostics::REFUSAL_HEADER, reason)?;
            Ok(Response::error("direct physical guard refused", 409)?.with_headers(headers))
        }
    }
}

async fn handle(request: &mut Request, env: &Env, state: &State) -> Result<Reply> {
    ensure!(
        request.method() == Method::Post && request.url()?.path() == TURN_PATH,
        "direct guard route differs"
    );
    let body = crate::hybrid::read_bounded_body(request, transport::MAX_TURN_BYTES)
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct guard body exceeds bound"))?;
    let signature = request
        .headers()
        .get(TURN_HEADER)?
        .ok_or_else(|| anyhow::anyhow!("direct guard authentication missing"))?;
    transport::key(env)?.verify_body(&signature, &[TURN_DOMAIN, &body].concat())?;
    let turn: Turn = serde_json::from_slice(&body)?;
    ensure!(
        serde_json::to_vec(&turn)? == body,
        "direct guard request noncanonical"
    );
    if matches!(
        turn.operation,
        Operation::ReadPublication
            | Operation::NativeCommit { .. }
            | Operation::ReleaseAborted
            | Operation::CloseOrphan
            | Operation::ReadClosure
    ) {
        return historical_metadata(env, state, &turn).await;
    }
    let qualified = QualifiedConfig::load(env).await?;
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    turn.context.validate(
        &deployment,
        &env.var("HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN")?.to_string(),
        qualified.latest_now()?,
    )?;
    let (binding, address, _) =
        transport::physical_address(env, &turn.admission, turn.placement_id)?;
    ensure!(
        env.durable_object(&binding)?
            .id_from_name(&address)?
            .to_string()
            == state.id().to_string(),
        "direct reservation physical owner differs"
    );
    let placement = original::placement(&turn.admission, turn.placement_id)?;
    let profile = qualified.protected(env, placement).await?;
    let selected = DirectSelectedCompleteCommitment::new(
        &turn.admission,
        &turn.complete,
        turn.placement_id,
        &deployment,
        &profile,
    )?;
    let storage = state.storage();

    match &turn.operation {
        Operation::Reserve => {
            reserve(
                env,
                &storage,
                &turn,
                selected,
                &qualified,
                request.inner().signal(),
            )
            .await
        }
        Operation::ReadPublication | Operation::NativeCommit { .. } => {
            anyhow::bail!("direct metadata operation reached provider authority path")
        }
        Operation::Promote {
            stage,
            baseline,
            witness,
            permission,
            native_reply_body,
            native_reply_signature,
        } => {
            if let Some(closed) = read::<super::state::StoredClosureRecord>(
                &storage,
                &closed_session_key(&turn.admission.session_id)?,
            )
            .await?
                && closed.is_closed()
            {
                anyhow::bail!("direct guard session reservation already closed");
            }
            let owner = retained(&storage).await?;
            check_originals(&owner, &turn, &selected)?;
            ensure!(
                owner.baseline.as_ref() == Some(baseline),
                "direct guard original baseline changed"
            );
            permission.validate_for(baseline, witness, &turn.context, qualified.latest_now()?)?;
            let native_key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())?;
            super::state::authenticate_native_permission(
                &native_key,
                permission,
                &turn.context,
                native_reply_body.as_bytes(),
                native_reply_signature,
                qualified.latest_now()?,
            )?;
            validate_stage(env, &turn.admission, &turn.complete, stage).await?;
            let source = retained_source(env, &turn).await?;
            ensure!(
                source_identity(&source) == owner.source,
                "direct guard source incarnation changed"
            );
            retain_native_control(
                &storage,
                "permission",
                &owner.binding.reservation_operation_id,
                &turn.context,
                native_reply_body,
                native_reply_signature,
            )
            .await?;
            if let Some(record) = &owner.final_record {
                return Ok(Reply::Final {
                    evidence: placement_evidence(placement, record),
                    record: record.clone(),
                });
            }
            ensure!(
                !owner.is_released(),
                "direct guard publication already released"
            );
            if matches!(placement.physical, DirectPhysicalContext::External { .. }) {
                let verified = source
                    .external_verified
                    .ok_or_else(|| anyhow::anyhow!("direct external source receipt absent"))?;
                let authorization = ExternalPermission {
                    context: turn.context.clone(),
                    permission: permission.clone(),
                    source_receipt_digest: verified.receipt_digest,
                };
                write(
                    &storage,
                    "direct-guard/external-permission/v1",
                    &authorization,
                )
                .await?;
                Ok(Reply::CopyProgress {
                    copied_through: super::copy_progress::journal::read(&storage, &owner).await?,
                })
            } else {
                managed_promote(env, &storage, &turn, owner, source, &qualified, permission).await
            }
        }
        Operation::AcknowledgeCopyProgress { after, through }
        | Operation::ReadCopiedParts { after, through } => {
            let owner = retained(&storage).await?;
            check_originals(&owner, &turn, &selected)?;
            ensure!(
                matches!(placement.physical, DirectPhysicalContext::External { .. })
                    && owner.final_record.is_none()
                    && !owner.is_released(),
                "direct copy progress requires its held external owner"
            );
            if matches!(turn.operation, Operation::AcknowledgeCopyProgress { .. }) {
                let copied_through = super::copy_progress::journal::acknowledge(
                    env, &storage, &turn, &owner, *after, *through,
                )
                .await?;
                Ok(Reply::CopyProgress { copied_through })
            } else {
                let parts = super::copy_progress::journal::parts(
                    env, &storage, &turn, &owner, *after, *through,
                )
                .await?;
                Ok(Reply::CopiedParts { parts })
            }
        }
        Operation::ExternalFinalize => {
            if let Some(closed) = read::<super::state::StoredClosureRecord>(
                &storage,
                &closed_session_key(&turn.admission.session_id)?,
            )
            .await?
                && closed.is_closed()
            {
                anyhow::bail!("direct guard session reservation already closed");
            }
            let owner = retained(&storage).await?;
            check_originals(&owner, &turn, &selected)?;
            let source = retained_source(env, &turn).await?;
            ensure!(
                source_identity(&source) == owner.source,
                "direct external final source changed"
            );
            let _ = (&storage, turn.placement_id);
            anyhow::bail!("external direct upload storage is unavailable");
        }
        Operation::ReleaseAborted | Operation::CloseOrphan | Operation::ReadClosure => {
            anyhow::bail!("direct metadata operation reached provider authority path")
        }
    }
}

/// Replays retained positives and exact Native acknowledgements without dispatch.
async fn historical_metadata(env: &Env, state: &State, turn: &Turn) -> Result<Reply> {
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let latest_now = || crate::direct_upload::config::guard_latest_now(env);
    turn.context.validate(
        &deployment,
        &env.var("HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN")?.to_string(),
        latest_now()?,
    )?;
    let (binding, address, _) =
        transport::physical_address(env, &turn.admission, turn.placement_id)?;
    ensure!(
        env.durable_object(&binding)?
            .id_from_name(&address)?
            .to_string()
            == state.id().to_string(),
        "direct historical physical owner differs"
    );
    let placement = original::placement(&turn.admission, turn.placement_id)?;
    let storage = state.storage();
    match &turn.operation {
        Operation::ReadPublication => {
            let operation = direct_destination_promotion_operation_id(
                &turn.complete.session,
                turn.placement_id,
                &turn.complete.operation_id,
            )?;
            let record = read::<DirectFinalGuardRecord>(&storage, &final_key(&operation)).await?;
            let record = match record {
                Some(record) => Some(record),
                None => {
                    let owner: Option<Reservation> = read(&storage, OWNER).await?;
                    match super::state::evaluate_read_publication_owner(
                        owner.as_ref(),
                        &turn.admission,
                        &turn.complete,
                    )? {
                        super::state::ReadPublicationOwnerDecision::Unsettled => None,
                        super::state::ReadPublicationOwnerDecision::RecoverSameSession => {
                            let owner = owner.ok_or_else(|| {
                                anyhow::anyhow!("direct physical reservation absent")
                            })?;
                            check_originals(&owner, turn, &owner.selected)?;
                            // This repairs only an already positive retained SDK
                            // receipt; it performs no provider read or mutation.
                            recover_publication(env, &storage, turn, &owner.selected).await?
                        }
                    }
                }
            };
            let Some(record) = record else {
                return Ok(Reply::Unsettled);
            };
            let evidence = placement_evidence(placement, &record);
            record.validate_placement_for(
                &turn.admission,
                &turn.complete,
                &evidence,
                &deployment,
            )?;
            turn.context.validate(
                &deployment,
                &env.var("HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN")?.to_string(),
                latest_now()?,
            )?;
            Ok(Reply::Final { evidence, record })
        }
        Operation::NativeCommit {
            record,
            public_body,
            reply_body,
            reply_signature,
        } => {
            let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())?;
            let owner: Option<Reservation> = read(&storage, OWNER).await?;
            let same_session_owner = owner
                .as_ref()
                .is_some_and(|item| item.admission.session_id == turn.admission.session_id);
            if !same_session_owner {
                // Once a committed session released OWNER and a later session
                // reused the physical key, idempotent CompleteBatch retries can
                // still verify Native's signed commit reply against the retained
                // closure record and final receipt without touching OWNER.
                let operation = direct_destination_promotion_operation_id(
                    &turn.complete.session,
                    turn.placement_id,
                    &turn.complete.operation_id,
                )?;
                let closed_key = closed_session_key(&turn.admission.session_id)?;
                let existing_closure: Option<super::state::StoredClosureRecord> =
                    read(&storage, &closed_key).await?;
                let retained_final: Option<DirectFinalGuardRecord> =
                    read(&storage, &final_key(&operation)).await?;
                super::state::verify_superseded_native_commit_replay(
                    existing_closure.as_ref(),
                    retained_final.as_ref(),
                    &turn.admission,
                    record,
                )?;
                super::state::authenticate_native_commit_for_originals(
                    &key,
                    &turn.admission,
                    &turn.complete,
                    &turn.context,
                    public_body.as_bytes(),
                    reply_body.as_bytes(),
                    reply_signature,
                    latest_now()?,
                )?;
                return Ok(Reply::Acknowledged);
            }
            let owner =
                owner.ok_or_else(|| anyhow::anyhow!("direct physical reservation absent"))?;
            owner.validate()?;
            check_originals(&owner, turn, &owner.selected)?;
            ensure!(
                owner.final_record.as_ref() == Some(record),
                "direct historical Native acknowledgement differs"
            );
            let committed = super::state::authenticate_native_commit(
                &key,
                &owner,
                record,
                &turn.context,
                public_body.as_bytes(),
                reply_body.as_bytes(),
                reply_signature,
                latest_now()?,
            )?;
            retain_native_control(
                &storage,
                "native",
                &owner.binding.reservation_operation_id,
                &turn.context,
                reply_body,
                reply_signature,
            )
            .await?;
            let closed_at = latest_now()?;
            let closure = super::state::GuardClosureRecord {
                session_id: owner.admission.session_id.clone(),
                logical_fingerprint: owner.admission.logical_fingerprint.clone(),
                outcome: super::state::GuardClosureOutcome::Committed,
                closed_at,
                final_etag: Some(record.final_etag.clone()),
                final_sha256: Some(record.sha256.clone()),
                guard_incarnation: storage.get::<u64>("guard-incarnation").await?,
            };
            let closed_key = closed_session_key(&owner.admission.session_id)?;
            let existing_closure: Option<super::state::StoredClosureRecord> =
                read(&storage, &closed_key).await?;
            super::state::check_closure_compatible(existing_closure.as_ref(), &closure)?;
            write(&storage, &closed_key, &closure).await?;
            write(&storage, OWNER, &committed).await?;
            Ok(Reply::Acknowledged)
        }
        Operation::ReleaseAborted => {
            release_aborted(env, &storage, turn, placement, latest_now()?).await?;
            Ok(Reply::Acknowledged)
        }
        Operation::CloseOrphan => {
            close_orphan(env, &storage, turn, placement, latest_now()?).await?;
            Ok(Reply::Acknowledged)
        }
        Operation::ReadClosure => {
            let closed_key = closed_session_key(&turn.admission.session_id)?;
            let closure = read::<super::state::StoredClosureRecord>(&storage, &closed_key)
                .await?
                .and_then(|stored| match stored {
                    super::state::StoredClosureRecord::Record(record) => Some(record),
                    super::state::StoredClosureRecord::LegacyBool(true) => {
                        Some(super::state::GuardClosureRecord {
                            session_id: turn.admission.session_id.clone(),
                            logical_fingerprint: turn.admission.logical_fingerprint.clone(),
                            outcome: super::state::GuardClosureOutcome::Aborted,
                            closed_at: 0,
                            final_etag: None,
                            final_sha256: None,
                            guard_incarnation: None,
                        })
                    }
                    super::state::StoredClosureRecord::LegacyBool(false) => None,
                });
            Ok(Reply::Closure { closure })
        }
        _ => anyhow::bail!("direct historical route attempted provider dispatch"),
    }
}

async fn retain_native_control(
    storage: &Storage,
    family: &str,
    reservation_id: &str,
    context: &DirectRequestContext,
    body: &str,
    signature: &str,
) -> Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest as _, Sha256};

    ensure!(
        body.len() <= MAX_DIRECT_LOGICAL_CONTROL_BYTES,
        "direct Native evidence exceeds bound"
    );
    let prefix = format!(
        "direct-guard/{family}/v1/{reservation_id}/{}",
        context.request_nonce
    );
    let mut chunks = 0;
    for (index, bytes) in body.as_bytes().chunks(48 * 1024).enumerate() {
        let key = format!("{prefix}/body/{index}");
        let encoded = STANDARD.encode(bytes);
        if let Some(original) = read::<String>(storage, &key).await? {
            ensure!(
                original == encoded,
                "direct original Native evidence changed"
            );
        } else {
            write(storage, &key, &encoded).await?;
        }
        chunks += 1;
    }
    // Every bounded body chunk precedes this authenticated durable evidence
    // pointer. Physical exclusion can be released only after that last write.
    let metadata = (
        context,
        signature,
        hex::encode(Sha256::digest(body.as_bytes())),
        body.len(),
        chunks,
    );
    write(storage, &format!("{prefix}/receipt"), &metadata).await
}

async fn reserve(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    selected: DirectSelectedCompleteCommitment,
    qualified: &QualifiedConfig,
    signal: worker::web_sys::AbortSignal,
) -> Result<Reply> {
    let placement = original::placement(&turn.admission, turn.placement_id)?;
    let settlement_deadline = direct_upload_settlement_deadline(turn.admission.expires_at.get());
    ensure!(
        qualified.latest_now()? < settlement_deadline,
        "direct guard original admission expired"
    );
    let source = retained_source(env, turn).await?;
    let existing: Option<Reservation> = read(storage, OWNER).await?;
    recover_known_pending(storage).await?;
    ensure!(
        read::<Effect>(storage, "direct-guard/pending/v1")
            .await?
            .is_none(),
        "direct guard provider effect remains unknown"
    );
    // An unresolved inline pointer write fences the key like a staged one.
    super::inline::ensure_settled(storage).await?;
    if matches!(placement.physical, DirectPhysicalContext::External { .. }) {
        anyhow::bail!("external direct upload storage is unavailable");
    }
    let session_closed = read::<super::state::StoredClosureRecord>(
        storage,
        &closed_session_key(&turn.admission.session_id)?,
    )
    .await?
    .is_some_and(|stored| stored.is_closed());
    let now = u64::try_from(aos_hub_model::clock::now_unix_secs())?;
    // Conservative lower bound symmetric with `latest_now = now + uncertainty`
    // so clock skew cannot declare a live prior reservation expired early.
    let earliest_now = now.saturating_sub(qualified.uncertainty);
    let decision = super::state::evaluate_reserve_at(
        existing.as_ref(),
        &turn.admission,
        session_closed,
        earliest_now,
    )?;
    let mut owner = match decision {
        super::state::ReserveDecision::ReuseActive => {
            let owner = existing
                .ok_or_else(|| anyhow::anyhow!("direct reservation active owner absent"))?;
            check_originals(&owner, turn, &selected)?;
            ensure!(
                owner.source == source_identity(&source),
                "direct reservation source changed"
            );
            owner
        }
        super::state::ReserveDecision::AcquireNew
        | super::state::ReserveDecision::CloseExpiredAndAcquireNew
        | super::state::ReserveDecision::CloseExpiredPublishedSameContentAndAcquireNew => {
            let old = existing;
            ensure!(
                read::<serde_json::Value>(storage, "pending-mutation")
                    .await?
                    .is_none()
                    && read::<serde_json::Value>(storage, "pending-delete")
                        .await?
                        .is_none(),
                "direct guard prior physical effect unknown"
            );
            match decision {
                super::state::ReserveDecision::CloseExpiredAndAcquireNew => {
                    // `direct_upload_settlement_deadline(owner.admission.expires_at)`
                    // strictly bounds every provider dispatch and promotion
                    // permission for `prior`, and we already verified
                    // `direct-guard/pending/v1` is absent. Before closing
                    // `prior`, also verify neither `final_key` nor its
                    // publishing `Effect` (`final-create` / `final-close`)
                    // exists in storage so a crash between publishing and
                    // updating `OWNER.final_record` stays strictly fenced.
                    let prior = old.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("direct expired reservation owner absent")
                    })?;
                    let has_final_record_key = read::<DirectFinalGuardRecord>(
                        storage,
                        &final_key(&prior.binding.reservation_operation_id),
                    )
                    .await?
                    .is_some();
                    let publish_step = super::state::publishing_step_name(prior);
                    let publish_op = verification::step_id(
                        &prior.admission,
                        prior.binding.placement.placement_id,
                        &prior.complete.operation_id,
                        publish_step,
                    )?;
                    let has_publish_effect =
                        read::<Effect>(storage, &format!("direct-guard/effect/v1/{publish_op}"))
                            .await?
                            .is_some();
                    super::state::check_expired_takeover_allowed(
                        prior,
                        earliest_now,
                        has_final_record_key,
                        has_publish_effect,
                    )?;
                    let closure = super::state::GuardClosureRecord {
                        session_id: prior.admission.session_id.clone(),
                        logical_fingerprint: prior.admission.logical_fingerprint.clone(),
                        outcome: super::state::GuardClosureOutcome::Aborted,
                        closed_at: now,
                        final_etag: None,
                        final_sha256: None,
                        guard_incarnation: storage.get::<u64>("guard-incarnation").await?,
                    };
                    let prior_closed_key = closed_session_key(&prior.admission.session_id)?;
                    let existing_closure: Option<super::state::StoredClosureRecord> =
                        read(storage, &prior_closed_key).await?;
                    super::state::check_closure_compatible(existing_closure.as_ref(), &closure)?;
                    write(storage, &prior_closed_key, &closure).await?;
                }
                super::state::ReserveDecision::CloseExpiredPublishedSameContentAndAcquireNew => {
                    // The expired prior session published byte-identical immutable
                    // content to R2 but never completed NativeCommit. Close its
                    // book as `Orphaned` while leaving its historical `final_key`
                    // receipt untouched so delayed calls for the prior session
                    // fail closed and the new session acquires `OWNER` at
                    // `revision + 1`.
                    let prior = old.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("direct expired reservation owner absent")
                    })?;
                    prior.validate()?;
                    super::state::check_expired_published_same_content_takeover_allowed(
                        prior,
                        &turn.admission,
                        earliest_now,
                    )?;
                    let prior_final = prior.final_record.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("direct expired reservation final record absent")
                    })?;
                    let closure = super::state::GuardClosureRecord {
                        session_id: prior.admission.session_id.clone(),
                        logical_fingerprint: prior.admission.logical_fingerprint.clone(),
                        outcome: super::state::GuardClosureOutcome::Orphaned,
                        closed_at: now,
                        final_etag: Some(prior_final.final_etag.clone()),
                        final_sha256: Some(prior_final.sha256.clone()),
                        guard_incarnation: storage.get::<u64>("guard-incarnation").await?,
                    };
                    let prior_closed_key = closed_session_key(&prior.admission.session_id)?;
                    let existing_closure: Option<super::state::StoredClosureRecord> =
                        read(storage, &prior_closed_key).await?;
                    super::state::check_closure_compatible(existing_closure.as_ref(), &closure)?;
                    write(storage, &prior_closed_key, &closure).await?;
                }
                super::state::ReserveDecision::AcquireNew
                | super::state::ReserveDecision::ReuseActive => {}
            }
            let revision = old.as_ref().map_or(1, |old| {
                old.binding.reservation_revision.get().saturating_add(1)
            });
            let reservation_operation_id = direct_destination_promotion_operation_id(
                &turn.complete.session,
                turn.placement_id,
                &turn.complete.operation_id,
            )?;
            let scope = match &placement.physical {
                DirectPhysicalContext::DeploymentR2 {
                    bucket_namespace, ..
                } => DirectDestinationReservationScope::Managed {
                    bucket_namespace: bucket_namespace.clone(),
                },
                DirectPhysicalContext::External { write_cohort, .. } => {
                    DirectDestinationReservationScope::External {
                        physical_authority_id: write_cohort.authority.authority_id.clone(),
                    }
                }
            };
            let binding = DirectDestinationBaselineBinding {
                deployment_id: turn.context.deployment_id.clone(),
                session: turn.complete.session.clone(),
                admission_expires_at: turn.admission.expires_at,
                complete_operation_id: turn.complete.operation_id.clone(),
                complete_intent_digest: turn.complete.fingerprint()?,
                placement: selected.manifest.placement.clone(),
                protected_profile_digest: selected.protected_profile_digest.clone(),
                final_key_digest: direct_destination_key_digest(&placement.final_key)?,
                scope,
                reservation_operation_id,
                reservation_nonce: journal::digest(&uuid::Uuid::new_v4().to_string())?,
                reservation_revision: WireInteger::new(revision),
            };
            let owner = Reservation {
                admission: turn.admission.clone(),
                complete: turn.complete.clone(),
                selected,
                binding,
                source: source_identity(&source),
                baseline: None,
                final_record: None,
                native_committed: false,
                aborted: false,
            };
            owner.validate()?;
            // This first durable owner write excludes every legacy mutation
            // before baseline I/O or provider destination creation.
            write(storage, OWNER, &owner).await?;
            owner
        }
    };
    ensure!(
        owner.final_record.is_none() && !owner.is_released(),
        "direct baseline already published"
    );
    let state = match placement.physical {
        DirectPhysicalContext::DeploymentR2 { .. } => {
            managed_baseline(env, &placement.final_key).await?
        }
        DirectPhysicalContext::External { .. } => {
            let _ = &signal;
            anyhow::bail!("external direct upload storage is unavailable")
        }
    };
    let observed_at = u64::try_from(aos_hub_model::clock::now_unix_secs())?;
    let window = super::observation_window::ObservationWindow::new(
        &turn.context,
        WireInteger::new(settlement_deadline),
        observed_at,
        qualified.latest_now()?,
    )?;
    if owner.baseline.is_none() {
        let baseline = DirectDestinationBaselineEvidence {
            binding: owner.binding.clone(),
            observation_operation_id: verification::step_id(
                &turn.admission,
                turn.placement_id,
                &turn.complete.operation_id,
                "baseline-original",
            )?,
            issued_at: window.issued_at,
            expires_at: window.expires_at,
            state: state.clone(),
        };
        owner = owner.retain_baseline(baseline)?;
        write(storage, OWNER, &owner).await?;
    }
    let baseline = owner
        .baseline
        .clone()
        .ok_or_else(|| anyhow::anyhow!("direct baseline lost original document"))?;
    ensure!(
        baseline.state == state,
        "direct reservation baseline incarnation changed"
    );
    let proposed = DirectDestinationBaselineWitness {
        binding: owner.binding.clone(),
        baseline_digest: baseline.fingerprint()?,
        observation_operation_id: journal::digest(&(
            &owner.binding.reservation_operation_id,
            &turn.context.request_nonce,
            "held-baseline-witness",
        ))?,
        issued_at: window.issued_at,
        expires_at: window.expires_at,
    };
    let witness =
        match read::<DirectDestinationBaselineWitness>(storage, &witness_key(&proposed)?).await? {
            Some(original) => {
                ensure!(
                    original.binding == proposed.binding
                        && original.baseline_digest == proposed.baseline_digest
                        && original.expires_at == proposed.expires_at,
                    "direct original held witness changed"
                );
                original
            }
            None => proposed,
        };
    witness.validate_for(&baseline, &turn.context, qualified.latest_now()?)?;
    write(storage, &witness_key(&witness)?, &witness).await?;
    Ok(Reply::Baseline { baseline, witness })
}

async fn managed_baseline(env: &Env, final_key: &str) -> Result<DirectDestinationBaselineState> {
    let Some(head) = managed::head(env, final_key).await? else {
        return Ok(DirectDestinationBaselineState::Missing {});
    };
    let (identity, stream, _capacity) = managed::get(env, final_key, None).await?;
    ensure!(
        identity == head,
        "direct baseline same-action source incarnation changed"
    );
    let digest = crate::direct_digest::hash_response(
        Response::from_body(ResponseBody::Stream(stream))?,
        MAX_DIRECT_OBJECT_BYTES,
    )
    .await?;
    ensure!(
        digest.byte_size == identity.byte_size.get(),
        "direct baseline measured size differs"
    );
    Ok(DirectDestinationBaselineState::Present {
        byte_size: identity.byte_size,
        sha256: digest.sha256,
        etag: identity.etag,
        provider_version: Some(identity.version),
        guard_stamp: None,
    })
}

pub(super) async fn retained_source(env: &Env, turn: &Turn) -> Result<VerifiedPlacement> {
    super::lookup::validate_originals(env, &turn.admission, &turn.complete).await?;
    let source = verification::retained(env, &turn.admission, &turn.complete, turn.placement_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct independent source verification absent"))?;
    ensure!(
        source.sha256 == turn.admission.intent.expected_sha256
            && source.byte_size == turn.admission.intent.byte_size
            && source.placement.manifest
                == *turn
                    .complete
                    .manifests
                    .iter()
                    .find(|item| item.placement.placement_id == turn.placement_id)
                    .ok_or_else(|| anyhow::anyhow!("direct source manifest absent"))?,
        "direct guard independently retained source differs"
    );
    validate_positive_source(
        env,
        &turn.admission,
        &turn.complete,
        turn.placement_id,
        &source,
    )
    .await?;
    if matches!(source.closed, ClosedStage::External { .. }) {
        let placement = original::placement(&turn.admission, turn.placement_id)?;
        ensure!(
            direct_staging_key(&turn.admission.session_id, placement)? != placement.final_key,
            "direct source and destination physical keys coincide"
        );
        super::lookup::confirm_external_stage(
            env,
            &turn.admission,
            &turn.complete,
            turn.placement_id,
            &turn.context,
        )
        .await?;
    }
    Ok(source)
}

async fn validate_positive_source(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    placement_id: WireInteger,
    source: &VerifiedPlacement,
) -> Result<()> {
    let create_id = verification::step_id(
        admission,
        placement_id,
        &admission.intent.client_operation_id,
        "create-stage",
    )?;
    let original::Reply::Effect {
        effect: Some(create),
    } = original::call(
        env,
        admission,
        original::Operation::ReadEffect {
            operation_id: create_id.clone(),
        },
    )
    .await?
    else {
        anyhow::bail!("direct original stage Create receipt absent");
    };
    let expected_create = Effect::new(create_id, &(admission, placement_id), false)?;
    let created: verification::CreatedStage = serde_json::from_value(
        super::state::positive_effect_terminal(&create, &expected_create)?.clone(),
    )?;
    if let ClosedStage::Managed { object } = &source.closed {
        let verification::CreatedStage::Managed { receipt } = created else {
            anyhow::bail!("direct original provider Create scope differs");
        };
        if admission.intent.byte_size.get() == 0 {
            ensure!(
                receipt.empty.as_ref() == Some(object) && receipt.upload_id.is_none(),
                "direct original EmptyPut incarnation changed"
            );
        } else {
            let upload_id = receipt
                .upload_id
                .ok_or_else(|| anyhow::anyhow!("direct original stage UploadId absent"))?;
            let close_id = verification::step_id(
                admission,
                placement_id,
                &complete.operation_id,
                "close-stage",
            )?;
            let original::Reply::Effect {
                effect: Some(close),
            } = original::call(
                env,
                admission,
                original::Operation::ReadEffect {
                    operation_id: close_id.clone(),
                },
            )
            .await?
            else {
                anyhow::bail!("direct original positive stage Close absent");
            };
            let expected = Effect::new(close_id, &(complete, placement_id, &upload_id), false)?;
            let acknowledged: managed::ObjectReceipt = serde_json::from_value(
                super::state::positive_effect_terminal(&close, &expected)?.clone(),
            )?;
            ensure!(
                &acknowledged == object,
                "direct stage source incarnation differs from positive Close"
            );
        }
    }
    let verify_id = verification::step_id(
        admission,
        placement_id,
        &complete.operation_id,
        "verify-stage",
    )?;
    let original::Reply::Effect {
        effect: Some(verified),
    } = original::call(
        env,
        admission,
        original::Operation::ReadEffect {
            operation_id: verify_id.clone(),
        },
    )
    .await?
    else {
        anyhow::bail!("direct original full integrity receipt absent");
    };
    let job = verification::VerificationJob {
        version: 1,
        admission: admission.clone(),
        complete: complete.clone(),
        placement_id,
        closed: source.closed.clone(),
    };
    super::state::positive_effect_terminal(&verified, &Effect::new(verify_id, &job, true)?)?;
    Ok(())
}

pub(super) async fn validate_stage(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    stage: &DirectVerifiedStageEvidence,
) -> Result<()> {
    stage.validate_against(admission, &env.var("HUB_DEPLOYMENT_ID")?.to_string())?;
    ensure!(
        stage.operation_id == complete.operation_id,
        "direct verified original Complete differs"
    );
    for expected in &stage.placements {
        let actual =
            verification::retained(env, admission, complete, expected.placement.placement_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("direct storage verification receipt absent"))?;
        ensure!(
            actual.placement == *expected
                && actual.sha256 == stage.sha256
                && actual.byte_size == stage.byte_size
                && actual.projection == stage.projection,
            "direct independent stage receipt differs"
        );
        validate_positive_source(
            env,
            admission,
            complete,
            expected.placement.placement_id,
            &actual,
        )
        .await?;
    }
    Ok(())
}

fn source_identity(source: &VerifiedPlacement) -> Source {
    Source {
        sha256: source.sha256.clone(),
        byte_size: source.byte_size,
        incarnation: source.placement.staging_incarnation.clone(),
    }
}

pub(super) fn check_originals(
    owner: &Reservation,
    turn: &Turn,
    selected: &DirectSelectedCompleteCommitment,
) -> Result<()> {
    owner.validate()?;
    ensure!(
        owner.admission == turn.admission
            && owner.complete == turn.complete
            && &owner.selected == selected,
        "direct physical guard originals changed"
    );
    Ok(())
}

pub(super) fn placement_evidence(
    placement: &DirectPlacement,
    record: &DirectFinalGuardRecord,
) -> DirectPlacementEvidence {
    DirectPlacementEvidence {
        placement_id: placement.placement_id,
        placement_resource_version: placement.placement_resource_version,
        write_spec_version: placement.write_spec_version,
        binding_id: placement.binding_id,
        binding_resource_version: placement.binding_resource_version,
        binding_write_revision: placement.binding_write_revision,
        manifest: record.selected.manifest.clone(),
        promotion_operation_id: record.reservation.reservation_operation_id.clone(),
        staging_incarnation: record.source_incarnation.clone(),
        final_incarnation: record.final_incarnation.clone(),
        final_etag: record.final_etag.clone(),
    }
}

/// Excludes legacy operations while an unacknowledged direct owner is retained.
///
/// An unresolved inline pointer write excludes them in the same way.
///
/// # Errors
/// Returns an error for a held owner, an unknown inline write or an
/// unreadable durable record.
pub(crate) async fn deny_legacy(storage: &Storage) -> Result<()> {
    let owner = read::<Reservation>(storage, OWNER).await?;
    ensure!(
        super::state::allows_legacy(owner.as_ref()),
        "direct publication reservation remains held"
    );
    super::inline::ensure_settled(storage).await
}

fn closed_session_key(session_id: &str) -> Result<String> {
    Ok(format!(
        "direct-guard/closed-session/v1/{}",
        journal::digest(&session_id)?
    ))
}

async fn release_aborted(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    placement: &DirectPlacement,
    closed_at: u64,
) -> Result<()> {
    ensure!(
        turn.complete.session.session_id == turn.admission.session_id
            && turn.complete.session.logical_fingerprint == turn.admission.logical_fingerprint,
        "direct guard abort release session differs"
    );
    recover_known_pending(storage).await?;
    ensure!(
        read::<Effect>(storage, "direct-guard/pending/v1")
            .await?
            .is_none(),
        "direct guard provider effect remains unknown"
    );
    if matches!(placement.physical, DirectPhysicalContext::External { .. }) {
        let _ = env;
        anyhow::bail!("external direct upload storage is unavailable");
    }
    let existing: Option<Reservation> = read(storage, OWNER).await?;
    let closed_key = closed_session_key(&turn.admission.session_id)?;
    let existing_closure: Option<super::state::StoredClosureRecord> =
        read(storage, &closed_key).await?;
    let closure = super::state::GuardClosureRecord {
        session_id: turn.admission.session_id.clone(),
        logical_fingerprint: turn.admission.logical_fingerprint.clone(),
        outcome: super::state::GuardClosureOutcome::Aborted,
        closed_at,
        final_etag: None,
        final_sha256: None,
        guard_incarnation: storage.get::<u64>("guard-incarnation").await?,
    };
    super::state::check_closure_compatible(existing_closure.as_ref(), &closure)?;
    if let Some(owner) = existing {
        if owner.admission.session_id == turn.admission.session_id {
            let released = owner.release_aborted(&turn.complete.session)?;
            write(storage, &closed_key, &closure).await?;
            write(storage, OWNER, &released).await?;
            return Ok(());
        }
    }
    // Session never reserved (or was already superseded after release): still
    // close its book with a structured closure record so a late Reserve is refused.
    write(storage, &closed_key, &closure).await
}

/// Closes a guard book whose SQL row was forgotten by a database restore as
/// `Orphaned`, freeing the final key while persisting permanent closure history (`UP-17` / `UP-21`).
async fn close_orphan(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    placement: &DirectPlacement,
    closed_at: u64,
) -> Result<()> {
    ensure!(
        turn.complete.session.session_id == turn.admission.session_id
            && turn.complete.session.logical_fingerprint == turn.admission.logical_fingerprint,
        "direct guard orphan close session differs"
    );
    recover_known_pending(storage).await?;
    ensure!(
        read::<Effect>(storage, "direct-guard/pending/v1")
            .await?
            .is_none(),
        "direct guard provider effect remains unknown"
    );
    if matches!(placement.physical, DirectPhysicalContext::External { .. }) {
        let _ = env;
        anyhow::bail!("external direct upload storage is unavailable");
    }
    let existing: Option<Reservation> = read(storage, OWNER).await?;
    let closed_key = closed_session_key(&turn.admission.session_id)?;
    let existing_closure: Option<super::state::StoredClosureRecord> =
        read(storage, &closed_key).await?;
    let (final_etag, final_sha256) = existing
        .as_ref()
        .filter(|owner| owner.admission.session_id == turn.admission.session_id)
        .and_then(|owner| owner.final_record.as_ref())
        .map(|record| (Some(record.final_etag.clone()), Some(record.sha256.clone())))
        .unwrap_or((None, None));
    let closure = super::state::GuardClosureRecord {
        session_id: turn.admission.session_id.clone(),
        logical_fingerprint: turn.admission.logical_fingerprint.clone(),
        outcome: super::state::GuardClosureOutcome::Orphaned,
        closed_at,
        final_etag,
        final_sha256,
        guard_incarnation: storage.get::<u64>("guard-incarnation").await?,
    };
    super::state::check_closure_compatible(existing_closure.as_ref(), &closure)?;
    if let Some(owner) = existing
        && owner.admission.session_id == turn.admission.session_id
    {
        let released = owner.release_orphan(&turn.complete.session)?;
        write(storage, &closed_key, &closure).await?;
        write(storage, OWNER, &released).await?;
        return Ok(());
    }
    write(storage, &closed_key, &closure).await
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalPermission {
    context: DirectRequestContext,
    permission: DirectDestinationBaselinePermission,
    source_receipt_digest: String,
}

/// Admits only the exact authorized destination effect under the held owner.
///
/// # Errors
/// Returns an error for another owner, expired permission, changed source,
/// unresolved storage, an unresolved inline pointer write on this key, or a
/// receipt that predates the reservation.
pub(crate) async fn check_external_stage(
    storage: &Storage,
    operation_id: &str,
    context: &aos_hub_db::storage_authority::external_object::stage::ExternalStageContext,
    operation: &aos_hub_db::storage_authority::external_object::stage::ExternalStageOperation,
    receipt_exists: bool,
) -> Result<Option<WireInteger>> {
    use aos_hub_db::storage_authority::external_object::stage::ExternalStageContext;
    use aos_hub_db::storage_authority::external_object::stage::ExternalStageOperation as Action;
    // A new staged effect on this key waits for an unresolved inline pointer
    // write; a retained receipt replays without a new provider request.
    if !receipt_exists {
        super::inline::ensure_settled(storage).await?;
    }
    let Some(owner) = read::<Reservation>(storage, OWNER).await? else {
        return Ok(None);
    };
    if owner.is_released() {
        return Ok(None);
    }
    ensure!(
        operation.destination() && owner.final_record.is_none(),
        "direct publication reservation excludes another stage writer"
    );
    owner.validate()?;
    let expected = ExternalStageContext::from_admission(
        &owner.admission,
        owner.binding.placement.placement_id,
        &owner.binding.deployment_id,
    )?;
    ensure!(
        context == &expected,
        "direct external stage original owner differs"
    );
    let authorization: ExternalPermission = read(storage, "direct-guard/external-permission/v1")
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct external Native publication permission absent"))?;
    let receipt_digest = match operation {
        Action::CreateDestination {
            verified_stage_receipt_digest,
        }
        | Action::CopyDestinationPart {
            verified_stage_receipt_digest,
            ..
        }
        | Action::CompleteDestination {
            verified_stage_receipt_digest,
            ..
        }
        | Action::AbortDestination {
            verified_stage_receipt_digest,
            ..
        } => verified_stage_receipt_digest,
        _ => anyhow::bail!("direct reservation excludes a stage source operation"),
    };
    ensure!(
        receipt_digest == &authorization.source_receipt_digest
            && authorization.permission.binding == owner.binding,
        "direct external source or permission differs"
    );
    let now = u64::try_from(aos_hub_model::clock::now_unix_secs())?;
    ensure!(
        now < authorization.permission.expires_at.get(),
        "direct external publication permission expired"
    );
    let key = format!("direct-guard/external-effect/v1/{operation_id}");
    let expected = (
        owner.binding,
        journal::digest(&(operation_id, context, operation))?,
    );
    match read::<(DirectDestinationBaselineBinding, String)>(storage, &key).await? {
        Some(original) => ensure!(
            original == expected,
            "direct external dispatch owner changed"
        ),
        None => {
            ensure!(
                !receipt_exists,
                "external receipt predates direct reservation"
            );
            // This marker binds the existing authority's actual effect to the
            // already durable reservation before its provider dispatch begins.
            write(storage, &key, &expected).await?;
        }
    }
    Ok(Some(authorization.permission.expires_at))
}

/// Correlates an actual external terminal with its original reserved dispatch.
///
/// # Errors
/// Returns an error for absent dispatch evidence or a changed original owner.
pub(crate) async fn verify_external_dispatch(
    storage: &Storage,
    operation_id: &str,
    context: &aos_hub_db::storage_authority::external_object::stage::ExternalStageContext,
    operation: &aos_hub_db::storage_authority::external_object::stage::ExternalStageOperation,
) -> Result<()> {
    let owner = retained(storage).await?;
    owner.validate()?;
    let actual: (DirectDestinationBaselineBinding, String) = read(
        storage,
        &format!("direct-guard/external-effect/v1/{operation_id}"),
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("external original reserved dispatch absent"))?;
    ensure!(
        actual
            == (
                owner.binding,
                journal::digest(&(operation_id, context, operation))?
            ),
        "external publication receipt belongs to another reservation"
    );
    Ok(())
}

pub(super) async fn retained(storage: &Storage) -> Result<Reservation> {
    read(storage, OWNER)
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct physical reservation absent"))
}

pub(super) async fn read<T: DeserializeOwned>(storage: &Storage, key: &str) -> Result<Option<T>> {
    original::read(storage, key).await
}

pub(super) async fn write<T: Serialize>(storage: &Storage, key: &str, value: &T) -> Result<()> {
    original::write(storage, key, value).await
}

pub(super) fn final_key(operation: &str) -> String {
    format!("direct-guard/final/v1/{operation}")
}

pub(super) fn witness_key(witness: &DirectDestinationBaselineWitness) -> Result<String> {
    witness.validate()?;
    Ok(format!(
        "direct-guard/witness/v1/{}",
        witness.observation_operation_id
    ))
}

fn error(_: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError("direct physical guard unavailable".into())
}
