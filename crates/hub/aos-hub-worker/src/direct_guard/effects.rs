//! Durable provider attempts, positive receipt recovery and managed publication.
//!
//! Every mutation attempt is retained before actual dispatch. Recovery consumes
//! only exact positive acknowledgements; unknown attempts have no expiry path.

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use serde::{Serialize, de::DeserializeOwned};
use worker::{Env, Storage};

use super::{
    managed_copy::{
        self, CopiedPartReceipt, CopyPartSpec, ManagedS3Endpoint, SERVER_COPY_CONCURRENCY,
        SERVER_COPY_PART_BYTES,
    },
    runtime::{check_originals, final_key, placement_evidence, read, write},
    state::Reservation,
    transport::{OWNER, Reply, Turn},
};
use crate::direct_upload::{
    config::QualifiedConfig,
    journal::{self, Effect},
    managed, storage as original,
    verification::{self, ClosedStage, VerifiedPlacement},
};

pub(super) async fn recover_publication(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    selected: &DirectSelectedCompleteCommitment,
) -> Result<Option<DirectFinalGuardRecord>> {
    let Some(owner) = read::<Reservation>(storage, OWNER).await? else {
        return Ok(None);
    };
    check_originals(&owner, turn, selected)?;
    if owner.final_record.is_some() {
        return Ok(owner.final_record);
    }
    let placement = original::placement(&turn.admission, turn.placement_id)?;
    let step = if owner.source.byte_size.get() == 0 {
        "final-create"
    } else {
        "final-close"
    };
    let operation_id = verification::step_id(
        &turn.admission,
        turn.placement_id,
        &turn.complete.operation_id,
        step,
    )?;
    let (final_incarnation, final_etag) = match placement.physical {
        DirectPhysicalContext::DeploymentR2 { .. } => {
            let Some(effect) =
                read::<Effect>(storage, &format!("direct-guard/effect/v1/{operation_id}")).await?
            else {
                return Ok(None);
            };
            ensure!(
                effect.operation_id == operation_id && !effect.immutable_read,
                "direct final retained effect identity differs"
            );
            let Some(terminal) = effect.terminal else {
                return Ok(None);
            };
            ensure!(
                effect.pending_attempt.is_none(),
                "direct final retained effect remains unknown"
            );
            let expected_intent = if owner.source.byte_size.get() == 0 {
                journal::digest(&(&owner.binding, &owner.source))?
            } else {
                recovered_close_intent(env, storage, turn, &owner).await?
            };
            ensure!(
                effect.intent_digest == expected_intent,
                "direct recovered final original provider intent differs"
            );
            let acknowledged: managed::ObjectReceipt = if owner.source.byte_size.get() == 0 {
                let created: managed::CreateReceipt = serde_json::from_value(terminal)?;
                created
                    .empty
                    .ok_or_else(|| anyhow::anyhow!("direct final acknowledged EmptyPut absent"))?
            } else {
                serde_json::from_value(terminal)?
            };
            ensure!(
                acknowledged.byte_size == owner.source.byte_size,
                "direct recovered final source size differs"
            );
            (
                DirectObjectIncarnation::ProviderVersion {
                    version: acknowledged.version,
                },
                acknowledged.etag,
            )
        }
        DirectPhysicalContext::External { .. } => return Ok(None),
    };
    let record = DirectFinalGuardRecord {
        version: 1,
        reservation: owner.binding.clone(),
        selected: owner.selected.clone(),
        sha256: owner.source.sha256.clone(),
        byte_size: owner.source.byte_size,
        source_incarnation: owner.source.incarnation.clone(),
        final_incarnation,
        final_etag,
    };
    let next = owner.acknowledge_publication(record.clone())?;
    write(
        storage,
        &final_key(&owner.binding.reservation_operation_id),
        &record,
    )
    .await?;
    write(storage, OWNER, &next).await?;
    recover_known_pending(storage).await?;
    Ok(Some(record))
}

async fn recovered_close_intent(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    owner: &Reservation,
) -> Result<String> {
    let create_id = verification::step_id(
        &turn.admission,
        turn.placement_id,
        &turn.complete.operation_id,
        "final-create",
    )?;
    let created: managed::CreateReceipt = positive_receipt(
        storage,
        &Effect::new(create_id, &(&owner.binding, &owner.source), false)?,
    )
    .await?;
    ensure!(
        created.empty.is_none(),
        "direct recovered multipart Create changed"
    );
    let upload_id = created
        .upload_id
        .ok_or_else(|| anyhow::anyhow!("direct recovered original destination UploadId absent"))?;

    if let Ok(intent) = recover_server_copy_close_intent(storage, turn, owner, &upload_id).await {
        return Ok(intent);
    }

    recover_legacy_copy_close_intent(env, storage, turn, owner, &upload_id).await
}

async fn recover_server_copy_close_intent(
    storage: &Storage,
    turn: &Turn,
    owner: &Reservation,
    upload_id: &str,
) -> Result<String> {
    let specs =
        managed_copy::plan_copy_parts(owner.source.byte_size.get(), SERVER_COPY_PART_BYTES)?;
    let mut copied = Vec::with_capacity(specs.len());
    for spec in &specs {
        let operation_id = verification::step_id(
            &turn.admission,
            turn.placement_id,
            &turn.complete.operation_id,
            &format!("final-copy:{}", spec.part_number),
        )?;
        let receipt: CopiedPartReceipt = positive_receipt(
            storage,
            &Effect::new(
                operation_id,
                &(&owner.binding, &owner.source, &upload_id, spec),
                false,
            )?,
        )
        .await?;
        ensure!(
            receipt.spec == *spec && valid_direct_etag(&receipt.etag),
            "direct recovered server copy part changed"
        );
        copied.push(receipt);
    }
    managed_copy::validate_copied_parts(owner.source.byte_size.get(), &specs, &copied)?;
    journal::digest(&(&owner.binding, &owner.source, &upload_id, &copied))
}

async fn recover_legacy_copy_close_intent(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    owner: &Reservation,
    upload_id: &str,
) -> Result<String> {
    let originals = verification::load_parts(
        env,
        &turn.admission,
        turn.placement_id,
        Some(&owner.selected.manifest),
    )
    .await?;
    let mut copied = Vec::with_capacity(originals.len());
    for original in originals {
        let operation_id = verification::step_id(
            &turn.admission,
            turn.placement_id,
            &turn.complete.operation_id,
            &format!("final-copy:{}", original.part.part_number),
        )?;
        let part: DirectManifestPart = positive_receipt(
            storage,
            &Effect::new(
                operation_id,
                &(&owner.binding, &owner.source, &upload_id, &original.part),
                false,
            )?,
        )
        .await?;
        ensure!(
            part.part == original.part,
            "direct recovered original part changed"
        );
        copied.push(part);
    }
    journal::digest(&(&owner.binding, &owner.source, &upload_id, &copied))
}

async fn positive_receipt<T: DeserializeOwned>(storage: &Storage, expected: &Effect) -> Result<T> {
    let retained: Effect = read(
        storage,
        &format!("direct-guard/effect/v1/{}", expected.operation_id),
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("direct recovered original provider receipt absent"))?;
    ensure!(
        retained.operation_id == expected.operation_id
            && retained.intent_digest == expected.intent_digest
            && retained.immutable_read == expected.immutable_read
            && retained.pending_attempt.is_none(),
        "direct recovered original provider effect unknown or changed"
    );
    Ok(serde_json::from_value(retained.terminal.ok_or_else(
        || anyhow::anyhow!("direct recovered positive provider acknowledgement absent"),
    )?)?)
}

async fn load_checkpointed_copy_parts(
    storage: &Storage,
    turn: &Turn,
    owner: &Reservation,
    upload_id: &str,
    specs: &[CopyPartSpec],
) -> Result<Vec<Option<CopiedPartReceipt>>> {
    let mut existing = Vec::with_capacity(specs.len());
    for spec in specs {
        let operation_id = verification::step_id(
            &turn.admission,
            turn.placement_id,
            &turn.complete.operation_id,
            &format!("final-copy:{}", spec.part_number),
        )?;
        let key = format!("direct-guard/effect/v1/{operation_id}");
        let Some(retained) = read::<Effect>(storage, &key).await? else {
            existing.push(None);
            continue;
        };
        if retained.pending_attempt.is_none() && retained.terminal.is_none() {
            existing.push(None);
            continue;
        }
        let expected = Effect::new(
            operation_id,
            &(&owner.binding, &owner.source, &upload_id, spec),
            false,
        )?;
        let terminal = super::state::positive_effect_terminal(&retained, &expected)?;
        let receipt: CopiedPartReceipt = serde_json::from_value(terminal.clone())
            .map_err(|_| anyhow::anyhow!("direct guard copy receipt malformed"))?;
        ensure!(
            receipt.spec == *spec && valid_direct_etag(&receipt.etag),
            "direct final copy original descriptor differs"
        );
        existing.push(Some(receipt));
    }
    Ok(existing)
}

async fn checkpoint_copied_part(
    storage: &Storage,
    turn: &Turn,
    owner: &Reservation,
    upload_id: &str,
    receipt: &CopiedPartReceipt,
) -> Result<()> {
    let operation_id = verification::step_id(
        &turn.admission,
        turn.placement_id,
        &turn.complete.operation_id,
        &format!("final-copy:{}", receipt.spec.part_number),
    )?;
    let expected = Effect::new(
        operation_id.clone(),
        &(&owner.binding, &owner.source, &upload_id, &receipt.spec),
        false,
    )?;
    let key = format!("direct-guard/effect/v1/{operation_id}");
    let current = read::<Effect>(storage, &key)
        .await?
        .filter(|retained| {
            retained.intent_digest == expected.intent_digest
                || retained.pending_attempt.is_some()
                || retained.terminal.is_some()
        })
        .unwrap_or_else(|| expected.clone());
    let nonce = journal::digest(&uuid::Uuid::new_v4().to_string())?;
    let (pending, terminal) = current.begin(&expected, &nonce)?;
    if let Some(terminal) = terminal {
        let existing: CopiedPartReceipt = serde_json::from_value(terminal)
            .map_err(|_| anyhow::anyhow!("direct guard copy receipt malformed"))?;
        ensure!(
            existing == *receipt,
            "direct final copy original descriptor differs"
        );
        return Ok(());
    }
    let finished = pending.finish(&nonce, serde_json::to_value(receipt)?)?;
    write(storage, &key, &finished).await
}

pub(super) async fn managed_promote(
    env: &Env,
    storage: &Storage,
    turn: &Turn,
    owner: Reservation,
    source: VerifiedPlacement,
    qualified: &QualifiedConfig,
    permission: &DirectDestinationBaselinePermission,
) -> Result<Reply> {
    let placement = original::placement(&turn.admission, turn.placement_id)?;
    ensure!(
        matches!(
            placement.physical,
            DirectPhysicalContext::DeploymentR2 { .. }
        ),
        "direct managed producer physical profile differs"
    );
    let ClosedStage::Managed { object: closed } = &source.closed else {
        anyhow::bail!("direct managed positive source closure absent");
    };
    let source_key = direct_staging_key(&turn.admission.session_id, placement)?;

    // The staged object was full-stream SHA-256 verified during `verify-stage`
    // and is bound to `closed` (`version`, `etag`, `byte_size`). Verify via R2
    // HEAD that the private staging incarnation has not changed instead of
    // re-streaming hundreds of MiB through WASM.
    let pre_copy_source = managed::head(env, &source_key).await?;
    managed_copy::verify_source_incarnation(
        pre_copy_source.as_ref(),
        closed,
        owner.source.byte_size,
    )?;

    let operation = |step: &str| {
        verification::step_id(
            &turn.admission,
            turn.placement_id,
            &turn.complete.operation_id,
            step,
        )
    };

    let final_object = if owner.source.byte_size.get() == 0 {
        dispatch_time(qualified, turn, permission)?;
        let created: managed::CreateReceipt = effect(
            storage,
            operation("final-create")?,
            &(&owner.binding, &owner.source),
            || async {
                dispatch_time(qualified, turn, permission)?;
                managed::create_checked(env, &placement.final_key, true, || {
                    dispatch_time(qualified, turn, permission)
                })
                .await
            },
        )
        .await?;
        created
            .empty
            .ok_or_else(|| anyhow::anyhow!("direct final acknowledged EmptyPut absent"))?
    } else {
        let (protected, credentials) = qualified.managed(env)?;
        let DirectProtectedProfile::Managed { profile, .. } = protected else {
            anyhow::bail!("direct managed producer physical profile differs");
        };
        let s3_host_override = profile
            .s3_endpoint_origin
            .as_ref()
            .map(|_| profile.s3_host())
            .transpose()?;
        let endpoint = ManagedS3Endpoint {
            account_id: &profile.account_id,
            bucket_name: &profile.bucket_name,
            access_key: &credentials.access_key,
            secret_key: &credentials.secret_key,
            s3_host_override: s3_host_override.as_deref(),
        };
        let specs =
            managed_copy::plan_copy_parts(owner.source.byte_size.get(), SERVER_COPY_PART_BYTES)?;

        dispatch_time(qualified, turn, permission)?;
        let created: managed::CreateReceipt = effect(
            storage,
            operation("final-create")?,
            &(&owner.binding, &owner.source),
            || async {
                dispatch_time(qualified, turn, permission)?;
                let upload_id =
                    managed::s3_copy::create_multipart(&endpoint, &placement.final_key, || {
                        dispatch_time(qualified, turn, permission)
                    })
                    .await?;
                Ok(managed::CreateReceipt {
                    upload_id: Some(upload_id),
                    empty: None,
                })
            },
        )
        .await?;
        let upload_id = created
            .upload_id
            .ok_or_else(|| anyhow::anyhow!("direct final original upload absent"))?;

        recover_known_pending(storage).await?;
        ensure!(
            read::<Effect>(storage, "direct-guard/pending/v1")
                .await?
                .is_none(),
            "direct guard prior provider effect remains unknown"
        );

        let existing =
            load_checkpointed_copy_parts(storage, turn, &owner, &upload_id, &specs).await?;
        let concurrency = usize::try_from(
            qualified
                .runtime
                .maximum_parallel_provider_requests
                .get()
                .min(SERVER_COPY_CONCURRENCY as u64),
        )
        .unwrap_or(1)
        .max(1);

        // Server-side `UploadPartCopy` into the retained `upload_id` publishes
        // nothing until `CompleteMultipartUpload` and is idempotent per part
        // number. Checkpointing positive receipts per wave lets transient copy
        // errors or permission cutoffs resume cleanly without wedging
        // `direct-guard/pending/v1`.
        let copied =
            managed_copy::run_copy_waves(
                owner.source.byte_size.get(),
                &specs,
                existing,
                concurrency,
                || dispatch_time(qualified, turn, permission),
                |spec| {
                    let endpoint = endpoint.clone();
                    let source_key = source_key.clone();
                    let final_key = placement.final_key.clone();
                    let upload_id = upload_id.clone();
                    async move {
                        dispatch_time(qualified, turn, permission)?;
                        managed::s3_copy::upload_part_copy(
                            &endpoint,
                            &source_key,
                            &final_key,
                            &upload_id,
                            &spec,
                            || dispatch_time(qualified, turn, permission),
                        )
                        .await
                    }
                },
                |receipt| {
                    let owner = &owner;
                    let upload_id = upload_id.clone();
                    async move {
                        checkpoint_copied_part(storage, turn, owner, &upload_id, &receipt).await
                    }
                },
            )
            .await?;

        // Confirm the staged source incarnation did not change during copy
        // before dispatching the irreversible `CompleteMultipartUpload`.
        let post_copy_source = managed::head(env, &source_key).await?;
        managed_copy::verify_source_incarnation(
            post_copy_source.as_ref(),
            closed,
            owner.source.byte_size,
        )?;

        dispatch_time(qualified, turn, permission)?;
        effect(
            storage,
            operation("final-close")?,
            &(&owner.binding, &owner.source, &upload_id, &copied),
            || async {
                dispatch_time(qualified, turn, permission)?;
                let completed = managed::s3_copy::complete_multipart(
                    &endpoint,
                    &placement.final_key,
                    &upload_id,
                    owner.source.byte_size.get(),
                    &specs,
                    &copied,
                    || dispatch_time(qualified, turn, permission),
                )
                .await?;
                let final_object = managed::head(env, &placement.final_key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("direct final completed object absent"))?;
                managed_copy::verify_final_receipt(
                    &final_object,
                    &completed.etag,
                    owner.source.byte_size,
                )?;
                Ok(final_object)
            },
        )
        .await?
    };
    ensure!(
        final_object.byte_size == owner.source.byte_size,
        "direct final positive acknowledgement size differs"
    );
    let record = DirectFinalGuardRecord {
        version: 1,
        reservation: owner.binding.clone(),
        selected: owner.selected.clone(),
        sha256: owner.source.sha256.clone(),
        byte_size: owner.source.byte_size,
        source_incarnation: owner.source.incarnation.clone(),
        final_incarnation: DirectObjectIncarnation::ProviderVersion {
            version: final_object.version,
        },
        final_etag: final_object.etag,
    };
    let next = owner.acknowledge_publication(record.clone())?;
    // The terminal effect is already retained. A crash before either write can
    // reconstruct only this exact acknowledged incarnation, without another PUT.
    write(
        storage,
        &final_key(&owner.binding.reservation_operation_id),
        &record,
    )
    .await?;
    write(storage, OWNER, &next).await?;
    Ok(Reply::Final {
        evidence: placement_evidence(placement, &record),
        record,
    })
}

fn dispatch_time(
    qualified: &QualifiedConfig,
    turn: &Turn,
    permission: &DirectDestinationBaselinePermission,
) -> Result<()> {
    let now = qualified.latest_now()?;
    turn.context.validate(
        &turn.context.deployment_id,
        &turn.context.executor_public_origin,
        now,
    )?;
    ensure!(
        now < permission.expires_at.get(),
        "direct final dispatch authorization expired"
    );
    Ok(())
}

pub(super) async fn effect<T, F, Fut>(
    storage: &Storage,
    operation_id: String,
    intent: &impl Serialize,
    dispatch: F,
) -> Result<T>
where
    T: Serialize + DeserializeOwned,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let expected = Effect::new(operation_id.clone(), intent, false)?;
    let key = format!("direct-guard/effect/v1/{operation_id}");
    let current: Effect = read(storage, &key)
        .await?
        .unwrap_or_else(|| expected.clone());
    let nonce = journal::digest(&uuid::Uuid::new_v4().to_string())?;
    let (pending, terminal) = current.begin(&expected, &nonce)?;
    if let Some(terminal) = terminal {
        recover_known_pending(storage).await?;
        return serde_json::from_value(terminal)
            .map_err(|_| anyhow::anyhow!("direct guard positive receipt malformed"));
    }
    recover_known_pending(storage).await?;
    ensure!(
        read::<Effect>(storage, "direct-guard/pending/v1")
            .await?
            .is_none(),
        "direct guard prior provider effect remains unknown"
    );
    write(
        storage,
        &format!("direct-guard/attempt/v1/{operation_id}/{nonce}"),
        &pending,
    )
    .await?;
    write(storage, &key, &pending).await?;
    write(storage, "direct-guard/pending/v1", &pending).await?;
    let result = dispatch().await?;
    write(
        storage,
        &key,
        &pending.finish(&nonce, serde_json::to_value(&result)?)?,
    )
    .await?;
    storage.delete("direct-guard/pending/v1").await?;
    Ok(result)
}

pub(super) async fn recover_known_pending(storage: &Storage) -> Result<()> {
    let Some(pending) = read::<Effect>(storage, "direct-guard/pending/v1").await? else {
        return Ok(());
    };
    let effect_key = format!("direct-guard/effect/v1/{}", pending.operation_id);
    let stored: Option<Effect> = read(storage, &effect_key).await?;
    if stored.as_ref().is_some_and(|closed| {
        closed.operation_id == pending.operation_id
            && closed.intent_digest == pending.intent_digest
            && closed.immutable_read == pending.immutable_read
            && closed.pending_attempt.is_none()
            && closed.terminal.is_some()
    }) {
        storage.delete("direct-guard/pending/v1").await?;
        return Ok(());
    }

    let owner: Option<Reservation> = read(storage, OWNER).await?;
    if let Some(owner) = owner.as_ref()
        && super::state::is_recoverable_legacy_copy_pending(owner, &pending)?
    {
        if let Some(stale) = stored
            && stale.operation_id == pending.operation_id
            && stale.terminal.is_none()
            && stale.pending_attempt.is_some()
        {
            write(
                storage,
                &effect_key,
                &super::state::clear_stale_pending_attempt(&stale),
            )
            .await?;
        }
        storage.delete("direct-guard/pending/v1").await?;
    }
    Ok(())
}
