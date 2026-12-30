//! Separate bounded durable verification queues for content and semantic metadata.
//!
//! Queue messages name the original immutable admission and Complete. Every
//! source follows a positive provider close and each result is durably retained
//! before acknowledgement. Queue redelivery may retry an exact immutable read;
//! it cannot redispatch a mutation or renew the logical owner.
//!
//! The queue consumer intentionally stops after retaining the verified stage
//! receipt instead of driving baseline reservation, promotion, or commit.
//! Promotion and commit require fresh authenticated caller `Claims` and a
//! request-bound `DirectRequestContext` checked by Native; keeping Native as
//! the sole promotion authority with a bounded post-freeze settlement window
//! (`DIRECT_UPLOAD_SETTLEMENT_GRACE_SECONDS`) avoids duplicating promotion
//! state machines or minting synthetic credentials in background consumers.

use std::cell::Cell;

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageResult;
use futures_util::StreamExt as _;
use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use worker::{Env, MessageExt as _};

use super::{
    config::QualifiedConfig,
    journal, managed,
    storage::{self, Operation, Reply},
};

use super::verification_capacity::Capacity;

pub(crate) const BULK_QUEUE: &str = "HUB_DIRECT_VERIFY_BULK";
pub(crate) const METADATA_QUEUE: &str = "HUB_DIRECT_VERIFY_METADATA";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ClosedStage {
    Managed { object: managed::ObjectReceipt },
    External { result: ExternalStageResult },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum CreatedStage {
    Managed { receipt: managed::CreateReceipt },
    External { result: ExternalStageResult },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifiedPlacement {
    pub(crate) placement: DirectStagePlacementEvidence,
    pub(crate) closed: ClosedStage,
    pub(crate) external_verified: Option<ExternalStageResult>,
    pub(crate) sha256: String,
    pub(crate) byte_size: WireInteger,
    pub(crate) projection: Option<aos_hub_db::hybrid_ingress::HybridObjectProjection>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VerificationJob {
    pub(crate) version: u32,
    pub(crate) admission: DirectUploadAdmission,
    pub(crate) complete: DirectCompleteRequest,
    pub(crate) placement_id: WireInteger,
    pub(crate) closed: ClosedStage,
}

pub(crate) fn step_id(
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    complete_operation: &str,
    step: &str,
) -> Result<String> {
    journal::digest(&(
        &admission.session_id,
        &admission.logical_fingerprint,
        placement_id,
        complete_operation,
        step,
    ))
}

pub(crate) async fn load_parts(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    manifest: Option<&DirectManifestCommitment>,
) -> Result<Vec<DirectManifestPart>> {
    let count = admission.intent.part_count()?;
    let mut parts = Vec::with_capacity(count as usize);
    let mut after = 0;
    while after < count {
        let Reply::Parts { parts: page } = storage::call(
            env,
            admission,
            Operation::PartPage {
                placement_id,
                after,
                maximum: 32,
            },
        )
        .await?
        else {
            anyhow::bail!("direct frozen part page differs");
        };
        let amount = (count - after).min(32);
        ensure!(
            page.len() == amount as usize,
            "direct frozen manifest incomplete"
        );
        for part in page {
            let observed = part
                .observed
                .ok_or_else(|| anyhow::anyhow!("direct frozen report absent"))?;
            ensure!(
                observed.part.part_number == after + 1,
                "direct frozen manifest unordered"
            );
            observed.part.validate(&admission.intent)?;
            parts.push(observed);
            after += 1;
        }
    }
    if let Some(manifest) = manifest {
        ensure!(
            manifest.part_count == count
                && canonical_manifest_digest(&admission.intent, &manifest.placement, &parts)?
                    == manifest.manifest_digest,
            "direct retained complete manifest differs"
        );
    }
    Ok(parts)
}

pub(crate) async fn close(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    placement_id: WireInteger,
    created: &CreatedStage,
) -> Result<ClosedStage> {
    close_checked(
        env,
        admission,
        complete,
        placement_id,
        created,
        admission.expires_at,
        || Ok(()),
    )
    .await
}

pub(crate) async fn close_checked<F: Fn() -> Result<()>>(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    placement_id: WireInteger,
    created: &CreatedStage,
    expires_at: WireInteger,
    before_dispatch: F,
) -> Result<ClosedStage> {
    close_checked_with_signal(
        env,
        admission,
        complete,
        placement_id,
        created,
        expires_at,
        before_dispatch,
        None,
    )
    .await
}

/// Closes the original stage under the foreground caller's actual cancellation.
///
/// # Errors
/// Refuses changed admission, expired permission or an unresolved closure effect.
pub(crate) async fn close_checked_with_signal<F: Fn() -> Result<()>>(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    placement_id: WireInteger,
    created: &CreatedStage,
    expires_at: WireInteger,
    before_dispatch: F,
    signal: Option<worker::web_sys::AbortSignal>,
) -> Result<ClosedStage> {
    let placement = storage::placement(admission, placement_id)?;
    let manifest = complete
        .manifests
        .iter()
        .find(|item| item.placement.placement_id == placement_id)
        .ok_or_else(|| anyhow::anyhow!("direct complete destination absent"))?;
    let parts = load_parts(env, admission, placement_id, Some(manifest)).await?;
    let key = direct_staging_key(&admission.session_id, placement)?;
    let operation_id = step_id(
        admission,
        placement_id,
        &complete.operation_id,
        "close-stage",
    )?;
    match (&placement.physical, created) {
        (
            DirectPhysicalContext::DeploymentR2 { .. },
            CreatedStage::Managed { receipt: created },
        ) => {
            if let Some(object) = &created.empty {
                return Ok(ClosedStage::Managed {
                    object: object.clone(),
                });
            }
            let upload_id = created
                .upload_id
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("direct managed stage upload absent"))?;
            let object = storage::effect_for_side(
                env,
                admission,
                operation_id.clone(),
                &(complete, placement_id, upload_id),
                false,
                journal::EffectSide::Completion,
                || managed::complete_checked(env, &key, upload_id, &parts, &before_dispatch),
            )
            .await?;
            Ok(ClosedStage::Managed { object })
        }
        (DirectPhysicalContext::External { .. }, CreatedStage::External { .. }) => {
            let _ = (expires_at, signal);
            anyhow::bail!("external direct upload storage is unavailable")
        }
        _ => anyhow::bail!("direct stage receipt physical kind differs"),
    }
}

pub(crate) async fn enqueue(env: &Env, job: &VerificationJob) -> Result<()> {
    ensure!(
        encode_direct_control(job)?.len() <= 64 * 1024,
        "direct verification queue message exceeds bound"
    );
    if retained(env, &job.admission, &job.complete, job.placement_id)
        .await?
        .is_some()
    {
        return Ok(());
    }
    if matches!(&job.closed, ClosedStage::External { .. }) {
        anyhow::bail!("external direct upload storage is unavailable");
    }
    let binding = if job.admission.intent.dependency_phase == DirectDependencyPhase::Content {
        BULK_QUEUE
    } else {
        METADATA_QUEUE
    };
    let queue = env.queue(binding)?;
    queue.send(job.clone()).await?;
    Ok(())
}

pub(crate) async fn run(env: &Env, job: &VerificationJob) -> Result<VerifiedPlacement> {
    let qualified = QualifiedConfig::load(env).await?;
    run_qualified(env, job, &qualified)
        .await
        .map(|(proof, _)| proof)
}

async fn run_qualified(
    env: &Env,
    job: &VerificationJob,
    qualified: &QualifiedConfig,
) -> Result<(VerifiedPlacement, bool)> {
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    ensure!(
        job.version == 1,
        "direct verification queue version unsupported"
    );
    job.admission.validate(&deployment)?;
    let placement = storage::placement(&job.admission, job.placement_id)?;
    qualified.protected(env, placement).await?;
    ensure!(
        job.admission.intent.byte_size.get() <= qualified.runtime.maximum_object_bytes.get(),
        "direct source exceeds accepted capacity"
    );
    let _capacity = Capacity::acquire_waiting(
        job.admission.intent.dependency_phase,
        qualified.runtime.maximum_parallel_objects.get() as u32,
    )
    .await?;
    // Waiting can cross the finite acceptance boundary. Recheck it before
    // beginning verification; later provider dispatches retain their own checks.
    qualified.protected(env, placement).await?;
    let operation_id = step_id(
        &job.admission,
        job.placement_id,
        &job.complete.operation_id,
        "verify-stage",
    )?;
    let replayed = Cell::new(true);
    let source_dispatch = || replayed.set(false);
    let proof = storage::effect_for_side(
        env,
        &job.admission,
        operation_id.clone(),
        job,
        true,
        journal::EffectSide::Completion,
        || verify_observed(env, job, &operation_id, &source_dispatch),
    )
    .await?;
    Ok((proof, replayed.get()))
}

async fn verify(env: &Env, job: &VerificationJob, operation_id: &str) -> Result<VerifiedPlacement> {
    verify_observed(env, job, operation_id, &|| {}).await
}

async fn verify_observed(
    env: &Env,
    job: &VerificationJob,
    operation_id: &str,
    source_dispatch: &dyn Fn(),
) -> Result<VerifiedPlacement> {
    let class = if job.admission.intent.dependency_phase == DirectDependencyPhase::Content {
        super::provider_capacity::Class::Bulk
    } else {
        super::provider_capacity::Class::Metadata
    };
    let placement = storage::placement(&job.admission, job.placement_id)?;
    let manifest = job
        .complete
        .manifests
        .iter()
        .find(|item| item.placement.placement_id == job.placement_id)
        .ok_or_else(|| anyhow::anyhow!("direct verification manifest absent"))?;
    let parts = load_parts(env, &job.admission, job.placement_id, Some(manifest)).await?;
    let stage_key = direct_staging_key(&job.admission.session_id, placement)?;
    let (incarnation, external_verified, projection) = match &job.closed {
        ClosedStage::Managed { object } => {
            // This helper has no provider-terminal replay: a positive return
            // requires the actual complete source stream and integrity checks.
            source_dispatch();
            managed::verify_class(
                env,
                &stage_key,
                object,
                &job.admission.intent,
                &parts,
                class,
            )
            .await?;
            let projection = if matches!(&job.admission.intent.target, DirectUploadTarget::CacheObject { path, .. } if path.ends_with(".narinfo"))
            {
                let bytes = managed::read_metadata_class(
                    env,
                    &stage_key,
                    object,
                    512 * 1024,
                    class,
                )
                .await?;
                let projection =
                    aos_hub_db::hybrid_ingress::projection::HybridNarinfoProjection::from_bytes(
                        &bytes,
                    )?;
                Some(aos_hub_db::hybrid_ingress::HybridObjectProjection::Narinfo(
                    projection,
                ))
            } else {
                None
            };
            (
                DirectObjectIncarnation::ProviderVersion {
                    version: object.version.clone(),
                },
                None,
                projection,
            )
        }
        ClosedStage::External { .. } => {
            anyhow::bail!("external direct upload storage is unavailable")
        }
    };
    Ok(VerifiedPlacement {
        placement: DirectStagePlacementEvidence {
            placement: manifest.placement.clone(),
            manifest: manifest.clone(),
            verification_operation_id: operation_id.into(),
            staging_incarnation: incarnation,
        },
        closed: job.closed.clone(),
        external_verified,
        sha256: job.admission.intent.expected_sha256.clone(),
        byte_size: job.admission.intent.byte_size,
        projection,
    })
}

pub(crate) async fn retained(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    placement_id: WireInteger,
) -> Result<Option<VerifiedPlacement>> {
    let operation_id = step_id(
        admission,
        placement_id,
        &complete.operation_id,
        "verify-stage",
    )?;
    let Reply::Effect { effect } =
        storage::call(env, admission, Operation::ReadEffect { operation_id }).await?
    else {
        anyhow::bail!("direct verification journal differs");
    };
    effect
        .and_then(|effect| effect.terminal)
        .map(|value| {
            serde_json::from_value(value)
                .map_err(|_| anyhow::anyhow!("direct integrity receipt malformed"))
        })
        .transpose()
}

pub(crate) async fn consume<T>(batch: &worker::MessageBatch<T>, env: &Env) -> worker::Result<()> {
    let expected = batch.queue();
    ensure_queue(&expected, env)?;
    let qualified = QualifiedConfig::load(env).await.map_err(|_| {
        worker::Error::RustError("direct upload runtime configuration unavailable".into())
    })?;
    let maximum_objects = qualified.runtime.maximum_parallel_objects.get();
    if !(2..=32).contains(&maximum_objects) {
        return Err(worker::Error::RustError(
            "direct queue object bound invalid".into(),
        ));
    }
    let parallel = if expected == env.var("HUB_DIRECT_VERIFY_BULK_NAME")?.to_string() {
        aos_hub_db::direct_upload::direct_bulk_class_limit(maximum_objects)
    } else {
        maximum_objects
    };
    let parallel = parallel as usize;
    let qualified = &qualified;
    let expected = &expected;
    futures_util::stream::iter(batch.raw_iter())
        .map(|message| async move {
            let job: VerificationJob = match serde_wasm_bindgen::from_value(message.body()) {
                Ok(job) => job,
                Err(_) => {
                    message.retry();
                    return Ok::<_, worker::Error>(());
                }
            };
            // Distinct configured queues cannot silently mix semantic priority and bulk load.
            let kind = if job.admission.intent.dependency_phase == DirectDependencyPhase::Content {
                BULK_QUEUE
            } else {
                METADATA_QUEUE
            };
            if env.var(&format!("{kind}_NAME"))?.to_string() != *expected {
                message.retry();
                return Ok(());
            }
            let result = run_qualified(env, &job, qualified).await;
            if result.is_ok() {
                message.ack();
            } else {
                message.retry();
            }
            Ok(())
        })
        .buffer_unordered(parallel)
        .for_each(|result| async move {
            if result.is_err() {
                batch.retry_all();
            }
        })
        .await;
    Ok(())
}

fn ensure_queue(name: &str, env: &Env) -> worker::Result<()> {
    if [BULK_QUEUE, METADATA_QUEUE].iter().any(|binding| {
        env.var(&format!("{binding}_NAME"))
            .is_ok_and(|configured| configured.to_string() == name)
    }) {
        return Ok(());
    }
    Err(worker::Error::RustError(
        "direct verification queue identity differs".into(),
    ))
}
