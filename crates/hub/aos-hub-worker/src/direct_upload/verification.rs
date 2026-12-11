//! Separate bounded durable verification queues for content and semantic metadata.
//!
//! Queue messages name the original immutable admission and Complete. Every
//! source follows a positive provider close and each result is durably retained
//! before acknowledgement. Queue redelivery may retry an exact immutable read;
//! it cannot redispatch a mutation or renew the logical owner.

use std::cell::Cell;

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageOperation;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageOutcome;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageRequest;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageResult;
use futures_util::StreamExt as _;
use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use worker::{Env, MessageExt as _};

use super::{
    config::QualifiedConfig,
    journal, managed, observation,
    qualification_attempt::{self, Attempt, Phase},
    qualification_failure::{self, Diagnostics, EnqueuePhase},
    storage::{self, Operation, Reply},
};

use super::observation::queue::QueueObservation;
use super::verification_capacity::Capacity;

pub(crate) use super::verification_capacity::{ObjectObservation, object_observation};

pub(crate) const BULK_QUEUE: &str = "HUB_DIRECT_VERIFY_BULK";
pub(crate) const METADATA_QUEUE: &str = "HUB_DIRECT_VERIFY_METADATA";

/// Longest provider-slot wait that may still use a read lease prepared before it.
///
/// Borrowed leases keep at least five seconds before their refresh margin, so
/// a prepared read survives a short wait. A longer wait prepares it again.
const PREPARED_READ_SLOT_WAIT_MILLIS: u64 = 1_000;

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

fn observation_object(job: &VerificationJob) -> observation::Object {
    let operation = step_id(
        &job.admission,
        job.placement_id,
        &job.complete.operation_id,
        "verify-stage",
    )
    .ok();
    let mut observed = observation::Object::new(
        &job.admission.session_id,
        &job.admission.logical_fingerprint,
        &job.admission.intent,
        job.placement_id,
        &job.complete.operation_id,
    );
    observed.operation_digest = operation.as_deref().map(observation::digest);
    observed.complete_operation_digest = Some(observation::digest(&job.complete.operation_id));
    observed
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
                || {
                    managed::complete_checked_observed(
                        env,
                        &key,
                        upload_id,
                        &parts,
                        Some(observation::Object::new(
                            &admission.session_id,
                            &admission.logical_fingerprint,
                            &admission.intent,
                            placement_id,
                            &operation_id,
                        )),
                        &before_dispatch,
                    )
                },
            )
            .await?;
            Ok(ClosedStage::Managed { object })
        }
        (DirectPhysicalContext::External { .. }, CreatedStage::External { result }) => {
            let upload_id = match &result.outcome {
                ExternalStageOutcome::EmptyClosed { .. } => {
                    return Ok(ClosedStage::External {
                        result: result.clone(),
                    });
                }
                ExternalStageOutcome::Created { upload_id } => upload_id,
                _ => anyhow::bail!("direct external stage create receipt differs"),
            };
            for chunk in parts.chunks(32) {
                let first = chunk
                    .first()
                    .ok_or_else(|| anyhow::anyhow!("direct manifest chunk absent"))?
                    .part
                    .part_number;
                let operation = ExternalStageOperation::FreezeParts {
                    upload_id: upload_id.clone(),
                    manifest: manifest.clone(),
                    first_part: first,
                    parts: chunk.to_vec(),
                };
                let work = crate::external_object::prepare_stage_request_with_cutoff(
                    env,
                    admission,
                    placement_id,
                    step_id(
                        admission,
                        placement_id,
                        &complete.operation_id,
                        &format!("freeze-stage:{first}"),
                    )?,
                    operation,
                    expires_at,
                )
                .await?;
                before_dispatch()?;
                crate::external_object::execute_stage(env, &work).await?;
            }
            // Closing a multipart stage opens a durable mutation turn. The
            // executor owns provider capacity before that Begin, so a
            // scheduling wait cannot strand the turn before Fetch starts.
            // The journal lookup stays off the slot; short-lived leases are
            // borrowed only once the slot is owned.
            let policy = super::provider_capacity::policy::installed(env)?;
            let current = || {
                ensure!(
                    !signal.as_ref().is_some_and(|signal| signal.aborted()),
                    "direct stage closure canceled"
                );
                before_dispatch()
            };
            let prepare = || -> LocalBoxFuture<'_, Result<ExternalStageRequest>> {
                Box::pin(crate::external_object::prepare_stage_request_with_cutoff(
                    env,
                    admission,
                    placement_id,
                    operation_id.clone(),
                    ExternalStageOperation::CompleteStage {
                        upload_id: upload_id.clone(),
                        manifest: manifest.clone(),
                    },
                    expires_at,
                ))
            };
            current()?;
            let work = crate::external_object::prepare_stage_identity_with_cutoff(
                env,
                admission,
                placement_id,
                operation_id.clone(),
                ExternalStageOperation::CompleteStage {
                    upload_id: upload_id.clone(),
                    manifest: manifest.clone(),
                },
                expires_at,
            )
            .await?;
            before_dispatch()?;
            let capacity = crate::external_object::BeginCapacity {
                policy: policy.as_ref(),
                class: super::provider_capacity::Class::Foreground,
                fresh: &current,
                prepare: &prepare,
            };
            Ok(ClosedStage::External {
                result: crate::external_object::execute_stage_reserving_before_begin(
                    env,
                    &work,
                    signal.clone(),
                    capacity,
                )
                .await?,
            })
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
    admit_read(env, job).await?;
    let binding = if job.admission.intent.dependency_phase == DirectDependencyPhase::Content {
        BULK_QUEUE
    } else {
        METADATA_QUEUE
    };
    let queue = env.queue(binding)?;
    let mut event = observation::Event::new(
        observation::Kind::QueueEnqueue,
        Some(observation_object(job)),
        &uuid::Uuid::new_v4().to_string(),
    );
    event.bytes = Some(WireInteger::new(encode_direct_control(job)?.len() as u64));
    observation::emit(&event);
    let queued = queue.send(job.clone()).await;
    event.outcome = if queued.is_ok() {
        observation::Outcome::Positive
    } else {
        observation::Outcome::Unknown
    };
    observation::emit(&event);
    queued?;
    Ok(())
}

/// Admits the exact original immutable read before either accepted or fixture enqueue.
pub(crate) async fn admit_read(env: &Env, job: &VerificationJob) -> Result<()> {
    admit_read_observed(env, job, None).await
}

/// Admits the original immutable read, resuming an exact retained admission.
///
/// While the original is still eligible, a fresh admission comes first: its
/// Begin admits the read, resumes an identical retained pending read or
/// replays its terminal receipt. Probing for a retained read before that would
/// cost two journal turns that every first enqueue refuses. After eligibility
/// ends, or when the fresh admission is refused, only the exact read admitted
/// under the original guard can be resumed.
///
/// # Errors
///
/// Returns the fresh-admission error when neither path admits the read.
pub(crate) async fn admit_read_observed(
    env: &Env,
    job: &VerificationJob,
    diagnostics: Option<&Diagnostics>,
) -> Result<()> {
    let ClosedStage::External { result } = &job.closed else {
        return Ok(());
    };
    if let Some(diagnostics) = diagnostics {
        diagnostics.begin_recovery();
    }
    let operation_id = step_id(
        &job.admission,
        job.placement_id,
        &job.complete.operation_id,
        "verify-stage",
    )?;
    let operation = external_verification_operation(result)?;
    let admit_fresh = || {
        admit_fresh_read(
            env,
            job,
            operation_id.clone(),
            operation.clone(),
            diagnostics,
        )
    };

    // The guard repeats this eligibility check under its CAS; this local
    // reading only selects which admission to try first.
    let eligible =
        aos_hub_model::clock::now_unix_secs() < i64::try_from(job.admission.expires_at.get())?;
    let fresh = if eligible {
        match admit_fresh().await {
            Ok(()) => return Ok(()),
            Err(error) => Some(error),
        }
    } else {
        None
    };

    let recovery = crate::external_object::prepare_stage_read_recovery(
        env,
        &job.admission,
        job.placement_id,
        operation_id.clone(),
        operation.clone(),
        diagnostics,
    )
    .await;
    let needs_fresh = qualification_failure::needs_fresh(diagnostics, &recovery);
    drop(recovery);
    match (needs_fresh, fresh) {
        (false, _) => Ok(()),
        (true, Some(error)) => Err(error),
        (true, None) => admit_fresh().await,
    }
}

/// Prepares and begins a fresh admission of the original immutable read.
///
/// Queue delay never creates a new post-expiry read admission: an expired
/// original prepares no lease, and the guard refuses its Begin.
async fn admit_fresh_read(
    env: &Env,
    job: &VerificationJob,
    operation_id: String,
    operation: ExternalStageOperation,
    diagnostics: Option<&Diagnostics>,
) -> Result<()> {
    qualification_failure::enter(diagnostics, EnqueuePhase::FallbackPreparation);
    let work = crate::external_object::prepare_stage_request(
        env,
        &job.admission,
        job.placement_id,
        operation_id,
        operation,
    )
    .await?;
    qualification_failure::enter(diagnostics, EnqueuePhase::FallbackBegin);
    crate::external_object::admit_stage_read(env, &work).await
}

/// Uses the same source integrity and capacity path for an isolated admitted fixture.
pub(crate) async fn run_fixture(
    env: &Env,
    job: &VerificationJob,
    authority: &dyn super::authority::StageAuthority,
    maximum_objects: u32,
    attempt: Option<&Attempt>,
) -> Result<(VerifiedPlacement, ObjectObservation, bool)> {
    qualification_attempt::enter(attempt, Phase::CurrentMaterial);
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    job.admission.validate(&deployment)?;
    let placement = storage::placement(&job.admission, job.placement_id)?;
    authority.protected_material(env, placement).await?;
    ensure!(
        job.version == 1
            && job.admission.intent.byte_size.get() <= authority.maximum_object_bytes(),
        "qualification immutable read exceeds candidate ceiling"
    );
    let _capacity =
        Capacity::acquire_waiting(job.admission.intent.dependency_phase, maximum_objects).await?;
    authority.protected_material(env, placement).await?;
    let observed = object_observation();
    let operation_id = step_id(
        &job.admission,
        job.placement_id,
        &job.complete.operation_id,
        "verify-stage",
    )?;
    let replayed = Cell::new(true);
    let source_dispatch = || replayed.set(false);
    qualification_attempt::enter(attempt, Phase::ImmutableIntegrityRead);
    let proof = storage::effect_for_side(
        env,
        &job.admission,
        operation_id.clone(),
        job,
        true,
        journal::EffectSide::Completion,
        || async {
            let proof =
                verify_with_attempt(env, job, &operation_id, &source_dispatch, attempt).await?;
            qualification_attempt::enter(attempt, Phase::RetainedProof);
            Ok(proof)
        },
    )
    .await?;

    // A retained replay may skip source consumption altogether.
    qualification_attempt::enter(attempt, Phase::RetainedProof);
    Ok((proof, observed, replayed.get()))
}

pub(crate) async fn run(env: &Env, job: &VerificationJob) -> Result<VerifiedPlacement> {
    let qualified = QualifiedConfig::load(env).await?;
    run_qualified(env, job, &qualified, None)
        .await
        .map(|(proof, _)| proof)
}

async fn run_qualified(
    env: &Env,
    job: &VerificationJob,
    qualified: &QualifiedConfig,
    observed: Option<&QueueObservation>,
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
    if let Some(observed) = observed {
        observed.start();
    }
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
    verify_with_attempt(env, job, operation_id, source_dispatch, None).await
}

async fn verify_with_attempt(
    env: &Env,
    job: &VerificationJob,
    operation_id: &str,
    source_dispatch: &dyn Fn(),
    attempt: Option<&Attempt>,
) -> Result<VerifiedPlacement> {
    qualification_attempt::enter(attempt, Phase::ImmutableParts);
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
            managed::verify_class_observed(
                env,
                &stage_key,
                object,
                &job.admission.intent,
                &parts,
                class,
                Some(observation_object(job)),
            )
            .await?;
            let projection = if matches!(&job.admission.intent.target, DirectUploadTarget::CacheObject { path, .. } if path.ends_with(".narinfo"))
            {
                qualification_attempt::enter(attempt, Phase::SemanticBodyIntegrity);
                let bytes = managed::read_metadata_class_observed(
                    env,
                    &stage_key,
                    object,
                    512 * 1024,
                    class,
                    Some(observation_object(job)),
                )
                .await?;
                qualification_attempt::enter(attempt, Phase::SemanticProjection);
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
        ClosedStage::External { result } => {
            let stamp = match &result.outcome {
                ExternalStageOutcome::Closed { guard_stamp, .. } => guard_stamp.clone(),
                ExternalStageOutcome::EmptyClosed { guard_stamp, .. } => guard_stamp.clone(),
                _ => anyhow::bail!("direct external stage positive close absent"),
            };
            let operation = external_verification_operation(result)?;
            let verified = {
                // Preparation only looks up the stage journal and borrows a
                // read lease; Begin repeats eligibility under the guard's CAS.
                // Keep those Durable Object turns off the shared provider slot.
                // The slot then covers Begin, dispatch and the integrity read.
                qualification_attempt::enter(attempt, Phase::ImmutableStagePreparation);
                let prepare = || {
                    crate::external_object::prepare_stage_read_recovery(
                        env,
                        &job.admission,
                        job.placement_id,
                        operation_id.into(),
                        operation.clone(),
                        None,
                    )
                };
                let prepared = prepare().await?;
                let waiting = super::observation::now_millis();
                let _capacity = super::provider_capacity::acquire_class(1, class).await?;

                // A long slot wait can consume most of the borrowed lease.
                // Prepare again while owning the slot, as before this split.
                let waited = super::observation::now_millis().saturating_sub(waiting);
                let work = if waited > PREPARED_READ_SLOT_WAIT_MILLIS {
                    prepare().await?
                } else {
                    prepared
                };
                #[cfg(feature = "do-e2e")]
                let fault_observation = super::verification_observation::configured(env, &work)
                    .and_then(|selection| {
                        let projection = super::verification_observation::Projection {
                            version: 1,
                            attempt_id: uuid::Uuid::new_v4().simple().to_string(),
                            selection,
                            job: super::verification_observation::JobProjection {
                                canonical_job_sha256: super::verification_observation::bytes_digest(
                                    &serde_json::to_vec(job).ok()?,
                                ),
                                admission: job.admission.clone(),
                                complete: job.complete.clone(),
                                placement_id: job.placement_id,
                                closed_result: result.clone(),
                            },
                            work: work.clone(),
                        };
                        crate::external_object::VerificationFaultAttempt::new(projection).ok()
                    });
                qualification_attempt::enter(attempt, Phase::ImmutableStageDispatch);
                #[cfg(feature = "do-e2e")]
                let result = crate::external_object::execute_stage_observed_with_fault(
                    env,
                    &work,
                    source_dispatch,
                    fault_observation.as_ref(),
                    _capacity,
                )
                .await;
                #[cfg(not(feature = "do-e2e"))]
                let result = crate::external_object::execute_stage_observed(
                    env,
                    &work,
                    source_dispatch,
                    _capacity,
                )
                .await;
                #[cfg(feature = "do-e2e")]
                if let Some(observation) = fault_observation.as_ref() {
                    observation.finish(&result);
                }
                #[cfg(feature = "do-e2e")]
                if let Err(error) = &result {
                    super::qualification_attempt::record_read_failure(error);
                }
                result?
            };
            ensure!(
                matches!(&verified.outcome, ExternalStageOutcome::Verified { sha256, byte_size, .. } if sha256 == &job.admission.intent.expected_sha256 && byte_size == &job.admission.intent.byte_size),
                "direct external integrity receipt differs"
            );
            let projection = if matches!(&job.admission.intent.target,
                DirectUploadTarget::CacheObject { path, .. } if path.ends_with(".narinfo"))
            {
                qualification_attempt::enter(attempt, Phase::SemanticCapacity);
                let bytes = {
                    let _capacity = super::provider_capacity::acquire_class(1, class).await?;
                    crate::external_object::read_stage_metadata(
                        env,
                        &job.admission,
                        job.placement_id,
                        result,
                        &verified,
                        512 * 1024,
                        &_capacity,
                        attempt,
                    )
                    .await?
                };
                qualification_attempt::enter(attempt, Phase::SemanticProjection);
                Some(aos_hub_db::hybrid_ingress::HybridObjectProjection::Narinfo(
                    aos_hub_db::hybrid_ingress::projection::HybridNarinfoProjection::from_bytes(
                        &bytes,
                    )?,
                ))
            } else {
                None
            };
            (
                DirectObjectIncarnation::GuardStamp { stamp },
                Some(verified),
                projection,
            )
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

fn external_verification_operation(result: &ExternalStageResult) -> Result<ExternalStageOperation> {
    let upload_id = match &result.outcome {
        ExternalStageOutcome::Closed { upload_id, .. } => Some(upload_id.clone()),
        ExternalStageOutcome::EmptyClosed { .. } => None,
        _ => anyhow::bail!("direct external stage positive close absent"),
    };
    Ok(ExternalStageOperation::VerifyClosedStage {
        upload_id,
        close_receipt_digest: result.receipt_digest.clone(),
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

pub(crate) async fn consume(
    batch: &worker::MessageBatch<aos_hub_service::jobs::JobEnvelope>,
    env: &Env,
) -> worker::Result<()> {
    let expected = batch.queue();
    ensure_queue(&expected, env)?;
    // Fixture deliveries have their own exact signed original and reserved
    // namespace. Ordinary jobs still require the full independent acceptance.
    let qualified = QualifiedConfig::load(env).await.ok();
    let maximum_objects = if let Some(qualified) = &qualified {
        qualified.runtime.maximum_parallel_objects.get()
    } else if super::config::qualification_limits(env)
        .ok()
        .flatten()
        .is_some()
    {
        super::config::integer(env, "HUB_DIRECT_VERIFY_MAX_PARALLEL_OBJECTS")
            .map_err(|_| {
                worker::Error::RustError("qualification queue object bound absent".into())
            })?
            .get()
    } else {
        return Err(worker::Error::RustError(
            "direct queue measured acceptance unavailable".into(),
        ));
    };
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
    // Object admission and actual provider requests have independent bounds.
    // A queued object waiting for an SDK slot still occupies its class slot.
    let parallel = parallel as usize;
    let qualified = &qualified;
    let expected = &expected;
    futures_util::stream::iter(batch.raw_iter())
        .map(|message| async move {
            if let Some(outcome) = super::qualification::consume_message(
                message.body(),
                env,
                expected,
                message.id(),
                message.timestamp().as_millis(),
            )
            .await
            {
                if outcome.is_ok() {
                    message.ack();
                } else {
                    message.retry();
                }
                return Ok::<_, worker::Error>(());
            }
            let Some(qualified) = qualified.as_ref() else {
                message.retry();
                return Ok(());
            };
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
            let mut observed = observation::Event::new(
                observation::Kind::QueueStart,
                Some(observation_object(&job)),
                &uuid::Uuid::new_v4().to_string(),
            );
            observed.delivery_digest = Some(observation::digest(&message.id()));
            let observed = QueueObservation::new(observed);
            let result = run_qualified(env, &job, qualified, Some(&observed)).await;
            let observed = observed.finish(
                result.is_ok(),
                result.as_ref().ok().map(|(_, replayed)| *replayed),
            );
            if result.is_ok() {
                message.ack();
            } else {
                message.retry();
            }
            observation::emit(&observed);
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
