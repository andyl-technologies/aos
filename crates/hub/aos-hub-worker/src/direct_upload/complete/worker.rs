//! Worker journals and physical guards implementing the Complete phase ports.

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use worker::{Env, Request};

use super::{
    FailurePhase, Published, Ready, Reserved, Runtime, finish, require_historical_original,
    require_historical_publication,
};
use crate::direct_upload::{
    broker::{created, current_settlement, fresh_context_at, logical_with_clock, parallelism},
    config::{QualifiedConfig, guard_latest_now},
    control::LogicalReply,
    journal::{self, EffectSide, StagingDisposition},
    managed,
    storage::{self, Operation, Reply},
    verification::{self, VerificationJob},
};

pub(super) struct WorkerRuntime<'a> {
    pub(super) request: &'a Request,
    pub(super) env: &'a Env,
    pub(super) qualified: Option<&'a QualifiedConfig>,
}

#[async_trait::async_trait(?Send)]
impl Runtime for WorkerRuntime<'_> {
    fn maximum(&self) -> usize {
        self.qualified.map(parallelism).unwrap_or(1)
    }

    fn failed(&self, phase: FailurePhase, context: &DirectRequestContext) {
        let now = guard_latest_now(self.env);
        let remaining = now
            .as_ref()
            .map(|now| context.foreground.expires_at.get().saturating_sub(*now))
            .unwrap_or(0);
        worker::console_error!(
            "direct_completion_refused phase={phase:?} clock_available={} foreground_remaining_seconds={remaining}",
            now.is_ok()
        );
    }

    fn fresh_context(&self, original: &DirectRequestContext) -> Result<DirectRequestContext> {
        // Minting a metadata challenge grants no provider permission. Effect
        // phases separately require the original producer window after waits.
        fresh_context_at(original, guard_latest_now(self.env)?)
    }

    async fn logical(
        &self,
        context: &DirectRequestContext,
        value: DirectUploadLogicalRequest,
    ) -> Result<LogicalReply> {
        let terminal = matches!(&value, DirectUploadLogicalRequest::Commit { .. });
        logical_with_clock(self.request, self.env, context, value, || {
            match self.qualified.filter(|_| !terminal) {
                Some(qualified) => qualified.latest_now(),
                None => guard_latest_now(self.env),
            }
        })
        .await
    }

    async fn prepare(
        &self,
        context: &DirectRequestContext,
        admission: DirectUploadAdmission,
        complete: DirectCompleteRequest,
    ) -> Result<Option<Ready>> {
        prepare(
            self.env,
            self.qualified,
            context,
            admission,
            complete,
            self.request.inner().signal(),
        )
        .await
    }

    async fn reserve(&self, context: &DirectRequestContext, ready: Ready) -> Result<Reserved> {
        let qualified = self
            .qualified
            .ok_or_else(|| anyhow::anyhow!("direct historical reservation refused"))?;
        reserve(
            self.env,
            qualified,
            context,
            ready,
            self.request.inner().signal(),
        )
        .await
    }

    async fn promote(
        &self,
        reserved: Reserved,
        permission: &LogicalReply,
    ) -> Result<Option<Published>> {
        let qualified = self
            .qualified
            .ok_or_else(|| anyhow::anyhow!("direct historical promotion refused"))?;
        promote(
            self.env,
            qualified,
            reserved,
            permission,
            self.request.inner().signal(),
        )
        .await
    }

    async fn acknowledge(
        &self,
        item: &Published,
        committed: &LogicalReply,
        public_bytes: &[u8],
    ) -> Result<()> {
        let placement_ids = item
            .ready
            .admission
            .placements
            .iter()
            .map(|placement| placement.placement_id)
            .collect::<Vec<_>>();
        journal::settle_committed_session(
            &placement_ids,
            || async {
                for guard in &item.guards {
                    committed
                        .context
                        .foreground
                        .validate_at(guard_latest_now(self.env)?)?;
                    crate::direct_guard::acknowledge_native_commit(
                        self.env,
                        &item.ready.admission,
                        &item.ready.complete,
                        guard,
                        &committed.context,
                        public_bytes,
                        &committed.signed.body,
                        &committed.signed.signature,
                    )
                    .await?;
                }
                Ok(())
            },
            |placement_id| async move {
                cleanup_committed_stage(
                    self.env,
                    &item.ready.admission,
                    &item.ready.complete,
                    placement_id,
                )
                .await
            },
            || async {
                // Schedule bounded post-settlement DO cleanup after receipt replay grace.
                // Propagate errors so an unsettled journal cannot silently pass acknowledgement.
                storage::call(self.env, &item.ready.admission, Operation::MarkSettled)
                    .await
                    .map(|_| ())
            },
        )
        .await
    }

    async fn settle_committed(
        &self,
        context: &DirectRequestContext,
        admission: &DirectUploadAdmission,
        complete: &DirectCompleteRequest,
        committed: &LogicalReply,
        public_bytes: &[u8],
    ) -> Result<()> {
        let Reply::Original {
            admission: retained_admission,
            complete: retained_complete,
            settled,
        } = (match storage::call(self.env, admission, Operation::ReadOriginal).await {
            Ok(reply) => reply,
            Err(_) => {
                // Once the 24h post-settlement cleanup alarm deletes DO storage,
                // `ReadOriginal` returns `"direct original admission absent"`.
                // Alarm deletion is strictly gated on `settled == true`, so
                // guard acknowledgement and staging cleanup already succeeded.
                return Ok(());
            }
        })
        else {
            anyhow::bail!("direct committed replay original reply invalid");
        };
        if settled.is_some() {
            // Already settled (`Committed` -> guards acknowledged, staging
            // disposed, and `MarkSettled` recorded); nothing left to do.
            return Ok(());
        }
        require_historical_original(
            admission,
            complete,
            &retained_admission,
            retained_complete.as_ref(),
        )?;

        let mut guards = Vec::new();
        for placement in &admission.placements {
            if let Some((evidence, guard)) = crate::direct_guard::read_publication(
                self.env,
                admission,
                complete,
                placement.placement_id,
                context,
            )
            .await?
            {
                guard.validate_placement_for(
                    admission,
                    complete,
                    &evidence,
                    &context.deployment_id,
                )?;
                guards.push(guard);
            }
        }

        let placement_ids = admission
            .placements
            .iter()
            .map(|placement| placement.placement_id)
            .collect::<Vec<_>>();
        journal::settle_committed_session(
            &placement_ids,
            || async {
                for guard in &guards {
                    committed
                        .context
                        .foreground
                        .validate_at(guard_latest_now(self.env)?)?;
                    crate::direct_guard::acknowledge_native_commit(
                        self.env,
                        admission,
                        complete,
                        guard,
                        &committed.context,
                        public_bytes,
                        &committed.signed.body,
                        &committed.signed.signature,
                    )
                    .await?;
                }
                Ok(())
            },
            |placement_id| async move {
                cleanup_committed_stage(self.env, admission, complete, placement_id).await
            },
            || async {
                storage::call(self.env, admission, Operation::MarkSettled)
                    .await
                    .map(|_| ())
            },
        )
        .await
    }
}

async fn prepare(
    env: &Env,
    qualified: Option<&QualifiedConfig>,
    context: &DirectRequestContext,
    admission: DirectUploadAdmission,
    complete: DirectCompleteRequest,
    signal: worker::web_sys::AbortSignal,
) -> Result<Option<Ready>> {
    if let Some(qualified) = qualified {
        context.foreground.validate_at(qualified.latest_now()?)?;
        storage::call(
            env,
            &admission,
            Operation::Freeze {
                complete: complete.clone(),
            },
        )
        .await?;
    } else {
        context.foreground.validate_at(guard_latest_now(env)?)?;
        let Reply::Original {
            admission: retained_admission,
            complete: retained_complete,
            ..
        } = storage::call(env, &admission, Operation::ReadOriginal).await?
        else {
            anyhow::bail!("direct historical original absent");
        };
        require_historical_original(
            &admission,
            &complete,
            &retained_admission,
            retained_complete.as_ref(),
        )?;
    }
    let mut verified = Vec::new();
    for placement in &admission.placements {
        if let Some(receipt) =
            verification::retained(env, &admission, &complete, placement.placement_id).await?
        {
            verified.push(receipt);
            continue;
        }

        let qualified =
            qualified.ok_or_else(|| anyhow::anyhow!("direct historical verification absent"))?;
        let created = created(env, &admission, placement.placement_id).await?;
        current_settlement(qualified, context, &admission)?;
        let closed = verification::close_checked_with_signal(
            env,
            &admission,
            &complete,
            placement.placement_id,
            &created,
            context.foreground.expires_at,
            || current_settlement(qualified, context, &admission),
            Some(signal.clone()),
        )
        .await?;
        let job = VerificationJob {
            version: 1,
            admission: admission.clone(),
            complete: complete.clone(),
            placement_id: placement.placement_id,
            closed,
        };
        current_settlement(qualified, context, &admission)?;
        verification::enqueue(env, &job).await?;
    }
    if verified.len() != admission.placements.len() {
        return Ok(None);
    }

    let stage = DirectVerifiedStageEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: admission.intent.part_count()?,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        placements: verified.iter().map(|item| item.placement.clone()).collect(),
        projection: verified.first().and_then(|item| item.projection.clone()),
    };
    stage.validate_against(&admission, &context.deployment_id)?;

    let mut settled = Vec::new();
    for placement in &admission.placements {
        if let Some((evidence, guard)) = crate::direct_guard::read_publication(
            env,
            &admission,
            &complete,
            placement.placement_id,
            context,
        )
        .await?
        {
            guard.validate_placement_for(
                &admission,
                &complete,
                &evidence,
                &context.deployment_id,
            )?;
            settled.push(DirectSettledPlacement { evidence, guard });
        }
    }
    let ready = Ready {
        admission,
        complete,
        stage,
        settled,
    };
    if qualified.is_none() {
        require_historical_publication(&ready)?;
        context.foreground.validate_at(guard_latest_now(env)?)?;
    }
    Ok(Some(ready))
}

async fn reserve(
    env: &Env,
    qualified: &QualifiedConfig,
    context: &DirectRequestContext,
    ready: Ready,
    signal: worker::web_sys::AbortSignal,
) -> Result<Reserved> {
    let mut baselines = Vec::new();
    let mut witnesses = Vec::new();
    for placement in &ready.admission.placements {
        if ready.is_settled(placement.placement_id) {
            continue;
        }

        current_settlement(qualified, context, &ready.admission)?;
        let (baseline, witness) = crate::direct_guard::reserve_baseline(
            env,
            &ready.admission,
            &ready.complete,
            placement.placement_id,
            context,
            Some(signal.clone()),
        )
        .await?;
        baselines.push(baseline);
        witnesses.push(witness);
    }
    Ok(Reserved {
        ready,
        baselines,
        witnesses,
    })
}

async fn promote(
    env: &Env,
    qualified: &QualifiedConfig,
    reserved: Reserved,
    permission: &LogicalReply,
    signal: worker::web_sys::AbortSignal,
) -> Result<Option<Published>> {
    let Reserved {
        mut ready,
        baselines,
        witnesses,
    } = reserved;
    for ((baseline, witness), placement_id) in baselines
        .iter()
        .zip(&witnesses)
        .map(|(baseline, witness)| ((baseline, witness), baseline.binding.placement.placement_id))
    {
        let placement = storage::placement(&ready.admission, placement_id)?;
        let allowed = permission
            .reply
            .baseline_permissions
            .iter()
            .find(|value| value.binding == baseline.binding)
            .ok_or_else(|| anyhow::anyhow!("direct Native baseline permission absent"))?;
        let latest = qualified.latest_now()?;
        permission.context.foreground.validate_at(latest)?;
        ensure!(
            latest < allowed.expires_at.get(),
            "direct final promotion permission expired"
        );
        let (evidence, guard) = match placement.physical {
            DirectPhysicalContext::DeploymentR2 { .. } => {
                crate::direct_guard::promote_managed(
                    env,
                    &ready.admission,
                    &ready.complete,
                    placement_id,
                    &ready.stage,
                    baseline,
                    witness,
                    allowed,
                    &permission.context,
                    &permission.signed.body,
                    &permission.signed.signature,
                )
                .await?
            }
            DirectPhysicalContext::External { .. } => {
                let Some(published) = crate::direct_guard::promote_external(
                    env,
                    &ready.admission,
                    &ready.complete,
                    placement_id,
                    &ready.stage,
                    baseline,
                    witness,
                    allowed,
                    &permission.context,
                    &permission.signed.body,
                    &permission.signed.signature,
                    Some(signal.clone()),
                )
                .await?
                else {
                    return Ok(None);
                };
                published
            }
        };
        guard.validate_placement_for(
            &ready.admission,
            &ready.complete,
            &evidence,
            &permission.context.deployment_id,
        )?;
        ready
            .settled
            .push(DirectSettledPlacement { evidence, guard });
        // One selected original charges one placement's bounded copy work.
        // Other placements resume from their independently retained receipts.
        if ready.settled.len() != ready.admission.placements.len() {
            return Ok(None);
        }
    }
    finish(ready, &permission.context).map(Some)
}

/// Deletes the closed staging object for a committed placement and records its
/// durable disposition in the `HybridDirectUpload` journal before `MarkSettled`.
async fn cleanup_committed_stage(
    env: &Env,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    placement_id: WireInteger,
) -> Result<StagingDisposition> {
    let placement = storage::placement(admission, placement_id)?;
    let key = direct_staging_key(&admission.session_id, placement)?;
    let operation_id =
        journal::stage_cleanup_operation_id(admission, placement_id, &complete.operation_id)?;
    storage::effect_for_side(
        env,
        admission,
        operation_id.clone(),
        &(complete, placement_id, &key),
        false,
        EffectSide::Completion,
        || async {
            match &placement.physical {
                DirectPhysicalContext::DeploymentR2 { .. } => {
                    if managed::head(env, &key).await?.is_none() {
                        return Ok(StagingDisposition::AlreadyAbsent { placement_id });
                    }
                    let guard_op = format!("direct-commit-cleanup:{operation_id}");
                    if crate::hybrid_object::delete_staging_with_operation(env, &key, &guard_op)
                        .await
                        .is_err()
                    {
                        // UP-8 / UP-19: persistently record a sized staging leak
                        // so MarkSettled accounts for the unremovable staging object
                        // and background sweeping reclaims it after settlement.
                        let now = u64::try_from(aos_hub_model::clock::now_unix_secs())?;
                        let safe_sweep_at = journal::staging_close_safe_at(Some(
                            admission.expires_at.get().min(now),
                        ));
                        let leak = journal::StagingLeakRecord {
                            placement_id,
                            staging_key: key.clone(),
                            upload_id: None,
                            leaked_bytes: admission.intent.byte_size,
                            recorded_at: WireInteger::new(now),
                            safe_sweep_at: WireInteger::new(safe_sweep_at),
                            reason: "committed_staging_delete_failed".into(),
                            swept_at: None,
                        };
                        storage::call(env, admission, Operation::RecordStagingLeak { leak })
                            .await?;
                        return Ok(StagingDisposition::LeakRecorded {
                            placement_id,
                            leaked_bytes: admission.intent.byte_size,
                            safe_sweep_at: WireInteger::new(safe_sweep_at),
                        });
                    }
                    Ok(StagingDisposition::Deleted { placement_id })
                }
                DirectPhysicalContext::External { .. } => {
                    Ok(StagingDisposition::LifecycleDeferred { placement_id })
                }
            }
        },
    )
    .await
}
