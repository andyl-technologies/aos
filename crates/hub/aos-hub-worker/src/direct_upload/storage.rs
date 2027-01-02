//! Short authenticated durable journal turns for the direct-upload broker.
//!
//! Provider requests run in the broker or queue isolate. The journal retains
//! canonical JSON strings and never copies upload bytes or provider credentials.
//! Unknown mutations retain their exact attempts across object eviction.

use std::sync::Arc;

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use futures_util::lock::Mutex;
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use worker::{
    DurableObject, Env, Headers, ListOptions, Method, Request, RequestInit, Response, State,
    Storage, durable_object,
};

use super::journal::{self, Effect, PartRecord};

mod turn;

#[cfg(feature = "do-e2e")]
pub(crate) mod conformance;

pub(crate) const BINDING: &str = "HYBRID_DIRECT_UPLOAD";
const SIGNATURE: &str = "x-aos-direct-journal-signature";
const DOMAIN: &[u8] = b"aos.direct-upload.durable-journal.v1\0";
const CLEANUP_AT: &str = "cleanup-at/v1";
const PENDING: &str = "pending/v1";
const SETTLED: &str = "settled/v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalRequest {
    admission: DirectUploadAdmission,
    expires_at: WireInteger,
    operation: Operation,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Admit,
    Begin {
        effect: Effect,
        nonce: String,
        #[serde(default)]
        side: journal::EffectSide,
    },
    Finish {
        operation_id: String,
        nonce: String,
        terminal: serde_json::Value,
    },
    Register {
        part: PartRecord,
    },
    Report {
        report: DirectPartReport,
    },
    Freeze {
        complete: DirectCompleteRequest,
    },
    RetainAbort {
        abort: DirectAbortRequest,
    },
    PartPage {
        placement_id: WireInteger,
        after: u32,
        maximum: u32,
    },
    ReadEffect {
        operation_id: String,
    },
    ReadAbort,
    ReadOriginal,
    MarkSettled,
    /// Inspects every placement's `create-stage` effect status against the
    /// journal's monotonic turn clock (`UP-18`).
    InspectCreateStages,
    /// Settles an unknown `create-stage` effect as not-created after its
    /// arrival window has elapsed and positive absence was confirmed (`UP-18`).
    SettleUnknownCreateStage {
        placement_id: WireInteger,
        operation_id: String,
        nonce: String,
    },
    /// Records a durable sized staging leak for later background sweeping (`UP-8` / `UP-19`).
    RecordStagingLeak {
        leak: journal::StagingLeakRecord,
    },
    /// Lists all staging leak records retained by this journal (`UP-19`).
    ListStagingLeaks,
    /// Marks a recorded staging leak as swept after positive provider removal (`UP-19`).
    MarkStagingLeakSwept {
        placement_id: WireInteger,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Reply {
    Acknowledged,
    Begin {
        terminal: Option<serde_json::Value>,
    },
    Parts {
        parts: Vec<PartRecord>,
    },
    Effect {
        effect: Option<Effect>,
    },
    Abort {
        abort: Option<DirectAbortRequest>,
    },
    Original {
        admission: DirectUploadAdmission,
        complete: Option<DirectCompleteRequest>,
        #[serde(default)]
        settled: Option<journal::JournalOutcome>,
    },
    CreateStages {
        statuses: Vec<journal::CreateStageInspection>,
    },
    StagingLeaks {
        leaks: Vec<journal::StagingLeakRecord>,
    },
}

/// Retains original logical admissions and exact provider effect attempts.
#[durable_object]
pub struct HybridDirectUpload {
    state: State,
    env: Env,
    gate: Arc<Mutex<()>>,
}

impl DurableObject for HybridDirectUpload {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            gate: Arc::new(Mutex::new(())),
        }
    }

    async fn fetch(&self, mut request: Request) -> worker::Result<Response> {
        match self.handle(&mut request).await {
            Ok(reply) => Response::from_json(&reply),
            Err(error) => {
                worker::console_error!(
                    "direct_journal_refused reason={}",
                    journal::refusal_category(&error)
                );
                Response::error("direct upload journal refused", 409)
            }
        }
    }

    async fn alarm(&self) -> worker::Result<Response> {
        let _gate = self.gate.lock().await;
        let storage = self.state.storage();
        let cleanup_at = match read::<WireInteger>(&storage, CLEANUP_AT).await {
            Ok(value) => value.map(WireInteger::get),
            Err(_) => None,
        };
        let admission_expires_at =
            match read::<DirectUploadAdmission>(&storage, "admission/v1").await {
                Ok(value) => value.map(|admission| admission.expires_at.get()),
                Err(_) => None,
            };
        let settled = matches!(
            read::<journal::JournalOutcome>(&storage, SETTLED).await,
            Ok(Some(_))
        );
        // Fail closed on storage read errors: never delete storage when we
        // cannot prove zero pending/unknown effects and zero unswept leaks.
        let pending_effects = count_pending_effects(&storage, false).await.unwrap_or(1);
        let unswept_leaks = count_unswept_leaks(&storage).await.unwrap_or(1);
        let Ok(now) = u64::try_from(aos_hub_model::clock::now_unix_secs()) else {
            return Response::error("direct upload cleanup clock unavailable", 500);
        };
        match journal::evaluate_cleanup_alarm_with_leaks(
            now,
            cleanup_at,
            admission_expires_at,
            settled,
            pending_effects,
            unswept_leaks,
        ) {
            journal::CleanupAlarmAction::Ignore => Response::ok("ignored"),
            journal::CleanupAlarmAction::Reschedule { delay_seconds } => {
                storage
                    .set_alarm(std::time::Duration::from_secs(delay_seconds))
                    .await?;
                Response::ok("rescheduled")
            }
            journal::CleanupAlarmAction::DeleteAll => {
                storage.delete_all().await?;
                Response::ok("cleaned")
            }
        }
    }
}

impl HybridDirectUpload {
    async fn handle(&self, request: &mut Request) -> Result<Reply> {
        ensure!(
            request.method() == Method::Post && request.url()?.path() == "/journal",
            "direct journal route invalid"
        );
        let bytes = crate::hybrid::read_bounded_body(request, MAX_DIRECT_CONTROL_BYTES)
            .await?
            .ok_or_else(|| anyhow::anyhow!("direct journal body exceeds bound"))?;
        let signature = request
            .headers()
            .get(SIGNATURE)?
            .ok_or_else(|| anyhow::anyhow!("direct journal authentication missing"))?;
        journal_key(&self.env)?.verify_body(&signature, &[DOMAIN, &bytes].concat())?;
        let message: JournalRequest = decode_direct_control(&bytes)?;
        ensure!(
            encode_direct_control(&message)? == bytes,
            "direct journal request noncanonical"
        );
        let deployment = self.env.var("HUB_DEPLOYMENT_ID")?.to_string();
        message.admission.validate(&deployment)?;
        let address = address(&deployment, &message.admission)?;
        ensure!(
            self.env
                .durable_object(BINDING)?
                .id_from_name(&address)?
                .to_string()
                == self.state.id().to_string(),
            "direct journal owner differs"
        );

        let (_gate, now) = journal::acquire_turn(
            &self.gate,
            || Ok(u64::try_from(aos_hub_model::clock::now_unix_secs())?),
            message.expires_at,
        )
        .await?;
        let storage = self.state.storage();
        let mut pending = turn::Turn::new(&storage, now).await?;
        let effective_now = pending.effective_now();
        let mut alarm_deadline = None;
        let result = self
            .apply(&mut pending, &deployment, message, &mut alarm_deadline)
            .await;
        // A refused turn still retains its observed clock floor. No staged
        // effect records become visible unless the complete turn succeeds.
        pending.commit(result.is_ok()).await?;
        if result.is_ok() {
            if let Some(deadline) = alarm_deadline {
                let delay = journal::cleanup_alarm_delay(effective_now, deadline);
                storage
                    .set_alarm(std::time::Duration::from_secs(delay))
                    .await?;
            }
        }
        result
    }

    async fn apply(
        &self,
        pending: &mut turn::Turn<'_>,
        deployment: &str,
        message: JournalRequest,
        alarm_deadline: &mut Option<u64>,
    ) -> Result<Reply> {
        let effective_now = pending.effective_now();
        let original: Option<DirectUploadAdmission> = pending.read("admission/v1").await?;
        if let Some(original) = original {
            ensure!(
                original == message.admission,
                "direct original admission changed"
            );
        } else {
            ensure!(
                matches!(message.operation, Operation::Admit),
                "direct original admission absent"
            );
            pending.write("admission/v1", &message.admission)?;
            let deadline = journal::abandoned_cleanup_at(message.admission.expires_at.get());
            pending.write(CLEANUP_AT, &WireInteger::new(deadline))?;
            *alarm_deadline = Some(deadline);
        }
        let admission = &message.admission;
        match message.operation {
            Operation::Admit => Ok(Reply::Acknowledged),
            Operation::MarkSettled => {
                let complete = pending.read::<DirectCompleteRequest>("complete/v1").await?;
                let has_complete = complete.is_some();
                let has_abort = pending
                    .read::<DirectAbortRequest>("abort/v1")
                    .await?
                    .is_some();
                let existing_settled = pending.read::<journal::JournalOutcome>(SETTLED).await?;
                let active_pending = pending
                    .read::<Option<journal::PendingMutation>>(PENDING)
                    .await?
                    .flatten();
                let pending_mutations = count_pending_effects(pending.storage(), true)
                    .await?
                    .saturating_add(usize::from(active_pending.is_some()));
                let outcome = journal::resolve_settlement_outcome(
                    has_complete,
                    has_abort,
                    pending_mutations,
                    existing_settled,
                )?;
                if outcome == journal::JournalOutcome::Committed {
                    let complete = complete.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("direct settlement lacks terminal marker")
                    })?;
                    let mut dispositions = Vec::with_capacity(admission.placements.len());
                    for placement in &admission.placements {
                        let cleanup_id = journal::stage_cleanup_operation_id(
                            admission,
                            placement.placement_id,
                            &complete.operation_id,
                        )?;
                        let disposition =
                            match pending.read::<Effect>(&effect_key(&cleanup_id)?).await? {
                                Some(effect) if effect.pending_attempt.is_none() => {
                                    effect.terminal.and_then(|value| {
                                        serde_json::from_value::<journal::StagingDisposition>(value)
                                            .ok()
                                    })
                                }
                                _ => None,
                            };
                        dispositions.push(disposition);
                    }
                    journal::check_committed_staging_dispositions(admission, &dispositions)?;
                }
                if existing_settled.is_none() {
                    pending.write(SETTLED, &outcome)?;
                }
                let deadline = journal::terminal_cleanup_at(effective_now);
                pending.write(CLEANUP_AT, &WireInteger::new(deadline))?;
                *alarm_deadline = Some(deadline);
                Ok(Reply::Acknowledged)
            }
            Operation::Begin {
                effect,
                nonce,
                side,
            } => {
                let settled = pending.read::<journal::JournalOutcome>(SETTLED).await?;
                let has_abort = pending
                    .read::<DirectAbortRequest>("abort/v1")
                    .await?
                    .is_some();
                let active_pending = pending
                    .read::<Option<journal::PendingMutation>>(PENDING)
                    .await?
                    .flatten();
                let key = effect_key(&effect.operation_id)?;
                let existing: Option<Effect> = pending.read(&key).await?;
                let has_terminal_receipt = existing
                    .as_ref()
                    .is_some_and(|item| item.terminal.is_some());
                journal::check_begin_allowed(
                    settled,
                    has_abort,
                    active_pending.as_ref(),
                    &effect,
                    &nonce,
                    side,
                    has_terminal_receipt,
                )?;
                let original = existing.unwrap_or_else(|| effect.clone());
                let allow_retry_pending = side == journal::EffectSide::Abort && has_abort;
                let (next, terminal) = original.begin_for_side_at(
                    &effect,
                    &nonce,
                    Some(effective_now),
                    allow_retry_pending,
                )?;
                if terminal.is_none() {
                    let is_same_attempt =
                        original.pending_attempt.as_deref() == Some(nonce.as_str());
                    if !is_same_attempt {
                        // Retain the attempt under its own key before permitting dispatch.
                        pending.write(
                            &format!("attempt/v1/{}/{}", effect.operation_id, nonce),
                            &next,
                        )?;
                        pending.write(&key, &next)?;
                        if !effect.immutable_read {
                            pending.write(
                                PENDING,
                                &Some(journal::PendingMutation {
                                    operation_id: effect.operation_id.clone(),
                                    nonce,
                                    dispatched_at: Some(effective_now),
                                }),
                            )?;
                        }
                    }
                } else if active_pending
                    .as_ref()
                    .is_some_and(|active| active.operation_id == effect.operation_id)
                {
                    pending.write(PENDING, &Option::<journal::PendingMutation>::None)?;
                }
                Ok(Reply::Begin { terminal })
            }
            Operation::Finish {
                operation_id,
                nonce,
                terminal,
            } => {
                let key = effect_key(&operation_id)?;
                let effect: Effect = pending
                    .read(&key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("direct dispatched effect absent"))?;
                pending.write(&key, &effect.finish(&nonce, terminal)?)?;
                let active_pending = pending
                    .read::<Option<journal::PendingMutation>>(PENDING)
                    .await?
                    .flatten();
                if active_pending
                    .as_ref()
                    .is_some_and(|active| active.operation_id == operation_id)
                {
                    pending.write(PENDING, &Option::<journal::PendingMutation>::None)?;
                }
                Ok(Reply::Acknowledged)
            }
            Operation::ReadEffect { operation_id } => Ok(Reply::Effect {
                effect: pending.read(&effect_key(&operation_id)?).await?,
            }),
            Operation::ReadAbort => Ok(Reply::Abort {
                abort: pending.read("abort/v1").await?,
            }),
            Operation::ReadOriginal => Ok(Reply::Original {
                admission: admission.clone(),
                complete: pending.read("complete/v1").await?,
                settled: pending.read(SETTLED).await?,
            }),
            Operation::RetainAbort { abort } => {
                ensure!(
                    abort.session.session_id == admission.session_id
                        && abort.session.logical_fingerprint == admission.logical_fingerprint
                        && valid_direct_digest(&abort.operation_id)
                        && abort.expected_resource_version.get() > 0,
                    "direct original Abort differs"
                );
                let has_complete = pending
                    .read::<DirectCompleteRequest>("complete/v1")
                    .await?
                    .is_some();
                let settled = pending.read::<journal::JournalOutcome>(SETTLED).await?;
                journal::check_retain_abort_allowed(has_complete, settled)?;
                if let Some(original) = pending.read::<DirectAbortRequest>("abort/v1").await? {
                    ensure!(original == abort, "direct retained Abort changed");
                } else {
                    pending.write("abort/v1", &abort)?;
                    let deadline = journal::abandoned_cleanup_at(admission.expires_at.get())
                        .max(journal::terminal_cleanup_at(effective_now));
                    pending.write(CLEANUP_AT, &WireInteger::new(deadline))?;
                    *alarm_deadline = Some(deadline);
                }
                Ok(Reply::Acknowledged)
            }
            Operation::Register { part } => {
                let settled = pending.read::<journal::JournalOutcome>(SETTLED).await?;
                let has_abort = pending
                    .read::<DirectAbortRequest>("abort/v1")
                    .await?
                    .is_some();
                let has_complete = pending
                    .read::<DirectCompleteRequest>("complete/v1")
                    .await?
                    .is_some();
                let placement = placement(admission, part.placement.placement_id)?;
                let create_id = super::verification::step_id(
                    admission,
                    placement.placement_id,
                    &admission.intent.client_operation_id,
                    "create-stage",
                )?;
                let create_stage: Option<Effect> = pending.read(&effect_key(&create_id)?).await?;
                journal::check_register_allowed(
                    settled,
                    has_abort,
                    has_complete,
                    create_stage.as_ref(),
                )?;
                part.part.validate(&admission.intent)?;
                ensure!(
                    part.session.session_id == admission.session_id
                        && part.session.logical_fingerprint == admission.logical_fingerprint
                        && part.placement == placement.public_ref(deployment)?
                        && part.part.checksum.algorithm == placement.checksum_algorithm
                        && valid_direct_digest(&part.grant_id)
                        && part.grant_revision.get() > 0
                        && part.issued_at.get() < part.expires_at.get()
                        && part.expires_at <= admission.expires_at
                        && part.observed.is_none(),
                    "direct grant original invalid"
                );
                let key = part_key(part.placement.placement_id, part.part.part_number);
                if let Some(existing) = pending.read::<PartRecord>(&key).await? {
                    let next = existing.register_next(&part)?;
                    if next != existing {
                        pending.write(&key, &next)?;
                    }
                } else {
                    pending.write(&key, &part)?;
                }
                Ok(Reply::Acknowledged)
            }
            Operation::Report { report } => {
                ensure!(
                    pending
                        .read::<DirectAbortRequest>("abort/v1")
                        .await?
                        .is_none(),
                    "direct abort already retained"
                );
                ensure!(
                    pending
                        .read::<DirectCompleteRequest>("complete/v1")
                        .await?
                        .is_none(),
                    "direct reports frozen"
                );
                let key = part_key(
                    report.placement.placement_id,
                    report.observed.part.part_number,
                );
                let mut part: PartRecord = pending
                    .read(&key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("direct grant absent"))?;
                part.validate_report(&report)?;
                part.observed = Some(report.observed);
                pending.write(&key, &part)?;
                Ok(Reply::Acknowledged)
            }
            Operation::Freeze { complete } => {
                let has_abort = pending
                    .read::<DirectAbortRequest>("abort/v1")
                    .await?
                    .is_some();
                let settled = pending.read::<journal::JournalOutcome>(SETTLED).await?;
                journal::check_freeze_allowed(has_abort, settled)?;
                ensure!(
                    complete.session.session_id == admission.session_id
                        && complete.session.logical_fingerprint == admission.logical_fingerprint,
                    "direct Complete owner differs"
                );
                complete.fingerprint()?;
                ensure!(
                    complete.manifests.len() == admission.placements.len(),
                    "direct Complete required set incomplete"
                );
                let mut create_stages = Vec::with_capacity(admission.placements.len());
                for placement in &admission.placements {
                    let create_id = super::verification::step_id(
                        admission,
                        placement.placement_id,
                        &admission.intent.client_operation_id,
                        "create-stage",
                    )?;
                    let create_stage: Option<Effect> =
                        pending.read(&effect_key(&create_id)?).await?;
                    create_stages.push(create_stage);
                }
                let create_refs: Vec<Option<&Effect>> =
                    create_stages.iter().map(Option::as_ref).collect();
                journal::check_freeze_create_stages_settled(&create_refs)?;
                for (manifest, placement) in complete.manifests.iter().zip(&admission.placements) {
                    ensure!(
                        manifest.placement == placement.public_ref(deployment)?
                            && manifest.part_count == admission.intent.part_count()?,
                        "direct Complete placement differs"
                    );
                    let parts =
                        load_all_parts(pending.storage(), admission, placement.placement_id)
                            .await?;
                    journal::verify_manifest_matches(&admission.intent, manifest, &parts)?;
                }
                if let Some(original) = pending.read::<DirectCompleteRequest>("complete/v1").await?
                {
                    ensure!(original == complete, "direct original Complete changed");
                } else {
                    pending.write("complete/v1", &complete)?;
                }
                Ok(Reply::Acknowledged)
            }
            Operation::PartPage {
                placement_id,
                after,
                maximum,
            } => {
                placement(admission, placement_id)?;
                ensure!(
                    maximum > 0 && maximum <= 64 && after <= MAX_DIRECT_PARTS,
                    "direct part page bound invalid"
                );
                let prefix = format!("part/v1/{}/", placement_id.get());
                let start = part_key(placement_id, after.saturating_add(1));
                let page = pending
                    .storage()
                    .list_with_options(
                        ListOptions::new()
                            .prefix(&prefix)
                            .start(&start)
                            .limit(maximum as usize),
                    )
                    .await?;
                let entries = js_sys::try_iter(&page.entries())
                    .map_err(|_| anyhow::anyhow!("direct retained page iteration failed"))?
                    .ok_or_else(|| anyhow::anyhow!("direct retained page not iterable"))?;
                let mut parts = Vec::new();
                for entry in entries {
                    let entry =
                        js_sys::Array::from(&entry.map_err(|_| {
                            anyhow::anyhow!("direct retained entry iteration failed")
                        })?);
                    let key = entry
                        .get(0)
                        .as_string()
                        .ok_or_else(|| anyhow::anyhow!("direct part key malformed"))?;
                    let raw = entry
                        .get(1)
                        .as_string()
                        .ok_or_else(|| anyhow::anyhow!("direct retained part malformed"))?;
                    let part: PartRecord = serde_json::from_str(&raw)?;
                    ensure!(
                        part.placement.placement_id == placement_id
                            && part.part.part_number > after
                            && part.part.part_number <= admission.intent.part_count()?
                            && key == part_key(placement_id, part.part.part_number),
                        "direct retained sparse part differs"
                    );
                    parts.push(part);
                }
                Ok(Reply::Parts { parts })
            }
            Operation::InspectCreateStages => {
                let mut statuses = Vec::with_capacity(admission.placements.len());
                for placement in &admission.placements {
                    let create_id = super::verification::step_id(
                        admission,
                        placement.placement_id,
                        &admission.intent.client_operation_id,
                        "create-stage",
                    )?;
                    let effect: Option<Effect> = pending.read(&effect_key(&create_id)?).await?;
                    statuses.push(journal::CreateStageInspection {
                        placement_id: placement.placement_id,
                        operation_id: create_id,
                        pending_nonce: effect
                            .as_ref()
                            .and_then(|item| item.pending_attempt.clone()),
                        dispatched_at: effect.as_ref().and_then(|item| item.dispatched_at),
                        has_terminal: effect.as_ref().is_some_and(|item| item.terminal.is_some()),
                        journal_now: effective_now,
                    });
                }
                Ok(Reply::CreateStages { statuses })
            }
            Operation::SettleUnknownCreateStage {
                placement_id,
                operation_id,
                nonce,
            } => {
                placement(admission, placement_id)?;
                let expected_id = super::verification::step_id(
                    admission,
                    placement_id,
                    &admission.intent.client_operation_id,
                    "create-stage",
                )?;
                ensure!(
                    operation_id == expected_id,
                    "direct effect identity invalid"
                );
                let key = effect_key(&operation_id)?;
                let effect: Effect = pending
                    .read(&key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("direct dispatched effect absent"))?;
                let inspection = journal::CreateStageInspection {
                    placement_id,
                    operation_id: operation_id.clone(),
                    pending_nonce: effect.pending_attempt.clone(),
                    dispatched_at: effect.dispatched_at,
                    has_terminal: effect.terminal.is_some(),
                    journal_now: effective_now,
                };
                match journal::evaluate_create_stage_fence(&inspection) {
                    journal::CreateStageFenceDecision::WindowElapsedNeedsAbsenceCheck {
                        nonce: expected_nonce,
                        ..
                    } => {
                        ensure!(expected_nonce == nonce, "direct effect attempt differs");
                    }
                    journal::CreateStageFenceDecision::SettledOrAbsent => {
                        return Ok(Reply::Acknowledged);
                    }
                    journal::CreateStageFenceDecision::Fenced { .. } => {
                        anyhow::bail!("direct stage create outcome unknown");
                    }
                }
                let settled =
                    effect.finish(&nonce, serde_json::json!({ "kind": "not_created" }))?;
                pending.write(&key, &settled)?;
                let active_pending = pending
                    .read::<Option<journal::PendingMutation>>(PENDING)
                    .await?
                    .flatten();
                if active_pending
                    .as_ref()
                    .is_some_and(|active| active.operation_id == operation_id)
                {
                    pending.write(PENDING, &Option::<journal::PendingMutation>::None)?;
                }
                Ok(Reply::Acknowledged)
            }
            Operation::RecordStagingLeak { leak } => {
                let target = placement(admission, leak.placement_id)?;
                let expected_key = direct_staging_key(&admission.session_id, target)?;
                ensure!(
                    leak.staging_key == expected_key
                        && leak.leaked_bytes == admission.intent.byte_size
                        && leak.swept_at.is_none()
                        && !leak.reason.is_empty()
                        && leak.reason.len() <= 64,
                    "direct staging leak record invalid"
                );
                let key = staging_leak_key(leak.placement_id);
                if let Some(existing) = pending.read::<journal::StagingLeakRecord>(&key).await? {
                    ensure!(
                        existing.placement_id == leak.placement_id
                            && existing.staging_key == leak.staging_key
                            && existing.leaked_bytes == leak.leaked_bytes,
                        "direct staging leak record changed"
                    );
                } else {
                    pending.write(&key, &leak)?;
                }
                Ok(Reply::Acknowledged)
            }
            Operation::ListStagingLeaks => {
                let mut leaks = Vec::new();
                for placement in &admission.placements {
                    let key = staging_leak_key(placement.placement_id);
                    if let Some(leak) = pending.read::<journal::StagingLeakRecord>(&key).await? {
                        leaks.push(leak);
                    }
                }
                Ok(Reply::StagingLeaks { leaks })
            }
            Operation::MarkStagingLeakSwept { placement_id } => {
                placement(admission, placement_id)?;
                let settled = pending.read::<journal::JournalOutcome>(SETTLED).await?;
                let key = staging_leak_key(placement_id);
                let mut leak = pending
                    .read::<journal::StagingLeakRecord>(&key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("direct staging leak absent"))?;
                journal::check_sweep_allowed(settled, &leak, effective_now)?;
                leak.swept_at = Some(WireInteger::new(effective_now));
                pending.write(&key, &leak)?;
                Ok(Reply::Acknowledged)
            }
        }
    }
}

pub(crate) fn placement(
    admission: &DirectUploadAdmission,
    id: WireInteger,
) -> Result<&DirectPlacement> {
    admission
        .placements
        .iter()
        .find(|item| item.placement_id == id)
        .ok_or_else(|| anyhow::anyhow!("direct destination absent"))
}

fn address(deployment: &str, admission: &DirectUploadAdmission) -> Result<String> {
    Ok(format!(
        "direct-original:{}",
        journal::digest(&(
            deployment,
            &admission.actor_slot,
            &admission.intent.client_operation_id
        ))?
    ))
}

fn effect_key(operation_id: &str) -> Result<String> {
    ensure!(
        valid_direct_digest(operation_id),
        "direct effect key invalid"
    );
    Ok(format!("effect/v1/{operation_id}"))
}

async fn count_pending_effects(storage: &Storage, mutations_only: bool) -> Result<usize> {
    let page = storage
        .list_with_options(ListOptions::new().prefix("effect/v1/"))
        .await?;
    let entries = js_sys::try_iter(&page.entries())
        .map_err(|_| anyhow::anyhow!("direct effect page iteration failed"))?
        .ok_or_else(|| anyhow::anyhow!("direct effect page not iterable"))?;
    let mut pending_count = 0usize;
    for entry in entries {
        let entry = js_sys::Array::from(
            &entry.map_err(|_| anyhow::anyhow!("direct effect entry iteration failed"))?,
        );
        let raw = entry
            .get(1)
            .as_string()
            .ok_or_else(|| anyhow::anyhow!("direct retained effect malformed"))?;
        let effect: Effect = serde_json::from_str(&raw)?;
        if effect.pending_attempt.is_some() && (!mutations_only || !effect.immutable_read) {
            pending_count = pending_count.saturating_add(1);
        }
    }
    Ok(pending_count)
}

fn part_key(placement_id: WireInteger, part: u32) -> String {
    format!("part/v1/{}/{part:05}", placement_id.get())
}

fn staging_leak_key(placement_id: WireInteger) -> String {
    format!("staging-leak/v1/{}", placement_id.get())
}

async fn count_unswept_leaks(storage: &Storage) -> Result<usize> {
    let page = storage
        .list_with_options(ListOptions::new().prefix("staging-leak/v1/"))
        .await?;
    let entries = js_sys::try_iter(&page.entries())
        .map_err(|_| anyhow::anyhow!("direct staging leak page iteration failed"))?
        .ok_or_else(|| anyhow::anyhow!("direct staging leak page not iterable"))?;
    let mut unswept = 0usize;
    for entry in entries {
        let entry = js_sys::Array::from(
            &entry.map_err(|_| anyhow::anyhow!("direct staging leak entry iteration failed"))?,
        );
        let raw = entry
            .get(1)
            .as_string()
            .ok_or_else(|| anyhow::anyhow!("direct staging leak malformed"))?;
        let leak: journal::StagingLeakRecord = serde_json::from_str(&raw)?;
        if leak.swept_at.is_none() {
            unswept = unswept.saturating_add(1);
        }
    }
    Ok(unswept)
}

async fn load_all_parts(
    storage: &Storage,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
) -> Result<Vec<PartRecord>> {
    let expected = admission.intent.part_count()?;
    let mut all = Vec::with_capacity(expected as usize);
    let prefix = format!("part/v1/{}/", placement_id.get());
    let mut after = 0_u32;
    while after < expected {
        let start = part_key(placement_id, after.saturating_add(1));
        let limit = (expected - after).min(64) as usize;
        let page = storage
            .list_with_options(
                ListOptions::new()
                    .prefix(&prefix)
                    .start(&start)
                    .limit(limit),
            )
            .await?;
        let entries = js_sys::try_iter(&page.entries())
            .map_err(|_| anyhow::anyhow!("direct retained page iteration failed"))?
            .ok_or_else(|| anyhow::anyhow!("direct retained page not iterable"))?;
        let mut fetched = 0_usize;
        for entry in entries {
            let entry = js_sys::Array::from(
                &entry.map_err(|_| anyhow::anyhow!("direct retained entry iteration failed"))?,
            );
            let key = entry
                .get(0)
                .as_string()
                .ok_or_else(|| anyhow::anyhow!("direct part key malformed"))?;
            let raw = entry
                .get(1)
                .as_string()
                .ok_or_else(|| anyhow::anyhow!("direct retained part malformed"))?;
            let part: PartRecord = serde_json::from_str(&raw)?;
            ensure!(
                part.placement.placement_id == placement_id
                    && part.part.part_number == after + 1
                    && key == part_key(placement_id, part.part.part_number),
                "direct journal manifest mismatch"
            );
            after += 1;
            fetched += 1;
            all.push(part);
        }
        if fetched < limit {
            break;
        }
    }
    Ok(all)
}

pub(crate) async fn read<T: serde::de::DeserializeOwned>(
    storage: &Storage,
    key: &str,
) -> Result<Option<T>> {
    let raw: Option<String> = storage.get(key).await?;
    raw.map(|raw| {
        serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("direct retained record malformed"))
    })
    .transpose()
}

pub(crate) async fn write<T: Serialize>(storage: &Storage, key: &str, value: &T) -> Result<()> {
    let encoded = encode_direct_control(value)?;
    ensure!(
        encoded.len() <= 128 * 1024,
        "direct retained record exceeds bound"
    );
    storage.put(key, String::from_utf8(encoded)?).await?;
    Ok(())
}

fn journal_key(env: &Env) -> Result<StorageWorkKey> {
    Ok(StorageWorkKey::new(
        env.secret("HUB_DIRECT_UPLOAD_JOURNAL_KEY")?.to_string(),
    )?)
}

/// Returns whether an exact replay of `operation` (preserving any `nonce`) is
/// strictly idempotent on the Durable Object journal and therefore safe to retry
/// after a transient transport error or HTTP 502/503/504 response.
fn is_retryable_idempotent(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::Admit
            | Operation::Begin { .. }
            | Operation::ReadEffect { .. }
            | Operation::ReadAbort
            | Operation::ReadOriginal
            | Operation::PartPage { .. }
            | Operation::InspectCreateStages
            | Operation::ListStagingLeaks
    )
}

pub(crate) async fn call(
    env: &Env,
    admission: &DirectUploadAdmission,
    operation: Operation,
) -> Result<Reply> {
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let allow_retry = is_retryable_idempotent(&operation);
    let message = JournalRequest {
        admission: admission.clone(),
        expires_at: WireInteger::new(
            u64::try_from(aos_hub_model::clock::now_unix_secs())?
                .checked_add(30)
                .ok_or_else(|| anyhow::anyhow!("direct transport clock overflow"))?,
        ),
        operation,
    };
    let body = encode_direct_control(&message)?;
    let signature = journal_key(env)?.sign_body(&[DOMAIN, &body].concat())?;
    let object_address = address(&deployment, admission)?;
    let namespace = env.durable_object(BINDING)?;

    super::batches::retry_transient_journal_call(
        allow_retry,
        || {
            let namespace = &namespace;
            let object_address = &object_address;
            let signature = &signature;
            let body = &body;
            async move {
                let request = (|| -> Result<Request> {
                    let headers = Headers::new();
                    headers.set(SIGNATURE, signature)?;
                    let mut init = RequestInit::new();
                    init.with_method(Method::Post)
                        .with_headers(headers)
                        .with_body(Some(JsValue::from(js_sys::Uint8Array::from(
                            body.as_slice(),
                        ))));
                    Ok(Request::new_with_init(
                        "https://direct-upload/journal",
                        &init,
                    )?)
                })();
                let request = match request {
                    Ok(request) => request,
                    Err(error) => return super::batches::JournalAttempt::Fatal(error),
                };

                let stub = match namespace
                    .id_from_name(object_address)
                    .and_then(|id| id.get_stub())
                {
                    Ok(stub) => stub,
                    Err(error) => return super::batches::JournalAttempt::Fatal(error.into()),
                };

                let mut response = match stub.fetch_with_request(request).await {
                    Ok(response) => response,
                    Err(error) => return super::batches::JournalAttempt::Transient(error.into()),
                };

                let status = response.status_code();
                if status == 200 {
                    return match response.json().await {
                        Ok(reply) => super::batches::JournalAttempt::Ok(reply),
                        Err(error) => super::batches::JournalAttempt::Fatal(error.into()),
                    };
                }

                let error = anyhow::anyhow!("direct original journal refused");
                if super::batches::is_transient_journal_status(status) {
                    super::batches::JournalAttempt::Transient(error)
                } else {
                    super::batches::JournalAttempt::Fatal(error)
                }
            }
        },
        |delay| async move {
            worker::Delay::from(delay).await;
        },
    )
    .await
}

pub(crate) async fn effect<F, Fut, T>(
    env: &Env,
    admission: &DirectUploadAdmission,
    operation_id: String,
    intent: &impl Serialize,
    immutable_read: bool,
    dispatch: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
    T: Serialize + serde::de::DeserializeOwned,
{
    effect_for_side(
        env,
        admission,
        operation_id,
        intent,
        immutable_read,
        journal::EffectSide::Lifecycle,
        dispatch,
    )
    .await
}

pub(crate) async fn effect_for_side<F, Fut, T>(
    env: &Env,
    admission: &DirectUploadAdmission,
    operation_id: String,
    intent: &impl Serialize,
    immutable_read: bool,
    side: journal::EffectSide,
    dispatch: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
    T: Serialize + serde::de::DeserializeOwned,
{
    let nonce = journal::digest(&uuid::Uuid::new_v4().to_string())?;
    let effect = Effect::new(operation_id.clone(), intent, immutable_read)?;
    let Reply::Begin { terminal } = call(
        env,
        admission,
        Operation::Begin {
            effect,
            nonce: nonce.clone(),
            side,
        },
    )
    .await?
    else {
        anyhow::bail!("direct effect admission differs");
    };
    if let Some(terminal) = terminal {
        return serde_json::from_value(terminal)
            .map_err(|_| anyhow::anyhow!("direct effect receipt malformed"));
    }
    let result = dispatch().await?;
    let terminal = serde_json::to_value(&result)?;
    call(
        env,
        admission,
        Operation::Finish {
            operation_id,
            nonce,
            terminal,
        },
    )
    .await?;
    Ok(result)
}
