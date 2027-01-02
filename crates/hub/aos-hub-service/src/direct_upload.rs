//! Logical upload orchestration over retained SQL originals and authority ports.
//!
//! Provider work remains in the configured deployment adapter. This service
//! bounds authority fanout and commits logical metadata only after validation.

use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use futures_util::{StreamExt, stream};

use aos_hub_db::db::{Database, DirectCommit, DirectUploadSessionRecord};
use aos_hub_db::direct_upload::*;
use aos_hub_model::auth::jwt::Claims;

/// Maximum logical items processed concurrently within one control request.
///
/// Native discovery advertises at most one execution wave so queued items do
/// not consume the same foreground deadline before their validation starts.
pub const MAX_AUTHORITY_ITEM_CONCURRENCY: usize = 32;

mod inline;

pub use inline::{DirectInlineKeys, DirectInlineUnavailable};

/// Retained logical service whose configured authority owns current dependencies.
pub struct DirectUploadService {
    db: Arc<Database>,
    authority: Arc<dyn DirectUploadAuthority>,
}

impl DirectUploadService {
    /// Constructs metadata dispatch with an explicitly configured authority.
    #[must_use]
    pub fn new(db: Arc<Database>, authority: Arc<dyn DirectUploadAuthority>) -> Self {
        Self { db, authority }
    }

    /// Discovers current target profiles for the original authenticated actor.
    ///
    /// # Errors
    /// Returns an error for unavailable current identity, target IAM or profiles,
    /// or a reply that changes the exact resolved deployment/actor namespace.
    pub async fn get_capabilities(
        &self,
        claims: &Claims,
        target: &DirectCapabilitiesTarget,
        deployment: &str,
        now: i64,
    ) -> Result<DirectUploadCapabilities> {
        target.validate()?;
        let actor = self
            .db
            .current_authenticated_actor(claims)
            .await?
            .context("direct current authentication unavailable")?;
        let capabilities = self
            .authority
            .invocation()
            .capabilities(claims, target, now)
            .await?;
        capabilities.validate_at_for(target, u64::try_from(now)?)?;
        capabilities.validate_actor_for(deployment, &actor.principal_id(deployment)?)?;
        Ok(capabilities)
    }

    /// Dispatches one authenticated bounded logical envelope with per-item results.
    ///
    /// The transport verifies the domain-separated signature and exact audience
    /// before calling this method. Current token provenance is reloaded here.
    /// Terminal replay returns retained evidence without provider work.
    ///
    /// # Errors
    /// Returns an error for absent current authentication, invalid envelope or time.
    pub async fn dispatch(
        &self,
        claims: &Claims,
        envelope: &DirectLogicalRequestEnvelope,
        now: i64,
    ) -> Result<DirectUploadLogicalReply> {
        Database::with_direct_dependency_plan_scope(self.dispatch_inner(claims, envelope, now))
            .await
    }

    async fn dispatch_inner(
        &self,
        claims: &Claims,
        envelope: &DirectLogicalRequestEnvelope,
        now: i64,
    ) -> Result<DirectUploadLogicalReply> {
        ensure!(now > 0, "invalid direct logical current time");
        let context = &envelope.context;
        context.validate(
            &context.deployment_id,
            &context.executor_public_origin,
            u64::try_from(now)?,
        )?;
        envelope.validate_transport(
            &context.public_method,
            &context.public_path,
            &context.public_authority,
            envelope.request.phase(),
        )?;
        let actor = self
            .db
            .current_authenticated_actor(claims)
            .await?
            .context("direct current authentication unavailable")?;
        let principal = actor.principal_id(&context.deployment_id)?;
        let authority = self.authority.invocation();
        let authority = &authority;
        let actor = &actor;
        let principal = &principal;
        let mut reply = DirectUploadLogicalReply {
            admissions: Vec::new(),
            sessions: Vec::new(),
            session_summaries: Vec::new(),
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: Vec::new(),
        };

        match &envelope.request {
            DirectUploadLogicalRequest::Admission { intents } => {
                let work = intents
                    .iter()
                    .map(|intent| async move {
                        let result = async {
                            let resolved = authority
                                .resolve_admission(claims, context, intent, now)
                                .await?;
                            ensure!(
                                !resolved.authority_statements.is_empty()
                                    && resolved.admission.intent == *intent
                                    && &resolved.admission.actor_slot == actor
                                    && &resolved.admission.principal_id == principal,
                                "direct resolved actor or intent mismatch"
                            );
                            let now = self.refresh_time(claims, context, now)?;
                            self.db
                                .admit_direct_upload_checked(
                                    &context.deployment_id,
                                    &resolved.admission,
                                    &resolved.owner_scope_key,
                                    &resolved.owner,
                                    resolved.authority_statements,
                                    now,
                                )
                                .await
                        }
                        .await;
                        (intent, result)
                    })
                    .collect::<Vec<_>>();
                let results = stream::iter(work)
                    .buffered(MAX_AUTHORITY_ITEM_CONCURRENCY)
                    .collect::<Vec<_>>()
                    .await;
                for (intent, result) in results {
                    append_admission(
                        &mut reply,
                        &context.deployment_id,
                        &intent.client_operation_id,
                        result,
                    )?;
                }
            }
            DirectUploadLogicalRequest::Authorize {
                action,
                complete_step,
                stage_evidence,
                retained_stage_digests,
                baseline_evidence,
                baseline_witnesses,
                baseline_witness_refs,
                settled_placements,
                sessions,
            } => {
                let expanded_witnesses = baseline_evidence
                    .iter()
                    .zip(baseline_witness_refs)
                    .map(|(baseline, reference)| reference.expand(baseline))
                    .collect::<Result<Vec<_>>>()?;
                let baseline_witnesses = if baseline_witness_refs.is_empty() {
                    baseline_witnesses
                } else {
                    &expanded_witnesses
                };
                let work = sessions
                    .iter()
                    .enumerate()
                    .map(|(index, session)| async move {
                        let result = async {
                            let mut record = if *action == DirectLogicalAction::Abort
                                || *complete_step == Some(DirectCompleteStep::Freeze)
                            {
                                let loaded = self
                                    .load_owned_for_settlement(context, &session.session, actor)
                                    .await?;
                                let post_permit = matches!(
                                    loaded.state,
                                    DirectSessionState::Promoting
                                        | DirectSessionState::StagedVerified
                                ) && loaded.complete_intent.is_some()
                                    && loaded.baselines.len() == loaded.admission.placements.len();
                                if *action != DirectLogicalAction::Abort
                                    && !post_permit
                                    && !matches!(
                                        loaded.state,
                                        DirectSessionState::Committed | DirectSessionState::Aborted
                                    )
                                {
                                    ensure!(
                                        loaded.admission.actor_slot == *actor,
                                        DirectUploadRefusal {
                                            code: DirectItemErrorCode::Denied
                                        }
                                    );
                                }
                                loaded
                            } else {
                                self.load_owned(context, &session.session, actor).await?
                            };
                            authority
                                .authorize_session(
                                    claims,
                                    context,
                                    &record,
                                    *action,
                                    if *complete_step == Some(DirectCompleteStep::Freeze) {
                                        Some(DirectPositiveMetadataPhase::Freeze)
                                    } else {
                                        None
                                    },
                                    now,
                                )
                                .await?;
                            let now = self.refresh_time(claims, context, now)?;
                            match action {
                                DirectLogicalAction::Complete => {
                                    // A terminally aborted session (e.g. reaped
                                    // after expiry) cannot advance Complete;
                                    // surface its authoritative `Aborted` state
                                    // directly without issuing an authorization
                                    // or returning transient `Unavailable`.
                                    if record.state == DirectSessionState::Aborted {
                                        return Ok((record, None));
                                    }
                                    let intent = session
                                        .complete_intent
                                        .as_ref()
                                        .context("direct Complete original absent")?;
                                    record = if *complete_step == Some(DirectCompleteStep::Freeze)
                                        && matches!(
                                            record.state,
                                            DirectSessionState::Promoting
                                                | DirectSessionState::StagedVerified
                                        )
                                        && record.baselines.len()
                                            == record.admission.placements.len()
                                    {
                                        self.db
                                            .retain_direct_positive_complete(
                                                &context.deployment_id,
                                                &session.session.session_id,
                                                intent,
                                                now,
                                            )
                                            .await?
                                    } else {
                                        self.db
                                            .retain_direct_complete(
                                                &context.deployment_id,
                                                &session.session.session_id,
                                                intent,
                                                now,
                                            )
                                            .await?
                                    };
                                    if record.state == DirectSessionState::Committed {
                                        return Ok((record, None));
                                    }
                                    ensure!(
                                        record.abort_intent.is_none(),
                                        "direct session abort retained"
                                    );
                                    if matches!(
                                        complete_step,
                                        Some(
                                            DirectCompleteStep::Baseline
                                                | DirectCompleteStep::Promote
                                        )
                                    ) {
                                        let evidence = if *complete_step
                                            == Some(DirectCompleteStep::Promote)
                                        {
                                            retained_stage_digests
                                                .get(index)
                                                .context("direct retained stage reference absent")?
                                                .expand(record.stage_evidence.as_ref().context(
                                                    "direct verified retained stage absent",
                                                )?)?
                                        } else {
                                            stage_evidence
                                                .get(index)
                                                .context("direct immutable stage evidence absent")?
                                                .clone()
                                        };
                                        evidence.validate_against(
                                            &record.admission,
                                            &context.deployment_id,
                                        )?;
                                        let phase = authority
                                            .verify_stage(context, &record, &evidence, now)
                                            .await?;
                                        let now = self.refresh_time(claims, context, now)?;
                                        self.db
                                            .retain_direct_verified_stage(
                                                &context.deployment_id,
                                                &record,
                                                &evidence,
                                                phase,
                                                now,
                                            )
                                            .await?;
                                        record = self
                                            .load_owned(context, &session.session, actor)
                                            .await?;
                                    }
                                    if *complete_step == Some(DirectCompleteStep::Promote) {
                                        let mut baselines = Vec::new();
                                        let mut witnesses = Vec::new();
                                        for (baseline, witness) in
                                            baseline_evidence.iter().zip(baseline_witnesses)
                                        {
                                            if baseline.binding.session == session.session {
                                                baselines.push(baseline.clone());
                                                witnesses.push(witness.clone());
                                            }
                                        }
                                        let settled = settled_placements
                                            .iter()
                                            .filter(|item| {
                                                item.guard.selected.session == session.session
                                            })
                                            .cloned()
                                            .collect::<Vec<_>>();
                                        for item in &settled {
                                            item.guard.validate_placement_for(
                                                &record.admission,
                                                record
                                                    .complete_intent
                                                    .as_ref()
                                                    .context("direct original Complete absent")?,
                                                &item.evidence,
                                                &context.deployment_id,
                                            )?;
                                            let original_stage = record
                                                .stage_evidence
                                                .as_ref()
                                                .context("direct settled original stage absent")?;
                                            let source_matches =
                                                original_stage.placements.iter().any(|original| {
                                                    original.manifest == item.evidence.manifest
                                                        && original.staging_incarnation
                                                            == item.evidence.staging_incarnation
                                                });
                                            ensure!(
                                                source_matches,
                                                "direct settled original source changed"
                                            );
                                        }
                                        // Retention waits for the whole request,
                                        // so its originals share one transaction.
                                        let preparation = authority
                                            .prepare_baselines(
                                                claims, context, &record, &baselines, &witnesses,
                                                &settled, now,
                                            )
                                            .await?;
                                        return Ok((record, Some(preparation)));
                                    }
                                }
                                DirectLogicalAction::Abort => {
                                    let intent = DirectAbortRequest {
                                        session: session.session.clone(),
                                        operation_id: session.operation_id.clone(),
                                        expected_resource_version: session
                                            .expected_resource_version
                                            .context("direct Abort original CAS absent")?,
                                    };
                                    record = self
                                        .db
                                        .retain_direct_abort(&context.deployment_id, &intent, now)
                                        .await?;
                                }
                                DirectLogicalAction::GrantParts
                                | DirectLogicalAction::ReportParts => {
                                    ensure!(
                                        record.state != DirectSessionState::BlockedUnknown,
                                        DirectUploadRefusal {
                                            code: DirectItemErrorCode::BlockedUnknown
                                        }
                                    );
                                    ensure!(
                                        record.state != DirectSessionState::Aborted,
                                        DirectUploadRefusal {
                                            code: DirectItemErrorCode::Expired
                                        }
                                    );
                                    ensure!(
                                        record.state == DirectSessionState::Creating
                                            && record.complete_intent.is_none()
                                            && record.abort_intent.is_none(),
                                        DirectUploadRefusal {
                                            code: DirectItemErrorCode::Conflict
                                        }
                                    );
                                }
                                DirectLogicalAction::Status => {}
                            }
                            Ok((record, None))
                        }
                        .await;
                        (session, result)
                    })
                    .collect::<Vec<_>>();
                let results = stream::iter(work)
                    .buffered(MAX_AUTHORITY_ITEM_CONCURRENCY)
                    .collect::<Vec<_>>()
                    .await;
                let results = retain_prepared_baselines(authority.as_ref(), context, results).await;
                for (session, result) in results {
                    match result {
                        Ok((record, permissions)) => {
                            // A Complete request targeting a terminally settled
                            // session (`Aborted` or `Committed`) returns its
                            // authoritative status directly in `reply.sessions`
                            // without issuing a Complete authorization or
                            // session summary (which requires a paired Complete
                            // authorization). For `Committed` at Freeze, include
                            // the original admission so the Worker can finish
                            // idempotent post-commit guard/stage settlement if
                            // an earlier Commit reply was lost before
                            // acknowledgement.
                            if *action == DirectLogicalAction::Complete
                                && matches!(
                                    record.state,
                                    DirectSessionState::Aborted | DirectSessionState::Committed
                                )
                            {
                                reply.sessions.push(record.status(&context.deployment_id)?);
                                if record.state == DirectSessionState::Committed
                                    && *complete_step == Some(DirectCompleteStep::Freeze)
                                {
                                    reply.admissions.push(record.admission);
                                }
                                continue;
                            }
                            // Freeze returns retained originals. Later complete phases
                            // acknowledge exact authorizations without repeating those
                            // bounded but large admission and manifest snapshots.
                            if !matches!(
                                complete_step,
                                Some(DirectCompleteStep::Baseline | DirectCompleteStep::Promote)
                            ) {
                                if *complete_step == Some(DirectCompleteStep::Freeze) {
                                    let status = record.status(&context.deployment_id)?;
                                    reply.session_summaries.push(DirectLogicalSessionSummary {
                                        session: status.session,
                                        resource_version: status.resource_version,
                                        state: status.state,
                                        outstanding_grants: status.outstanding_grants,
                                    });
                                } else {
                                    reply.sessions.push(record.status(&context.deployment_id)?);
                                }
                                reply.admissions.push(record.admission);
                            }
                            reply.authorizations.push(session.clone());
                            reply.baseline_permissions.extend(permissions);
                        }
                        Err(error) => {
                            // Part batches may contain several operations for one
                            // session. Refusals must identify each original item.
                            let item_id = match action {
                                DirectLogicalAction::GrantParts
                                | DirectLogicalAction::ReportParts => &session.operation_id,
                                _ => &session.session.session_id,
                            };
                            push_error(&mut reply, item_id, &error);
                        }
                    }
                }
            }
            DirectUploadLogicalRequest::Commit {
                evidence,
                final_guards: _,
                final_guard_refs,
            } => {
                let work = evidence
                    .iter()
                    .map(|item| async move {
                        let result = async {
                            let session = DirectSessionRef {
                                session_id: item.session_id.clone(),
                                logical_fingerprint: item.logical_fingerprint.clone(),
                            };
                            let record = self
                                .load_owned_for_settlement(context, &session, actor)
                                .await?;
                            authority
                                .authorize_session(
                                    claims,
                                    context,
                                    &record,
                                    DirectLogicalAction::Complete,
                                    Some(DirectPositiveMetadataPhase::Commit),
                                    now,
                                )
                                .await?;
                            let complete = record
                                .complete_intent
                                .as_ref()
                                .context("direct Complete original absent")?;
                            let guards = final_guard_refs
                                .iter()
                                .filter(|reference| reference.session == session)
                                .map(|reference| {
                                    reference.expand(
                                        &record.admission,
                                        complete,
                                        item,
                                        &record.baselines,
                                        &context.deployment_id,
                                    )
                                })
                                .collect::<Result<Vec<_>>>()?;
                            if let Some(original) = &record.completion_evidence {
                                ensure!(
                                    original == item && record.final_guards == guards,
                                    "direct terminal replay changed"
                                );
                                self.refresh_time(claims, context, now)?;
                                return Ok(FinalCommit::Retained(record));
                            }
                            ensure!(
                                guards.len() == record.admission.placements.len(),
                                "direct final guard required set absent"
                            );
                            for guard in &guards {
                                guard.validate_for(
                                    &record.admission,
                                    complete,
                                    item,
                                    &context.deployment_id,
                                )?;
                            }
                            let statements = authority
                                .verify_final(claims, context, &record, item, &guards, now)
                                .await?;
                            Ok(FinalCommit::Verified {
                                session,
                                record,
                                guards,
                                statements,
                            })
                        }
                        .await;
                        (item, result)
                    })
                    .collect::<Vec<_>>();
                let verified = stream::iter(work)
                    .buffered(MAX_AUTHORITY_ITEM_CONCURRENCY)
                    .collect::<Vec<_>>()
                    .await;
                let results = self
                    .commit_verified(claims, context, actor, verified, now)
                    .await;
                for (item, result) in results {
                    // A different batch item may have waited after this one loaded
                    // its receipt. Expiry refuses ACK without rewriting SQL outcome.
                    let result = result.and_then(|record| {
                        self.refresh_time(claims, context, now)?;
                        Ok(record)
                    });
                    append_record(&mut reply, &context.deployment_id, &item.session_id, result)?;
                }
            }
            DirectUploadLogicalRequest::AbortReport { outcomes } => {
                let work = outcomes
                    .iter()
                    .map(|item| async move {
                        let result = async {
                            let record = self
                                .load_owned_for_settlement(context, &item.session, actor)
                                .await?;
                            authority
                                .authorize_session(
                                    claims,
                                    context,
                                    &record,
                                    DirectLogicalAction::Abort,
                                    None,
                                    now,
                                )
                                .await?;
                            let target_statements = if record.state == DirectSessionState::Aborted {
                                Vec::new()
                            } else {
                                let statements = authority
                                    .verify_abort(claims, context, &record, item, now)
                                    .await?;
                                let expects_target_statements = item.outcome
                                    == DirectAbortOutcome::Aborted
                                    && !matches!(
                                        record.owner,
                                        aos_hub_db::db::DirectSqlOwner::Publication
                                    );
                                ensure!(
                                    if item.outcome == DirectAbortOutcome::Aborted {
                                        !expects_target_statements || !statements.is_empty()
                                    } else {
                                        statements.is_empty()
                                    },
                                    "direct abort target settlement plan mismatch"
                                );
                                statements
                            };
                            let now = self.refresh_time(claims, context, now)?;
                            self.db
                                .report_direct_abort_checked(
                                    &context.deployment_id,
                                    &record,
                                    item,
                                    target_statements,
                                    now,
                                )
                                .await?;
                            self.load_owned_for_settlement(context, &item.session, actor)
                                .await
                        }
                        .await;
                        (item, result)
                    })
                    .collect::<Vec<_>>();
                let results = stream::iter(work)
                    .buffered(MAX_AUTHORITY_ITEM_CONCURRENCY)
                    .collect::<Vec<_>>()
                    .await;
                for (item, result) in results {
                    append_record(
                        &mut reply,
                        &context.deployment_id,
                        &item.session.session_id,
                        result,
                    )?;
                }
            }
        }
        reply.validate(&context.deployment_id)?;
        Ok(reply)
    }

    /// Commits every freshly verified original of one Commit request together.
    ///
    /// Verified originals share one SQL transaction, so their owner,
    /// publication and dependency rows are locked once for the request. A
    /// blocked transaction cannot outlive the earliest exact lookup or
    /// authenticated claims window among them. Cancellation provides no
    /// settlement assertion; exact retained replay resolves a possibly
    /// committed result after the reply is lost.
    async fn commit_verified<'a>(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        actor: &DirectActorSlot,
        verified: Vec<(&'a DirectCompletionEvidence, Result<FinalCommit>)>,
        now: i64,
    ) -> Vec<(
        &'a DirectCompletionEvidence,
        Result<DirectUploadSessionRecord>,
    )> {
        let commits: Vec<_> = verified
            .iter()
            .filter_map(|(item, result)| match result {
                Ok(FinalCommit::Verified {
                    record,
                    guards,
                    statements,
                    ..
                }) => Some(DirectCommit {
                    record,
                    evidence: item,
                    final_guards: guards,
                    target_statements: statements.clone(),
                }),
                _ => None,
            })
            .collect();
        let mut outcomes = if commits.is_empty() {
            Vec::new()
        } else {
            match self
                .commit_before_deadline(claims, context, &commits, now)
                .await
            {
                Ok(outcomes) => outcomes,
                Err(error) => commits
                    .iter()
                    .map(|_| Err(anyhow::anyhow!("{error:#}")))
                    .collect(),
            }
        }
        .into_iter();

        let mut results = Vec::with_capacity(verified.len());
        for (item, result) in verified {
            let result = match result {
                Ok(FinalCommit::Retained(record)) => Ok(record),
                Ok(FinalCommit::Verified {
                    session, guards, ..
                }) => match outcomes.next() {
                    Some(Ok(())) => {
                        self.reload_committed(claims, context, &session, actor, now)
                            .await
                    }
                    Some(Err(error)) => {
                        // A concurrent Commit retry may have won the CAS between
                        // load and SQL execution. Reload under the same deadline
                        // and accept only an exact matching committed receipt.
                        match self
                            .reload_committed(claims, context, &session, actor, now)
                            .await
                        {
                            Ok(reloaded)
                                if reloaded.state == DirectSessionState::Committed
                                    && reloaded.completion_evidence.as_ref() == Some(item)
                                    && reloaded.final_guards == guards =>
                            {
                                Ok(reloaded)
                            }
                            _ => Err(error),
                        }
                    }
                    None => Err(anyhow::anyhow!("direct final SQL outcome absent")),
                },
                Err(error) => Err(error),
            };
            results.push((item, result));
        }
        results
    }

    async fn commit_before_deadline(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        commits: &[DirectCommit<'_>],
        now: i64,
    ) -> Result<Vec<Result<()>>> {
        let now = self.refresh_time(claims, context, now)?;
        let expires_at = context.expires_at.get().min(u64::try_from(claims.exp)?);
        let remaining = expires_at
            .checked_sub(u64::try_from(now)?)
            .filter(|seconds| *seconds > 0)
            .context("direct final SQL authority expired")?;
        let transaction = self
            .db
            .commit_direct_uploads(&context.deployment_id, commits, now);
        let deadline = aos_hub_model::clock::sleep(std::time::Duration::from_secs(remaining));
        futures_util::pin_mut!(transaction, deadline);
        match futures_util::future::select(transaction, deadline).await {
            futures_util::future::Either::Left((outcomes, _)) => Ok(outcomes),
            futures_util::future::Either::Right(((), _)) => {
                anyhow::bail!("direct final SQL outcome unavailable at authority deadline")
            }
        }
    }

    async fn reload_committed(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        session: &DirectSessionRef,
        actor: &DirectActorSlot,
        now: i64,
    ) -> Result<DirectUploadSessionRecord> {
        // Both futures can become ready before a delayed executor polls
        // select. A SQL result never extends reply authority.
        let after_commit = self.refresh_time(claims, context, now)?;
        let committed = self
            .load_owned_for_settlement(context, session, actor)
            .await?;
        self.refresh_time(claims, context, after_commit)?;
        Ok(committed)
    }

    fn refresh_time(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        prior: i64,
    ) -> Result<i64> {
        let now = self.authority.current_time()?;
        ensure!(
            now >= prior,
            "direct qualified mutation clock moved backwards"
        );
        context.validate(
            &context.deployment_id,
            &context.executor_public_origin,
            u64::try_from(now)?,
        )?;
        ensure!(
            claims.iat <= now && now < claims.exp,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Denied,
            }
        );
        Ok(now)
    }

    async fn load_owned(
        &self,
        context: &DirectRequestContext,
        session: &DirectSessionRef,
        actor: &DirectActorSlot,
    ) -> Result<DirectUploadSessionRecord> {
        let record = self
            .db
            .direct_upload_session(&context.deployment_id, &session.session_id)
            .await?
            .context("direct original unavailable")?;
        ensure!(
            record.admission.actor_slot == *actor
                && record.admission.logical_fingerprint == session.logical_fingerprint,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Denied
            }
        );
        Ok(record)
    }

    /// Loads an existing session owned by the same principal for post-permit
    /// commit or abort without failing when the actor's incarnation has bumped.
    async fn load_owned_for_settlement(
        &self,
        context: &DirectRequestContext,
        session: &DirectSessionRef,
        actor: &DirectActorSlot,
    ) -> Result<DirectUploadSessionRecord> {
        let record = self
            .db
            .direct_upload_session(&context.deployment_id, &session.session_id)
            .await?
            .context("direct original unavailable")?;
        ensure!(
            record.admission.actor_slot.kind == actor.kind
                && record.admission.actor_slot.numeric_id == actor.numeric_id
                && record.admission.logical_fingerprint == session.logical_fingerprint,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Denied
            }
        );
        Ok(record)
    }
}

/// One Commit original after independent final verification.
enum FinalCommit {
    /// The exact terminal receipt is already retained.
    Retained(DirectUploadSessionRecord),
    /// Fresh final verification produced the target commit plan.
    Verified {
        session: DirectSessionRef,
        record: DirectUploadSessionRecord,
        guards: Vec<DirectFinalGuardRecord>,
        statements: Vec<aos_hub_db::backend::CheckedStatement>,
    },
}

/// One Authorize item before its prepared baselines, if any, are retained.
type PreparedAuthorization = Result<(DirectUploadSessionRecord, Option<DirectBaselinePreparation>)>;

/// One Authorize item with the permissions it may return.
type Authorization = Result<(
    DirectUploadSessionRecord,
    Vec<DirectDestinationBaselinePermission>,
)>;

/// Retains every prepared Promote baseline of one request together.
///
/// Items validate and look up their receipts concurrently first; retention
/// then runs once for the request, so originals of one publication share a
/// transaction, its dependency locks and its pointer barrier. A refused item
/// keeps its own error without refusing its neighbors. Items without a
/// preparation pass through unchanged. Results keep their input order.
async fn retain_prepared_baselines<S>(
    authority: &dyn DirectUploadAuthority,
    context: &DirectRequestContext,
    results: Vec<(S, PreparedAuthorization)>,
) -> Vec<(S, Authorization)> {
    let outcomes = {
        let items: Vec<_> = results
            .iter()
            .filter_map(|(_, result)| match result {
                Ok((record, Some(preparation))) => Some((record, preparation)),
                _ => None,
            })
            .collect();
        if items.is_empty() {
            Vec::new()
        } else {
            authority.retain_baselines(context, &items).await
        }
    };

    let mut outcomes = outcomes.into_iter();
    results
        .into_iter()
        .map(|(session, result)| {
            let result = match result {
                Ok((record, Some(preparation))) => match outcomes.next() {
                    Some(Ok(())) => Ok((record, preparation.permissions)),
                    Some(Err(error)) => Err(error),
                    None => Err(anyhow::anyhow!("direct baseline SQL outcome absent")),
                },
                Ok((record, None)) => Ok((record, Vec::new())),
                Err(error) => Err(error),
            };
            (session, result)
        })
        .collect()
}

/// Appends one `Admission` (`BeginBatch`) outcome to the logical reply.
///
/// Terminal sessions (`Committed` and `Aborted`) already reached their final
/// logical state and must not trigger Worker staging side effects (`Admit` or
/// `create-stage`), so only their authoritative status is returned.
fn append_admission(
    reply: &mut DirectUploadLogicalReply,
    deployment: &str,
    item_id: &str,
    result: Result<DirectUploadSessionRecord>,
) -> Result<()> {
    match result {
        Ok(record) => {
            let terminal = matches!(
                record.state,
                DirectSessionState::Committed | DirectSessionState::Aborted
            );
            reply.sessions.push(record.status(deployment)?);
            if !terminal {
                reply.admissions.push(record.admission);
            }
        }
        Err(error) => push_error(reply, item_id, &error),
    }
    Ok(())
}

fn append_record(
    reply: &mut DirectUploadLogicalReply,
    deployment: &str,
    item_id: &str,
    result: Result<DirectUploadSessionRecord>,
) -> Result<()> {
    match result {
        Ok(record) => {
            reply.sessions.push(record.status(deployment)?);
            reply.admissions.push(record.admission);
        }
        Err(error) => push_error(reply, item_id, &error),
    }
    Ok(())
}

fn push_error(reply: &mut DirectUploadLogicalReply, item_id: &str, error: &anyhow::Error) {
    let code = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<DirectUploadRefusal>())
        .map_or(DirectItemErrorCode::Unavailable, |refusal| refusal.code);
    reply.errors.push(DirectItemError {
        item_id: item_id.to_owned(),
        code,
    });
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "direct_upload/tests.rs"]
mod tests;
