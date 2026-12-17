//! Supervisor stepping loop, branch scheduling, supplemental oracle evaluation, and savepoints.

use super::*;

pub(super) struct DefaultRunExecution {
    pub(super) observations: Vec<DefaultRunAcceptedObservation>,
    pub(super) branch_request_count: usize,
    pub(super) branch_acceptances: Vec<GuardedCampaignBranchAcceptance>,
    pub(super) exploration_completion: Option<GuardedCampaignExplorationCompletion>,
    pub(super) final_snapshot: CampaignSnapshotId,
    pub(super) state_updates: Vec<CampaignState>,
    pub(super) watch_frames: Vec<GuardedDefaultCampaignWatchFrame>,
    pub(super) savepoint: Option<DefaultRunSavepointCapture>,
    pub(super) resume: Option<DefaultRunResumeProof>,
}

pub(super) struct DefaultRunAcceptedObservation {
    pub(super) id: ObservationId,
    pub(super) virtual_time_ticks: u64,
    pub(super) evidence: QemuAttemptExecutionEvidenceSnapshot,
    pub(super) supplemental_finding: Option<GuardedCampaignSupplementalFinding>,
    pub(super) formal_guidance: Option<crucible_campaign::OracleGuidance>,
    pub(super) formal_oracle_violations: Vec<crucible_session::FormalOracleViolation>,
}

pub(super) struct DefaultRunPendingSavepointCapture {
    pub(super) request: CampaignFactId,
    pub(super) description: SavepointCaptureRequest,
    pub(super) reached: crucible_campaign::ConfigurationId,
    pub(super) reached_content: crucible_campaign::ConfigurationArtifactId,
    pub(super) expected_evidence: QemuAttemptExecutionEvidenceSnapshot,
    pub(super) resume_source_observation: Option<ObservationId>,
}

#[derive(Clone)]
pub(super) struct DefaultRunSavepointCapture {
    pub(super) request: CampaignFactId,
    pub(super) description: SavepointCaptureRequest,
    pub(super) checkpoint: ExactCheckpointId,
    pub(super) reached: crucible_campaign::ConfigurationId,
    pub(super) evidence: QemuAttemptExecutionEvidenceSnapshot,
}

pub(super) struct DefaultRunContext<'a, S> {
    pub(super) repository: &'a Arc<CampaignRepository>,
    pub(super) client: &'a CampaignClient<S>,
    pub(super) execution_evidence: &'a QemuAttemptExecutionEvidence,
    pub(super) principal: &'a CampaignPrincipal,
    pub(super) campaign: &'a CampaignName,
    pub(super) policy: crucible_campaign::CampaignPolicyId,
    pub(super) discovery_stop: &'a StopCondition,
    pub(super) initial_configuration_content: crucible_campaign::ConfigurationArtifactId,
    pub(super) exploration: Option<GuardedCampaignExploration>,
    pub(super) all_candidates: Option<crucible_campaign::CandidateGeneratorSpecId>,
    pub(super) scenario: &'a ScenarioDefForm,
    pub(super) scenario_content: crucible_campaign::ScenarioArtifactId,
    pub(super) executor_store: &'a CampaignExecutorStore,
    pub(super) supplemental_finding_oracle: Option<&'a dyn GuardedCampaignFindingOracle>,
    pub(super) formal_oracle: Option<&'a dyn GuardedCampaignFormalOracleEvaluator>,
    pub(super) formal_planner: Option<SharedFormalGuidedPlanner>,
    pub(super) hot_fork_owner: Option<&'a Arc<hot_fork::CampaignRunHotForkPoolOwner>>,
    pub(super) limits: GuardedCampaignRunLimits,
}

fn decode_observation_configuration<S, E>(
    context: &DefaultRunContext<'_, S>,
    observation: &Observation,
) -> Result<Configuration, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let child = context
        .repository
        .load_configuration_artifact(observation.child_content())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let scenario_artifact = context
        .repository
        .load_scenario_artifact(context.scenario_content)
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let configuration = decode_crucible_configuration_artifact_with_selections(
        context.scenario,
        &scenario_artifact,
        &child,
        context.executor_store,
    )
    .map_err(GuardedDefaultCampaignRunError::Artifact)?;
    if configuration.id().bytes != observation.child().as_hash().as_bytes() {
        return Err(GuardedDefaultCampaignInvariantError::ObservationConfigurationMismatch.into());
    }
    Ok(configuration)
}

fn evaluate_formal_oracle_for_observation<S, E>(
    context: &DefaultRunContext<'_, S>,
    observation: &Observation,
    quantum_index: u64,
    parent_anchor_id: Option<&str>,
    child_anchor_id: Option<&str>,
) -> Result<
    (Option<Configuration>, GuardedCampaignFormalOracleOutcome),
    GuardedDefaultCampaignRunError<E>,
>
where
    E: Error + 'static,
{
    let Some(oracle) = context.formal_oracle else {
        let config = if context.hot_fork_owner.is_some() {
            Some(decode_observation_configuration(context, observation)?)
        } else {
            None
        };
        return Ok((config, GuardedCampaignFormalOracleOutcome::default()));
    };
    let configuration = decode_observation_configuration(context, observation)?;
    let outcome = oracle
        .evaluate_attempt_with_anchor(
            &configuration,
            quantum_index,
            parent_anchor_id,
            child_anchor_id,
        )
        .map_err(GuardedDefaultCampaignRunError::FormalOracle)?;
    Ok((Some(configuration), outcome))
}

fn build_choice_candidates_for_opportunity(
    repository: &CampaignRepository,
    opportunity_id: crucible_campaign::ChoiceOpportunityId,
) -> Vec<crucible_campaign::ChoiceCandidate> {
    let Ok(opportunity) = repository.load_choice_opportunity(opportunity_id) else {
        return Vec::new();
    };
    let Ok(domain) = repository.load_choice_domain(opportunity.domain()) else {
        return Vec::new();
    };
    let decision_kind = String::from("choice_selection");
    let binding_or_node = opportunity_id.content_id().encode();
    let values: Vec<crucible_campaign::ChoiceValue> = match domain {
        crucible_campaign::ChoiceDomain::Boolean(_) => vec![
            crucible_campaign::ChoiceValue::Boolean(false),
            crucible_campaign::ChoiceValue::Boolean(true),
        ],
        crucible_campaign::ChoiceDomain::Discrete(discrete) => discrete
            .alternatives()
            .iter()
            .take(64)
            .map(|(alt_id, _)| crucible_campaign::ChoiceValue::Discrete(*alt_id))
            .collect(),
        crucible_campaign::ChoiceDomain::Integer(_) | crucible_campaign::ChoiceDomain::Group(_) => {
            vec![opportunity.default().clone()]
        }
    };
    values
        .into_iter()
        .map(|value| crucible_campaign::ChoiceCandidate {
            decision_kind: decision_kind.clone(),
            binding_or_node: binding_or_node.clone(),
            candidate_value: crucible_campaign::choice_value_wire_label(&value),
        })
        .collect()
}

fn evaluate_supplemental_finding<S, E>(
    context: &DefaultRunContext<'_, S>,
    observation: &Observation,
) -> Result<Option<GuardedCampaignSupplementalFinding>, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let Some(oracle) = context.supplemental_finding_oracle else {
        return Ok(None);
    };
    let configuration = decode_observation_configuration(context, observation)?;
    let evaluation = oracle
        .evaluate(&configuration)
        .map_err(GuardedDefaultCampaignRunError::SupplementalFinding)?;
    let Some(evaluation) = evaluation else {
        return Ok(None);
    };
    let source = oracle.source().content_id();
    let properties = context
        .repository
        .load_property_verdict_set(observation.properties())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let Some(property) = properties.properties().get(evaluation.property()) else {
        return Err(
            GuardedDefaultCampaignInvariantError::SupplementalFindingEvidenceMismatch.into(),
        );
    };
    if property.verdict() != PropertyVerdict::Failed || !property.evidence().contains(&source) {
        return Err(
            GuardedDefaultCampaignInvariantError::SupplementalFindingEvidenceMismatch.into(),
        );
    }
    Ok(Some(GuardedCampaignSupplementalFinding {
        source: oracle.source().identity(),
        fingerprint: evaluation.fingerprint(),
        property: evaluation.property().to_owned(),
    }))
}

pub(super) fn drive_default_campaign<R, S>(
    context: DefaultRunContext<'_, S>,
    mut state_updates: Vec<CampaignState>,
    mut watch_frames: Vec<GuardedDefaultCampaignWatchFrame>,
    collect_watch_frames: bool,
    capture_reached_stop: bool,
    resume_source: Option<&GuardedDefaultCampaignResumeSource>,
    supervisor: &mut CampaignSupervisor<DefaultPlannerService, DefaultExecutorService<R>>,
) -> Result<DefaultRunExecution, GuardedDefaultCampaignRunError<R::Error>>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
    S: crucible_campaign::CampaignService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    let mut observations = Vec::new();
    let mut branch_request_count = 0usize;
    let mut branch_acceptances = Vec::new();
    let mut planner_no_work_snapshot = None;
    let mut exploration_completion = None;
    let mut pending_capture: Option<DefaultRunPendingSavepointCapture> = None;
    let mut resume_progress = resume_source.map(|_| DefaultRunResumeProgress::AwaitingSource);
    let mut objective_evaluation_cursor = None;
    if let Some(oracle) = context.formal_oracle {
        oracle.clear_trace_sink();
    }
    if let Some(hot_fork_owner) = context.hot_fork_owner {
        hot_fork_owner.clear_attempt_anchor_context();
    }
    for supervisor_iteration in 0..context.limits.max_supervisor_steps {
        if crate::publish_next_objective_evaluation(
            context.repository,
            context.campaign.as_str(),
            &mut objective_evaluation_cursor,
        )
        .map_err(GuardedDefaultCampaignRunError::Objective)?
        {
            continue;
        }
        if pending_capture.is_none() {
            if let Some(oracle) = context.formal_oracle {
                oracle.clear_trace_sink();
            }
            if let Some(hot_fork_owner) = context.hot_fork_owner {
                hot_fork_owner.clear_attempt_anchor_context();
            }
        }
        let supervisor_result = supervisor.step();
        let outcome = supervisor_result
            .map_err(|error| GuardedDefaultCampaignSupervisorError(Box::new(error)))
            .map_err(GuardedDefaultCampaignRunError::Supervisor)?;
        if let CampaignSupervisorStepOutcome::Planner(planner_outcome) = &outcome {
            planner_no_work_snapshot = match planner_outcome {
                CampaignPlannerStepOutcome::Advanced {
                    result,
                    disposition: PlannerDisposition::NoWork,
                } => Some(result.new_snapshot),
                CampaignPlannerStepOutcome::Settled {
                    snapshot,
                    disposition: PlannerDisposition::NoWork,
                    ..
                } => Some(*snapshot),
                CampaignPlannerStepOutcome::BudgetBlocked { snapshot, .. } => {
                    exploration_completion =
                        Some(GuardedCampaignExplorationCompletion::AttemptBudget);
                    Some(*snapshot)
                }
                CampaignPlannerStepOutcome::Inactive { .. }
                | CampaignPlannerStepOutcome::Superseded { .. }
                | CampaignPlannerStepOutcome::Advanced { .. }
                | CampaignPlannerStepOutcome::Settled { .. } => None,
            };
            continue;
        }
        let CampaignSupervisorStepOutcome::Executor { outcome, .. } = outcome else {
            continue;
        };
        if context.exploration.is_some()
            && let CampaignExecutorStepOutcome::Idle { snapshot } = &outcome
            && Some(*snapshot) == planner_no_work_snapshot
        {
            let evidence = context
                .execution_evidence
                .snapshot()
                .map_err(GuardedDefaultCampaignRunError::Evidence)?;
            let final_snapshot = complete_default_campaign(
                &context,
                *snapshot,
                supervisor_iteration,
                &mut state_updates,
            )?;
            if collect_watch_frames {
                watch_frames.push(campaign_watch_frame(
                    context.repository,
                    context.campaign,
                    final_snapshot,
                    &evidence,
                    None,
                )?);
            }
            return Ok(DefaultRunExecution {
                observations,
                branch_request_count,
                branch_acceptances,
                exploration_completion: Some(
                    exploration_completion
                        .unwrap_or(GuardedCampaignExplorationCompletion::Exhausted),
                ),
                final_snapshot,
                state_updates,
                watch_frames,
                savepoint: None,
                resume: None,
            });
        }

        if let CampaignExecutorStepOutcome::CaptureResolved {
            result,
            attempt,
            checkpoint,
            ..
        } = outcome
        {
            let pending = pending_capture
                .take()
                .ok_or(GuardedDefaultCampaignInvariantError::SavepointCaptureMismatch)?;
            let evidence = context
                .execution_evidence
                .snapshot()
                .map_err(GuardedDefaultCampaignRunError::Evidence)?;
            if result.request != pending.request
                || result.outcome != SavepointCaptureOutcome::Ready
                || attempt != pending.description.attempt
                || evidence != pending.expected_evidence
            {
                return Err(GuardedDefaultCampaignInvariantError::SavepointEvidenceMismatch.into());
            }
            let checkpoint =
                checkpoint.ok_or(GuardedDefaultCampaignInvariantError::SavepointCaptureMismatch)?;
            let resume_source_observation = pending.resume_source_observation;
            let reached_content = pending.reached_content;
            let savepoint = DefaultRunSavepointCapture {
                request: pending.request,
                description: pending.description,
                checkpoint,
                reached: pending.reached,
                evidence: evidence.clone(),
            };
            if let Some(source_observation) = resume_source_observation {
                if !matches!(resume_progress, Some(DefaultRunResumeProgress::Capturing)) {
                    return Err(
                        GuardedDefaultCampaignInvariantError::ResumeContinuationMismatch.into(),
                    );
                }
                let source = resume_source
                    .ok_or(GuardedDefaultCampaignInvariantError::MissingResumeProof)?;
                let ready = context
                    .repository
                    .savepoint_capture_resolution_at(result.new_snapshot, savepoint.request)
                    .map_err(GuardedDefaultCampaignRunError::Repository)?
                    .ok_or(GuardedDefaultCampaignInvariantError::SavepointCaptureMismatch)?;
                if ready.request != savepoint.request
                    || ready.outcome != SavepointCaptureOutcome::Ready
                {
                    return Err(
                        GuardedDefaultCampaignInvariantError::ResumeContinuationMismatch.into(),
                    );
                }
                let ready_id = CampaignFact::SavepointCaptureResolved(ready)
                    .id()
                    .map_err(GuardedDefaultCampaignRunError::Codec)?;
                if source.capture_only {
                    let proof = DefaultRunResumeProof {
                        source_checkpoint: source.checkpoint.id,
                        source_configuration: savepoint.reached,
                        source_frontier: source.checkpoint.virtual_time,
                        source_observation,
                        source_evidence: evidence.clone(),
                        source_capture: Some(savepoint),
                        ready_snapshot: None,
                        ready: None,
                        selection: None,
                        continuation: None,
                    };
                    let final_snapshot = complete_default_campaign(
                        &context,
                        result.new_snapshot,
                        supervisor_iteration,
                        &mut state_updates,
                    )?;
                    if collect_watch_frames {
                        watch_frames.push(campaign_watch_frame(
                            context.repository,
                            context.campaign,
                            final_snapshot,
                            &evidence,
                            None,
                        )?);
                    }
                    return Ok(DefaultRunExecution {
                        observations,
                        branch_request_count,
                        branch_acceptances,
                        exploration_completion: None,
                        final_snapshot,
                        state_updates,
                        watch_frames,
                        savepoint: None,
                        resume: Some(proof),
                    });
                }
                let origin = context
                    .repository
                    .load_attempt(savepoint.description.attempt)
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                let continuation_start = AttemptStart::AfterAttempt {
                    origin: savepoint.description.attempt,
                    reached: reached_content,
                };
                let continuation =
                    Attempt::new(continuation_start, origin.path(), source.final_stop.clone())
                        .map_err(GuardedDefaultCampaignRunError::Codec)?;
                let continuation_id = continuation
                    .id()
                    .map_err(GuardedDefaultCampaignRunError::Codec)?;
                let source_content = source_observation.content_id().encode();
                let selection = SavepointContinuationSelection {
                    command: CampaignCommandId::from_hash(CampaignHash::derive(
                        "crucible.daemon.guarded-campaign-resume-continuation.v1",
                        source_content.as_bytes(),
                    )),
                    expected_snapshot: result.new_snapshot,
                    request: savepoint.request,
                    ready: ready_id,
                    continuation: continuation_id,
                };
                let selected = context
                    .repository
                    .select_savepoint_continuation(
                        context.campaign.as_str(),
                        &selection,
                        &continuation,
                    )
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                if selected.continuation != continuation_id
                    || selected.prior_snapshot != result.new_snapshot
                    || selected.source != selected.selection
                {
                    return Err(
                        GuardedDefaultCampaignInvariantError::ResumeContinuationMismatch.into(),
                    );
                }
                if collect_watch_frames {
                    watch_frames.push(campaign_watch_frame(
                        context.repository,
                        context.campaign,
                        selected.new_snapshot,
                        &evidence,
                        None,
                    )?);
                }
                resume_progress = Some(DefaultRunResumeProgress::Continuing(Box::new(
                    DefaultRunResumeProof {
                        source_checkpoint: source.checkpoint.id,
                        source_configuration: savepoint.reached,
                        source_frontier: source.checkpoint.virtual_time,
                        source_observation,
                        source_evidence: evidence.clone(),
                        source_capture: Some(savepoint),
                        ready_snapshot: Some(result.new_snapshot),
                        ready: Some(ready_id),
                        selection: Some(selected.selection),
                        continuation: Some(continuation_id),
                    },
                )));
                continue;
            }

            let final_snapshot = complete_default_campaign(
                &context,
                result.new_snapshot,
                supervisor_iteration,
                &mut state_updates,
            )?;
            if collect_watch_frames {
                watch_frames.push(campaign_watch_frame(
                    context.repository,
                    context.campaign,
                    final_snapshot,
                    &evidence,
                    None,
                )?);
            }
            return Ok(DefaultRunExecution {
                observations,
                branch_request_count,
                branch_acceptances,
                exploration_completion: None,
                final_snapshot,
                state_updates,
                watch_frames,
                savepoint: Some(savepoint),
                resume: None,
            });
        }

        if pending_capture.is_some()
            && matches!(
                outcome,
                CampaignExecutorStepOutcome::CaptureAlreadyResolved { .. }
                    | CampaignExecutorStepOutcome::CaptureBlocked { .. }
                    | CampaignExecutorStepOutcome::CaptureUnexpectedCompletion { .. }
            )
        {
            return Err(GuardedDefaultCampaignInvariantError::SavepointCaptureMismatch.into());
        }

        let CampaignExecutorStepOutcome::Incorporated(result) = outcome else {
            continue;
        };
        let snapshot = result.final_snapshot();
        let observation_id = result.observation_result().observation;
        let execution_boundary = context
            .execution_evidence
            .snapshot()
            .map_err(GuardedDefaultCampaignRunError::Evidence)?;
        let virtual_time_ticks = execution_boundary.frontier().ticks;
        let observation = context
            .repository
            .load_observation(observation_id)
            .map_err(GuardedDefaultCampaignRunError::Repository)?;
        let supplemental_finding = evaluate_supplemental_finding(&context, &observation)?;
        let has_supplemental_finding = supplemental_finding.is_some();
        let parent_anchor_id = context
            .hot_fork_owner
            .and_then(|owner| owner.take_last_fork_parent_anchor());
        let child_anchor_id = context
            .hot_fork_owner
            .and_then(|owner| owner.take_last_promoted_anchor());
        let (decoded_config, formal_outcome) = evaluate_formal_oracle_for_observation(
            &context,
            &observation,
            execution_boundary.quanta(),
            parent_anchor_id.as_deref(),
            child_anchor_id.as_deref(),
        )?;
        let has_formal_oracle_finding = !formal_outcome.violations.is_empty()
            && context.formal_oracle.is_some_and(|oracle| {
                matches!(
                    oracle.mode(),
                    crucible_session::FormalOracleMode::FailClosed
                        | crucible_session::FormalOracleMode::Break
                )
            });
        let formal_branch_guidance = formal_outcome
            .guidance
            .as_ref()
            .zip(context.formal_planner.as_ref())
            .map(|(guidance, planner)| planner.record_observation_guidance(guidance));
        if let (Some(hot_fork_owner), Some(configuration)) =
            (context.hot_fork_owner, decoded_config.as_ref())
        {
            let is_novel_abstract_state = formal_branch_guidance.as_ref().is_some_and(|(bp, _)| {
                !bp.guidance.abstract_state_key.is_empty() && bp.prior_abstract_visits == 0
            });
            let anchor_score = formal_outcome.guidance.as_ref().map_or_else(
                crucible_campaign::HotForkAnchorScore::default,
                |guidance| {
                    crucible_campaign::HotForkAnchorScore::from_guidance(
                        guidance,
                        is_novel_abstract_state,
                    )
                },
            );
            let evicted =
                hot_fork_owner.apply_anchor_score_and_trim(configuration.id(), anchor_score);
            if let Some(oracle) = context.formal_oracle {
                for evicted_id in &evicted {
                    oracle.drop_anchor_checkpoint(evicted_id);
                }
            }
        }
        observations.push(DefaultRunAcceptedObservation {
            id: observation_id,
            virtual_time_ticks,
            evidence: execution_boundary.clone(),
            supplemental_finding,
            formal_guidance: formal_outcome.guidance,
            formal_oracle_violations: formal_outcome.violations,
        });
        if collect_watch_frames {
            watch_frames.push(campaign_watch_frame(
                context.repository,
                context.campaign,
                snapshot,
                &execution_boundary,
                Some(observation_id),
            )?);
        }

        if matches!(
            resume_progress,
            Some(DefaultRunResumeProgress::AwaitingSource)
        ) {
            let source =
                resume_source.ok_or(GuardedDefaultCampaignInvariantError::MissingResumeProof)?;
            let expected_configuration = crucible_campaign::ConfigurationId::from_hash(
                CampaignHash::from_bytes(source.checkpoint.configuration.bytes),
            );
            if observation.child() != expected_configuration
                || observation.child_content() != context.initial_configuration_content
            {
                return Err(
                    GuardedDefaultCampaignInvariantError::ResumeSourceObservationMismatch.into(),
                );
            }
            if execution_boundary.frontier() != source.checkpoint.virtual_time {
                return Err(
                    GuardedDefaultCampaignInvariantError::ResumeSourceBoundaryMismatch.into(),
                );
            }
            if let Some(expected) = source.source_observation_proof.as_ref()
                && !matches!(
                    observation.stop(),
                    StopOutcome::ObservationReached(actual) if actual.as_ref() == expected
                )
            {
                return Err(
                    GuardedDefaultCampaignInvariantError::ResumeSourceObservationMismatch.into(),
                );
            }
            if let Some(expected) = source.source_observation_evidence.as_ref() {
                let actual = load_observation_stop_evidence(context.repository, &observation)?
                    .ok_or(GuardedDefaultCampaignInvariantError::ResumeSourceEvidenceMismatch)?;
                let StopOutcome::ObservationReached(proof) = observation.stop() else {
                    return Err(
                        GuardedDefaultCampaignInvariantError::ResumeSourceEvidenceMismatch.into(),
                    );
                };
                actual
                    .verify_observation_stop_proof(proof)
                    .map_err(GuardedDefaultCampaignRunError::Measurement)?;
                if &actual != expected {
                    return Err(
                        GuardedDefaultCampaignInvariantError::ResumeSourceEvidenceMismatch.into(),
                    );
                }
            }

            if observation.stop().reaches(context.discovery_stop) {
                pending_capture = Some(request_default_savepoint_capture(
                    &context,
                    snapshot,
                    DefaultRunSavepointCaptureInput {
                        observation_id,
                        observation: &observation,
                        stop: context.discovery_stop,
                        reason: "guarded campaign resume source",
                        expected_evidence: execution_boundary,
                        resume_source_observation: Some(observation_id),
                    },
                )?);
                resume_progress = Some(DefaultRunResumeProgress::Capturing);
                continue;
            }
            if matches!(
                observation.stop(),
                StopOutcome::Reached(_) | StopOutcome::BoundedPrimaryReached { .. }
            ) {
                return Err(
                    GuardedDefaultCampaignInvariantError::ResumeSourceStopNotReached.into(),
                );
            }

            let proof = DefaultRunResumeProof {
                source_checkpoint: source.checkpoint.id,
                source_configuration: expected_configuration,
                source_frontier: source.checkpoint.virtual_time,
                source_observation: observation_id,
                source_evidence: execution_boundary.clone(),
                source_capture: None,
                ready_snapshot: None,
                ready: None,
                selection: None,
                continuation: None,
            };
            let final_snapshot = complete_default_campaign(
                &context,
                snapshot,
                supervisor_iteration,
                &mut state_updates,
            )?;
            if collect_watch_frames {
                watch_frames.push(campaign_watch_frame(
                    context.repository,
                    context.campaign,
                    final_snapshot,
                    &execution_boundary,
                    None,
                )?);
            }
            return Ok(DefaultRunExecution {
                observations,
                branch_request_count,
                branch_acceptances,
                exploration_completion: None,
                final_snapshot,
                state_updates,
                watch_frames,
                savepoint: None,
                resume: Some(proof),
            });
        }

        let resume_final_stop_reached =
            resume_source
                .zip(resume_progress.as_ref())
                .is_some_and(|(source, progress)| {
                    matches!(progress, DefaultRunResumeProgress::Continuing(_))
                        && observation.stop().reaches(&source.final_stop)
                });
        if let Some(exploration) = context.exploration
            && exploration.stop_on_finding()
            && (has_supplemental_finding
                || has_formal_oracle_finding
                || observation_has_finding(context.repository, &observation)?)
        {
            let final_snapshot = complete_default_campaign(
                &context,
                snapshot,
                supervisor_iteration,
                &mut state_updates,
            )?;
            if collect_watch_frames {
                watch_frames.push(campaign_watch_frame(
                    context.repository,
                    context.campaign,
                    final_snapshot,
                    &execution_boundary,
                    None,
                )?);
            }
            return Ok(DefaultRunExecution {
                observations,
                branch_request_count,
                branch_acceptances,
                exploration_completion: Some(GuardedCampaignExplorationCompletion::Finding),
                final_snapshot,
                state_updates,
                watch_frames,
                savepoint: None,
                resume: None,
            });
        }
        if observation.stop().reached_next_choice() && !resume_final_stop_reached {
            if let Some(exploration) = context.exploration {
                if formal_branch_guidance
                    .as_ref()
                    .is_some_and(|(_, decision)| decision.is_pruned())
                {
                    planner_no_work_snapshot = None;
                    continue;
                }
                let all_candidates = context
                    .all_candidates
                    .ok_or(GuardedDefaultCampaignInvariantError::MissingChoice)?;
                let mut expected_snapshot = snapshot;
                for opportunity in observation.discovered_choices() {
                    match exploration_branch_request(
                        context.repository,
                        exploration,
                        all_candidates,
                        observation_id,
                        &observation,
                        *opportunity,
                    )? {
                        ExplorationBranchDecision::Request {
                            request: branch,
                            exhausts_domain,
                        } => {
                            if let (Some((bp_guidance, _)), Some(planner)) = (
                                formal_branch_guidance.as_ref(),
                                context.formal_planner.as_ref(),
                            ) {
                                planner.register_branch_point_guidance(
                                    branch.branch_point(),
                                    bp_guidance.clone(),
                                );
                            }
                            if let (Some(oracle), Some(planner)) =
                                (context.formal_oracle, context.formal_planner.as_ref())
                            {
                                let candidates = build_choice_candidates_for_opportunity(
                                    context.repository,
                                    *opportunity,
                                );
                                if !candidates.is_empty() {
                                    let scored = oracle
                                        .score_choices(&candidates)
                                        .map_err(GuardedDefaultCampaignRunError::FormalOracle)?;
                                    planner.register_scored_choices(branch.branch_point(), scored);
                                }
                            }
                            let submission = SubmitCampaignBranchRequest::new(
                                context.principal.clone(),
                                context.campaign.clone(),
                                expected_snapshot,
                                *branch,
                            )
                            .map_err(GuardedDefaultCampaignRunError::Codec)?;
                            let response = context
                                .client
                                .submit_branch_request(&submission)
                                .map_err(GuardedDefaultCampaignRunError::Service)?;
                            expected_snapshot = response.new_snapshot();
                            branch_acceptances.push(
                                GuardedCampaignBranchAcceptance::from_response(
                                    observation_id,
                                    &response,
                                    exhausts_domain,
                                ),
                            );
                            if !exhausts_domain && exploration_completion.is_none() {
                                exploration_completion =
                                    Some(GuardedCampaignExplorationCompletion::AttemptBudget);
                            }
                            branch_request_count += 1;
                        }
                        ExplorationBranchDecision::DepthBound => {
                            exploration_completion =
                                Some(GuardedCampaignExplorationCompletion::DepthBound);
                            break;
                        }
                    }
                }
                planner_no_work_snapshot = None;
                continue;
            }
            let opportunity_id = observation
                .discovered_choices()
                .iter()
                .next()
                .copied()
                .ok_or(GuardedDefaultCampaignInvariantError::MissingChoice)?;
            if u64::try_from(branch_request_count).unwrap_or(u64::MAX) >= context.limits.max_choices
            {
                return Err(GuardedDefaultCampaignInvariantError::ChoiceLimit.into());
            }
            let opportunity = context
                .repository
                .load_choice_opportunity(opportunity_id)
                .map_err(GuardedDefaultCampaignRunError::Repository)?;
            let continuation_stop = resume_source
                .filter(|_| {
                    matches!(
                        resume_progress,
                        Some(DefaultRunResumeProgress::Continuing(_))
                    )
                })
                .map(|source| source.final_stop.clone())
                .unwrap_or_else(|| {
                    default_choice_continuation_stop(capture_reached_stop, context.discovery_stop)
                });
            let branch = BranchRequest::new(
                BranchRequest::identity(
                    opportunity.branch_point_id(observation.child()),
                    observation.child_content(),
                    opportunity_id,
                    opportunity.domain(),
                ),
                CandidateSource::finite(BTreeSet::from([opportunity.default().clone()]))
                    .map_err(GuardedDefaultCampaignRunError::Codec)?,
                BranchRequestCause::ScenarioDefault(context.policy),
                BranchBudget::new(1, 1).map_err(GuardedDefaultCampaignRunError::Codec)?,
                continuation_stop,
            )
            .map_err(GuardedDefaultCampaignRunError::Codec)?;
            let submission = SubmitCampaignBranchRequest::new(
                context.principal.clone(),
                context.campaign.clone(),
                snapshot,
                branch,
            )
            .map_err(GuardedDefaultCampaignRunError::Codec)?;
            context
                .client
                .submit_branch_request(&submission)
                .map_err(GuardedDefaultCampaignRunError::Service)?;
            branch_request_count += 1;
            continue;
        }

        if context.exploration.is_some() {
            planner_no_work_snapshot = None;
            continue;
        }

        if capture_reached_stop {
            if !observation.stop().reaches(context.discovery_stop) {
                return Err(GuardedDefaultCampaignInvariantError::SavepointStopNotReached.into());
            }
            if pending_capture.is_some() {
                return Err(GuardedDefaultCampaignInvariantError::DuplicateSavepointCapture.into());
            }

            pending_capture = Some(request_default_savepoint_capture(
                &context,
                snapshot,
                DefaultRunSavepointCaptureInput {
                    observation_id,
                    observation: &observation,
                    stop: context.discovery_stop,
                    reason: "campaign virtual-time save",
                    expected_evidence: execution_boundary,
                    resume_source_observation: None,
                },
            )?);
            continue;
        }

        let final_snapshot = complete_default_campaign(
            &context,
            snapshot,
            supervisor_iteration,
            &mut state_updates,
        )?;
        if collect_watch_frames {
            watch_frames.push(campaign_watch_frame(
                context.repository,
                context.campaign,
                final_snapshot,
                &execution_boundary,
                None,
            )?);
        }
        let resume = match resume_progress.take() {
            Some(DefaultRunResumeProgress::Continuing(proof)) => Some(*proof),
            Some(
                DefaultRunResumeProgress::AwaitingSource | DefaultRunResumeProgress::Capturing,
            ) => {
                return Err(GuardedDefaultCampaignInvariantError::MissingResumeProof.into());
            }
            None => None,
        };
        return Ok(DefaultRunExecution {
            observations,
            branch_request_count,
            branch_acceptances,
            exploration_completion: None,
            final_snapshot,
            state_updates,
            watch_frames,
            savepoint: None,
            resume,
        });
    }
    Err(GuardedDefaultCampaignInvariantError::SupervisorStepLimit.into())
}

pub(super) fn default_choice_continuation_stop(
    capture_reached_stop: bool,
    discovery_stop: &StopCondition,
) -> StopCondition {
    if capture_reached_stop {
        discovery_stop.clone()
    } else {
        StopCondition::NextChoice
    }
}

struct DefaultRunSavepointCaptureInput<'a> {
    observation_id: ObservationId,
    observation: &'a Observation,
    stop: &'a StopCondition,
    reason: &'a str,
    expected_evidence: QemuAttemptExecutionEvidenceSnapshot,
    resume_source_observation: Option<ObservationId>,
}

fn request_default_savepoint_capture<S, E>(
    context: &DefaultRunContext<'_, S>,
    snapshot: CampaignSnapshotId,
    input: DefaultRunSavepointCaptureInput<'_>,
) -> Result<DefaultRunPendingSavepointCapture, GuardedDefaultCampaignRunError<E>>
where
    S: crucible_campaign::CampaignService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
    E: Error + 'static,
{
    let DefaultRunSavepointCaptureInput {
        observation_id,
        observation,
        stop,
        reason,
        expected_evidence,
        resume_source_observation,
    } = input;
    let attempt = context
        .repository
        .load_attempt(observation.attempt())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    if attempt.stop() != stop {
        return Err(GuardedDefaultCampaignInvariantError::SavepointCaptureMismatch.into());
    }
    let starting_configuration = match attempt.start() {
        AttemptStart::Discover { configuration } => configuration,
        AttemptStart::Branch { parent, .. } => parent,
        AttemptStart::AfterAttempt { reached, .. } => reached,
    };
    let starting_artifact = context
        .repository
        .load_configuration_artifact(starting_configuration)
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let observation_content = observation_id.content_id().encode();
    let command = CampaignCommandId::from_hash(CampaignHash::derive(
        "crucible.daemon.guarded-campaign-run-savepoint-capture.v1",
        observation_content.as_bytes(),
    ));
    let description = SavepointCaptureRequest::new(
        command,
        snapshot,
        observation.attempt(),
        starting_configuration,
        starting_artifact.configuration(),
        stop.clone(),
        reason,
    )
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    let requested = context
        .repository
        .request_savepoint_capture(context.campaign.as_str(), &description)
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    Ok(DefaultRunPendingSavepointCapture {
        request: requested.request,
        description,
        reached: observation.child(),
        reached_content: observation.child_content(),
        expected_evidence,
        resume_source_observation,
    })
}
