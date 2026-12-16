//! Campaign completion, watch-frame, and retained-evidence materialization.

use super::*;

pub(super) fn complete_default_campaign<S, E>(
    context: &DefaultRunContext<'_, S>,
    snapshot: CampaignSnapshotId,
    supervisor_iteration: usize,
    state_updates: &mut Vec<CampaignState>,
) -> Result<CampaignSnapshotId, GuardedDefaultCampaignRunError<E>>
where
    S: crucible_campaign::CampaignService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
    E: Error + 'static,
{
    let command_ordinal = 2_u64
        .checked_add(
            u64::try_from(supervisor_iteration)
                .map_err(|_| GuardedDefaultCampaignInvariantError::CommandOrdinalOverflow)?,
        )
        .ok_or(GuardedDefaultCampaignInvariantError::CommandOrdinalOverflow)?;
    let final_snapshot = apply_campaign_control(
        context.client,
        context.principal,
        context.campaign,
        snapshot,
        command_ordinal,
        CampaignControlAction::Complete,
    )?;
    state_updates.push(
        context
            .repository
            .state(context.campaign.as_str())
            .map_err(GuardedDefaultCampaignRunError::Repository)?,
    );
    Ok(final_snapshot)
}

pub(super) fn campaign_watch_frame<E>(
    repository: &CampaignRepository,
    campaign: &CampaignName,
    snapshot: CampaignSnapshotId,
    evidence: &QemuAttemptExecutionEvidenceSnapshot,
    observation: Option<ObservationId>,
) -> Result<GuardedDefaultCampaignWatchFrame, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let state = repository
        .state_at_snapshot(snapshot)
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    Ok(GuardedDefaultCampaignWatchFrame {
        campaign: campaign.clone(),
        snapshot,
        state,
        frontier: evidence.frontier(),
        quanta: evidence.quanta(),
        observation,
    })
}

pub(super) fn materialize_result<E>(
    repository: &Arc<CampaignRepository>,
    campaign: CampaignName,
    execution: DefaultRunExecution,
    finding_export: GuardedCampaignFindingExport,
    checkpoints: Option<&ExactCheckpointStore>,
    resume_source: Option<&GuardedDefaultCampaignResumeSource>,
    virtual_time_ceiling_ticks: u64,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let head = repository
        .head(campaign.as_str())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let lineage = repository
        .load_lineage(head.snapshot().lineage())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let scenario_artifact = repository
        .load_scenario_artifact(lineage.scenario_content())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let scenario = crate::decode_crucible_scenario_artifact(&scenario_artifact)
        .map_err(GuardedDefaultCampaignRunError::Artifact)?;
    let store = CampaignExecutorStore::new(Arc::clone(repository));
    let mut observations = Vec::new();
    observations
        .try_reserve(execution.observations.len())
        .map_err(GuardedDefaultCampaignRunError::Allocation)?;
    let observation_count = execution.observations.len();
    let terminal_execution_evidence = execution
        .observations
        .last()
        .map(|accepted| accepted.evidence.clone())
        .ok_or(GuardedDefaultCampaignInvariantError::MissingTerminalObservation)?;
    let mut terminal_configuration = None;
    for (index, accepted) in execution.observations.into_iter().enumerate() {
        let observation = repository
            .load_observation(accepted.id)
            .map_err(GuardedDefaultCampaignRunError::Repository)?;
        let child = repository
            .load_configuration_artifact(observation.child_content())
            .map_err(GuardedDefaultCampaignRunError::Repository)?;
        let configuration = decode_crucible_configuration_artifact_with_selections(
            &scenario,
            &scenario_artifact,
            &child,
            &store,
        )
        .map_err(GuardedDefaultCampaignRunError::Artifact)?;
        let properties = repository
            .load_property_verdict_set(observation.properties())
            .map_err(GuardedDefaultCampaignRunError::Repository)?;
        let coverage = repository
            .load_coverage_projection(observation.coverage())
            .map_err(GuardedDefaultCampaignRunError::Repository)?;
        let replay_closure =
            GuardedCampaignReplayClosure::collect(&store, &scenario, &configuration.schedule)
                .map_err(GuardedDefaultCampaignRunError::ReplayClosure)?;
        let observation_evidence = load_observation_stop_evidence(repository, &observation)?;
        let timeout = authenticated_timeout_evidence(
            repository,
            accepted.id,
            &observation,
            &accepted.evidence,
            virtual_time_ceiling_ticks,
        )?;
        if index + 1 == observation_count {
            terminal_configuration = Some(configuration.clone());
        }
        observations.push(GuardedDefaultCampaignObservation {
            id: accepted.id,
            observation,
            virtual_time_ticks: accepted.virtual_time_ticks,
            configuration,
            properties,
            coverage,
            evidence: accepted.evidence,
            observation_evidence,
            replay_closure,
            supplemental_finding: accepted.supplemental_finding,
            formal_guidance: accepted.formal_guidance,
            formal_oracle_violations: accepted.formal_oracle_violations,
            timeout,
        });
    }
    let terminal = observations
        .last()
        .cloned()
        .ok_or(GuardedDefaultCampaignInvariantError::MissingTerminalObservation)?;
    let terminal_configuration = terminal_configuration
        .ok_or(GuardedDefaultCampaignInvariantError::MissingTerminalObservation)?;
    let (savepoint, evidence) = match execution.savepoint {
        Some(capture) => {
            let checkpoints =
                checkpoints.ok_or(GuardedDefaultCampaignInvariantError::MissingSavepointCapture)?;
            let request = repository
                .savepoint_capture_request_at(execution.final_snapshot, capture.request)
                .map_err(GuardedDefaultCampaignRunError::Repository)?
                .ok_or(GuardedDefaultCampaignInvariantError::MissingSavepointCapture)?;
            let resolution = repository
                .savepoint_capture_resolution_at(execution.final_snapshot, capture.request)
                .map_err(GuardedDefaultCampaignRunError::Repository)?
                .ok_or(GuardedDefaultCampaignInvariantError::MissingSavepointCapture)?;
            let attempt = repository
                .load_attempt(capture.description.attempt)
                .map_err(GuardedDefaultCampaignRunError::Repository)?;
            if request != capture.description
                || resolution.request != capture.request
                || resolution.outcome != SavepointCaptureOutcome::Ready
                || attempt.stop() != &capture.description.stop
                || capture.description.attempt != terminal.observation.attempt()
                || capture.reached != terminal.observation.child()
                || capture.evidence != terminal_execution_evidence
            {
                return Err(GuardedDefaultCampaignInvariantError::SavepointCaptureMismatch.into());
            }

            let checkpoint = checkpoints
                .load_attempt_checkpoint(capture.checkpoint)
                .map_err(GuardedDefaultCampaignRunError::ExactCheckpoint)?;
            if checkpoint.root() != capture.checkpoint
                || checkpoint.scenario().bytes != lineage.scenario().as_hash().as_bytes()
                || checkpoint.configuration().bytes
                    != terminal.observation.child().as_hash().as_bytes()
                || !capture_evidence_reaches_stop(&capture.evidence, &capture.description.stop)
            {
                return Err(
                    GuardedDefaultCampaignInvariantError::SavepointCheckpointMismatch.into(),
                );
            }

            let evidence = capture.evidence.clone();
            let savepoint = GuardedDefaultCampaignSavepoint {
                request: capture.request,
                attempt: capture.description.attempt,
                checkpoint: capture.checkpoint,
                configuration: capture.reached,
                stop: capture.description.stop,
                evidence: capture.evidence,
            };
            (Some(savepoint), evidence)
        }
        None => {
            if checkpoints.is_some() && resume_source.is_none() {
                return Err(GuardedDefaultCampaignInvariantError::MissingSavepointCapture.into());
            }
            (None, terminal_execution_evidence)
        }
    };
    let resume = materialize_resume_proof(ResumeProofMaterialization {
        repository,
        final_snapshot: execution.final_snapshot,
        lineage: &lineage,
        observations: &observations,
        terminal: &terminal,
        terminal_evidence: &evidence,
        proof: execution.resume,
        source: resume_source,
    })?;
    let replay_closure =
        GuardedCampaignReplayClosure::collect(&store, &scenario, &terminal_configuration.schedule)
            .map_err(GuardedDefaultCampaignRunError::ReplayClosure)?;
    Ok(GuardedDefaultCampaignRun {
        campaign,
        final_snapshot: execution.final_snapshot,
        finding_export,
        observations,
        terminal,
        terminal_configuration,
        branch_request_count: execution.branch_request_count,
        branch_acceptances: execution.branch_acceptances,
        exploration_completion: execution.exploration_completion,
        state_updates: execution.state_updates,
        watch_frames: execution.watch_frames,
        evidence,
        replay_closure,
        savepoint,
        resume,
    })
}

pub(super) fn load_observation_stop_evidence<E>(
    repository: &Arc<CampaignRepository>,
    observation: &Observation,
) -> Result<Option<CrucibleMeasurementReplayEvidence>, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let StopOutcome::ObservationReached(proof) = observation.stop() else {
        return Ok(None);
    };
    let store = CampaignExecutorStore::new(Arc::clone(repository));
    let measurements = repository
        .load_measurement_set(observation.measurements())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let retained = measurements.evaluation();
    let mut evidence_ids = retained.evidence().iter();
    let evidence_id = evidence_ids
        .next()
        .copied()
        .ok_or(GuardedDefaultCampaignInvariantError::ResumeSourceEvidenceMismatch)?;
    if evidence_ids.next().is_some() {
        return Err(GuardedDefaultCampaignInvariantError::ResumeSourceEvidenceMismatch.into());
    }
    let bytes = store
        .read_measurement_evidence_leaf(
            observation.measurements(),
            evidence_id,
            MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES as u64,
        )
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let evidence = CrucibleMeasurementReplayEvidence::from_canonical_bytes(&bytes)
        .map_err(GuardedDefaultCampaignRunError::Measurement)?;
    if evidence
        .id()
        .map_err(GuardedDefaultCampaignRunError::Measurement)?
        != evidence_id
    {
        return Err(GuardedDefaultCampaignInvariantError::ResumeSourceEvidenceMismatch.into());
    }
    evidence
        .verify_observation_stop_proof(proof)
        .map_err(GuardedDefaultCampaignRunError::Measurement)?;

    Ok(Some(evidence))
}

pub(super) fn authenticated_timeout_evidence<E>(
    repository: &CampaignRepository,
    observation_id: ObservationId,
    observation: &Observation,
    evidence: &QemuAttemptExecutionEvidenceSnapshot,
    virtual_time_ceiling_ticks: u64,
) -> Result<Option<GuardedCampaignTimeoutEvidence>, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    match observation.stop() {
        StopOutcome::BoundedPrimaryTimeout { proof, .. } => {
            let attempt = repository
                .load_attempt(observation.attempt())
                .map_err(GuardedDefaultCampaignRunError::Repository)?;
            let StopCondition::NextChoiceOrExecutionQuanta { execution_quanta } =
                attempt.stop().primary()
            else {
                return Err(GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch.into());
            };
            if evidence.quanta() < *execution_quanta
                || proof.completed_quanta() != evidence.quanta()
                || proof.frontier_picoseconds() != evidence.frontier().ticks
            {
                return Err(GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch.into());
            }
            Ok(Some(GuardedCampaignTimeoutEvidence {
                observation: observation_id,
                budget_kind: crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta,
                budget_limit: *execution_quanta,
                observed_execution_quanta: evidence.quanta(),
                frontier: evidence.frontier(),
            }))
        }
        StopOutcome::ModeledTimeout(name) if name == "execution-quanta" => {
            let attempt = repository
                .load_attempt(observation.attempt())
                .map_err(GuardedDefaultCampaignRunError::Repository)?;
            let StopCondition::NextChoiceOrExecutionQuanta { execution_quanta } =
                attempt.stop().primary()
            else {
                return Err(GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch.into());
            };
            if evidence.quanta() < *execution_quanta {
                return Err(GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch.into());
            }
            Ok(Some(GuardedCampaignTimeoutEvidence {
                observation: observation_id,
                budget_kind: crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta,
                budget_limit: *execution_quanta,
                observed_execution_quanta: evidence.quanta(),
                frontier: evidence.frontier(),
            }))
        }
        StopOutcome::ModeledTimeout(name) if name == "virtual-time" => {
            let attempt = repository
                .load_attempt(observation.attempt())
                .map_err(GuardedDefaultCampaignRunError::Repository)?;
            let reached_ceiling = evidence.frontier().ticks >= virtual_time_ceiling_ticks
                || evidence.terminal_fingerprints().is_some_and(|samples| {
                    samples
                        .iter()
                        .any(|sample| sample.at.ticks >= virtual_time_ceiling_ticks)
                });
            if matches!(attempt.stop().primary(), StopCondition::Terminal)
                || virtual_time_ceiling_ticks == 0
                || !reached_ceiling
            {
                return Err(GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch.into());
            }
            Ok(Some(GuardedCampaignTimeoutEvidence {
                observation: observation_id,
                budget_kind: crucible_engine::FailureTimeoutBudgetKind::VirtualTime,
                budget_limit: virtual_time_ceiling_ticks,
                observed_execution_quanta: evidence.quanta(),
                frontier: evidence.frontier(),
            }))
        }
        StopOutcome::ModeledTimeout(_) => {
            Err(GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch.into())
        }
        _ => Ok(None),
    }
}

pub(super) fn capture_evidence_reaches_stop(
    evidence: &QemuAttemptExecutionEvidenceSnapshot,
    stop: &StopCondition,
) -> bool {
    match stop {
        StopCondition::Bounded {
            primary,
            virtual_time_picoseconds,
            execution_quanta,
        } => {
            virtual_time_picoseconds.is_some_and(|deadline| evidence.frontier().ticks >= deadline)
                || execution_quanta.is_some_and(|deadline| evidence.quanta() >= deadline)
                || capture_evidence_reaches_stop(evidence, primary)
        }
        StopCondition::VirtualTimePicoseconds(deadline) => evidence.frontier().ticks >= *deadline,
        StopCondition::ExecutionQuanta(bound) => evidence.quanta() >= *bound,
        StopCondition::VirtualTimeOrExecutionQuanta {
            virtual_time_picoseconds,
            execution_quanta,
        } => {
            evidence.frontier().ticks >= *virtual_time_picoseconds
                || evidence.quanta() >= *execution_quanta
        }
        StopCondition::NextChoice
        | StopCondition::NextChoiceOrExecutionQuanta { .. }
        | StopCondition::Observation(_)
        | StopCondition::NamedBoundary(_)
        | StopCondition::EventCount(_)
        | StopCondition::Terminal => true,
    }
}

impl<E> From<GuardedDefaultCampaignInvariantError> for GuardedDefaultCampaignRunError<E>
where
    E: Error + 'static,
{
    fn from(error: GuardedDefaultCampaignInvariantError) -> Self {
        Self::Invariant(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publish_attempt_and_observation(
        repository: &Arc<CampaignRepository>,
        campaign_suffix: &str,
        stop_condition: StopCondition,
        stop_outcome: StopOutcome,
    ) -> (ObservationId, Observation) {
        let scenario_id = ScenarioDefId::from_hash(CampaignHash::derive(
            "crucible.test.timeout-evidence-scenario.v1",
            b"scenario",
        ));
        let scenario_content = repository
            .publish_scenario_artifact(scenario_id, 1, b"scenario".to_vec())
            .expect("publish scenario artifact");
        let configuration_id = crucible_campaign::ConfigurationId::from_hash(CampaignHash::derive(
            "crucible.test.timeout-evidence-config.v1",
            b"config",
        ));
        let child_id = repository
            .publish_configuration_artifact(
                scenario_id,
                scenario_content,
                configuration_id,
                1,
                b"config".to_vec(),
            )
            .expect("publish configuration artifact");
        let lineage = CampaignLineage::new(
            scenario_id,
            scenario_content,
            configuration_id,
            child_id,
            String::from("test-engine"),
            String::from("test-qemu"),
            BTreeMap::from([
                (
                    String::from("control"),
                    crucible_control_api::CONTROL_PROTOCOL_VERSION,
                ),
                (
                    String::from("shared-memory"),
                    crucible_engine::SHMEM_ABI_VERSION,
                ),
            ]),
            1,
            crate::EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
        )
        .expect("campaign lineage");
        let policy = local_campaign_policy::<std::io::Error>(
            &lineage,
            Seed::from_u64(1),
            &stop_condition,
            None,
            None,
        )
        .expect("local campaign policy");
        let campaign = CampaignName::new(format!("timeout-evidence-{campaign_suffix}"))
            .expect("campaign name");
        let principal = CampaignPrincipal::new("local:timeout-evidence-test").expect("principal");
        let client = CampaignClient::new(RepositoryCampaignService::new(
            repository.as_ref(),
            LocalRunAuthorizer {
                principal: principal.clone(),
                campaign: campaign.clone(),
            },
        ));
        let created = client
            .create_campaign(
                &CreateCampaignRequest::new(principal.clone(), campaign.clone(), lineage, policy)
                    .expect("create request"),
            )
            .expect("create campaign");
        let funded = apply_campaign_control::<_, std::io::Error>(
            &client,
            &principal,
            &campaign,
            created.snapshot(),
            0,
            CampaignControlAction::GrantBudget(BudgetGrant::new(1, 1).expect("budget grant")),
        )
        .expect("grant budget");
        let running = apply_campaign_control::<_, std::io::Error>(
            &client,
            &principal,
            &campaign,
            funded,
            1,
            CampaignControlAction::Resume,
        )
        .expect("resume campaign");
        let discovery = DiscoveryRequest::new(
            CampaignCommandId::from_hash(CampaignHash::derive(
                "crucible.test.timeout-evidence-discovery.v1",
                campaign_suffix.as_bytes(),
            )),
            running,
            child_id,
            stop_condition,
        )
        .expect("discovery request");
        let discovered = repository
            .submit_discovery_request(campaign.as_str(), &discovery)
            .expect("submit discovery request");
        let path_id = crucible_campaign::BranchPath::new(Vec::new())
            .expect("branch path")
            .id()
            .expect("branch path id");
        let measurements_id = crucible_campaign::MeasurementSet::from_evaluation(
            CampaignHash::derive("crucible.test.timeout-evidence-defs.v1", b"defs"),
            1,
            CampaignHash::derive("crucible.test.timeout-evidence-eval.v1", b"eval"),
            b"eval".to_vec(),
            BTreeSet::new(),
        )
        .expect("measurement set")
        .id()
        .expect("measurement set id");
        let properties_id = crucible_campaign::PropertyVerdictSet::new(BTreeMap::new())
            .expect("property verdicts")
            .id()
            .expect("property verdicts id");
        let coverage_id =
            crucible_campaign::CoverageProjection::new(BTreeSet::new(), BTreeSet::new())
                .expect("coverage projection")
                .id()
                .expect("coverage projection id");
        let observation = Observation::new(
            discovered.attempt,
            Observation::outcome(
                configuration_id,
                child_id,
                path_id,
                stop_outcome,
                measurements_id,
                properties_id,
                coverage_id,
            ),
            BTreeSet::new(),
        )
        .expect("observation");
        let observation_id = observation.id().expect("observation id");
        (observation_id, observation)
    }

    fn test_repository() -> Arc<CampaignRepository> {
        Arc::new(CampaignRepository::new(
            Arc::new(MemoryBlobBackend::new(
                "campaign-run-timeout-evidence-test",
                1024 * 1024,
            )),
            Arc::new(MemoryRefBackend::new()),
        ))
    }

    #[test]
    fn virtual_time_modeled_timeout_authenticates_against_virtual_time_ceiling() {
        let repository = test_repository();
        let ceiling_ticks = 2_000_000_000_000_u64;
        let (observation_id, observation) = publish_attempt_and_observation(
            &repository,
            "vt-ok",
            StopCondition::NextChoiceOrExecutionQuanta {
                execution_quanta: 10_000,
            },
            StopOutcome::ModeledTimeout(String::from("virtual-time")),
        );
        let evidence = QemuAttemptExecutionEvidenceSnapshot::for_replay_capture_test(
            128,
            VirtualTime {
                ticks: ceiling_ticks,
            },
            Vec::new(),
        );

        let timeout = authenticated_timeout_evidence::<std::io::Error>(
            &repository,
            observation_id,
            &observation,
            &evidence,
            ceiling_ticks,
        )
        .expect("virtual-time timeout at ceiling should authenticate")
        .expect("virtual-time timeout should produce evidence");

        assert_eq!(timeout.observation(), observation_id);
        assert_eq!(
            timeout.budget_kind(),
            crucible_engine::FailureTimeoutBudgetKind::VirtualTime
        );
        assert_eq!(timeout.budget_limit(), ceiling_ticks);
        assert_eq!(timeout.virtual_time_limit(), Some(ceiling_ticks));
        assert_eq!(timeout.execution_quanta_limit(), None);
        assert_eq!(timeout.observed_execution_quanta(), 128);
        assert_eq!(timeout.frontier().ticks, ceiling_ticks);
    }

    #[test]
    fn virtual_time_modeled_timeout_accepts_multi_vm_node_reaching_ceiling() {
        let repository = test_repository();
        let ceiling_ticks = 2_000_000_000_000_u64;
        let (observation_id, observation) = publish_attempt_and_observation(
            &repository,
            "vt-multi-vm",
            StopCondition::NextChoice,
            StopOutcome::ModeledTimeout(String::from("virtual-time")),
        );
        let evidence = QemuAttemptExecutionEvidenceSnapshot::for_replay_capture_test(
            90,
            VirtualTime {
                ticks: 1_500_000_000_000,
            },
            Vec::new(),
        )
        .with_terminal_fingerprints_for_test(vec![
            crucible_engine::FingerprintSample {
                node: crucible_engine::NodeId {
                    name: String::from("idle-peer"),
                },
                at: VirtualTime {
                    ticks: 1_500_000_000_000,
                },
                fingerprint: crucible_engine::ExecutionFingerprint {
                    hash: crucible_engine::ContentHash::from_bytes(b"idle-peer"),
                },
            },
            crucible_engine::FingerprintSample {
                node: crucible_engine::NodeId {
                    name: String::from("active-peer"),
                },
                at: VirtualTime {
                    ticks: ceiling_ticks,
                },
                fingerprint: crucible_engine::ExecutionFingerprint {
                    hash: crucible_engine::ContentHash::from_bytes(b"active-peer"),
                },
            },
        ]);

        let timeout = authenticated_timeout_evidence::<std::io::Error>(
            &repository,
            observation_id,
            &observation,
            &evidence,
            ceiling_ticks,
        )
        .expect("multi-VM virtual-time timeout with node at ceiling should authenticate")
        .expect("virtual-time timeout should produce evidence");

        assert_eq!(
            timeout.budget_kind(),
            crucible_engine::FailureTimeoutBudgetKind::VirtualTime
        );
        assert_eq!(timeout.budget_limit(), ceiling_ticks);
        assert_eq!(timeout.frontier().ticks, 1_500_000_000_000);
    }

    #[test]
    fn virtual_time_modeled_timeout_fails_closed_on_inconsistent_evidence() {
        let repository = test_repository();
        let ceiling_ticks = 2_000_000_000_000_u64;

        let (short_id, short_obs) = publish_attempt_and_observation(
            &repository,
            "vt-short",
            StopCondition::NextChoiceOrExecutionQuanta {
                execution_quanta: 10_000,
            },
            StopOutcome::ModeledTimeout(String::from("virtual-time")),
        );
        let short_evidence = QemuAttemptExecutionEvidenceSnapshot::for_replay_capture_test(
            64,
            VirtualTime {
                ticks: ceiling_ticks - 1,
            },
            Vec::new(),
        );
        assert!(matches!(
            authenticated_timeout_evidence::<std::io::Error>(
                &repository,
                short_id,
                &short_obs,
                &short_evidence,
                ceiling_ticks,
            ),
            Err(GuardedDefaultCampaignRunError::Invariant(
                GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch
            ))
        ));

        let (terminal_id, terminal_obs) = publish_attempt_and_observation(
            &repository,
            "vt-terminal",
            StopCondition::Terminal,
            StopOutcome::ModeledTimeout(String::from("virtual-time")),
        );
        let reached_evidence = QemuAttemptExecutionEvidenceSnapshot::for_replay_capture_test(
            64,
            VirtualTime {
                ticks: ceiling_ticks,
            },
            Vec::new(),
        );
        assert!(matches!(
            authenticated_timeout_evidence::<std::io::Error>(
                &repository,
                terminal_id,
                &terminal_obs,
                &reached_evidence,
                ceiling_ticks,
            ),
            Err(GuardedDefaultCampaignRunError::Invariant(
                GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch
            ))
        ));

        let (unknown_id, unknown_obs) = publish_attempt_and_observation(
            &repository,
            "vt-unknown",
            StopCondition::NextChoiceOrExecutionQuanta {
                execution_quanta: 10_000,
            },
            StopOutcome::ModeledTimeout(String::from("unexpected")),
        );
        assert!(matches!(
            authenticated_timeout_evidence::<std::io::Error>(
                &repository,
                unknown_id,
                &unknown_obs,
                &reached_evidence,
                ceiling_ticks,
            ),
            Err(GuardedDefaultCampaignRunError::Invariant(
                GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch
            ))
        ));
    }

    #[test]
    fn execution_quanta_modeled_timeout_preserves_quanta_invariants() {
        let repository = test_repository();
        let (observation_id, observation) = publish_attempt_and_observation(
            &repository,
            "quanta",
            StopCondition::NextChoiceOrExecutionQuanta {
                execution_quanta: 64,
            },
            StopOutcome::ModeledTimeout(String::from("execution-quanta")),
        );
        let short_evidence = QemuAttemptExecutionEvidenceSnapshot::for_replay_capture_test(
            63,
            VirtualTime { ticks: 5_000 },
            Vec::new(),
        );
        assert!(matches!(
            authenticated_timeout_evidence::<std::io::Error>(
                &repository,
                observation_id,
                &observation,
                &short_evidence,
                2_000_000_000_000,
            ),
            Err(GuardedDefaultCampaignRunError::Invariant(
                GuardedDefaultCampaignInvariantError::TimeoutEvidenceMismatch
            ))
        ));

        let ok_evidence = QemuAttemptExecutionEvidenceSnapshot::for_replay_capture_test(
            64,
            VirtualTime { ticks: 5_000 },
            Vec::new(),
        );
        let timeout = authenticated_timeout_evidence::<std::io::Error>(
            &repository,
            observation_id,
            &observation,
            &ok_evidence,
            2_000_000_000_000,
        )
        .expect("execution-quanta timeout at bound should authenticate")
        .expect("execution-quanta timeout should produce evidence");
        assert_eq!(
            timeout.budget_kind(),
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta
        );
        assert_eq!(timeout.execution_quanta_limit(), Some(64));
        assert_eq!(timeout.virtual_time_limit(), None);
        assert_eq!(timeout.observed_execution_quanta(), 64);
    }
}
