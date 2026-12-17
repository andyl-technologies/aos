//! Live-QEMU search through the shared authenticated campaign owner.

use super::*;

use crucible_campaign::{ObservationStopSatisfaction, PropertyVerdict, StopCondition, StopOutcome};
use crucible_control_api as campaign_output_api;
use crucible_daemon::qemu_campaign_lifecycle::{
    GuardedCampaignExploration, GuardedCampaignExplorationCompletion,
    GuardedCampaignExplorationStrategy, GuardedCampaignFindingOracle,
    GuardedCampaignFindingOracleError, GuardedCampaignFindingOracleEvaluation,
    GuardedCampaignFindingOracleSource, GuardedCampaignFormalOracleError,
    GuardedCampaignFormalOracleEvaluator, GuardedCampaignFormalOracleOutcome,
    GuardedCampaignTimeoutEvidence, GuardedDefaultCampaignObservation, GuardedDefaultCampaignRun,
    GuardedDefaultCampaignRunRequest, run_guarded_default_campaign,
};

struct CliSearchFormalOracleAttachment {
    sink: Arc<crucible_session::SessionFormalTraceSink>,
    evaluator: Arc<CliSearchFormalOracleEvaluator>,
}

impl CliSearchFormalOracleAttachment {
    fn from_args(args: &FormalOracleArgs) -> Result<Option<Self>, CliError> {
        args.validate_static()?;
        if !args.has_attached_oracles() {
            return Ok(None);
        }
        let resolved = Arc::new(args.spawn_and_resolve()?);
        let sink = resolved.new_shared_sink();
        let lineage_pin = resolved.lineage_pin()?;
        let adversarial_seeds = resolved.query_adversarial_seeds()?;
        let evaluator = Arc::new(CliSearchFormalOracleEvaluator {
            resolved,
            sink: Arc::clone(&sink),
            lineage_pin,
            adversarial_seeds,
        });
        Ok(Some(Self { sink, evaluator }))
    }
}

struct CliSearchFormalOracleEvaluator {
    resolved: Arc<ResolvedFormalOracles>,
    sink: Arc<crucible_session::SessionFormalTraceSink>,
    lineage_pin: Option<crucible_campaign::FormalOracleLineagePin>,
    adversarial_seeds: Vec<crucible_campaign::AdversarialSeed>,
}

impl GuardedCampaignFormalOracleEvaluator for CliSearchFormalOracleEvaluator {
    fn lineage_pin(&self) -> Option<crucible_campaign::FormalOracleLineagePin> {
        self.lineage_pin.clone()
    }

    fn mode(&self) -> crucible_session::FormalOracleMode {
        self.resolved.mode()
    }

    fn dedup_mode(&self) -> crucible_campaign::AbstractDedupMode {
        self.resolved.dedup_mode()
    }

    fn adversarial_seeds(&self) -> &[crucible_campaign::AdversarialSeed] {
        &self.adversarial_seeds
    }

    fn clear_trace_sink(&self) {
        let _ = self.sink.drain();
    }

    fn evaluate_attempt(
        &self,
        _configuration: &crucible_engine::Configuration,
        quantum_index: u64,
    ) -> Result<GuardedCampaignFormalOracleOutcome, GuardedCampaignFormalOracleError> {
        let (evaluated_events, guidance, violations) = self
            .resolved
            .reset_and_evaluate_attempt(&self.sink, quantum_index)
            .map_err(|error| GuardedCampaignFormalOracleError::new(error.to_string()))?;
        Ok(GuardedCampaignFormalOracleOutcome {
            evaluated_events,
            guidance,
            violations,
        })
    }

    fn evaluate_attempt_with_anchor(
        &self,
        _configuration: &crucible_engine::Configuration,
        quantum_index: u64,
        parent_anchor_id: Option<&str>,
        child_anchor_id: Option<&str>,
    ) -> Result<GuardedCampaignFormalOracleOutcome, GuardedCampaignFormalOracleError> {
        let (evaluated_events, guidance, violations) = self
            .resolved
            .evaluate_attempt_with_anchor(
                &self.sink,
                quantum_index,
                parent_anchor_id,
                child_anchor_id,
            )
            .map_err(|error| GuardedCampaignFormalOracleError::new(error.to_string()))?;
        Ok(GuardedCampaignFormalOracleOutcome {
            evaluated_events,
            guidance,
            violations,
        })
    }

    fn drop_anchor_checkpoint(&self, anchor_id: &str) {
        self.resolved.drop_anchor_checkpoint(anchor_id);
    }

    fn score_choices(
        &self,
        choices: &[crucible_campaign::ChoiceCandidate],
    ) -> Result<Vec<crucible_campaign::SuggestedChoice>, GuardedCampaignFormalOracleError> {
        self.resolved
            .score_choices(choices)
            .map_err(|error| GuardedCampaignFormalOracleError::new(error.to_string()))
    }
}

enum QemuSearchSupplementalOracleSource {
    Named(SearchScheduleNamedTruthsPlan),
    Retained(SearchRetainedEvidencePlan),
}

struct QemuSearchSupplementalOracle {
    scenario: crucible_engine::ScenarioDefForm,
    source: QemuSearchSupplementalOracleSource,
    source_record: GuardedCampaignFindingOracleSource,
}

impl QemuSearchSupplementalOracle {
    fn from_plan(plan: &SearchDriverPlan) -> Result<Option<Self>, CliError> {
        let source = match (&plan.schedule_named_truths, &plan.retained_evidence) {
            (Some(source), None) => QemuSearchSupplementalOracleSource::Named(source.clone()),
            (None, Some(source)) => QemuSearchSupplementalOracleSource::Retained(source.clone()),
            (None, None) => return Ok(None),
            (Some(_), Some(_)) => {
                return Err(backend_error(
                    "search plan contains both supplemental evidence sources",
                ));
            }
        };
        let (media_type, material) = match &source {
            QemuSearchSupplementalOracleSource::Named(source) => (
                SEARCH_SCHEDULE_NAMED_TRUTHS_MEDIA_TYPE,
                source.material.clone(),
            ),
            QemuSearchSupplementalOracleSource::Retained(source) => {
                (SEARCH_RETAINED_EVIDENCE_MEDIA_TYPE, source.material.clone())
            }
        };
        let scenario = crucible_campaign::ScenarioDefId::from_hash(
            crucible_campaign::CampaignHash::from_bytes(plan.scenario.scenario_form().id().bytes),
        );
        let source_record = GuardedCampaignFindingOracleSource::new(scenario, media_type, material)
            .map_err(|error| {
                backend_error(format!("encode supplemental search evidence: {error}"))
            })?;
        Ok(Some(Self {
            scenario: plan.scenario.scenario_form().clone(),
            source,
            source_record,
        }))
    }

    fn assertion_finding(
        &self,
        configuration: &crucible_engine::Configuration,
    ) -> Result<Option<crucible_engine::SearchAssertionFinding>, crucible_engine::EngineError> {
        match &self.source {
            QemuSearchSupplementalOracleSource::Named(source) => {
                crucible_engine::SearchFailureOracle::evaluate_configuration_with_named_predicates(
                    &self.scenario,
                    configuration,
                    &source.truths,
                )
            }
            QemuSearchSupplementalOracleSource::Retained(source) => source
                .evidence
                .get(&configuration.id())
                .map(|evidence| {
                    crucible_engine::SearchFailureOracle::evaluate_configuration_with_retained_log_evidence(
                        &self.scenario,
                        configuration,
                        evidence,
                    )
                })
                .transpose()
                .map(Option::flatten),
        }
    }
}

impl GuardedCampaignFindingOracle for QemuSearchSupplementalOracle {
    fn source(&self) -> &GuardedCampaignFindingOracleSource {
        &self.source_record
    }

    fn evaluate(
        &self,
        configuration: &crucible_engine::Configuration,
    ) -> Result<Option<GuardedCampaignFindingOracleEvaluation>, GuardedCampaignFindingOracleError>
    {
        self.assertion_finding(configuration)
            .map(|finding| finding.map(GuardedCampaignFindingOracleEvaluation::new))
            .map_err(|error| GuardedCampaignFindingOracleError::new(error.to_string()))
    }
}

struct QemuSearchFinding {
    failure: crucible_engine::SearchDiscoveredFailure,
    evidence: Option<crate::cli_report::TriageFindingEvidence>,
    causally_relevant_decisions: Option<BTreeSet<u64>>,
    outcome: OutcomeKind,
    frontier: crucible_engine::VirtualTime,
    quanta: u64,
    event_frames: Vec<Vec<u8>>,
    fingerprints: Vec<crucible_engine::FingerprintSample>,
    resolved_effect_trace: Option<Vec<u8>>,
    replay_closure: crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure,
}

fn resolved_search_run_ceiling_ticks(
    plan: &SearchDriverPlan,
    scenario: &crucible_engine::ScenarioDefForm,
) -> u64 {
    plan.max_virtual_time_ticks
        .unwrap_or_else(|| scenario_run_ceiling_ticks(scenario))
}

fn resolved_search_quantum_limit(plan: &SearchDriverPlan) -> u64 {
    plan.max_quanta.unwrap_or(PRODUCTION_CLI_QUANTUM_BUDGET)
}

fn search_finding_reproduction_artifact_bytes(
    backend_plan: &BackendSelectionPlan,
    plan: &SearchDriverPlan,
    finding: &QemuSearchFinding,
    mutation: Option<&crucible_engine::MaterializedSearchPlan>,
) -> Result<Vec<u8>, CliError> {
    let model = &finding.failure.reproduction_artifact;
    let scenario = model.artifact.scenario_form();
    let mut canonical_log = canonical_log_entries_from_engine_schedule(model.artifact.schedule());
    if canonical_log.is_empty() {
        canonical_log.push(CanonicalLogEntry {
            sequence: 0,
            virtual_time_ticks: finding.frontier.ticks,
            node: String::from("search"),
            kind: String::from("root-failure"),
            summary: format!(
                "configuration={} fingerprint={} discovery=state-space-search",
                format_content_hash_ref(finding.failure.configuration),
                format_content_hash_ref(finding.failure.fingerprint)
            ),
        });
    }
    let fingerprints = finding
        .fingerprints
        .iter()
        .enumerate()
        .map(|(index, sample)| VerifyFingerprintSample {
            index: index as u64,
            instruction: sample.at.ticks,
            node: sample.node.name.clone(),
            digest: cli_digest_from_engine_hash(sample.fingerprint.hash),
        })
        .collect::<Vec<_>>();
    if fingerprints.is_empty() {
        return Err(artifact_error(
            "search finding capture requires terminal execution fingerprints",
        ));
    }
    let status = status_from_outcome(Some(finding.outcome))?;
    let network_choice_indices = replay_choice_indices(model.artifact.schedule());
    let live =
        LiveQemuArtifactEvidence {
            contract: LiveQemuReplayContract {
                producer: String::from("campaign-search"),
                execution_owner: RunExecutionOwner::Campaign,
                execution_mode: RunExecutionMode::ToCompletion,
                initial_configuration: format_content_hash_ref(
                    crucible_engine::Configuration::genesis(model.artifact.scenario_def()).id(),
                ),
                initial_scenario: scenario.to_compact_binary(),
                initial_schedule: crucible_engine::Schedule::empty().to_compact_binary(),
                terminal_condition: String::from("stopped"),
                terminal_status: status.label().to_string(),
                terminal_outcome: terminal_outcome_label(Some(finding.outcome)).to_string(),
                terminal_configuration: format_content_hash_ref(finding.failure.configuration),
                final_frontier_ticks: finding.frontier.ticks,
                final_quanta: finding.quanta,
                final_event_log_len: u64::try_from(finding.event_frames.len()).unwrap_or(u64::MAX),
                final_schedule: model.artifact.schedule().to_compact_binary(),
                terminal_savepoint: None,
                budget_timed_out: finding.outcome == OutcomeKind::Timeout,
                max_virtual_time_ticks: None,
                max_quanta: None,
                run_ceiling_ticks: Some(resolved_search_run_ceiling_ticks(plan, scenario)),
                lifecycle_quantum_budget: Some(resolved_search_quantum_limit(plan)),
                max_quantum_ticks: Some(plan.execution_limits.effective_max_quantum_ticks()),
                coverage: plan.engine_strategy == crucible_engine::SearchStrategy::CoverageGuided,
                fingerprint_scope: LiveQemuFingerprintScope::TerminalAllNodes,
                branch: LiveQemuReplayBranch::None,
                network_choice_indices,
                startup_controls: Vec::new(),
                initial_controls: Vec::new(),
                controls: Vec::new(),
                reproduction_commands: Vec::new(),
            },
            event_stream: canonical_verify_log_stream_bytes(&[], &finding.event_frames),
            fingerprint_stream: verify_fingerprint_stream_bytes(&fingerprints),
            fingerprint_samples: fingerprints.clone(),
            resolved_effect_trace: finding.resolved_effect_trace.clone(),
            campaign_replay_closure: Some(finding.replay_closure.to_canonical_bytes().map_err(
                |error| artifact_error(format!("encode campaign replay closure: {error}")),
            )?),
        };
    let mut payloads = search_extra_artifact_payloads(plan, &mut canonical_log);
    payloads.extend(model_reproduction_artifact_payloads(
        &model.artifact,
        model.replay.state,
    ));
    payloads.extend(live_qemu_artifact_payloads(&live));
    let store = crucible_engine::LocalDagStore::new(plan.store_root.clone());
    payloads.extend(lifecycle_artifact_payloads(
        scenario.world(),
        scenario.plan().fault_signals(),
        &store,
        mutation,
    )?);
    let scenario_bytes = scenario.to_compact_binary();
    reproduction_artifact_bytes_with_scenario_payload(
        seed_to_u64(model.artifact.seed()),
        backend_plan.resolved_backend.as_ref(),
        ReproductionScenarioPayload {
            name: "search-scenario.crucible-scenario",
            media_type: "application/vnd.crucible.scenario.compact-binary",
            bytes: &scenario_bytes,
        },
        &canonical_log,
        &fingerprints,
        &payloads,
    )
}

pub(crate) fn run_local_qemu_search_workflow(
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    plan: &SearchDriverPlan,
) -> Result<BackendCommandOutcome, CliError> {
    let formal_oracle = CliSearchFormalOracleAttachment::from_args(&plan.formal_oracle)?;
    let store = crucible_engine::LocalDagStore::new(plan.store_root.clone());
    let mutation_plans = crucible_engine::materialize_search_plans(
        plan.scenario.scenario_form().plan().fault_signals(),
        &store,
    )
    .map_err(|error| backend_error(format!("materialize fault search candidates: {error}")))?;
    let context = QemuSearchDispatchContext {
        thin_plan,
        backend_plan,
        ergonomics_plan,
        formal_oracle: formal_oracle.as_ref(),
    };
    if !mutation_plans.is_empty() {
        return run_local_qemu_mutation_search_workflow(&context, plan, mutation_plans);
    }

    let mut execution = run_local_qemu_search_scenario(
        &context,
        plan,
        plan.scenario.scenario_form(),
        plan.max_states,
        None,
    )?;
    attach_qemu_findings_outputs(
        &mut execution.outcome,
        &plan.store_root,
        &plan.artifact_dir,
        plan.findings_out.as_deref(),
        execution.findings,
        execution.reproduction_artifacts,
    )?;
    Ok(execution.outcome)
}

struct QemuSearchExecution {
    outcome: BackendCommandOutcome,
    materialized_states: u64,
    expansions: u64,
    findings: Vec<crate::cli_report::TriageFindingEvidence>,
    reproduction_artifacts: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MutationSearchBudget {
    remaining_states: u64,
}

impl MutationSearchBudget {
    const fn new(max_states: u64) -> Self {
        Self {
            remaining_states: max_states,
        }
    }

    fn next_case_budget(self) -> Option<u64> {
        (self.remaining_states > 0).then_some(self.remaining_states)
    }

    fn charge_states(&mut self, materialized_states: u64) {
        self.remaining_states = self.remaining_states.saturating_sub(materialized_states);
    }
}

struct QemuSearchDispatchContext<'a> {
    thin_plan: &'a CliThinWrapperPlan,
    backend_plan: &'a BackendSelectionPlan,
    ergonomics_plan: Option<&'a DeterminismErgonomicsPlan>,
    formal_oracle: Option<&'a CliSearchFormalOracleAttachment>,
}

fn run_local_qemu_search_scenario(
    context: &QemuSearchDispatchContext<'_>,
    plan: &SearchDriverPlan,
    scenario: &crucible_engine::ScenarioDefForm,
    maximum_states: u64,
    mutation: Option<&crucible_engine::MaterializedSearchPlan>,
) -> Result<QemuSearchExecution, CliError> {
    let QemuSearchDispatchContext {
        thin_plan,
        backend_plan,
        ergonomics_plan,
        formal_oracle,
    } = *context;
    let backend = backend_plan
        .resolved_backend
        .as_ref()
        .ok_or_else(|| backend_error("local QEMU search requires a resolved backend"))?;
    let qemu_build_id = match backend {
        ResolvedLocalBackend::Qemu { qemu_build_id, .. } => qemu_build_id.clone(),
        #[cfg(any(test, feature = "test-double"))]
        ResolvedLocalBackend::Double => {
            return Err(backend_error(
                "campaign QEMU search requires a resolved production backend",
            ));
        }
    };
    let coverage = plan.engine_strategy == crucible_engine::SearchStrategy::CoverageGuided;
    let lifecycle_artifacts =
        std::sync::Arc::new(crucible_engine::LocalDagStore::new(plan.store_root.clone()));
    let deployment = resolve_cli_attempt_deployment_with_overrides(
        plan.campaign_deployment.as_deref(),
        &plan.artifact_dir,
        &plan.resource_limits,
    )?;
    let run_ceiling_ticks = resolved_search_run_ceiling_ticks(plan, scenario);
    let quantum_limit = resolved_search_quantum_limit(plan);
    let mut lifecycle = crucible_daemon::with_production_qemu_coverage(
        production_qemu_lifecycle_config(backend, &plan.guest_assets, &deployment.run_state_root)?,
        coverage,
    )
    .with_run_ceiling_ticks(run_ceiling_ticks)
    .with_quantum_budget(quantum_limit)
    .with_world_artifacts(lifecycle_artifacts.clone())
    .with_signal_artifacts(lifecycle_artifacts);
    if let Some(attachment) = formal_oracle {
        lifecycle = lifecycle.with_formal_sink(
            Arc::clone(&attachment.sink) as Arc<dyn crucible_engine::FormalEventSink>
        );
    }
    let lifecycle = deployment.apply_lifecycle_overrides(
        lifecycle,
        &plan.execution_limits,
        &plan.resource_limits,
    );
    let verify_determinism_findings = deployment.verify_determinism_findings;
    if deployment.resources.maximum_execution_quanta() < quantum_limit {
        return Err(backend_error(format!(
            "campaign deployment admits {} execution quanta, below the search requirement of {quantum_limit}",
            deployment.resources.maximum_execution_quanta(),
        )));
    }
    let strategy = match plan.engine_strategy {
        crucible_engine::SearchStrategy::BreadthFirst => {
            GuardedCampaignExplorationStrategy::BreadthFirst
        }
        crucible_engine::SearchStrategy::CoverageGuided => {
            GuardedCampaignExplorationStrategy::CoverageGuided
        }
        crucible_engine::SearchStrategy::DepthFirst => {
            GuardedCampaignExplorationStrategy::DepthFirst
        }
        crucible_engine::SearchStrategy::Priority { seed } => {
            GuardedCampaignExplorationStrategy::Priority { seed }
        }
    };
    let guided_best_first = formal_oracle
        .as_ref()
        .is_some_and(|attachment| attachment.evaluator.resolved.guided_best_first());
    let exploration = GuardedCampaignExploration::new(
        maximum_states,
        plan.max_depth,
        plan.on_violation == SearchOnViolationArg::Stop,
        strategy,
    )
    .and_then(|exploration| exploration.with_execution_quanta_timeout(quantum_limit))
    .map(|exploration| exploration.with_guided_best_first(guided_best_first))
    .map_err(|error| campaign_search_error("build bounded exploration contract", error))?;
    let mut request = GuardedDefaultCampaignRunRequest::new(
        scenario.clone(),
        scenario.scenario_def().seed(),
        env!("CARGO_PKG_VERSION"),
        qemu_build_id,
        lifecycle,
        deployment.host,
        deployment.resources,
    )
    .with_limits(plan.campaign_limits)
    .with_exploration(exploration)
    .with_watch_frames();
    request = apply_guarded_campaign_determinism_policy(request, verify_determinism_findings);
    if let Some(oracle) = QemuSearchSupplementalOracle::from_plan(plan)? {
        request = request.with_supplemental_finding_oracle(Box::new(oracle));
    }
    if let Some(attachment) = formal_oracle {
        request =
            request
                .with_formal_oracle_evaluator(Arc::clone(&attachment.evaluator)
                    as Arc<dyn GuardedCampaignFormalOracleEvaluator>);
    }
    let campaign = run_guarded_default_campaign(request)
        .map_err(|error| campaign_search_error("execute shared campaign search", error))?;

    campaign_search_outcome(
        thin_plan,
        backend_plan,
        ergonomics_plan,
        plan,
        backend,
        &campaign,
        mutation,
    )
}

fn campaign_search_outcome(
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    plan: &SearchDriverPlan,
    backend: &ResolvedLocalBackend,
    campaign: &GuardedDefaultCampaignRun,
    mutation: Option<&crucible_engine::MaterializedSearchPlan>,
) -> Result<QemuSearchExecution, CliError> {
    let root = campaign
        .observations()
        .first()
        .ok_or_else(|| backend_error("campaign search returned no accepted observations"))?
        .configuration()
        .id();
    let mut explored = BTreeSet::new();
    let mut findings = Vec::new();
    for observation in campaign.observations() {
        explored.insert(observation.configuration().id());
        if let Some(finding) = campaign_search_finding(plan, observation)? {
            let duplicate = findings.iter().any(|existing: &QemuSearchFinding| {
                existing.failure.configuration == finding.failure.configuration
                    && existing.failure.fingerprint == finding.failure.fingerprint
            });
            if !duplicate {
                findings.push(finding);
            }
        }
    }
    let mut minimization_summaries = Vec::new();
    if plan.minimize {
        for finding in &mut findings {
            if let Some(template) = finding.evidence.as_ref() {
                let mut config =
                    crucible_engine::MinimizationConfig::automatic_full_controllable_window(
                        finding.failure.reproduction_artifact.artifact.seed(),
                        finding.failure.reproduction_artifact.artifact.schedule(),
                    );
                if let Some(relevant) = &finding.causally_relevant_decisions {
                    config = config.with_causally_relevant_seqs(relevant.iter().copied());
                }
                let run = finding
                    .failure
                    .reproduction_artifact
                    .minimize_preserving_signature(
                        config,
                        crucible_engine::SignaturePolicy::default_policy(),
                        &template.discovery_signature,
                        |candidate| {
                            crate::cli_triage_debug::triage_evidence_for_finding(
                                candidate.clone(),
                                template,
                            )
                            .map(|item| Some(item.discovery_signature))
                        },
                    )
                    .map_err(|error| {
                        backend_error(format!(
                            "campaign search finding minimization failed: {error}"
                        ))
                    })?;
                let original_len = run.original.artifact.schedule().len();
                let minimized_len = run.minimized.artifact.schedule().len();
                let attempts = run.attempts.len();
                let shrank = run.shrank();
                let updated_evidence = crate::cli_triage_debug::triage_evidence_for_finding(
                    run.minimized.clone(),
                    template,
                )
                .map_err(|error| {
                    backend_error(format!(
                        "rebuild minimized search finding evidence: {error}"
                    ))
                })?;
                finding.failure.configuration = run.minimized.configuration;
                finding.failure.reproduction_artifact = run.minimized;
                finding.evidence = Some(updated_evidence);
                minimization_summaries.push(format!(
                    "configuration={} original_decisions={original_len} minimized_decisions={minimized_len} attempts={attempts} shrank={shrank}",
                    finding.failure.configuration.to_hex(),
                ));
            }
        }
    }
    let reproductions = findings
        .iter()
        .map(|finding| {
            search_finding_reproduction_artifact_bytes(backend_plan, plan, finding, mutation)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let counterexample = findings
        .first()
        .zip(reproductions.first())
        .map(|(finding, artifact)| LocalDoubleSearchCounterexample {
            configuration: finding.failure.configuration,
            fingerprint: finding.failure.fingerprint,
            artifact_digest: content_address_bytes(artifact),
        });
    let exhausted =
        campaign.exploration_completion() == Some(GuardedCampaignExplorationCompletion::Exhausted);
    let report = LocalDoubleSearchReport {
        root,
        expansions: campaign.branch_acceptances().len(),
        explored: explored.len(),
        failures: findings.len(),
        property_findings: findings
            .iter()
            .filter(|finding| finding.outcome == OutcomeKind::Failed)
            .count(),
        timeout_findings: findings
            .iter()
            .filter(|finding| finding.outcome == OutcomeKind::Timeout)
            .count(),
        crash_findings: findings
            .iter()
            .filter(|finding| finding.outcome == OutcomeKind::Crashed)
            .count(),
        exhausted,
        failure_oracle: String::from("campaign-property-verdicts"),
        schedule_named_truths: plan
            .schedule_named_truths
            .as_ref()
            .map(|source| source.path.display().to_string())
            .unwrap_or_else(|| String::from("none")),
        schedule_named_truths_digest: plan
            .schedule_named_truths
            .as_ref()
            .map(|source| source.digest.clone())
            .unwrap_or_else(|| String::from("none")),
        retained_evidence: plan
            .retained_evidence
            .as_ref()
            .map(|source| source.path.display().to_string())
            .unwrap_or_else(|| String::from("none")),
        retained_evidence_digest: plan
            .retained_evidence
            .as_ref()
            .map(|source| source.digest.clone())
            .unwrap_or_else(|| String::from("none")),
        counterexample,
        replay_oracle_sampling: String::from("none"),
        replay_oracle_considered: 0,
        replay_oracle_sampled: 0,
        replay_oracle_skipped: 0,
    };
    let mut outcome = backend_command_outcome(thin_plan, backend_plan, ergonomics_plan);
    apply_local_double_search_report(&mut outcome, plan, &report);

    let store = crucible_engine::LocalDagStore::new(plan.store_root.clone());
    let mut evidence = Vec::with_capacity(findings.len());
    for finding in findings {
        let stored = finding
            .failure
            .reproduction_artifact
            .store_artifact(&store)
            .map_err(CliError::Store)?;
        if stored != finding.failure.reproduction_artifact.artifact.id() {
            return Err(artifact_error(
                "stored search finding artifact did not match its content identity",
            ));
        }
        if let Some(item) = finding.evidence {
            evidence.push(item);
        }
    }
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: outcome.canonical_log.len() as u64,
        node: String::from("qemu"),
        kind: String::from("search_campaign_execution"),
        summary: format!(
            "campaign={} final_snapshot={} observations={} branch_requests={} completion={:?} backend=live",
            campaign.campaign().as_str(),
            campaign.final_snapshot(),
            campaign.observations().len(),
            campaign.branch_acceptances().len(),
            campaign.exploration_completion(),
        ),
    });
    for (sequence, branch) in campaign.branch_acceptances().iter().enumerate() {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("qemu"),
            kind: String::from("search_campaign_branch"),
            summary: format!(
                "sequence={sequence} observation={} request={} snapshot={} maximum_attempts={} backend=live",
                branch.observation(),
                branch.request(),
                branch.snapshot(),
                branch.maximum_attempts(),
            ),
        });
    }
    if plan.formal_oracle.has_attached_oracles() {
        for observation in campaign.observations() {
            if let Some(guidance) = observation.formal_guidance() {
                let urgency = crucible_campaign::margin_urgency_score(&guidance.margins);
                outcome.canonical_log.push(CanonicalLogEntry {
                    sequence: outcome.canonical_log.len() as u64,
                    virtual_time_ticks: observation.virtual_time_ticks(),
                    node: String::from("formal-oracle"),
                    kind: String::from("search_formal_guidance"),
                    summary: format!(
                        "observation={} abstract_state_key={} transition_kind={} margin_urgency={} fork_priority={} recommended_anchor={}",
                        observation.id(),
                        guidance.abstract_state_key,
                        guidance.transition_kind,
                        urgency,
                        guidance.fork_interest.priority,
                        guidance.fork_interest.recommended_anchor,
                    ),
                });
            }
            for violation in observation.formal_oracle_violations() {
                outcome.canonical_log.push(CanonicalLogEntry {
                    sequence: outcome.canonical_log.len() as u64,
                    virtual_time_ticks: observation.virtual_time_ticks(),
                    node: String::from("formal-oracle"),
                    kind: String::from("search_formal_oracle_violation"),
                    summary: format!(
                        "observation={} label={} reason={}",
                        observation.id(),
                        violation.canonical_label(),
                        violation.reason,
                    ),
                });
            }
        }
    }
    for summary in minimization_summaries {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("qemu"),
            kind: String::from("search_finding_minimized"),
            summary,
        });
    }
    outcome.canonical_log_digest = canonical_log_digest(&outcome.canonical_log);
    append_qemu_control_plane_execution_proof(&mut outcome, backend, "search-campaign");
    Ok(QemuSearchExecution {
        outcome,
        materialized_states: campaign.observations().len() as u64,
        expansions: campaign.branch_acceptances().len() as u64,
        findings: evidence,
        reproduction_artifacts: reproductions,
    })
}

fn run_local_qemu_mutation_search_workflow(
    context: &QemuSearchDispatchContext<'_>,
    plan: &SearchDriverPlan,
    mutation_plans: Vec<crucible_engine::MaterializedSearchPlan>,
) -> Result<BackendCommandOutcome, CliError> {
    let original = plan.scenario.scenario_form();
    let total = mutation_plans.len();
    let mut selected_outcome = None;
    let mut findings = Vec::new();
    let mut reproduction_artifacts = Vec::new();
    let mut budget = MutationSearchBudget::new(plan.max_states);

    for (index, materialized) in mutation_plans.into_iter().enumerate() {
        let Some(case_budget) = budget.next_case_budget() else {
            break;
        };
        let materialized_plan = original
            .plan()
            .clone()
            .with_fault_signals_for_world(original.world(), materialized.plan.clone())
            .map_err(|error| {
                backend_error(format!("validate fault search candidate {index}: {error}"))
            })?;
        let form = original.with_plan(materialized_plan).map_err(|error| {
            backend_error(format!("rebuild fault search candidate {index}: {error}"))
        })?;
        let mut materialized_driver = plan.clone();
        materialized_driver.scenario = plan.scenario.with_form(form.clone());
        let execution = run_local_qemu_search_scenario(
            context,
            &materialized_driver,
            &form,
            case_budget,
            Some(&materialized),
        )?;
        budget.charge_states(execution.materialized_states);
        findings.extend(execution.findings);
        reproduction_artifacts.extend(execution.reproduction_artifacts);
        let mut outcome = execution.outcome;
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("search"),
            kind: String::from("signal_fault_mutation_case"),
            summary: format!(
                "candidate={} total={} provenance={} scenario={}",
                index,
                total,
                format_content_hash_ref(materialized.provenance),
                format_content_hash_ref(form.id())
            ),
        });
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("search"),
            kind: String::from("signal_fault_mutation_budget"),
            summary: format!(
                "global_max_states={} materialized_states={} expansions={} remaining={}",
                plan.max_states,
                execution.materialized_states,
                execution.expansions,
                budget.remaining_states
            ),
        });
        outcome.canonical_log_digest = canonical_log_digest(&outcome.canonical_log);

        merge_mutation_search_outcome(&mut selected_outcome, index, outcome);
        if plan.on_violation == SearchOnViolationArg::Stop
            && selected_outcome
                .as_ref()
                .is_some_and(|outcome| outcome.status.is_non_passing())
        {
            break;
        }
    }

    let mut outcome = selected_outcome
        .ok_or_else(|| backend_error("fault mutation search produced no candidates"))?;
    attach_qemu_findings_outputs(
        &mut outcome,
        &plan.store_root,
        &plan.artifact_dir,
        plan.findings_out.as_deref(),
        findings,
        reproduction_artifacts,
    )?;
    if outcome.reproduction_artifact.is_none() && !outcome.side_reproduction_artifacts.is_empty() {
        let (_, primary) = outcome.side_reproduction_artifacts.remove(0);
        outcome.artifact_digest = content_address_bytes(&primary);
        outcome.reproduction_artifact = Some(primary);
    }
    Ok(outcome)
}

fn merge_mutation_search_outcome(
    aggregate: &mut Option<BackendCommandOutcome>,
    candidate: usize,
    mut outcome: BackendCommandOutcome,
) {
    outcome.side_reproduction_artifacts = outcome
        .side_reproduction_artifacts
        .into_iter()
        .map(|(label, artifact)| {
            let label = if label.starts_with(&format!("mutation-{candidate}-")) {
                label
            } else {
                format!("mutation-{candidate}-{label}")
            };
            (label, artifact)
        })
        .collect();
    let Some(current) = aggregate.as_mut() else {
        *aggregate = Some(outcome);
        return;
    };
    current.stdout.append(&mut outcome.stdout);
    current.stderr.append(&mut outcome.stderr);
    for mut entry in outcome.canonical_log {
        entry.sequence = current.canonical_log.len() as u64;
        current.canonical_log.push(entry);
    }
    current
        .side_reproduction_artifacts
        .append(&mut outcome.side_reproduction_artifacts);
    if mutation_outcome_rank(outcome.status) > mutation_outcome_rank(current.status) {
        current.status = outcome.status;
        current.exit_code = outcome.exit_code;
        current.artifact_digest = outcome.artifact_digest;
    }
    current.canonical_log_digest = canonical_log_digest(&current.canonical_log);
}

const fn mutation_outcome_rank(status: BackendCommandStatus) -> u8 {
    match status {
        BackendCommandStatus::Passed => 0,
        BackendCommandStatus::Timeout => 1,
        BackendCommandStatus::Failed => 2,
        BackendCommandStatus::Crashed => 3,
    }
}

fn campaign_search_finding(
    plan: &SearchDriverPlan,
    accepted: &GuardedDefaultCampaignObservation,
) -> Result<Option<QemuSearchFinding>, CliError> {
    let mut outcome = accepted_observation_outcome(accepted);
    let supplemental = accepted.supplemental_finding();
    let formal_oracle_violation = match plan.formal_oracle.oracle_mode.oracle_mode() {
        crucible_session::FormalOracleMode::FailClosed
        | crucible_session::FormalOracleMode::Break => accepted.formal_oracle_violations().first(),
        crucible_session::FormalOracleMode::Observe => None,
    };
    if supplemental.is_some() || formal_oracle_violation.is_some() {
        outcome = OutcomeKind::Failed;
    }
    if !matches!(
        outcome,
        OutcomeKind::Failed | OutcomeKind::Timeout | OutcomeKind::Crashed
    ) {
        return Ok(None);
    }
    let timeout = (outcome == OutcomeKind::Timeout)
        .then(|| accepted_timeout_evidence(accepted))
        .transpose()?;
    let configuration = accepted.configuration();
    let supplemental_assertion = supplemental
        .map(|accepted_finding| {
            let oracle = QemuSearchSupplementalOracle::from_plan(plan)?.ok_or_else(|| {
                backend_error("campaign observation carries an unconfigured supplemental finding")
            })?;
            if accepted_finding.source() != oracle.source().identity() {
                return Err(backend_error(
                    "campaign supplemental finding source differs from the configured evidence",
                ));
            }
            let finding = oracle.assertion_finding(configuration).map_err(|error| {
                backend_error(format!("re-evaluate supplemental search finding: {error}"))
            })?;
            let finding = finding.ok_or_else(|| {
                backend_error(
                    "campaign supplemental finding did not reproduce from its bound evidence",
                )
            })?;
            let accepted_fingerprint = crucible_engine::ContentHash {
                bytes: accepted_finding.fingerprint().as_bytes(),
            };
            if finding.fingerprint() != accepted_fingerprint {
                return Err(backend_error(
                    "campaign supplemental finding fingerprint changed during projection",
                ));
            }
            Ok(finding)
        })
        .transpose()?;
    let coverage = crucible_engine::EventLogCoverageFeedback::from_event_log(
        accepted.evidence().event_log_entries(),
    );
    let fingerprint = match (&supplemental_assertion, formal_oracle_violation) {
        (Some(finding), _) => finding.fingerprint(),
        (None, Some(violation)) => violation
            .to_failure_signature(coverage.fingerprint())
            .content_hash(),
        (None, None) => {
            let failure_material = match timeout {
                Some(timeout) => timeout_failure_material(
                    timeout.budget_kind(),
                    timeout.budget_limit(),
                    timeout.observed_execution_quanta(),
                    timeout.frontier(),
                ),
                None => accepted_failure_material(accepted)?,
            };
            crucible_engine::ContentHash::from_canonical_material(
                "crucible.live-qemu-search-failure.v1",
                &format!(
                    "configuration={}\n{failure_material}",
                    configuration.id().to_hex(),
                ),
            )
        }
    };
    let reproduction_artifact = crucible_engine::FindingReproductionArtifact::capture(
        crucible_engine::FindingDiscoveryPath::StateSpaceSearch,
        fingerprint,
        plan.scenario.scenario_form(),
        configuration,
    )
    .map_err(|error| backend_error(format!("capture campaign search finding: {error}")))?;
    let event_frames = accepted_event_frames(accepted);
    let evidence = if let Some(timeout) = timeout {
        let timeout = crucible_engine::FailureTimeoutRecord::new(
            timeout.budget_kind(),
            Some(timeout.budget_limit()),
            timeout.observed_execution_quanta(),
            timeout.frontier(),
            None,
            None,
            reproduction_artifact.artifact.id(),
        );
        Some(
            crate::cli_triage_debug::triage_timeout_evidence(
                reproduction_artifact.clone(),
                timeout,
                coverage.fingerprint(),
                event_frames.clone(),
            )
            .map_err(|error| backend_error(format!("build campaign search evidence: {error}")))?,
        )
    } else if outcome == OutcomeKind::Crashed {
        None
    } else {
        let violation = match (supplemental_assertion, formal_oracle_violation) {
            (Some(finding), _) => {
                let mut violation = finding.into_violation();
                violation.reproduction_artifact = reproduction_artifact.artifact.id();
                violation
            }
            (None, Some(oracle_violation)) => property_violation_from_event_log(
                plan.scenario.scenario_form(),
                accepted.evidence().event_log_entries(),
                reproduction_artifact.artifact.id(),
            )
            .or_else(|_| {
                property_violation_from_frames(
                    plan.scenario.scenario_form(),
                    &event_frames,
                    reproduction_artifact.artifact.id(),
                )
            })
            .unwrap_or_else(|_| {
                formal_oracle_host_assertion_violation(
                    oracle_violation,
                    accepted.evidence().frontier(),
                    reproduction_artifact.artifact.id(),
                )
            }),
            (None, None) => property_violation_from_event_log(
                plan.scenario.scenario_form(),
                accepted.evidence().event_log_entries(),
                reproduction_artifact.artifact.id(),
            )
            .or_else(|_| {
                property_violation_from_frames(
                    plan.scenario.scenario_form(),
                    &event_frames,
                    reproduction_artifact.artifact.id(),
                )
            })?,
        };
        Some(
            crate::cli_triage_debug::triage_property_evidence_for_violation_with_entries(
                reproduction_artifact.clone(),
                violation,
                coverage.fingerprint(),
                accepted.evidence().event_log_entries().to_vec(),
                event_frames.clone(),
            )
            .map_err(|error| backend_error(format!("build campaign search evidence: {error}")))?,
        )
    };
    let causally_relevant_decisions = accepted.formal_guidance().and_then(|guidance| {
        if guidance.causally_relevant_seqs.is_empty() {
            return None;
        }
        let trace_index = crucible_engine::QuantumDecisionTraceIndex::from_event_log_entries(
            accepted.evidence().event_log_entries(),
        );
        let mapped: BTreeSet<u64> = trace_index
            .map_relevant_trace_seqs(guidance.causally_relevant_seqs.iter().copied())
            .into_iter()
            .filter_map(|decision_idx| u64::try_from(decision_idx).ok())
            .collect();
        (!mapped.is_empty()).then_some(mapped)
    });
    let fingerprints = accepted_terminal_fingerprints(plan.scenario.scenario_form(), accepted)?;
    Ok(Some(QemuSearchFinding {
        failure: crucible_engine::SearchDiscoveredFailure {
            configuration: configuration.id(),
            fingerprint,
            reproduction_artifact,
        },
        evidence,
        causally_relevant_decisions,
        outcome,
        frontier: accepted.evidence().frontier(),
        quanta: accepted.evidence().quanta(),
        event_frames,
        fingerprints,
        resolved_effect_trace: accepted
            .evidence()
            .resolved_effect_trace()
            .map(ToOwned::to_owned),
        replay_closure: accepted.replay_closure().clone(),
    }))
}

fn property_violation_from_event_log(
    scenario: &crucible_engine::ScenarioDefForm,
    entries: &[crucible_engine::SchedulerEventLogEntry],
    reproduction_artifact: crucible_engine::ContentHash,
) -> Result<crucible_engine::HostAssertionViolation, CliError> {
    let report = crucible_engine::OfflineAssertionChecker::new()
        .with_world_white_box_policies(scenario.world())
        .check_run(scenario.properties(), entries)
        .map_err(|error| {
            backend_error(format!(
                "evaluate scenario properties for campaign search finding: {error}"
            ))
        })?;
    let mut violations = report.violations().to_vec();
    violations.sort_by(|left, right| {
        (
            left.assertion.name.as_str(),
            left.at_virtual_time.ticks,
            left.at_icount.map(|value| value.retired),
            left.node.as_ref().map(|node| node.name.as_str()),
        )
            .cmp(&(
                right.assertion.name.as_str(),
                right.at_virtual_time.ticks,
                right.at_icount.map(|value| value.retired),
                right.node.as_ref().map(|node| node.name.as_str()),
            ))
    });
    let mut violation = violations.into_iter().next().ok_or_else(|| {
        backend_error("failed search observation did not violate a scenario assertion")
    })?;
    violation.reproduction_artifact = reproduction_artifact;
    Ok(violation)
}

fn formal_oracle_host_assertion_violation(
    violation: &crucible_session::FormalOracleViolation,
    frontier: crucible_engine::VirtualTime,
    reproduction_artifact: crucible_engine::ContentHash,
) -> crucible_engine::HostAssertionViolation {
    crucible_engine::HostAssertionViolation {
        assertion: crucible_engine::AssertionId::from_name(format!(
            "formal-oracle:{}:{}",
            violation.oracle_id, violation.invariant
        )),
        message: format!(
            "formal oracle `{}` violated `{}` ({}): {}",
            violation.oracle_id, violation.invariant, violation.failed_guard, violation.reason
        ),
        quantifier: crucible_engine::AssertionQuantifierKind::Always,
        event_kind: String::from("formal_oracle_violation"),
        at_icount: None,
        at_virtual_time: frontier,
        node: None,
        detail: violation.canonical_label(),
        reproduction_artifact,
    }
}

fn accepted_terminal_fingerprints(
    scenario: &crucible_engine::ScenarioDefForm,
    accepted: &GuardedDefaultCampaignObservation,
) -> Result<Vec<crucible_engine::FingerprintSample>, CliError> {
    let samples = accepted.evidence().terminal_fingerprints().ok_or_else(|| {
        artifact_error(format!(
            "campaign search observation `{}` has no authenticated terminal fingerprints",
            accepted.id()
        ))
    })?;
    let mut expected_nodes = scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.name.as_str())
        .collect::<Vec<_>>();
    expected_nodes.sort_unstable();
    let actual_nodes = samples
        .iter()
        .map(|sample| sample.node.name.as_str())
        .collect::<Vec<_>>();
    if actual_nodes != expected_nodes {
        return Err(artifact_error(format!(
            "campaign search terminal fingerprint nodes {actual_nodes:?} did not match sorted scenario VM nodes {expected_nodes:?}"
        )));
    }
    Ok(samples.to_vec())
}

fn accepted_observation_outcome(accepted: &GuardedDefaultCampaignObservation) -> OutcomeKind {
    stop_outcome_kind(accepted.properties(), accepted.observation().stop())
}

fn stop_outcome_kind(
    properties: &crucible_campaign::PropertyVerdictSet,
    stop: &StopOutcome,
) -> OutcomeKind {
    let property_failed = properties
        .properties()
        .values()
        .any(|evidence| evidence.verdict() == PropertyVerdict::Failed);
    if property_failed {
        return OutcomeKind::Failed;
    }
    match stop {
        StopOutcome::AssertionFailure(_) | StopOutcome::ScenarioFailure(_) => OutcomeKind::Failed,
        StopOutcome::ModeledTimeout(_)
        | StopOutcome::BoundedPrimaryTimeout { .. }
        | StopOutcome::PolicyTimeout { .. } => OutcomeKind::Timeout,
        StopOutcome::GuestCrash(_) => OutcomeKind::Crashed,
        StopOutcome::Reached(_) | StopOutcome::TerminalSuccess => OutcomeKind::Passed,
        StopOutcome::BoundedPrimaryReached { stop, .. } => match stop.primary() {
            StopCondition::VirtualTimePicoseconds(_)
            | StopCondition::ExecutionQuanta(_)
            | StopCondition::VirtualTimeOrExecutionQuanta { .. } => OutcomeKind::Timeout,
            _ => OutcomeKind::Passed,
        },
        StopOutcome::ObservationReached(proof) => match proof.satisfaction() {
            ObservationStopSatisfaction::SchedulerQuiescent => OutcomeKind::Passed,
            ObservationStopSatisfaction::AssertionViolationTransition => OutcomeKind::Failed,
            ObservationStopSatisfaction::ExecutionQuanta => OutcomeKind::Timeout,
        },
    }
}

fn accepted_failure_material(
    accepted: &GuardedDefaultCampaignObservation,
) -> Result<String, CliError> {
    failure_material_for_stop(accepted.properties(), accepted.observation().stop())
}

fn failure_material_for_stop(
    properties: &crucible_campaign::PropertyVerdictSet,
    stop: &StopOutcome,
) -> Result<String, CliError> {
    let mut violations = properties
        .properties()
        .iter()
        .filter(|(_, evidence)| evidence.verdict() == PropertyVerdict::Failed)
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    match stop {
        StopOutcome::AssertionFailure(property) => violations.push(property.clone()),
        StopOutcome::ScenarioFailure(reasons) => violations.extend(reasons.iter().cloned()),
        StopOutcome::ModeledTimeout(_)
        | StopOutcome::BoundedPrimaryTimeout { .. }
        | StopOutcome::PolicyTimeout { .. } => {}
        StopOutcome::ObservationReached(proof)
            if proof.satisfaction()
                == ObservationStopSatisfaction::AssertionViolationTransition =>
        {
            if let Some(witness) = proof.assertion_witness() {
                violations.push(witness.assertion().to_owned());
            }
        }
        StopOutcome::ObservationReached(_) => {}
        StopOutcome::GuestCrash(reason) => {
            if violations.is_empty() {
                return Ok(format!("kind=guest-crash\nreason={reason}"));
            }
        }
        StopOutcome::Reached(_)
        | StopOutcome::BoundedPrimaryReached { .. }
        | StopOutcome::TerminalSuccess => {}
    }
    violations.sort();
    violations.dedup();
    if violations.is_empty() {
        return Err(backend_error(
            "failed campaign observation retained no property or scenario failure identity",
        ));
    }
    Ok(format!(
        "kind=property\nviolations={}",
        violations.join("\n")
    ))
}

fn accepted_timeout_evidence(
    accepted: &GuardedDefaultCampaignObservation,
) -> Result<GuardedCampaignTimeoutEvidence, CliError> {
    let timeout = accepted.timeout().ok_or_else(|| {
        backend_error(format!(
            "campaign search observation `{}` has no authenticated timeout-budget record",
            accepted.id(),
        ))
    })?;
    if timeout.observation() != accepted.id() {
        return Err(backend_error(
            "campaign timeout evidence names another accepted observation",
        ));
    }
    Ok(timeout)
}

fn timeout_failure_material(
    budget_kind: crucible_engine::FailureTimeoutBudgetKind,
    budget_limit: u64,
    observed_execution_quanta: u64,
    frontier: crucible_engine::VirtualTime,
) -> String {
    let budget = match budget_kind {
        crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta => "execution-quanta",
        crucible_engine::FailureTimeoutBudgetKind::VirtualTime => "virtual-time",
    };
    format!(
        "kind=timeout\nbudget={budget}\nlimit={budget_limit}\nobserved_quanta={observed_execution_quanta}\nfrontier_ticks={}",
        frontier.ticks,
    )
}

fn accepted_event_frames(accepted: &GuardedDefaultCampaignObservation) -> Vec<Vec<u8>> {
    accepted
        .evidence()
        .event_log_entries()
        .iter()
        .map(|entry| {
            canonical_streaming_event_frame_bytes(&campaign_output_api::StreamingEventFrame {
                generation: 0,
                cursor: campaign_output_api::EventLogCursor::new(entry.sequence()),
                next_cursor: campaign_output_api::EventLogCursor::new(
                    entry.sequence().saturating_add(1),
                ),
                event: campaign_output_api::open_set_event_envelope_from_entry(entry),
            })
        })
        .collect()
}

fn campaign_search_error(operation: &str, error: impl std::error::Error + 'static) -> CliError {
    let mut message = operation.to_owned();
    let mut cause = Some(&error as &(dyn std::error::Error + 'static));

    for _ in 0..12 {
        let Some(current) = cause else { break };
        let rendered = current.to_string();
        if !message.contains(&rendered) {
            message.push_str(": ");
            message.extend(rendered.chars().take(1024));
        }
        cause = current.source();
    }
    if cause.is_some() {
        message.push_str(": further causes omitted");
    }

    backend_error(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_fingerprint_material_retains_budget_and_terminal_coordinate() {
        let material = timeout_failure_material(
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta,
            16,
            17,
            crucible_engine::VirtualTime { ticks: 42 },
        );
        assert_eq!(
            material,
            "kind=timeout\nbudget=execution-quanta\nlimit=16\nobserved_quanta=17\nfrontier_ticks=42"
        );

        let virtual_time_material = timeout_failure_material(
            crucible_engine::FailureTimeoutBudgetKind::VirtualTime,
            2_000_000_000_000,
            17,
            crucible_engine::VirtualTime {
                ticks: 2_000_000_000_000,
            },
        );
        assert_eq!(
            virtual_time_material,
            "kind=timeout\nbudget=virtual-time\nlimit=2000000000000\nobserved_quanta=17\nfrontier_ticks=2000000000000"
        );

        let changed_budget = timeout_failure_material(
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta,
            18,
            17,
            crucible_engine::VirtualTime { ticks: 42 },
        );
        let changed_quanta = timeout_failure_material(
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta,
            16,
            18,
            crucible_engine::VirtualTime { ticks: 42 },
        );
        let changed_frontier = timeout_failure_material(
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta,
            16,
            17,
            crucible_engine::VirtualTime { ticks: 43 },
        );

        assert_ne!(material, virtual_time_material);
        assert_ne!(material, changed_budget);
        assert_ne!(material, changed_quanta);
        assert_ne!(material, changed_frontier);
    }

    #[test]
    fn search_budget_resolution_uses_clean_defaults_and_honors_explicit_overrides()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let scenario_ref = RunScenarioRef::BuiltInExample {
            name: String::from("happy-path"),
            scenario: scenario.scenario_def(),
            form: scenario.clone(),
        };
        let mut plan = SearchDriverPlan {
            campaign_deployment: None,
            scenario: scenario_ref,
            strategy_arg: SearchStrategyArg::Bfs,
            engine_strategy: crucible_engine::SearchStrategy::BreadthFirst,
            max_depth: None,
            max_states: 1,
            max_virtual_time: None,
            max_virtual_time_ticks: None,
            max_quanta: None,
            budget: crucible_engine::SearchBudget::new(1),
            on_violation: SearchOnViolationArg::Stop,
            explicit_on_violation: false,
            store_root: PathBuf::from("./.crucible/store"),
            artifact_dir: PathBuf::from("./.crucible"),
            findings_out: None,
            minimize: false,
            schedule_named_truths: None,
            retained_evidence: None,
            delegates_policy_to_advanced_engine: true,
            opportunistic_replay_oracle_sampling: true,
            counterexamples_are_self_contained: true,
            formal_oracle: FormalOracleArgs::default(),
            guest_assets: GuestAssetOverrides::default(),
            execution_limits: ExecutionLimitOverrides::default(),
            campaign_limits: crucible_daemon::GuardedCampaignRunLimits::default(),
            resource_limits: UnprivilegedResourceOverrides::default(),
        };

        assert_eq!(
            resolved_search_quantum_limit(&plan),
            PRODUCTION_CLI_QUANTUM_BUDGET,
        );
        assert_eq!(
            resolved_search_run_ceiling_ticks(&plan, &scenario),
            scenario_run_ceiling_ticks(&scenario),
        );

        let override_ticks = parse_run_duration_budget_ticks("750ms")
            .ok_or_else(|| std::io::Error::other("parse 750ms"))?;
        plan.max_virtual_time = Some(String::from("750ms"));
        plan.max_virtual_time_ticks = Some(override_ticks);
        plan.max_quanta = Some(64);
        assert_eq!(resolved_search_quantum_limit(&plan), 64);
        assert_eq!(
            resolved_search_run_ceiling_ticks(&plan, &scenario),
            override_ticks,
        );
        Ok(())
    }

    #[test]
    fn guest_crash_search_finding_records_crash_material_and_reproduction_artifact()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let configuration = crucible_engine::Configuration::genesis(scenario.scenario_def());
        let empty_properties = crucible_campaign::PropertyVerdictSet::new(BTreeMap::new())?;
        let stop = StopOutcome::GuestCrash(String::from("kernel-panic"));

        assert_eq!(
            stop_outcome_kind(&empty_properties, &stop),
            OutcomeKind::Crashed
        );
        assert_eq!(
            failure_material_for_stop(&empty_properties, &stop)?,
            "kind=guest-crash\nreason=kernel-panic"
        );

        let temp = tempfile::TempDir::new()?;
        let store_root = temp.path().join("store");
        let artifact_dir = temp.path().join("artifacts");
        let scenario_ref = RunScenarioRef::BuiltInExample {
            name: String::from("happy-path"),
            scenario: scenario.scenario_def(),
            form: scenario.clone(),
        };
        let plan = SearchDriverPlan {
            campaign_deployment: None,
            scenario: scenario_ref,
            strategy_arg: SearchStrategyArg::Bfs,
            engine_strategy: crucible_engine::SearchStrategy::BreadthFirst,
            max_depth: None,
            max_states: 1,
            max_virtual_time: Some(String::from("500ms")),
            max_virtual_time_ticks: parse_run_duration_budget_ticks("500ms"),
            max_quanta: Some(32),
            budget: crucible_engine::SearchBudget::new(1),
            on_violation: SearchOnViolationArg::Stop,
            explicit_on_violation: false,
            store_root: store_root.clone(),
            artifact_dir: artifact_dir.clone(),
            findings_out: None,
            minimize: false,
            schedule_named_truths: None,
            retained_evidence: None,
            delegates_policy_to_advanced_engine: true,
            opportunistic_replay_oracle_sampling: true,
            counterexamples_are_self_contained: true,
            formal_oracle: FormalOracleArgs::default(),
            guest_assets: GuestAssetOverrides::default(),
            execution_limits: ExecutionLimitOverrides::default(),
            campaign_limits: crucible_daemon::GuardedCampaignRunLimits::default(),
            resource_limits: UnprivilegedResourceOverrides::default(),
        };
        let fingerprint = crucible_engine::ContentHash::from_canonical_material(
            "crucible.live-qemu-search-failure.v1",
            &format!(
                "configuration={}\nkind=guest-crash\nreason=kernel-panic",
                configuration.id().to_hex(),
            ),
        );
        let reproduction_artifact = crucible_engine::FindingReproductionArtifact::capture(
            crucible_engine::FindingDiscoveryPath::StateSpaceSearch,
            fingerprint,
            &scenario,
            &configuration,
        )?;
        let fingerprints = scenario
            .world()
            .vm_nodes()
            .iter()
            .map(|node| crucible_engine::FingerprintSample {
                node: node.id.clone(),
                at: crucible_engine::VirtualTime { ticks: 10 },
                fingerprint: crucible_engine::ExecutionFingerprint {
                    hash: crucible_engine::ContentHash::from_bytes(node.id.name.as_bytes()),
                },
            })
            .collect();
        let finding = QemuSearchFinding {
            failure: crucible_engine::SearchDiscoveredFailure {
                configuration: configuration.id(),
                fingerprint,
                reproduction_artifact,
            },
            evidence: None,
            causally_relevant_decisions: None,
            outcome: OutcomeKind::Crashed,
            frontier: crucible_engine::VirtualTime { ticks: 10 },
            quanta: 2,
            event_frames: Vec::new(),
            fingerprints,
            resolved_effect_trace: None,
            replay_closure:
                crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::from_canonical_bytes(
                    b"CCRC\0\0\0\x01\0\0\0\0",
                )?,
        };
        let backend_plan = BackendSelectionPlan {
            subcommand: CliSubcommand::Search,
            target: BackendExecutionTarget::Local,
            requested_backend: Backend::Qemu,
            resolved_backend: Some(ResolvedLocalBackend::Qemu {
                qemu: PathBuf::from("/nix/store/test-qemu/bin/qemu-system-x86_64"),
                plugin: PathBuf::from("/nix/store/test-plugin/lib/libcrucible_qemu_plugin.so"),
                qemu_build_id: content_address_bytes(b"test-qemu-build"),
                qemu_atomic_patch_hash: content_address_bytes(b"test-patch-hash"),
                plugin_abi: String::from("crucible-plugin-v1"),
                shmem_abi_version: String::from("crucible-shmem-v1"),
                qemu_source: QemuDiscoverySource::Flag,
                plugin_source: QemuDiscoverySource::Flag,
            }),
            reason: BackendSelectionReason::ExplicitQemu,
            daemon: None,
            daemon_security: None,
            remote_uses_control_api: false,
            local_uses_simulation_backend: true,
            local_remote_equivalence_contract: true,
        };

        let artifact_bytes =
            search_finding_reproduction_artifact_bytes(&backend_plan, &plan, &finding, None)?;
        assert!(!artifact_bytes.is_empty());

        let thin_plan = CliThinWrapperPlan {
            subcommand: CliSubcommand::Search,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: Vec::new(),
            state_references: Vec::new(),
        };
        let mut outcome = backend_command_outcome(&thin_plan, &backend_plan, None);
        let report = LocalDoubleSearchReport {
            root: configuration.id(),
            expansions: 0,
            explored: 1,
            failures: 1,
            property_findings: 0,
            timeout_findings: 0,
            crash_findings: 1,
            exhausted: false,
            failure_oracle: String::from("campaign-property-verdicts"),
            schedule_named_truths: String::from("none"),
            schedule_named_truths_digest: String::from("none"),
            retained_evidence: String::from("none"),
            retained_evidence_digest: String::from("none"),
            counterexample: Some(LocalDoubleSearchCounterexample {
                configuration: configuration.id(),
                fingerprint,
                artifact_digest: content_address_bytes(&artifact_bytes),
            }),
            replay_oracle_sampling: String::from("none"),
            replay_oracle_considered: 0,
            replay_oracle_sampled: 0,
            replay_oracle_skipped: 0,
        };
        apply_local_double_search_report(&mut outcome, &plan, &report);
        attach_qemu_findings_outputs(
            &mut outcome,
            &store_root,
            &artifact_dir,
            None,
            Vec::new(),
            vec![artifact_bytes.clone()],
        )?;

        assert_eq!(outcome.status, BackendCommandStatus::Crashed);
        assert_eq!(outcome.exit_code, 3);
        assert_eq!(outcome.reproduction_artifact, Some(artifact_bytes.clone()));
        assert_eq!(
            outcome.artifact_digest,
            content_address_bytes(&artifact_bytes)
        );
        Ok(())
    }

    #[test]
    fn standalone_search_unprivileged_deployment_handles_exploration_fallback_without_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::TempDir::new()?;
        let artifact_dir = temp.path().join("artifacts");
        std::fs::create_dir_all(&artifact_dir)?;

        let deployment = resolve_cli_attempt_deployment(None, &artifact_dir)?;
        assert!(matches!(
            deployment.host,
            crucible_daemon::QemuAttemptHostConfig::Unprivileged(_)
        ));

        let node = crucible_engine::WorldNode {
            id: crucible_engine::NodeId {
                name: String::from("node-0"),
            },
            arch: crucible_engine::VmArchitecture::X86_64,
            memory_mib: 256,
            cmdline: String::from("console=ttyS0"),
            kernel: None,
            initrd: None,
            root_image: None,
            smp_vcpus: crucible_engine::NodeTemplate::DEFAULT_SMP_VCPUS,
            ready_point: crucible_engine::ReadyPoint::AgentSignal,
            white_box: crucible_engine::WhiteBoxPolicy::Enabled,
        };
        let world = crucible_engine::World::from_nodes(vec![node])?;
        let scenario = crucible_engine::ScenarioDefForm::from_components(
            &world,
            &crucible_engine::Plan::empty(),
            &crucible_engine::Properties::empty(),
            crucible_engine::Seed::from_u64(0x5ea1_c401),
        )?;
        let lifecycle = crucible_daemon::ProductionVmLifecycleConfig::new(
            temp.path().join("missing-qemu-system-x86_64"),
            temp.path().join("missing-libcrucible_plugin.so"),
            temp.path().join("missing-kernel"),
            temp.path().join("missing-root.ext4"),
            deployment.run_state_root.clone(),
        )
        .with_run_ceiling_ticks(1_000_000)
        .with_quantum_budget(8);
        let exploration = GuardedCampaignExploration::new(
            4,
            Some(2),
            true,
            GuardedCampaignExplorationStrategy::BreadthFirst,
        )?;
        let request = GuardedDefaultCampaignRunRequest::new(
            scenario.clone(),
            scenario.scenario_def().seed(),
            env!("CARGO_PKG_VERSION"),
            content_address_bytes(b"test-unprivileged-search-qemu"),
            lifecycle,
            deployment.host,
            deployment.resources,
        )
        .with_exploration(exploration);

        // Unauthenticated dummy QEMU paths fall back cleanly to the fresh runner
        // (never panicking or requiring root/cgroups) and surface the missing binary error.
        let error = run_guarded_default_campaign(request)
            .expect_err("missing dummy QEMU binary must fail cleanly");
        assert!(matches!(
            error,
            crucible_daemon::qemu_campaign_lifecycle::GuardedDefaultCampaignRunError::Supervisor(_)
        ));
        Ok(())
    }

    #[test]
    fn budget_bounded_search_with_zero_failures_passes_without_reproduction_artifact()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::TempDir::new()?;
        let store_root = temp.path().join("store");
        let artifact_dir = temp.path().join("artifacts");
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let configuration = crucible_engine::Configuration::genesis(scenario.scenario_def());
        let scenario_ref = RunScenarioRef::BuiltInExample {
            name: String::from("happy-path"),
            scenario: scenario.scenario_def(),
            form: scenario,
        };
        let plan = SearchDriverPlan {
            campaign_deployment: None,
            scenario: scenario_ref,
            strategy_arg: SearchStrategyArg::Bfs,
            engine_strategy: crucible_engine::SearchStrategy::BreadthFirst,
            max_depth: Some(2),
            max_states: 4,
            max_virtual_time: None,
            max_virtual_time_ticks: None,
            max_quanta: None,
            budget: crucible_engine::SearchBudget::new(4),
            on_violation: SearchOnViolationArg::Stop,
            explicit_on_violation: false,
            store_root: store_root.clone(),
            artifact_dir: artifact_dir.clone(),
            findings_out: None,
            minimize: false,
            schedule_named_truths: None,
            retained_evidence: None,
            delegates_policy_to_advanced_engine: true,
            opportunistic_replay_oracle_sampling: true,
            counterexamples_are_self_contained: true,
            formal_oracle: FormalOracleArgs::default(),
            guest_assets: GuestAssetOverrides::default(),
            execution_limits: ExecutionLimitOverrides::default(),
            campaign_limits: crucible_daemon::GuardedCampaignRunLimits::default(),
            resource_limits: UnprivilegedResourceOverrides::default(),
        };
        let backend_plan = BackendSelectionPlan {
            subcommand: CliSubcommand::Search,
            target: BackendExecutionTarget::Local,
            requested_backend: Backend::Qemu,
            resolved_backend: Some(ResolvedLocalBackend::Qemu {
                qemu: PathBuf::from("/nix/store/test-qemu/bin/qemu-system-x86_64"),
                plugin: PathBuf::from("/nix/store/test-plugin/lib/libcrucible_qemu_plugin.so"),
                qemu_build_id: content_address_bytes(b"test-qemu-build"),
                qemu_atomic_patch_hash: content_address_bytes(b"test-patch-hash"),
                plugin_abi: String::from("crucible-plugin-v1"),
                shmem_abi_version: String::from("crucible-shmem-v1"),
                qemu_source: QemuDiscoverySource::Flag,
                plugin_source: QemuDiscoverySource::Flag,
            }),
            reason: BackendSelectionReason::ExplicitQemu,
            daemon: None,
            daemon_security: None,
            remote_uses_control_api: false,
            local_uses_simulation_backend: true,
            local_remote_equivalence_contract: true,
        };
        let thin_plan = CliThinWrapperPlan {
            subcommand: CliSubcommand::Search,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: Vec::new(),
            state_references: Vec::new(),
        };

        let mut bounded_outcome = backend_command_outcome(&thin_plan, &backend_plan, None);
        let bounded_report = LocalDoubleSearchReport {
            root: configuration.id(),
            expansions: 3,
            explored: 4,
            failures: 0,
            property_findings: 0,
            timeout_findings: 0,
            crash_findings: 0,
            exhausted: false,
            failure_oracle: String::from("campaign-property-verdicts"),
            schedule_named_truths: String::from("none"),
            schedule_named_truths_digest: String::from("none"),
            retained_evidence: String::from("none"),
            retained_evidence_digest: String::from("none"),
            counterexample: None,
            replay_oracle_sampling: String::from("none"),
            replay_oracle_considered: 0,
            replay_oracle_sampled: 0,
            replay_oracle_skipped: 0,
        };
        apply_local_double_search_report(&mut bounded_outcome, &plan, &bounded_report);
        attach_qemu_findings_outputs(
            &mut bounded_outcome,
            &store_root,
            &artifact_dir,
            None,
            Vec::new(),
            Vec::new(),
        )?;

        assert_eq!(bounded_outcome.status, BackendCommandStatus::Passed);
        assert_eq!(bounded_outcome.exit_code, 0);
        assert!(bounded_outcome.reproduction_artifact.is_none());
        let line = bounded_outcome
            .stdout
            .iter()
            .find(|line| line.starts_with("search-run\t"))
            .expect("budget-bounded search must emit a search-run line");
        assert!(line.contains("exhausted=false"));
        assert!(line.contains("budget_exhausted=true"));
        assert!(line.contains("failures=0"));
        assert!(line.contains("status=passed"));

        let cli = Cli::parse_from([
            String::from("crucible"),
            String::from("--quiet"),
            String::from("--artifact-dir"),
            artifact_dir.display().to_string(),
            String::from("search"),
            String::from("happy-path"),
            String::from("--max-states"),
            String::from("4"),
        ]);
        emit_backend_command_output(&cli, &bounded_outcome)?;

        let mut timeout_outcome = backend_command_outcome(&thin_plan, &backend_plan, None);
        let timeout_report = LocalDoubleSearchReport {
            failures: 1,
            timeout_findings: 1,
            ..bounded_report
        };
        apply_local_double_search_report(&mut timeout_outcome, &plan, &timeout_report);
        assert_eq!(timeout_outcome.status, BackendCommandStatus::Timeout);
        assert_eq!(timeout_outcome.exit_code, 2);
        Ok(())
    }
}
