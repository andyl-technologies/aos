//! Coverage-guided live QEMU fuzzing through the guarded campaign owner.

use super::*;

use crucible_campaign::{StopCondition, StopOutcome};
use crucible_daemon::qemu_campaign_lifecycle::{
    GuardedCampaignExploration, GuardedCampaignExplorationStrategy, GuardedDefaultCampaignRun,
    GuardedDefaultCampaignRunRequest, run_guarded_default_campaign,
};

#[path = "fuzz/corpus.rs"]
mod corpus;
use corpus::{load_qemu_fuzz_corpus, persist_qemu_fuzz_corpus};

fn resolved_fuzz_run_ceiling_ticks(
    plan: &FuzzDriverPlan,
    scenario: &crucible_engine::ScenarioDefForm,
) -> u64 {
    plan.max_virtual_time_ticks
        .unwrap_or_else(|| scenario_run_ceiling_ticks(scenario))
}

fn resolved_fuzz_quantum_limit(plan: &FuzzDriverPlan) -> u64 {
    plan.max_quanta.unwrap_or(PRODUCTION_CLI_QUANTUM_BUDGET)
}

pub(crate) fn run_local_qemu_fuzz_workflow(
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    plan: &FuzzDriverPlan,
) -> Result<BackendCommandOutcome, CliError> {
    let backend = backend_plan
        .resolved_backend
        .as_ref()
        .ok_or_else(|| backend_error("local QEMU fuzz requires a resolved backend"))?;
    let family = load_fuzz_family(plan)?;
    let lifecycle_artifacts =
        std::sync::Arc::new(crucible_engine::LocalDagStore::new(plan.store_root.clone()));
    let deployment = resolve_cli_attempt_deployment_with_overrides(
        plan.campaign_deployment.as_deref(),
        &plan.artifact_dir,
        &plan.resource_limits,
    )?;
    let quantum_limit = resolved_fuzz_quantum_limit(plan);
    let config = crucible_daemon::with_production_qemu_coverage(
        production_qemu_lifecycle_config(backend, &plan.guest_assets, &deployment.run_state_root)?,
        true,
    )
    .with_quantum_budget(quantum_limit)
    .with_world_artifacts(lifecycle_artifacts.clone())
    .with_signal_artifacts(lifecycle_artifacts);
    let config =
        deployment.apply_lifecycle_overrides(config, &plan.execution_limits, &plan.resource_limits);
    let verify_determinism_findings = deployment.verify_determinism_findings;
    if deployment.resources.maximum_execution_quanta() < quantum_limit {
        return Err(backend_error(format!(
            "campaign deployment admits {} execution quanta, below the fuzz requirement of {quantum_limit}",
            deployment.resources.maximum_execution_quanta(),
        )));
    }
    let execution_context = QemuFuzzExecutionContext {
        config: &config,
        host: &deployment.host,
        resources: deployment.resources,
        verify_determinism_findings,
        plan,
        backend_plan,
    };
    let previous_corpus = match &plan.corpus {
        Some(corpus) => load_qemu_fuzz_corpus(corpus)?,
        None => Vec::new(),
    };
    let mut execution = execute_qemu_fuzz_iterations(&execution_context, &family, previous_corpus)?;
    let mut minimization_summaries = Vec::new();
    if plan.minimize {
        let store = crucible_engine::LocalDagStore::new(plan.store_root.clone());
        for retained in &mut execution.retained_findings {
            if let Some(template) = retained.evidence.as_ref() {
                let config =
                    crucible_engine::MinimizationConfig::automatic_full_controllable_window(
                        retained.finding.artifact.seed(),
                        retained.finding.artifact.schedule(),
                    );
                let run = retained
                    .finding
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
                        backend_error(format!("QEMU fuzz finding minimization failed: {error}"))
                    })?;
                let original_len = run.original.artifact.schedule().len();
                let minimized_len = run.minimized.artifact.schedule().len();
                let attempts = run.attempts.len();
                let shrank = run.shrank();
                let stored = run
                    .minimized
                    .store_artifact(&store)
                    .map_err(CliError::Store)?;
                if stored != run.minimized.artifact.id() {
                    return Err(artifact_error(
                        "stored minimized fuzz finding artifact did not match its content identity",
                    ));
                }
                let updated_evidence = crate::cli_triage_debug::triage_evidence_for_finding(
                    run.minimized.clone(),
                    template,
                )
                .map_err(|error| {
                    backend_error(format!("rebuild minimized fuzz finding evidence: {error}"))
                })?;
                retained.finding = run.minimized;
                retained.evidence = Some(updated_evidence);
                minimization_summaries.push(format!(
                    "configuration={} original_decisions={original_len} minimized_decisions={minimized_len} attempts={attempts} shrank={shrank}",
                    retained.finding.configuration.to_hex(),
                ));
            }
        }
    }
    let (retained_entries, store_puts) = match &plan.corpus {
        Some(corpus) => persist_qemu_fuzz_corpus(corpus, &execution.corpus_candidates)?,
        None => (0, 0),
    };
    let mut report = FuzzExecutionReport {
        family: plan.family.label(),
        corpus: plan.corpus.clone(),
        iterations: execution.campaigns.len(),
        coverage_biased_order: execution
            .campaigns
            .iter()
            .map(|campaign| campaign.branch_requests)
            .sum(),
        new_coverage: execution.new_coverage,
        retained_entries,
        admissions: execution.admissions,
        replay_oracle_validations: execution.replay_oracle_validations,
        generated_mutants: execution
            .campaigns
            .iter()
            .map(|campaign| campaign.override_observations as u64)
            .sum(),
        store_puts,
        property_findings: 0,
        timeout_findings: 0,
        crash_findings: 0,
    };
    report.property_findings = execution
        .retained_findings
        .iter()
        .filter(|retained| retained.status == BackendCommandStatus::Failed)
        .count();
    report.timeout_findings = execution
        .retained_findings
        .iter()
        .filter(|retained| retained.status == BackendCommandStatus::Timeout)
        .count();
    report.crash_findings = execution
        .retained_findings
        .iter()
        .filter(|retained| retained.status == BackendCommandStatus::Crashed)
        .count();
    let mut outcome = backend_command_outcome(thin_plan, backend_plan, ergonomics_plan);
    apply_fuzz_execution_report(&mut outcome, plan, &report);
    for (index, feedback) in execution.feedback.iter().enumerate() {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("qemu"),
            kind: String::from("fuzz_coverage_feedback"),
            summary: format!(
                "iteration={index}\tblocks={}\tfingerprint={}",
                feedback.projection().len(),
                feedback.fingerprint().to_hex()
            ),
        });
    }
    for campaign in &execution.campaigns {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: campaign.frontier.ticks,
            node: String::from("campaign"),
            kind: String::from("fuzz_campaign_execution"),
            summary: format!(
                "iteration={} sample_index={} energy={} parent={} campaign={} snapshot={} observation={} configuration={} stop={} observations={} branch_requests={} override_observations={} quanta={} backend=live",
                campaign.iteration,
                campaign.sample_index,
                campaign.energy,
                campaign.parent.as_deref().unwrap_or("seed"),
                campaign.campaign,
                campaign.snapshot,
                campaign.observation,
                campaign.configuration.to_hex(),
                campaign.stop,
                campaign.accepted_observations,
                campaign.branch_requests,
                campaign.override_observations,
                campaign.quanta,
            ),
        });
    }
    for summary in minimization_summaries {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("fuzz"),
            kind: String::from("fuzz_finding_minimized"),
            summary,
        });
    }
    let mut findings = Vec::with_capacity(execution.retained_findings.len());
    let mut reproduction_artifacts = Vec::with_capacity(execution.retained_findings.len());
    for retained in execution.retained_findings {
        if let Some(evidence) = retained.evidence {
            findings.push(evidence);
        }
        reproduction_artifacts.push(retained.reproduction);
    }
    attach_qemu_findings_outputs(
        &mut outcome,
        &plan.store_root,
        &plan.artifact_dir,
        plan.findings_out.as_deref(),
        findings,
        reproduction_artifacts,
    )?;
    append_qemu_control_plane_execution_proof(&mut outcome, backend, "fuzz-live-campaign");
    Ok(outcome)
}

#[derive(Default)]
struct QemuFuzzExecution {
    feedback: Vec<crucible_engine::EventLogCoverageFeedback>,
    corpus_candidates: Vec<LiveFuzzCorpusCandidate>,
    admissions: usize,
    replay_oracle_validations: u64,
    new_coverage: usize,
    campaigns: Vec<QemuFuzzCampaignRecord>,
    retained_findings: Vec<QemuFuzzRetainedFinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QemuFuzzRetainedFinding {
    finding: crucible_engine::FindingReproductionArtifact,
    status: BackendCommandStatus,
    evidence: Option<TriageFindingEvidence>,
    reproduction: Vec<u8>,
}

struct LiveFuzzCorpusCandidate {
    artifact: crucible_engine::ReproductionArtifact,
    feedback: crucible_engine::EventLogCoverageFeedback,
    coverage_entries: Vec<crucible_engine::SchedulerEventLogEntry>,
    coverage_ids: std::collections::BTreeSet<crucible_engine::ContentHash>,
    novel_coverage: usize,
    parent: Option<crucible_engine::ContentHash>,
    sample_index: u64,
    energy: u64,
    replay_closure: crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure,
    resumable_choice: bool,
    descriptor: Option<crucible_engine::ContentHash>,
}

struct QemuFuzzCampaignRecord {
    iteration: u64,
    sample_index: u64,
    energy: u64,
    parent: Option<String>,
    campaign: String,
    snapshot: crucible_campaign::CampaignSnapshotId,
    observation: crucible_campaign::ObservationId,
    configuration: crucible_engine::ContentHash,
    stop: String,
    accepted_observations: usize,
    branch_requests: usize,
    override_observations: usize,
    frontier: crucible_engine::VirtualTime,
    quanta: u64,
}

fn qemu_build_id(backend_plan: &BackendSelectionPlan) -> Result<String, CliError> {
    match backend_plan.resolved_backend.as_ref() {
        Some(ResolvedLocalBackend::Qemu { qemu_build_id, .. }) => Ok(qemu_build_id.clone()),
        #[cfg(any(test, feature = "test-double"))]
        Some(ResolvedLocalBackend::Double) => Err(backend_error(
            "campaign QEMU fuzz requires a resolved production backend",
        )),
        None => Err(backend_error(
            "campaign QEMU fuzz requires a resolved backend",
        )),
    }
}

fn qemu_fuzz_campaign_status(
    campaign: &GuardedDefaultCampaignRun,
    configured_quantum_limit: u64,
) -> Result<(BackendCommandStatus, OutcomeKind, bool), CliError> {
    qemu_fuzz_stop_status(
        campaign.terminal().observation().stop(),
        configured_quantum_limit,
    )
}

fn qemu_fuzz_stop_status(
    stop: &StopOutcome,
    configured_quantum_limit: u64,
) -> Result<(BackendCommandStatus, OutcomeKind, bool), CliError> {
    match stop {
        StopOutcome::Reached(StopCondition::NextChoiceOrExecutionQuanta { execution_quanta })
            if *execution_quanta == configured_quantum_limit =>
        {
            Ok((BackendCommandStatus::Passed, OutcomeKind::Passed, true))
        }
        StopOutcome::TerminalSuccess => {
            Ok((BackendCommandStatus::Passed, OutcomeKind::Passed, true))
        }
        StopOutcome::ModeledTimeout(name) if name == "execution-quanta" => {
            Ok((BackendCommandStatus::Timeout, OutcomeKind::Timeout, true))
        }
        StopOutcome::ModeledTimeout(_)
        | StopOutcome::BoundedPrimaryTimeout { .. }
        | StopOutcome::PolicyTimeout { .. } => {
            Ok((BackendCommandStatus::Timeout, OutcomeKind::Timeout, false))
        }
        StopOutcome::GuestCrash(_) => {
            Ok((BackendCommandStatus::Crashed, OutcomeKind::Crashed, false))
        }
        StopOutcome::AssertionFailure(_) | StopOutcome::ScenarioFailure(_) => {
            Ok((BackendCommandStatus::Failed, OutcomeKind::Failed, false))
        }
        StopOutcome::Reached(_)
        | StopOutcome::BoundedPrimaryReached { .. }
        | StopOutcome::ObservationReached(_) => Err(backend_error(
            "campaign fuzz ended at an unexpected campaign boundary",
        )),
    }
}

fn qemu_fuzz_campaign_stop_label(stop: &StopOutcome) -> String {
    match stop {
        StopOutcome::Reached(condition) => format!("reached:{condition:?}"),
        StopOutcome::BoundedPrimaryReached { stop, proof } => format!(
            "bounded-primary-reached:{:?}:frontier-ps={}:quanta={}",
            stop.primary(),
            proof.frontier_picoseconds(),
            proof.completed_quanta()
        ),
        StopOutcome::BoundedPrimaryTimeout { stop, proof } => format!(
            "bounded-primary-timeout:{:?}:frontier-ps={}:quanta={}",
            stop.primary(),
            proof.frontier_picoseconds(),
            proof.completed_quanta()
        ),
        StopOutcome::PolicyTimeout { stop, kind, proof } => format!(
            "policy-timeout:{kind:?}:{:?}:frontier-ps={}:quanta={}",
            stop.primary(),
            proof.frontier_picoseconds(),
            proof.completed_quanta()
        ),
        StopOutcome::TerminalSuccess => String::from("terminal-success"),
        StopOutcome::ModeledTimeout(name) => format!("modeled-timeout:{name}"),
        StopOutcome::GuestCrash(class) => format!("guest-crash:{class}"),
        StopOutcome::AssertionFailure(property) => format!("assertion-failure:{property}"),
        StopOutcome::ScenarioFailure(reasons) => {
            format!("scenario-failure:{}", reasons.join(","))
        }
        StopOutcome::ObservationReached(proof) => format!(
            "observation-reached:{:?}:{:?}",
            proof.condition(),
            proof.satisfaction()
        ),
    }
}

struct QemuFuzzExecutionContext<'a> {
    config: &'a production_api::ProductionVmLifecycleConfig,
    host: &'a crucible_daemon::QemuAttemptHostConfig,
    resources: crucible_campaign::AttemptResourceLimits,
    verify_determinism_findings: bool,
    plan: &'a FuzzDriverPlan,
    backend_plan: &'a BackendSelectionPlan,
}

fn authenticate_qemu_fuzz_campaign(
    form: &crucible_engine::ScenarioDefForm,
    campaign: &GuardedDefaultCampaignRun,
    parent: Option<crucible_engine::ContentHash>,
    sample_index: u64,
    energy: u64,
) -> Result<(usize, Vec<LiveFuzzCorpusCandidate>), CliError> {
    let mut override_observations = 0;
    let mut candidates = Vec::with_capacity(campaign.observations().len());

    for accepted in campaign.observations() {
        let configuration = accepted.configuration();
        accepted
            .replay_closure()
            .validate_for_schedule(form, &configuration.schedule)
            .map_err(|error| {
                artifact_error(format!("authenticate QEMU fuzz choice replay: {error}"))
            })?;

        let artifact = capture_qemu_fuzz_reproduction(form, configuration)?;
        override_observations += usize::from(
            configuration
                .schedule
                .decisions()
                .iter()
                .any(|decision| matches!(decision, crucible_engine::Decision::Override(_))),
        );
        let feedback = crucible_engine::EventLogCoverageFeedback::from_event_log(
            accepted.evidence().event_log_entries(),
        );
        let coverage_entries = feedback
            .projection()
            .entries()
            .iter()
            .map(|entry| accepted.evidence().event_log_entries()[entry.raw_index].clone())
            .collect();
        let coverage_ids = feedback
            .projection()
            .entries()
            .iter()
            .map(|entry| entry.observation.content_hash())
            .collect();
        candidates.push(LiveFuzzCorpusCandidate {
            artifact,
            feedback,
            coverage_entries,
            coverage_ids,
            novel_coverage: 0,
            parent,
            sample_index,
            energy,
            replay_closure: accepted.replay_closure().clone(),
            resumable_choice: accepted.observation().stop().reached_next_choice(),
            descriptor: None,
        });
    }

    Ok((override_observations, candidates))
}

fn capture_qemu_fuzz_reproduction(
    form: &crucible_engine::ScenarioDefForm,
    configuration: &crucible_engine::Configuration,
) -> Result<crucible_engine::ReproductionArtifact, CliError> {
    if configuration.def != form.scenario_def() {
        return Err(artifact_error(
            "QEMU fuzz accepted an observation for another pinned scenario",
        ));
    }

    let expected_state = crucible_engine::reduce(&configuration.def, &configuration.schedule)
        .map_err(|error| artifact_error(format!("reduce QEMU fuzz schedule: {error}")))?
        .id;
    let artifact = crucible_engine::ReproductionArtifact::capture(form, &configuration.schedule)
        .map_err(|error| artifact_error(format!("capture QEMU fuzz schedule: {error}")))?;
    artifact
        .verify_replay(expected_state)
        .map_err(|error| artifact_error(format!("replay QEMU fuzz schedule: {error}")))?;
    Ok(artifact)
}

fn select_qemu_fuzz_parent<'a>(
    candidates: &'a [LiveFuzzCorpusCandidate],
    form: &crucible_engine::ScenarioDefForm,
    seed: crucible_engine::Seed,
    sequence: u64,
) -> Option<&'a LiveFuzzCorpusCandidate> {
    candidates
        .iter()
        .filter(|candidate| {
            candidate.resumable_choice
                && candidate.artifact.scenario_form().id() == form.id()
                && !candidate.coverage_ids.is_empty()
        })
        .max_by_key(|candidate| {
            (
                candidate.novel_coverage,
                crucible_engine::ContentHash::from_canonical_material(
                    "crucible.live-fuzz-corpus-parent.v1",
                    &format!(
                        "seed={}\nsequence={sequence}\nartifact={}\ncoverage={}",
                        seed.to_hex(),
                        candidate.artifact.id().to_hex(),
                        candidate.feedback.fingerprint().to_hex(),
                    ),
                ),
            )
        })
}

fn admit_qemu_fuzz_candidates(
    corpus: &mut Vec<LiveFuzzCorpusCandidate>,
    observed: &mut std::collections::BTreeSet<crucible_engine::ContentHash>,
    guidance: &mut Vec<crucible_engine::EventLogCoverageFeedback>,
    candidates: Vec<LiveFuzzCorpusCandidate>,
) -> usize {
    let mut admitted = 0;

    for mut candidate in candidates {
        candidate.novel_coverage = admit_novel_coverage_feedback(
            observed,
            guidance,
            &candidate.coverage_ids,
            &candidate.feedback,
        );
        if candidate.novel_coverage == 0 {
            continue;
        }

        corpus.retain(|retained| !retained.coverage_ids.is_subset(&candidate.coverage_ids));
        corpus.push(candidate);
        admitted += 1;
    }

    admitted
}

fn admit_novel_coverage_feedback(
    observed: &mut std::collections::BTreeSet<crucible_engine::ContentHash>,
    guidance: &mut Vec<crucible_engine::EventLogCoverageFeedback>,
    coverage_ids: &std::collections::BTreeSet<crucible_engine::ContentHash>,
    feedback: &crucible_engine::EventLogCoverageFeedback,
) -> usize {
    let novel = coverage_ids.difference(observed).count();
    if novel > 0 {
        observed.extend(coverage_ids.iter().copied());
        guidance.push(feedback.clone());
    }
    novel
}

fn execute_qemu_fuzz_iterations(
    context: &QemuFuzzExecutionContext<'_>,
    family: &crucible_engine::ScenarioFamily,
    previous_corpus: Vec<LiveFuzzCorpusCandidate>,
) -> Result<QemuFuzzExecution, CliError> {
    let mut observed_coverage = std::collections::BTreeSet::new();
    let mut guidance = Vec::with_capacity(previous_corpus.len());
    for candidate in &previous_corpus {
        observed_coverage.extend(candidate.coverage_ids.iter().copied());
        guidance.push(candidate.feedback.clone());
    }
    let mut execution = QemuFuzzExecution {
        replay_oracle_validations: previous_corpus.len() as u64,
        corpus_candidates: previous_corpus,
        ..QemuFuzzExecution::default()
    };
    let quantum_limit = resolved_fuzz_quantum_limit(context.plan);
    for sequence in 0..context.plan.config.iterations {
        let (sample_index, pinned, energy) = family
            .sample_coverage_guided(context.plan.config, sequence, &guidance)
            .map_err(|error| backend_error(format!("sample QEMU fuzz family: {error}")))?;
        let form = pinned.into_form();
        let run_ceiling_ticks = resolved_fuzz_run_ceiling_ticks(context.plan, &form);
        let iteration_config = context
            .config
            .clone()
            .with_run_ceiling_ticks(run_ceiling_ticks)
            .with_quantum_budget(quantum_limit);
        let run_plan = qemu_fuzz_iteration_plan(
            sequence,
            form.clone(),
            context.plan.max_virtual_time.clone(),
            context.plan.max_virtual_time_ticks,
            quantum_limit,
        );
        let parent = select_qemu_fuzz_parent(
            &execution.corpus_candidates,
            &form,
            context.plan.config.meta_seed,
            sequence,
        );
        let parent_id = parent.map(|candidate| candidate.artifact.id());
        let exploration = GuardedCampaignExploration::new(
            2 + (energy % 2),
            None,
            true,
            GuardedCampaignExplorationStrategy::CoverageGuided,
        )
        .and_then(|exploration| exploration.with_execution_quanta_timeout(quantum_limit))
        .map_err(|error| backend_error(format!("build QEMU fuzz exploration: {error}")))?;
        let request = GuardedDefaultCampaignRunRequest::new(
            form.clone(),
            form.scenario_def().seed(),
            env!("CARGO_PKG_VERSION"),
            qemu_build_id(context.backend_plan)?,
            iteration_config,
            context.host.clone(),
            context.resources,
        )
        .with_limits(context.plan.campaign_limits);
        let request = match parent {
            Some(candidate) => request.with_initial_replay(
                candidate.artifact.schedule().clone(),
                Some(candidate.replay_closure.clone()),
            ),
            None => request,
        }
        .with_exploration(exploration);
        let request =
            apply_guarded_campaign_determinism_policy(request, context.verify_determinism_findings);
        let campaign = run_guarded_default_campaign(request).map_err(|error| {
            backend_error(format!(
                "execute QEMU fuzz iteration {sequence} through campaign owner: {}",
                crate::cli_verify_serve::campaign_run::format_error_chain(&error),
            ))
        })?;
        let (override_observations, candidates) =
            authenticate_qemu_fuzz_campaign(&form, &campaign, parent_id, sample_index, energy)?;
        let (status, terminal_outcome, campaign_completion) =
            qemu_fuzz_campaign_status(&campaign, quantum_limit)?;
        let report = crate::cli_verify_serve::campaign_run::campaign_run_report(
            &run_plan,
            &campaign,
            terminal_outcome,
            status,
        )?;
        let terminal = campaign.terminal();
        execution.campaigns.push(QemuFuzzCampaignRecord {
            iteration: sequence,
            sample_index,
            energy,
            parent: parent_id.map(|parent| parent.to_hex()),
            campaign: campaign.campaign().as_str().to_owned(),
            snapshot: campaign.final_snapshot(),
            observation: terminal.id(),
            configuration: terminal.configuration().id(),
            stop: qemu_fuzz_campaign_stop_label(terminal.observation().stop()),
            accepted_observations: campaign.observations().len(),
            branch_requests: campaign.branch_acceptances().len(),
            override_observations,
            frontier: campaign.evidence().frontier(),
            quanta: campaign.evidence().quanta(),
        });
        if report.status != BackendCommandStatus::Crashed
            && report.coverage_feedback.projection().is_empty()
        {
            return Err(backend_error(format!(
                "QEMU fuzz iteration {sequence} produced no basic-block coverage",
            )));
        }
        let finding = qemu_fuzz_finding_evidence(QemuFuzzFindingInput {
            form: &form,
            report: &report,
            run_plan: &run_plan,
            stop: terminal.observation().stop(),
            sequence,
            backend_plan: context.backend_plan,
            campaign_completion,
            configured_quantum_limit: quantum_limit,
        })?;
        execution.feedback.extend(
            candidates
                .iter()
                .map(|candidate| candidate.feedback.clone()),
        );
        execution.admissions += candidates.len();
        execution.replay_oracle_validations += candidates.len() as u64;
        let admitted = admit_qemu_fuzz_candidates(
            &mut execution.corpus_candidates,
            &mut observed_coverage,
            &mut guidance,
            candidates,
        );
        execution.new_coverage += usize::from(admitted > 0);
        if let Some(retained) = finding {
            let store = crucible_engine::LocalDagStore::new(context.plan.store_root.clone());
            let stored = retained
                .finding
                .store_artifact(&store)
                .map_err(CliError::Store)?;
            if stored != retained.finding.artifact.id() {
                return Err(artifact_error(
                    "stored fuzz finding artifact did not match its content identity",
                ));
            }
            push_qemu_fuzz_finding(&mut execution, retained)?;
            if context.plan.on_violation == SearchOnViolationArg::Stop {
                break;
            }
        }
    }
    Ok(execution)
}

struct QemuFuzzFindingInput<'a> {
    form: &'a crucible_engine::ScenarioDefForm,
    report: &'a RunWorkflowReport,
    run_plan: &'a RunInvocationPlan,
    stop: &'a StopOutcome,
    sequence: u64,
    backend_plan: &'a BackendSelectionPlan,
    campaign_completion: bool,
    configured_quantum_limit: u64,
}

fn qemu_fuzz_finding_evidence(
    input: QemuFuzzFindingInput<'_>,
) -> Result<Option<QemuFuzzRetainedFinding>, CliError> {
    let QemuFuzzFindingInput {
        form,
        report,
        run_plan,
        stop,
        sequence,
        backend_plan,
        campaign_completion,
        configured_quantum_limit,
    } = input;
    if campaign_completion || report.status == BackendCommandStatus::Passed {
        return Ok(None);
    }
    let terminal = report.terminal_configuration.as_ref().ok_or_else(|| {
        backend_error(format!(
            "QEMU fuzz iteration {sequence} did not retain a terminal configuration"
        ))
    })?;
    let crash_suffix = match stop {
        StopOutcome::GuestCrash(reason) => format!("\nreason={reason}"),
        _ => String::new(),
    };
    let finding_fingerprint = crucible_engine::ContentHash::from_canonical_material(
        "crucible.live-qemu-fuzz-finding.v2",
        &format!(
            "configuration={}\noutcome={}{crash_suffix}",
            terminal.id().to_hex(),
            report.status.label()
        ),
    );
    let finding = crucible_engine::FindingReproductionArtifact::capture(
        crucible_engine::FindingDiscoveryPath::CoverageGuidedFuzzing,
        finding_fingerprint,
        form,
        terminal,
    )
    .map_err(|error| backend_error(format!("capture QEMU fuzz finding: {error}")))?;
    let evidence = match report.status {
        BackendCommandStatus::Failed => {
            let violation = property_violation_from_frames(
                form,
                &report.streamed_event_frames,
                finding.artifact.id(),
            )?;
            Some(
                crate::cli_triage_debug::triage_property_evidence_for_violation_with_recording(
                    finding.clone(),
                    violation,
                    report.coverage_feedback.fingerprint(),
                    report.streamed_event_frames.clone(),
                )
                .map_err(|error| {
                    backend_error(format!("build QEMU fuzz finding evidence: {error}"))
                })?,
            )
        }
        BackendCommandStatus::Timeout => {
            let (budget_kind, configured_limit) =
                qemu_fuzz_timeout_budget(stop, configured_quantum_limit)?;
            let timeout = crucible_model::FailureTimeoutRecord::new(
                budget_kind,
                configured_limit,
                report.final_quanta,
                crucible_engine::VirtualTime {
                    ticks: report.final_frontier_ticks,
                },
                None,
                None,
                finding.artifact.id(),
            );
            Some(
                crate::cli_triage_debug::triage_timeout_evidence(
                    finding.clone(),
                    timeout,
                    report.coverage_feedback.fingerprint(),
                    report.streamed_event_frames.clone(),
                )
                .map_err(|error| {
                    backend_error(format!("build QEMU fuzz finding evidence: {error}"))
                })?,
            )
        }
        BackendCommandStatus::Crashed => None,
        BackendCommandStatus::Passed => return Ok(None),
    };
    let reproduction = live_finding_reproduction_artifact_bytes(
        backend_plan.resolved_backend.as_ref(),
        &finding,
        "campaign-run",
        run_plan,
        report,
        LiveQemuReplayBranch::None,
    )?;
    Ok(Some(QemuFuzzRetainedFinding {
        finding,
        status: report.status,
        evidence,
        reproduction,
    }))
}

fn qemu_fuzz_timeout_budget(
    stop: &StopOutcome,
    configured_quantum_limit: u64,
) -> Result<(crucible_model::FailureTimeoutBudgetKind, Option<u64>), CliError> {
    use crucible_campaign::PolicyTimeoutKind;
    use crucible_model::FailureTimeoutBudgetKind;

    match stop {
        StopOutcome::ModeledTimeout(name) if name == "execution-quanta" => Ok((
            FailureTimeoutBudgetKind::ExecutionQuanta,
            Some(configured_quantum_limit),
        )),
        StopOutcome::ModeledTimeout(name) if name == "virtual-time" => {
            Ok((FailureTimeoutBudgetKind::VirtualTime, None))
        }
        StopOutcome::BoundedPrimaryTimeout { stop, .. } => match stop.primary() {
            StopCondition::NextChoiceOrExecutionQuanta { execution_quanta } => Ok((
                FailureTimeoutBudgetKind::ExecutionQuanta,
                Some(*execution_quanta),
            )),
            _ => Err(artifact_error(
                "QEMU fuzz primary timeout lacks an execution-quanta bound",
            )),
        },
        StopOutcome::PolicyTimeout { stop, kind, .. } => match (stop, kind) {
            (
                StopCondition::Bounded {
                    virtual_time_picoseconds: Some(limit),
                    ..
                },
                PolicyTimeoutKind::VirtualTime,
            ) => Ok((FailureTimeoutBudgetKind::VirtualTime, Some(*limit))),
            (
                StopCondition::Bounded {
                    execution_quanta: Some(limit),
                    ..
                },
                PolicyTimeoutKind::ExecutionQuanta,
            ) => Ok((FailureTimeoutBudgetKind::ExecutionQuanta, Some(*limit))),
            _ => Err(artifact_error(
                "QEMU fuzz policy timeout lacks its typed bound",
            )),
        },
        _ => Err(artifact_error(
            "QEMU fuzz timeout has no supported deterministic budget kind",
        )),
    }
}

fn push_qemu_fuzz_finding(
    execution: &mut QemuFuzzExecution,
    retained: QemuFuzzRetainedFinding,
) -> Result<(), CliError> {
    let artifact = retained.finding.artifact.id();
    if let Some(existing) = execution
        .retained_findings
        .iter()
        .find(|existing| existing.finding.artifact.id() == artifact)
    {
        if existing != &retained {
            return Err(artifact_error(
                "repeated fuzz reproduction produced conflicting deterministic evidence",
            ));
        }
        return Ok(());
    }
    execution.retained_findings.push(retained);
    Ok(())
}

fn qemu_fuzz_iteration_plan(
    sequence: u64,
    form: crucible_engine::ScenarioDefForm,
    max_virtual_time: Option<String>,
    max_virtual_time_ticks: Option<u64>,
    configured_quantum_limit: u64,
) -> RunInvocationPlan {
    let scenario = form.scenario_def();
    RunInvocationPlan {
        request_seed: Some(scenario.seed()),
        save_store_root: None,
        artifact_dir: PathBuf::from("./.crucible"),
        campaign_deployment: None,
        scenario: RunScenarioRef::BuiltInExample {
            name: format!("fuzz-iteration-{sequence}"),
            form,
            scenario,
        },
        terminal_condition: RunTerminalCondition::Quiescence,
        max_virtual_time,
        max_virtual_time_ticks,
        max_quanta: Some(configured_quantum_limit),
        execution_mode: RunExecutionMode::ToCompletion,
        save_policy: RunSavePolicy::Never,
        watch_streams_live_status: false,
        startup_commands: vec![SessionCommandKind::Start, SessionCommandKind::Continue],
        initial_control_commands: vec![SessionCommandKind::Query],
        accepted_interactive_commands: Vec::new(),
        host_profile: VERIFY_BASELINE_PROFILE,
        collect_execution_fingerprints: true,
        bounded_ack_quanta: RUN_INTERACTIVE_ACK_QUANTA_BOUND,
        outcome_exit_codes: vec![
            (BackendCommandStatus::Passed, 0),
            (BackendCommandStatus::Failed, 1),
            (BackendCommandStatus::Timeout, 2),
            (BackendCommandStatus::Crashed, 3),
        ],
        invalid_scenario_exit_code: 4,
        formal_oracle: FormalOracleArgs::default(),
        guest_assets: GuestAssetOverrides::default(),
        execution_limits: ExecutionLimitOverrides::default(),
        campaign_limits: crucible_daemon::GuardedCampaignRunLimits::default(),
        resource_limits: UnprivilegedResourceOverrides::default(),
    }
}

#[cfg(test)]
mod finding_tests {
    use super::*;

    #[test]
    fn qemu_fuzz_reproduction_checks_reduced_state_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let configuration = crucible_engine::Configuration::genesis(scenario.scenario_def());
        let expected_state =
            crucible_engine::reduce(&configuration.def, &configuration.schedule)?.id;

        assert_ne!(configuration.id(), expected_state);
        let artifact = capture_qemu_fuzz_reproduction(&scenario, &configuration)?;
        assert_eq!(
            artifact.verify_replay(expected_state)?.state,
            expected_state
        );
        assert!(artifact.verify_replay(configuration.id()).is_err());

        let other_scenario = crucible_engine::partition_recovery_scenario()?.scenario;
        assert!(capture_qemu_fuzz_reproduction(&other_scenario, &configuration).is_err());
        Ok(())
    }

    #[test]
    fn duplicate_coverage_does_not_enter_future_sampling_guidance() {
        let feedback = crucible_engine::EventLogCoverageFeedback::from_event_log(&[]);
        let first = crucible_engine::ContentHash::from_bytes(b"covered-block");
        let second = crucible_engine::ContentHash::from_bytes(b"new-block");
        let mut observed = std::collections::BTreeSet::new();
        let mut guidance = Vec::new();

        assert_eq!(
            admit_novel_coverage_feedback(
                &mut observed,
                &mut guidance,
                &std::collections::BTreeSet::from([first]),
                &feedback,
            ),
            1,
        );
        assert_eq!(
            admit_novel_coverage_feedback(
                &mut observed,
                &mut guidance,
                &std::collections::BTreeSet::from([first]),
                &feedback,
            ),
            0,
        );
        assert_eq!(guidance.len(), 1);
        assert_eq!(
            admit_novel_coverage_feedback(
                &mut observed,
                &mut guidance,
                &std::collections::BTreeSet::from([first, second]),
                &feedback,
            ),
            1,
        );
        assert_eq!(guidance.len(), 2);
    }

    #[test]
    fn policy_virtual_timeout_keeps_its_budget_domain() -> Result<(), Box<dyn std::error::Error>> {
        let configured_quantum_limit = 512;
        let stop = StopCondition::bounded(
            StopCondition::NextChoiceOrExecutionQuanta {
                execution_quanta: configured_quantum_limit,
            },
            Some(80),
            Some(300),
        )?;
        let proof = crucible_campaign::BoundedStopProof::new(80, 12);
        let virtual_timeout = StopOutcome::PolicyTimeout {
            stop: stop.clone(),
            kind: crucible_campaign::PolicyTimeoutKind::VirtualTime,
            proof,
        };
        let quantum_timeout = StopOutcome::PolicyTimeout {
            stop,
            kind: crucible_campaign::PolicyTimeoutKind::ExecutionQuanta,
            proof,
        };

        assert_eq!(
            qemu_fuzz_timeout_budget(&virtual_timeout, configured_quantum_limit)?,
            (
                crucible_model::FailureTimeoutBudgetKind::VirtualTime,
                Some(80)
            ),
        );
        assert_eq!(
            qemu_fuzz_timeout_budget(&quantum_timeout, configured_quantum_limit)?,
            (
                crucible_model::FailureTimeoutBudgetKind::ExecutionQuanta,
                Some(300)
            ),
        );
        assert_eq!(
            qemu_fuzz_timeout_budget(
                &StopOutcome::ModeledTimeout(String::from("execution-quanta")),
                configured_quantum_limit,
            )?,
            (
                crucible_model::FailureTimeoutBudgetKind::ExecutionQuanta,
                Some(configured_quantum_limit)
            ),
        );
        Ok(())
    }

    #[test]
    fn collect_fuzz_deduplicates_identical_phase_reproductions()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let configuration = crucible_engine::Configuration::genesis(scenario.scenario_def());
        let finding = crucible_engine::FindingReproductionArtifact::capture(
            crucible_engine::FindingDiscoveryPath::CoverageGuidedFuzzing,
            crucible_engine::ContentHash::from_bytes(b"repeated-fuzz-timeout"),
            &scenario,
            &configuration,
        )?;
        let inconsistent_timeout = crucible_model::FailureTimeoutRecord::new(
            crucible_model::FailureTimeoutBudgetKind::ExecutionQuanta,
            Some(10),
            10,
            crucible_engine::VirtualTime { ticks: 4 },
            Some(crucible_engine::Icount { retired: 10 }),
            None,
            finding.artifact.id(),
        );
        assert!(
            crate::cli_triage_debug::triage_timeout_evidence(
                finding.clone(),
                inconsistent_timeout,
                crucible_engine::ContentHash::from_bytes(b"repeated-fuzz-coverage"),
                Vec::new(),
            )
            .is_err()
        );

        let timeout = crucible_model::FailureTimeoutRecord::new(
            crucible_model::FailureTimeoutBudgetKind::ExecutionQuanta,
            Some(10),
            10,
            crucible_engine::VirtualTime { ticks: 4 },
            None,
            None,
            finding.artifact.id(),
        );
        let evidence = crate::cli_triage_debug::triage_timeout_evidence(
            finding.clone(),
            timeout,
            crucible_engine::ContentHash::from_bytes(b"repeated-fuzz-coverage"),
            Vec::new(),
        )?;
        let retained = QemuFuzzRetainedFinding {
            finding: finding.clone(),
            status: BackendCommandStatus::Timeout,
            evidence: Some(evidence.clone()),
            reproduction: vec![1, 2, 3],
        };
        let conflicting = QemuFuzzRetainedFinding {
            finding,
            status: BackendCommandStatus::Timeout,
            evidence: Some(evidence),
            reproduction: vec![4, 5, 6],
        };
        let mut execution = QemuFuzzExecution::default();
        push_qemu_fuzz_finding(&mut execution, retained.clone())?;
        push_qemu_fuzz_finding(&mut execution, retained)?;
        assert_eq!(execution.retained_findings.len(), 1);
        assert!(push_qemu_fuzz_finding(&mut execution, conflicting).is_err());
        Ok(())
    }

    #[test]
    fn cli_search_fuzz_live_qemu_iterations_bound_the_campaign()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let configured_quanta = 321;
        let configured_ticks = parse_run_duration_budget_ticks("250ms")
            .ok_or_else(|| std::io::Error::other("parse 250ms"))?;
        let plan = qemu_fuzz_iteration_plan(
            0,
            scenario.clone(),
            Some(String::from("250ms")),
            Some(configured_ticks),
            configured_quanta,
        );

        assert_eq!(plan.max_quanta, Some(configured_quanta));
        assert_eq!(plan.max_virtual_time_ticks, Some(configured_ticks));
        assert_eq!(
            PRODUCTION_CLI_RUN_CEILING_TICKS / ::crucible_engine::SIM_TICKS_PER_NS,
            5_000_000_000,
        );
        assert_eq!(PRODUCTION_CLI_QUANTUM_BUDGET, 10_000);
        assert_eq!(plan.execution_mode, RunExecutionMode::ToCompletion);
        assert_eq!(
            qemu_fuzz_stop_status(
                &StopOutcome::Reached(StopCondition::NextChoiceOrExecutionQuanta {
                    execution_quanta: configured_quanta,
                }),
                configured_quanta,
            )?,
            (BackendCommandStatus::Passed, OutcomeKind::Passed, true),
        );
        assert!(
            qemu_fuzz_stop_status(
                &StopOutcome::Reached(StopCondition::NextChoiceOrExecutionQuanta {
                    execution_quanta: configured_quanta + 1,
                }),
                configured_quanta,
            )
            .is_err()
        );
        assert_eq!(
            qemu_fuzz_stop_status(
                &StopOutcome::ModeledTimeout(String::from("execution-quanta")),
                configured_quanta,
            )?,
            (BackendCommandStatus::Timeout, OutcomeKind::Timeout, true),
        );
        assert_eq!(
            qemu_fuzz_stop_status(
                &StopOutcome::GuestCrash(String::from("kernel-panic")),
                configured_quanta,
            )?,
            (BackendCommandStatus::Crashed, OutcomeKind::Crashed, false),
        );
        assert!(
            qemu_fuzz_stop_status(
                &StopOutcome::Reached(StopCondition::NextChoice),
                configured_quanta,
            )
            .is_err()
        );

        let default_fuzz_plan = FuzzDriverPlan {
            campaign_deployment: None,
            family: FuzzFamilyRef::BuiltInFaultCampaign,
            runs: 1,
            max_virtual_time: None,
            max_virtual_time_ticks: None,
            max_quanta: None,
            coverage: FuzzCoverageArg::BasicBlock,
            corpus: None,
            store_root: PathBuf::from("./.crucible/store"),
            artifact_dir: PathBuf::from("./.crucible"),
            findings_out: None,
            minimize: false,
            on_violation: SearchOnViolationArg::Stop,
            config: crucible_engine::CoverageGuidedFuzzConfig::new(
                crucible_engine::Seed::from_u64(1),
                1,
            ),
            delegates_policy_to_advanced_engine: true,
            pins_one_scenario_def_per_iteration: true,
            counterexamples_are_self_contained: true,
            guest_assets: GuestAssetOverrides::default(),
            execution_limits: ExecutionLimitOverrides::default(),
            campaign_limits: crucible_daemon::GuardedCampaignRunLimits::default(),
            resource_limits: UnprivilegedResourceOverrides::default(),
        };
        assert_eq!(
            resolved_fuzz_quantum_limit(&default_fuzz_plan),
            PRODUCTION_CLI_QUANTUM_BUDGET,
        );
        assert_eq!(
            resolved_fuzz_run_ceiling_ticks(&default_fuzz_plan, &scenario),
            scenario_run_ceiling_ticks(&scenario),
        );

        let mut bounded_fuzz_plan = default_fuzz_plan;
        bounded_fuzz_plan.max_virtual_time = Some(String::from("250ms"));
        bounded_fuzz_plan.max_virtual_time_ticks = Some(configured_ticks);
        bounded_fuzz_plan.max_quanta = Some(configured_quanta);
        assert_eq!(
            resolved_fuzz_quantum_limit(&bounded_fuzz_plan),
            configured_quanta
        );
        assert_eq!(
            resolved_fuzz_run_ceiling_ticks(&bounded_fuzz_plan, &scenario),
            configured_ticks
        );
        Ok(())
    }

    #[test]
    fn guest_crash_produces_retained_fuzz_finding_instead_of_backend_error()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let terminal = crucible_engine::Configuration::genesis(scenario.scenario_def());
        let run_plan = qemu_fuzz_iteration_plan(0, scenario.clone(), None, None, 256);
        let execution_fingerprints = scenario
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
        let report = RunWorkflowReport {
            status: BackendCommandStatus::Crashed,
            execution_owner: RunExecutionOwner::Campaign,
            campaign_replay_closure: Some(b"authenticated-campaign-closure".to_vec()),
            created_state: String::from("created"),
            final_state: String::from("crashed"),
            outcome: Some(OutcomeKind::Crashed),
            terminal_savepoint: None,
            terminal_configuration: Some(terminal),
            final_snapshot: None,
            final_frontier_ticks: 10,
            final_quanta: 3,
            budget_timed_out: false,
            state_updates: vec![String::from("completed")],
            streamed_events: Vec::new(),
            streamed_event_frames: Vec::new(),
            coverage_feedback: crucible_engine::EventLogCoverageFeedback::from_event_log(&[]),
            execution_fingerprints,
            resolved_effect_trace: None,
            acknowledged_commands: Vec::new(),
            reproduction_commands: Vec::new(),
            watch_statuses: Vec::new(),
        };
        let backend_plan = BackendSelectionPlan {
            subcommand: CliSubcommand::Fuzz,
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
        let stop = StopOutcome::GuestCrash(String::from("kernel-panic"));

        let retained = qemu_fuzz_finding_evidence(QemuFuzzFindingInput {
            form: &scenario,
            report: &report,
            run_plan: &run_plan,
            stop: &stop,
            sequence: 0,
            backend_plan: &backend_plan,
            campaign_completion: false,
            configured_quantum_limit: 256,
        })?
        .ok_or_else(|| std::io::Error::other("guest crash must produce a retained finding"))?;

        assert_eq!(retained.status, BackendCommandStatus::Crashed);
        assert!(retained.evidence.is_none());
        assert!(!retained.reproduction.is_empty());
        Ok(())
    }
}
