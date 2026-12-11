//! Dispatch reporting, selftest planning, and savepoint export helpers.

use super::*;

#[path = "support/replay_output.rs"]
mod replay_output;

pub(crate) use replay_output::*;

pub(crate) fn default_run_store_root(cli: &Cli) -> PathBuf {
    cli.store
        .clone()
        .unwrap_or_else(|| cli.artifact_dir.join("store"))
}

pub(crate) fn plan_selftest_gates(args: &SelftestArgs) -> Result<Vec<String>, CliError> {
    #[cfg(any(test, feature = "test-double"))]
    let qemu_enabled = args.with_qemu;
    #[cfg(not(any(test, feature = "test-double")))]
    let qemu_enabled = true;
    let requested = match args.gates.as_deref() {
        Some(raw) => raw.split(',').map(str::trim).collect::<Vec<_>>(),
        #[cfg(any(test, feature = "test-double"))]
        None => BUILT_IN_CORPUS_SELFTEST_GATES.to_vec(),
        #[cfg(not(any(test, feature = "test-double")))]
        None => REAL_QEMU_SELFTEST_GATES.to_vec(),
    };
    #[cfg(any(test, feature = "test-double"))]
    let mut requested = requested;
    #[cfg(any(test, feature = "test-double"))]
    if args.gates.is_none() && args.with_qemu {
        requested.extend(REAL_QEMU_SELFTEST_GATES.iter().copied());
    }
    if requested.is_empty() || requested.iter().any(|gate| gate.is_empty()) {
        return Err(usage_error(
            "--gates must name one or more comma-separated canonical gates",
        ));
    }

    let mut seen = BTreeSet::new();
    for gate in &requested {
        if !seen.insert(*gate) {
            return Err(usage_error(format!(
                "duplicate selftest gate `{gate}` in --gates"
            )));
        }
        if !CANONICAL_GATE_NAMES.contains(gate) {
            return Err(usage_error(format!(
                "unknown selftest gate `{gate}`; run selftest without --gates to use the supported default set"
            )));
        }
        #[cfg(any(test, feature = "test-double"))]
        if BUILT_IN_CORPUS_SELFTEST_GATES.contains(gate) {
            continue;
        }
        if REAL_QEMU_SELFTEST_GATES.contains(gate) {
            if !qemu_enabled {
                return Err(usage_error(format!(
                    "selftest gate `{gate}` requires --with-qemu"
                )));
            }
            continue;
        }
        {
            return Err(usage_error(format!(
                "selftest gate `{gate}` is not supported by the built-in corpus or real-QEMU selftest runners"
            )));
        }
    }

    Ok(requested.into_iter().map(ToOwned::to_owned).collect())
}

pub(crate) fn selftest_gate_uses_real_backend(gate: &str) -> bool {
    REAL_QEMU_SELFTEST_GATES.contains(&gate)
}

#[cfg(any(test, feature = "test-double"))]
pub(crate) fn verify_selftest_corpus(
    args: &SelftestArgs,
) -> Result<Vec<crucible_engine::ExampleScenarioVerifyReport>, CliError> {
    match &args.corpus {
        Some(path) => verify_selftest_corpus_manifest(path),
        None => verify_selftest_builtin_corpus(),
    }
}

#[cfg(any(test, feature = "test-double"))]
pub(crate) fn verify_selftest_builtin_corpus()
-> Result<Vec<crucible_engine::ExampleScenarioVerifyReport>, CliError> {
    let corpus = crucible_engine::built_in_example_corpus().map_err(CliError::Selftest)?;
    let mut verified = Vec::with_capacity(corpus.len());
    for fixture in corpus {
        verified.push(
            crucible_engine::verify_example_scenario_runs(&fixture, DEFAULT_SELFTEST_RUNS)
                .map_err(CliError::Selftest)?,
        );
    }
    Ok(verified)
}

#[cfg(any(test, feature = "test-double"))]
pub(crate) fn verify_selftest_corpus_manifest(
    path: &Path,
) -> Result<Vec<crucible_engine::ExampleScenarioVerifyReport>, CliError> {
    if !path.is_file() {
        return Err(usage_error(format!(
            "selftest --corpus `{}` must be a manifest file",
            path.display()
        )));
    }
    let text = read_cli_regular_string(path, CLI_MANIFEST_MAX_BYTES).map_err(|error| {
        usage_error(format!(
            "selftest --corpus `{}` could not be read: {error}",
            path.display()
        ))
    })?;
    let mut verified = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        verified.push(verify_selftest_fixture_by_name(line).map_err(|message| {
            usage_error(format!(
                "selftest --corpus `{}` line {}: {message}",
                path.display(),
                index + 1
            ))
        })?);
    }
    if verified.is_empty() {
        return Err(usage_error(format!(
            "selftest --corpus `{}` must list at least one built-in scenario name",
            path.display()
        )));
    }
    Ok(verified)
}

#[cfg(any(test, feature = "test-double"))]
pub(crate) fn verify_selftest_fixture_by_name(
    raw_name: &str,
) -> Result<crucible_engine::ExampleScenarioVerifyReport, String> {
    let name = raw_name
        .strip_prefix("builtin:")
        .ok_or_else(|| format!("unknown built-in scenario `{raw_name}`"))?;
    let fixture = match name {
        crucible_engine::HAPPY_PATH_SCENARIO_NAME => {
            crucible_engine::happy_path_scenario().map_err(|error| error.to_string())
        }
        crucible_engine::PARTITION_RECOVERY_SCENARIO_NAME => {
            crucible_engine::partition_recovery_scenario().map_err(|error| error.to_string())
        }
        crucible_engine::CRASH_RESTART_SCENARIO_NAME => {
            crucible_engine::crash_restart_scenario().map_err(|error| error.to_string())
        }
        _ => Err(format!(
            "unknown built-in scenario `{raw_name}`; expected builtin:{}, builtin:{}, or builtin:{}",
            crucible_engine::HAPPY_PATH_SCENARIO_NAME,
            crucible_engine::PARTITION_RECOVERY_SCENARIO_NAME,
            crucible_engine::CRASH_RESTART_SCENARIO_NAME
        )),
    }?;
    crucible_engine::verify_example_scenario_runs(&fixture, DEFAULT_SELFTEST_RUNS)
        .map_err(|error| error.to_string())
}

pub(crate) fn write_completions<W: Write>(shell: Shell, writer: &mut W) {
    let mut command = Cli::command();
    let name = command.get_name().to_string();
    clap_complete::generate(shell, &mut command, name, writer);
}

#[cfg(any(test, feature = "test-double"))]
pub(crate) fn mark_mock_failure_outcome(
    _cli: &Cli,
    backend_plan: &BackendSelectionPlan,
    outcome: &mut BackendCommandOutcome,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
) -> Result<(), CliError> {
    let Some(plan) = ergonomics_plan else {
        return Err(CliError::Backend(
            "run requires a resolved seed before emitting a reproduction artifact".to_string(),
        ));
    };
    if backend_plan.target == BackendExecutionTarget::RemoteDaemon {
        return Err(CliError::Backend(
            "mock failure reproduction artifacts require local producer provenance; remote daemon provenance is not available".to_string(),
        ));
    }
    let artifact = mock_failure_reproduction_artifact_bytes_for_backend(
        plan.seed.value,
        backend_plan.resolved_backend.as_ref(),
    )?;
    outcome.status = BackendCommandStatus::Failed;
    outcome.exit_code = 1;
    outcome.stderr.push(String::from(
        "crucible: mock non-passing outcome requested for gate testing",
    ));
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: outcome.canonical_log.len() as u64,
        node: String::from("session"),
        kind: String::from("outcome"),
        summary: String::from("Failed"),
    });
    outcome.canonical_log_digest = canonical_log_digest(&outcome.canonical_log);
    outcome.artifact_digest = content_address_bytes(&artifact);
    outcome.reproduction_artifact = Some(artifact);
    Ok(())
}

pub(crate) fn export_savepoint_handle(
    plan: &SaveInvocationPlan,
    outcome: &mut BackendCommandOutcome,
) -> Result<(), CliError> {
    if outcome.status.is_non_passing() {
        return Ok(());
    }
    let savepoint = outcome.terminal_savepoint.ok_or_else(|| {
        backend_error("save completed without a validated create-savepoint reply")
    })?;
    let oracle = outcome
        .savepoint_oracle
        .as_ref()
        .ok_or_else(|| backend_error("save completed without replay-oracle proof"))?;
    if oracle.configuration != savepoint || oracle.fat_checkpoint != savepoint {
        return Err(CliError::Identity(format!(
            "savepoint checkpoint {} did not match oracle configuration {} and fat checkpoint {}",
            format_content_hash_ref(savepoint),
            format_content_hash_ref(oracle.configuration),
            format_content_hash_ref(oracle.fat_checkpoint)
        )));
    }
    authenticated_replay_closure(
        plan.run_plan.scenario.scenario_form(),
        &oracle.schedule,
        outcome.savepoint_replay_closure.as_deref(),
        "savepoint export",
    )?;
    let checkpoint = format_content_hash_ref(savepoint);
    let handle = savepoint_handle_bytes(plan, &checkpoint, outcome, oracle);
    let handle_digest = content_address_bytes(&handle);
    let path = plan.output.resolve(&plan.label, &handle_digest);
    if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, handle)?;
    outcome.stdout.push(format!(
        "save-handle\tcheckpoint={checkpoint}\tlabel={}\tout={}\tdigest={handle_digest}",
        plan.label,
        path.display()
    ));
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: outcome.canonical_log.len() as u64,
        node: String::from("cli"),
        kind: String::from("save_export"),
        summary: format!(
            "at={} checkpoint={} label={} out={} digest={}",
            plan.at.label(),
            checkpoint,
            plan.label,
            path.display(),
            handle_digest
        ),
    });
    outcome.canonical_log_digest = canonical_log_digest(&outcome.canonical_log);
    Ok(())
}

pub(crate) fn emit_save_workflow_failure_trace(
    cli: &Cli,
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    save_plan: &SaveInvocationPlan,
    trace: &SaveWorkflowFailureTrace,
    error: &CliError,
) -> Result<(), CliError> {
    let mut entries = backend_canonical_log_entries(thin_plan, backend_plan, ergonomics_plan);
    for entry in &mut entries {
        entry.kind = match entry.kind.as_str() {
            "session_command" => String::from("planned_session_command"),
            "api_call" => String::from("planned_api_call"),
            _ => continue,
        };
    }
    let request_seed = save_plan
        .run_plan
        .request_seed
        .unwrap_or_else(|| save_plan.run_plan.scenario.scenario_def().seed());
    push_save_failure_trace_entry(
        &mut entries,
        "scenario",
        "run_scenario",
        format!("id={}", save_plan.run_plan.scenario.scenario_id().to_hex()),
    );
    push_save_failure_trace_entry(&mut entries, "session", "run_seed", request_seed.to_hex());
    push_save_failure_trace_entry(
        &mut entries,
        "session",
        "save_boundary_mode",
        match &trace.selector {
            SaveAtSelector::PropertyViolation { .. } => String::from("property-violation"),
            SaveAtSelector::Marker { .. } => String::from("marker (quiescence-guarded)"),
        },
    );
    for state in &trace.state_updates {
        push_save_failure_trace_entry(&mut entries, "session", "run_state_update", state.clone());
    }
    for command in &trace.acknowledged_commands {
        push_save_failure_trace_entry(
            &mut entries,
            "control",
            "interactive_ack",
            session_command_name(*command).to_string(),
        );
    }
    push_save_failure_trace_entry(
        &mut entries,
        "control",
        "save_boundary_failure",
        trace.canonical_summary(error),
    );
    let digest = canonical_log_digest(&entries);
    push_save_failure_trace_entry(
        &mut entries,
        "cli",
        "final_outcome",
        format!(
            "subcommand=save status=error exit_code={} canonical_log={} artifact=none",
            error.exit_code(),
            digest
        ),
    );
    emit_canonical_trace(
        cli.output_format(),
        &entries,
        cli.trace.as_deref(),
        !cli.quiet,
    )?;
    Ok(())
}

fn push_save_failure_trace_entry(
    entries: &mut Vec<CanonicalLogEntry>,
    node: &str,
    kind: &str,
    summary: String,
) {
    let sequence = entries.len() as u64;
    entries.push(CanonicalLogEntry {
        sequence,
        virtual_time_ticks: sequence,
        node: node.to_string(),
        kind: kind.to_string(),
        summary,
    });
}

pub(crate) fn authenticated_replay_closure(
    scenario: &crucible_engine::ScenarioDefForm,
    // crucible-lint: allow host-nondeterminism-state -- this pure validator binds caller-supplied canonical schedule evidence to its replay closure before any execution.
    schedule: &crucible_engine::Schedule,
    bytes: Option<&[u8]>,
    context: &str,
) -> Result<crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure, CliError> {
    let Some(bytes) = bytes else {
        return Err(artifact_error(format!(
            "{context} is missing its authenticated replay closure"
        )));
    };
    let closure = crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::from_canonical_bytes(bytes)
        .map_err(|error| artifact_error(format!("{context} replay closure is malformed: {error}")))?;
    closure
        .validate_for_schedule(scenario, schedule)
        .map_err(|error| artifact_error(format!("{context} replay closure is invalid: {error}")))?;
    Ok(closure)
}

pub(crate) fn savepoint_handle_bytes(
    plan: &SaveInvocationPlan,
    checkpoint: &str,
    outcome: &BackendCommandOutcome,
    oracle: &SavepointOracleProof,
) -> Vec<u8> {
    let mut text = String::new();
    let scenario_payload = plan.run_plan.scenario.scenario_form().to_compact_binary();
    let scenario_payload_digest = content_address_bytes(&scenario_payload);
    let schedule_payload = oracle.schedule.to_compact_binary();
    let frontier_ticks = oracle.frontier.ticks;
    let schedule_payload_digest = content_address_bytes(&schedule_payload);
    let boundary_proof = outcome
        .save_boundary_evidence
        .as_ref()
        .map(|evidence| &evidence.proof);
    artifact_line(
        &mut text,
        &["schema", REPLAY_CLOSURE_SAVEPOINT_HANDLE_SCHEMA],
    );
    artifact_line(&mut text, &["label", &plan.label]);
    artifact_line(&mut text, &["checkpoint", checkpoint]);
    if let Some(exact_checkpoint) = outcome.savepoint_exact_checkpoint {
        artifact_line(
            &mut text,
            &["exact-checkpoint", &exact_checkpoint.to_string()],
        );
    }
    artifact_line(
        &mut text,
        &[
            "scenario",
            &plan.run_plan.scenario.scenario_id().to_hex(),
            &plan.run_plan.scenario.label(),
        ],
    );
    if let Some(replay_closure) = &outcome.savepoint_replay_closure {
        artifact_line(
            &mut text,
            &[
                "campaign-replay-closure",
                &content_address_bytes(replay_closure),
                &hex_bytes(replay_closure),
            ],
        );
    }
    artifact_line(
        &mut text,
        &[
            "scenario-payload",
            &scenario_payload_digest,
            &hex_bytes(&scenario_payload),
        ],
    );
    artifact_line(
        &mut text,
        &[
            "schedule-payload",
            &schedule_payload_digest,
            &hex_bytes(&schedule_payload),
        ],
    );
    artifact_line(&mut text, &["frontier", &frontier_ticks.to_string()]);
    artifact_line(&mut text, &["at", plan.at.label()]);
    match &plan.selector {
        Some(SaveAtSelector::PropertyViolation { assertion }) => {
            artifact_line(&mut text, &["selector", "property-violation", assertion])
        }
        Some(SaveAtSelector::Marker { name }) => {
            artifact_line(&mut text, &["selector", "guest-marker", name]);
        }
        None => artifact_line(&mut text, &["selector", "none"]),
    }
    match boundary_proof {
        Some(SaveBoundaryProof::Breakpoint(firing)) => {
            artifact_line(
                &mut text,
                &[
                    "boundary-proof",
                    "breakpoint",
                    &firing.id.to_string(),
                    "suspend",
                    &firing.frontier.ticks.to_string(),
                    &firing.quanta.to_string(),
                ],
            );
            let predicate_payload = firing.predicate.to_compact_binary();
            artifact_line(
                &mut text,
                &[
                    "boundary-predicate",
                    &content_address_bytes(&predicate_payload),
                    &hex_bytes(&predicate_payload),
                ],
            );
        }
        Some(SaveBoundaryProof::CampaignMarkerEvent {
            sequence,
            content_hash,
            node,
            retired_icount,
            marker,
        }) => {
            artifact_line(
                &mut text,
                &[
                    "boundary-proof",
                    "campaign-marker-event",
                    &sequence.to_string(),
                    &format_content_hash_ref(*content_hash),
                    &node.name,
                    &retired_icount.to_string(),
                    &frontier_ticks.to_string(),
                    &outcome
                        .save_boundary_evidence
                        .as_ref()
                        .map_or(0, |evidence| evidence.quanta)
                        .to_string(),
                ],
            );
            let predicate_payload =
                crucible_engine::Predicate::guest_marker(marker.clone()).to_compact_binary();
            artifact_line(
                &mut text,
                &[
                    "boundary-predicate",
                    &content_address_bytes(&predicate_payload),
                    &hex_bytes(&predicate_payload),
                ],
            );
        }
        Some(SaveBoundaryProof::CampaignObservation { proof, evidence }) => {
            let proof_bytes = proof.canonical_bytes();
            artifact_line(
                &mut text,
                &[
                    "boundary-proof",
                    "campaign-observation",
                    &content_address_bytes(&proof_bytes),
                    &hex_bytes(&proof_bytes),
                    &content_address_bytes(evidence),
                    &hex_bytes(evidence),
                ],
            );
            let predicate = match proof.condition() {
                crucible_campaign::ObservationCondition::SchedulerQuiescent => {
                    Some(crucible_engine::Predicate::quiescent())
                }
                crucible_campaign::ObservationCondition::AssertionViolationTransition(
                    assertion,
                ) => Some(crucible_engine::Predicate::assertion_state(
                    crucible_engine::AssertionId::from_name(assertion),
                    crucible_engine::AssertionPhase::Violated,
                )),
                crucible_campaign::ObservationCondition::AnyAssertionViolationTransition
                | crucible_campaign::ObservationCondition::SchedulerQuiescentOrExecutionQuanta {
                    ..
                } => None,
            };
            if let Some(predicate) = predicate {
                let predicate_payload = predicate.to_compact_binary();
                artifact_line(
                    &mut text,
                    &[
                        "boundary-predicate",
                        &content_address_bytes(&predicate_payload),
                        &hex_bytes(&predicate_payload),
                    ],
                );
            } else {
                artifact_line(&mut text, &["boundary-predicate", "none"]);
            }
        }
        Some(SaveBoundaryProof::Coordinate) | None => {
            let quanta = outcome
                .save_boundary_evidence
                .as_ref()
                .map_or(0, |evidence| evidence.quanta);
            artifact_line(
                &mut text,
                &[
                    "boundary-proof",
                    "coordinate",
                    &frontier_ticks.to_string(),
                    &quanta.to_string(),
                ],
            );
            artifact_line(&mut text, &["boundary-predicate", "none"]);
        }
    }
    artifact_line(
        &mut text,
        &[
            "terminal-condition",
            plan.run_plan.terminal_condition.label(),
        ],
    );
    artifact_line(&mut text, &["materialization", "create-savepoint", "reply"]);
    let oracle_status = oracle.status_label();
    artifact_line(&mut text, &["oracle", oracle_status]);
    artifact_line(&mut text, &["canonical-log", &outcome.canonical_log_digest]);
    text.into_bytes()
}

pub(crate) fn resume_backend_unavailable_error(plan: &ResumeInvocationPlan) -> CliError {
    backend_error(format!(
        "resume from checkpoint {} ({}) has no authenticated local backend or remote daemon route",
        format_content_hash_ref(plan.savepoint.checkpoint()),
        plan.savepoint.label()
    ))
}
