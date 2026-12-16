//! Command invocation plans for run, save, search, fuzz, and replay workflows.

use super::*;

#[path = "invocations/fuzz_family.rs"]
mod fuzz_family;
#[path = "invocations/search_evidence.rs"]
mod search_evidence;
#[path = "invocations/types.rs"]
mod types;

pub(crate) use fuzz_family::*;
pub(crate) use search_evidence::*;
pub(crate) use types::*;

/// Validates run arguments and constructs the deterministic invocation plan.
///
/// # Errors
///
/// Returns [`CliError`] when scenario resolution, budgets, or terminal conditions are invalid.
pub(crate) fn plan_run_invocation(
    args: &RunArgs,
    store_root: &Path,
) -> Result<RunInvocationPlan, CliError> {
    args.formal_oracle.validate_static()?;
    let guest_assets = args.guest_assets.to_overrides()?;
    let execution_limits = args.execution_limits.to_overrides()?;
    let campaign_limits = args.campaign_limits.to_run_limits()?;
    let resource_limits = args.resource_limits.to_overrides()?;
    let scenario = resolve_run_scenario(args.scenario.as_deref(), store_root)?;
    let scenario = apply_stage_to_scenario(&scenario, &args.stage, store_root)?;
    if args.max_quanta == Some(0) {
        return Err(usage_error("--max-quanta must be greater than zero"));
    }
    if let Some(duration) = &args.max_virtual_time
        && parse_run_duration_budget_ticks(duration).is_none()
    {
        return Err(usage_error(
            "--max-virtual-time must be a non-empty duration like 10ms, 5s, or 100ticks",
        ));
    }
    let terminal_condition = RunTerminalCondition::from_arg(args.until);
    if terminal_condition == RunTerminalCondition::VirtualTime && args.max_virtual_time.is_none() {
        return Err(usage_error(
            "--until virtual-time requires --max-virtual-time",
        ));
    }
    let execution_mode = if args.interactive {
        RunExecutionMode::Interactive
    } else {
        RunExecutionMode::ToCompletion
    };
    let startup_commands = match execution_mode {
        RunExecutionMode::ToCompletion => {
            vec![SessionCommandKind::Start, SessionCommandKind::Continue]
        }
        RunExecutionMode::Interactive => vec![SessionCommandKind::Start],
    };
    let initial_control_commands = vec![SessionCommandKind::Query];
    let accepted_interactive_commands = if args.interactive {
        run_interactive_session_command_set()
    } else {
        Vec::new()
    };

    Ok(RunInvocationPlan {
        scenario,
        save_store_root: Some(store_root.to_path_buf()),
        artifact_dir: PathBuf::from("./.crucible"),
        campaign_deployment: None,
        request_seed: None,
        terminal_condition,
        max_virtual_time: args.max_virtual_time.clone(),
        max_virtual_time_ticks: args
            .max_virtual_time
            .as_deref()
            .and_then(parse_run_duration_budget_ticks),
        max_quanta: args.max_quanta,
        execution_mode,
        save_policy: RunSavePolicy::from_arg(args.save_on),
        watch_streams_live_status: args.watch,
        startup_commands,
        initial_control_commands,
        accepted_interactive_commands,
        host_profile: VERIFY_BASELINE_PROFILE,
        collect_execution_fingerprints: false,
        bounded_ack_quanta: RUN_INTERACTIVE_ACK_QUANTA_BOUND,
        outcome_exit_codes: vec![
            (
                BackendCommandStatus::Passed,
                CliError::Outcome(BackendCommandStatus::Passed).exit_code(),
            ),
            (
                BackendCommandStatus::Failed,
                CliError::Outcome(BackendCommandStatus::Failed).exit_code(),
            ),
            (
                BackendCommandStatus::Timeout,
                CliError::Outcome(BackendCommandStatus::Timeout).exit_code(),
            ),
            (
                BackendCommandStatus::Crashed,
                CliError::Outcome(BackendCommandStatus::Crashed).exit_code(),
            ),
        ],
        invalid_scenario_exit_code: CliError::InvalidScenario(String::new()).exit_code(),
        formal_oracle: args.formal_oracle.clone(),
        guest_assets,
        execution_limits,
        campaign_limits,
        resource_limits,
    })
}

/// Validates save arguments and constructs the savepoint invocation plan.
///
/// # Errors
///
/// Returns [`CliError`] when the save boundary, selector, label, scenario, or
/// derived run plan is invalid.
pub(crate) fn plan_save_invocation(
    args: &SaveArgs,
    store_root: &Path,
    artifact_dir: &Path,
) -> Result<SaveInvocationPlan, CliError> {
    let at = args.at.ok_or_else(|| {
        usage_error("save requires --at <virtual-time|quiescence|property|marker>")
    })?;
    let property_selector = args
        .property
        .as_deref()
        .map(|value| plan_save_selector(value, "--property"))
        .transpose()?;
    let marker_selector = args
        .marker
        .as_deref()
        .map(|value| plan_save_selector(value, "--marker"))
        .transpose()?;
    let mut selector = None;
    let until = match at {
        SaveAtArg::Quiescence => {
            if property_selector.is_some() || marker_selector.is_some() {
                return Err(usage_error(
                    "save --at quiescence does not accept --property or --marker selectors",
                ));
            }
            if args.max_virtual_time.is_some() {
                return Err(usage_error(
                    "save --at quiescence does not accept --max-virtual-time",
                ));
            }
            RunUntilArg::Quiescence
        }
        SaveAtArg::VirtualTime => {
            if property_selector.is_some() || marker_selector.is_some() {
                return Err(usage_error(
                    "save --at virtual-time does not accept --property or --marker selectors",
                ));
            }
            if args.max_virtual_time.is_none() {
                return Err(usage_error(
                    "save --at virtual-time requires --max-virtual-time <dur>",
                ));
            }
            RunUntilArg::VirtualTime
        }
        SaveAtArg::Property => {
            let Some(assertion) = property_selector else {
                return Err(usage_error(
                    "save --at property requires --property <assertion>",
                ));
            };
            if marker_selector.is_some() {
                return Err(usage_error("save --at property does not accept --marker"));
            }
            if args.max_virtual_time.is_some() {
                return Err(usage_error(
                    "save --at property does not accept --max-virtual-time",
                ));
            }
            selector = Some(SaveAtSelector::PropertyViolation { assertion });
            RunUntilArg::Property
        }
        SaveAtArg::Marker => {
            let Some(name) = marker_selector else {
                return Err(usage_error("save --at marker requires --marker <name>"));
            };
            if property_selector.is_some() {
                return Err(usage_error("save --at marker does not accept --property"));
            }
            if args.max_virtual_time.is_some() {
                return Err(usage_error(
                    "save --at marker does not accept --max-virtual-time",
                ));
            }
            selector = Some(SaveAtSelector::Marker { name });
            RunUntilArg::Quiescence
        }
    };
    let label = plan_save_label(args.label.as_deref())?;
    let run_args = RunArgs {
        scenario: args.scenario.clone(),
        until,
        max_virtual_time: args.max_virtual_time.clone(),
        max_quanta: None,
        interactive: false,
        save_on: RunSaveOnArg::Never,
        watch: false,
        formal_oracle: FormalOracleArgs::default(),
        guest_assets: args.guest_assets.clone(),
        stage: StageArgs::default(),
        execution_limits: args.execution_limits.clone(),
        campaign_limits: GuardedCampaignLimitsArgs::default(),
        resource_limits: UnprivilegedResourceLimitsArgs::default(),
        #[cfg(any(test, feature = "test-double"))]
        emit_mock_failure_artifact: false,
    };
    let run_plan = plan_run_invocation(&run_args, store_root)?;
    validate_save_selector_for_scenario(selector.as_ref(), run_plan.scenario.scenario_form())?;
    let output = args
        .out
        .clone()
        .map(SaveOutputTarget::Explicit)
        .unwrap_or_else(|| SaveOutputTarget::ArtifactDir(artifact_dir.to_path_buf()));

    Ok(SaveInvocationPlan {
        at,
        label,
        output,
        store_root: store_root.to_path_buf(),
        checkpoint_store: args.checkpoint_store.clone(),
        selector,
        run_plan,
    })
}

/// Resolves and validates a savepoint label.
///
/// # Errors
///
/// Returns [`CliError`] when the label is empty or contains control whitespace.
pub(crate) fn plan_save_label(label: Option<&str>) -> Result<String, CliError> {
    plan_nonempty_label(label, "savepoint")
}

/// Checks that a save selector names content declared by the scenario.
///
/// # Errors
///
/// Returns [`CliError`] when a property selector names an undeclared assertion.
pub(crate) fn validate_save_selector_for_scenario(
    selector: Option<&SaveAtSelector>,
    scenario: &crucible_engine::ScenarioDefForm,
) -> Result<(), CliError> {
    match selector {
        Some(SaveAtSelector::PropertyViolation { assertion }) => {
            let assertion_id = crucible_engine::AssertionId::from_name(assertion.clone());
            if scenario
                .properties()
                .assertions()
                .iter()
                .any(|declared| declared.id == assertion_id)
            {
                Ok(())
            } else {
                Err(invalid_scenario(format!(
                    "save --at property assertion `{assertion}` is not declared by scenario {}",
                    scenario.id().to_hex()
                )))
            }
        }
        Some(SaveAtSelector::Marker { .. }) => Ok(()),
        None => Ok(()),
    }
}

/// Normalizes one save selector supplied by `flag`.
///
/// # Errors
///
/// Returns [`CliError`] when the selector is empty or contains control whitespace.
pub(crate) fn plan_save_selector(value: &str, flag: &str) -> Result<String, CliError> {
    let selector = value.trim();
    if selector.is_empty()
        || selector
            .bytes()
            .any(|byte| matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return Err(usage_error(format!(
            "{flag} must not be empty or contain control whitespace"
        )));
    }
    Ok(selector.to_string())
}

/// Resolves an optional label and enforces the shared single-line label policy.
///
/// # Errors
///
/// Returns [`CliError`] when the resolved label is empty or contains control
/// whitespace.
pub(crate) fn plan_nonempty_label(
    label: Option<&str>,
    default: &'static str,
) -> Result<String, CliError> {
    let label = label.unwrap_or(default).trim();
    if label.is_empty()
        || label
            .bytes()
            .any(|byte| matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return Err(usage_error(
            "--label must not be empty or contain control whitespace",
        ));
    }
    Ok(label.to_string())
}

/// Validates resume arguments and constructs the resume invocation plan.
///
/// # Errors
///
/// Returns [`CliError`] when the savepoint cannot be resolved or the duration
/// and terminal-condition arguments are inconsistent.
#[cfg(test)]
pub(crate) fn plan_resume_invocation(
    args: &ResumeArgs,
    store_root: &Path,
) -> Result<ResumeInvocationPlan, CliError> {
    plan_resume_invocation_with_max_artifact_bytes(args, store_root, CLI_ARTIFACT_MAX_BYTES)
}

/// Validates resume arguments and resolves the savepoint reference bounded by
/// `max_artifact_bytes`.
///
/// # Errors
///
/// Returns [`CliError`] when the savepoint cannot be resolved or the duration
/// and terminal-condition arguments are inconsistent.
pub(crate) fn plan_resume_invocation_with_max_artifact_bytes(
    args: &ResumeArgs,
    store_root: &Path,
    max_artifact_bytes: usize,
) -> Result<ResumeInvocationPlan, CliError> {
    let guest_assets = args.guest_assets.to_overrides()?;
    let execution_limits = args.execution_limits.to_overrides()?;
    let savepoint = resolve_savepoint_ref("resume", args.savepoint.as_deref(), max_artifact_bytes)?;
    if args.max_quanta == Some(0) {
        return Err(usage_error("--max-quanta must be greater than zero"));
    }
    if let Some(duration) = &args.max_virtual_time
        && parse_run_duration_budget_ticks(duration).is_none()
    {
        return Err(usage_error(
            "--max-virtual-time must be a non-empty duration like 10ms, 5s, or 100ticks",
        ));
    }
    let terminal_condition = RunTerminalCondition::from_arg(args.until);
    if terminal_condition == RunTerminalCondition::VirtualTime && args.max_virtual_time.is_none() {
        return Err(usage_error(
            "--until virtual-time requires --max-virtual-time",
        ));
    }
    let execution_mode = if args.interactive {
        RunExecutionMode::Interactive
    } else {
        RunExecutionMode::ToCompletion
    };
    let startup_commands = match execution_mode {
        RunExecutionMode::ToCompletion => {
            vec![SessionCommandKind::Start, SessionCommandKind::Continue]
        }
        RunExecutionMode::Interactive => vec![SessionCommandKind::Start],
    };
    let accepted_interactive_commands = if args.interactive {
        run_interactive_session_command_set()
    } else {
        Vec::new()
    };

    Ok(ResumeInvocationPlan {
        artifact_dir: PathBuf::from("./.crucible"),
        campaign_deployment: None,
        savepoint,
        store_root: store_root.to_path_buf(),
        checkpoint_store: args.checkpoint_store.clone(),
        terminal_condition,
        max_virtual_time: args.max_virtual_time.clone(),
        max_virtual_time_ticks: args
            .max_virtual_time
            .as_deref()
            .and_then(parse_run_duration_budget_ticks),
        max_quanta: args.max_quanta,
        execution_mode,
        watch_streams_live_status: args.watch,
        startup_commands,
        initial_control_commands: vec![SessionCommandKind::Query],
        accepted_interactive_commands,
        guest_assets,
        execution_limits,
    })
}

#[path = "invocations/savepoint.rs"]
mod savepoint;

pub(crate) use savepoint::*;

/// Decodes one hexadecimal payload field from a savepoint handle.
///
/// # Errors
///
/// Returns [`CliError`] when the payload has odd width or contains a non-hex
/// digit.
pub(crate) fn parse_hex_payload_line(
    line_index: usize,
    tag: &str,
    digest: &str,
    payload_hex: &str,
) -> Result<Vec<u8>, CliError> {
    if !is_content_address(digest) {
        return Err(artifact_line_error(
            line_index,
            tag,
            &format!("payload digest is not a content address: `{digest}`"),
        ));
    }
    let payload = parse_hex_bytes(line_index, tag, payload_hex)?;
    let actual = content_address_bytes(&payload);
    if actual != digest {
        return Err(artifact_line_error(
            line_index,
            tag,
            &format!("payload digest mismatch: expected `{digest}`, got `{actual}`"),
        ));
    }
    Ok(payload)
}

/// Parses a BLAKE3 content hash used by a savepoint handle.
///
/// # Errors
///
/// Returns [`CliError`] when the value lacks the BLAKE3 prefix or contains an
/// invalid digest.
pub(crate) fn parse_blake3_content_hash(
    field: &'static str,
    value: &str,
) -> Result<crucible_engine::ContentHash, CliError> {
    crucible_engine::ContentAddressedBlobRef::parse(field, value)
        .map(crucible_engine::ContentAddressedBlobRef::hash)
        .map_err(|error| artifact_error(format!("invalid {field} `{value}`: {error}")))
}

/// Parses the save-boundary label stored in a savepoint handle.
///
/// # Errors
///
/// Returns [`CliError`] when the label is not one of the canonical save-boundary
/// names.
pub(crate) fn parse_save_at_label(
    line_index: usize,
    tag: &str,
    value: &str,
) -> Result<SaveAtArg, CliError> {
    match value {
        "virtual-time" => Ok(SaveAtArg::VirtualTime),
        "quiescence" => Ok(SaveAtArg::Quiescence),
        "property" => Ok(SaveAtArg::Property),
        "marker" => Ok(SaveAtArg::Marker),
        _ => Err(artifact_line_error(
            line_index,
            tag,
            &format!("unknown savepoint stop point `{value}`"),
        )),
    }
}

/// Parses the terminal-condition label stored in a savepoint handle.
///
/// # Errors
///
/// Returns [`CliError`] when the label is not a canonical run terminal
/// condition.
pub(crate) fn parse_run_terminal_condition_label(
    line_index: usize,
    tag: &str,
    value: &str,
) -> Result<RunTerminalCondition, CliError> {
    match value {
        "quiescence" => Ok(RunTerminalCondition::Quiescence),
        "virtual-time" => Ok(RunTerminalCondition::VirtualTime),
        "property" => Ok(RunTerminalCondition::Property),
        "stopped" => Ok(RunTerminalCondition::Stopped),
        _ => Err(artifact_line_error(
            line_index,
            tag,
            &format!("unknown terminal condition `{value}`"),
        )),
    }
}

#[path = "invocations/content_hash.rs"]
mod content_hash;

pub(crate) use content_hash::*;
