//! Search invocation planning and retained-evidence TOML loaders.

use super::*;

/// Validates search arguments and constructs the advanced-engine search plan.
///
/// # Errors
///
/// Returns [`CliError`] when the scenario or budget is invalid, incompatible
/// evidence inputs are selected, or an evidence file cannot be loaded.
#[cfg(test)]
pub(crate) fn plan_search_invocation(
    args: &SearchArgs,
    store_root: &Path,
) -> Result<SearchDriverPlan, CliError> {
    let artifact_dir = store_root.parent().unwrap_or(store_root);
    plan_search_invocation_with_artifact_dir(args, store_root, artifact_dir)
}

/// Validates search arguments with the explicit user-facing artifact directory.
///
/// # Errors
///
/// Returns [`CliError`] when the scenario, budget, evidence, or output path is invalid.
pub(crate) fn plan_search_invocation_with_artifact_dir(
    args: &SearchArgs,
    store_root: &Path,
    artifact_dir: &Path,
) -> Result<SearchDriverPlan, CliError> {
    args.formal_oracle.validate_static()?;
    let guest_assets = args.guest_assets.to_overrides()?;
    let execution_limits = args.execution_limits.to_overrides()?;
    let campaign_limits = args.campaign_limits.to_run_limits()?;
    let resource_limits = args.resource_limits.to_overrides()?;
    let scenario = resolve_search_scenario(args.scenario.as_deref(), store_root)?;
    let scenario = apply_stage_to_scenario(&scenario, &args.stage, store_root)?;
    validate_positive_optional_budget("--max-depth", args.max_depth)?;
    validate_positive_budget("--max-states", args.max_states)?;
    validate_positive_optional_budget("--max-quanta", args.max_quanta)?;
    let max_virtual_time_ticks = match &args.max_virtual_time {
        Some(duration) => Some(parse_run_duration_budget_ticks(duration).ok_or_else(|| {
            usage_error(
                "--max-virtual-time must be a non-empty duration like 10ms, 5s, or 100ticks",
            )
        })?),
        None => None,
    };
    let engine_strategy = args.strategy.engine_strategy();
    let budget = crucible_engine::SearchBudget::new(args.max_states);
    let explicit_on_violation = args.on_violation.is_some();
    let on_violation = args.on_violation.unwrap_or(SearchOnViolationArg::Stop);
    if let Some(path) = &args.findings_out {
        validate_exploration_path_arg("--findings-out", path)?;
    }
    if args.schedule_named_truths.is_some() && args.retained_evidence.is_some() {
        return Err(backend_error(
            "search --retained-evidence cannot be combined with --schedule-named-truths yet",
        ));
    }
    let schedule_named_truths = args
        .schedule_named_truths
        .as_deref()
        .map(|path| load_search_schedule_named_truths_file(path, scenario.scenario_form()))
        .transpose()?;
    let retained_evidence = args
        .retained_evidence
        .as_deref()
        .map(|path| load_search_retained_evidence_file(path, scenario.scenario_form()))
        .transpose()?;

    Ok(SearchDriverPlan {
        campaign_deployment: None,
        scenario,
        strategy_arg: args.strategy,
        engine_strategy,
        max_depth: args.max_depth,
        max_states: args.max_states,
        max_virtual_time: args.max_virtual_time.clone(),
        max_virtual_time_ticks,
        max_quanta: args.max_quanta,
        budget,
        on_violation,
        explicit_on_violation,
        store_root: store_root.to_path_buf(),
        artifact_dir: artifact_dir.to_path_buf(),
        findings_out: args.findings_out.clone(),
        minimize: args.minimize,
        schedule_named_truths,
        retained_evidence,
        delegates_policy_to_advanced_engine: true,
        opportunistic_replay_oracle_sampling: true,
        counterexamples_are_self_contained: true,
        formal_oracle: args.formal_oracle.clone(),
        guest_assets,
        execution_limits,
        campaign_limits,
        resource_limits,
    })
}

/// Resolves a scenario for the search command.
///
/// # Errors
///
/// Returns [`CliError`] when the scenario reference cannot be resolved or
/// validated.
pub(crate) fn resolve_search_scenario(
    scenario: Option<&str>,
    store_root: &Path,
) -> Result<RunScenarioRef, CliError> {
    resolve_command_scenario("search", scenario, store_root)
}

/// Loads and validates schedule-named predicate truths from a TOML file.
///
/// # Errors
///
/// Returns [`CliError`] when the file cannot be read or its contents are not a
/// valid predicate-truth document for `scenario`.
pub(crate) fn load_search_schedule_named_truths_file(
    path: &Path,
    scenario: &crucible_engine::ScenarioDefForm,
) -> Result<SearchScheduleNamedTruthsPlan, CliError> {
    let text = fs::read_to_string(path).map_err(|error| {
        backend_error(format!(
            "schedule-named truths `{}` could not be read: {error}",
            path.display()
        ))
    })?;
    let truths = load_search_schedule_named_truths_toml(
        &format!("file `{}`", path.display()),
        &text,
        scenario,
    )?;
    Ok(SearchScheduleNamedTruthsPlan {
        path: path.to_path_buf(),
        digest: content_address_bytes(text.as_bytes()),
        material: text.into_bytes(),
        truths,
    })
}

/// Parses schedule-named predicate truths against a scenario definition.
///
/// # Errors
///
/// Returns [`CliError`] for invalid TOML, an unsupported schema, duplicate
/// predicates, or references to unknown scenario nodes.
pub(crate) fn load_search_schedule_named_truths_toml(
    label: &str,
    text: &str,
    scenario: &crucible_engine::ScenarioDefForm,
) -> Result<crucible_engine::SearchScheduleNamedPredicateTruths, CliError> {
    let authored = toml::from_str::<CliSearchScheduleNamedTruthsToml>(text).map_err(|error| {
        backend_error(format!(
            "schedule-named truths {label} are not valid TOML: {error}"
        ))
    })?;
    if authored.schema != SEARCH_SCHEDULE_NAMED_TRUTHS_SCHEMA {
        return Err(backend_error(format!(
            "schedule-named truths {label} use unsupported schema `{}`; expected `{SEARCH_SCHEDULE_NAMED_TRUTHS_SCHEMA}`",
            authored.schema
        )));
    }

    let scenario_nodes = scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.name.as_str())
        .collect::<BTreeSet<_>>();
    let mut truths = crucible_engine::SearchScheduleNamedPredicateTruths::new();
    let mut canonical_indexes = BTreeMap::new();
    for (index, truth) in authored.truth.into_iter().enumerate() {
        if truth.name.is_empty() {
            return Err(backend_error(format!(
                "schedule-named truths {label} entry {index} has an empty name"
            )));
        }
        for node in &truth.nodes {
            if !scenario_nodes.contains(node.as_str()) {
                return Err(backend_error(format!(
                    "schedule-named truths {label} entry {index} references unknown node `{node}`"
                )));
            }
        }
        let key = crucible_engine::SearchScheduleNamedPredicateKey::new(
            truth.name,
            truth
                .nodes
                .into_iter()
                .map(|name| crucible_engine::NodeId { name })
                .collect(),
        );
        if let Some(previous_index) = canonical_indexes.insert(key.clone(), index) {
            return Err(backend_error(format!(
                "schedule-named truths {label} entry {index} duplicates canonical entry {previous_index}"
            )));
        }
        truths.insert_truth(key, truth.value);
    }
    Ok(truths)
}

/// Loads and validates retained search evidence from a TOML file.
///
/// # Errors
///
/// Returns [`CliError`] when the file cannot be read or its contents cannot be
/// admitted as retained evidence for `scenario`.
pub(crate) fn load_search_retained_evidence_file(
    path: &Path,
    scenario: &crucible_engine::ScenarioDefForm,
) -> Result<SearchRetainedEvidencePlan, CliError> {
    let text = fs::read_to_string(path).map_err(|error| {
        backend_error(format!(
            "search retained evidence `{}` could not be read: {error}",
            path.display()
        ))
    })?;
    let evidence =
        load_search_retained_evidence_toml(&format!("file `{}`", path.display()), &text, scenario)?;
    Ok(SearchRetainedEvidencePlan {
        path: path.to_path_buf(),
        digest: content_address_bytes(text.as_bytes()),
        material: text.into_bytes(),
        evidence,
    })
}

/// Parses retained search evidence against a scenario definition.
///
/// # Errors
///
/// Returns [`CliError`] for invalid TOML or schema, malformed evidence, unknown
/// nodes or assertions, duplicate configurations, or inconsistent boundaries.
pub(crate) fn load_search_retained_evidence_toml(
    label: &str,
    text: &str,
    scenario: &crucible_engine::ScenarioDefForm,
) -> Result<BTreeMap<crucible_engine::ContentHash, SearchRetainedLogAssertionEvidence>, CliError> {
    let authored = toml::from_str::<CliSearchRetainedEvidenceToml>(text).map_err(|error| {
        backend_error(format!(
            "search retained evidence {label} is not valid TOML: {error}"
        ))
    })?;
    if authored.schema != SEARCH_RETAINED_EVIDENCE_SCHEMA {
        return Err(backend_error(format!(
            "search retained evidence {label} uses unsupported schema `{}`; expected `{SEARCH_RETAINED_EVIDENCE_SCHEMA}`",
            authored.schema
        )));
    }

    let scenario_nodes = scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| {
            (
                node.id.name.as_str(),
                node.white_box == crucible_engine::WhiteBoxPolicy::Enabled,
            )
        })
        .collect::<BTreeMap<_, _>>();
    let root = crucible_engine::Configuration::genesis(scenario.scenario_def());
    let mut entries_by_configuration = BTreeMap::new();
    let mut terminal_boundary_by_configuration = BTreeMap::new();
    let mut terminal_quiescence_by_configuration = BTreeMap::new();
    for (index, entry) in authored.evidence.into_iter().enumerate() {
        let configuration = parse_search_retained_evidence_configuration(
            label,
            index,
            &entry.configuration,
            root.id(),
        )?;
        match entry.kind.as_str() {
            "guest-marker" => push_search_retained_guest_marker_entry(
                label,
                index,
                entry,
                &scenario_nodes,
                &mut entries_by_configuration,
                configuration,
            )?,
            "terminal-quiescence" => {
                let quiescence =
                    parse_search_retained_terminal_quiescence_entry(label, index, entry)?;
                if terminal_quiescence_by_configuration
                    .insert(configuration, quiescence)
                    .is_some()
                {
                    return Err(backend_error(format!(
                        "search retained evidence {label} entry {index} duplicates terminal quiescence for configuration {}",
                        format_content_hash_ref(configuration)
                    )));
                }
            }
            "evaluation-boundary" => {
                let ticks = parse_search_retained_evaluation_boundary_entry(label, index, entry)?;
                if terminal_boundary_by_configuration
                    .insert(configuration, ticks)
                    .is_some()
                {
                    return Err(backend_error(format!(
                        "search retained evidence {label} entry {index} duplicates terminal evaluation boundary for configuration {}",
                        format_content_hash_ref(configuration)
                    )));
                }
            }
            _ => {
                return Err(backend_error(format!(
                    "search retained evidence {label} entry {index} uses unsupported kind `{}`; expected `guest-marker`, `evaluation-boundary`, or `terminal-quiescence`",
                    entry.kind
                )));
            }
        }
    }

    let configurations = entries_by_configuration
        .keys()
        .chain(terminal_boundary_by_configuration.keys())
        .chain(terminal_quiescence_by_configuration.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    configurations
        .into_iter()
        .map(|configuration| {
            let entries = entries_by_configuration
                .remove(&configuration)
                .unwrap_or_default();
            let recorded_log =
                if let Some(ticks) = terminal_boundary_by_configuration.remove(&configuration) {
                    let sequence = u64::try_from(entries.len()).map_err(|_| {
                        backend_error(format!(
                            "search retained evidence {label} configuration {} sequence index overflowed",
                            format_content_hash_ref(configuration)
                        ))
                    })?;
                    RecordedAssertionLog::from_entries_with_quantum_evaluation_boundary(
                        entries,
                        sequence,
                        crucible_engine::VirtualTime { ticks },
                    )
                } else {
                    RecordedAssertionLog::from_entries(entries)
                };
            let mut evidence = SearchRetainedLogAssertionEvidence::new(recorded_log);
            if let Some(quiescence) = terminal_quiescence_by_configuration.remove(&configuration) {
                evidence = evidence.with_terminal_scheduler_quiescence(quiescence);
            }
            Ok((configuration, evidence))
        })
        .collect::<Result<_, CliError>>()
}

/// Adds one validated guest-marker record to retained search evidence.
///
/// # Errors
///
/// Returns [`CliError`] when required marker fields are missing, forbidden
/// fields are present, or the named node is absent from the scenario.
pub(crate) fn push_search_retained_guest_marker_entry(
    label: &str,
    index: usize,
    entry: CliSearchRetainedEvidenceEntryToml,
    scenario_nodes: &BTreeMap<&str, bool>,
    entries_by_configuration: &mut BTreeMap<
        crucible_engine::ContentHash,
        Vec<crucible_engine::SchedulerEventLogEntry>,
    >,
    configuration: crucible_engine::ContentHash,
) -> Result<(), CliError> {
    if entry.quiescent.is_some() || entry.virtual_time_ticks.is_some() {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `guest-marker` cannot set quiescent or virtual_time_ticks"
        )));
    }
    let Some(node) = entry.node else {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `guest-marker` is missing node"
        )));
    };
    let Some(white_box_enabled) = scenario_nodes.get(node.as_str()) else {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} references unknown node `{node}`"
        )));
    };
    if !*white_box_enabled {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} guest-marker node `{node}` is not white-box enabled"
        )));
    }
    let Some(marker) = entry.marker else {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `guest-marker` is missing marker"
        )));
    };
    if marker.is_empty() {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `guest-marker` has an empty marker"
        )));
    }
    let retained_icount = entry.retired_icount.unwrap_or(1);
    let entries = entries_by_configuration.entry(configuration).or_default();
    let sequence = u64::try_from(entries.len()).map_err(|_| {
        backend_error(format!(
            "search retained evidence {label} entry {index} sequence index overflowed"
        ))
    })?;
    entries.push(
        crucible_engine::SchedulerEventLogEntry::guest_marker_observation(
            sequence,
            crucible_engine::Icount {
                retired: retained_icount,
            },
            crucible_engine::NodeId { name: node },
            crucible_engine::MarkerId::from_name(marker),
        ),
    );
    Ok(())
}

/// Parses one retained assertion-evaluation boundary entry.
///
/// # Errors
///
/// Returns [`CliError`] when required fields are missing or the entry carries
/// fields forbidden for an evaluation boundary.
pub(crate) fn parse_search_retained_evaluation_boundary_entry(
    label: &str,
    index: usize,
    entry: CliSearchRetainedEvidenceEntryToml,
) -> Result<u64, CliError> {
    if entry.node.is_some()
        || entry.marker.is_some()
        || entry.retired_icount.is_some()
        || entry.quiescent.is_some()
    {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `evaluation-boundary` cannot set node, marker, retired_icount, or quiescent"
        )));
    }
    let Some(ticks) = entry.virtual_time_ticks else {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `evaluation-boundary` is missing virtual_time_ticks"
        )));
    };
    Ok(ticks)
}

/// Parses one retained terminal-quiescence entry.
///
/// # Errors
///
/// Returns [`CliError`] when the entry is not explicitly quiescent or includes
/// fields that are invalid at terminal quiescence.
pub(crate) fn parse_search_retained_terminal_quiescence_entry(
    label: &str,
    index: usize,
    entry: CliSearchRetainedEvidenceEntryToml,
) -> Result<crucible_engine::SchedulerQuiescence, CliError> {
    if entry.node.is_some()
        || entry.marker.is_some()
        || entry.retired_icount.is_some()
        || entry.virtual_time_ticks.is_some()
    {
        return Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `terminal-quiescence` cannot set node, marker, retired_icount, or virtual_time_ticks"
        )));
    }
    match entry.quiescent {
        Some(true) => Ok(crucible_engine::SchedulerQuiescence::default()),
        Some(false) => Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `terminal-quiescence` only supports quiescent = true"
        ))),
        None => Err(backend_error(format!(
            "search retained evidence {label} entry {index} kind `terminal-quiescence` is missing quiescent"
        ))),
    }
}

/// Parses the content hash identifying one retained-evidence configuration.
///
/// # Errors
///
/// Returns [`CliError`] when the configuration reference is not a valid
/// BLAKE3 content hash.
pub(crate) fn parse_search_retained_evidence_configuration(
    label: &str,
    index: usize,
    value: &str,
    root: crucible_engine::ContentHash,
) -> Result<crucible_engine::ContentHash, CliError> {
    if value == "root" {
        return Ok(root);
    }
    crucible_engine::ContentAddressedBlobRef::parse("configuration", value)
        .map(crucible_engine::ContentAddressedBlobRef::hash)
        .map_err(|error| {
            backend_error(format!(
                "search retained evidence {label} entry {index} has invalid configuration `{value}`: {error}"
            ))
        })
}
