//! Fuzz invocation planning and scenario-family TOML loaders.

use super::*;

/// Validates fuzz arguments and constructs the coverage-guided fuzz plan.
///
/// # Errors
///
/// Returns [`CliError`] when budgets, corpus paths, or the scenario-family
/// reference are invalid.
#[cfg(test)]
pub(crate) fn plan_fuzz_invocation(
    args: &FuzzArgs,
    seed: &DeterminismErgonomicsPlan,
    store_root: &Path,
) -> Result<FuzzDriverPlan, CliError> {
    let artifact_dir = store_root.parent().unwrap_or(store_root);
    plan_fuzz_invocation_with_artifact_dir(args, seed, store_root, artifact_dir)
}

/// Validates fuzz arguments with the explicit user-facing artifact directory.
///
/// # Errors
///
/// Returns [`CliError`] when the family, budget, corpus, or output path is invalid.
pub(crate) fn plan_fuzz_invocation_with_artifact_dir(
    args: &FuzzArgs,
    seed: &DeterminismErgonomicsPlan,
    store_root: &Path,
    artifact_dir: &Path,
) -> Result<FuzzDriverPlan, CliError> {
    let guest_assets = args.guest_assets.to_overrides()?;
    let execution_limits = args.execution_limits.to_overrides()?;
    let campaign_limits = args.campaign_limits.to_run_limits()?;
    let resource_limits = args.resource_limits.to_overrides()?;
    let family = resolve_fuzz_family_ref(args.family.as_deref(), args.family_flag.as_deref())?;
    validate_positive_budget("--runs", args.runs)?;
    validate_positive_optional_budget("--max-quanta", args.max_quanta)?;
    let max_virtual_time_ticks = match &args.max_virtual_time {
        Some(duration) => Some(parse_run_duration_budget_ticks(duration).ok_or_else(|| {
            usage_error(
                "--max-virtual-time must be a non-empty duration like 10ms, 5s, or 100ticks",
            )
        })?),
        None => None,
    };
    if let Some(corpus) = &args.corpus {
        validate_exploration_path_arg("--corpus", corpus)?;
        if corpus.exists() && !corpus.is_dir() {
            return Err(backend_error(format!(
                "--corpus `{}` must be a directory when it already exists",
                corpus.display()
            )));
        }
    }
    if let Some(path) = &args.findings_out {
        validate_exploration_path_arg("--findings-out", path)?;
    }
    let config = crucible_engine::CoverageGuidedFuzzConfig::new(
        crucible_engine::Seed::from_u64(seed.seed.value),
        args.runs,
    );

    Ok(FuzzDriverPlan {
        campaign_deployment: None,
        family,
        runs: args.runs,
        max_virtual_time: args.max_virtual_time.clone(),
        max_virtual_time_ticks,
        max_quanta: args.max_quanta,
        coverage: args.coverage,
        corpus: args.corpus.clone(),
        store_root: store_root.to_path_buf(),
        artifact_dir: artifact_dir.to_path_buf(),
        findings_out: args.findings_out.clone(),
        minimize: args.minimize,
        on_violation: args.on_violation.unwrap_or(SearchOnViolationArg::Stop),
        config,
        delegates_policy_to_advanced_engine: true,
        pins_one_scenario_def_per_iteration: true,
        counterexamples_are_self_contained: true,
        guest_assets,
        execution_limits,
        campaign_limits,
        resource_limits,
    })
}

/// Resolves the optional fuzz family reference or selects the built-in family.
///
/// # Errors
///
/// Returns [`CliError`] when the supplied family reference is malformed.
pub(crate) fn resolve_fuzz_family_ref(
    positional: Option<&str>,
    flag: Option<&str>,
) -> Result<FuzzFamilyRef, CliError> {
    match (positional, flag) {
        (None, None) => Err(usage_error(
            "fuzz requires a FAMILY argument or --family <path|hash>",
        )),
        (Some(_), Some(_)) => Err(usage_error(
            "fuzz accepts either FAMILY or --family <path|hash>, not both",
        )),
        (Some(value), None) | (None, Some(value)) => parse_fuzz_family_ref(value),
    }
}

/// Parses a fuzz family as a built-in name, store reference, or file path.
///
/// # Errors
///
/// Returns [`CliError`] when the reference is empty, multiline, malformed, or
/// names a path that is not a regular file.
pub(crate) fn parse_fuzz_family_ref(raw: &str) -> Result<FuzzFamilyRef, CliError> {
    let value = raw.trim();
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return Err(invalid_scenario(
            "family reference must not be empty or multiline",
        ));
    }
    if value == crucible_engine::FAULT_CAMPAIGN_FAMILY_NAME {
        return Ok(FuzzFamilyRef::BuiltInFaultCampaign);
    }
    if value.starts_with(CONTENT_ADDRESS_PREFIX) {
        return Err(invalid_scenario(format!(
            "family content hash `{value}` is not a DAG-store `blake3:<hash>` reference"
        )));
    }
    if value.starts_with("blake3:") {
        let reference =
            crucible_engine::ContentAddressedBlobRef::parse("family", value).map_err(|error| {
                invalid_scenario(format!(
                    "family content hash `{value}` is malformed: {error}"
                ))
            })?;
        return Ok(FuzzFamilyRef::Stored(reference.hash()));
    }
    let path = Path::new(value);
    validate_exploration_path_arg("FAMILY", path)?;
    if !path.exists() {
        return Err(invalid_scenario(format!("family `{value}` does not exist")));
    }
    if !path.is_file() {
        return Err(invalid_scenario(format!(
            "family `{value}` is not a regular file"
        )));
    }
    Ok(FuzzFamilyRef::File(path.to_path_buf()))
}

/// Materializes the scenario family identified by a fuzz-family reference.
///
/// # Errors
///
/// Returns [`CliError`] when built-in construction fails or file/store content
/// cannot be loaded and validated.
pub(crate) fn load_fuzz_family(
    plan: &FuzzDriverPlan,
) -> Result<crucible_engine::ScenarioFamily, CliError> {
    match &plan.family {
        FuzzFamilyRef::BuiltInFaultCampaign => {
            crucible_engine::fault_campaign_family().map_err(|error| {
                backend_error(format!(
                    "built-in fault-campaign family could not be loaded: {error}"
                ))
            })
        }
        FuzzFamilyRef::File(path) => load_fuzz_family_file(path),
        FuzzFamilyRef::Stored(reference) => load_stored_fuzz_family(plan, *reference),
    }
}

/// Loads a scenario family from a TOML file.
///
/// # Errors
///
/// Returns [`CliError`] when the file cannot be read or decoded as a supported
/// scenario-family document.
pub(crate) fn load_fuzz_family_file(
    path: &Path,
) -> Result<crucible_engine::ScenarioFamily, CliError> {
    let text = fs::read_to_string(path).map_err(|error| {
        invalid_scenario(format!(
            "family `{}` could not be read: {error}",
            path.display()
        ))
    })?;
    load_fuzz_family_toml(&format!("file `{}`", path.display()), &text)
}

/// Loads a scenario family from the local content-addressed store.
///
/// # Errors
///
/// Returns [`CliError`] when the referenced object is absent or cannot be
/// decoded as a supported scenario-family document.
pub(crate) fn load_stored_fuzz_family(
    plan: &FuzzDriverPlan,
    reference: crucible_engine::ContentHash,
) -> Result<crucible_engine::ScenarioFamily, CliError> {
    let store = crucible_engine::LocalDagStore::new(plan.store_root.clone());
    let bytes = store.get(&reference).map_err(|error| {
        invalid_scenario(format!(
            "family {} could not be loaded from store `{}`: {error}",
            format_content_hash_ref(reference),
            plan.store_root.display()
        ))
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        invalid_scenario(format!(
            "family {} in store `{}` is not UTF-8 scenario-family TOML: {error}",
            format_content_hash_ref(reference),
            plan.store_root.display()
        ))
    })?;
    load_fuzz_family_toml(
        &format!(
            "{} in store `{}`",
            format_content_hash_ref(reference),
            plan.store_root.display()
        ),
        text,
    )
}

/// Parses and validates a scenario-family TOML document.
///
/// # Errors
///
/// Returns [`CliError`] when the document is not UTF-8, is invalid TOML, uses
/// an unsupported schema, or cannot form a valid scenario family.
pub(crate) fn load_fuzz_family_toml(
    label: &str,
    text: &str,
) -> Result<crucible_engine::ScenarioFamily, CliError> {
    let authored = toml::from_str::<CliScenarioFamilyToml>(text).map_err(|error| {
        invalid_scenario(format!(
            "family {label} is not valid scenario-family TOML: {error}"
        ))
    })?;
    scenario_family_from_toml(label, authored)
}

/// Converts the CLI scenario-family schema into the core model.
///
/// # Errors
///
/// Returns [`CliError`] when ranges, topology shapes, seeds, or the node
/// template are invalid, or core family validation fails.
pub(crate) fn scenario_family_from_toml(
    label: &str,
    authored: CliScenarioFamilyToml,
) -> Result<crucible_engine::ScenarioFamily, CliError> {
    const SCHEMA: &str = "crucible.scenario-family.v3";

    if authored.schema != SCHEMA {
        return Err(family_file_error(
            label,
            format!(
                "uses unsupported schema `{}`; expected `{SCHEMA}`",
                authored.schema
            ),
        ));
    }

    let seeds = seed_space_from_toml(label, authored.seed_space)?;
    let topology_size = crucible_engine::TopologySizeRange::new(
        authored.topology_size.min,
        authored.topology_size.max,
    )
    .map_err(|error| {
        family_file_error(label, format!("has invalid topology size range: {error}"))
    })?;
    let topology_shapes = authored
        .topology_shapes
        .iter()
        .map(|shape| topology_shape_from_toml(label, shape))
        .collect::<Result<Vec<_>, _>>()?;
    let space = crucible_engine::FamilySpace::new(seeds, topology_size, topology_shapes)
        .and_then(|space| space.with_fault_densities(authored.fault_densities))
        .map_err(|error| family_file_error(label, format!("has invalid family space: {error}")))?;
    let node_template = node_template_from_toml(label, authored.node_template)?;
    let family = crucible_engine::ScenarioFamily::new(space, node_template);
    match authored.fault_plan_toml {
        Some(plan) => family
            .with_canonical_fault_plan_toml(&plan)
            .map_err(|error| family_file_error(label, format!("has invalid fault plan: {error}"))),
        None if family.space().fault_densities() == [0] => Ok(family),
        None => Err(family_file_error(
            label,
            "requires fault_plan_toml when a fault density is nonzero".to_owned(),
        )),
    }
}

/// Converts an authored seed-space declaration into the core seed space.
///
/// # Errors
///
/// Returns [`CliError`] when a seed is malformed, the generated count is zero,
/// or the explicit seed list is empty or contains duplicates.
pub(crate) fn seed_space_from_toml(
    label: &str,
    authored: CliSeedSpaceToml,
) -> Result<crucible_engine::SeedSpace, CliError> {
    match authored {
        CliSeedSpaceToml::Generated { meta_seed, count } => {
            let meta_seed = parse_family_seed(label, "seed_space.meta_seed", &meta_seed)?;
            crucible_engine::SeedSpace::generated(meta_seed, count).map_err(|error| {
                family_file_error(label, format!("has invalid generated seed space: {error}"))
            })
        }
        CliSeedSpaceToml::Explicit { seeds } => {
            let seeds = seeds
                .iter()
                .enumerate()
                .map(|(index, seed)| {
                    parse_family_seed(label, &format!("seed_space.seeds[{index}]"), seed)
                })
                .collect::<Result<Vec<_>, _>>()?;
            crucible_engine::SeedSpace::explicit(seeds).map_err(|error| {
                family_file_error(label, format!("has invalid explicit seed space: {error}"))
            })
        }
    }
}

/// Parses one authored topology-shape label.
///
/// # Errors
///
/// Returns [`CliError`] when the label is not a supported topology shape.
pub(crate) fn topology_shape_from_toml(
    label: &str,
    shape: &str,
) -> Result<crucible_engine::TopologyShape, CliError> {
    match shape {
        "ring" => Ok(crucible_engine::TopologyShape::Ring),
        "star" => Ok(crucible_engine::TopologyShape::Star),
        "mesh" => Ok(crucible_engine::TopologyShape::Mesh),
        "random" => Ok(crucible_engine::TopologyShape::Random),
        value => Err(family_file_error(
            label,
            format!("uses unknown topology shape `{value}`"),
        )),
    }
}

/// Converts an authored node template into the core family template.
///
/// # Errors
///
/// Returns [`CliError`] when architecture, white-box mode, artifact references,
/// sizes, clocks, or template invariants are invalid.
pub(crate) fn node_template_from_toml(
    label: &str,
    authored: CliNodeTemplateToml,
) -> Result<crucible_engine::NodeTemplate, CliError> {
    let agent_signal = authored.agent_signal.unwrap_or(false);
    let ready_point_count = [
        authored.fixed_icount.is_some(),
        authored.network_idle_nanos.is_some(),
        authored.console_marker.is_some(),
        agent_signal,
    ]
    .into_iter()
    .filter(|set| *set)
    .count();
    if ready_point_count != 1 {
        return Err(family_file_error(
            label,
            "node_template must set exactly one of fixed_icount, network_idle_nanos, console_marker, or agent_signal=true",
        ));
    }

    let mut template = if let Some(retired) = authored.fixed_icount {
        crucible_engine::NodeTemplate::fixed_icount(crucible_engine::Icount { retired })
    } else if let Some(nanos) = authored.network_idle_nanos {
        let window = crucible_engine::SimDuration::from_nanoseconds(nanos)
            .map_err(|error| family_file_error(label, format!("network_idle_nanos: {error}")))?;
        crucible_engine::NodeTemplate::network_idle(window)
    } else if let Some(marker) = authored.console_marker {
        crucible_engine::NodeTemplate::console_marker(marker)
    } else {
        crucible_engine::NodeTemplate::agent_signal()
    };

    if let Some(arch) = authored.arch {
        template = template.arch(vm_architecture_from_toml(label, &arch)?);
    }
    if let Some(white_box) = authored.white_box {
        template = template.white_box(white_box_from_toml(label, &white_box)?);
    }
    if let Some(memory_mib) = authored.memory_mib {
        template = template.memory_mib(memory_mib);
    }
    if let Some(cmdline) = authored.cmdline {
        template = template.cmdline(cmdline);
    }
    if let Some(smp_vcpus) = authored.smp_vcpus {
        template = template.smp_vcpus(smp_vcpus);
    }
    if let Some(kernel) = authored.kernel {
        template = template.kernel(blob_ref_from_toml(label, "node_template.kernel", &kernel)?);
    }
    if let Some(root_image) = authored.root_image {
        template = template.root_image(blob_ref_from_toml(
            label,
            "node_template.root_image",
            &root_image,
        )?);
    }
    if let Some(initrd) = authored.initrd {
        template = template.initrd(blob_ref_from_toml(label, "node_template.initrd", &initrd)?);
    }

    Ok(template)
}

/// Parses one authored VM architecture label.
///
/// # Errors
///
/// Returns [`CliError`] when the architecture label is unsupported.
pub(crate) fn vm_architecture_from_toml(
    label: &str,
    value: &str,
) -> Result<crucible_engine::VmArchitecture, CliError> {
    match value {
        "x86_64" => Ok(crucible_engine::VmArchitecture::X86_64),
        "aarch64" => Ok(crucible_engine::VmArchitecture::Aarch64),
        value => Err(family_file_error(
            label,
            format!("uses unknown node_template.arch `{value}`"),
        )),
    }
}

/// Parses one authored white-box capability label.
///
/// # Errors
///
/// Returns [`CliError`] when the white-box label is unsupported.
pub(crate) fn white_box_from_toml(
    label: &str,
    value: &str,
) -> Result<crucible_engine::WhiteBoxPolicy, CliError> {
    match value {
        "enabled" => Ok(crucible_engine::WhiteBoxPolicy::Enabled),
        "disabled" => Ok(crucible_engine::WhiteBoxPolicy::Disabled),
        value => Err(family_file_error(
            label,
            format!("uses unknown node_template.white_box `{value}`"),
        )),
    }
}

/// Parses one content-addressed blob reference from family TOML.
///
/// # Errors
///
/// Returns [`CliError`] when the reference has invalid syntax or hash material.
pub(crate) fn blob_ref_from_toml(
    label: &str,
    field: &'static str,
    value: &str,
) -> Result<crucible_engine::ContentAddressedBlobRef, CliError> {
    crucible_engine::ContentAddressedBlobRef::parse(field, value)
        .map_err(|error| family_file_error(label, format!("has invalid {field}: {error}")))
}

/// Parses a decimal or hexadecimal family seed.
///
/// # Errors
///
/// Returns [`CliError`] when the seed is empty, out of range, or has invalid
/// decimal or hexadecimal syntax.
pub(crate) fn parse_family_seed(
    label: &str,
    field: &str,
    value: &str,
) -> Result<crucible_engine::Seed, CliError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(family_file_error(
            label,
            format!("{field} must not be empty"),
        ));
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    if let Some(hex) = hex {
        if hex.len() == 64 {
            return Ok(crucible_engine::Seed::from_bytes(parse_family_seed_hex(
                label, field, hex,
            )?));
        }
        let value = u64::from_str_radix(hex, 16).map_err(|error| {
            family_file_error(label, format!("{field} has invalid u64 hex seed: {error}"))
        })?;
        return Ok(crucible_engine::Seed::from_u64(value));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(crucible_engine::Seed::from_bytes(parse_family_seed_hex(
            label, field, trimmed,
        )?));
    }
    let value = trimmed.parse::<u64>().map_err(|error| {
        family_file_error(
            label,
            format!("{field} must be a u64 or 64-byte hex seed: {error}"),
        )
    })?;
    Ok(crucible_engine::Seed::from_u64(value))
}

/// Parses the hexadecimal form of a family seed.
///
/// # Errors
///
/// Returns [`CliError`] when the hexadecimal payload is empty, too wide, or
/// contains a non-hexadecimal digit.
pub(crate) fn parse_family_seed_hex(
    label: &str,
    field: &str,
    value: &str,
) -> Result<[u8; 32], CliError> {
    let mut bytes = [0; 32];
    for (index, chunk) in value.as_bytes().chunks(2).enumerate() {
        let high = hex_nibble(chunk[0]).ok_or_else(|| {
            family_file_error(label, format!("{field} has malformed 64-byte hex seed"))
        })?;
        let low = hex_nibble(chunk[1]).ok_or_else(|| {
            family_file_error(label, format!("{field} has malformed 64-byte hex seed"))
        })?;
        bytes[index] = (high << 4) | low;
    }
    Ok(bytes)
}

pub(crate) fn family_file_error(label: &str, message: impl Into<String>) -> CliError {
    invalid_scenario(format!("family {label} {}", message.into()))
}

/// Validates that an optional exploration budget is positive.
///
/// # Errors
///
/// Returns [`CliError`] when the supplied budget is zero.
pub(crate) fn validate_positive_optional_budget(
    label: &'static str,
    value: Option<u64>,
) -> Result<(), CliError> {
    if let Some(value) = value {
        validate_positive_budget(label, value)?;
    }
    Ok(())
}

/// Validates that a required exploration budget is positive.
///
/// # Errors
///
/// Returns [`CliError`] when `value` is zero.
pub(crate) fn validate_positive_budget(label: &'static str, value: u64) -> Result<(), CliError> {
    if value == 0 {
        return Err(usage_error(format!("{label} must be greater than zero")));
    }
    Ok(())
}

/// Validates a user-supplied exploration input path.
///
/// # Errors
///
/// Returns [`CliError`] when the path is empty, contains control whitespace, or
/// does not name a regular file.
pub(crate) fn validate_exploration_path_arg(
    label: &'static str,
    path: &Path,
) -> Result<(), CliError> {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .bytes()
            .any(|byte| matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return Err(backend_error(format!(
            "{label} path must not be empty or multiline"
        )));
    }
    Ok(())
}
