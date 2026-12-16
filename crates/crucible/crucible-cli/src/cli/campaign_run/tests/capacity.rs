//! Tests deployment resource-capacity enforcement.

use super::*;

#[test]
fn guarded_campaign_route_uses_the_deployment_quanta_ceiling() {
    let insufficient = AttemptResourceLimits::new(1, 1, 1, PRODUCTION_CLI_QUANTUM_BUDGET - 1)
        .or_panic("nonzero limits");
    assert!(guarded_run_resources(insufficient, None).is_err());

    let sufficient = AttemptResourceLimits::new(
        2,
        1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
        PRODUCTION_CLI_QUANTUM_BUDGET,
    )
    .or_panic("guarded capacity");
    let resources = guarded_run_resources(sufficient, None).or_panic("default run resources");
    assert_eq!(
        resources.maximum_execution_quanta(),
        PRODUCTION_CLI_QUANTUM_BUDGET
    );

    let larger = AttemptResourceLimits::new(
        2,
        1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
        PRODUCTION_CLI_QUANTUM_BUDGET + 10,
    )
    .or_panic("larger guarded capacity");
    let resources = guarded_run_resources(larger, Some(PRODUCTION_CLI_QUANTUM_BUDGET + 10))
        .or_panic("requested run resources");
    assert_eq!(
        resources.maximum_execution_quanta(),
        PRODUCTION_CLI_QUANTUM_BUDGET + 10
    );
    assert!(guarded_run_resources(larger, Some(PRODUCTION_CLI_QUANTUM_BUDGET + 11)).is_err());
}

#[test]
fn resolved_run_ceiling_honors_explicit_virtual_time_above_default() {
    let scenario = default_run_plan().scenario.scenario_form().clone();
    let default_ceiling = scenario_run_ceiling_ticks(&scenario);
    assert_eq!(default_ceiling, PRODUCTION_CLI_RUN_CEILING_TICKS);
    assert_eq!(resolved_run_ceiling_ticks(&scenario, None), default_ceiling);

    // Deadlines below the default stay at the default (which is strictly above them).
    let two_ms = parse_run_duration_budget_ticks("2ms").or_panic("parse 2ms");
    assert_eq!(
        resolved_run_ceiling_ticks(&scenario, Some(two_ms)),
        default_ceiling
    );

    // Deadlines at or above the 5s default raise the run ceiling strictly above
    // the deadline so VirtualTime / PolicyTimeout stops fire before reached_time_limit().
    let forty_five_secs = parse_run_duration_budget_ticks("45s").or_panic("parse 45s");
    assert!(forty_five_secs > PRODUCTION_CLI_RUN_CEILING_TICKS);
    let resolved_45s = resolved_run_ceiling_ticks(&scenario, Some(forty_five_secs));
    assert!(
        resolved_45s > forty_five_secs,
        "run ceiling {resolved_45s} must exceed requested 45s deadline {forty_five_secs}"
    );

    let exact_default =
        resolved_run_ceiling_ticks(&scenario, Some(PRODUCTION_CLI_RUN_CEILING_TICKS));
    assert!(exact_default > PRODUCTION_CLI_RUN_CEILING_TICKS);
    assert_eq!(
        resolved_run_ceiling_ticks(&scenario, Some(u64::MAX)),
        u64::MAX
    );
}

#[test]
fn run_lifecycle_config_propagates_max_virtual_time_and_quantum_budget()
-> Result<(), Box<dyn std::error::Error>> {
    let temporary = TempDir::new()?;
    let qemu = temporary.path().join("qemu-system-x86_64");
    let plugin = temporary.path().join("libcrucible_plugin.so");
    let kernel = temporary.path().join("vmlinuz");
    let root_image = temporary.path().join("root.qcow2");
    for path in [&qemu, &plugin, &kernel, &root_image] {
        std::fs::write(path, b"fixture")?;
    }

    let cli = Cli::parse_from([
        "crucible",
        "run",
        "builtin:happy-path.scn",
        "--until",
        "virtual-time",
        "--max-virtual-time",
        "15s",
        "--max-quanta",
        "25000",
    ]);
    let Commands::Run(args) = &cli.command else {
        panic!("expected run command");
    };
    let mut run_plan = plan_run_invocation(args, temporary.path())?;
    run_plan.guest_assets.kernel = Some(kernel);
    run_plan.guest_assets.root_image = Some(root_image);

    let backend = ResolvedLocalBackend::Qemu {
        qemu,
        plugin,
        qemu_build_id: String::from("blake3:00"),
        qemu_atomic_patch_hash: String::from("blake3:01"),
        plugin_abi: required_qemu_plugin_abi(),
        shmem_abi_version: crucible_engine::SHMEM_ABI_VERSION.to_string(),
        qemu_source: QemuDiscoverySource::Flag,
        plugin_source: QemuDiscoverySource::Flag,
    };

    let fifteen_secs = parse_run_duration_budget_ticks("15s").or_panic("parse 15s");
    let config =
        run_qemu_lifecycle_config(&backend, &run_plan, &temporary.path().join("run-state"))?;

    assert!(
        config.run_ceiling_ticks() > fifteen_secs,
        "expected lifecycle run_ceiling_ticks > {fifteen_secs}, got {}",
        config.run_ceiling_ticks()
    );
    assert_eq!(config.quantum_budget(), 25_000);

    // Explicit max_quanta smaller than the default keeps the safety floor while
    // StopCondition::ExecutionQuanta enforces the requested bound.
    run_plan.max_quanta = Some(64);
    let smaller_quanta_config =
        run_qemu_lifecycle_config(&backend, &run_plan, &temporary.path().join("run-state"))?;
    assert_eq!(
        smaller_quanta_config.quantum_budget(),
        PRODUCTION_CLI_QUANTUM_BUDGET
    );
    Ok(())
}

#[test]
fn resume_run_ceiling_honors_explicit_virtual_time_and_checkpoint_frontier() {
    let temporary = TempDir::new().or_panic("resume ceiling workspace");
    let ten_secs = parse_run_duration_budget_ticks("10s").or_panic("parse 10s");
    let forty_five_secs = parse_run_duration_budget_ticks("45s").or_panic("parse 45s");
    let evidence = resume_evidence(Schedule::empty(), VirtualTime { ticks: ten_secs });

    let mut plan = default_resume_plan(&evidence, temporary.path());
    let default_resumed_ceiling = resolved_resume_run_ceiling_ticks(&plan, &evidence);
    assert!(default_resumed_ceiling >= ten_secs + PRODUCTION_CLI_RUN_CEILING_TICKS);

    plan.terminal_condition = RunTerminalCondition::VirtualTime;
    plan.max_virtual_time = Some(String::from("45s"));
    plan.max_virtual_time_ticks = Some(forty_five_secs);
    let bounded_resumed_ceiling = resolved_resume_run_ceiling_ticks(&plan, &evidence);
    assert!(bounded_resumed_ceiling > forty_five_secs);
}

#[test]
fn property_stop_with_virtual_time_budget_arms_bounded_policy_timeout() {
    let cli = Cli::parse_from([
        "crucible",
        "run",
        "builtin:happy-path.scn",
        "--until",
        "property",
        "--max-virtual-time",
        "15s",
        "--max-quanta",
        "20000",
    ]);
    let Commands::Run(args) = &cli.command else {
        panic!("expected run command");
    };
    let plan = plan_run_invocation(args, Path::new(".")).or_panic("bounded property run plan");
    let fifteen_secs = parse_run_duration_budget_ticks("15s").or_panic("parse 15s");
    let stop = guarded_discovery_stop(&plan).or_panic("bounded property stop");
    assert_eq!(
        stop,
        StopCondition::bounded(
            StopCondition::Observation(ObservationCondition::AnyAssertionViolationTransition),
            Some(fifteen_secs),
            Some(20_000),
        )
        .or_panic("expected bounded property stop"),
    );
}
