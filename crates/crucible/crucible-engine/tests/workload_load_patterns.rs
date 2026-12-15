//! Checks workload load-pattern mappings.

#![forbid(unsafe_code)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use crucible_engine::{
    EngineError, GuestWorkloadBinary, GuestWorkloadLoadPatternFixture, GuestWorkloadPattern,
    GuestWorkloadSpikeMode, GuestWorkloadTimeSource, Icount, NodeId, NodeTemplate, Plan,
    Properties, ReadyPoint, ResolvedFaultTarget, ScenarioBuilder, ScenarioDefForm, Seed,
    TargetSelector, VmArchitecture, WORKLOAD_HOST_WALL_CLOCK_LOAD_SHAPES_ALLOWED,
    WORKLOAD_LOAD_PATTERN_BLACK_BOX_CONFIG_SUFFICES, WORKLOAD_LOAD_PATTERN_REQUIRES_WHITE_BOX,
    WORKLOAD_LOAD_PATTERN_SCENARIO_PARAMETER, WORKLOAD_SPIKE_MODE_SCENARIO_PARAMETER,
    WORKLOAD_TIME_SOURCE_SCENARIO_PARAMETER, WORKLOAD_TIME_VARIATION_REQUIRES_VIRTUAL_TIME,
    WhiteBoxPolicy, World, WorldNode,
};

#[test]
fn load_pattern_mappings_are_plain_cmdline_parameters() {
    let supported = GuestWorkloadPattern::SUPPORTED
        .map(|pattern| (pattern.display_name(), pattern.scenario_parameter_value()));
    assert_eq!(
        supported,
        [
            ("steady", "steady"),
            ("spike", "spike"),
            ("cardinality growth", "cardinality_growth"),
            ("correlated failure", "correlated_failure"),
        ]
    );
    assert_eq!(WORKLOAD_LOAD_PATTERN_SCENARIO_PARAMETER, "load_pattern");
    assert_eq!(WORKLOAD_SPIKE_MODE_SCENARIO_PARAMETER, "spike_mode");
    assert_eq!(WORKLOAD_TIME_SOURCE_SCENARIO_PARAMETER, "load_time_source");
    const { assert!(WORKLOAD_LOAD_PATTERN_BLACK_BOX_CONFIG_SUFFICES) };
    const { assert!(!WORKLOAD_LOAD_PATTERN_REQUIRES_WHITE_BOX) };
    const { assert!(WORKLOAD_TIME_VARIATION_REQUIRES_VIRTUAL_TIME) };
    const { assert!(!WORKLOAD_HOST_WALL_CLOCK_LOAD_SHAPES_ALLOWED) };

    let selected = GuestWorkloadPattern::Steady.selected_cmdline("console=ttyS0 quiet");
    assert_eq!(selected, "console=ttyS0 quiet load_pattern=steady");
    assert_eq!(
        GuestWorkloadPattern::from_cmdline(&selected),
        Some(GuestWorkloadPattern::Steady)
    );

    let replaced = GuestWorkloadPattern::CardinalityGrowth
        .selected_cmdline("console=ttyS0 load_pattern=steady");
    assert_eq!(replaced, "console=ttyS0 load_pattern=cardinality_growth");
    assert_eq!(
        GuestWorkloadPattern::from_cmdline(&replaced),
        Some(GuestWorkloadPattern::CardinalityGrowth)
    );

    let spike_selected = GuestWorkloadSpikeMode::StartNodeBurst
        .selected_cmdline("console=ttyS0 spike_mode=virtual_time_rate");
    assert_eq!(spike_selected, "console=ttyS0 spike_mode=start_node_burst");
    assert_eq!(
        GuestWorkloadSpikeMode::from_cmdline(&spike_selected),
        Some(GuestWorkloadSpikeMode::StartNodeBurst)
    );

    let time_selected =
        GuestWorkloadTimeSource::VirtualTime.selected_cmdline("console=ttyS0 load_time_source=old");
    assert_eq!(time_selected, "console=ttyS0 load_time_source=virtual_time");
    assert_eq!(
        GuestWorkloadTimeSource::from_cmdline(&time_selected),
        Some(GuestWorkloadTimeSource::VirtualTime)
    );
}

#[test]
fn steady_fixture_is_guest_loop_plus_rate_parameter() -> Result<(), EngineError> {
    let fixture = GuestWorkloadLoadPatternFixture::steady()?;
    assert_eq!(fixture.pattern(), GuestWorkloadPattern::Steady);
    assert_eq!(fixture.spike_mode(), None);
    assert_empty_plan(fixture.plan());

    let node = only_node(fixture.world().vm_nodes());
    assert_eq!(node.guest_workload(), Some(GuestWorkloadBinary::ClientLoop));
    assert_eq!(
        node.guest_workload_pattern(),
        Some(GuestWorkloadPattern::Steady)
    );
    assert_eq!(node.guest_workload_spike_mode(), None);
    assert_eq!(node.white_box, WhiteBoxPolicy::Disabled);
    assert!(node.cmdline.contains("rate_per_sec=100"));
    Ok(())
}

#[test]
fn spike_fixture_can_be_guest_virtual_time_rate() -> Result<(), EngineError> {
    let fixture = GuestWorkloadLoadPatternFixture::spike_virtual_time_rate()?;
    assert_eq!(fixture.pattern(), GuestWorkloadPattern::Spike);
    assert_eq!(
        fixture.spike_mode(),
        Some(GuestWorkloadSpikeMode::VirtualTimeRate)
    );
    assert_eq!(
        fixture.time_source(),
        Some(GuestWorkloadTimeSource::VirtualTime)
    );
    assert_empty_plan(fixture.plan());

    let node = only_node(fixture.world().vm_nodes());
    assert_eq!(
        node.guest_workload_pattern(),
        Some(GuestWorkloadPattern::Spike)
    );
    assert_eq!(
        node.guest_workload_spike_mode(),
        Some(GuestWorkloadSpikeMode::VirtualTimeRate)
    );
    assert_eq!(
        node.guest_workload_time_source(),
        Some(GuestWorkloadTimeSource::VirtualTime)
    );
    assert!(node.cmdline.contains("base_rate_per_sec=10"));
    assert!(node.cmdline.contains("peak_rate_per_sec=500"));
    assert!(node.cmdline.contains("spike_at_ticks=50"));
    Ok(())
}

#[test]
fn spike_fixture_can_be_planned_start_node_burst() -> Result<(), EngineError> {
    let fixture = GuestWorkloadLoadPatternFixture::spike_start_node_burst()?;
    assert_eq!(fixture.pattern(), GuestWorkloadPattern::Spike);
    assert_eq!(
        fixture.spike_mode(),
        Some(GuestWorkloadSpikeMode::StartNodeBurst)
    );
    assert_eq!(fixture.world().vm_nodes().len(), 2);
    assert_eq!(fixture.plan().event_graph().events().len(), 1);
    Ok(())
}

#[test]
fn cardinality_growth_fixture_is_guest_key_policy() -> Result<(), EngineError> {
    let fixture = GuestWorkloadLoadPatternFixture::cardinality_growth()?;
    assert_eq!(fixture.pattern(), GuestWorkloadPattern::CardinalityGrowth);
    assert_eq!(
        fixture.time_source(),
        Some(GuestWorkloadTimeSource::VirtualTime)
    );
    assert_empty_plan(fixture.plan());

    let node = only_node(fixture.world().vm_nodes());
    assert_eq!(
        node.guest_workload_pattern(),
        Some(GuestWorkloadPattern::CardinalityGrowth)
    );
    assert_eq!(
        node.guest_workload_time_source(),
        Some(GuestWorkloadTimeSource::VirtualTime)
    );
    assert!(node.cmdline.contains("initial_keys=8"));
    assert!(node.cmdline.contains("key_growth_per_sec=4"));
    assert!(node.cmdline.contains("key_cap=1024"));
    Ok(())
}

#[test]
fn correlated_failure_fixture_uses_one_signal_for_both_nodes() -> Result<(), EngineError> {
    let fixture = GuestWorkloadLoadPatternFixture::correlated_failure_campaign()?;
    let faults = fixture.plan().fault_signals();
    assert_eq!(faults.programs().len(), 1);
    assert_eq!(faults.bindings().len(), 2);

    let program = faults.programs()[0].id();
    let mut nodes = faults
        .bindings()
        .iter()
        .map(|binding| {
            assert_eq!(binding.program(), program);
            let TargetSelector::Exact(targets) = binding.selector() else {
                panic!("correlated workload binding must resolve one exact node");
            };
            let [ResolvedFaultTarget::Node { node }] = targets.targets() else {
                panic!("correlated workload binding must select one node");
            };
            node.as_str()
        })
        .collect::<Vec<_>>();
    nodes.sort_unstable();
    assert_eq!(nodes, ["client-a", "client-b"]);
    Ok(())
}

#[test]
fn load_pattern_fixtures_change_scenario_identity_without_global_seed() -> Result<(), EngineError> {
    let seed = Seed::from_u64(7);
    let steady = GuestWorkloadLoadPatternFixture::steady()?.scenario_def(seed)?;
    let cardinality = GuestWorkloadLoadPatternFixture::cardinality_growth()?.scenario_def(seed)?;
    let correlated =
        GuestWorkloadLoadPatternFixture::correlated_failure_campaign()?.scenario_def(seed)?;

    assert_ne!(steady.id(), cardinality.id());
    assert_ne!(cardinality.id(), correlated.id());
    assert_eq!(steady.seed(), cardinality.seed());
    assert_eq!(cardinality.seed(), correlated.seed());
    Ok(())
}

#[test]
fn time_varying_load_fixtures_reproduce_bit_identically() -> Result<(), EngineError> {
    assert_fixture_reproduces(GuestWorkloadLoadPatternFixture::spike_virtual_time_rate)?;
    assert_fixture_reproduces(GuestWorkloadLoadPatternFixture::spike_start_node_burst)?;
    assert_fixture_reproduces(GuestWorkloadLoadPatternFixture::cardinality_growth)?;
    Ok(())
}

#[test]
fn load_pattern_helper_parsers_ignore_unrecognized_values() {
    assert_eq!(
        GuestWorkloadPattern::from_scenario_parameter_value("custom_ramp"),
        None
    );
    assert_eq!(
        GuestWorkloadSpikeMode::from_scenario_parameter_value("custom_mode"),
        None
    );
    assert_eq!(
        GuestWorkloadTimeSource::from_scenario_parameter_value("custom_clock"),
        None
    );
}

#[test]
fn arbitrary_load_pattern_tokens_validate_round_trip_and_change_identity() -> Result<(), EngineError>
{
    let custom_pattern =
        world_form_for_cmdline("console=ttyS0 load_pattern=custom_ramp spike_mode=custom_mode")?;
    let unpaired_spike = world_form_for_cmdline("console=ttyS0 load_pattern=spike")?;
    let duplicate_pattern =
        world_form_for_cmdline("console=ttyS0 load_pattern=steady load_pattern=spike")?;
    let custom_time_source = world_form_for_cmdline(
        "console=ttyS0 load_pattern=cardinality_growth load_time_source=custom_clock",
    )?;
    let duplicate_time_source = world_form_for_cmdline(
        "console=ttyS0 load_time_source=virtual_time load_time_source=custom_clock",
    )?;

    assert_ne!(custom_pattern.world().id(), unpaired_spike.world().id());
    assert_ne!(custom_pattern.id(), unpaired_spike.id());
    assert_ne!(unpaired_spike.world().id(), duplicate_pattern.world().id());
    assert_ne!(unpaired_spike.id(), duplicate_pattern.id());
    assert_ne!(
        custom_time_source.world().id(),
        duplicate_time_source.world().id()
    );
    assert_ne!(custom_time_source.id(), duplicate_time_source.id());

    for form in [
        &custom_pattern,
        &unpaired_spike,
        &duplicate_pattern,
        &custom_time_source,
        &duplicate_time_source,
    ] {
        assert_form_round_trips(form)?;
    }

    let built_a = ScenarioBuilder::new()
        .node(
            "client",
            NodeTemplate::fixed_icount(Icount { retired: 1 })
                .cmdline("console=ttyS0 load_pattern=custom_ramp"),
        )
        .seed(Seed::from_u64(7))
        .build()?;
    let built_b = ScenarioBuilder::new()
        .node(
            "client",
            NodeTemplate::fixed_icount(Icount { retired: 1 })
                .cmdline("console=ttyS0 load_pattern=custom_sawtooth"),
        )
        .seed(Seed::from_u64(7))
        .build()?;
    assert_ne!(built_a.id(), built_b.id());
    Ok(())
}

fn assert_fixture_reproduces(
    build: fn() -> Result<GuestWorkloadLoadPatternFixture, EngineError>,
) -> Result<(), EngineError> {
    let seed = Seed::from_u64(7);
    let first = build()?;
    let second = build()?;
    let first_form = ScenarioDefForm::from_components_with_app_random_draw_cap(
        first.world(),
        first.plan(),
        &Properties::empty(),
        seed,
        10,
    )?;
    let second_form = ScenarioDefForm::from_components_with_app_random_draw_cap(
        second.world(),
        second.plan(),
        &Properties::empty(),
        seed,
        10,
    )?;

    assert_eq!(
        first.world().canonical_bytes(),
        second.world().canonical_bytes()
    );
    assert_eq!(
        first.plan().canonical_bytes(),
        second.plan().canonical_bytes()
    );
    assert_eq!(
        first_form.to_compact_binary(),
        second_form.to_compact_binary()
    );
    assert_eq!(
        first_form.to_canonical_toml()?,
        second_form.to_canonical_toml()?
    );
    assert_eq!(
        first_form.scenario_def().id(),
        second_form.scenario_def().id()
    );
    Ok(())
}

fn assert_empty_plan(plan: &Plan) {
    assert!(plan.event_graph().events().is_empty());
}

fn only_node<'a>(nodes: crucible_engine::WorldVmNodes<'a>) -> &'a crucible_engine::WorldNode {
    assert_eq!(nodes.len(), 1);
    nodes
        .first()
        .unwrap_or_else(|| panic!("one VM node expected"))
}

fn world_form_for_cmdline(cmdline: &str) -> Result<ScenarioDefForm, EngineError> {
    let world = World::from_nodes(vec![WorldNode {
        id: NodeId {
            name: String::from("client"),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: cmdline.to_owned(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?;
    ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
        10,
    )
}

fn assert_form_round_trips(form: &ScenarioDefForm) -> Result<(), EngineError> {
    let decoded_world_toml = World::from_canonical_toml(&form.world().to_canonical_toml()?)?;
    let decoded_world_bin = World::from_compact_binary(&form.world().to_compact_binary())?;
    assert_eq!(decoded_world_toml.id(), form.world().id());
    assert_eq!(decoded_world_bin.id(), form.world().id());

    let decoded_toml = ScenarioDefForm::from_canonical_toml(&form.to_canonical_toml()?)?;
    let decoded_bin = ScenarioDefForm::from_compact_binary(&form.to_compact_binary())?;
    assert_eq!(decoded_toml.id(), form.id());
    assert_eq!(decoded_bin.id(), form.id());
    assert_eq!(decoded_toml.canonical_bytes(), form.canonical_bytes());
    assert_eq!(decoded_bin.canonical_bytes(), form.canonical_bytes());
    Ok(())
}
