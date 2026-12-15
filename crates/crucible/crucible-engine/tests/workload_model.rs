//! Checks in-guest workload model invariants.

#![forbid(unsafe_code)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use crucible_engine::{
    APPLICATION_TRAFFIC_ORIGINATES_IN_GUEST, GuestWorkloadBinary, GuestWorkloadSeed, Icount,
    NodeTemplate, Plan, Properties, ReadyPoint, ScenarioBuilder, ScenarioDefForm, Seed,
    WORKLOAD_ENGINE_ROLE, WORKLOAD_SCENARIO_PARAMETER, WORKLOAD_SEED_BLACK_BOX_CONFIG_SUFFICES,
    WORKLOAD_SEED_REQUIRES_WHITE_BOX, WORKLOAD_SEED_SCENARIO_PARAMETER, WhiteBoxPolicy,
    WorkloadEngineRole, World, WorldNode,
};

#[test]
fn workload_model_declares_supported_in_guest_binaries() {
    let supported = GuestWorkloadBinary::SUPPORTED
        .map(|workload| (workload.display_name(), workload.scenario_parameter_value()));

    assert_eq!(
        supported,
        [
            ("httpd", "httpd"),
            ("client loop", "httpget"),
            ("benchmark", "bench"),
        ]
    );
    assert_eq!(WORKLOAD_SCENARIO_PARAMETER, "crucible.workload");
    const { assert!(APPLICATION_TRAFFIC_ORIGINATES_IN_GUEST) };
    assert_eq!(
        WORKLOAD_ENGINE_ROLE,
        WorkloadEngineRole::ObservationAndSteeringOnly
    );
    assert!(!WORKLOAD_ENGINE_ROLE.originates_application_traffic());
    assert!(!WORKLOAD_ENGINE_ROLE.permits_host_side_traffic_injector());
}

#[test]
fn workload_selection_is_a_scenario_cmdline_parameter() {
    let selected = GuestWorkloadBinary::ClientLoop.selected_cmdline("console=ttyS0 quiet");
    assert_eq!(selected, "console=ttyS0 quiet crucible.workload=httpget");
    assert_eq!(
        GuestWorkloadBinary::from_cmdline(&selected),
        Some(GuestWorkloadBinary::ClientLoop)
    );

    let replaced =
        GuestWorkloadBinary::Benchmark.selected_cmdline("console=ttyS0 crucible.workload=httpget");
    assert_eq!(replaced, "console=ttyS0 crucible.workload=bench");
    assert_eq!(
        GuestWorkloadBinary::from_cmdline(&replaced),
        Some(GuestWorkloadBinary::Benchmark)
    );
}

#[test]
fn workload_selection_changes_scenario_identity() {
    let baseline = scenario_with_workload(None);
    let client_loop = scenario_with_workload(Some(GuestWorkloadBinary::ClientLoop));
    let benchmark = scenario_with_workload(Some(GuestWorkloadBinary::Benchmark));

    assert_ne!(baseline.id(), client_loop.id());
    assert_ne!(client_loop.id(), benchmark.id());
    assert_eq!(baseline.seed(), client_loop.seed());
    assert_eq!(client_loop.seed(), benchmark.seed());
}

#[test]
fn workload_seed_is_plain_content_addressed_cmdline_config() {
    let seed = GuestWorkloadSeed::from_u64(0x1234);
    let selected = seed.selected_cmdline("console=ttyS0 quiet");
    assert_eq!(WORKLOAD_SEED_SCENARIO_PARAMETER, "wseed");
    assert_eq!(
        selected,
        "console=ttyS0 quiet wseed=0x3412000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(GuestWorkloadSeed::from_cmdline(&selected), Some(seed));

    let replaced = GuestWorkloadSeed::from_u64(0x5678).selected_cmdline(&selected);
    assert_eq!(
        replaced,
        "console=ttyS0 quiet wseed=0x7856000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(
        GuestWorkloadSeed::from_cmdline(&replaced),
        Some(GuestWorkloadSeed::from_u64(0x5678))
    );
}

#[test]
fn workload_seed_changes_scenario_identity_without_changing_global_seed() {
    let without_seed = scenario_with_workload_and_seed(Some(GuestWorkloadBinary::ClientLoop), None);
    let seed_a = scenario_with_workload_and_seed(
        Some(GuestWorkloadBinary::ClientLoop),
        Some(GuestWorkloadSeed::from_u64(0x1234)),
    );
    let seed_b = scenario_with_workload_and_seed(
        Some(GuestWorkloadBinary::ClientLoop),
        Some(GuestWorkloadSeed::from_u64(0x5678)),
    );

    assert_ne!(without_seed.id(), seed_a.id());
    assert_ne!(seed_a.id(), seed_b.id());
    assert_eq!(without_seed.seed(), seed_a.seed());
    assert_eq!(seed_a.seed(), seed_b.seed());
}

#[test]
fn workload_seed_black_box_config_path_suffices_without_white_box() {
    const { assert!(WORKLOAD_SEED_BLACK_BOX_CONFIG_SUFFICES) };
    const { assert!(!WORKLOAD_SEED_REQUIRES_WHITE_BOX) };

    let cmdline = GuestWorkloadSeed::from_u64(0x1234)
        .selected_cmdline(&GuestWorkloadBinary::ClientLoop.selected_cmdline("console=ttyS0"));
    let world = World::from_nodes(vec![world_node_with_cmdline(cmdline)])
        .expect("black-box workload seed world should validate");
    let node = world
        .vm_nodes()
        .first()
        .expect("workload seed world should contain one node");

    assert_eq!(node.white_box, WhiteBoxPolicy::Disabled);
    assert_eq!(
        node.guest_workload_seed(),
        Some(GuestWorkloadSeed::from_u64(0x1234))
    );
    ScenarioBuilder::new()
        .world(&world)
        .seed(Seed::from_u64(7))
        .build()
        .expect("black-box workload seed should not require white-box opt-in");
}

#[test]
fn workload_helper_parsers_ignore_unrecognized_values() {
    assert_eq!(
        GuestWorkloadBinary::from_scenario_parameter_value("my-app"),
        None
    );
    assert_eq!(GuestWorkloadSeed::from_scenario_parameter_value("42"), None);
    assert_eq!(
        GuestWorkloadSeed::from_scenario_parameter_value("0x1234"),
        None
    );
}

#[test]
fn arbitrary_workload_and_seed_cmdlines_validate_and_change_identity() {
    let custom_workload = build_world_and_form("console=ttyS0 crucible.workload=my-app");
    let other_workload = build_world_and_form("console=ttyS0 crucible.workload=my-other-app");
    let duplicate_workload =
        build_world_and_form("console=ttyS0 crucible.workload=httpget crucible.workload=bench");
    let short_seed = build_world_and_form("console=ttyS0 crucible.workload=my-app wseed=42");
    let duplicate_seed =
        build_world_and_form("console=ttyS0 crucible.workload=my-app wseed=42 wseed=99");

    assert_ne!(custom_workload.world().id(), other_workload.world().id());
    assert_ne!(custom_workload.id(), other_workload.id());
    assert_ne!(
        custom_workload.world().id(),
        duplicate_workload.world().id()
    );
    assert_ne!(custom_workload.id(), duplicate_workload.id());
    assert_ne!(custom_workload.world().id(), short_seed.world().id());
    assert_ne!(custom_workload.id(), short_seed.id());
    assert_ne!(short_seed.world().id(), duplicate_seed.world().id());
    assert_ne!(short_seed.id(), duplicate_seed.id());

    for form in [
        &custom_workload,
        &other_workload,
        &duplicate_workload,
        &short_seed,
        &duplicate_seed,
    ] {
        assert_round_trips_canonically(form);
    }
}

#[test]
fn scenario_builder_accepts_arbitrary_guest_workload_cmdlines() {
    let app_a = ScenarioBuilder::new()
        .node(
            "client",
            NodeTemplate::fixed_icount(Icount { retired: 1 })
                .cmdline("console=ttyS0 crucible.workload=custom-kv wseed=42 init=/sbin/my-init"),
        )
        .seed(Seed::from_u64(7))
        .build()
        .expect("arbitrary guest workload cmdline should validate");
    let app_b = ScenarioBuilder::new()
        .node(
            "client",
            NodeTemplate::fixed_icount(Icount { retired: 1 })
                .cmdline("console=ttyS0 crucible.workload=custom-kv wseed=43 init=/sbin/my-init"),
        )
        .seed(Seed::from_u64(7))
        .build()
        .expect("arbitrary guest workload cmdline with different seed should validate");

    assert_ne!(app_a.id(), app_b.id());
    assert_eq!(app_a.seed(), app_b.seed());
}

#[test]
fn engine_source_has_no_application_traffic_origination_path() {
    let mut engine_sources = Vec::new();
    collect_rust_sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut engine_sources,
    );
    assert!(!engine_sources.is_empty());

    let forbidden_needles = [
        "struct ApplicationTrafficInjector",
        "enum ApplicationTrafficInjector",
        "struct HostTrafficInjector",
        "enum HostTrafficInjector",
        "struct ApplicationLoadGenerator",
        "enum ApplicationLoadGenerator",
        "struct TrafficGenerator",
        "enum TrafficGenerator",
        "struct WorkloadGenerator",
        "enum WorkloadGenerator",
        "fn originate_application_traffic",
        "fn inject_application_traffic",
        "fn generate_application_traffic",
    ];

    for file in engine_sources {
        let source =
            fs::read_to_string(&file).expect("engine source file should be readable during tests");
        for needle in forbidden_needles {
            assert!(
                !source.contains(needle),
                "{} contains forbidden host-side workload origination API: {needle}",
                file.display()
            );
        }
    }
}

#[test]
fn backend_and_device_delivery_surfaces_are_documented_as_non_originators() {
    let backend = include_str!("../src/backend.rs");
    assert!(backend.contains("not a host-side workload generator"));
    assert!(backend.contains("MUST NOT be used to originate application traffic"));
    assert!(backend.contains("Application workload traffic must originate"));

    let device = include_str!("../src/device.rs");
    assert!(device.contains("already emitted by a modeled guest/device endpoint"));
    assert!(device.contains("not a host-side workload"));
    assert!(device.contains("generator and MUST NOT be used to originate application traffic"));
}

fn collect_rust_sources(root: &Path, sources: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).expect("engine source directory should be readable") {
        let path = entry
            .expect("engine source directory entry should be readable")
            .path();
        if path.is_dir() {
            collect_rust_sources(&path, sources);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            sources.push(path);
        }
    }
    sources.sort();
}

fn build_world_and_form(cmdline: &str) -> ScenarioDefForm {
    let world = World::from_nodes(vec![world_node_with_cmdline(cmdline)])
        .expect("arbitrary guest cmdline world should validate");
    ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
        10,
    )
    .expect("arbitrary guest cmdline scenario form should validate")
}

fn assert_round_trips_canonically(form: &ScenarioDefForm) {
    let world_toml = form
        .world()
        .to_canonical_toml()
        .expect("world TOML should render");
    let decoded_world_toml =
        World::from_canonical_toml(&world_toml).expect("world TOML should round-trip");
    let decoded_world_bin = World::from_compact_binary(&form.world().to_compact_binary())
        .expect("world compact binary should round-trip");
    assert_eq!(decoded_world_toml.id(), form.world().id());
    assert_eq!(decoded_world_bin.id(), form.world().id());

    let form_toml = form
        .to_canonical_toml()
        .expect("scenario TOML should render");
    let decoded_form_toml =
        ScenarioDefForm::from_canonical_toml(&form_toml).expect("scenario TOML should round-trip");
    let decoded_form_bin = ScenarioDefForm::from_compact_binary(&form.to_compact_binary())
        .expect("scenario compact binary should round-trip");
    assert_eq!(decoded_form_toml.id(), form.id());
    assert_eq!(decoded_form_bin.id(), form.id());
    assert_eq!(decoded_form_toml.canonical_bytes(), form.canonical_bytes());
    assert_eq!(decoded_form_bin.canonical_bytes(), form.canonical_bytes());
}

fn world_node_with_cmdline(cmdline: impl Into<String>) -> WorldNode {
    WorldNode {
        id: crucible_engine::NodeId {
            name: String::from("client"),
        },
        arch: crucible_engine::VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: cmdline.into(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }
}

fn scenario_with_workload(workload: Option<GuestWorkloadBinary>) -> crucible_engine::ScenarioDef {
    scenario_with_workload_and_seed(workload, None)
}

fn scenario_with_workload_and_seed(
    workload: Option<GuestWorkloadBinary>,
    workload_seed: Option<GuestWorkloadSeed>,
) -> crucible_engine::ScenarioDef {
    let template = NodeTemplate::fixed_icount(Icount { retired: 1 }).cmdline("console=ttyS0");
    let template = match workload {
        Some(workload) => template.guest_workload(workload),
        None => template,
    };
    let template = match workload_seed {
        Some(seed) => template.guest_workload_seed(seed),
        None => template,
    };
    ScenarioBuilder::new()
        .node("client", template)
        .seed(Seed::from_u64(7))
        .build()
        .expect("workload scenario should validate")
}
