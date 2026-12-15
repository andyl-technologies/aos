//! Tests extracted from the adjacent production module.

use super::*;

fn sample(index: u64, node: &str) -> VerifyFingerprintSample {
    VerifyFingerprintSample {
        index,
        instruction: index + 10,
        node: node.to_string(),
        digest: format!("blake3:{index:064x}"),
    }
}

fn report_without_final_snapshot(
    terminal: crucible_engine::Configuration,
    execution_owner: RunExecutionOwner,
) -> RunWorkflowReport {
    RunWorkflowReport {
        status: BackendCommandStatus::Passed,
        execution_owner,
        campaign_replay_closure: (execution_owner == RunExecutionOwner::Campaign)
            .then(|| b"authenticated campaign closure".to_vec()),
        created_state: String::from("paused"),
        final_state: String::from("stopped"),
        outcome: Some(OutcomeKind::Stopped),
        terminal_savepoint: None,
        terminal_configuration: Some(terminal),
        final_snapshot: None,
        final_frontier_ticks: 0,
        final_quanta: 0,
        budget_timed_out: false,
        state_updates: vec![String::from("stopped")],
        streamed_events: Vec::new(),
        streamed_event_frames: Vec::new(),
        coverage_feedback: crucible_engine::EventLogCoverageFeedback::from_event_log(&[]),
        execution_fingerprints: Vec::new(),
        resolved_effect_trace: None,
        acknowledged_commands: Vec::new(),
        reproduction_commands: Vec::new(),
        watch_statuses: Vec::new(),
    }
}

#[test]
fn live_qemu_capture_rejects_missing_authoritative_final_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let scenario = crucible_engine::happy_path_scenario()?.scenario;
    let terminal = crucible_engine::Configuration::genesis(scenario.scenario_def());
    let report = report_without_final_snapshot(terminal, RunExecutionOwner::Session);
    let error = live_qemu_artifact_evidence_from_run(
        LiveQemuArtifactRecipe {
            producer: "run",
            terminal_condition: RunTerminalCondition::Stopped,
            max_virtual_time_ticks: None,
            max_quanta: None,
            max_quantum_ticks: Some(PRODUCTION_CLI_MAX_QUANTUM_TICKS),
            coverage: false,
            execution_mode: RunExecutionMode::Interactive,
            startup_commands: &[],
            initial_control_commands: &[],
            branch: LiveQemuReplayBranch::None,
        },
        &scenario,
        &report,
    )
    .err()
    .ok_or_else(|| {
        std::io::Error::other("capture must reject a report without its retained final snapshot")
    })?;

    assert!(
        error
            .to_string()
            .contains("authoritative retained final snapshot")
    );
    Ok(())
}

#[test]
fn batch_campaign_capture_uses_its_distinct_terminal_boundary()
-> Result<(), Box<dyn std::error::Error>> {
    let scenario = crucible_engine::happy_path_scenario()?.scenario;
    let terminal = crucible_engine::Configuration::genesis(scenario.scenario_def());
    let mut report = report_without_final_snapshot(terminal, RunExecutionOwner::Campaign);
    report.outcome = Some(OutcomeKind::Passed);
    report.execution_fingerprints = scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| crucible_engine::FingerprintSample {
            node: node.id.clone(),
            at: crucible_engine::VirtualTime::default(),
            fingerprint: crucible_engine::ExecutionFingerprint {
                hash: crucible_engine::ContentHash::from_bytes(node.id.name.as_bytes()),
            },
        })
        .collect();

    let evidence = live_qemu_artifact_evidence_from_run(
        LiveQemuArtifactRecipe {
            producer: "campaign-run",
            terminal_condition: RunTerminalCondition::Quiescence,
            max_virtual_time_ticks: None,
            max_quanta: None,
            max_quantum_ticks: Some(PRODUCTION_CLI_MAX_QUANTUM_TICKS),
            coverage: false,
            execution_mode: RunExecutionMode::ToCompletion,
            startup_commands: &[],
            initial_control_commands: &[],
            branch: LiveQemuReplayBranch::None,
        },
        &scenario,
        &report,
    )?;

    assert_eq!(
        evidence.contract.execution_owner,
        RunExecutionOwner::Campaign
    );
    assert_eq!(
        evidence.contract.execution_mode,
        RunExecutionMode::ToCompletion
    );
    assert_eq!(
        evidence.contract.max_quantum_ticks,
        Some(PRODUCTION_CLI_MAX_QUANTUM_TICKS)
    );
    assert!(evidence.contract.terminal_savepoint.is_none());
    Ok(())
}

#[test]
fn terminal_fingerprint_capture_selects_the_last_epoch_after_multiple_quanta()
-> Result<(), Box<dyn std::error::Error>> {
    let scenario = crucible_engine::happy_path_scenario()?.scenario;
    let nodes = scenario.world().vm_nodes();
    let first = nodes
        .first()
        .ok_or_else(|| std::io::Error::other("fixture has no first node"))?;
    let second = nodes
        .get(1)
        .ok_or_else(|| std::io::Error::other("fixture has no second node"))?;
    let selected = select_live_qemu_artifact_fingerprints(
        nodes,
        vec![
            sample(0, &first.id.name),
            sample(1, &second.id.name),
            sample(2, &first.id.name),
            sample(3, &second.id.name),
            sample(4, &first.id.name),
            sample(5, &second.id.name),
        ],
        LiveQemuFingerprintScope::TerminalAllNodes,
    )?;
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].index, 0);
    assert_eq!(selected[0].node, first.id.name);
    assert_eq!(selected[0].instruction, 14);
    assert_eq!(selected[1].index, 1);
    assert_eq!(selected[1].node, second.id.name);
    assert_eq!(selected[1].instruction, 15);
    Ok(())
}

#[test]
fn full_execution_fingerprint_capture_retains_diagnostics_and_terminal_epoch()
-> Result<(), Box<dyn std::error::Error>> {
    let scenario = crucible_engine::happy_path_scenario()?.scenario;
    let nodes = scenario.world().vm_nodes();
    let first = nodes
        .first()
        .ok_or_else(|| std::io::Error::other("fixture has no first node"))?;
    let second = nodes
        .get(1)
        .ok_or_else(|| std::io::Error::other("fixture has no second node"))?;
    let samples = vec![
        sample(0, &first.id.name),
        sample(1, &second.id.name),
        sample(2, &first.id.name),
        sample(3, &second.id.name),
        sample(4, &first.id.name),
        sample(5, &second.id.name),
    ];

    let selected = select_live_qemu_artifact_fingerprints(
        nodes,
        samples.clone(),
        LiveQemuFingerprintScope::FullExecution,
    )?;

    assert_eq!(selected, samples);
    Ok(())
}

#[test]
fn terminal_fingerprint_capture_rejects_duplicate_node_suffix()
-> Result<(), Box<dyn std::error::Error>> {
    let scenario = crucible_engine::happy_path_scenario()?.scenario;
    let nodes = scenario.world().vm_nodes();
    let first = nodes
        .first()
        .ok_or_else(|| std::io::Error::other("fixture has no first node"))?;
    let error = match select_live_qemu_artifact_fingerprints(
        nodes,
        vec![sample(0, &first.id.name), sample(1, &first.id.name)],
        LiveQemuFingerprintScope::TerminalAllNodes,
    ) {
        Err(error) => error,
        Ok(_) => panic!("duplicate terminal node samples must fail closed"),
    };
    assert!(error.to_string().contains("scenario VM nodes"));
    Ok(())
}

#[test]
fn lifecycle_artifact_bundle_restores_without_source_store()
-> Result<(), Box<dyn std::error::Error>> {
    let object = b"normalized signal object".to_vec();
    let identity = crucible_engine::ContentHash::from_bytes(&object);
    let bundle = encode_lifecycle_artifact_bundle(
        &BTreeMap::from([(identity, object.clone())]),
        object.len() as u64,
    )?;

    let restored = decode_lifecycle_artifact_bundle(&bundle, object.len() as u64)?;
    assert_eq!(restored.get(&identity)?, object);
    Ok(())
}

#[test]
fn lifecycle_artifact_bundle_rejects_tampered_world_object()
-> Result<(), Box<dyn std::error::Error>> {
    let object = b"immutable world block base".to_vec();
    let identity = crucible_engine::ContentHash::from_bytes(&object);
    let mut bundle = encode_lifecycle_artifact_bundle(
        &BTreeMap::from([(identity, object.clone())]),
        object.len() as u64,
    )?;
    let last = bundle
        .last_mut()
        .ok_or_else(|| std::io::Error::other("bundle fixture is empty"))?;
    *last ^= 1;

    let error = decode_lifecycle_artifact_bundle(&bundle, object.len() as u64)
        .err()
        .ok_or_else(|| std::io::Error::other("tampered bundle must fail"))?;
    assert!(
        error.to_string().contains("failed authentication"),
        "{error}"
    );
    Ok(())
}

#[test]
fn lifecycle_artifact_bundle_enforces_aggregate_payload_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let object = b"world object exceeds configured aggregate".to_vec();
    let identity = crucible_engine::ContentHash::from_bytes(&object);
    let error = encode_lifecycle_artifact_bundle(
        &BTreeMap::from([(identity, object.clone())]),
        (object.len() - 1) as u64,
    )
    .err()
    .ok_or_else(|| std::io::Error::other("oversized lifecycle bundle must fail"))?;

    assert!(error.to_string().contains("aggregate limit"));

    let bundle = encode_lifecycle_artifact_bundle(
        &BTreeMap::from([(identity, object.clone())]),
        object.len() as u64,
    )?;
    let decode_error = decode_lifecycle_artifact_bundle(&bundle, (object.len() - 1) as u64)
        .err()
        .ok_or_else(|| std::io::Error::other("oversized decoded bundle must fail"))?;
    assert!(decode_error.to_string().contains("aggregate limit"));
    Ok(())
}

#[test]
fn lifecycle_artifact_bundle_carries_block_and_ninep_bases()
-> Result<(), Box<dyn std::error::Error>> {
    let source = crucible_engine::happy_path_scenario()?.scenario;
    let owner = source
        .world()
        .vm_nodes()
        .first()
        .ok_or_else(|| std::io::Error::other("fixture has no VM node"))?
        .clone();
    let store = crucible_engine::MemoryDagStore::new();
    let base = vec![0x5a_u8; 4096];
    let identity = store.put(&base)?;
    let tree = crucible_device::FsTree::try_new(crucible_device::Node::Directory {
        children: [(
            String::from("fixture"),
            crucible_device::Node::File {
                content: b"representative ninep object".to_vec(),
            },
        )]
        .into_iter()
        .collect(),
    })?;
    let tree_bytes = tree.canonical_bytes();
    let tree_identity = store.put(&tree_bytes)?;
    let block = crucible_engine::WorldIoNode::block(
        crucible_engine::NodeId {
            name: String::from("artifact-block"),
        },
        owner.id.clone(),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(identity),
        base.len() as u64,
        crucible_engine::WorldBlockLatency::new(100, 100, 100, 100, 1),
    );
    let ninep = crucible_engine::WorldIoNode::ninep(
        crucible_engine::NodeId {
            name: String::from("artifact-ninep"),
        },
        owner.id.clone(),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(tree_identity),
        crucible_engine::WorldNinePLatency::new(100, 100, 1),
    );
    let world = crucible_engine::World::from_node_defs_and_links(
        vec![
            crucible_engine::WorldNodeDef::Vm(owner),
            crucible_engine::WorldNodeDef::Io(block),
            crucible_engine::WorldNodeDef::Io(ninep),
        ],
        Vec::new(),
    )?;

    let payloads = lifecycle_artifact_payloads(
        &world,
        crucible_engine::Plan::empty().fault_signals(),
        &store,
        None,
    )?;
    let bundle = payloads
        .iter()
        .find(|payload| payload.media_type == LIFECYCLE_ARTIFACT_BUNDLE_MEDIA_TYPE)
        .ok_or_else(|| std::io::Error::other("lifecycle artifact bundle is absent"))?;
    let restored = decode_lifecycle_artifact_bundle(
        &bundle.bytes,
        crucible_engine::FaultResourceLimits::default().fat_checkpoint_bytes,
    )?;

    assert_eq!(restored.get(&identity)?, base);
    assert_eq!(restored.get(&tree_identity)?, tree_bytes);
    Ok(())
}

#[test]
fn lifecycle_artifact_capture_rejects_missing_world_object()
-> Result<(), Box<dyn std::error::Error>> {
    let source = crucible_engine::happy_path_scenario()?.scenario;
    let owner = source
        .world()
        .vm_nodes()
        .first()
        .ok_or_else(|| std::io::Error::other("fixture has no VM node"))?
        .clone();
    let missing = crucible_engine::ContentHash::from_bytes(b"absent block base");
    let block = crucible_engine::WorldIoNode::block(
        crucible_engine::NodeId {
            name: String::from("missing-block"),
        },
        owner.id.clone(),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(missing),
        4096,
        crucible_engine::WorldBlockLatency::new(100, 100, 100, 100, 1),
    );
    let world = crucible_engine::World::from_node_defs_and_links(
        vec![
            crucible_engine::WorldNodeDef::Vm(owner),
            crucible_engine::WorldNodeDef::Io(block),
        ],
        Vec::new(),
    )?;
    let store = crucible_engine::MemoryDagStore::new();

    let error = lifecycle_artifact_payloads(
        &world,
        crucible_engine::Plan::empty().fault_signals(),
        &store,
        None,
    )
    .err()
    .ok_or_else(|| std::io::Error::other("missing world artifact must fail"))?;

    assert!(error.to_string().contains("collect world I/O artifact"));
    Ok(())
}
