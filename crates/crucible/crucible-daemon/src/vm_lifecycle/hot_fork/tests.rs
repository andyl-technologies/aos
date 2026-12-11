//! Tests exact host-world continuation capture and atomic hot-fork installation.

use super::*;

struct RetainedOwnershipLease {
    identity: ProductionVmNodeGeneration,
    _ownership: std::sync::Arc<()>,
}

impl ProductionVmNodeLease for RetainedOwnershipLease {
    fn identity(&self) -> &ProductionVmNodeGeneration {
        &self.identity
    }

    fn open_checkpoint_root_overlay(&self) -> Result<std::fs::File, LifecycleApiError> {
        Err(loop_factory_error(
            "retained test owner has no pinned root overlay",
        ))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }
}

fn failed_node_state(node: &NodeId) -> ProductionFailedNodeState {
    ProductionFailedNodeState::new(
        node,
        QemuHostIoCheckpoint::without_devices(ContentHash::from_canonical_material(
            "crucible.test.failed-host-io-binding.v1",
            &node.name,
        )),
        FingerprintSample {
            node: node.clone(),
            at: VirtualTime::default(),
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_canonical_material(
                    "crucible.test.failed-node-fingerprint.v1",
                    &node.name,
                ),
            },
        },
    )
    .unwrap_or_else(|error| panic!("failed-node fixture should validate: {error}"))
}

fn permanently_failed_loop() -> (ScenarioDefForm, ProductionVmLifecycleLoop) {
    let source = super::super::runtime::tests::nonterminal_signal_replay_scenario();
    let mut lifecycle = super::super::runtime::tests::production_loop_without_backends(&source);
    for vm in source.world().vm_nodes() {
        lifecycle
            .authority
            .node_generations
            .insert(vm.id.clone(), 1);
        lifecycle
            .arena
            .node_service_states
            .insert(vm.id.clone(), ProductionNodeServiceState::PermanentlyFailed);
        lifecycle
            .arena
            .failed_host_io
            .insert(vm.id.clone(), failed_node_state(&vm.id));
        lifecycle.inputs.immutable_root_images.insert(
            vm.id.clone(),
            ContentHash::from_bytes(vm.id.name.as_bytes()),
        );
    }
    (source, lifecycle)
}

fn permanently_failed_continuation() -> (ScenarioDefForm, ProductionVmHotForkWorldContinuation) {
    let (source, mut lifecycle) = permanently_failed_loop();
    let continuation = lifecycle
        .capture_hot_fork_world_continuation()
        .unwrap_or_else(|error| panic!("process-neutral continuation should capture: {error}"));
    (source, continuation)
}

fn active_multi_node_continuation() -> (ScenarioDefForm, ProductionVmHotForkWorldContinuation) {
    let (source, mut continuation) = permanently_failed_continuation();
    assert!(continuation.nodes().len() >= 2);

    // The host continuation is captured through the production path. Test process
    // identities stand in for paused QEMU sources; no process is launched here.
    let node_count = continuation.nodes().len();
    for index in 0..node_count {
        let node = continuation.hot_ref().nodes[index].node.clone();
        let failed = continuation
            .arena_mut()
            .failed_host_io
            .remove(&node)
            .unwrap_or_else(|| panic!("captured node should own failed host I/O"));
        continuation
            .hot_mut()
            .active_host_io
            .insert(node.clone(), failed.host_io);
        continuation
            .arena_mut()
            .node_service_states
            .insert(node, ProductionNodeServiceState::Running);
        let boundary = &mut continuation.hot_mut().nodes[index];
        boundary.service_state = ProductionVmHotForkNodeServiceState::Running;
        boundary.physical_time = Some(boundary.scheduler_time);
        boundary.process = Some(QemuProcessIdentity {
            process_id: 10_000 + index as u32,
            start_time_ticks: 20_000 + index as u64,
            executable: PathBuf::from("qemu-system-test"),
        });
    }

    continuation
        .validate_complete_internal_state()
        .unwrap_or_else(|error| panic!("active multi-node continuation should validate: {error}"));
    continuation
        .validate_world_io(source.world())
        .unwrap_or_else(|error| panic!("active multi-node host I/O should validate: {error}"));
    (source, continuation)
}

fn exact_boundary_from_continuation(
    continuation: &ProductionVmHotForkWorldContinuation,
) -> ProductionVmExactHotForkSourceBoundary {
    let arena = continuation.arena();
    let hot = continuation.hot_ref();
    let host_io = hot
        .active_host_io
        .iter()
        .map(|(node, checkpoint)| (node.clone(), checkpoint.clone()))
        .chain(
            arena
                .failed_host_io
                .iter()
                .map(|(node, failed)| (node.clone(), failed.host_io.clone())),
        )
        .collect();

    ProductionVmExactHotForkSourceBoundary {
        configuration: arena.configuration.clone(),
        scheduler: Arc::clone(&arena.scheduler),
        event_log_objects: Arc::clone(&arena.event_log_objects),
        signal_artifact_objects: Arc::clone(&arena.signal_artifact_objects),
        node_generations: arena.node_generations.clone(),
        node_service_states: arena.node_service_states.clone(),
        host_io,
        fault_checkpoint: continuation.fault_checkpoint_identity(),
    }
}

#[test]
fn exact_boundary_rejects_extra_active_and_failed_host_io_owners() {
    let (_source, continuation) = permanently_failed_continuation();
    let boundary = exact_boundary_from_continuation(&continuation);
    assert!(boundary.matches(&continuation));

    let foreign_node = NodeId {
        name: String::from("foreign-host-io-owner"),
    };
    let mut extra_active = continuation
        .try_clone_for_branch()
        .unwrap_or_else(|error| panic!("clone active-host-I/O fixture: {error}"));
    extra_active.hot_mut().active_host_io.insert(
        foreign_node.clone(),
        QemuHostIoCheckpoint::without_devices(ContentHash::from_bytes(b"foreign-active")),
    );
    assert!(!boundary.matches(&extra_active));

    let mut extra_failed = continuation
        .try_clone_for_branch()
        .unwrap_or_else(|error| panic!("clone failed-host-I/O fixture: {error}"));
    extra_failed
        .arena_mut()
        .failed_host_io
        .insert(foreign_node.clone(), failed_node_state(&foreign_node));
    assert!(!boundary.matches(&extra_failed));
}

#[test]
fn sibling_continuations_share_captured_backing_until_one_branch_changes() {
    let (_source, mut captured) = permanently_failed_continuation();
    let original_bytes = vec![7; 4096];
    let original = ContentHash::from_bytes(&original_bytes);
    Arc::make_mut(&mut captured.arena_mut().event_log_objects).insert(original, original_bytes);

    let mut first = captured
        .try_clone_for_branch()
        .unwrap_or_else(|error| panic!("clone first host branch: {error}"));
    let second = captured
        .try_clone_for_branch()
        .unwrap_or_else(|error| panic!("clone second host branch: {error}"));

    assert!(Arc::ptr_eq(
        &first.arena().event_log_objects,
        &second.arena().event_log_objects
    ));
    assert!(Arc::ptr_eq(
        &first.arena().signal_artifact_objects,
        &second.arena().signal_artifact_objects
    ));

    let replacement_bytes = vec![9; 4096];
    let replacement = ContentHash::from_bytes(&replacement_bytes);
    Arc::make_mut(&mut first.arena_mut().event_log_objects).insert(replacement, replacement_bytes);
    assert!(!Arc::ptr_eq(
        &first.arena().event_log_objects,
        &second.arena().event_log_objects
    ));
    assert_eq!(
        first.arena().event_log_objects.get(&replacement),
        Some(&vec![9; 4096])
    );
    assert!(!second.arena().event_log_objects.contains_key(&replacement));
    assert_eq!(
        second.arena().event_log_objects.get(&original),
        Some(&vec![7; 4096])
    );
    assert_eq!(
        captured.arena().event_log_objects.get(&original),
        Some(&vec![7; 4096])
    );
}

#[test]
fn host_continuation_clone_cost_is_bounded_across_siblings() {
    const ISOLATION_MARKER: &str = "CRUCIBLE_HOST_CLONE_COST_ISOLATED";

    // Private_Dirty measures the whole process. Other daemon tests allocate
    // large checkpoint buffers, so measure this bound in a single-test child.
    if std::env::var_os(ISOLATION_MARKER).is_none() {
        let test_module = module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, module)| module);
        let test_name =
            format!("{test_module}::host_continuation_clone_cost_is_bounded_across_siblings");
        let executable = std::env::current_exe()
            .unwrap_or_else(|error| panic!("locate host clone cost test executable: {error}"));
        let output = std::process::Command::new(executable)
            .args([
                test_name.as_str(),
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ISOLATION_MARKER, "1")
            .output()
            .unwrap_or_else(|error| panic!("run isolated host clone cost test: {error}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "isolated host clone cost test failed:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("test result: ok. 1 passed;"),
            "isolated host clone cost test did not execute exactly one test:\n{stdout}"
        );
        print!("{stdout}");
        return;
    }

    const SIBLINGS: usize = 64;
    const OBJECT_BYTES: usize = 16 * 1024 * 1024;
    const MAX_PRIVATE_GROWTH_KIB: u64 = 64 * 1024;

    let (source, mut captured) = active_multi_node_continuation();
    let event_bytes = vec![3; OBJECT_BYTES];
    let event = ContentHash::from_bytes(&event_bytes);
    Arc::make_mut(&mut captured.arena_mut().event_log_objects).insert(event, event_bytes);
    let signal_bytes = vec![5; OBJECT_BYTES];
    let signal = ContentHash::from_bytes(&signal_bytes);
    Arc::make_mut(&mut captured.arena_mut().signal_artifact_objects).insert(signal, signal_bytes);

    let baseline_kib = host_private_dirty_kib();
    let (siblings, clone_elapsed_micros) = time_host_clone(|| {
        (0..SIBLINGS)
            .map(|_| {
                captured
                    .try_clone_for_branch()
                    .unwrap_or_else(|error| panic!("clone host sibling: {error}"))
            })
            .collect::<Vec<_>>()
    });
    let private_growth_kib = host_private_dirty_kib().saturating_sub(baseline_kib);

    for sibling in &siblings {
        sibling
            .validate_complete_internal_state()
            .unwrap_or_else(|error| panic!("active sibling should remain complete: {error}"));
        sibling
            .validate_world_io(source.world())
            .unwrap_or_else(|error| panic!("active sibling host I/O should validate: {error}"));
        assert!(Arc::ptr_eq(
            &captured.arena().scheduler,
            &sibling.arena().scheduler
        ));
        assert!(Arc::ptr_eq(
            &captured.arena().event_log_objects,
            &sibling.arena().event_log_objects
        ));
        assert!(Arc::ptr_eq(
            &captured.arena().signal_artifact_objects,
            &sibling.arena().signal_artifact_objects
        ));
        assert_eq!(
            sibling.arena().event_log_objects[&event].len(),
            OBJECT_BYTES
        );
        assert_eq!(
            sibling.arena().signal_artifact_objects[&signal].len(),
            OBJECT_BYTES
        );
        assert_eq!(
            sibling.hot_ref().active_host_io,
            captured.hot_ref().active_host_io
        );
        assert!(sibling.arena().failed_host_io.is_empty());
    }
    assert_eq!(Arc::strong_count(&captured.arena().scheduler), SIBLINGS + 1);
    assert_eq!(
        Arc::strong_count(&captured.arena().event_log_objects),
        SIBLINGS + 1
    );
    assert_eq!(
        Arc::strong_count(&captured.arena().signal_artifact_objects),
        SIBLINGS + 1
    );
    assert!(
        private_growth_kib <= MAX_PRIVATE_GROWTH_KIB,
        "{SIBLINGS} host clones consumed {private_growth_kib} KiB private memory"
    );

    let mut siblings = siblings;
    let changed_node = captured.hot_ref().nodes[0].node.clone();
    let original_host_io = captured.hot_ref().active_host_io[&changed_node].clone();
    let replacement_host_io =
        QemuHostIoCheckpoint::without_devices(ContentHash::from_bytes(b"child-only-host-io"));
    siblings[0]
        .hot_mut()
        .active_host_io
        .insert(changed_node.clone(), replacement_host_io.clone());
    siblings[0]
        .arena_mut()
        .node_generations
        .insert(changed_node.clone(), 2);
    siblings[0].hot_mut().nodes[0].generation = 2;

    assert_eq!(
        siblings[0].hot_ref().active_host_io[&changed_node],
        replacement_host_io
    );
    assert_eq!(siblings[0].arena().node_generations[&changed_node], 2);
    assert_eq!(
        captured.hot_ref().active_host_io[&changed_node],
        original_host_io
    );
    assert_eq!(
        siblings[1].hot_ref().active_host_io[&changed_node],
        original_host_io
    );
    assert_eq!(captured.arena().node_generations[&changed_node], 1);
    assert_eq!(siblings[1].arena().node_generations[&changed_node], 1);
    siblings[0]
        .validate_complete_internal_state()
        .unwrap_or_else(|error| panic!("mutated active sibling should remain complete: {error}"));

    println!("host_continuation_siblings={SIBLINGS}");
    println!("host_active_nodes={}", captured.nodes().len());
    println!("host_immutable_object_bytes={}", 2 * OBJECT_BYTES);
    println!("host_shared_backing_copies=1");
    println!("host_clone_private_growth_kib={private_growth_kib}");
    println!("host_clone_private_growth_limit_kib={MAX_PRIVATE_GROWTH_KIB}");
    println!("host_clone_elapsed_micros={clone_elapsed_micros}");
}

fn host_private_dirty_kib() -> u64 {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup")
        .unwrap_or_else(|error| panic!("read host memory rollup: {error}"));
    rollup
        .lines()
        .find_map(|line| line.strip_prefix("Private_Dirty:"))
        .and_then(|value| value.trim().strip_suffix(" kB"))
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| panic!("host memory rollup lacks Private_Dirty in KiB"))
}

// Host time is operational gate evidence and never enters deterministic state.
// crucible-lint: allow clippy-disallowed-method -- this helper only times test cloning.
#[allow(clippy::disallowed_methods)]
fn time_host_clone<T>(clone: impl FnOnce() -> T) -> (T, u128) {
    let started = std::time::Instant::now();
    let result = clone();
    (result, started.elapsed().as_micros())
}

#[test]
fn child_materialization_retains_immutable_scheduler_and_closure_backing() {
    let (_source, mut captured) = permanently_failed_continuation();
    let event_bytes = vec![3; 4 * 1024 * 1024];
    let event = ContentHash::from_bytes(&event_bytes);
    Arc::make_mut(&mut captured.arena_mut().event_log_objects).insert(event, event_bytes);
    let signal_bytes = vec![5; 4 * 1024 * 1024];
    let signal = ContentHash::from_bytes(&signal_bytes);
    Arc::make_mut(&mut captured.arena_mut().signal_artifact_objects).insert(signal, signal_bytes);

    let child = captured
        .try_clone_for_branch()
        .unwrap_or_else(|error| panic!("clone child host branch: {error}"));
    let generations = child.arena().node_generations.clone();
    let restored = child
        .into_restore_parts(generations, "child-run-state")
        .unwrap_or_else(|error| panic!("restore parts should unpack: {error}"));

    assert!(Arc::ptr_eq(
        &captured.arena().scheduler,
        &restored.checkpoint.scheduler
    ));
    assert_eq!(
        captured.arena().event_log_objects[&event].len(),
        4 * 1024 * 1024
    );
    assert_eq!(
        captured.arena().signal_artifact_objects[&signal].len(),
        4 * 1024 * 1024
    );
    assert!(Arc::ptr_eq(
        &captured.arena().event_log_objects,
        &restored.checkpoint.event_log_objects
    ));
    assert!(Arc::ptr_eq(
        &captured.arena().signal_artifact_objects,
        &restored.checkpoint.signal_artifact_objects
    ));
}

#[test]
fn failed_node_sampling_uses_the_original_terminal_boundary() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    let node = lifecycle
        .arena
        .failed_host_io
        .keys()
        .next()
        .cloned()
        .unwrap_or_else(|| panic!("fixture should contain a failed node"));
    let failed = lifecycle
        .arena
        .failed_host_io
        .get_mut(&node)
        .unwrap_or_else(|| panic!("fixture should retain failed-node authority"));
    failed.fingerprint.at = VirtualTime { ticks: 41 };
    let expected = failed.fingerprint.clone();

    let sampled = QuantumLoop::sample_fingerprint(&mut lifecycle, node).unwrap_or_else(|error| {
        panic!("failed-node fingerprint should remain sampleable: {error}")
    });

    assert_eq!(sampled, expected);
}

#[test]
fn hot_fork_preserves_failed_node_fingerprint_authority() {
    let (_source, continuation) = permanently_failed_continuation();
    let expected = continuation
        .arena()
        .failed_host_io
        .iter()
        .map(|(node, failed)| (node.clone(), failed.fingerprint.clone()))
        .collect::<BTreeMap<_, _>>();
    let generations = continuation.arena().node_generations.clone();

    let restore = continuation
        .into_restore_parts(generations, "child-run-state")
        .unwrap_or_else(|error| panic!("restore parts should unpack: {error}"));
    let observed = restore
        .checkpoint
        .failed_host_io
        .iter()
        .map(|(node, failed)| (node.clone(), failed.fingerprint.clone()))
        .collect::<BTreeMap<_, _>>();

    assert_eq!(observed, expected);
}

#[test]
fn committed_lifecycle_history_does_not_block_hot_fork_capture() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    lifecycle.authority.lifecycle_journal.phase = ProductionLifecycleJournalPhase::Committed;
    lifecycle.authority.lifecycle_journal.transaction = 1;

    let continuation = lifecycle
        .capture_hot_fork_world_continuation()
        .unwrap_or_else(|error| panic!("completed lifecycle should permit capture: {error}"));
    continuation
        .validate_complete_internal_state()
        .unwrap_or_else(|error| panic!("completed capture should remain valid: {error}"));
}

#[test]
fn unfinished_lifecycle_phases_block_hot_fork_capture() {
    for phase in [
        ProductionLifecycleJournalPhase::Intent,
        ProductionLifecycleJournalPhase::Prepared,
        ProductionLifecycleJournalPhase::ExitsReaped,
        ProductionLifecycleJournalPhase::Quarantined,
    ] {
        let (_source, mut lifecycle) = permanently_failed_loop();
        lifecycle.authority.lifecycle_journal.phase = phase;
        lifecycle.authority.lifecycle_journal.transaction = 1;

        assert!(lifecycle.capture_hot_fork_world_continuation().is_err());
    }
}

#[test]
fn committed_lifecycle_with_a_staged_process_still_blocks_hot_fork_capture() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    lifecycle.authority.lifecycle_journal.phase = ProductionLifecycleJournalPhase::Committed;
    lifecycle.authority.lifecycle_journal.transaction = 1;
    lifecycle.authority.run_manifest.staged_processes = BTreeMap::from([(
        String::from("staged-node"),
        QemuProcessIdentity {
            process_id: 123,
            start_time_ticks: 456,
            executable: PathBuf::from("qemu-system-test"),
        },
    )])
    .into();

    assert!(lifecycle.capture_hot_fork_world_continuation().is_err());
}

#[test]
fn committed_lifecycle_with_a_live_journal_owner_still_blocks_hot_fork_capture() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    lifecycle.authority.lifecycle_journal.phase = ProductionLifecycleJournalPhase::Committed;
    lifecycle.authority.lifecycle_journal.transaction = 1;
    lifecycle
        .authority
        .lifecycle_journal
        .nodes
        .push(ProductionLifecycleJournalNode {
            node: String::from("unsettled-node"),
            current_process: QemuProcessIdentity {
                process_id: 123,
                start_time_ticks: 456,
                executable: PathBuf::from("qemu-system-test"),
            },
            replacement_process: None,
            current_generation: 1,
            next_generation: 2,
            transition: String::from("power_off"),
            action_sha256: String::new(),
            evidence_sha256: String::new(),
            expected_exit_code: None,
        });

    assert!(lifecycle.capture_hot_fork_world_continuation().is_err());
}

#[test]
fn empty_backend_world_captures_complete_process_neutral_continuation() {
    let (source, continuation) = permanently_failed_continuation();

    assert_eq!(continuation.configuration().def, source.scenario_def());
    assert_eq!(
        continuation
            .scheduler()
            .configuration_for(&source.scenario_def()),
        Ok(continuation.configuration().clone())
    );
    assert_eq!(continuation.nodes().len(), source.world().vm_nodes().len());
    assert!(continuation.nodes().iter().all(|node| {
        node.generation() == 1
            && node.service_state() == ProductionVmHotForkNodeServiceState::PermanentlyFailed
            && node.physical_time().is_none()
            && node.process().is_none()
    }));
    assert_eq!(
        continuation.fault_checkpoint_identity(),
        continuation
            .arena()
            .fault_checkpoint
            .as_ref()
            .unwrap_or_else(|| panic!("fault checkpoint should be present"))
            .id()
    );
    continuation
        .validate_complete_internal_state()
        .unwrap_or_else(|error| panic!("captured continuation should remain complete: {error}"));
}

#[test]
fn permanently_failed_world_prepares_without_source_processes() {
    let (source, lifecycle) = permanently_failed_loop();
    let source_world = lifecycle
        .prepare_hot_fork_source_world()
        .unwrap_or_else(|error| panic!("permanently failed world should prepare: {error}"));

    assert_eq!(
        source_world.continuation().nodes().len(),
        source.world().vm_nodes().len()
    );
    assert!(source_world.continuation().nodes().iter().all(|boundary| {
        boundary.service_state() == ProductionVmHotForkNodeServiceState::PermanentlyFailed
    }));

    let recovered = source_world
        .recover()
        .unwrap_or_else(|error| panic!("empty source world should recover: {error}"));
    assert_eq!(recovered.authority.inner.backend().len(), 0);
}

#[test]
fn source_world_forks_independent_process_neutral_continuations() {
    let (_source, lifecycle) = permanently_failed_loop();
    let mut source_world = lifecycle
        .prepare_hot_fork_source_world()
        .unwrap_or_else(|error| panic!("permanently failed world should prepare: {error}"));

    let mut sibling = source_world
        .fork_continuation()
        .unwrap_or_else(|error| panic!("process-neutral continuation should fork: {error}"));
    assert!(Arc::ptr_eq(
        &sibling.arena().scheduler,
        &source_world.continuation().arena().scheduler
    ));
    let node = sibling
        .nodes()
        .first()
        .unwrap_or_else(|| panic!("fixture should contain a World node"))
        .node
        .clone();
    let original_generation = source_world
        .continuation()
        .arena()
        .node_generations
        .get(&node)
        .copied();
    sibling
        .arena_mut()
        .node_generations
        .insert(node.clone(), 99);

    assert_eq!(
        source_world
            .continuation()
            .arena()
            .node_generations
            .get(&node)
            .copied(),
        original_generation
    );
    assert_eq!(
        sibling.fault_checkpoint_identity(),
        source_world.continuation().fault_checkpoint_identity()
    );
    assert!(source_world.recover().is_ok());
}

#[test]
fn child_held_source_world_reference_prevents_lifecycle_recovery() {
    struct ChildSourceOwner {
        _source_world: std::sync::Arc<std::sync::Mutex<ProductionVmHotForkSourceWorld>>,
    }

    let (_source, lifecycle) = permanently_failed_loop();
    let source_world = lifecycle
        .prepare_hot_fork_source_world()
        .unwrap_or_else(|error| panic!("permanently failed world should prepare: {error}"));
    let source_world = std::sync::Arc::new(std::sync::Mutex::new(source_world));
    let child = ChildSourceOwner {
        _source_world: std::sync::Arc::clone(&source_world),
    };

    let source_world = std::sync::Arc::try_unwrap(source_world)
        .err()
        .unwrap_or_else(|| panic!("child reference must retain the source world"));
    drop(child);
    let source_world = std::sync::Arc::try_unwrap(source_world)
        .unwrap_or_else(|_source_world| panic!("source world should recover after child release"))
        .into_inner()
        .unwrap_or_else(|_source_world| panic!("source-world lock should remain usable"));

    assert!(source_world.recover().is_ok());
}

#[test]
fn retained_service_state_without_process_authority_fails_before_preparation() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    let node = lifecycle
        .inputs
        .source
        .world()
        .vm_nodes()
        .first()
        .unwrap_or_else(|| panic!("fixture should contain a World node"))
        .id
        .clone();
    lifecycle
        .arena
        .node_service_states
        .insert(node, ProductionNodeServiceState::PoweredOff);

    let failure = lifecycle
        .prepare_hot_fork_source_world()
        .err()
        .unwrap_or_else(|| panic!("retained state without QEMU authority must fail closed"));

    assert!(failure.unreconciled_nodes().is_empty());
    assert!(failure.rollback_diagnostics().is_empty());
    let recovered = failure
        .into_recovered_lifecycle()
        .unwrap_or_else(|error| panic!("preparation did not mutate the lifecycle: {error}"));
    assert_eq!(recovered.authority.inner.backend().len(), 0);
}

#[test]
fn dropping_unreconciled_preparation_failure_quarantines_its_lifecycle_owner() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    let node = lifecycle
        .inputs
        .source
        .world()
        .vm_nodes()
        .first()
        .unwrap_or_else(|| panic!("fixture should contain a World node"))
        .id
        .clone();
    let ownership = std::sync::Arc::new(());
    let retained_ownership = std::sync::Arc::downgrade(&ownership);
    lifecycle.authority.node_leases.insert(
        node.clone(),
        Box::new(RetainedOwnershipLease {
            identity: ProductionVmNodeGeneration::new(node.clone(), 1)
                .unwrap_or_else(|error| panic!("test generation should be valid: {error}")),
            _ownership: ownership,
        }),
    );
    let failure = ProductionVmHotForkSourceWorldPreparationFailure::new(
        lifecycle,
        "injected unresolved retained source",
        vec![node],
    );

    drop(failure);

    // Poisoned preparation failures drop their lifecycle cleanly rather than
    // leaking Rust heap allocations for the daemon process lifetime.
    assert!(retained_ownership.upgrade().is_none());
}

#[test]
fn hot_fork_capture_rejects_unresolved_lifecycle_ownership() {
    let source = super::super::runtime::tests::nonterminal_signal_replay_scenario();
    let mut lifecycle = super::super::runtime::tests::production_loop_without_backends(&source);
    lifecycle.authority.node_lease_cleanup_failed = true;

    let error = lifecycle
        .capture_hot_fork_world_continuation()
        .err()
        .unwrap_or_else(|| panic!("unresolved lifecycle ownership should fail closed"));

    assert!(
        error
            .to_string()
            .contains("unresolved process-lifecycle ownership")
    );
}

#[test]
fn hot_fork_capture_rejects_an_unfinished_checkpoint_transaction() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    let configuration = lifecycle.authority.inner.loop_impl().configuration().id();
    lifecycle.caches.checkpoint_targets.insert(
        configuration,
        quantum_loop::ExactCheckpointPublicationState::Preparing,
    );

    let error = lifecycle
        .capture_hot_fork_world_continuation()
        .err()
        .unwrap_or_else(|| panic!("unfinished checkpoint ownership should fail closed"));

    assert!(
        error
            .to_string()
            .contains("mutable debug or checkpoint ownership")
    );
}

#[test]
fn hot_fork_continuation_rejects_a_cross_node_generation_map() {
    let (_source, mut continuation) = permanently_failed_continuation();
    let first = continuation
        .nodes()
        .first()
        .unwrap_or_else(|| panic!("fixture should contain a World node"))
        .node
        .clone();
    continuation.arena_mut().node_generations.remove(&first);
    continuation.arena_mut().node_generations.insert(
        NodeId {
            name: String::from("foreign-hot-fork-node"),
        },
        1,
    );

    let error = continuation
        .validate_complete_internal_state()
        .err()
        .unwrap_or_else(|| panic!("cross-node continuation should fail closed"));

    assert!(
        error
            .to_string()
            .contains("node continuation is incomplete")
    );
}

#[test]
fn hot_fork_adoption_inventory_requires_the_exact_next_generation() {
    let (_source, mut continuation) = permanently_failed_continuation();
    let boundary = continuation
        .hot_mut()
        .nodes
        .first_mut()
        .unwrap_or_else(|| panic!("fixture should contain a World node"));
    let node = boundary.node.clone();
    boundary.generation = 7;
    boundary.service_state = ProductionVmHotForkNodeServiceState::Running;
    boundary.physical_time = Some(VirtualTime { ticks: 41 });
    boundary.process = Some(QemuProcessIdentity {
        process_id: 123,
        start_time_ticks: 456,
        executable: PathBuf::from("qemu-system-test"),
    });
    continuation
        .arena_mut()
        .node_generations
        .insert(node.clone(), 7);
    continuation
        .arena_mut()
        .node_service_states
        .insert(node.clone(), ProductionNodeServiceState::Running);

    let accepted = BTreeMap::from([(node.clone(), 8)]);
    let HotForkAdoptionInventory {
        expected_times,
        node_generations: generations,
    } = validate_hot_fork_adoption_inventory(&continuation, &accepted)
        .unwrap_or_else(|error| panic!("exact next generation should validate: {error}"));
    assert_eq!(expected_times.get(&node), Some(&VirtualTime { ticks: 41 }));
    assert_eq!(generations.get(&node), Some(&8));

    let stale = BTreeMap::from([(node, 7)]);
    let error = validate_hot_fork_adoption_inventory(&continuation, &stale)
        .err()
        .unwrap_or_else(|| panic!("source generation must not be adopted as its child"));
    assert!(error.to_string().contains("expected 8"));
}

#[test]
fn hot_fork_adoption_inventory_rejects_missing_and_foreign_children() {
    let (_source, mut continuation) = permanently_failed_continuation();
    let boundary = continuation
        .hot_mut()
        .nodes
        .first_mut()
        .unwrap_or_else(|| panic!("fixture should contain a World node"));
    let node = boundary.node.clone();
    boundary.service_state = ProductionVmHotForkNodeServiceState::Running;
    boundary.physical_time = Some(VirtualTime { ticks: 1 });
    boundary.process = Some(QemuProcessIdentity {
        process_id: 123,
        start_time_ticks: 456,
        executable: PathBuf::from("qemu-system-test"),
    });
    continuation
        .arena_mut()
        .node_service_states
        .insert(node, ProductionNodeServiceState::Running);

    let missing = validate_hot_fork_adoption_inventory(&continuation, &BTreeMap::new())
        .err()
        .unwrap_or_else(|| panic!("missing running child should fail closed"));
    assert!(missing.to_string().contains("has no adopted child"));

    let foreign = BTreeMap::from([(
        NodeId {
            name: String::from("foreign-hot-fork-node"),
        },
        2,
    )]);
    let foreign = validate_hot_fork_adoption_inventory(&continuation, &foreign)
        .err()
        .unwrap_or_else(|| panic!("foreign child should fail closed"));
    assert!(
        foreign.to_string().contains("has no adopted child")
            || foreign
                .to_string()
                .contains("differs from the running-node set")
    );
}

#[test]
fn powered_off_continuation_requires_the_retained_process_boundary() {
    let (_source, mut continuation) = permanently_failed_continuation();
    let boundary = &mut continuation.hot_mut().nodes[0];
    let node = boundary.node.clone();
    boundary.service_state = ProductionVmHotForkNodeServiceState::PoweredOff;
    continuation
        .arena_mut()
        .node_service_states
        .insert(node.clone(), ProductionNodeServiceState::PoweredOff);
    let failed = continuation
        .arena_mut()
        .failed_host_io
        .remove(&node)
        .unwrap_or_else(|| panic!("fixture should retain failed-node state"));
    continuation
        .hot_mut()
        .active_host_io
        .insert(node, failed.host_io);

    assert!(continuation.validate_complete_internal_state().is_err());
    continuation.hot_mut().nodes[0].physical_time = Some(VirtualTime { ticks: 41 });
    assert!(continuation.validate_complete_internal_state().is_err());
    continuation.hot_mut().nodes[0].process = Some(QemuProcessIdentity {
        process_id: 123,
        start_time_ticks: 456,
        executable: PathBuf::from("qemu-system-test"),
    });
    continuation
        .validate_complete_internal_state()
        .unwrap_or_else(|error| panic!("retained powered-off boundary should validate: {error}"));
}

#[test]
fn powered_off_capture_does_not_silently_omit_a_missing_backend() {
    let source = super::super::runtime::tests::nonterminal_signal_replay_scenario();
    let mut lifecycle = super::super::runtime::tests::production_loop_without_backends(&source);
    for vm in source.world().vm_nodes() {
        lifecycle
            .authority
            .node_generations
            .insert(vm.id.clone(), 1);
        lifecycle
            .arena
            .node_service_states
            .insert(vm.id.clone(), ProductionNodeServiceState::PoweredOff);
    }

    assert!(lifecycle.hot_fork_node_boundaries().is_err());
}

#[test]
fn hot_fork_adoption_inventory_requires_the_powered_off_child_and_next_generation() {
    let (_source, mut continuation) = permanently_failed_continuation();
    let boundary = continuation
        .hot_mut()
        .nodes
        .first_mut()
        .unwrap_or_else(|| panic!("fixture should contain a World node"));
    let node = boundary.node.clone();
    boundary.service_state = ProductionVmHotForkNodeServiceState::PoweredOff;
    boundary.physical_time = Some(VirtualTime { ticks: 17 });
    continuation
        .arena_mut()
        .node_service_states
        .insert(node.clone(), ProductionNodeServiceState::PoweredOff);

    let error = validate_hot_fork_adoption_inventory(&continuation, &BTreeMap::new())
        .err()
        .unwrap_or_else(|| panic!("missing powered-off child should fail closed"));
    assert!(
        error
            .to_string()
            .contains("no adopted child for retained node")
    );

    let error =
        validate_hot_fork_adoption_inventory(&continuation, &BTreeMap::from([(node.clone(), 1)]))
            .err()
            .unwrap_or_else(|| panic!("unchanged powered-off generation should fail closed"));
    assert!(error.to_string().contains("expected 2"));

    let inventory =
        validate_hot_fork_adoption_inventory(&continuation, &BTreeMap::from([(node.clone(), 2)]))
            .unwrap_or_else(|error| panic!("powered-off child should be adopted: {error}"));
    assert_eq!(
        inventory.expected_times.get(&node),
        Some(&VirtualTime { ticks: 17 })
    );
    assert_eq!(inventory.node_generations.get(&node), Some(&2));
}

#[test]
fn hot_fork_restore_replaces_only_the_durable_run_root() {
    let (_source, continuation) = permanently_failed_continuation();
    let expected_roots = continuation.hot_ref().immutable_root_images.clone();
    let generations = continuation.arena().node_generations.clone();
    let hot_state_root = continuation
        .state_root_v0()
        .unwrap_or_else(|error| panic!("hot continuation state root should compute: {error}"));

    let ProductionVmHotForkRestoreParts {
        config,
        checkpoint,
        immutable_root_images: roots,
        disk_bases,
        block_bindings: blocks,
        ninep_bindings: ninep,
        active_host_io,
        scheduler_identity: _,
        hot_fork_scheduler: _,
        journal_position: _,
        inherited_exact_ram_rebase: _,
    } = continuation
        .into_restore_parts(generations.clone(), "child-run-state")
        .unwrap_or_else(|error| panic!("restore parts should unpack: {error}"));

    let exact_state_root = checkpoint
        .state_root_v0()
        .unwrap_or_else(|error| panic!("exact checkpoint state root should compute: {error}"));
    assert_eq!(hot_state_root, exact_state_root);

    let frozen = checkpoint
        .into_frozen_run()
        .unwrap_or_else(|error| panic!("exact checkpoint should convert to FrozenRun: {error}"));
    assert_eq!(
        frozen
            .state_root_v0()
            .unwrap_or_else(|error| panic!("frozen run state root should compute: {error}")),
        hot_state_root
    );
    let checkpoint = ProductionVmExactCheckpointSet::from_frozen_run(frozen)
        .unwrap_or_else(|error| panic!("FrozenRun should restore exact checkpoint: {error}"));

    assert_eq!(config.run_state_root(), Path::new("child-run-state"));
    assert_eq!(checkpoint.node_generations, generations);
    assert_eq!(roots, expected_roots);
    assert!(disk_bases.is_empty());
    assert!(blocks.is_empty());
    assert!(ninep.is_empty());
    assert!(active_host_io.is_empty());
}

#[test]
fn state_root_v0_matches_across_live_hot_and_exact_and_ignores_process_generations() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    let live_root = lifecycle
        .compute_state_root_v0()
        .unwrap_or_else(|error| panic!("live state root should compute: {error}"));

    let mut continuation = lifecycle
        .capture_hot_fork_world_continuation()
        .unwrap_or_else(|error| panic!("hot continuation should capture: {error}"));
    let hot_root = continuation
        .state_root_v0()
        .unwrap_or_else(|error| panic!("hot state root should compute: {error}"));
    assert_eq!(live_root, hot_root);

    // Process generation changes are authority metadata, never modeled state.
    for generation in continuation.arena_mut().node_generations.values_mut() {
        *generation = generation.saturating_add(42);
    }
    let bumped_gen_root = continuation
        .state_root_v0()
        .unwrap_or_else(|error| panic!("state root after generation bump should compute: {error}"));
    assert_eq!(hot_root, bumped_gen_root);

    // Changing modeled state MUST change StateRoot v0.
    continuation
        .arena_mut()
        .initial_lifecycle_observations_pending =
        !continuation.arena().initial_lifecycle_observations_pending;
    let mutated_root = continuation
        .state_root_v0()
        .unwrap_or_else(|error| panic!("mutated state root should compute: {error}"));
    assert_ne!(hot_root, mutated_root);
}

#[test]
fn settle_and_unsettled_enforce_purpose_specific_invariants() {
    let (_source, mut lifecycle) = permanently_failed_loop();
    assert_eq!(
        lifecycle.unsettled(SettlePurpose::ExactCheckpoint),
        Ok(None)
    );
    assert_eq!(lifecycle.unsettled(SettlePurpose::HotFork), Ok(None));
    assert_eq!(lifecycle.unsettled(SettlePurpose::DrainPause), Ok(None));
    assert_eq!(lifecycle.unsettled(SettlePurpose::StateRootProbe), Ok(None));
    assert!(lifecycle.settle(SettlePurpose::HotFork).is_ok());

    // Active debug teardown blocks HotFork but not StateRootProbe.
    lifecycle.authority.debug_gateway_teardown_required = true;
    assert_eq!(
        lifecycle.unsettled(SettlePurpose::HotFork),
        Ok(Some(UnsettledBoundary::MutableDebugOrCheckpointOwnership))
    );
    assert!(lifecycle.settle(SettlePurpose::HotFork).is_err());
    assert_eq!(lifecycle.unsettled(SettlePurpose::StateRootProbe), Ok(None));
    lifecycle.authority.debug_gateway_teardown_required = false;

    // Staged lifecycle journal blocks HotFork.
    lifecycle.authority.lifecycle_journal.phase = ProductionLifecycleJournalPhase::Prepared;
    assert_eq!(
        lifecycle.unsettled(SettlePurpose::HotFork),
        Ok(Some(UnsettledBoundary::UnsettledLifecycleJournal))
    );
}
