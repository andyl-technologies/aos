//! Branch-plan derivation, resume admission, resource-guard handoff, and evidence observation tests.

use super::*;

#[test]
fn genesis_start_error_retains_worker_class_and_underlying_cause() {
    let error = QemuFreshGenesisCheckpointError::Start(AttemptWorkerFailure::Terminal(
        std::io::Error::other("guarded launch rejected"),
    ));
    assert!(
        error
            .to_string()
            .contains("terminal execution failure: guarded launch rejected")
    );
    let worker = std::error::Error::source(&error).expect("worker classification source");
    assert_eq!(
        worker.source().expect("original cause").to_string(),
        "guarded launch rejected"
    );
}

#[test]
fn selected_start_derives_matching_scheduler_and_plugin_branch_plans() {
    let scenario = ScenarioDef::from_canonical_material_with_seed(
        "crucible.test.campaign.branch-plan",
        "scenario=branch-plan",
        Seed::from_u64(0x51ec_7100),
    );
    let genesis = Configuration::genesis(scenario.clone());
    let stream = RngStreamId::from_name("app-random/node:6:node-a/stream:6:branch");
    let mut seeded = scenario
        .seed()
        .decision_rng()
        .fork_in_domain(&stream.domain, &stream.name);
    let raw = seeded.next_u64();
    let selected = raw ^ 1;
    let live = BackendRngEvidence {
        node: NodeId {
            name: String::from("node-a"),
        },
        stream: stream.clone(),
        request_id: 11,
        width: 64,
        value: selected,
    };
    let parent = accepted_step(
        &genesis,
        Decision::RngDraw(RngDecision::ordinal(stream, 0, raw)),
    );
    let selection = AppRandomSelectable::from_decision(&scenario, &live)
        .expect("app-random request should reconstruct")
        .branch_selection(&parent, selected)
        .expect("exact parent should admit branch selection");
    let target = accepted_step(
        &parent,
        Decision::Selection(SelectionDecision::new(&selection)),
    );

    let (scheduler, plugins) =
        app_random_branch_replay(&target).expect("selected target should derive plans");

    assert_eq!(
        scheduler.get(&parent.id()),
        Some(&SelectionDecision::new(&selection))
    );
    let plugin = plugins
        .get(&NodeId {
            name: String::from("node-a"),
        })
        .expect("node plan should exist");
    assert!(matches!(
        plugin.entries(),
        [entry]
            if entry.draw_index() == 0
                && entry.expected_raw_value() == raw
                && entry.selected_value() == selected
                && entry.selection_id()
                    == selection.id().expect("selection id").content_id().digest()
    ));
}

#[test]
fn promoted_signal_fault_branch_is_admitted_only_by_its_typed_plan() {
    let scenario = ScenarioDef::from_canonical_material(
        "crucible.test.campaign.signal-fault-branch",
        "signal fault branch",
    );
    let parent = Configuration::genesis(scenario);
    let choice = BindingSearchChoice {
        id: SearchChoiceId::from_content_hash(crucible_engine::ContentHash::from_bytes(b"choice")),
        candidates_digest: crucible_engine::ContentHash::from_bytes(b"candidates"),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: None,
        overridden: false,
    };
    let frontier =
        SignalFaultSelectable::runtime_frontier(&parent, VirtualTime { ticks: 91 }, &choice)
            .expect("typed signal-fault frontier");
    let selectable = SignalFaultSelectable::from_frontier(&frontier)
        .expect("signal-fault frontier should normalize");
    let selection = selectable
        .branch_selection(&parent, 1)
        .expect("candidate should select");
    let branch = selectable
        .resolve_branch(&selection)
        .expect("candidate should reconstruct");

    let empty = crucible_engine::SignalFaultCampaignReplayPlan::empty(branch.selected().clone());
    assert_eq!(
        unsupported_fresh_replay_decision(branch.selected(), &empty),
        Some(1)
    );
    let plan = crucible_engine::SignalFaultCampaignReplayPlan::new(
        branch.selected().clone(),
        vec![branch.clone()],
    )
    .expect("typed replay plan");
    assert_eq!(
        unsupported_fresh_replay_decision(branch.selected(), &plan),
        None
    );
}

#[test]
fn app_random_projection_ignores_a_campaign_selection_outside_its_owned_stream() {
    let scenario = ScenarioDef::from_canonical_material_with_seed(
        "crucible.test.campaign.branch-plan",
        "scenario=foreign-stream-domain",
        Seed::from_u64(0x51ec_7101),
    );
    let genesis = Configuration::genesis(scenario.clone());
    let stream = RngStreamId::for_node("app-random/node:6:node-a/stream:6:branch");
    let raw = 17;
    let selected = 23;
    let live = BackendRngEvidence {
        node: NodeId {
            name: String::from("node-a"),
        },
        stream: stream.clone(),
        request_id: 11,
        width: 64,
        value: selected,
    };
    let parent = accepted_step(
        &genesis,
        Decision::RngDraw(RngDecision::ordinal(stream, 0, raw)),
    );
    let selection = AppRandomSelectable::from_decision(&scenario, &live)
        .expect("foreign-domain selectable should remain structurally valid")
        .branch_selection(&parent, selected)
        .expect("exact parent should admit a structural branch selection");
    let target = accepted_step(
        &parent,
        Decision::Selection(SelectionDecision::new(&selection)),
    );

    let (selections, plans) =
        app_random_branch_replay(&target).expect("foreign producer stays outside this adapter");
    assert!(selections.is_empty());
    assert!(plans.is_empty());
}

#[test]
fn exact_guard_is_transferred_to_lifecycle_launcher_hooks() {
    let limits = resources(2);
    let counters = Arc::new(GuardCounters::default());
    let cancellation = ExecutionCancellation::default();
    let context = context(limits, cancellation);
    let mut factory = factory(limits, false, Arc::clone(&counters));

    factory
        .with_attempt_launcher(&context, &lifecycle_source_def(), 1, |mut launcher| {
            launcher.begin_execution_quantum()?;
            launcher.check_operational_boundary()?;
            launcher.finish()
        })
        .expect("exact guard should back lifecycle launcher hooks");

    assert_eq!(counters.begins.load(Ordering::SeqCst), 1);
    assert_eq!(counters.charges.load(Ordering::SeqCst), 1);
    assert_eq!(counters.checks.load(Ordering::SeqCst), 1);
    assert_eq!(counters.finishes.load(Ordering::SeqCst), 1);
    assert_eq!(counters.quarantines.load(Ordering::SeqCst), 0);
}

#[test]
fn exact_resume_is_rejected_before_resource_installation() {
    let limits = resources(1);
    let counters = Arc::new(GuardCounters::default());
    let checkpoint = ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        5,
        b"fresh-lifecycle-resume-rejection",
    ))
    .expect("exact checkpoint fixture");
    let context =
        context(limits, ExecutionCancellation::default()).with_resume_checkpoint(Some(checkpoint));
    let mut factory = factory(limits, false, Arc::clone(&counters));
    let source = crucible_engine::crash_restart_scenario()
        .expect("built-in scenario fixture")
        .scenario;

    let error = factory
        .begin_fresh(&source.scenario_def(), &source, &context)
        .err()
        .expect("resume root must fail closed on the fresh path");

    assert!(matches!(
        error,
        QemuAttemptProductionVmLifecycleError::ResumeCheckpointUnsupported(actual)
            if actual == checkpoint
    ));
    assert_eq!(counters.begins.load(Ordering::SeqCst), 0);
}

#[test]
fn promoted_root_without_matching_durable_selection_is_rejected_at_resume_admission() {
    let scenario = crucible_engine::crash_restart_scenario()
        .expect("built-in scenario fixture")
        .scenario;
    let source = &scenario;
    let initial = Configuration::genesis(source.scenario_def());
    let checkpoint = ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        5,
        b"unadmitted-promoted-checkpoint",
    ))
    .expect("checkpoint identity");
    let other = ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        5,
        b"another-admitted-checkpoint",
    ))
    .expect("other checkpoint identity");
    let scenario_def = source.scenario_def();
    let basis = QemuExactResumeBasis::new(&scenario_def, source, &initial, None);

    let unadmitted = context(resources(1), ExecutionCancellation::default())
        .with_resume_checkpoint(Some(checkpoint));
    assert!(matches!(
        validate_exact_resume_request(checkpoint, basis, &unadmitted),
        Err(QemuAttemptProductionVmLifecycleError::ResumeCheckpointUnsupported(rejected))
            if rejected == checkpoint
    ));

    let mismatched = unadmitted.install_selected_checkpoint(Some(
        crate::executor_supervisor::SelectedExactCheckpointRoot::from_test_checkpoint(other),
    ));
    assert!(matches!(
        validate_exact_resume_request(checkpoint, basis, &mismatched),
        Err(QemuAttemptProductionVmLifecycleError::ResumeCheckpointUnsupported(rejected))
            if rejected == checkpoint
    ));
}

#[test]
fn promoted_portable_resume_preflight_uses_no_native_recovery_catalog() {
    let directory = tempfile::tempdir().expect("portable resume fixture directory");
    let native_root = directory.path().join("native-source");
    std::fs::create_dir(&native_root).expect("native source directory");
    let fixture = crate::build_authenticated_production_checkpoint_codec_fixture(&native_root)
        .expect("authenticated production checkpoint");
    let source = fixture.source();
    let scenario = source.scenario_def();
    let initial = Configuration::genesis(scenario.clone());
    let checkpoints = ExactCheckpointStore::new(
        Arc::new(DirectoryBlobBackend::new(
            "portable-resume",
            directory.path().join("objects"),
        )),
        64 * 1024 * 1024,
    )
    .expect("portable checkpoint store");
    let raw = checkpoints
        .prepare_production_closure(fixture.closure().clone())
        .expect("prepare raw checkpoint");
    let raw_root = raw.root();
    checkpoints
        .publish_production_closure(&raw)
        .expect("publish raw checkpoint");
    raw.retire_native_source()
        .expect("retire native source catalog");

    let cancellation = ExecutionCancellation::default();
    let mut installed = install_attempt_production_exact_checkpoint(
        &checkpoints,
        raw_root,
        source,
        &initial,
        None,
        &cancellation,
    )
    .expect("install portable raw checkpoint");
    let mut admissions = installed
        .take_node_restore_admissions()
        .expect("repository restore admissions");
    let mut matches = BTreeMap::new();
    while let Some(admission) = admissions.take_next().expect("next node admission") {
        let node = admission.node().clone();
        let matched = admission
            .into_replay_oracle_match_for_test(ContentHash::from_bytes(b"portable resume match"));
        assert!(matches.insert(node, matched).is_none());
    }
    let evidence = admissions
        .prepare_replay_oracle_promotion_with_boundary(raw_root, matches, &mut || Ok(()))
        .expect("replay oracle promotion evidence");
    let promoted = prepare_attempt_production_replay_oracle_promotion(
        &checkpoints,
        raw_root,
        &installed,
        evidence,
        &cancellation,
    )
    .expect("prepare promoted checkpoint");
    let promoted_root = promoted.promoted();
    checkpoints
        .publish_production_closure(promoted.replacement())
        .expect("publish promoted checkpoint");
    promoted
        .replacement()
        .retire_native_source()
        .expect("retire promoted native source catalog");

    let recovery_root = directory.path().join("fresh-recovery-run-state");
    std::fs::create_dir(&recovery_root).expect("fresh recovery run directory");
    assert_eq!(
        std::fs::read_dir(&recovery_root)
            .expect("inspect fresh recovery directory")
            .count(),
        0
    );
    let limits = resources(1);
    let counters = Arc::new(GuardCounters::default());
    let mut factory = QemuAttemptProductionVmLifecycleFactory::new(
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", &recovery_root),
        FakeResourceFactory {
            installed_resources: limits,
            replace_cancellation: false,
            counters: Arc::clone(&counters),
        },
    );
    let context = context(limits, cancellation)
        .with_resume_checkpoint(Some(promoted_root))
        .install_selected_checkpoint(Some(
            crate::executor_supervisor::SelectedExactCheckpointRoot::from_test_checkpoint(
                promoted_root,
            ),
        ));
    let (selected, _hot_fork_source) = factory
        .authenticate_resume_boundary(
            &checkpoints,
            promoted_root,
            QemuExactResumeBasis::new(&scenario, source, &initial, None),
            &context,
        )
        .expect("preflight portable promoted checkpoint in a fresh run directory");

    assert_eq!(selected.configuration(), fixture.configuration());
    assert_eq!(counters.begins.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read_dir(&recovery_root)
            .expect("inspect recovery directory after preflight")
            .count(),
        0
    );
}

#[test]
fn drifted_scenario_identity_fields_are_rejected_before_resource_installation() {
    let limits = resources(1);
    let counters = Arc::new(GuardCounters::default());
    let context = context(limits, ExecutionCancellation::default());
    let mut factory = factory(limits, false, Arc::clone(&counters));
    let source = crucible_engine::crash_restart_scenario()
        .expect("built-in scenario fixture")
        .scenario;
    let reconstructed = source.scenario_def();
    let drifted = crucible_engine::ScenarioDef::from_trusted_identity(
        reconstructed.id(),
        crucible_engine::Seed::from_u64(0xabad_1dea),
        reconstructed.app_random_draw_cap(),
    );

    let error = factory
        .begin_fresh(&drifted, &source, &context)
        .err()
        .expect("drifted scenario fields must fail closed");

    assert!(matches!(
        error,
        QemuAttemptProductionVmLifecycleError::ScenarioIdentityMismatch
    ));
    assert_eq!(counters.begins.load(Ordering::SeqCst), 0);
}

#[test]
fn mismatched_guard_contract_is_released_before_rejection() {
    let requested = resources(1);
    let installed = AttemptResourceLimits::new(
        requested.maximum_vcpus() + 1,
        requested.maximum_resident_bytes(),
        requested.maximum_disk_bytes(),
        requested.maximum_execution_quanta(),
    )
    .expect("mismatched limits fixture");
    let counters = Arc::new(GuardCounters::default());
    let context = context(requested, ExecutionCancellation::default());
    let mut factory = factory(installed, false, Arc::clone(&counters));

    let error = factory
        .with_attempt_launcher(&context, &lifecycle_source_def(), 1, |_launcher| Ok(()))
        .expect_err("mismatched limits must fail closed");

    assert!(matches!(
        error,
        QemuAttemptProductionVmLifecycleError::ResourceContractMismatch
    ));
    assert_eq!(counters.finishes.load(Ordering::SeqCst), 1);
    assert_eq!(counters.quarantines.load(Ordering::SeqCst), 0);
}

#[test]
fn mismatched_cancellation_incarnation_is_released_before_rejection() {
    let limits = resources(1);
    let counters = Arc::new(GuardCounters::default());
    let context = context(limits, ExecutionCancellation::default());
    let mut factory = factory(limits, true, Arc::clone(&counters));

    let error = factory
        .with_attempt_launcher(&context, &lifecycle_source_def(), 1, |_launcher| Ok(()))
        .expect_err("mismatched cancellation must fail closed");

    assert!(matches!(
        error,
        QemuAttemptProductionVmLifecycleError::ResourceContractMismatch
    ));
    assert_eq!(counters.finishes.load(Ordering::SeqCst), 1);
    assert_eq!(counters.quarantines.load(Ordering::SeqCst), 0);
}

#[test]
fn lifecycle_construction_failure_quarantines_installed_guard() {
    let limits = resources(1);
    let counters = Arc::new(GuardCounters::default());
    let context = context(limits, ExecutionCancellation::default());
    let mut factory = factory(limits, false, Arc::clone(&counters));

    let error = factory
        .with_attempt_launcher(&context, &lifecycle_source_def(), 1, |_launcher| {
            Err::<(), _>(LifecycleApiError::LoopFactory {
                message: String::from("injected lifecycle construction failure"),
            })
        })
        .expect_err("construction failure must remain observable");

    assert!(matches!(
        error,
        QemuAttemptProductionVmLifecycleError::Lifecycle(_)
    ));
    assert_eq!(counters.finishes.load(Ordering::SeqCst), 0);
    assert_eq!(counters.quarantines.load(Ordering::SeqCst), 1);
}

#[test]
fn observed_lifecycle_retains_only_successful_execution_evidence() {
    let scenario = ScenarioDef::from_canonical_material_with_seed(
        "crucible.test.standalone-campaign-lifecycle",
        "scenario=standalone-campaign-lifecycle",
        Seed::from_u64(0x5a11_da10),
    );
    let genesis = Configuration::genesis(scenario);
    let order = Arc::new(Mutex::new(Vec::new()));
    let lifecycle = FakeFreshLifecycle {
        order: Arc::clone(&order),
        completed_quanta: 0,
        promotion_observations: None,
        cleanup_error: false,
        pending: Vec::new(),
        replies: Arc::new(Mutex::new(Vec::new())),
        signal_fault_branches: VecDeque::new(),
        terminal_after_replay: false,
        checkpoint_ready: true,
        fingerprint_error: false,
        fingerprint_node_override: Arc::new(Mutex::new(None)),
    };
    let evidence = QemuAttemptExecutionEvidence::default();
    let mut observed = QemuObservedFreshAttemptLifecycle::new(
        lifecycle,
        vec![crucible_engine::NodeId {
            name: String::from("node"),
        }],
        evidence.clone(),
    );

    observed
        .drive_quantum(QuantumRequest {
            configuration: genesis.clone(),
            control: Vec::new(),
        })
        .expect("first admitted quantum");
    observed
        .drive_quantum(QuantumRequest {
            configuration: genesis,
            control: Vec::new(),
        })
        .expect("second admitted quantum");
    observed
        .prepare_terminal_fingerprints()
        .expect("terminal fingerprints");
    observed.shutdown().expect("cleanup remains available");
    let snapshot = evidence.snapshot().expect("observed execution evidence");
    assert_eq!(snapshot.quanta(), 2);
    assert_eq!(snapshot.frontier(), VirtualTime { ticks: 2 });
    assert_eq!(snapshot.latest_quantum_start_events(), Some(0));
    assert_eq!(snapshot.semantic_stop_events(), Some(0));
    assert_eq!(snapshot.event_log_entries().len(), 1);
    assert_eq!(snapshot.execution_fingerprints().len(), 2);
    assert_eq!(snapshot.execution_fingerprints()[0].at.ticks, 0);
    assert_eq!(snapshot.execution_fingerprints()[1].at.ticks, 1);
    let terminal = snapshot
        .terminal_fingerprints()
        .expect("published terminal fingerprints");
    assert_eq!(terminal.len(), 1);
    assert_eq!(terminal[0].at.ticks, 2);
    assert_ne!(
        terminal[0].fingerprint,
        snapshot.execution_fingerprints()[1].fingerprint
    );
    assert_eq!(
        snapshot.resolved_effect_trace(),
        Some(b"resolved-effect-test".as_slice())
    );
    assert_eq!(
        *order.lock().expect("standalone lifecycle order"),
        ["replay", "replay", "shutdown"]
    );
}

#[test]
fn observed_production_lifecycle_projects_retained_failed_node_terminal_fingerprints()
-> Result<(), Box<dyn Error>> {
    let (source, mut lifecycle) = production_permanently_failed_loop_for_test()?;
    let nodes = source
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let expected = nodes
        .iter()
        .map(|node| QuantumLoop::sample_fingerprint(&mut lifecycle, node.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let evidence = QemuAttemptExecutionEvidence::default();
    let mut observed = QemuObservedFreshAttemptLifecycle::new(lifecycle, nodes, evidence.clone());

    observed.prepare_terminal_fingerprints()?;
    observed.shutdown()?;

    let snapshot = evidence.snapshot()?;
    assert_eq!(snapshot.terminal_fingerprints(), Some(expected.as_slice()));
    Ok(())
}

#[test]
fn observed_lifecycle_rejects_a_mismatched_terminal_fingerprint_atomically() {
    let scenario = ScenarioDef::from_canonical_material_with_seed(
        "crucible.test.terminal-fingerprint-mismatch",
        "scenario=terminal-fingerprint-mismatch",
        Seed::from_u64(0x5a11_da11),
    );
    let genesis = Configuration::genesis(scenario);
    let expected = crucible_engine::NodeId {
        name: String::from("expected-node"),
    };
    let fingerprint_node_override = Arc::new(Mutex::new(None));
    let lifecycle = FakeFreshLifecycle {
        order: Arc::new(Mutex::new(Vec::new())),
        completed_quanta: 0,
        promotion_observations: None,
        cleanup_error: false,
        pending: Vec::new(),
        replies: Arc::new(Mutex::new(Vec::new())),
        signal_fault_branches: VecDeque::new(),
        terminal_after_replay: false,
        checkpoint_ready: true,
        fingerprint_error: false,
        fingerprint_node_override: Arc::clone(&fingerprint_node_override),
    };
    let evidence = QemuAttemptExecutionEvidence::default();
    let mut observed =
        QemuObservedFreshAttemptLifecycle::new(lifecycle, vec![expected], evidence.clone());
    observed
        .drive_quantum(QuantumRequest {
            configuration: genesis,
            control: Vec::new(),
        })
        .expect("admitted quantum");
    *fingerprint_node_override
        .lock()
        .expect("fingerprint node override") = Some(crucible_engine::NodeId {
        name: String::from("wrong-node"),
    });

    let error = observed
        .prepare_terminal_fingerprints()
        .expect_err("a mismatched terminal sample must fail closed");

    assert!(matches!(error, SchedulerError::BoundaryViolation { .. }));
    observed.shutdown().expect("cleanup remains available");
    let snapshot = evidence.snapshot().expect("evidence after refusal");
    assert_eq!(snapshot.execution_fingerprints().len(), 2);
    assert_eq!(snapshot.terminal_fingerprints(), None);
}

#[test]
fn observed_lifecycle_does_not_publish_staged_fingerprints_when_cleanup_fails() {
    let scenario = ScenarioDef::from_canonical_material_with_seed(
        "crucible.test.terminal-fingerprint-cleanup",
        "scenario=terminal-fingerprint-cleanup",
        Seed::from_u64(0x5a11_da12),
    );
    let genesis = Configuration::genesis(scenario);
    let node = crucible_engine::NodeId {
        name: String::from("cleanup-node"),
    };
    let lifecycle = FakeFreshLifecycle {
        order: Arc::new(Mutex::new(Vec::new())),
        completed_quanta: 0,
        promotion_observations: None,
        cleanup_error: true,
        pending: Vec::new(),
        replies: Arc::new(Mutex::new(Vec::new())),
        signal_fault_branches: VecDeque::new(),
        terminal_after_replay: false,
        checkpoint_ready: true,
        fingerprint_error: false,
        fingerprint_node_override: Arc::new(Mutex::new(None)),
    };
    let evidence = QemuAttemptExecutionEvidence::default();
    let mut observed =
        QemuObservedFreshAttemptLifecycle::new(lifecycle, vec![node], evidence.clone());
    observed
        .drive_quantum(QuantumRequest {
            configuration: genesis,
            control: Vec::new(),
        })
        .expect("admitted quantum");
    observed
        .prepare_terminal_fingerprints()
        .expect("stage terminal fingerprints");

    observed
        .shutdown()
        .expect_err("injected cleanup failure must remain observable");

    let snapshot = evidence.snapshot().expect("evidence after cleanup failure");
    assert_eq!(snapshot.execution_fingerprints().len(), 2);
    assert_eq!(snapshot.terminal_fingerprints(), None);
}
