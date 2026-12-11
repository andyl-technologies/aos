//! Storage-fault evidence and journal tests.

use super::*;

fn record_production_effect_rows(
    effects: &[crucible_engine::model::EffectKind],
    case_id: &str,
    evidence: &str,
) {
    use std::io::Write as _;

    let Some(path) = std::env::var_os("CRUCIBLE_STORAGE_PRODUCTION_EFFECT_ROWS") else {
        return;
    };
    let registry = super::super::fault_implementation::storage_effect_implementation_registry()
        .unwrap_or_else(|error| panic!("production storage registry must validate: {error}"));
    let mut output = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap_or_else(|error| panic!("open production storage evidence output: {error}"));
    for effect in effects {
        registry
            .require_implemented(*effect)
            .unwrap_or_else(|error| panic!("storage effect row must be implemented: {error}"));
        writeln!(
            output,
            "production_effect_row={}|{}|gate:live-9p-io|production-ninep-fault-coordinator|{}",
            effect.as_str(),
            case_id,
            evidence,
        )
        .unwrap_or_else(|error| panic!("write production storage evidence row: {error}"));
    }
}

fn storage_evidence_action() -> ResolvedBindingAction {
    ResolvedBindingAction {
        kind: crucible_engine::model::BindingActionKind::Apply,
        binding: FaultObjectId::parse(String::from("storage-evidence-binding"))
            .unwrap_or_else(|error| panic!("test binding should parse: {error}")),
        target: ResolvedFaultTarget::BlockDevice {
            device: ContentHash::from_bytes(b"storage-evidence-device"),
        },
        phase: FaultPhase::Complete,
        effect: Arc::new(
            crucible_engine::model::EffectRequest::new(
                crucible_engine::model::EFFECT_SEMANTIC_VERSION,
                crucible_engine::model::EffectLifetime::Persistent,
                EffectSpecification::Storage(StorageEffectSpecification::Availability {
                    state: crucible_engine::model::StorageAvailabilityState::Online,
                    reconnect_policy: crucible_engine::model::StorageTransitionPolicy::Preserve,
                }),
            )
            .unwrap_or_else(|error| panic!("test effect should validate: {error}")),
        ),
        mapping_output: Arc::new(crucible_engine::model::ResolvedMappingOutput::Activation {
            active: true,
        }),
        mapped_digest: ContentHash::from_bytes(b"storage-evidence-mapping"),
        transition_sequence: 1,
        opportunity: Some(ContentHash::from_bytes(b"storage-evidence-opportunity")),
        coordinate: FaultCoordinate {
            virtual_ticks: 17,
            retired_instructions: None,
        },
        cause: crucible_engine::model::BindingActionCause::Signal,
        expected_precondition: None,
    }
}

fn observation(evidence: &'static [u8]) -> FaultObservation {
    observation_at(0, evidence)
}

fn observation_at(ticks: u64, evidence: &'static [u8]) -> FaultObservation {
    FaultObservation {
        semantic_version: FAULT_RUNTIME_STATE_VERSION,
        kind: FaultObservationKind::EffectApplied,
        coordinate: FaultCoordinate {
            virtual_ticks: ticks,
            retired_instructions: None,
        },
        binding: None,
        target: None,
        opportunity: None,
        evidence: ContentHash::from_bytes(evidence),
    }
}

#[derive(Default)]
struct RecordingAmbiguousNinepRuntime {
    poison_calls: usize,
}

impl AmbiguousNinepCommitRuntime for RecordingAmbiguousNinepRuntime {
    fn poison_ambiguous_ninep_commit(&mut self) {
        self.poison_calls += 1;
    }
}

#[test]
fn ambiguous_shared_ninep_commit_poisons_runtime_before_return() {
    let runtime = Arc::new(Mutex::new(RecordingAmbiguousNinepRuntime::default()));
    let error = storage_error(
        "commit coordinated 9p request",
        "response publication became ambiguous",
    );

    let returned = fail_after_shared_ninep_commit(&runtime, error);

    assert!(
        returned
            .to_string()
            .contains("response publication became ambiguous")
    );
    let runtime = runtime
        .lock()
        .unwrap_or_else(|error| panic!("recording runtime lock should remain usable: {error}"));
    assert_eq!(runtime.poison_calls, 1);
}

#[test]
fn storage_resource_limits_preserve_exact_coordinates_through_scheduler() {
    let limits = FaultResourceLimits {
        storage_pending_operations: 2,
        storage_request_bytes: 4,
        storage_media_intervals_per_device: 5,
        ninep_sessions_per_device: 1,
        ninep_fids_per_session: 2,
        ninep_object_versions: 3,
        ..FaultResourceLimits::default()
    };

    let pending = match reserve_storage_resource("storage_pending_operations", 2, 1, limits) {
        Ok(()) => panic!("the third retained operation must exceed the authored ceiling"),
        Err(error) => error,
    };
    assert_eq!(
        pending.resource_limit_coordinates(),
        Some((
            "storage_pending_operations",
            2,
            1,
            2,
            FaultResourceLimits::compiled_maximum().storage_pending_operations,
        ))
    );

    let request = match reserve_storage_resource("storage_request_bytes", 0, 5, limits) {
        Ok(()) => panic!("an oversized request must exceed the authored byte ceiling"),
        Err(error) => error,
    };
    assert_eq!(
        request.resource_limit_coordinates(),
        Some((
            "storage_request_bytes",
            0,
            5,
            4,
            FaultResourceLimits::compiled_maximum().storage_request_bytes,
        ))
    );

    for (field, current, configured, hard) in [
        (
            "storage_media_intervals_per_device",
            5,
            limits.storage_media_intervals_per_device,
            FaultResourceLimits::compiled_maximum().storage_media_intervals_per_device,
        ),
        (
            "ninep_sessions_per_device",
            1,
            limits.ninep_sessions_per_device,
            FaultResourceLimits::compiled_maximum().ninep_sessions_per_device,
        ),
        (
            "ninep_fids_per_session",
            2,
            limits.ninep_fids_per_session,
            FaultResourceLimits::compiled_maximum().ninep_fids_per_session,
        ),
        (
            "ninep_object_versions",
            3,
            limits.ninep_object_versions,
            FaultResourceLimits::compiled_maximum().ninep_object_versions,
        ),
    ] {
        let error = match reserve_storage_resource(field, current, 1, limits) {
            Ok(()) => panic!("one owner above the authored 9p ceiling must fail"),
            Err(error) => error,
        };
        assert_eq!(
            error.resource_limit_coordinates(),
            Some((field, current, 1, configured, hard))
        );
    }
}

#[test]
fn ninep_result_evidence_excludes_locked_replay_authorization() {
    let action = storage_evidence_action();
    let mut locked = action.clone();
    locked.expected_precondition = Some(ContentHash::from_bytes(b"recorded-storage-state"));
    let request = NinepRequestOpportunity {
        identity: crucible_device::NinepRequestIdentity {
            request_icount: 19,
            transport_sequence: 3,
            tag: 7,
            digest: *blake3::hash(b"ninep-request").as_bytes(),
        },
        request_icount: 19,
        operation: NinepOperation::Read,
        frame: Vec::new(),
    };
    let response = LiveNinepResponseEvidence {
        completion_icount: 23,
        transport_sequence: 3,
        status: crucible_device::ResponseStatus::Ok,
        payload_len: 4,
        payload_digest: *blake3::hash(b"ninep-response").as_bytes(),
    };

    assert_ne!(action.id(), locked.id());
    assert_eq!(action.committed_state_id(), locked.committed_state_id());
    assert_eq!(
        ninep_result_evidence(&action, &request, &NinepResultDirective::Normal, response),
        ninep_result_evidence(&locked, &request, &NinepResultDirective::Normal, response),
    );
}

#[test]
fn observation_journal_drains_batches_in_global_sequence_order() {
    let earlier = observation(b"authorizing-evaluation");
    let same_sequence = observation(b"authorized-mutation");
    let later = observation(b"later");
    let mut journal = ProductionFaultObservationJournal::default();

    journal
        .append(9, vec![later.clone()])
        .unwrap_or_else(|error| panic!("later observation should append: {error}"));
    journal
        .append(3, vec![earlier.clone()])
        .unwrap_or_else(|error| panic!("earlier observations should append: {error}"));
    journal
        .append(3, vec![same_sequence.clone()])
        .unwrap_or_else(|error| panic!("same-sequence mutation should append: {error}"));

    assert_eq!(journal.snapshot(), vec![earlier, same_sequence, later]);
    let drained = journal.drain_ready(u64::MAX);
    assert_eq!(drained.len(), 3);
    assert!(journal.snapshot().is_empty());
}

#[test]
fn observation_journal_rolls_back_one_boundary_sequence_exactly() {
    let retained = observation(b"retained-before-boundary");
    let evaluation = observation(b"rolled-back-evaluation");
    let mutation = observation(b"rolled-back-mutation");
    let mut journal = ProductionFaultObservationJournal::default();
    journal
        .append(4, vec![retained.clone()])
        .unwrap_or_else(|error| panic!("prior observation should append: {error}"));
    journal
        .append(5, vec![evaluation, mutation])
        .unwrap_or_else(|error| panic!("boundary observations should append: {error}"));

    journal
        .rollback_sequence(5)
        .unwrap_or_else(|error| panic!("boundary sequence should roll back: {error}"));

    assert_eq!(journal.snapshot(), vec![retained]);
    assert!(!journal.contains_sequence(5));
}

#[test]
fn observation_journal_retains_future_batches_across_frontiers() {
    let earlier = observation_at(4, b"earlier");
    let future = observation_at(9, b"future");
    let same_time_later_sequence = observation_at(4, b"same-time-later-sequence");
    let mut journal = ProductionFaultObservationJournal::default();
    journal
        .append(7, vec![future.clone()])
        .unwrap_or_else(|error| panic!("future observation should append: {error}"));
    journal
        .append(2, vec![earlier.clone()])
        .unwrap_or_else(|error| panic!("earlier observation should append: {error}"));
    journal
        .append(5, vec![same_time_later_sequence.clone()])
        .unwrap_or_else(|error| panic!("same-time observation should append: {error}"));

    assert!(!journal.validate(7));
    assert_eq!(
        journal.drain_ready(4),
        vec![earlier, same_time_later_sequence]
    );
    assert_eq!(journal.snapshot(), vec![future.clone()]);
    assert!(journal.validate(8));
    assert_eq!(journal.drain_ready(9), vec![future]);
    assert!(journal.snapshot().is_empty());
    assert!(journal.validate(8));
}

#[test]
fn production_ninep_coordinator_mutates_result_and_visibility_state() {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    let object_id = FaultObjectId::parse(String::from("ninep-object"))
        .unwrap_or_else(|error| panic!("test object ID should parse: {error}"));
    let policy_id = FaultObjectId::parse(String::from("ninep-visibility-policy"))
        .unwrap_or_else(|error| panic!("test policy ID should parse: {error}"));
    let storage_policy_artifacts = vec![
        crucible_engine::model::WorldStoragePolicyArtifact {
            id: object_id.clone(),
            semantic_version: 1,
            artifact: crucible_engine::model::StoragePolicyArtifactKind::NinePObject(
                crucible_engine::model::StoragePolicyNinePObject {
                    path: String::from("/stale"),
                    version: 7,
                    mode: 0o100_644,
                    data: b"retained-version".to_vec(),
                    deleted: false,
                },
            ),
        },
        crucible_engine::model::WorldStoragePolicyArtifact {
            id: policy_id.clone(),
            semantic_version: 1,
            artifact: crucible_engine::model::StoragePolicyArtifactKind::NinePVisibility(
                crucible_engine::model::StoragePolicyNinePVisibility {
                    scope: crucible_engine::model::StoragePolicyNinePVisibilityScope::Global,
                    atomic_metadata_and_data: true,
                    data_visibility_lag_nanos: None,
                    retain_deleted_objects: false,
                },
            ),
        },
    ];
    let mut topology = crucible_engine::model::WorldFaultTopology {
        storage_policy_artifacts,
        ..crucible_engine::model::WorldFaultTopology::default()
    };
    topology
        .storage_policy_artifacts
        .sort_by(|left, right| left.id.cmp(&right.id));
    let world = World::from_nodes(Vec::new())
        .unwrap_or_else(|error| panic!("empty test world should build: {error}"))
        .with_fault_topology(topology)
        .unwrap_or_else(|error| panic!("test 9p policy world should validate: {error}"));
    let target = ResolvedFaultTarget::NinePDevice {
        device: ContentHash::from_bytes(b"ninep-device"),
    };
    let nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        FaultSignalPlan::empty(),
        None,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"ninep-coordinator-runtime"),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("test production fault runtime should build: {error}"));
    let coordinator = ProductionNinepFaultCoordinator {
        runtime: Arc::new(Mutex::new(runtime)),
        cursor: Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        observations: Arc::new(Mutex::new(ProductionFaultObservationJournal::default())),
        world,
        owner: NodeId {
            name: String::from("io-probe"),
        },
        target: target.clone(),
        resource_limits: FaultResourceLimits::compiled_maximum(),
    };

    let request = NinepRequestOpportunity {
        identity: crucible_device::NinepRequestIdentity {
            request_icount: 10,
            transport_sequence: 3,
            tag: 7,
            digest: *blake3::hash(b"ninep-causal-request").as_bytes(),
        },
        request_icount: 10,
        operation: NinepOperation::Read,
        frame: Vec::new(),
    };
    let result_action = ResolvedBindingAction {
        kind: crucible_engine::model::BindingActionKind::Apply,
        binding: FaultObjectId::parse(String::from("ninep-result"))
            .unwrap_or_else(|error| panic!("test binding should parse: {error}")),
        target: target.clone(),
        phase: FaultPhase::Resolve,
        effect: Arc::new(
            crucible_engine::model::EffectRequest::new(
                crucible_engine::model::EFFECT_SEMANTIC_VERSION,
                crucible_engine::model::EffectLifetime::Opportunity,
                EffectSpecification::Storage(StorageEffectSpecification::NinePResult {
                    operations: crucible_engine::model::OperationSet::new(vec![
                        FaultOperation::StorageRead,
                    ])
                    .unwrap_or_else(|error| panic!("test operation set should validate: {error}")),
                    kind: crucible_engine::model::NinePResultKind::Stale,
                    errno: None,
                    version: Some(object_id.clone()),
                    object: None,
                }),
            )
            .unwrap_or_else(|error| panic!("test 9p result effect should validate: {error}")),
        ),
        mapping_output: Arc::new(crucible_engine::model::ResolvedMappingOutput::Activation {
            active: true,
        }),
        mapped_digest: ContentHash::from_bytes(b"ninep-result-mapping"),
        transition_sequence: 1,
        opportunity: None,
        coordinate: FaultCoordinate {
            virtual_ticks: 10,
            retired_instructions: None,
        },
        cause: crucible_engine::model::BindingActionCause::Signal,
        expected_precondition: None,
    };
    let selected = coordinator
        .resolve_result(&request, std::slice::from_ref(&result_action))
        .unwrap_or_else(|error| panic!("production 9p result should resolve: {error}"));
    let NinepResultDirective::Stale(stale) = selected else {
        panic!("stale 9p result must select the declared retained object");
    };
    assert_eq!(stale.path, "/stale");
    assert_eq!(stale.version, 7);
    assert_eq!(stale.data, b"retained-version");

    let visibility_action = ResolvedBindingAction {
        kind: crucible_engine::model::BindingActionKind::UpsertPersistent,
        binding: FaultObjectId::parse(String::from("ninep-visibility"))
            .unwrap_or_else(|error| panic!("test binding should parse: {error}")),
        target,
        phase: FaultPhase::Persist,
        effect: Arc::new(
            crucible_engine::model::EffectRequest::new(
                crucible_engine::model::EFFECT_SEMANTIC_VERSION,
                crucible_engine::model::EffectLifetime::StateMachine,
                EffectSpecification::Storage(StorageEffectSpecification::NinePVisibility {
                    update: object_id,
                    delay_nanos: Some(
                        crucible_engine::model::PositiveU64::new("delay_nanos", 1).unwrap_or_else(
                            |error| panic!("test visibility delay should validate: {error}"),
                        ),
                    ),
                    visibility_event: None,
                    visibility_policy: policy_id,
                }),
            )
            .unwrap_or_else(|error| panic!("test 9p visibility effect should validate: {error}")),
        ),
        mapping_output: Arc::new(crucible_engine::model::ResolvedMappingOutput::Activation {
            active: true,
        }),
        mapped_digest: ContentHash::from_bytes(b"ninep-visibility-mapping"),
        transition_sequence: 1,
        opportunity: None,
        coordinate: FaultCoordinate {
            virtual_ticks: 7,
            retired_instructions: None,
        },
        cause: crucible_engine::model::BindingActionCause::Signal,
        expected_precondition: None,
    };
    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )
    .unwrap_or_else(|error| panic!("test shared region should allocate: {error}"));
    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("test shared region should encode: {error}"));
    let mut file = tempfile::tempfile()
        .unwrap_or_else(|error| panic!("test shared region file should create: {error}"));
    file.set_len(layout.region_size)
        .unwrap_or_else(|error| panic!("test shared region should size: {error}"));
    file.write_all(&bytes)
        .unwrap_or_else(|error| panic!("test shared region should initialize: {error}"));
    let mut servicer = mapped_ninep_test_servicer(file.as_fd(), layout.region_size)
        .unwrap_or_else(|error| panic!("test production 9p servicer should map: {error}"));
    let observations = coordinator
        .apply_visibility(&mut servicer, std::slice::from_ref(&visibility_action))
        .unwrap_or_else(|error| panic!("production 9p visibility should apply: {error}"));
    assert_eq!(observations.len(), 1);
    assert_eq!(servicer.visibility_state().committed_frontier(), 1);
    assert_eq!(servicer.visibility_state().visible_frontier(0), (0, 0));
    // The authored 1 ns delay preserves the action's 7 ps phase.
    servicer
        .advance_visibility(1_006, &std::collections::BTreeMap::new())
        .unwrap_or_else(|error| panic!("pre-release visibility should advance: {error}"));
    assert_eq!(servicer.visibility_state().visible_frontier(0), (0, 0));
    servicer
        .advance_visibility(1_007, &std::collections::BTreeMap::new())
        .unwrap_or_else(|error| panic!("release visibility should advance: {error}"));
    assert_eq!(servicer.visibility_state().visible_frontier(0), (1, 1));

    record_production_effect_rows(
        &[
            crucible_engine::model::EffectKind::NinePResult,
            crucible_engine::model::EffectKind::NinePVisibility,
        ],
        "ninep-result-and-visibility-production-coordinator",
        "stale-object+committed-frontier+delayed-visible-frontier",
    );
}

#[test]
fn observation_journal_drains_io_completions_in_canonical_order_and_retains_future() {
    let mut journal = ProductionFaultObservationJournal::default();
    let empty_json = serde_json::to_string(&journal)
        .unwrap_or_else(|error| panic!("empty journal should serialize: {error}"));
    assert!(!empty_json.contains("io_completions"));

    let curl = NodeId {
        name: String::from("curl"),
    };
    let io_probe = NodeId {
        name: String::from("io-probe"),
    };
    journal
        .append_io_completions([
            PendingIoCompletion {
                completion_ticks: 900,
                node: io_probe.clone(),
                kind: crucible_engine::IoEventKind::NineP,
            },
            PendingIoCompletion {
                completion_ticks: 400,
                node: io_probe.clone(),
                kind: crucible_engine::IoEventKind::NineP,
            },
            PendingIoCompletion {
                completion_ticks: 400,
                node: curl.clone(),
                kind: crucible_engine::IoEventKind::Any,
            },
        ])
        .unwrap_or_else(|error| panic!("I/O completions should append: {error}"));

    let encoded = serde_json::to_vec(&journal)
        .unwrap_or_else(|error| panic!("journal with pending I/O should serialize: {error}"));
    let mut restored: ProductionFaultObservationJournal = serde_json::from_slice(&encoded)
        .unwrap_or_else(|error| panic!("journal with pending I/O should deserialize: {error}"));

    let boundary = VirtualTime { ticks: 500 };
    let drained = restored.drain_ready_io_completions(boundary);
    assert_eq!(
        drained,
        vec![
            ObservableEvent::io_completion(
                boundary,
                curl,
                crucible_engine::IoEventKind::Any,
                Vec::new(),
            ),
            ObservableEvent::io_completion(
                boundary,
                io_probe.clone(),
                crucible_engine::IoEventKind::NineP,
                Vec::new(),
            ),
        ]
    );
    assert_eq!(
        restored.io_completion_snapshot(),
        vec![PendingIoCompletion {
            completion_ticks: 900,
            node: io_probe.clone(),
            kind: crucible_engine::IoEventKind::NineP,
        }]
    );

    let later = VirtualTime { ticks: 1_000 };
    assert_eq!(
        restored.drain_ready_io_completions(later),
        vec![ObservableEvent::io_completion(
            later,
            io_probe,
            crucible_engine::IoEventKind::NineP,
            Vec::new(),
        )]
    );
    assert!(restored.io_completion_snapshot().is_empty());
}

#[test]
fn production_block_coordinator_emits_io_completion_on_delivery() {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    let mut allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )
    .unwrap_or_else(|error| panic!("block test region should allocate: {error}"));
    let request = BlockRequest::read(7, 0, 512);
    let request_bytes = request
        .encode()
        .unwrap_or_else(|error| panic!("block read request should encode: {error}"));
    let frame = crucible_qemu_shmem::FrameEntry::new(10, 0, 0, &request_bytes)
        .unwrap_or_else(|error| panic!("block request frame should build: {error}"));
    allocation
        .enqueue_directed_frame(0, crucible_qemu_shmem::SLOT_BLK_IO as u32, &frame)
        .unwrap_or_else(|error| panic!("block request frame should enqueue: {error}"));
    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("block test region should encode: {error}"));
    let mut file = tempfile::tempfile()
        .unwrap_or_else(|error| panic!("block test region file should create: {error}"));
    file.set_len(layout.region_size)
        .unwrap_or_else(|error| panic!("block test region should size: {error}"));
    file.write_all(&bytes)
        .unwrap_or_else(|error| panic!("block test region should initialize: {error}"));

    let mut servicer =
        QemuLiveBlockIoServicer::from_shmem_fd(file.as_fd(), layout.region_size, 0, 4096)
            .unwrap_or_else(|error| panic!("block servicer should map: {error}"));
    servicer
        .configure_storage_faults(BlockDurabilityConfig::write_through(4096), true)
        .unwrap_or_else(|error| panic!("block durability should configure: {error}"));

    let owner = NodeId {
        name: String::from("curl"),
    };
    let vm = crucible_engine::WorldNode {
        id: owner.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: 64,
        cmdline: String::new(),
        ready_point: crucible_engine::ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: crucible_engine::WhiteBoxPolicy::Disabled,
        smp_vcpus: crucible_engine::NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    };
    let block = crucible_engine::WorldIoNode::block(
        NodeId {
            name: String::from("probe-block"),
        },
        owner.clone(),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(&[0_u8; 4096])),
        4096,
        crucible_engine::WorldBlockLatency::new(1_000, 1_000, 1_000, 1_000, 1),
    );
    let target = ResolvedFaultTarget::BlockDevice {
        device: block.fault_target_hash(),
    };
    let topology = crucible_engine::model::WorldFaultTopology {
        storage_devices: vec![crucible_engine::model::WorldStorageFaultDevice {
            id: crucible_engine::model::SignalId::parse("probe-block-contract")
                .unwrap_or_else(|error| panic!("storage contract ID should parse: {error}")),
            device: crucible_engine::model::SignalId::parse("probe-block")
                .unwrap_or_else(|error| panic!("storage device ID should parse: {error}")),
            kind: crucible_engine::model::WorldStorageKind::Block,
            persistence: crucible_engine::model::WorldStoragePersistence {
                logical_block_bytes: 512,
                physical_sector_bytes: 4096,
                atomic_write_bytes: 512,
                length_bytes: 4096,
                discard_granularity_bytes: 4096,
                maximum_request_bytes: 4096,
                volatile_cache_bytes: 4096,
                controller_buffer_bytes: 0,
                flush_semantics: crucible_engine::model::WorldFlushSemantics::WritebackBarrier,
                discard_semantics: crucible_engine::model::WorldDiscardSemantics::DeterministicZero,
                completion_durability:
                    crucible_engine::model::WorldCompletionDurability::VolatileCacheAccepted,
                cache_entries: 64,
                controller_entries: 0,
                persistence_dependencies: 64,
                retained_versions_per_interval: 4,
            },
            media: crucible_engine::model::WorldStorageMedia::Ram { page_bytes: 4096 },
            fault_domains: Vec::new(),
        }],
        ..crucible_engine::model::WorldFaultTopology::default()
    };
    let world = World::from_node_defs_and_links(
        vec![
            crucible_engine::WorldNodeDef::Vm(vm),
            crucible_engine::WorldNodeDef::Io(block),
        ],
        Vec::new(),
    )
    .unwrap_or_else(|error| panic!("block test world should build: {error}"))
    .with_fault_topology(topology)
    .unwrap_or_else(|error| panic!("block test fault topology should validate: {error}"));
    let nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        FaultSignalPlan::empty(),
        None,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"block-coordinator-io-completion"),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("fault runtime should build: {error}"));
    let observations = Arc::new(Mutex::new(ProductionFaultObservationJournal::default()));
    let mut coordinator = ProductionBlockFaultCoordinator::new(
        Arc::new(Mutex::new(runtime)),
        Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        Arc::clone(&observations),
        Arc::new(Mutex::new(BTreeMap::new())),
        world,
        owner.clone(),
        target,
        &FaultSignalPlan::empty(),
        ContentHash::from_bytes(b"block-coordinator-seed"),
    );

    let intake = coordinator
        .service_block_io(&mut servicer, 10)
        .unwrap_or_else(|error| panic!("block intake should succeed: {error}"));
    assert_eq!(intake.processed, 1);
    let completion_tick = intake
        .next_completion_icount
        .unwrap_or_else(|| panic!("block intake should schedule a completion tick"));
    let delivery = coordinator
        .service_block_io(&mut servicer, completion_tick)
        .unwrap_or_else(|error| panic!("block delivery should succeed: {error}"));
    assert_eq!(delivery.delivered, 1);

    let drained = observations
        .lock()
        .unwrap_or_else(|error| panic!("observation lock should remain usable: {error}"))
        .drain_ready_io_completions(VirtualTime {
            ticks: completion_tick,
        });
    assert_eq!(
        drained,
        vec![ObservableEvent::io_completion(
            VirtualTime {
                ticks: completion_tick,
            },
            owner,
            crucible_engine::IoEventKind::Any,
            Vec::new(),
        )]
    );
}

#[test]
fn production_ninep_coordinator_emits_io_completion_on_delivery() {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    let mut allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )
    .unwrap_or_else(|error| panic!("9p test region should allocate: {error}"));
    let tversion: [u8; 21] = [
        21, 0, 0, 0, 100, 1, 0, 0, 32, 0, 0, 8, 0, b'9', b'P', b'2', b'0', b'0', b'0', b'.', b'L',
    ];
    let frame = crucible_qemu_shmem::FrameEntry::new(10, 0, 0, &tversion)
        .unwrap_or_else(|error| panic!("9p request frame should build: {error}"));
    allocation
        .enqueue_directed_frame(0, crucible_qemu_shmem::SLOT_9P_IO as u32, &frame)
        .unwrap_or_else(|error| panic!("9p request frame should enqueue: {error}"));
    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("9p test region should encode: {error}"));
    let mut file = tempfile::tempfile()
        .unwrap_or_else(|error| panic!("9p test region file should create: {error}"));
    file.set_len(layout.region_size)
        .unwrap_or_else(|error| panic!("9p test region should size: {error}"));
    file.write_all(&bytes)
        .unwrap_or_else(|error| panic!("9p test region should initialize: {error}"));

    let mut servicer = mapped_ninep_test_servicer(file.as_fd(), layout.region_size)
        .unwrap_or_else(|error| panic!("9p servicer should map: {error}"));
    let owner = NodeId {
        name: String::from("io-probe"),
    };
    let target = ResolvedFaultTarget::NinePDevice {
        device: ContentHash::from_bytes(b"probe-ninep"),
    };
    let world = World::from_nodes(Vec::new())
        .unwrap_or_else(|error| panic!("empty world should build: {error}"));
    let nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        FaultSignalPlan::empty(),
        None,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"ninep-coordinator-io-completion"),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("fault runtime should build: {error}"));
    let observations = Arc::new(Mutex::new(ProductionFaultObservationJournal::default()));
    let mut coordinator = ProductionNinepFaultCoordinator::new(
        Arc::new(Mutex::new(runtime)),
        Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        Arc::clone(&observations),
        world,
        owner.clone(),
        target,
        FaultResourceLimits::compiled_maximum(),
    );

    let intake = coordinator
        .service_ninep_io(&mut servicer, 10)
        .unwrap_or_else(|error| panic!("9p intake should succeed: {error}"));
    assert_eq!(intake.processed, 1);
    let completion_tick = intake
        .next_completion_icount
        .unwrap_or_else(|| panic!("9p intake should schedule a completion tick"));
    let delivery = coordinator
        .service_ninep_io(&mut servicer, completion_tick)
        .unwrap_or_else(|error| panic!("9p delivery should succeed: {error}"));
    assert_eq!(delivery.delivered, 1);

    let drained = observations
        .lock()
        .unwrap_or_else(|error| panic!("observation lock should remain usable: {error}"))
        .drain_ready_io_completions(VirtualTime {
            ticks: completion_tick,
        });
    assert_eq!(
        drained,
        vec![ObservableEvent::io_completion(
            VirtualTime {
                ticks: completion_tick,
            },
            owner,
            crucible_engine::IoEventKind::NineP,
            Vec::new(),
        )]
    );
}
