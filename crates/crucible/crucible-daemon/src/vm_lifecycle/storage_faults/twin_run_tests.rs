//! Adversarial host-poll-skew and worker-delay twin-run tests for coordinated block I/O.
//!
//! Exercises pipelined multi-request block batches (both zero-latency `L = 0`
//! and differentiated non-zero latency `D1 < D2`) with an active storage fault
//! program bound across `Admit`, `Queue`, `Resolve`, `Persist`, and `Deliver`.
//!
//! Under opposite host schedules — an up-to-date `NodeSlot.current_icount`
//! versus a stale `NodeSlot.current_icount` (`< request_icount`) with delayed
//! worker passes — every twin run must produce:
//! - bit-exact equality of the recorded [`ResolvedEffectTrace`],
//! - passing [`FaultReplayMode::RecomputedCause`] cross-replay,
//! - identical guest response ring bytes, and
//! - valid [`FormalTraceEvent::StorageOpportunityEvaluated`] and
//!   [`FormalTraceEvent::DiskOpObserved`] formal traces accepted by both the
//!   in-process checker and `crucible-model check-trace fault-signal`.

use std::collections::BTreeMap;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crucible_device::BlockLatency;
use crucible_device::block::{BlockDurabilityConfig, BlockRequest};
use crucible_engine::formal_trace::{
    FormalEventSink, FormalTraceEvent, TraceChannel, VecFormalEventSink,
};
use crucible_engine::model::{
    BindingMapping, BindingObservabilityPolicy, BindingSampling, BindingSearchPolicy, BoundedCount,
    ContentHash, CountLimit, EFFECT_SEMANTIC_VERSION, EffectLifetime, EffectRequest,
    EffectSpecification, EvaluatedSignal, FaultBinding, FaultObjectId, FaultOperation, FaultPhase,
    FaultReplayMode, FaultResourceLimits, FaultSignalPlan, FaultTargetKind, InverseCdfTable,
    MappedEffectParameter, OperationSet, OpportunityFilter, PositiveU64, ResolvedEffectTrace,
    ResolvedFaultTarget, ResolvedTargetSet, SampleObservation, SignalBoundarySnapshot,
    SignalChoiceContext, SignalCoordinate, SignalDomain, SignalEvaluationError, SignalId,
    SignalNode, SignalNodeKind, SignalProgram, SignalResourceLimits, SignalShape,
    SignalSourceSpecification, SignalUnit, SignalValue, SignalValueType, StorageAvailabilityState,
    StorageEffectSpecification, StoragePolicyArtifactKind, StoragePolicyQueueDiscipline,
    StoragePolicyResult, StoragePolicyService, StoragePolicyServiceClass, StoragePolicyTypedResult,
    StorageTransitionPolicy, StorageWriteDispositionKind, TargetSelector, World,
    WorldStoragePolicyArtifact,
};
use crucible_qemu_host::{
    ProductionFaultRuntime, QemuBlockFaultCoordinator, QemuHostIoRuntime, QemuLiveBlockIoServicer,
    QemuLiveHostIoRuntime, QemuNodeSet,
};

use super::*;

struct TwinRunFixture {
    world: World,
    owner: NodeId,
    target: ResolvedFaultTarget,
    signal_plan: FaultSignalPlan,
    seed: ContentHash,
}

struct TwinRunOutcome {
    trace: ResolvedEffectTrace,
    formal_events: Vec<FormalTraceEvent>,
    response_frames: Vec<Vec<u8>>,
}

struct EmptySignalArtifacts;

impl crucible_engine::model::SignalArtifactProvider for EmptySignalArtifacts {
    fn inverse_cdf_table(
        &self,
        hash: &ContentHash,
    ) -> Result<InverseCdfTable, SignalEvaluationError> {
        Err(SignalEvaluationError::ArtifactContentMismatch(*hash))
    }

    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        _source: &SignalSourceSpecification,
        _coordinate: &SignalCoordinate,
        _same_coordinate_sequence: u64,
        _choice: &SignalChoiceContext,
        _inputs: &[EvaluatedSignal],
        _limits: FaultResourceLimits,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        Err(SignalEvaluationError::ArtifactSourceRequired(
            node.id.clone(),
        ))
    }
}

fn build_active_storage_fault_fixture(with_queue_service: bool) -> TwinRunFixture {
    let owner = NodeId {
        name: String::from("storage-node"),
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
            name: String::from("twin-block"),
        },
        owner.clone(),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(&[0_u8; 4096])),
        4096,
        crucible_engine::WorldBlockLatency::new(0, 0, 0, 0, 1),
    );
    let target = ResolvedFaultTarget::BlockDevice {
        device: block.fault_target_hash(),
    };

    let service_policy_id = FaultObjectId::parse("twin-service-policy")
        .unwrap_or_else(|error| panic!("service policy id should parse: {error}"));
    let ok_status_id = FaultObjectId::parse("twin-ok-status")
        .unwrap_or_else(|error| panic!("status policy id should parse: {error}"));

    let all_ops = OperationSet::new(vec![
        FaultOperation::StorageRead,
        FaultOperation::StorageWrite,
        FaultOperation::StorageFlush,
    ])
    .unwrap_or_else(|error| panic!("operation set should validate: {error}"));

    let topology = crucible_engine::model::WorldFaultTopology {
        storage_devices: vec![crucible_engine::model::WorldStorageFaultDevice {
            id: SignalId::parse("twin-block-contract")
                .unwrap_or_else(|error| panic!("storage contract ID should parse: {error}")),
            device: SignalId::parse("twin-block")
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
        storage_policy_artifacts: vec![
            WorldStoragePolicyArtifact {
                id: ok_status_id.clone(),
                semantic_version: 1,
                artifact: StoragePolicyArtifactKind::TypedResult(StoragePolicyTypedResult::Block {
                    result: StoragePolicyResult::Success,
                }),
            },
            WorldStoragePolicyArtifact {
                id: service_policy_id.clone(),
                semantic_version: 1,
                artifact: StoragePolicyArtifactKind::Service(StoragePolicyService {
                    discipline: StoragePolicyQueueDiscipline::Fifo,
                    classes: vec![StoragePolicyServiceClass {
                        class: FaultObjectId::parse("foreground")
                            .unwrap_or_else(|error| panic!("class id should parse: {error}")),
                        operations: all_ops.clone(),
                        priority: 0,
                        weight: PositiveU64::new("weight", 1)
                            .unwrap_or_else(|error| panic!("weight should validate: {error}")),
                    }],
                    rebuild_shares_service: false,
                }),
            },
        ],
        ..crucible_engine::model::WorldFaultTopology::default()
    };

    let world = World::from_node_defs_and_links(
        vec![
            crucible_engine::WorldNodeDef::Vm(vm),
            crucible_engine::WorldNodeDef::Io(block),
        ],
        Vec::new(),
    )
    .unwrap_or_else(|error| panic!("twin-run world should build: {error}"))
    .with_fault_topology(topology)
    .unwrap_or_else(|error| panic!("twin-run topology should validate: {error}"));

    let active_id =
        SignalId::parse("active").unwrap_or_else(|error| panic!("signal id should parse: {error}"));
    let zero_delay_id = SignalId::parse("zero-delay")
        .unwrap_or_else(|error| panic!("delay signal id should parse: {error}"));
    let always_prob_id = SignalId::parse("always-prob")
        .unwrap_or_else(|error| panic!("prob signal id should parse: {error}"));

    let bool_shape = SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
        .unwrap_or_else(|error| panic!("bool shape should validate: {error}"));
    let delay_shape = SignalShape::new(
        SignalValueType::DurationNanos,
        SignalUnit::VirtualNanoseconds,
        0,
    )
    .unwrap_or_else(|error| panic!("delay shape should validate: {error}"));
    let prob_shape = SignalShape::new(
        SignalValueType::ProbabilityMillionths,
        SignalUnit::ProbabilityMillionths,
        0,
    )
    .unwrap_or_else(|error| panic!("prob shape should validate: {error}"));

    let program = SignalProgram::new(
        vec![
            SignalNode {
                id: active_id.clone(),
                domain: SignalDomain::VirtualTime,
                output: bool_shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Constant {
                    value: SignalValue::Bool(true),
                },
            },
            SignalNode {
                id: zero_delay_id.clone(),
                domain: SignalDomain::VirtualTime,
                output: delay_shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Constant {
                    value: SignalValue::DurationNanos(0),
                },
            },
            SignalNode {
                id: always_prob_id.clone(),
                domain: SignalDomain::VirtualTime,
                output: prob_shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Constant {
                    value: SignalValue::ProbabilityMillionths(1_000_000),
                },
            },
        ],
        vec![
            active_id.clone(),
            zero_delay_id.clone(),
            always_prob_id.clone(),
        ],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("signal program should build: {error}"));

    let target_set = ResolvedTargetSet::new(vec![target.clone()], false)
        .unwrap_or_else(|error| panic!("target set should validate: {error}"));
    let obs = BindingObservabilityPolicy {
        samples: SampleObservation::ChangesAndEffects,
        record_inactive_opportunities: false,
        retain_mapped_values: true,
    };

    let make_persistent_binding = |name: &str, phase: FaultPhase, effect: EffectRequest| {
        FaultBinding::new(
            FaultObjectId::parse(name)
                .unwrap_or_else(|error| panic!("binding id `{name}` should parse: {error}")),
            vec![active_id.clone()],
            BindingSampling::AtBoundary,
            BindingMapping::ActiveWhenTrue { invert: false },
            TargetSelector::Exact(target_set.clone()),
            [phase].into_iter().collect(),
            effect,
            None,
            BindingSearchPolicy::Fixed,
            obs,
            &program,
        )
        .unwrap_or_else(|error| panic!("binding `{name}` should build: {error}"))
    };

    let make_opportunity_binding = |name: &str,
                                    signal_id: SignalId,
                                    mapping: BindingMapping,
                                    phase: FaultPhase,
                                    ops: Vec<FaultOperation>,
                                    effect: EffectRequest| {
        let phases = [phase]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let filter = OpportunityFilter {
            adapter: crucible_engine::model::FaultAdapter::Storage,
            target_kinds: [FaultTargetKind::BlockDevice].into_iter().collect(),
            operations: OperationSet::new(ops)
                .unwrap_or_else(|error| panic!("opportunity filter ops should validate: {error}")),
            phases: phases.clone(),
        };
        FaultBinding::new(
            FaultObjectId::parse(name)
                .unwrap_or_else(|error| panic!("binding id `{name}` should parse: {error}")),
            vec![signal_id],
            BindingSampling::AtOpportunity,
            mapping,
            TargetSelector::Exact(target_set.clone()),
            phases,
            effect,
            Some(filter),
            BindingSearchPolicy::Fixed,
            obs,
            &program,
        )
        .unwrap_or_else(|error| panic!("binding `{name}` should build: {error}"))
    };

    let admit_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Storage(StorageEffectSpecification::Availability {
            state: StorageAvailabilityState::Online,
            reconnect_policy: StorageTransitionPolicy::Preserve,
        }),
    )
    .unwrap_or_else(|error| panic!("admit effect should validate: {error}"));

    let queue_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Storage(StorageEffectSpecification::Service {
            bytes_per_second: PositiveU64::new("bytes_per_second", 1_000_000_000_000)
                .unwrap_or_else(|error| panic!("bytes_per_second should validate: {error}")),
            iops: None,
            queue_depth: BoundedCount::new(CountLimit::QueueEntries, 64)
                .unwrap_or_else(|error| panic!("queue_depth should validate: {error}")),
            service_policy: service_policy_id,
        }),
    )
    .unwrap_or_else(|error| panic!("queue effect should validate: {error}"));

    let resolve_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Storage(StorageEffectSpecification::Latency {
            operations: all_ops.clone(),
            extra_nanos: 0,
            jitter_nanos: 0,
        }),
    )
    .unwrap_or_else(|error| panic!("resolve effect should validate: {error}"));

    let persist_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Storage(StorageEffectSpecification::WriteDisposition {
            disposition: StorageWriteDispositionKind::Apply,
            acknowledged_status: ok_status_id,
        }),
    )
    .unwrap_or_else(|error| panic!("persist effect should validate: {error}"));

    let deliver_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Storage(StorageEffectSpecification::Latency {
            operations: all_ops,
            extra_nanos: 0,
            jitter_nanos: 0,
        }),
    )
    .unwrap_or_else(|error| panic!("deliver effect should validate: {error}"));

    let mut bindings = vec![
        make_persistent_binding("storage-admit", FaultPhase::Admit, admit_effect),
        make_opportunity_binding(
            "storage-resolve",
            zero_delay_id.clone(),
            BindingMapping::MapParameter {
                parameter: MappedEffectParameter::DurationNanos,
            },
            FaultPhase::Resolve,
            vec![
                FaultOperation::StorageRead,
                FaultOperation::StorageWrite,
                FaultOperation::StorageFlush,
            ],
            resolve_effect,
        ),
        make_opportunity_binding(
            "storage-persist",
            always_prob_id,
            BindingMapping::Hazard,
            FaultPhase::Persist,
            vec![FaultOperation::StorageWrite],
            persist_effect,
        ),
        make_opportunity_binding(
            "storage-deliver",
            zero_delay_id,
            BindingMapping::MapParameter {
                parameter: MappedEffectParameter::DurationNanos,
            },
            FaultPhase::Deliver,
            vec![
                FaultOperation::StorageRead,
                FaultOperation::StorageWrite,
                FaultOperation::StorageFlush,
            ],
            deliver_effect,
        ),
    ];
    if with_queue_service {
        bindings.push(make_persistent_binding(
            "storage-queue",
            FaultPhase::Queue,
            queue_effect,
        ));
    }

    let signal_plan = FaultSignalPlan::new(vec![program], bindings, FaultResourceLimits::default())
        .unwrap_or_else(|error| panic!("signal plan should validate: {error}"));

    TwinRunFixture {
        world,
        owner,
        target,
        signal_plan,
        seed: ContentHash::from_bytes(b"storage-twin-run-seed"),
    }
}

fn create_region_with_requests(requests: &[(u64, BlockRequest)]) -> (tempfile::NamedTempFile, u64) {
    let capacity = requests.len().next_power_of_two().max(8) as u32;
    let mut allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, capacity),
    )
    .unwrap_or_else(|error| panic!("shmem region should allocate: {error}"));

    for (index, (request_icount, request)) in requests.iter().enumerate() {
        let encoded = request
            .encode()
            .unwrap_or_else(|error| panic!("block request {index} should encode: {error}"));
        let frame = crucible_qemu_shmem::FrameEntry::new(
            *request_icount,
            0,
            u32::try_from(index).unwrap_or(0),
            &encoded,
        )
        .unwrap_or_else(|error| panic!("block frame {index} should build: {error}"));
        allocation
            .enqueue_directed_frame(0, crucible_qemu_shmem::SLOT_BLK_IO as u32, &frame)
            .unwrap_or_else(|error| panic!("block frame {index} should enqueue: {error}"));
    }

    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("shmem region should encode: {error}"));
    let mut file = tempfile::NamedTempFile::new()
        .unwrap_or_else(|error| panic!("shmem tempfile should create: {error}"));
    file.as_file()
        .set_len(layout.region_size)
        .unwrap_or_else(|error| panic!("shmem tempfile should size: {error}"));
    file.as_file_mut()
        .write_all(&bytes)
        .unwrap_or_else(|error| panic!("shmem tempfile should initialize: {error}"));
    (file, layout.region_size)
}

fn drain_response_frames(file: &std::fs::File, region_len: u64) -> Vec<Vec<u8>> {
    let mut region = crucible_qemu_shmem::mmap_setup_region(file.as_fd(), region_len)
        .unwrap_or_else(|error| panic!("response region should map: {error}"));
    let pair = region
        .node_directed_ring_pair_mut(
            0,
            0,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            0,
        )
        .unwrap_or_else(|error| panic!("response ring pair should borrow: {error}"));
    let mut frames = Vec::new();
    while let Some(frame) = pair
        .second
        .header
        .dequeue(pair.second.entries)
        .unwrap_or_else(|error| panic!("response frame should dequeue: {error}"))
    {
        let payload = frame
            .payload()
            .unwrap_or_else(|error| panic!("response payload should decode: {error}"));
        frames.push(payload.to_vec());
    }
    frames
}

fn test_block_durability_config() -> BlockDurabilityConfig {
    let mut config = BlockDurabilityConfig::write_through(4096);
    config.atomic_write_bytes = 512;
    config
}

fn run_coordinated_schedule(
    fixture: &TwinRunFixture,
    latency: BlockLatency,
    requests: &[(u64, BlockRequest)],
    poll_schedule: &[u64],
    replay_trace: Option<ResolvedEffectTrace>,
) -> TwinRunOutcome {
    let (file, region_len) = create_region_with_requests(requests);
    let mut servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        file.as_file().as_fd(),
        region_len,
        0,
        BaseImage::new(vec![0_u8; 4096]),
        latency,
    )
    .unwrap_or_else(|error| panic!("block servicer should map: {error}"));
    servicer
        .configure_storage_faults(test_block_durability_config(), true)
        .unwrap_or_else(|error| panic!("block durability should configure: {error}"));

    let formal_sink = Arc::new(VecFormalEventSink::all());
    let sink_dyn: Arc<dyn FormalEventSink> = Arc::clone(&formal_sink) as Arc<dyn FormalEventSink>;

    let mut nodes = QemuNodeSet::new();
    let mut runtime = ProductionFaultRuntime::new(
        fixture.signal_plan.clone(),
        Some(Arc::new(EmptySignalArtifacts)),
        SignalBoundarySnapshot::default(),
        fixture.seed,
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("production fault runtime should build: {error}"));
    runtime.set_formal_sink(Some(Arc::clone(&sink_dyn)));
    if let Some(trace) = replay_trace {
        runtime
            .install_replay(trace)
            .unwrap_or_else(|error| panic!("replay trace should install: {error}"));
    }
    runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("initial fault boundary should evaluate: {error}"));

    let runtime = Arc::new(Mutex::new(runtime));
    let observations = Arc::new(Mutex::new(ProductionFaultObservationJournal::default()));
    let mut coordinator = ProductionBlockFaultCoordinator::new(
        Arc::clone(&runtime),
        Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        observations,
        Arc::new(Mutex::new(BTreeMap::new())),
        fixture.world.clone(),
        fixture.owner.clone(),
        fixture.target.clone(),
        &fixture.signal_plan,
        fixture.seed,
    )
    .with_formal_sink(sink_dyn);

    for &guest_icount in poll_schedule {
        coordinator
            .service_block_io(&mut servicer, guest_icount)
            .unwrap_or_else(|error| {
                panic!("coordinated block service at guest_icount={guest_icount} failed: {error}")
            });
    }

    let guard = runtime
        .lock()
        .unwrap_or_else(|error| panic!("runtime lock should remain usable: {error}"));
    if guard.recorded_effect_count() == 0 {
        panic!("active storage fault program must record effects");
    }
    if replay_trace_is_installed(&guard) {
        guard.verify_replay_exhausted().unwrap_or_else(|error| {
            panic!("RecomputedCause replay should exhaust cleanly: {error}")
        });
    }
    let trace = guard
        .recorded_trace(FaultReplayMode::RecomputedCause)
        .unwrap_or_else(|error| panic!("recorded trace should extract: {error}"));
    drop(guard);

    let response_frames = drain_response_frames(file.as_file(), region_len);
    assert_eq!(
        response_frames.len(),
        requests.len(),
        "every pipelined request must deliver a response"
    );

    TwinRunOutcome {
        trace,
        formal_events: formal_sink.snapshot(),
        response_frames,
    }
}

fn replay_trace_is_installed(runtime: &ProductionFaultRuntime) -> bool {
    runtime.verify_replay_exhausted().is_ok()
        || !matches!(
            runtime.verify_replay_exhausted(),
            Err(crucible_qemu_host::ProductionFaultRuntimeError::Execution(
                crucible_engine::model::FaultExecutionError::Runtime(
                    crucible_engine::model::FaultRuntimeError::InvalidReplayTrace
                )
            ))
        )
}

fn assert_storage_formal_trace_valid(events: &[FormalTraceEvent], expected_disk_ops: usize) {
    let mut storage_events = Vec::new();
    let mut disk_ops = Vec::new();
    let mut seen_2pc_or_mirror = false;

    for event in events {
        match event {
            FormalTraceEvent::StorageOpportunityEvaluated { .. } => {
                storage_events.push(event);
            }
            FormalTraceEvent::DiskOpObserved { .. } => {
                disk_ops.push(event);
            }
            FormalTraceEvent::FaultBinding2pcTransition { .. }
            | FormalTraceEvent::FaultMirrorActionSynced { .. } => {
                seen_2pc_or_mirror = true;
            }
            _ => {}
        }
    }

    assert!(
        !storage_events.is_empty(),
        "expected StorageOpportunityEvaluated events on FAULT_SIGNAL"
    );
    assert_eq!(
        disk_ops.len(),
        expected_disk_ops,
        "expected one DiskOpObserved per delivered block request"
    );
    assert!(
        seen_2pc_or_mirror,
        "expected FaultBinding2pcTransition/FaultMirrorActionSynced from OwnedFaultExecutionRuntime"
    );

    // Verify all StorageOpportunityEvaluated invariants directly in Rust.
    let mut requests: BTreeMap<u64, (u64, u8)> = BTreeMap::new();
    for event in &storage_events {
        let FormalTraceEvent::StorageOpportunityEvaluated {
            virtual_ticks,
            request_icount,
            effective_icount,
            request_sequence,
            phase,
            opportunity_id,
            ..
        } = event
        else {
            unreachable!();
        };
        assert!(!opportunity_id.is_empty());
        assert!(
            effective_icount >= request_icount,
            "effective_icount ({effective_icount}) must be >= request_icount ({request_icount})"
        );
        assert!(
            virtual_ticks >= request_icount && virtual_ticks <= effective_icount,
            "virtual_ticks ({virtual_ticks}) out of [{request_icount}, {effective_icount}]"
        );
        let rank = match phase.as_str() {
            "admit" => 0_u8,
            "queue" => 1_u8,
            "resolve" => 2_u8,
            "persist" => 3_u8,
            "deliver" => 4_u8,
            other => panic!("unexpected storage phase `{other}`"),
        };
        if rank == 0 {
            assert_eq!(virtual_ticks, request_icount);
            requests
                .entry(*request_sequence)
                .or_insert((*request_icount, 0));
        } else {
            let (admit_tick, max_rank) =
                requests.get(request_sequence).copied().unwrap_or_else(|| {
                    panic!("phase `{phase}` without admit for seq {request_sequence}")
                });
            assert_eq!(admit_tick, *request_icount);
            assert!(
                rank >= max_rank,
                "phase regression on seq {request_sequence}"
            );
            if rank >= 2 && virtual_ticks <= request_icount {
                assert!(
                    !requests.iter().any(|(&other_seq, &(other_admit, _))| {
                        other_seq > *request_sequence && other_admit >= *virtual_ticks
                    }),
                    "equal-tick zero-latency settlement interleaved for seq {request_sequence} at tick {virtual_ticks}"
                );
            }
            requests.insert(*request_sequence, (admit_tick, max_rank.max(rank)));
        }
    }

    // Also verify the live FAULT_SIGNAL NDJSON stream against Lean `crucible-model check-trace fault-signal`
    // whenever the compiled model binary is present.
    if let Some(model_bin) = find_crucible_model_bin() {
        let mut ndjson = String::new();
        for event in events {
            if event.channel() == TraceChannel::FAULT_SIGNAL {
                let line = serde_json::to_string(event)
                    .unwrap_or_else(|error| panic!("formal event should serialize: {error}"));
                ndjson.push_str(&line);
                ndjson.push('\n');
            }
        }
        let mut child = Command::new(&model_bin)
            .args(["check-trace", "fault-signal"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {}: {error}", model_bin.display()));
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(ndjson.as_bytes())
                .unwrap_or_else(|error| panic!("write NDJSON to crucible-model: {error}"));
        }
        let output = child
            .wait_with_output()
            .unwrap_or_else(|error| panic!("wait for crucible-model: {error}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "crucible-model check-trace fault-signal rejected live storage trace: stdout={stdout} stderr={stderr}"
        );
    }
}

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.parent()?.parent()?.parent()?;
    let local = root.join("formal/crucible/.lake/build/bin/crucible-model");
    if local.is_file() {
        return Some(local);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = Path::new(&dir).join("crucible-model");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn assert_trace_covers_all_five_phases(events: &[FormalTraceEvent]) {
    let phases: std::collections::BTreeSet<&str> = events
        .iter()
        .filter_map(|event| match event {
            FormalTraceEvent::StorageOpportunityEvaluated { phase, .. } => Some(phase.as_str()),
            _ => None,
        })
        .collect();
    for expected in ["admit", "queue", "resolve", "persist", "deliver"] {
        assert!(
            phases.contains(expected),
            "expected StorageOpportunityEvaluated phase `{expected}`, observed {phases:?}"
        );
    }
}

#[test]
fn twin_run_zero_latency_pipelined_batch_matches_under_stale_snapshot_skew() {
    let fixture = build_active_storage_fault_fixture(false);
    let latency = BlockLatency::new(0, 0, 0, 0, 0);
    let requests = vec![
        (100, BlockRequest::write(1, 0, vec![0xA5; 512])),
        (100, BlockRequest::read(2, 0, 512)),
        (100, BlockRequest::flush(3)),
        (100, BlockRequest::write(4, 512, vec![0x5A; 512])),
    ];

    // Run A: up-to-date NodeSlot.current_icount (>= request_icount), immediate servicing.
    let run_a = run_coordinated_schedule(&fixture, latency, &requests, &[100, 100, 100, 100], None);

    // Run B: stale NodeSlot.current_icount (< request_icount), reproducing read-skew
    // plus redundant intermediate host polls.
    let run_b =
        run_coordinated_schedule(&fixture, latency, &requests, &[42, 75, 99, 99, 100], None);

    assert_eq!(
        run_a.trace, run_b.trace,
        "ResolvedEffectTrace must be bit-exact across up-to-date and stale-snapshot schedules"
    );
    assert_eq!(
        run_a.response_frames, run_b.response_frames,
        "guest block response frames must be byte-for-byte identical"
    );
    assert_trace_covers_all_five_phases(&run_a.formal_events);
    assert_trace_covers_all_five_phases(&run_b.formal_events);
    assert_storage_formal_trace_valid(&run_a.formal_events, requests.len());
    assert_storage_formal_trace_valid(&run_b.formal_events, requests.len());

    // Confirm Run B genuinely exercised stale guest_icount_snapshot < request_icount
    // while clamping effective_icount >= request_icount.
    assert!(run_b.formal_events.iter().any(|event| matches!(
        event,
        FormalTraceEvent::StorageOpportunityEvaluated {
            guest_icount_snapshot,
            request_icount,
            effective_icount,
            ..
        } if *guest_icount_snapshot < *request_icount && *effective_icount >= *request_icount
    )));

    // Cross-replay: Run A's recorded trace replays cleanly under Run B's stale schedule,
    // and Run B's recorded trace replays cleanly under Run A's up-to-date schedule.
    let replay_b = run_coordinated_schedule(
        &fixture,
        latency,
        &requests,
        &[42, 75, 99, 99, 100],
        Some(run_a.trace.clone()),
    );
    let replay_a = run_coordinated_schedule(
        &fixture,
        latency,
        &requests,
        &[100, 100, 100, 100],
        Some(run_b.trace),
    );
    assert_eq!(replay_a.trace, run_a.trace);
    assert_eq!(replay_b.trace, run_a.trace);
}

#[test]
fn twin_run_differentiated_latency_pipelined_batch_matches_under_stale_snapshot_skew() {
    let fixture = build_active_storage_fault_fixture(false);
    // Differentiated non-zero latency: D1 (read = 1_000 ns) < flush (3_000 ns) < D2 (write = 5_000 ns).
    let latency = BlockLatency::new(1_000, 5_000, 3_000, 1_000, 0);
    let requests = vec![
        (100, BlockRequest::write(10, 0, vec![0xCC; 512])),
        (100, BlockRequest::flush(11)),
        (100, BlockRequest::read(12, 0, 512)),
    ];

    // Run A: up-to-date admission polls followed by exact completion boundaries.
    let run_a = run_coordinated_schedule(
        &fixture,
        latency,
        &requests,
        &[100, 100, 100, 1_000_100, 3_000_100, 5_000_100],
        None,
    );

    // Run B: stale snapshots during admission (< 100) plus skewed intermediate polls
    // before and between completion horizons.
    let run_b = run_coordinated_schedule(
        &fixture,
        latency,
        &requests,
        &[
            10, 50, 99, 100, 500_000, 1_000_100, 2_000_000, 3_000_100, 5_000_100,
        ],
        None,
    );

    assert_eq!(
        run_a.trace, run_b.trace,
        "non-zero D1 < D2 pipelined ResolvedEffectTrace must be bit-exact across opposite host schedules"
    );
    assert_eq!(run_a.response_frames, run_b.response_frames);
    assert_trace_covers_all_five_phases(&run_a.formal_events);
    assert_trace_covers_all_five_phases(&run_b.formal_events);
    assert_storage_formal_trace_valid(&run_a.formal_events, requests.len());
    assert_storage_formal_trace_valid(&run_b.formal_events, requests.len());

    // Cross-replay in RecomputedCause mode across both opposite schedules.
    let replay_b = run_coordinated_schedule(
        &fixture,
        latency,
        &requests,
        &[
            10, 50, 99, 100, 500_000, 1_000_100, 2_000_000, 3_000_100, 5_000_100,
        ],
        Some(run_a.trace.clone()),
    );
    let replay_a = run_coordinated_schedule(
        &fixture,
        latency,
        &requests,
        &[100, 100, 100, 1_000_100, 3_000_100, 5_000_100],
        Some(run_b.trace),
    );
    assert_eq!(replay_a.trace, run_a.trace);
    assert_eq!(replay_b.trace, run_a.trace);
}

#[test]
fn twin_run_host_io_runtime_worker_pool_stale_slot_and_delay_matches_immediate() {
    let fixture = build_active_storage_fault_fixture(false);
    let latency = BlockLatency::new(0, 0, 0, 0, 0);
    let requests = vec![
        (100, BlockRequest::write(21, 0, vec![0x33; 512])),
        (100, BlockRequest::read(22, 0, 512)),
    ];

    let run_with_host_io = |initial_slot_icount: u64, poll_delay: Duration| -> TwinRunOutcome {
        let (file, region_len) = create_region_with_requests(&requests);
        let wake_file = tempfile::tempfile()
            .unwrap_or_else(|error| panic!("wake tempfile should create: {error}"));

        // Stamp the NodeSlot's current_icount before the runtime polls it.
        {
            let region = crucible_qemu_shmem::mmap_setup_region(file.as_file().as_fd(), region_len)
                .unwrap_or_else(|error| panic!("slot region should map: {error}"));
            let slot = region
                .node_slot(0)
                .unwrap_or_else(|error| panic!("node slot should borrow: {error}"));
            let ceiling = crucible_qemu_shmem::authorize_advance_ceiling(0, 10_000, None)
                .unwrap_or_else(|error| panic!("advance ceiling should authorize: {error}"));
            slot.publish_scheduler_advance(
                ceiling,
                crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
            )
            .unwrap_or_else(|error| panic!("scheduler advance should publish: {error}"));
            slot.publish_reached_icount(initial_slot_icount)
                .unwrap_or_else(|error| panic!("reached icount should publish: {error}"));
        }

        let mut servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
            file.as_file().as_fd(),
            region_len,
            0,
            BaseImage::new(vec![0_u8; 4096]),
            latency,
        )
        .unwrap_or_else(|error| panic!("block servicer should map: {error}"));
        servicer
            .configure_storage_faults(test_block_durability_config(), true)
            .unwrap_or_else(|error| panic!("block durability should configure: {error}"));

        let formal_sink = Arc::new(VecFormalEventSink::all());
        let sink_dyn: Arc<dyn FormalEventSink> =
            Arc::clone(&formal_sink) as Arc<dyn FormalEventSink>;

        let mut nodes = QemuNodeSet::new();
        let mut fault_runtime = ProductionFaultRuntime::new(
            fixture.signal_plan.clone(),
            Some(Arc::new(EmptySignalArtifacts)),
            SignalBoundarySnapshot::default(),
            fixture.seed,
            super::super::fault_implementation::test_host_manifests(),
            &nodes,
        )
        .unwrap_or_else(|error| panic!("fault runtime should build: {error}"));
        fault_runtime.set_formal_sink(Some(Arc::clone(&sink_dyn)));
        fault_runtime
            .evaluate_boundary(
                FaultCoordinate {
                    virtual_ticks: 0,
                    retired_instructions: None,
                },
                0,
                &mut nodes,
            )
            .unwrap_or_else(|error| panic!("initial fault boundary should evaluate: {error}"));
        let fault_runtime = Arc::new(Mutex::new(fault_runtime));

        let coordinator = ProductionBlockFaultCoordinator::new(
            Arc::clone(&fault_runtime),
            Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
            Arc::new(Mutex::new(ProductionFaultObservationJournal::default())),
            Arc::new(Mutex::new(BTreeMap::new())),
            fixture.world.clone(),
            fixture.owner.clone(),
            fixture.target.clone(),
            &fixture.signal_plan,
            fixture.seed,
        )
        .with_formal_sink(Arc::clone(&sink_dyn));

        let mut host_io = QemuLiveHostIoRuntime::from_shmem_fd(
            file.as_file().as_fd(),
            wake_file.as_fd(),
            region_len,
            0,
        )
        .unwrap_or_else(|error| panic!("host io runtime should map: {error}"))
        .with_block_servicer(servicer, crucible_qemu_host::BlockIoDiagnostics::shared())
        .unwrap_or_else(|error| panic!("block servicer should attach: {error}"));
        host_io.set_formal_sink(&fixture.owner.name, Some(sink_dyn));
        host_io
            .install_block_fault_coordinator(Box::new(coordinator))
            .unwrap_or_else(|error| panic!("block coordinator should install: {error}"));

        // Drive background worker passes via await_child until all responses are delivered.
        for _ in 0..256 {
            host_io
                .await_child(
                    crucible_qemu_host::QemuAsyncWait::AdvanceCompletion,
                    Duration::from_millis(5),
                )
                .unwrap_or_else(|error| panic!("host_io await_child failed: {error}"));
            if !poll_delay.is_zero() {
                std::thread::sleep(poll_delay);
            }
            if host_io
                .block_io_diagnostics()
                .is_some_and(|diag| diag.frames_delivered >= requests.len())
            {
                break;
            }
        }

        let guard = fault_runtime
            .lock()
            .unwrap_or_else(|error| panic!("runtime lock should remain usable: {error}"));
        let trace = guard
            .recorded_trace(FaultReplayMode::RecomputedCause)
            .unwrap_or_else(|error| panic!("recorded trace should extract: {error}"));
        drop(guard);
        drop(host_io);

        let response_frames = drain_response_frames(file.as_file(), region_len);
        assert_eq!(response_frames.len(), requests.len());

        TwinRunOutcome {
            trace,
            formal_events: formal_sink.snapshot(),
            response_frames,
        }
    };

    let immediate = run_with_host_io(100, Duration::ZERO);
    let skewed_delayed = run_with_host_io(50, Duration::from_millis(2));

    assert_eq!(immediate.trace, skewed_delayed.trace);
    assert_eq!(immediate.response_frames, skewed_delayed.response_frames);
    assert_storage_formal_trace_valid(&immediate.formal_events, requests.len());
    assert_storage_formal_trace_valid(&skewed_delayed.formal_events, requests.len());
}

#[test]
fn coordinator_post_settlement_verification_fails_closed_on_unsettled_or_underclamped_state() {
    let fixture = build_active_storage_fault_fixture(false);
    let requests = vec![(100, BlockRequest::read(1, 0, 512))];
    let (file, region_len) = create_region_with_requests(&requests);
    let mut servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        file.as_file().as_fd(),
        region_len,
        0,
        BaseImage::new(vec![0_u8; 4096]),
        BlockLatency::new(0, 0, 0, 0, 0),
    )
    .unwrap_or_else(|error| panic!("block servicer should map: {error}"));
    servicer
        .configure_storage_faults(test_block_durability_config(), true)
        .unwrap_or_else(|error| panic!("block durability should configure: {error}"));

    let mut nodes = QemuNodeSet::new();
    let mut inner_runtime = ProductionFaultRuntime::new(
        fixture.signal_plan.clone(),
        Some(Arc::new(EmptySignalArtifacts)),
        SignalBoundarySnapshot::default(),
        fixture.seed,
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("fault runtime should build: {error}"));
    inner_runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("initial fault boundary should evaluate: {error}"));
    let runtime = Arc::new(Mutex::new(inner_runtime));
    let mut coordinator = ProductionBlockFaultCoordinator::new(
        Arc::clone(&runtime),
        Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        Arc::new(Mutex::new(ProductionFaultObservationJournal::default())),
        Arc::new(Mutex::new(BTreeMap::new())),
        fixture.world,
        fixture.owner,
        fixture.target,
        &fixture.signal_plan,
        fixture.seed,
    );

    // Admit the request and consume it without calling `settle_opportunities`, leaving
    // a zero-latency execution opportunity unsettled at tick 100.
    let admitted = coordinator
        .admit_head_request(&mut servicer, 100)
        .unwrap_or_else(|error| panic!("admit should succeed: {error}"));
    assert_eq!(
        admitted,
        block_coordinator::AdmitHeadRequestOutcome::Admitted(100)
    );
    servicer
        .process_one_storage_request()
        .unwrap_or_else(|error| panic!("request intake should succeed: {error}"));

    // 1. Underclamped effective_icount < request_ticks must fail closed.
    let underclamped = coordinator.verify_post_settlement_invariants(&servicer, 50, Some(100));
    assert!(
        underclamped.is_err(),
        "effective_icount < request_ticks must fail closed"
    );

    // 2. Unsettled execution opportunity at <= effective_icount must fail closed.
    let unsettled = coordinator.verify_post_settlement_invariants(&servicer, 100, Some(100));
    assert!(
        unsettled.is_err(),
        "unsettled execution opportunity at <= effective_icount must fail closed"
    );
}

fn build_searchable_storage_choice_fixture() -> TwinRunFixture {
    let owner = NodeId {
        name: String::from("storage-node"),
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
            name: String::from("choice-block"),
        },
        owner.clone(),
        crucible_engine::WorldIoCoreConfig::new(),
        crucible_engine::ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(&[0_u8; 4096])),
        4096,
        crucible_engine::WorldBlockLatency::new(0, 0, 0, 0, 0),
    );
    let target = ResolvedFaultTarget::BlockDevice {
        device: block.fault_target_hash(),
    };

    let eio_status_id = FaultObjectId::parse("choice-eio-status")
        .unwrap_or_else(|error| panic!("status id: {error}"));
    let topology = crucible_engine::model::WorldFaultTopology {
        storage_devices: vec![crucible_engine::model::WorldStorageFaultDevice {
            id: SignalId::parse("choice-block-contract")
                .unwrap_or_else(|error| panic!("contract id: {error}")),
            device: SignalId::parse("choice-block")
                .unwrap_or_else(|error| panic!("device id: {error}")),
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
        storage_policy_artifacts: vec![WorldStoragePolicyArtifact {
            id: eio_status_id.clone(),
            semantic_version: 1,
            artifact: StoragePolicyArtifactKind::TypedResult(StoragePolicyTypedResult::Block {
                result: StoragePolicyResult::IoError,
            }),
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
    .unwrap_or_else(|error| panic!("choice world: {error}"))
    .with_fault_topology(topology)
    .unwrap_or_else(|error| panic!("choice topology: {error}"));

    let always_prob_id =
        SignalId::parse("always-prob").unwrap_or_else(|error| panic!("signal id: {error}"));
    let prob_shape = SignalShape::new(
        SignalValueType::ProbabilityMillionths,
        SignalUnit::ProbabilityMillionths,
        0,
    )
    .unwrap_or_else(|error| panic!("prob shape: {error}"));
    let program = SignalProgram::new(
        vec![SignalNode {
            id: always_prob_id.clone(),
            domain: SignalDomain::VirtualTime,
            output: prob_shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::ProbabilityMillionths(1_000_000),
            },
        }],
        vec![always_prob_id.clone()],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("choice signal program: {error}"));

    let target_set = ResolvedTargetSet::new(vec![target.clone()], false)
        .unwrap_or_else(|error| panic!("target set: {error}"));
    let ops = OperationSet::new(vec![
        FaultOperation::StorageWrite,
        FaultOperation::StorageFlush,
    ])
    .unwrap_or_else(|error| panic!("ops: {error}"));
    let phases: std::collections::BTreeSet<FaultPhase> =
        [FaultPhase::Resolve].into_iter().collect();
    let filter = OpportunityFilter {
        adapter: crucible_engine::model::FaultAdapter::Storage,
        target_kinds: [FaultTargetKind::BlockDevice].into_iter().collect(),
        operations: ops.clone(),
        phases: phases.clone(),
    };
    let deliver_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Storage(StorageEffectSpecification::OperationFailure {
            operations: ops,
            probability: crucible_engine::model::ProbabilityMillionths::new(1_000_000)
                .unwrap_or_else(|error| panic!("probability: {error}")),
            status: eio_status_id,
        }),
    )
    .unwrap_or_else(|error| panic!("deliver effect: {error}"));
    let binding = FaultBinding::new(
        FaultObjectId::parse("storage-branch-eio")
            .unwrap_or_else(|error| panic!("binding id: {error}")),
        vec![always_prob_id],
        BindingSampling::AtOpportunity,
        BindingMapping::Hazard,
        TargetSelector::Exact(target_set),
        phases,
        deliver_effect,
        Some(filter),
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: PositiveU64::new("maximum_branches", 4)
                .unwrap_or_else(|error| panic!("maximum_branches: {error}")),
            max_fires_per_path: None,
        },
        BindingObservabilityPolicy {
            samples: SampleObservation::ChangesAndEffects,
            record_inactive_opportunities: false,
            retain_mapped_values: true,
        },
        &program,
    )
    .unwrap_or_else(|error| panic!("searchable storage binding: {error}"));

    let signal_plan =
        FaultSignalPlan::new(vec![program], vec![binding], FaultResourceLimits::default())
            .unwrap_or_else(|error| panic!("signal plan: {error}"));
    TwinRunFixture {
        world,
        owner,
        target,
        signal_plan,
        seed: ContentHash::from_bytes(b"storage-choice-pause-seed"),
    }
}

#[test]
fn live_storage_choice_pause_halts_pre_commit_for_write_and_flush_and_skips_when_overridden() {
    let fixture = build_searchable_storage_choice_fixture();
    let write_req = BlockRequest::write(1, 0, vec![0xAA_u8; 512]);
    let flush_req = BlockRequest::flush(2);
    let requests = vec![(150, write_req), (250, flush_req)];
    let (file, region_len) = create_region_with_requests(&requests);

    let mut servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        file.as_file().as_fd(),
        region_len,
        0,
        BaseImage::new(vec![0_u8; 4096]),
        BlockLatency::new(0, 0, 0, 0, 0),
    )
    .unwrap_or_else(|error| panic!("servicer: {error}"));
    servicer
        .configure_storage_faults(test_block_durability_config(), true)
        .unwrap_or_else(|error| panic!("configure durability: {error}"));

    let mut nodes = QemuNodeSet::new();
    let mut inner_runtime = ProductionFaultRuntime::new(
        fixture.signal_plan.clone(),
        Some(Arc::new(EmptySignalArtifacts)),
        SignalBoundarySnapshot::default(),
        fixture.seed,
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("runtime: {error}"));
    inner_runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("initial boundary: {error}"));

    let runtime = Arc::new(Mutex::new(inner_runtime));
    let choice_pause = SharedLiveStorageChoicePause::new();
    choice_pause.set_enabled(true);
    let mut coordinator = ProductionBlockFaultCoordinator::new(
        Arc::clone(&runtime),
        Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        Arc::new(Mutex::new(ProductionFaultObservationJournal::default())),
        Arc::new(Mutex::new(BTreeMap::new())),
        fixture.world.clone(),
        fixture.owner.clone(),
        fixture.target.clone(),
        &fixture.signal_plan,
        fixture.seed,
    )
    .with_choice_pause(choice_pause.clone());

    // 1. Un-overridden searchable WRITE at T_op = 150 must pause cleanly pre-commit.
    let step = coordinator
        .service_block_io(&mut servicer, 150)
        .unwrap_or_else(|error| panic!("service ready write: {error}"));
    assert_eq!(step.choice_pause_icount, Some(150));
    assert_eq!(step.delivered, 0);
    let write_cutpoint = choice_pause
        .pending()
        .unwrap_or_else(|| panic!("pending WRITE cutpoint must be recorded"));
    assert_eq!(write_cutpoint.at, VirtualTime { ticks: 150 });
    assert_eq!(write_cutpoint.operation, FaultOperation::StorageWrite);
    assert_eq!(write_cutpoint.phase, FaultPhase::Resolve);
    assert!(!write_cutpoint.choice.overridden);
    assert!(
        runtime
            .lock()
            .unwrap_or_else(|_| panic!("runtime lock"))
            .drain_search_choices()
            .is_empty(),
        "pre-commit pause must not mutate fault runtime search choices"
    );

    // 2. Settling via single-shot default bypass commits the WRITE without re-pausing.
    let _taken = choice_pause
        .take_for_default_settlement()
        .unwrap_or_else(|error| panic!("take for default settlement: {error}"));
    let write_settled = coordinator
        .service_block_io(&mut servicer, 150)
        .unwrap_or_else(|error| panic!("settle write: {error}"));
    assert_eq!(write_settled.choice_pause_icount, None);
    assert_eq!(write_settled.delivered, 1);
    assert!(choice_pause.pending().is_none());

    // 3. Un-overridden searchable FLUSH at T_op = 250 must also pause pre-commit.
    let flush_step = coordinator
        .service_block_io(&mut servicer, 250)
        .unwrap_or_else(|error| panic!("service ready flush: {error}"));
    assert_eq!(flush_step.choice_pause_icount, Some(250));
    assert_eq!(flush_step.delivered, 0);
    let flush_cutpoint = choice_pause
        .pending()
        .unwrap_or_else(|| panic!("pending FLUSH cutpoint must be recorded"));
    assert_eq!(flush_cutpoint.at, VirtualTime { ticks: 250 });
    assert_eq!(flush_cutpoint.operation, FaultOperation::StorageFlush);
    assert!(!flush_cutpoint.choice.overridden);

    // 4. Installing an explicit SearchOverride for T_op = 250 causes the same
    //    FLUSH to skip pausing (even with choice_pause enabled) and commit directly!
    choice_pause.clear_pending();
    let flush_override = crucible_engine::model::FutureSearchOverride::unpinned(
        flush_cutpoint.choice.id,
        crucible_engine::model::SearchOverride {
            candidate_index: 0,
            candidates_digest: flush_cutpoint.choice.candidates_digest,
            candidate: crucible_engine::model::BindingSearchCandidate::Outcome(false),
            parent_branch: None,
        },
    );
    runtime
        .lock()
        .unwrap_or_else(|_| panic!("runtime lock"))
        .install_future_search_overrides(vec![flush_override])
        .unwrap_or_else(|error| panic!("install future search override: {error}"));
    let overridden_step = coordinator
        .service_block_io(&mut servicer, 250)
        .unwrap_or_else(|error| panic!("service overridden flush: {error}"));
    assert_eq!(
        overridden_step.choice_pause_icount, None,
        "explicit override at T_op must bypass pre-op storage pause"
    );
    assert_eq!(overridden_step.delivered, 1);
    assert!(choice_pause.pending().is_none());
}

#[test]
fn block_coordinator_emits_actual_durable_frontier_eio_fua_payload_prefix_and_power_loss() {
    let fixture = build_searchable_storage_choice_fixture();
    let mut write_payload = vec![0xab_u8; 512];
    write_payload[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let write_req = BlockRequest::write(1, 0, write_payload);
    let flush_req = BlockRequest::flush(2);
    let requests = vec![(150, write_req), (250, flush_req)];
    let (file, region_len) = create_region_with_requests(&requests);

    let mut servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        file.as_file().as_fd(),
        region_len,
        0,
        BaseImage::new(vec![0_u8; 4096]),
        BlockLatency::new(0, 0, 0, 0, 0),
    )
    .unwrap_or_else(|error| panic!("servicer: {error}"));
    let mut volatile_cfg = test_block_durability_config();
    volatile_cfg.volatile_cache_bytes = 4096;
    volatile_cfg.cache_entries = 64;
    volatile_cfg.completion_durability =
        crucible_device::block::BlockCompletionDurability::VolatileCacheAccepted;
    servicer
        .configure_storage_faults(volatile_cfg, true)
        .unwrap_or_else(|error| panic!("configure volatile durability: {error}"));

    let mut nodes = QemuNodeSet::new();
    let mut inner_runtime = ProductionFaultRuntime::new(
        fixture.signal_plan.clone(),
        Some(Arc::new(EmptySignalArtifacts)),
        SignalBoundarySnapshot::default(),
        fixture.seed,
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("runtime: {error}"));
    inner_runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("initial boundary: {error}"));

    let formal_sink = Arc::new(VecFormalEventSink::new(TraceChannel::DISK_IO.mask()));
    let runtime = Arc::new(Mutex::new(inner_runtime));
    let choice_pause = SharedLiveStorageChoicePause::new();
    choice_pause.set_enabled(true);
    let mut coordinator = ProductionBlockFaultCoordinator::new(
        Arc::clone(&runtime),
        Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
        Arc::new(Mutex::new(ProductionFaultObservationJournal::default())),
        Arc::new(Mutex::new(BTreeMap::new())),
        fixture.world.clone(),
        fixture.owner.clone(),
        fixture.target.clone(),
        &fixture.signal_plan,
        fixture.seed,
    )
    .with_choice_pause(choice_pause.clone())
    .with_formal_sink(Arc::clone(&formal_sink) as Arc<dyn FormalEventSink>);

    // 1. Pause at WRITE, install Outcome(false) override so WRITE succeeds into volatile cache.
    let step = coordinator
        .service_block_io(&mut servicer, 150)
        .unwrap_or_else(|error| panic!("pause write: {error}"));
    assert_eq!(step.choice_pause_icount, Some(150));
    let write_cutpoint = choice_pause
        .pending()
        .unwrap_or_else(|| panic!("pending write cutpoint"));
    choice_pause.clear_pending();
    runtime
        .lock()
        .unwrap_or_else(|_| panic!("runtime lock"))
        .install_future_search_overrides(vec![
            crucible_engine::model::FutureSearchOverride::unpinned(
                write_cutpoint.choice.id,
                crucible_engine::model::SearchOverride {
                    candidate_index: 0,
                    candidates_digest: write_cutpoint.choice.candidates_digest,
                    candidate: crucible_engine::model::BindingSearchCandidate::Outcome(false),
                    parent_branch: None,
                },
            ),
        ])
        .unwrap_or_else(|error| panic!("install write override: {error}"));
    let write_settled = coordinator
        .service_block_io(&mut servicer, 150)
        .unwrap_or_else(|error| panic!("settle write: {error}"));
    assert_eq!(write_settled.delivered, 1);

    // 2. Pause at FLUSH, let default Outcome(true) fire EIO on flush.
    let flush_pause = coordinator
        .service_block_io(&mut servicer, 250)
        .unwrap_or_else(|error| panic!("pause flush: {error}"));
    assert_eq!(flush_pause.choice_pause_icount, Some(250));
    let _taken = choice_pause
        .take_for_default_settlement()
        .unwrap_or_else(|error| panic!("take flush default: {error}"));
    let flush_settled = coordinator
        .service_block_io(&mut servicer, 250)
        .unwrap_or_else(|error| panic!("settle EIO flush: {error}"));
    assert_eq!(flush_settled.delivered, 1);

    let expected_durable_frontier = servicer
        .storage_fault_state()
        .unwrap_or_else(|error| panic!("state: {error}"))
        .actual_durable_frontier();
    assert_eq!(
        expected_durable_frontier, 0,
        "failed flush must leave actual_durable_frontier at 0"
    );

    // 3. Apply coupled PowerCycle + VolatileCacheLoss boundary action.
    let power_cycle_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Impulse,
        EffectSpecification::Node(crucible_engine::model::NodeEffectSpecification::Lifecycle {
            transition: crucible_engine::model::NodeLifecycleTransition::PowerCycle,
            downtime_nanos: 0,
            boot_policy: crucible_engine::model::NodeBootPolicy::Immediate,
            volatile_state_policy: crucible_engine::model::NodeStatePolicy::Clear,
            device_state_policy: crucible_engine::model::NodeStatePolicy::Preserve,
            coupled_volatile_cache_loss: true,
        }),
    )
    .unwrap_or_else(|error| panic!("power-cycle effect: {error}"));
    let power_cycle_action = crucible_engine::model::ResolvedBindingAction {
        binding: FaultObjectId::parse("coupled-power-cut")
            .unwrap_or_else(|error| panic!("binding id: {error}")),
        kind: crucible_engine::model::BindingActionKind::Apply,
        target: ResolvedFaultTarget::Node {
            node: FaultObjectId::parse(&fixture.owner.name)
                .unwrap_or_else(|error| panic!("node target: {error}")),
        },
        phase: FaultPhase::Boundary,
        coordinate: FaultCoordinate {
            virtual_ticks: 300,
            retired_instructions: None,
        },
        opportunity: None,
        effect: Arc::new(power_cycle_effect),
        mapping_output: Arc::new(crucible_engine::model::ResolvedMappingOutput::Activation {
            active: true,
        }),
        mapped_digest: ContentHash::from_bytes(b"power-cut-mapped"),
        transition_sequence: 1,
        cause: crucible_engine::model::BindingActionCause::Signal,
        expected_precondition: None,
    };
    let wake_file = tempfile::tempfile().unwrap_or_else(|error| panic!("wake file: {error}"));
    let mut host_io = QemuLiveHostIoRuntime::from_shmem_fd(
        file.as_file().as_fd(),
        wake_file.as_fd(),
        region_len,
        0,
    )
    .unwrap_or_else(|error| panic!("host io runtime: {error}"))
    .with_block_servicer(servicer, crucible_qemu_host::BlockIoDiagnostics::shared())
    .unwrap_or_else(|error| panic!("attach block servicer: {error}"));
    host_io
        .install_block_fault_coordinator(Box::new(coordinator))
        .unwrap_or_else(|error| panic!("install block coordinator: {error}"));
    crucible_qemu_host::QemuHostIoRuntime::apply_block_boundary_actions(
        &mut host_io,
        FaultCoordinate {
            virtual_ticks: 300,
            retired_instructions: None,
        },
        1,
        &[power_cycle_action],
    )
    .unwrap_or_else(|error| panic!("coupled power-cycle boundary: {error}"));

    let disk_ops: Vec<FormalTraceEvent> = formal_sink.snapshot();
    assert_eq!(
        disk_ops.len(),
        3,
        "expected write, failed flush, and power_loss"
    );

    // Verify volatile write DiskOpObserved.
    match &disk_ops[0] {
        FormalTraceEvent::DiskOpObserved {
            op_kind,
            status_ok,
            status_code,
            errno,
            epoch,
            durable_frontier_epoch,
            fua,
            payload_prefix_hex,
            ..
        } => {
            assert_eq!(op_kind, "write");
            assert!(*status_ok);
            assert_eq!(*status_code, 0);
            assert_eq!(*errno, 0);
            assert_eq!(*epoch, 0);
            assert_eq!(*durable_frontier_epoch, 0);
            assert!(!*fua);
            assert!(payload_prefix_hex.starts_with("deadbeef"));
            assert_eq!(
                payload_prefix_hex.len(),
                crucible_engine::DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES * 2
            );
        }
        other => panic!("expected DiskOpObserved write, got {other:?}"),
    }

    // Verify EIO flush reports status_ok=false, errno=5 (EIO), and actual_durable_frontier=0.
    match &disk_ops[1] {
        FormalTraceEvent::DiskOpObserved {
            op_kind,
            status_ok,
            status_code,
            errno,
            epoch,
            durable_frontier_epoch,
            ..
        } => {
            assert_eq!(op_kind, "flush");
            assert!(!*status_ok);
            assert_eq!(*status_code, 1);
            assert_eq!(*errno, 5);
            assert_eq!(*epoch, 0);
            assert_eq!(*durable_frontier_epoch, 0);
        }
        other => panic!("expected DiskOpObserved failed flush, got {other:?}"),
    }

    // Verify coupled power-cycle emitted DiskOpObserved { op_kind: "power_loss" }.
    match &disk_ops[2] {
        FormalTraceEvent::DiskOpObserved {
            virtual_time_ticks,
            op_kind,
            status_ok,
            errno,
            epoch,
            durable_frontier_epoch,
            ..
        } => {
            assert_eq!(*virtual_time_ticks, 300);
            assert_eq!(op_kind, "power_loss");
            assert!(*status_ok);
            assert_eq!(*errno, 0);
            assert_eq!(*epoch, 0);
            assert_eq!(*durable_frontier_epoch, 0);
        }
        other => panic!("expected DiskOpObserved power_loss, got {other:?}"),
    }

    // 4. Verify durable-completion write reports fua=true and positive actual_durable_frontier.
    let fua_sink = Arc::new(VecFormalEventSink::new(TraceChannel::DISK_IO.mask()));
    let fua_requests = vec![(100, BlockRequest::write(1, 0, vec![0x42_u8; 512]))];
    let (fua_file, fua_region_len) = create_region_with_requests(&fua_requests);
    let mut fua_servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        fua_file.as_file().as_fd(),
        fua_region_len,
        0,
        BaseImage::new(vec![0_u8; 4096]),
        BlockLatency::new(0, 0, 0, 0, 0),
    )
    .unwrap_or_else(|error| panic!("fua servicer: {error}"));
    let mut durable_cfg = test_block_durability_config();
    durable_cfg.completion_durability = crucible_device::block::BlockCompletionDurability::Durable;
    fua_servicer
        .configure_storage_faults(durable_cfg, false)
        .unwrap_or_else(|error| panic!("configure durable cfg: {error}"));
    fua_servicer.set_formal_sink(Some(Arc::clone(&fua_sink) as Arc<dyn FormalEventSink>));
    let fua_step = fua_servicer
        .service(100)
        .unwrap_or_else(|error| panic!("service fua write: {error}"));
    assert_eq!(fua_step.delivered, 1);
    let fua_state = fua_servicer
        .storage_fault_state()
        .unwrap_or_else(|error| panic!("fua state: {error}"));
    let fua_transport_epoch = fua_state.transport_epoch().unwrap_or(0);
    let fua_actual_frontier = fua_state.actual_durable_frontier();
    assert!(
        fua_actual_frontier > fua_transport_epoch,
        "test requires actual_durable_frontier ({fua_actual_frontier}) != transport_epoch ({fua_transport_epoch})"
    );
    let fua_events = fua_sink.snapshot();
    assert_eq!(fua_events.len(), 1);
    match &fua_events[0] {
        FormalTraceEvent::DiskOpObserved {
            op_kind,
            status_ok,
            errno,
            durable_frontier_epoch,
            epoch,
            fua,
            payload_prefix_hex,
            ..
        } => {
            assert_eq!(op_kind, "write");
            assert!(*status_ok);
            assert_eq!(*errno, 0);
            assert_eq!(*durable_frontier_epoch, fua_actual_frontier);
            assert_ne!(*durable_frontier_epoch, fua_transport_epoch);
            assert_eq!(*epoch, fua_actual_frontier);
            assert!(*fua);
            assert!(payload_prefix_hex.starts_with("42424242"));
        }
        other => panic!("expected DiskOpObserved FUA write, got {other:?}"),
    }
}
