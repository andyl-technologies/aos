//! Unit tests for the production host-I/O checkpoint boundary.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use crucible_qemu_shmem::{RegionAllocation, RegionConfig, authorize_advance_ceiling};

use super::*;

#[cfg(unix)]
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn checkpoint_fixture() -> (fs::File, u64, QemuLiveBlockIoServicer) {
    checkpoint_fixture_with_latency(BlockLatency::default())
}

#[cfg(unix)]
fn checkpoint_fixture_with_latency(
    latency: BlockLatency,
) -> (fs::File, u64, QemuLiveBlockIoServicer) {
    let allocation = RegionAllocation::new_model(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("allocate test region: {error}"));
    let slot = allocation
        .node_slot(0)
        .unwrap_or_else(|| panic!("test region must contain slot zero"));
    let ceiling = authorize_advance_ceiling(0, 0, None)
        .unwrap_or_else(|error| panic!("authorize test boundary: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("publish test ceiling: {error}"));
    slot.publish_reached_icount(0)
        .unwrap_or_else(|error| panic!("publish test boundary: {error}"));
    allocation
        .header()
        .request_pause([slot])
        .unwrap_or_else(|error| panic!("request test checkpoint pause: {error}"));
    slot.publish_pause_quiesced(0, 0)
        .unwrap_or_else(|error| panic!("publish test checkpoint pause: {error}"));
    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("serialize test region: {error}"));
    let mut path = std::env::temp_dir();
    path.push(format!(
        "crucible-block-servicer-checkpoint-{}-{}",
        std::process::id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_or_else(|error| panic!("create test region: {error}"));
    fs::remove_file(&path).unwrap_or_else(|error| panic!("unlink test region: {error}"));
    file.set_len(layout.region_size)
        .unwrap_or_else(|error| panic!("size test region: {error}"));
    file.write_all(&bytes)
        .unwrap_or_else(|error| panic!("write test region: {error}"));
    let servicer = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        file.as_fd(),
        layout.region_size,
        0,
        BaseImage::new(deterministic_base_image(4096)),
        latency,
    )
    .unwrap_or_else(|error| panic!("map test servicer: {error}"));
    (file, layout.region_size, servicer)
}

#[cfg(unix)]
fn unlinked_wake_file() -> fs::File {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "crucible-block-servicer-wake-{}-{}",
        std::process::id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_or_else(|error| panic!("create test wake: {error}"));
    fs::remove_file(&path).unwrap_or_else(|error| panic!("unlink test wake: {error}"));
    file
}

#[test]
fn deterministic_base_image_is_reproducible_and_sized() {
    let first = deterministic_base_image(512);
    let second = deterministic_base_image(512);
    assert_eq!(first.len(), 512);
    assert_eq!(first, second);
    assert_eq!(first[0], 0);
    assert_eq!(first[251], 0);
    assert_eq!(first[250], 250);
}

#[cfg(unix)]
#[test]
fn explicit_latency_is_retained_in_exact_checkpoint_state() {
    let latency = BlockLatency::new(50_000_000, 60_000_000, 700, 300, 4);
    let (_file, _region_len, mut servicer) = checkpoint_fixture_with_latency(latency);
    let checkpoint = servicer
        .checkpoint(ContentHash::from_bytes(b"explicit-block-latency"))
        .unwrap_or_else(|error| panic!("capture timed block checkpoint: {error}"));

    assert_eq!(checkpoint.device.latency, latency);
}

#[cfg(unix)]
#[test]
fn latency_replacement_is_retained_in_exact_checkpoint_state() {
    let replacement = BlockLatency::new(70_000_000, 80_000_000, 900, 400, 8);
    let (_file, _region_len, mut servicer) = checkpoint_fixture();
    servicer
        .set_latency_model(replacement)
        .unwrap_or_else(|error| panic!("replace latency model: {error}"));
    let checkpoint = servicer
        .checkpoint(ContentHash::from_bytes(b"replacement-block-latency"))
        .unwrap_or_else(|error| panic!("capture replacement block checkpoint: {error}"));

    assert_eq!(checkpoint.device.latency, replacement);
}

#[test]
fn terminal_slot_observation_replaces_pre_consumption_device_state() {
    let diagnostics = BlockIoDiagnostics::default();
    diagnostics.record(
        10,
        true,
        20,
        2,
        &QemuLiveBlockIoServiceStep {
            processed: 1,
            write_frames_processed: 1,
            delivered: 1,
            first_request_icount: Some(10),
            computed_completion_icount: Some(20),
            next_completion_icount: None,
            choice_pause_icount: None,
        },
    );

    diagnostics.observe_slot(30, false, 30, 3);

    let snapshot = diagnostics.snapshot();
    assert_eq!(snapshot.service_calls, 1);
    assert_eq!(snapshot.last_current_icount, 30);
    assert_eq!(snapshot.max_current_icount, 30);
    assert!(!snapshot.last_device_io_active);
    assert_eq!(snapshot.last_idle_wake_icount, 30);
    assert_eq!(snapshot.last_control_boundary_ack, 3);
    assert_eq!(snapshot.last_active_control_boundary_ack, Some(2));
}

#[cfg(unix)]
#[test]
fn in_place_checkpoint_restore_reinstates_exact_device_and_ring_state() {
    let (_file, _region_len, mut servicer) = checkpoint_fixture();
    let binding = ContentHash::from_bytes(b"execution-checkpoint-a");
    let mut cached = BlockDurabilityConfig::write_through(4096);
    cached.atomic_write_bytes = 512;
    cached.volatile_cache_bytes = 4096;
    cached.cache_entries = 16;
    cached.retained_versions = 16;
    cached.completion_durability =
        crucible_device::block::BlockCompletionDurability::VolatileCacheAccepted;
    servicer
        .configure_storage_faults(cached, true)
        .unwrap_or_else(|error| panic!("configure storage: {error}"));
    servicer.frames_processed = 7;
    servicer.frames_delivered = 5;
    let checkpoint = servicer
        .checkpoint(binding)
        .unwrap_or_else(|error| panic!("capture block checkpoint: {error}"));

    servicer
        .configure_storage_faults(BlockDurabilityConfig::write_through(4096), false)
        .unwrap_or_else(|error| panic!("mutate storage configuration: {error}"));
    servicer.frames_processed = 99;
    servicer.frames_delivered = 88;
    servicer
        .restore_checkpoint(binding, &checkpoint)
        .unwrap_or_else(|error| panic!("restore block checkpoint: {error}"));

    let restored = servicer
        .checkpoint(binding)
        .unwrap_or_else(|error| panic!("recapture restored checkpoint: {error}"));
    assert_eq!(restored, checkpoint);
}

#[cfg(unix)]
#[test]
fn rejected_in_place_restore_preserves_exact_live_continuation() {
    let (_file, _region_len, mut servicer) = checkpoint_fixture();
    let binding = ContentHash::from_bytes(b"execution-checkpoint-a");
    let checkpoint = servicer
        .checkpoint(binding)
        .unwrap_or_else(|error| panic!("capture block checkpoint: {error}"));
    let before = checkpoint.clone();

    let error = match servicer.restore_checkpoint(
        ContentHash::from_bytes(b"execution-checkpoint-b"),
        &checkpoint,
    ) {
        Ok(()) => panic!("a mismatched checkpoint binding must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        QemuLiveBlockIoServicerError::CheckpointBindingMismatch
    ));
    let after = servicer
        .checkpoint(binding)
        .unwrap_or_else(|error| panic!("capture state after rejected restore: {error}"));
    assert_eq!(after, before);
}

#[cfg(unix)]
#[test]
fn remote_write_publishes_destination_deadline_and_wake() {
    fn cached_config() -> BlockDurabilityConfig {
        let mut config = BlockDurabilityConfig::write_through(4096);
        config.atomic_write_bytes = 512;
        config.volatile_cache_bytes = 4096;
        config.cache_entries = 16;
        config.retained_versions = 16;
        config.completion_durability =
            crucible_device::block::BlockCompletionDurability::VolatileCacheAccepted;
        config
    }

    fn staged_persistence(
        source: &QemuSharedBlockDevice,
        now_ticks: u64,
    ) -> ResolvedBlockRequestPersistenceDirective {
        let request = BlockRequest::write(31, 0, vec![0xa5; 512]);
        let mut device = source
            .lock()
            .unwrap_or_else(|error| panic!("lock source: {error}"));
        device
            .configure_storage_faults(cached_config(), true)
            .unwrap_or_else(|error| panic!("configure source: {error}"));
        device
            .require_storage_execution_opportunities()
            .unwrap_or_else(|error| panic!("require source opportunities: {error}"));
        let mut admission = ResolvedBlockFaultDirective::fault_free(&request, 4096);
        admission.execution_ticks = now_ticks;
        admission.persistence_admitted_ticks = now_ticks;
        device
            .install_storage_fault_directive(request.identity(), admission)
            .unwrap_or_else(|error| panic!("install admission: {error}"));
        device
            .submit(now_ticks, &request)
            .unwrap_or_else(|error| panic!("submit source write: {error}"));
        let opportunity = device
            .next_storage_execution_opportunity(now_ticks)
            .unwrap_or_else(|| panic!("execution opportunity is present"));
        let mut execution = opportunity.admission.clone();
        execution.execution_ticks = opportunity.ready_ticks;
        execution.persistence_admitted_ticks = opportunity.ready_ticks;
        device
            .install_storage_execution_directive(ResolvedBlockExecutionDirective {
                opportunity,
                directive: execution,
            })
            .unwrap_or_else(|error| panic!("install execution: {error}"));
        device
            .advance_to(now_ticks)
            .unwrap_or_else(|error| panic!("advance source: {error}"));
        let opportunity = device
            .next_storage_request_persistence_opportunity(now_ticks)
            .unwrap_or_else(|| panic!("persistence opportunity is present"));
        let mut directive = opportunity.resolved.clone();
        directive.write_disposition =
            crucible_device::block::BlockFaultWriteDisposition::Misdirected {
                destination:
                    crucible_device::block::BlockFaultMisdirectionDestination::ExternalDevice(
                        [2; 32],
                    ),
                destination_offset: 512,
            };
        ResolvedBlockRequestPersistenceDirective {
            opportunity,
            directive,
        }
    }

    let (_source_file, _source_region_len, source_servicer) = checkpoint_fixture();
    let (_destination_file, _destination_region_len, destination_servicer) = checkpoint_fixture();
    let source = source_servicer.shared_device();
    let destination = destination_servicer.shared_device();
    {
        let mut destination_device = destination
            .lock()
            .unwrap_or_else(|error| panic!("lock destination: {error}"));
        let mut destination_config = BlockDurabilityConfig::write_through(4096);
        destination_config.atomic_write_bytes = 512;
        destination_config.retained_versions = 16;
        destination_device
            .configure_storage_faults(destination_config, false)
            .unwrap_or_else(|error| panic!("configure destination: {error}"));
        destination_device
            .require_storage_persistence_media_opportunities()
            .unwrap_or_else(|error| panic!("require destination persistence: {error}"));
    }
    let wake = Arc::new(unlinked_wake_file());
    destination
        .attach_notification_wake(Arc::clone(&wake))
        .unwrap_or_else(|error| panic!("attach destination wake: {error}"));
    let now_ticks = 64;
    let directive = staged_persistence(&source, now_ticks);

    let dependency = source
        .install_cross_device_misdirected_persistence(
            ContentHash { bytes: [1; 32] },
            &destination,
            ContentHash { bytes: [2; 32] },
            directive,
        )
        .unwrap_or_else(|error| panic!("commit remote write: {error}"));

    assert!(
        !destination
            .satisfies_external_durability(dependency)
            .unwrap_or_else(|error| panic!("inspect early durability: {error}")),
        "source completion must remain gated before destination persistence"
    );

    assert_eq!(
        destination_servicer
            .region
            .node_slot(0)
            .unwrap_or_else(|error| panic!("read destination slot: {error}"))
            .device_completion_deadline_tick(),
        now_ticks
    );
    assert_eq!(
        wake.metadata()
            .unwrap_or_else(|error| panic!("inspect wake write: {error}"))
            .len(),
        8
    );
    assert_eq!(
        destination
            .inspect_storage_visible(512, 512)
            .unwrap_or_else(|error| panic!("inspect destination bytes: {error}")),
        vec![0xa5; 512]
    );
    {
        let mut destination_device = destination
            .lock()
            .unwrap_or_else(|error| panic!("lock destination persistence: {error}"));
        let opportunity = destination_device
            .next_storage_persistence_opportunity(now_ticks)
            .unwrap_or_else(|| panic!("destination persistence opportunity is present"));
        destination_device
            .install_storage_persistence_media_directive(ResolvedBlockPersistenceMediaDirective {
                opportunity,
                flash_rules: Vec::new(),
            })
            .unwrap_or_else(|error| panic!("install destination persistence: {error}"));
        destination_device
            .advance_to(now_ticks)
            .unwrap_or_else(|error| panic!("advance destination persistence: {error}"));
    }
    assert!(
        destination
            .satisfies_external_durability(dependency)
            .unwrap_or_else(|error| panic!("inspect acknowledged durability: {error}")),
        "source completion may proceed only after the exact frontier is durable"
    );
}

#[cfg(unix)]
#[test]
fn multi_device_write_commits_every_member_and_orders_dependencies() {
    fn staged_persistence(
        source: &QemuSharedBlockDevice,
        now_ticks: u64,
    ) -> ResolvedBlockRequestPersistenceDirective {
        let request = BlockRequest::write(31, 0, vec![0xa5; 512]);
        let mut device = source
            .lock()
            .unwrap_or_else(|error| panic!("lock source: {error}"));
        let mut config = BlockDurabilityConfig::write_through(4096);
        config.atomic_write_bytes = 512;
        config.volatile_cache_bytes = 4096;
        config.cache_entries = 16;
        config.retained_versions = 16;
        config.completion_durability =
            crucible_device::block::BlockCompletionDurability::VolatileCacheAccepted;
        device
            .configure_storage_faults(config, true)
            .unwrap_or_else(|error| panic!("configure source: {error}"));
        device
            .require_storage_execution_opportunities()
            .unwrap_or_else(|error| panic!("require source opportunities: {error}"));
        let mut admission = ResolvedBlockFaultDirective::fault_free(&request, 4096);
        admission.execution_ticks = now_ticks;
        admission.persistence_admitted_ticks = now_ticks;
        device
            .install_storage_fault_directive(request.identity(), admission)
            .unwrap_or_else(|error| panic!("install admission: {error}"));
        device
            .submit(now_ticks, &request)
            .unwrap_or_else(|error| panic!("submit source write: {error}"));
        let opportunity = device
            .next_storage_execution_opportunity(now_ticks)
            .unwrap_or_else(|| panic!("execution opportunity is present"));
        let mut execution = opportunity.admission.clone();
        execution.execution_ticks = opportunity.ready_ticks;
        execution.persistence_admitted_ticks = opportunity.ready_ticks;
        device
            .install_storage_execution_directive(ResolvedBlockExecutionDirective {
                opportunity,
                directive: execution,
            })
            .unwrap_or_else(|error| panic!("install execution: {error}"));
        device
            .advance_to(now_ticks)
            .unwrap_or_else(|error| panic!("advance source: {error}"));
        let opportunity = device
            .next_storage_request_persistence_opportunity(now_ticks)
            .unwrap_or_else(|| panic!("persistence opportunity is present"));
        let mut directive = opportunity.resolved.clone();
        directive.write_disposition = BlockFaultWriteDisposition::Apply;
        ResolvedBlockRequestPersistenceDirective {
            opportunity,
            directive,
        }
    }

    let (_source_file, _source_region_len, source_servicer) = checkpoint_fixture();
    let (_first_file, _first_region_len, first_servicer) = checkpoint_fixture();
    let (_second_file, _second_region_len, second_servicer) = checkpoint_fixture();
    let source = source_servicer.shared_device();
    let first = first_servicer.shared_device();
    let second = second_servicer.shared_device();
    for destination in [&first, &second] {
        let mut device = destination
            .lock()
            .unwrap_or_else(|error| panic!("lock destination: {error}"));
        let mut config = BlockDurabilityConfig::write_through(4096);
        config.atomic_write_bytes = 512;
        config.retained_versions = 16;
        device
            .configure_storage_faults(config, false)
            .unwrap_or_else(|error| panic!("configure destination: {error}"));
    }
    first
        .attach_notification_wake(Arc::new(unlinked_wake_file()))
        .unwrap_or_else(|error| panic!("attach first wake: {error}"));
    second
        .attach_notification_wake(Arc::new(unlinked_wake_file()))
        .unwrap_or_else(|error| panic!("attach second wake: {error}"));
    let now_ticks = 64;
    let mut directive = staged_persistence(&source, now_ticks);
    directive.directive.write_disposition = BlockFaultWriteDisposition::Apply;
    let dependencies = source
        .install_multi_device_mutation(
            ContentHash { bytes: [1; 32] },
            &[
                (
                    ContentHash { bytes: [2; 32] },
                    first.clone(),
                    vec![BlockRequest::write(31, 0, vec![0xa5; 512])],
                ),
                (
                    ContentHash { bytes: [3; 32] },
                    second.clone(),
                    vec![BlockRequest::write(31, 512, vec![0x5a; 512])],
                ),
            ],
            &[],
            directive,
        )
        .unwrap_or_else(|error| panic!("commit multi-device write: {error}"));
    assert_eq!(
        dependencies
            .iter()
            .map(|dependency| dependency.destination_device)
            .collect::<Vec<_>>(),
        vec![[2; 32], [3; 32]]
    );
    assert_eq!(
        first
            .inspect_storage_visible(0, 512)
            .unwrap_or_else(|error| panic!("inspect first member: {error}")),
        vec![0xa5; 512]
    );
    assert_eq!(
        second
            .inspect_storage_visible(512, 512)
            .unwrap_or_else(|error| panic!("inspect second member: {error}")),
        vec![0x5a; 512]
    );
}

#[cfg(unix)]
fn declared_world_binding(device: &str) -> super::super::QemuWorldIoBinding {
    use crucible_engine::{
        ContentAddressedBlobRef, ContentHash, Icount, NodeId, NodeTemplate, ReadyPoint,
        VmArchitecture, WhiteBoxPolicy, World, WorldBlockLatency, WorldIoCoreConfig, WorldIoNode,
        WorldNode, WorldNodeDef,
    };

    let owner = NodeId { name: "vm".into() };
    let mut definitions = vec![WorldNodeDef::Vm(WorldNode {
        id: owner.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: 1,
        kernel: None,
        root_image: None,
        initrd: None,
    })];
    for name in ["disk-a", "disk-b"] {
        definitions.push(WorldNodeDef::Io(WorldIoNode::block(
            NodeId { name: name.into() },
            owner.clone(),
            WorldIoCoreConfig::new(),
            ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(b"base image")),
            4096,
            WorldBlockLatency::new(0, 0, 0, 0, 0),
        )));
    }
    let world = World::from_node_defs_and_links(definitions, Vec::new())
        .unwrap_or_else(|error| panic!("configured World: {error}"));
    super::super::QemuWorldIoBinding::from_world(
        &world,
        &NodeId {
            name: device.into(),
        },
    )
    .unwrap_or_else(|error| panic!("declared queue binding: {error}"))
}

#[cfg(unix)]
#[test]
fn world_bound_queue_retains_original_key_through_codec_restore_and_private_clone() {
    // The mapped pause is modeled. This tests actual host queue/codec ownership,
    // without claiming a native Source or permission to publish a guest reply.
    let (file, bytes, unbound) = checkpoint_fixture();
    drop(unbound);
    let binding = declared_world_binding("disk-b");
    let mut source = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency_and_binding(
        file.as_fd(),
        bytes,
        0,
        BaseImage::new(deterministic_base_image(4096)),
        BlockLatency::default(),
        binding.clone(),
    )
    .unwrap_or_else(|error| panic!("bound constructor: {error}"));
    source
        .device
        .lock()
        .unwrap_or_else(|error| panic!("device lock: {error}"))
        .submit(0, &crucible_device::BlockRequest::read(7, 0, 8))
        .unwrap_or_else(|error| panic!("actual request compute: {error}"));
    let execution = ContentHash::from_bytes(b"paired host continuation");
    let checkpoint = source
        .checkpoint(execution)
        .unwrap_or_else(|error| panic!("capture actual queue: {error}"));
    assert_eq!(checkpoint.world_binding, Some(binding.clone()));
    assert_eq!(checkpoint.device.core.inflight.len(), 1);
    let original = checkpoint.device.core.inflight[0].key;
    assert_eq!(original.src_node, binding.source_node());

    let mut host = crate::QemuHostIoCheckpoint::without_devices(execution);
    host.block = Some(checkpoint.clone());
    let encoded = host
        .to_canonical_bytes()
        .unwrap_or_else(|error| panic!("encode bound host state: {error}"));
    assert!(encoded.starts_with(b"crucible.qemu-host-io-checkpoint.v6\0"));
    let decoded = crate::QemuHostIoCheckpoint::from_canonical_bytes(&encoded, execution)
        .unwrap_or_else(|error| panic!("decode bound host state: {error}"));
    assert_eq!(decoded, host);

    let prefix = b"crucible.qemu-host-io-checkpoint.v6\0";
    let mut bare: ciborium::Value = ciborium::de::from_reader(&encoded[prefix.len()..])
        .unwrap_or_else(|error| panic!("inspect current wire: {error}"));
    let ciborium::Value::Map(fields) = &mut bare else {
        panic!("current host wire map");
    };
    let (_, ciborium::Value::Map(block)) = fields
        .iter_mut()
        .find(|(key, _)| key == &ciborium::Value::Text("block".into()))
        .unwrap_or_else(|| panic!("serialized real block owner"))
    else {
        panic!("current block wire map");
    };
    block.retain(|(key, _)| key != &ciborium::Value::Text("world_binding".into()));
    let mut omitted = prefix.to_vec();
    ciborium::ser::into_writer(&bare, &mut omitted)
        .unwrap_or_else(|error| panic!("encode missing binding fixture: {error}"));
    assert!(crate::QemuHostIoCheckpoint::from_canonical_bytes(&omitted, execution).is_err());

    for _ in 0..2 {
        source
            .restore_checkpoint(execution, &checkpoint)
            .unwrap_or_else(|error| panic!("repeated exact restore: {error}"));
        assert_eq!(
            source
                .checkpoint(execution)
                .unwrap_or_else(|error| panic!("restored actual queue: {error}")),
            checkpoint
        );
    }
    let (branch_file, branch_bytes, empty_branch) = checkpoint_fixture();
    drop(empty_branch);
    let mut branch = source
        .clone_hot_fork_continuation(branch_file.as_fd(), branch_bytes, execution)
        .unwrap_or_else(|error| panic!("private host continuation: {error}"));
    assert_eq!(
        branch
            .checkpoint(execution)
            .unwrap_or_else(|error| panic!("private queue capture: {error}")),
        checkpoint
    );
    assert_eq!(
        source
            .checkpoint(execution)
            .unwrap_or_else(|error| panic!("unchanged original queue: {error}")),
        checkpoint
    );

    let other = declared_world_binding("disk-a");
    assert_ne!(other.source_node(), binding.source_node());
    let mut wrong = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency_and_binding(
        branch_file.as_fd(),
        branch_bytes,
        0,
        BaseImage::new(deterministic_base_image(4096)),
        BlockLatency::default(),
        other,
    )
    .unwrap_or_else(|error| panic!("other actual queue: {error}"));
    let before = wrong
        .checkpoint(execution)
        .unwrap_or_else(|error| panic!("other queue before refusal: {error}"));
    assert!(wrong.restore_checkpoint(execution, &checkpoint).is_err());
    assert_eq!(
        wrong
            .checkpoint(execution)
            .unwrap_or_else(|error| panic!("other queue after refusal: {error}")),
        before
    );
}

#[cfg(unix)]
#[test]
fn pin_next_request_completion_tightens_deadline_before_advancing_read_index() {
    let latency = BlockLatency::new(100_000, 5_600_000, 500_000, 10_000, 0);
    let (_file, _region_len, mut servicer) = checkpoint_fixture_with_latency(latency);

    // Enqueue Request A: 4 KiB write at tick 1_000 (long latency -> d_A = 5_601_000).
    let write_payload = BlockRequest::write(1, 0, vec![0xaa; 512])
        .encode()
        .unwrap_or_else(|error| panic!("encode write request: {error}"));
    let write_frame = crucible_qemu_shmem::FrameEntry::new(1_000, 0, 1, &write_payload)
        .unwrap_or_else(|error| panic!("build write frame: {error}"));
    {
        let pair = servicer
            .region
            .node_directed_ring_pair_mut(0, 0, SLOT_BLK_IO as u32, SLOT_BLK_IO as u32, 0)
            .unwrap_or_else(|error| panic!("borrow block rings: {error}"));
        pair.first
            .header
            .enqueue(pair.first.entries, &write_frame)
            .unwrap_or_else(|error| panic!("enqueue write frame: {error}"));
    }

    let pin_a = servicer
        .pin_next_request_completion()
        .unwrap_or_else(|error| panic!("pin request A: {error}"));
    let d_a = pin_a
        .observed
        .as_ref()
        .unwrap_or_else(|| panic!("request A must be observed"))
        .completion_icount;
    assert_eq!(pin_a.next_completion_icount, Some(d_a));

    let intake_a = servicer
        .process_one_storage_request()
        .unwrap_or_else(|error| panic!("process request A: {error}"));
    assert_eq!(intake_a.processed, 1);

    // Enqueue Request B: Flush at tick 1_500 (shorter latency -> d_B < d_A).
    let flush_payload = BlockRequest::flush(2)
        .encode()
        .unwrap_or_else(|error| panic!("encode flush request: {error}"));
    let flush_frame = crucible_qemu_shmem::FrameEntry::new(1_500, 0, 2, &flush_payload)
        .unwrap_or_else(|error| panic!("build flush frame: {error}"));
    {
        let pair = servicer
            .region
            .node_directed_ring_pair_mut(0, 0, SLOT_BLK_IO as u32, SLOT_BLK_IO as u32, 0)
            .unwrap_or_else(|error| panic!("borrow block rings for flush: {error}"));
        assert_eq!(pair.first.header.read_index(), 1);
        assert_eq!(pair.first.header.write_index(), 1);
        assert_eq!(pair.node_slot.device_completion_deadline_tick(), d_a);
        pair.first
            .header
            .enqueue(pair.first.entries, &flush_frame)
            .unwrap_or_else(|error| panic!("enqueue flush frame: {error}"));
    }

    // Pinning Request B must publish min(d_A, d_B) == d_B BEFORE read_index advances.
    let pin_b = servicer
        .pin_next_request_completion()
        .unwrap_or_else(|error| panic!("pin request B: {error}"));
    let d_b = pin_b
        .observed
        .as_ref()
        .unwrap_or_else(|| panic!("request B must be observed"))
        .completion_icount;
    assert!(
        d_b < d_a,
        "flush completion {d_b} must precede write completion {d_a}"
    );
    assert_eq!(pin_b.next_completion_icount, Some(d_b));
    {
        let pair = servicer
            .region
            .node_directed_ring_pair_mut(0, 0, SLOT_BLK_IO as u32, SLOT_BLK_IO as u32, 0)
            .unwrap_or_else(|error| panic!("inspect rings after pin B: {error}"));
        assert_eq!(pair.node_slot.device_completion_deadline_tick(), d_b);
        assert_eq!(pair.first.header.read_index(), 1);
        assert_eq!(pair.first.header.write_index(), 2);
    }

    // Processing Request B advances outbound.read_index while preserving deadline d_b.
    let intake_b = servicer
        .process_one_storage_request()
        .unwrap_or_else(|error| panic!("process request B: {error}"));
    assert_eq!(intake_b.processed, 1);
    assert_eq!(intake_b.next_completion_icount, Some(d_b));
    {
        let pair = servicer
            .region
            .node_directed_ring_pair_mut(0, 0, SLOT_BLK_IO as u32, SLOT_BLK_IO as u32, 0)
            .unwrap_or_else(|error| panic!("inspect rings after process B: {error}"));
        assert_eq!(pair.node_slot.device_completion_deadline_tick(), d_b);
        assert_eq!(pair.first.header.read_index(), 2);
        assert_eq!(pair.first.header.write_index(), 2);
    }
}

#[cfg(unix)]
#[test]
fn guest_tape_recording_captures_block_ops_only_when_enabled() {
    let latency = BlockLatency::new(0, 0, 0, 0, 0);
    let (_file, _region_len, mut servicer) = checkpoint_fixture_with_latency(latency);

    let enqueue = |servicer: &mut QemuLiveBlockIoServicer, seq: u32, request: &BlockRequest| {
        let payload = request
            .encode()
            .unwrap_or_else(|error| panic!("encode block request: {error}"));
        let frame = crucible_qemu_shmem::FrameEntry::new(u64::from(seq) * 100, 0, seq, &payload)
            .unwrap_or_else(|error| panic!("build block frame: {error}"));
        let pair = servicer
            .region
            .node_directed_ring_pair_mut(0, 0, SLOT_BLK_IO as u32, SLOT_BLK_IO as u32, 0)
            .unwrap_or_else(|error| panic!("borrow block rings: {error}"));
        pair.first
            .header
            .enqueue(pair.first.entries, &frame)
            .unwrap_or_else(|error| panic!("enqueue block frame: {error}"));
    };

    // Recording disabled by default: serviced ops are not buffered.
    enqueue(
        &mut servicer,
        1,
        &BlockRequest::write(1, 0, b"SKIP".to_vec()),
    );
    let step = servicer
        .service(100)
        .unwrap_or_else(|error| panic!("service disabled write: {error}"));
    assert_eq!(step.processed, 1);
    servicer.record_guest_tape_power_loss();
    assert!(servicer.drain_guest_tape_block_ops().is_empty());

    // Enable recording: capture exact write, flush, read, identify, and power_loss.
    servicer.set_guest_tape_recording(true);
    servicer.set_guest_tape_device_id(Some(String::from("disk0")));

    enqueue(
        &mut servicer,
        2,
        &BlockRequest::write(2, 64, b"DATA".to_vec()),
    );
    enqueue(&mut servicer, 3, &BlockRequest::flush(3));
    enqueue(&mut servicer, 4, &BlockRequest::read(4, 64, 4));
    enqueue(&mut servicer, 5, &BlockRequest::get_length(5));
    for tick in [200, 300, 400, 500] {
        let s = servicer
            .service(tick)
            .unwrap_or_else(|error| panic!("service recorded op: {error}"));
        assert_eq!(s.processed, 1);
    }
    servicer.record_guest_tape_power_loss();

    let ops = servicer.drain_guest_tape_block_ops();
    assert_eq!(ops.len(), 5);
    assert_eq!(ops[0].op_kind, "write");
    assert_eq!(ops[0].device_id.as_deref(), Some("disk0"));
    assert_eq!(ops[0].offset, 64);
    assert_eq!(ops[0].length, 4);
    assert_eq!(ops[0].hex.as_deref(), Some("44415441"));

    assert_eq!(ops[1].op_kind, "flush");
    assert_eq!(ops[1].device_id.as_deref(), Some("disk0"));
    assert_eq!(ops[1].hex, None);

    assert_eq!(ops[2].op_kind, "read");
    assert_eq!(ops[2].offset, 64);
    assert_eq!(ops[2].length, 4);
    assert_eq!(ops[2].hex, None);

    assert_eq!(ops[3].op_kind, "identify");
    assert_eq!(ops[3].offset, 0);
    assert_eq!(ops[3].length, 0);

    assert_eq!(ops[4].op_kind, "power_loss");
    assert_eq!(ops[4].device_id.as_deref(), Some("disk0"));

    // Subsequent drain is empty.
    assert!(servicer.drain_guest_tape_block_ops().is_empty());
}
