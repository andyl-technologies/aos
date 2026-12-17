//! Live `SLOT_BLK_IO` ring servicer and step/delivery reports.

use super::*;

/// A production host servicer for one live node's `SLOT_BLK_IO` rings.
pub struct QemuLiveBlockIoServicer {
    world_binding: Option<super::super::QemuWorldIoBinding>,
    pub(super) region: MappedSetupRegion,
    pub(super) device: QemuSharedBlockDevice,
    vm_slot: u32,
    pub(super) frames_processed: usize,
    pub(super) frames_delivered: usize,
    node_id: Option<String>,
    formal_sink: FormalSinkSlot,
    guest_tape_recording: bool,
    guest_tape_device_id: Option<String>,
    observed_guest_tape_block_ops: Vec<crucible_engine::GuestTapeBlockOp>,
}

fn guest_tape_block_op_from_request(
    device_id: Option<&str>,
    request: &BlockRequest,
) -> crucible_engine::GuestTapeBlockOp {
    let op_kind = match request.op {
        BlockOp::Read => "read",
        BlockOp::Write => "write",
        BlockOp::Flush => "flush",
        BlockOp::GetLength => "identify",
        BlockOp::Discard => "discard",
    };
    let (offset, length, hex) = match request.op {
        BlockOp::Read | BlockOp::Discard => (request.offset, request.count, None),
        BlockOp::Write => (
            request.offset,
            request.count,
            (!request.data.is_empty()).then(|| crucible_engine::encode_lower_hex(&request.data)),
        ),
        BlockOp::Flush | BlockOp::GetLength => (0, 0, None),
    };
    crucible_engine::GuestTapeBlockOp {
        op_kind: String::from(op_kind),
        device_id: device_id.map(str::to_owned),
        offset,
        length,
        hex,
        utf8: None,
        fua: false,
    }
}

impl QemuLiveBlockIoServicer {
    /// Returns a handle to this servicer's authoritative block device.
    #[must_use]
    pub fn shared_device(&self) -> QemuSharedBlockDevice {
        self.device.clone()
    }

    /// Attaches a zero-perturbation formal-trace observer sink to this servicer.
    ///
    /// [`FormalTraceEvent::DiskOpObserved`] events are emitted lazily on
    /// [`TraceChannel::DISK_IO`] during uncoordinated servicing passes and
    /// never allocate, enter checkpoints, or perturb simulation state when
    /// disabled.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the formal-trace observer sink attached to this servicer.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.formal_sink.set(sink);
    }

    /// Sets the logical node identifier stamped on emitted formal trace events.
    #[must_use]
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.set_node_id(node_id);
        self
    }

    /// Replaces the logical node identifier stamped on emitted formal trace events.
    pub fn set_node_id(&mut self, node_id: impl Into<String>) {
        self.node_id = Some(node_id.into());
    }

    /// Enables or disables zero-overhead guest-tape block-operation capture.
    ///
    /// When disabled, servicing performs zero extra peeking, decoding, hex
    /// encoding, or allocation and any buffered observations are cleared.
    pub fn set_guest_tape_recording(&mut self, enabled: bool) {
        self.guest_tape_recording = enabled;
        if !enabled {
            self.observed_guest_tape_block_ops.clear();
        }
    }

    /// Sets an explicit canonical block device identifier stamped on recorded
    /// [`crucible_engine::GuestTapeBlockOp`] records.
    pub fn set_guest_tape_device_id(&mut self, device_id: Option<String>) {
        self.guest_tape_device_id = device_id;
    }

    /// Drains all block operations observed since the previous quantum boundary.
    pub fn drain_guest_tape_block_ops(&mut self) -> Vec<crucible_engine::GuestTapeBlockOp> {
        if !self.guest_tape_recording && self.observed_guest_tape_block_ops.is_empty() {
            return Vec::new();
        }
        std::mem::take(&mut self.observed_guest_tape_block_ops)
    }

    /// Records a boundary `power_loss` (volatile-cache loss) event when guest-tape
    /// storage recording is active.
    pub fn record_guest_tape_power_loss(&mut self) {
        if !self.guest_tape_recording {
            return;
        }
        let device_id = self
            .guest_tape_device_id
            .as_deref()
            .or_else(|| self.world_binding.as_ref().map(|b| b.device_id()))
            .map(str::to_owned);
        self.observed_guest_tape_block_ops
            .push(crucible_engine::GuestTapeBlockOp {
                op_kind: String::from("power_loss"),
                device_id,
                offset: 0,
                length: 0,
                hex: None,
                utf8: None,
                fua: false,
            });
    }

    fn trace_node_id(&self) -> String {
        self.node_id
            .clone()
            .unwrap_or_else(|| format!("vm-slot-{}", self.vm_slot))
    }

    fn emit_disk_op_observed(
        &self,
        virtual_time_ticks: u64,
        request: &BlockRequest,
        response: &BlockResponse,
        logical_block_bytes: u32,
        durable_frontier_epoch: u64,
        fua: bool,
    ) {
        self.formal_sink.emit(TraceChannel::DISK_IO, || {
            let block_bytes = u64::from(logical_block_bytes.max(1));
            let (status_ok, status_code, errno) = block_response_status_fields(response);
            FormalTraceEvent::DiskOpObserved {
                virtual_time_ticks,
                node_id: self.trace_node_id(),
                op_kind: block_op_kind_name(request.op).to_owned(),
                lba: request.offset / block_bytes,
                len_bytes: request.count,
                epoch: durable_frontier_epoch,
                status_ok,
                status_code,
                errno,
                durable_frontier_epoch,
                fua,
                payload_prefix_hex: block_op_payload_prefix_hex(request, response),
            }
        });
    }

    /// Emits a [`FormalTraceEvent::DiskOpObserved`] with `op_kind = "power_loss"`
    /// recording the surviving `actual_durable_frontier()` after volatile cache
    /// discard.
    pub fn emit_disk_power_loss_observed(
        &self,
        virtual_time_ticks: u64,
        durable_frontier_epoch: u64,
    ) {
        self.formal_sink.emit(TraceChannel::DISK_IO, || {
            FormalTraceEvent::disk_power_loss(
                virtual_time_ticks,
                self.trace_node_id(),
                durable_frontier_epoch,
            )
        });
    }

    /// Clones this quiescent device onto one branch-private shared-memory ring.
    ///
    /// The immutable base image is shared, while [`BlockDevice::restore`]
    /// reconstructs an independent copy-on-write overlay, durability frontier,
    /// request queue, and in-flight response continuation. The source servicer
    /// and its notification channel remain unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError`] when the source is not
    /// quiescent, the private mapping differs from the captured topology, the
    /// device lock is poisoned, or the continuation cannot be restored.
    pub(crate) fn clone_hot_fork_continuation(
        &mut self,
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        execution_binding: ContentHash,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        let checkpoint = self.checkpoint(execution_binding)?;
        let base = self.device.lock()?.base().clone();
        let mut continuation = Self::from_bound_parts(
            shmem_fd,
            region_len,
            checkpoint.vm_slot,
            base,
            checkpoint.device.latency,
            self.world_binding.clone(),
        )?;
        continuation.restore_checkpoint(execution_binding, &checkpoint)?;
        continuation.node_id = self.node_id.clone();
        continuation.formal_sink = self.formal_sink.clone();
        continuation.guest_tape_recording = self.guest_tape_recording;
        continuation.guest_tape_device_id = self.guest_tape_device_id.clone();
        Ok(continuation)
    }

    /// Maps `shmem_fd` read-write and binds a deterministic block device to `vm_slot`.
    ///
    /// `size_bytes` sizes a deterministic base image whose
    /// byte `i` is `(i % 251) as u8`, so a read of any sector is reproducible
    /// without consulting any host file.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::MapRegion`] when the shared-memory
    /// region cannot be mapped, or [`QemuLiveBlockIoServicerError::Device`] when
    /// the I/O core rejects the ring capacities.
    pub fn from_shmem_fd(
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
        size_bytes: u64,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        Self::from_shmem_fd_with_base(
            shmem_fd,
            region_len,
            vm_slot,
            BaseImage::new(deterministic_base_image(size_bytes)),
        )
    }

    /// Maps the live block transport over one content-authenticated base image.
    ///
    /// This is the production constructor for World-declared storage. The base
    /// bytes are retained read-only by [`BlockDevice`]; all guest mutation lands
    /// in its checkpointed copy-on-write overlay.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::MapRegion`] when shared memory
    /// cannot be mapped, or [`QemuLiveBlockIoServicerError::Device`] when the
    /// deterministic I/O core rejects its clock or queue configuration.
    pub fn from_shmem_fd_with_base(
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
        base: BaseImage,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        Self::from_shmem_fd_with_base_and_latency(
            shmem_fd,
            region_len,
            vm_slot,
            base,
            BlockLatency::default(),
        )
    }

    /// Maps the live block transport with an explicit deterministic latency model.
    ///
    /// This constructor is used when a World's storage realization declares
    /// device timing rather than accepting [`BlockLatency::default`]. The model
    /// is part of the block-device snapshot, so an in-flight completion retains
    /// its timing across exact capture and restore.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::MapRegion`] when shared memory
    /// cannot be mapped, or [`QemuLiveBlockIoServicerError::Device`] when the
    /// deterministic I/O core rejects its clock or queue configuration.
    pub fn from_shmem_fd_with_base_and_latency(
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
        base: BaseImage,
        latency: BlockLatency,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        Self::from_bound_parts(shmem_fd, region_len, vm_slot, base, latency, None)
    }

    /// Maps a device queue with its explicit World-derived source identity.
    ///
    /// # Errors
    ///
    /// Rejects a binding of the wrong device family and the ordinary mapping or
    /// device-construction failures.
    pub fn from_shmem_fd_with_base_and_latency_and_binding(
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
        base: BaseImage,
        latency: BlockLatency,
        binding: super::super::QemuWorldIoBinding,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        if !binding.is_block() {
            return Err(QemuLiveBlockIoServicerError::Device {
                source: DeviceError::InvalidComputedResponse,
            });
        }
        Self::from_bound_parts(shmem_fd, region_len, vm_slot, base, latency, Some(binding))
    }

    fn from_bound_parts(
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
        base: BaseImage,
        latency: BlockLatency,
        world_binding: Option<super::super::QemuWorldIoBinding>,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        let region = mmap_setup_region(shmem_fd, region_len)
            .map_err(|source| QemuLiveBlockIoServicerError::MapRegion { source })?;
        let notification_region = mmap_setup_region(shmem_fd, region_len)
            .map_err(|source| QemuLiveBlockIoServicerError::MapRegion { source })?;
        let core = IoCore::new(
            world_binding
                .as_ref()
                .map_or(SLOT_BLK_IO as u32, |binding| binding.source_node()),
            SERVICER_INBOX_CAPACITY,
            SERVICER_OUTBOX_CAPACITY,
        )
        .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let device = QemuSharedBlockDevice::new(
            BlockDevice::new(core, base, latency),
            notification_region,
            vm_slot,
        );
        Ok(Self {
            world_binding,
            region,
            device,
            vm_slot,
            frames_processed: 0,
            frames_delivered: 0,
            node_id: None,
            formal_sink: FormalSinkSlot::none(),
            guest_tape_recording: false,
            guest_tape_device_id: None,
            observed_guest_tape_block_ops: Vec::new(),
        })
    }

    /// Replaces the deterministic latency model for future block admissions.
    ///
    /// This is the production activation seam for a model that must take effect
    /// after fault-free firmware discovery. Any response already in flight keeps
    /// its previously computed delivery coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn set_latency_model(
        &mut self,
        latency: BlockLatency,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device.lock()?.set_latency_model(latency);
        Ok(())
    }

    /// Restores a block-device continuation onto the checkpoint-paired region.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::MapRegion`] when the region cannot
    /// be mapped or [`QemuLiveBlockIoServicerError::Device`] when the device
    /// snapshot is malformed or its deterministic base identity differs.
    pub fn restore_from_shmem_fd_with_base(
        shmem_fd: BorrowedFd<'_>,
        region_len: u64,
        expected_execution_binding: ContentHash,
        checkpoint: QemuLiveBlockIoServicerCheckpoint,
        base: BaseImage,
    ) -> Result<Self, QemuLiveBlockIoServicerError> {
        if checkpoint.world_binding.as_ref().is_some_and(|binding| {
            !binding.is_block() || binding.source_node() != checkpoint.device.core.src_node
        }) {
            return Err(QemuLiveBlockIoServicerError::CheckpointRegionMismatch);
        }
        if checkpoint.execution_binding != expected_execution_binding {
            return Err(QemuLiveBlockIoServicerError::CheckpointBindingMismatch);
        }
        if region_len != checkpoint.region_header.region_size {
            return Err(QemuLiveBlockIoServicerError::CheckpointRegionMismatch);
        }
        let mut region = mmap_setup_region(shmem_fd, region_len)
            .map_err(|source| QemuLiveBlockIoServicerError::MapRegion { source })?;
        let notification_region = mmap_setup_region(shmem_fd, region_len)
            .map_err(|source| QemuLiveBlockIoServicerError::MapRegion { source })?;
        if !same_region_layout(region.header_snapshot(), checkpoint.region_header) {
            return Err(QemuLiveBlockIoServicerError::CheckpointRegionMismatch);
        }
        if base.len() != checkpoint.size_bytes {
            return Err(QemuLiveBlockIoServicerError::CheckpointBindingMismatch);
        }
        let device = BlockDevice::restore(&checkpoint.device, base, None)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let pair = region
            .node_directed_ring_pair_mut(
                checkpoint.vm_slot,
                checkpoint.vm_slot,
                SLOT_BLK_IO as u32,
                SLOT_BLK_IO as u32,
                checkpoint.vm_slot,
            )
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let request_depth = pair
            .first
            .header
            .live_len(pair.first.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let response_depth = pair
            .second
            .header
            .live_len(pair.second.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        if request_depth != 0 || response_depth != 0 {
            return Err(QemuLiveBlockIoServicerError::RestoreRegionNotEmpty {
                request_depth,
                response_depth,
            });
        }
        pair.first
            .header
            .restore(pair.first.entries, &checkpoint.requests)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        pair.second
            .header
            .restore(pair.second.entries, &checkpoint.responses)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        pair.node_slot
            .store_device_completion_deadline_tick(device.next_exact_local_event().unwrap_or(0));
        Ok(Self {
            world_binding: checkpoint.world_binding.clone(),
            region,
            device: QemuSharedBlockDevice::new(device, notification_region, checkpoint.vm_slot),
            vm_slot: checkpoint.vm_slot,
            frames_processed: checkpoint.frames_processed,
            frames_delivered: checkpoint.frames_delivered,
            node_id: None,
            formal_sink: FormalSinkSlot::none(),
            guest_tape_recording: false,
            guest_tape_device_id: None,
            observed_guest_tape_block_ops: Vec::new(),
        })
    }

    /// Captures the complete device and quiesced ring state.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::RegionAccess`] when the block
    /// rings cannot be borrowed or [`QemuLiveBlockIoServicerError::Device`]
    /// when either ring cannot be snapshotted exactly.
    pub fn checkpoint(
        &mut self,
        execution_binding: ContentHash,
    ) -> Result<QemuLiveBlockIoServicerCheckpoint, QemuLiveBlockIoServicerError> {
        let pause_requested = self.region.header_snapshot().pause_requested != 0;
        let pair = self
            .region
            .node_directed_ring_pair_mut(
                self.vm_slot,
                self.vm_slot,
                SLOT_BLK_IO as u32,
                SLOT_BLK_IO as u32,
                self.vm_slot,
            )
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let node = pair.node_slot.snapshot();
        if !checkpoint_boundary_is_quiescent(node.status, node.device_io_active, pause_requested) {
            return Err(QemuLiveBlockIoServicerError::CheckpointNotQuiescent);
        }
        let requests = pair
            .first
            .header
            .snapshot(pair.first.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let responses = pair
            .second
            .header
            .snapshot(pair.second.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let device = self.device.lock()?;
        Ok(QemuLiveBlockIoServicerCheckpoint {
            world_binding: self.world_binding.clone(),
            execution_binding,
            storage_device: None,
            region_header: self.region.header_snapshot(),
            vm_slot: self.vm_slot,
            size_bytes: device.length(),
            device: device.snapshot(),
            requests,
            responses,
            frames_processed: self.frames_processed,
            frames_delivered: self.frames_delivered,
        })
    }

    /// Atomically restores a paired device and ring continuation in place.
    ///
    /// The target device is reconstructed and both ring snapshots are validated
    /// before live device state changes. If the second ring unexpectedly rejects
    /// restoration, the first ring is rolled back to its exact prior snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the execution binding, region layout, base image,
    /// guest boundary, device snapshot, or either ring snapshot does not match.
    pub fn restore_checkpoint(
        &mut self,
        expected_execution_binding: ContentHash,
        checkpoint: &QemuLiveBlockIoServicerCheckpoint,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.validate_checkpoint(expected_execution_binding, checkpoint)?;
        let base = self.device.lock()?.base().clone();
        let staged_device = BlockDevice::restore(&checkpoint.device, base, None)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let pair = self
            .region
            .node_directed_ring_pair_mut(
                self.vm_slot,
                self.vm_slot,
                SLOT_BLK_IO as u32,
                SLOT_BLK_IO as u32,
                self.vm_slot,
            )
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let prior_requests = pair
            .first
            .header
            .snapshot(pair.first.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        pair.first
            .header
            .restore(pair.first.entries, &checkpoint.requests)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        if let Err(source) = pair
            .second
            .header
            .restore(pair.second.entries, &checkpoint.responses)
        {
            pair.first
                .header
                .restore(pair.first.entries, &prior_requests)
                .map_err(DeviceError::from)
                .map_err(|rollback| QemuLiveBlockIoServicerError::Device { source: rollback })?;
            return Err(QemuLiveBlockIoServicerError::Device {
                source: DeviceError::from(source),
            });
        }
        pair.node_slot.store_device_completion_deadline_tick(
            staged_device.next_exact_local_event().unwrap_or(0),
        );
        *self.device.lock()? = staged_device;
        self.frames_processed = checkpoint.frames_processed;
        self.frames_delivered = checkpoint.frames_delivered;
        self.observed_guest_tape_block_ops.clear();
        Ok(())
    }

    /// Validates an in-place restore without changing live continuation state.
    ///
    /// This is the prepare half of a paired host/QEMU restore transaction. A
    /// successful return proves that the execution identity, shared-memory
    /// geometry, current quiescent boundary, ring snapshots, and block-device
    /// snapshot can all be restored before QMP is allowed to load VMState.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`Self::restore_checkpoint`]
    /// without modifying either shared-memory ring or the live device.
    pub fn validate_checkpoint(
        &mut self,
        expected_execution_binding: ContentHash,
        checkpoint: &QemuLiveBlockIoServicerCheckpoint,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        if self.world_binding != checkpoint.world_binding {
            return Err(QemuLiveBlockIoServicerError::CheckpointRegionMismatch);
        }
        if checkpoint.execution_binding != expected_execution_binding {
            return Err(QemuLiveBlockIoServicerError::CheckpointBindingMismatch);
        }
        let device = self.device.lock()?;
        if checkpoint.region_header.region_size != self.region.header_snapshot().region_size
            || !same_region_layout(self.region.header_snapshot(), checkpoint.region_header)
            || checkpoint.vm_slot != self.vm_slot
            || checkpoint.size_bytes != device.length()
            || checkpoint.device.core.src_node != device.core().snapshot().src_node
        {
            return Err(QemuLiveBlockIoServicerError::CheckpointRegionMismatch);
        }
        checkpoint
            .requests
            .canonical_bytes()
            .and_then(|_| checkpoint.responses.canonical_bytes())
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let _staged_device = BlockDevice::restore(&checkpoint.device, device.base().clone(), None)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        drop(device);
        let pause_requested = self.region.header_snapshot().pause_requested != 0;
        let pair = self
            .region
            .node_directed_ring_pair_mut(
                self.vm_slot,
                self.vm_slot,
                SLOT_BLK_IO as u32,
                SLOT_BLK_IO as u32,
                self.vm_slot,
            )
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let node = pair.node_slot.snapshot();
        if !checkpoint_boundary_is_quiescent(node.status, node.device_io_active, pause_requested) {
            return Err(QemuLiveBlockIoServicerError::CheckpointNotQuiescent);
        }
        Ok(())
    }

    /// Reports whether a quiescent guest transport has pending host durability.
    ///
    /// A true result means both shared-memory rings and every request/response
    /// queue are empty, while an accepted controller, cache, or media mutation
    /// remains in the checkpointed storage state. This is the savevm-safe
    /// boundary: QEMU has no block coroutine for `bdrv_drain_all_begin()` to
    /// wait on, but exact restore still has real Apache-side work to preserve.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError`] when either mapped ring cannot
    /// be snapshotted consistently.
    pub fn has_pending_work(&mut self) -> Result<bool, QemuLiveBlockIoServicerError> {
        let pair = self
            .region
            .node_directed_ring_pair_mut(
                self.vm_slot,
                self.vm_slot,
                SLOT_BLK_IO as u32,
                SLOT_BLK_IO as u32,
                self.vm_slot,
            )
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let requests = pair
            .first
            .header
            .snapshot(pair.first.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let responses = pair
            .second
            .header
            .snapshot(pair.second.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let device = self.device.lock()?.snapshot();
        let transport_quiescent = requests.frames.is_empty()
            && responses.frames.is_empty()
            && device.core.inbox.is_empty()
            && device.core.inflight.is_empty()
            && device.core.outbox.is_empty();
        Ok(transport_quiescent && device.storage_faults.has_pending_durability_continuation())
    }

    /// Drains newly arrived requests and delivers responses due at `guest_icount`.
    ///
    /// COMPUTEs every request frame on the VM-to-device ring into an ordered
    /// in-flight response, then publishes every in-flight response whose
    /// `delivery_icount` is at or below `guest_icount` onto the device-to-VM ring
    /// (waking the guest slot when at least one is published).
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::RegionAccess`] when the mapped
    /// `SLOT_BLK_IO` rings cannot be borrowed, or
    /// [`QemuLiveBlockIoServicerError::Device`] when request COMPUTE, delivery, or
    /// ring publication fails.
    pub fn service(
        &mut self,
        guest_icount: u64,
    ) -> Result<QemuLiveBlockIoServiceStep, QemuLiveBlockIoServicerError> {
        let pending_disk_op = self
            .formal_sink
            .is_enabled(TraceChannel::DISK_IO)
            .then(|| self.peek_head_block_request())
            .flatten();
        let intake = self.process_one_storage_request()?;
        let delivery = self.advance_storage_to(guest_icount)?;
        if intake.processed > 0
            && let Some(request) = pending_disk_op
            && let Ok(device) = self.device.lock()
        {
            let state = device.storage_fault_state();
            let logical_block_bytes = state.config().atomic_write_bytes;
            let completion_durability = state.config().completion_durability;
            let durable_frontier_epoch = state.actual_durable_frontier();
            drop(device);
            let ticks = intake
                .computed_completion_icount
                .or(intake.first_request_icount)
                .unwrap_or(guest_icount);
            let fua = block_op_is_fua(request.op, None, completion_durability);
            let response = BlockResponse::ok_for(request.identity(), Vec::new());
            self.emit_disk_op_observed(
                ticks,
                &request,
                &response,
                logical_block_bytes,
                durable_frontier_epoch,
                fua,
            );
        }
        Ok(QemuLiveBlockIoServiceStep {
            processed: intake.processed,
            write_frames_processed: intake.write_frames_processed,
            delivered: delivery.delivered,
            first_request_icount: intake.first_request_icount,
            computed_completion_icount: intake.computed_completion_icount,
            next_completion_icount: delivery.next_completion_icount,
            choice_pause_icount: None,
        })
    }

    fn peek_head_block_request(&mut self) -> Option<BlockRequest> {
        let vm_slot = self.vm_slot;
        let blk_slot = SLOT_BLK_IO as u32;
        let pair = self
            .region
            .node_directed_ring_pair_mut(vm_slot, vm_slot, blk_slot, blk_slot, vm_slot)
            .ok()?;
        let frame = pair.first.header.peek(pair.first.entries).ok()??;
        let payload = frame.payload().ok()?;
        BlockRequest::decode(payload).ok()
    }

    /// Services pre-ready guest discovery with explicit fault-free decisions.
    ///
    /// QEMU performs virtio block discovery before the scheduler admits the
    /// scenario's first fault coordinate. This method drives the same staged
    /// opportunity machinery as production, but installs explicit fault-free
    /// decisions because signal time has not started. It must never be called
    /// after the live coordinator is installed.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError`] for malformed initialization
    /// traffic, stage/clock failures, or failure to settle within the hard bound.
    pub fn service_fault_free_initialization(
        &mut self,
        guest_icount: u64,
    ) -> Result<QemuLiveBlockIoServiceStep, QemuLiveBlockIoServicerError> {
        let now_tick = guest_icount;
        let mut aggregate = QemuLiveBlockIoServiceStep::default();
        for _ in 0..INITIALIZATION_SETTLE_STEPS {
            let pin = self.pin_next_request_completion()?;
            if let Some(observed) = pin.observed {
                let request = observed
                    .request
                    .ok_or(QemuLiveBlockIoServicerError::MalformedInitializationRequest)?;
                let length_bytes = self
                    .device
                    .lock()?
                    .storage_fault_state()
                    .config()
                    .length_bytes;
                let mut directive = ResolvedBlockFaultDirective::fault_free(&request, length_bytes);
                directive.request_sequence = observed.request_sequence;
                directive.execution_ticks = observed.request_icount;
                self.install_storage_fault_directive(request.identity(), directive)?;
            }

            let intake = self.process_one_storage_request()?;
            aggregate.absorb_intake(intake)?;
            let mut installed = false;
            while let Some(opportunity) = self.next_storage_execution_opportunity(now_tick)? {
                let mut directive = opportunity.admission.clone();
                directive.execution_ticks = opportunity.ready_ticks;
                self.install_storage_execution_directive(ResolvedBlockExecutionDirective {
                    opportunity,
                    directive,
                })?;
                installed = true;
            }
            while let Some(opportunity) =
                self.next_storage_request_persistence_opportunity(now_tick)?
            {
                let mut directive = opportunity.resolved.clone();
                directive.execution_ticks = opportunity.ready_ticks;
                self.install_storage_request_persistence_directive(
                    ResolvedBlockRequestPersistenceDirective {
                        opportunity,
                        directive,
                    },
                )?;
                installed = true;
            }
            while let Some(opportunity) = self.next_storage_persistence_opportunity(now_tick)? {
                self.install_storage_persistence_media_directive(
                    ResolvedBlockPersistenceMediaDirective {
                        opportunity,
                        flash_rules: Vec::new(),
                    },
                )?;
                installed = true;
            }
            let mut delivered_disk_ops = Vec::new();
            while let Some(opportunity) = self.next_storage_delivery_opportunity(now_tick)? {
                if self.formal_sink.is_enabled(TraceChannel::DISK_IO) {
                    let (logical_block_bytes, completion_durability, fallback_frontier) = {
                        let device = self.device.lock()?;
                        let state = device.storage_fault_state();
                        (
                            state.config().atomic_write_bytes,
                            state.config().completion_durability,
                            state.actual_durable_frontier(),
                        )
                    };
                    let fua = block_op_is_fua(
                        opportunity.request.op,
                        opportunity.required_durable_frontier,
                        completion_durability,
                    );
                    delivered_disk_ops.push((
                        opportunity.ready_ticks,
                        opportunity.request.clone(),
                        opportunity.response.clone(),
                        logical_block_bytes,
                        fallback_frontier,
                        fua,
                    ));
                }
                let directive = opportunity.resolved.clone();
                self.install_storage_delivery_directive(ResolvedBlockDeliveryDirective {
                    opportunity,
                    directive,
                })?;
                installed = true;
            }
            let delivery = self.advance_storage_to(guest_icount)?;
            if !delivered_disk_ops.is_empty() {
                let post_frontier = self
                    .device
                    .lock()
                    .ok()
                    .map(|device| device.storage_fault_state().actual_durable_frontier());
                for (ticks, request, response, logical_block_bytes, fallback_frontier, fua) in
                    delivered_disk_ops
                {
                    let durable_frontier_epoch = post_frontier.unwrap_or(fallback_frontier);
                    self.emit_disk_op_observed(
                        ticks,
                        &request,
                        &response,
                        logical_block_bytes,
                        durable_frontier_epoch,
                        fua,
                    );
                }
            }
            aggregate.absorb_delivery(delivery)?;
            if intake.processed == 0 && !installed && delivery.delivered == 0 {
                return Ok(aggregate);
            }
        }
        Err(QemuLiveBlockIoServicerError::InitializationDidNotSettle)
    }

    /// Consumes at most one directive-authorized request without advancing time.
    ///
    /// Separating intake from [`Self::advance_storage_to`] gives the production
    /// coordinator an exact seam at which to evaluate resolve/persist phases
    /// after queue release and before any device mutation becomes visible.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::RegionAccess`] for an inaccessible
    /// ring pair or [`QemuLiveBlockIoServicerError::Device`] when request intake
    /// is malformed or lacks its required admission directive.
    pub fn process_one_storage_request(
        &mut self,
    ) -> Result<QemuLiveBlockIoIntakeStep, QemuLiveBlockIoServicerError> {
        let Self {
            world_binding,
            region,
            device,
            vm_slot,
            frames_processed,
            guest_tape_recording,
            guest_tape_device_id,
            observed_guest_tape_block_ops,
            ..
        } = self;
        let vm_slot = *vm_slot;
        let blk_slot = SLOT_BLK_IO as u32;

        let pair = region
            .node_directed_ring_pair_mut(vm_slot, vm_slot, blk_slot, blk_slot, vm_slot)
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let MappedNodeRingPairMut {
            node_slot,
            first,
            second,
            ..
        } = pair;
        let MappedDirectedRingMut {
            header: request_header,
            entries: request_entries,
            ..
        } = first;
        let _ = second;

        // Zero-overhead when guest-tape recording is disabled: skip ring peek,
        // request decode, and hex encoding completely.
        let pending_tape_op = if *guest_tape_recording {
            let device_id = guest_tape_device_id
                .as_deref()
                .or_else(|| world_binding.as_ref().map(|binding| binding.device_id()));
            request_header
                .peek(request_entries)
                .ok()
                .flatten()
                .and_then(|frame| {
                    let payload = frame.payload().ok()?;
                    let request = BlockRequest::decode(payload).ok()?;
                    Some(guest_tape_block_op_from_request(device_id, &request))
                })
        } else {
            None
        };

        let mut device = device.lock()?;

        let inbox = device
            .process_one_shmem_request(request_header, request_entries, node_slot)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        if inbox.processed > 0
            && let Some(op) = pending_tape_op
        {
            observed_guest_tape_block_ops.push(op);
        }
        let write_frames_processed = inbox
            .request_kinds
            .iter()
            .filter(|kind| **kind == Some(1))
            .count();
        *frames_processed += inbox.processed;
        let computed_completion_icount = (inbox.processed > 0)
            .then(|| device.next_exact_local_event())
            .flatten();

        let next_completion_icount = device.next_exact_local_event();
        node_slot.store_device_completion_deadline_tick(next_completion_icount.unwrap_or(0));
        if inbox.processed > 0 && next_completion_icount.is_some() {
            node_slot
                .wake_for_device_io_release()
                .map_err(DeviceError::from)
                .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        }
        Ok(QemuLiveBlockIoIntakeStep {
            processed: inbox.processed,
            write_frames_processed,
            first_request_icount: inbox.first_request_icount,
            computed_completion_icount,
            next_completion_icount,
        })
    }

    /// Advances deterministic storage state and publishes responses due at `guest_icount`.
    ///
    /// The production coordinator calls this only after installing every exact
    /// opportunity decision ready at or before the requested coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::RegionAccess`] for an inaccessible
    /// response ring or [`QemuLiveBlockIoServicerError::Device`] when time
    /// regresses, an opportunity remains unresolved, or publication fails.
    pub fn advance_storage_to(
        &mut self,
        guest_icount: u64,
    ) -> Result<QemuLiveBlockIoDeliveryStep, QemuLiveBlockIoServicerError> {
        self.advance_storage_to_with_completions(guest_icount)
            .map(|(step, _completed_ticks)| step)
    }

    /// Advances the block device, publishes due responses, and returns each
    /// delivered response's exact deterministic completion tick.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::RegionAccess`] for an inaccessible
    /// response ring or [`QemuLiveBlockIoServicerError::Device`] when time
    /// regresses, an opportunity remains unresolved, or publication fails.
    pub fn advance_storage_to_with_completions(
        &mut self,
        guest_icount: u64,
    ) -> Result<(QemuLiveBlockIoDeliveryStep, Vec<u64>), QemuLiveBlockIoServicerError> {
        let Self {
            region,
            device,
            vm_slot,
            frames_delivered,
            ..
        } = self;
        let vm_slot = *vm_slot;
        let blk_slot = SLOT_BLK_IO as u32;
        let pair = region
            .node_directed_ring_pair_mut(vm_slot, vm_slot, blk_slot, blk_slot, vm_slot)
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let mut device = device.lock()?;
        let delivery = device
            .advance_to_mapped_ring(guest_icount, pair.second, pair.node_slot)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        *frames_delivered += delivery.delivered;
        let next_completion_icount = device.next_exact_local_event();
        pair.node_slot
            .store_device_completion_deadline_tick(next_completion_icount.unwrap_or(0));
        Ok((
            QemuLiveBlockIoDeliveryStep {
                delivered: delivery.delivered,
                next_completion_icount,
            },
            delivery.delivered_completion_ticks,
        ))
    }

    /// Installs the fully resolved directive for the currently pinned request.
    ///
    /// The owner must resolve the directive from the exact request returned by
    /// [`Self::pin_next_request_completion`] and install it before calling
    /// [`Self::service`]. Installation is transactional and cannot dequeue the
    /// shared-memory request.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the directive is
    /// malformed, duplicated, exceeds a hard state bound, or requests a live
    /// transport capability that is not yet bound.
    pub fn install_storage_fault_directive(
        &mut self,
        identity: BlockRequestIdentity,
        directive: ResolvedBlockFaultDirective,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .install_storage_fault_directive(identity, directive)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Replaces the pristine write-through state with admitted World durability.
    ///
    /// `require_directives` must be true for a signal-driven production device;
    /// the false setting is reserved for explicitly fault-free servicing runs.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the configuration is
    /// malformed, differs from the base-image length, or device state is no
    /// longer pristine.
    pub fn configure_storage_faults(
        &mut self,
        config: BlockDurabilityConfig,
        require_directives: bool,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        let mut device = self.device.lock()?;
        device
            .configure_storage_faults(config, require_directives)
            .and_then(|()| {
                if require_directives {
                    device.require_storage_execution_opportunities()?;
                    device.require_storage_persistence_media_opportunities()?;
                }
                Ok(())
            })
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the first request ready for resolve/persist evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn next_storage_execution_opportunity(
        &self,
        now_tick: u64,
    ) -> Result<Option<BlockExecutionOpportunity>, QemuLiveBlockIoServicerError> {
        Ok(self
            .device
            .lock()?
            .next_storage_execution_opportunity(now_tick))
    }

    /// Installs the complete resolve/persist decision for one staged request.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the directive is
    /// stale, repeated, malformed, or belongs to another request.
    pub fn install_storage_execution_directive(
        &mut self,
        directive: ResolvedBlockExecutionDirective,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .install_storage_execution_directive(directive)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the next resolved request awaiting persist-phase evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn next_storage_request_persistence_opportunity(
        &self,
        now_tick: u64,
    ) -> Result<Option<BlockRequestPersistenceOpportunity>, QemuLiveBlockIoServicerError> {
        Ok(self
            .device
            .lock()?
            .next_storage_request_persistence_opportunity(now_tick))
    }

    /// Installs the complete persist decision for one exact request mutation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the decision is
    /// stale, repeated, malformed, or changes an earlier phase.
    pub fn install_storage_request_persistence_directive(
        &mut self,
        directive: ResolvedBlockRequestPersistenceDirective,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .install_storage_request_persistence_directive(directive)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the next computed completion ready for deliver-phase evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn next_storage_delivery_opportunity(
        &self,
        now_tick: u64,
    ) -> Result<Option<BlockDeliveryOpportunity>, QemuLiveBlockIoServicerError> {
        Ok(self
            .device
            .lock()?
            .next_storage_delivery_opportunity(now_tick))
    }

    /// Installs one exact deliver-phase decision for a computed completion.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the decision is
    /// stale, repeated, malformed, or changes an earlier phase.
    pub fn install_storage_delivery_directive(
        &mut self,
        directive: ResolvedBlockDeliveryDirective,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .install_storage_delivery_directive(directive)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the complete deterministic storage-fault continuation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn storage_fault_state(&self) -> Result<BlockFaultState, QemuLiveBlockIoServicerError> {
        Ok(self.device.lock()?.storage_fault_state().clone())
    }

    /// Returns the aggregate pending count and largest retained request extent.
    ///
    /// # Errors
    ///
    /// Returns an error when the device lock is poisoned or its retained usage
    /// cannot be represented.
    pub fn storage_pending_operation_usage(
        &self,
    ) -> Result<(u64, u64), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .storage_fault_state()
            .pending_operation_usage()
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns current media intervals and prospective new rule ownership.
    ///
    /// # Errors
    ///
    /// Returns an error when the device lock is poisoned or either count cannot
    /// be represented.
    pub fn storage_media_rule_usage(
        &self,
        rules: &[ResolvedBlockMediaRule],
    ) -> Result<(u64, u64), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .storage_fault_state()
            .media_rule_usage(rules)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Restores an exact state captured before an uncommitted host transaction.
    pub(crate) fn restore_storage_fault_state(
        &mut self,
        state: BlockFaultState,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .restore_storage_fault_state(state)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the next physical persistence opportunity ready at `now_tick`.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn next_storage_persistence_opportunity(
        &self,
        now_tick: u64,
    ) -> Result<Option<BlockPersistenceOpportunity>, QemuLiveBlockIoServicerError> {
        Ok(self
            .device
            .lock()?
            .next_storage_persistence_opportunity(now_tick))
    }

    /// Installs a resolved directive for one exact physical-media opportunity.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the directive is
    /// stale, malformed, duplicated, or exceeds a hard state bound.
    pub fn install_storage_persistence_media_directive(
        &mut self,
        directive: ResolvedBlockPersistenceMediaDirective,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .install_storage_persistence_media_directive(directive)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Borrows completed physical-media outcomes without acknowledging them.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn storage_persistence_media_outcomes(
        &self,
    ) -> Result<Vec<BlockPersistenceMediaOutcome>, QemuLiveBlockIoServicerError> {
        Ok(self
            .device
            .lock()?
            .storage_persistence_media_outcomes()
            .to_vec())
    }

    /// Borrows integrated storage-service evidence without acknowledging it.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn storage_service_outcomes(
        &self,
    ) -> Result<Vec<BlockServiceCompletion>, QemuLiveBlockIoServicerError> {
        Ok(self.device.lock()?.storage_service_outcomes().to_vec())
    }

    /// Returns all pending storage outcomes in exact causal generation order.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when checkpointed
    /// outcome-order state is invalid.
    pub fn storage_outcomes(
        &self,
    ) -> Result<Vec<BlockStorageOutcome>, QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .storage_outcomes()
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Drains all storage outcomes in exact causal generation order.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] without mutation when
    /// checkpointed outcome-order state is invalid.
    pub fn drain_storage_outcomes(
        &mut self,
    ) -> Result<Vec<BlockStorageOutcome>, QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .drain_storage_outcomes()
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Drops exact volatile-cache entries at a scheduler-authorized boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the selection is
    /// not an exact subset of the currently live volatile-cache entries.
    pub fn lose_storage_volatile(
        &mut self,
        sequences: &[u64],
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .lose_storage_volatile(sequences)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Drops exact controller-buffer entries at a scheduler-authorized boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the selection is
    /// not an exact subset of the currently live controller-buffer entries.
    pub fn lose_storage_controller(
        &mut self,
        sequences: &[u64],
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .lose_storage_controller(sequences)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Releases one retained storage completion as recovery or timeout.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] when the request is not
    /// retained or its response cannot be scheduled at the current boundary.
    pub fn release_storage_completion(
        &mut self,
        identity: BlockRequestIdentity,
        release: BlockRetainedRelease,
    ) -> Result<BlockRetainedReleaseOutcome, QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .release_storage_completion(identity, release)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Atomically releases a batch of retained storage completions.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::Device`] without changing the
    /// device when any release or response reservation fails.
    pub fn release_storage_completions(
        &mut self,
        releases: &[(BlockRequestIdentity, BlockRetainedRelease)],
    ) -> Result<Vec<BlockRetainedReleaseOutcome>, QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .release_storage_completions(releases)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Predicts a retained-completion release batch without changing the device.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::release_storage_completions`].
    pub fn preview_storage_completion_releases(
        &self,
        releases: &[(BlockRequestIdentity, BlockRetainedRelease)],
    ) -> Result<Vec<BlockRetainedReleaseOutcome>, QemuLiveBlockIoServicerError> {
        self.device
            .lock()?
            .preview_storage_completion_releases(releases)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Pins the head request's completion coordinate without COMPUTE or dequeue.
    ///
    /// The method observes at most the SPSC head, computes its completion icount
    /// from the in-band request icount and the device latency model, and
    /// publishes the earliest pending completion to the VM slot before any host
    /// worker receives the request. Repeated calls for the same head are
    /// idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::RegionAccess`] when the mapped
    /// rings cannot be borrowed, or [`QemuLiveBlockIoServicerError::Device`] for
    /// malformed frame payloads, completion arithmetic failure, or a completion
    /// coordinate already in the device core's past.
    pub fn pin_next_request_completion(
        &mut self,
    ) -> Result<QemuLiveBlockIoHostWorkPin, QemuLiveBlockIoServicerError> {
        let Self {
            region,
            device,
            vm_slot,
            frames_processed,
            ..
        } = self;
        let request_sequence = u64::try_from(*frames_processed)
            .map_err(|_error| QemuLiveBlockIoServicerError::RequestSequenceOverflow)?;
        let vm_slot = *vm_slot;
        let blk_slot = SLOT_BLK_IO as u32;
        let pair = region
            .node_directed_ring_pair_mut(vm_slot, vm_slot, blk_slot, blk_slot, vm_slot)
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        let node_slot = pair.node_slot;
        let request = pair
            .first
            .header
            .peek(pair.first.entries)
            .map_err(DeviceError::from)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let device = device.lock()?;

        let observed = request
            .map(|frame| {
                let payload = frame.payload().map_err(DeviceError::from)?;
                let decoded = BlockRequest::decode(payload).ok();
                let request_id = decoded.as_ref().map_or(0, |request| request.request_id);
                let request = Request::new(frame.delivery_icount, request_id, payload.to_vec());
                let completion_icount = device
                    .core()
                    .compute_delivery_icount(&request, device.latency_model())?;
                if completion_icount < device.core().current_icount() {
                    return Err(DeviceError::DeliveryInPast {
                        delivery_icount: completion_icount,
                        current_icount: device.core().current_icount(),
                    });
                }
                Ok(QemuLiveBlockIoObservedRequest {
                    request_sequence,
                    request_icount: frame.delivery_icount,
                    completion_icount,
                    request: decoded,
                    wire_digest: *blake3::hash(payload).as_bytes(),
                })
            })
            .transpose()
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;

        let next_completion_icount = device
            .next_exact_local_event()
            .into_iter()
            .chain(observed.as_ref().map(|request| request.completion_icount))
            .min();
        node_slot.store_device_completion_deadline_tick(next_completion_icount.unwrap_or(0));
        Ok(QemuLiveBlockIoHostWorkPin {
            observed,
            next_completion_icount,
        })
    }

    /// Returns the cumulative number of request frames processed so far.
    #[must_use]
    pub const fn frames_processed(&self) -> usize {
        self.frames_processed
    }

    /// Returns the cumulative number of response frames delivered so far.
    #[must_use]
    pub const fn frames_delivered(&self) -> usize {
        self.frames_delivered
    }

    /// Returns the device's next completion icount, when a response is in flight.
    ///
    /// This is the exact device horizon: a blocked guest cannot complete its
    /// request until virtual time reaches this icount, so a time-owning plugin
    /// must advance to it before the response can be delivered.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when another
    /// thread panicked while holding the authoritative device lock.
    pub fn next_completion_icount(&self) -> Result<Option<u64>, QemuLiveBlockIoServicerError> {
        Ok(self.device.lock()?.next_exact_local_event())
    }
}

/// The per-call outcome of one [`QemuLiveBlockIoServicer::service`] step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QemuLiveBlockIoServiceStep {
    /// Request frames drained and COMPUTEd this call.
    pub processed: usize,
    /// Write request frames drained and COMPUTEd this call.
    pub write_frames_processed: usize,
    /// Response frames published to the response ring this call.
    pub delivered: usize,
    /// Submit icount carried by the request COMPUTEd this call.
    pub first_request_icount: Option<u64>,
    /// Completion icount pinned for the request COMPUTEd this call.
    pub computed_completion_icount: Option<u64>,
    /// The device's next completion icount after this call, when one is pending.
    pub next_completion_icount: Option<u64>,
    /// Exact device completion deadline tick (`T_op`) where a pre-op storage
    /// choice pause stopped before committing an un-overridden searchable op.
    pub choice_pause_icount: Option<u64>,
}

impl QemuLiveBlockIoServiceStep {
    fn absorb_intake(
        &mut self,
        intake: QemuLiveBlockIoIntakeStep,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.processed = self
            .processed
            .checked_add(intake.processed)
            .ok_or(QemuLiveBlockIoServicerError::ServiceAccountingOverflow)?;
        self.write_frames_processed = self
            .write_frames_processed
            .checked_add(intake.write_frames_processed)
            .ok_or(QemuLiveBlockIoServicerError::ServiceAccountingOverflow)?;
        self.first_request_icount = self.first_request_icount.or(intake.first_request_icount);
        self.computed_completion_icount = self
            .computed_completion_icount
            .or(intake.computed_completion_icount);
        self.next_completion_icount = intake.next_completion_icount;
        Ok(())
    }

    fn absorb_delivery(
        &mut self,
        delivery: QemuLiveBlockIoDeliveryStep,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.delivered = self
            .delivered
            .checked_add(delivery.delivered)
            .ok_or(QemuLiveBlockIoServicerError::ServiceAccountingOverflow)?;
        self.next_completion_icount = delivery.next_completion_icount;
        Ok(())
    }
}

/// Request-intake half of one staged block servicing pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuLiveBlockIoIntakeStep {
    /// Request frames consumed in this pass (zero or one).
    pub processed: usize,
    /// Consumed write frames (zero or one).
    pub write_frames_processed: usize,
    /// Submit icount carried by the consumed request.
    pub first_request_icount: Option<u64>,
    /// Provisional exact local event after intake.
    pub computed_completion_icount: Option<u64>,
    /// Earliest exact local event after intake.
    pub next_completion_icount: Option<u64>,
}

/// Delivery half of one staged block servicing pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuLiveBlockIoDeliveryStep {
    /// Responses published to the guest ring.
    pub delivered: usize,
    /// Earliest exact local event remaining after delivery.
    pub next_completion_icount: Option<u64>,
}

/// A request observed before its device-side host work is dispatched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuLiveBlockIoObservedRequest {
    /// Adapter-owned monotone sequence of this exact request.
    pub request_sequence: u64,
    /// Icount carried by the request at observation time.
    pub request_icount: u64,
    /// Fault-free baseline completion used as a pre-dispatch wake horizon.
    ///
    /// A resolved storage directive may replace this provisional coordinate
    /// after admission; it is never reported as that request's final completion.
    pub completion_icount: u64,
    /// Exact decoded request, absent only for a malformed guest frame.
    pub request: Option<BlockRequest>,
    /// BLAKE3 digest of the complete immutable request wire bytes.
    pub wire_digest: [u8; 32],
}

/// The pinned state returned before one block host-work dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuLiveBlockIoHostWorkPin {
    /// Newly observed head request, when the inbound ring was nonempty.
    pub observed: Option<QemuLiveBlockIoObservedRequest>,
    /// Earliest safe wake horizon across observed and already-computed work.
    pub next_completion_icount: Option<u64>,
}

/// Returns `(status_ok, status_code, errno)` for one completed [`BlockResponse`].
///
/// Maps protocol-neutral [`BlockErrorCode`] values to standard Linux POSIX errno
/// integers (`EIO = 5`, `EROFS = 30`, `EINVAL = 22`, `EBUSY = 16`, `ETIMEDOUT = 110`,
/// `ENOSPC = 28`, `ENOENT = 2`, `ENODEV = 19`, `ESTALE = 116`).
#[must_use]
pub fn block_response_status_fields(response: &BlockResponse) -> (bool, u32, i32) {
    let status_ok = response.status == BlockStatus::Ok;
    let status_code = u32::from(response.status.to_wire());
    let errno = if status_ok {
        0
    } else if let Ok(code) = response.error_code() {
        match code {
            BlockErrorCode::Offline => 19,
            BlockErrorCode::ReadOnly => 30,
            BlockErrorCode::InvalidRange => 22,
            BlockErrorCode::Busy => 16,
            BlockErrorCode::Timeout => 110,
            BlockErrorCode::MediumError
            | BlockErrorCode::IntegrityError
            | BlockErrorCode::IoError => 5,
            BlockErrorCode::NoSpace => 28,
            BlockErrorCode::NotFound => 2,
            BlockErrorCode::Stale => 116,
        }
    } else {
        5
    };
    (status_ok, status_code, errno)
}

/// Returns whether a block request bypassed volatile buffering via Force Unit
/// Access (`fua`) or durable completion semantics.
#[must_use]
pub const fn block_op_is_fua(
    op: BlockOp,
    required_durable_frontier: Option<u64>,
    completion_durability: BlockCompletionDurability,
) -> bool {
    matches!(op, BlockOp::Write)
        && (required_durable_frontier.is_some()
            || matches!(completion_durability, BlockCompletionDurability::Durable))
}

/// Returns the bounded lowercase hex payload prefix for one completed block op
/// (write data for `BlockOp::Write`, OK read data for `BlockOp::Read`, empty
/// otherwise), capped at [`DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES`] bytes.
#[must_use]
pub fn block_op_payload_prefix_hex(request: &BlockRequest, response: &BlockResponse) -> String {
    let payload: &[u8] = match request.op {
        BlockOp::Write => &request.data,
        BlockOp::Read if response.status == BlockStatus::Ok => &response.data,
        BlockOp::Read | BlockOp::Flush | BlockOp::GetLength | BlockOp::Discard => &[],
    };
    encode_bounded_hex_prefix(payload, DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES)
}

/// Returns the canonical `snake_case` operation label for `DiskOpObserved`.
const fn block_op_kind_name(op: BlockOp) -> &'static str {
    match op {
        BlockOp::Read => "read",
        BlockOp::Write => "write",
        BlockOp::Flush => "flush",
        BlockOp::GetLength => "get_length",
        BlockOp::Discard => "discard",
    }
}

/// Builds the deterministic base-image bytes for a device of `size_bytes`.
pub(super) fn deterministic_base_image(size_bytes: u64) -> Vec<u8> {
    let len = usize::try_from(size_bytes).unwrap_or(usize::MAX);
    (0..len).map(|index| (index % 251) as u8).collect()
}

pub(super) fn same_region_layout(left: RegionHeaderSnapshot, right: RegionHeaderSnapshot) -> bool {
    left.magic == right.magic
        && left.abi_version == right.abi_version
        && left.node_count == right.node_count
        && left.queue_capacity == right.queue_capacity
        && left.ring_count == right.ring_count
        && left.ring_hdr_off == right.ring_hdr_off
        && left.ring_data_off == right.ring_data_off
        && left.entry_stride == right.entry_stride
        && left.region_size == right.region_size
        && left.ticks_per_ns == right.ticks_per_ns
        && left.fault_payload_arena_bytes == right.fault_payload_arena_bytes
}

pub(super) fn checkpoint_boundary_is_quiescent(
    status: u8,
    device_io_active: u8,
    pause_requested: bool,
) -> bool {
    device_io_active == 0
        && (status == STATUS_IDLE || (status == STATUS_RUNNING && pause_requested))
}
