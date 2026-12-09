//! Stable shared-memory region handles, network/fingerprint callback state, and fault-command trait.

use super::*;

/// Stable shared-memory slot address retained by the setup mapping owner.
pub(super) struct StableNodeSlotHandle {
    pub(super) slot: NonNull<NodeSlot>,
}

/// Stable mapped-region header retained by the setup mapping owner.
pub(super) struct StableRegionHeaderHandle {
    pub(super) header: NonNull<RegionHeader>,
}

/// Stable shared-memory ring header retained by the setup mapping owner.
pub(super) struct StableRingHeaderHandle {
    pub(super) header: NonNull<RingHeader>,
}

impl StableRingHeaderHandle {
    pub(super) const fn new(header: NonNull<RingHeader>) -> Self {
        Self { header }
    }

    pub(super) fn get(&self) -> &RingHeader {
        // SAFETY: the same pinned `OwnedCallbackRuntimeState` that retains this
        // handle owns the setup mapping containing the ring header for process
        // lifetime. Ring indices are read only through their atomic accessors.
        unsafe { self.header.as_ref() }
    }
}

impl StableRegionHeaderHandle {
    pub(super) fn new(header: &RegionHeader) -> Self {
        Self {
            header: NonNull::from(header),
        }
    }

    pub(super) fn get(&self) -> &RegionHeader {
        // SAFETY: the same pinned `OwnedCallbackRuntimeState` that retains the
        // node-slot handle owns the mapping containing this header. Callback
        // registration retains that owner for the process lifetime.
        unsafe { self.header.as_ref() }
    }
}

impl StableNodeSlotHandle {
    pub(super) fn new(slot: &NodeSlot) -> Self {
        Self {
            slot: NonNull::from(slot),
        }
    }

    pub(super) fn get(&self) -> &NodeSlot {
        // SAFETY: `OwnedCallbackRuntimeState` stores this handle only beside
        // the `PluginSetupCompletion` that owns the mapping. Callback-state
        // retention leaks both after any partial registration, and the active
        // owner retains both for process lifetime. The slot is accessed only
        // through its cross-process atomic API.
        unsafe { self.slot.as_ref() }
    }
}

/// Stable fingerprint-slot address retained by the setup mapping owner.
#[derive(Clone, Copy)]
pub(super) struct StableFingerprintSlotHandle {
    pub(super) slot: NonNull<FingerprintSampleSlot>,
}

// SAFETY: the handle points into the process-lifetime shared mapping retained by
// `OwnedCallbackRuntimeState`. The worker uses only `FingerprintSampleSlot`'s
// atomic publication API, whose shared reference is safe across threads.
unsafe impl Send for StableFingerprintSlotHandle {}

impl StableFingerprintSlotHandle {
    pub(super) fn new(slot: &FingerprintSampleSlot) -> Self {
        Self {
            slot: NonNull::from(slot),
        }
    }

    pub(super) fn get(&self) -> &FingerprintSampleSlot {
        // SAFETY: the fingerprint slot lives in the same setup-owned mapping as
        // the node slot and directed rings. `OwnedCallbackRuntimeState` retains
        // that mapping for the process lifetime after registration, and the slot
        // is published only through its interior seqlock-guarded atomics.
        unsafe { self.slot.as_ref() }
    }
}

/// Registration-fixed fingerprint sampling joined to the reached-icount publish.
///
/// Present only when the launch enabled `fingerprint=on`. It pairs the resolved
/// [`PluginFingerprintSampling`] capability with a stable handle to this VM's
/// per-node [`FingerprintSampleSlot`].
pub(super) struct LiveFingerprintCallbackState {
    pub(super) sampling: PluginFingerprintSampling,
    pub(super) slot: StableFingerprintSlotHandle,
    // Keeps WORKER_FINGERPRINT parked in LiveWorkerQuiescence for QEMU's
    // resource-manifest and hot-fork quiescence contracts while fingerprint
    // capture runs synchronously inside the BQL-held control boundary.
    pub(super) idle_guard: WorkerIdleGuard,
}

/// Stable raw view of one directed ring retained by the mapping owner.
pub(super) struct StableDirectedRingHandle {
    pub(super) descriptor: DirectedRing,
    pub(super) owner_generation: u64,
    pub(super) header: NonNull<RingHeader>,
    pub(super) entries: NonNull<FrameEntry>,
    pub(super) entry_count: usize,
}

static NEXT_DIRECTED_RING_OWNER_GENERATION: AtomicU64 = AtomicU64::new(1);

pub(in crate::runtime) struct LiveDirectedRingPair {
    pub(super) outbound: StableDirectedRingHandle,
    pub(super) inbound: StableDirectedRingHandle,
}

impl LiveDirectedRingPair {
    pub(in crate::runtime) fn new(
        outbound: MappedDirectedRingMut<'_>,
        inbound: MappedDirectedRingMut<'_>,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        Ok(Self {
            outbound: StableDirectedRingHandle::new(outbound)?,
            inbound: StableDirectedRingHandle::new(inbound)?,
        })
    }
}

impl StableDirectedRingHandle {
    pub(super) fn new(ring: MappedDirectedRingMut<'_>) -> Result<Self, LiveVcpuTimeCallbackError> {
        let entries = NonNull::new(ring.entries.as_mut_ptr()).ok_or(
            LiveVcpuTimeCallbackError::MappedDirectedRingEmpty {
                ring_index: ring.descriptor.index,
            },
        )?;
        let owner_generation = NEXT_DIRECTED_RING_OWNER_GENERATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(
                |_| LiveVcpuTimeCallbackError::DirectedRingOwnerGenerationExhausted {
                    ring_index: ring.descriptor.index,
                },
            )?;
        Ok(Self {
            descriptor: ring.descriptor,
            owner_generation,
            header: NonNull::from(ring.header),
            entries,
            entry_count: ring.entries.len(),
        })
    }

    pub(super) fn inbound(&self) -> InboundFrameRing<'_> {
        // SAFETY: the setup mapping owns these validated addresses for the
        // callback state's lifetime. This handle is the only consumer for this
        // directed ring, and `dequeue` mutates only its atomic read index.
        let (header, entries) = unsafe {
            (
                self.header.as_ref(),
                core::slice::from_raw_parts(self.entries.as_ptr(), self.entry_count),
            )
        };
        InboundFrameRing::new(self.descriptor.index, header, entries)
    }

    pub(super) fn header(&self) -> &RingHeader {
        // The read-only mapped view supplies the original header without
        // borrowing producer entries or granting delivery authority.
        self.inbound().header()
    }

    pub(super) fn outbound(&self) -> NetworkTxRing<'_> {
        // SAFETY: registration validated single-threaded round-robin callback
        // execution. `LiveVcpuTimeCallbackState` rejects callback re-entry, and
        // this handle is the sole producer for its distinct outbound ring.
        let (header, entries) = unsafe {
            (
                self.header.as_ref(),
                core::slice::from_raw_parts_mut(self.entries.as_ptr(), self.entry_count),
            )
        };
        NetworkTxRing::new(
            self.descriptor.index,
            self.descriptor.src_slot,
            self.descriptor.dst_slot,
            header,
            entries,
        )
    }
}

/// Registration-fixed live network state joined to the idle completion path.
pub(super) struct LiveNetworkCallbackState {
    pub(super) tx: PluginNetworkTx,
    pub(super) restore_tx_sequence: u32,
    pub(super) rx: PluginNetworkRx,
    pub(super) rx_queue: QemuCanonicalNetworkRx,
    pub(super) outbound: StableDirectedRingHandle,
    pub(super) inbound: StableDirectedRingHandle,
    pub(super) tx_callback_active: AtomicBool,
    pub(super) rx_delivery_active: AtomicBool,
    pub(super) output_stop: Mutex<Option<network_output_stop::RetainedNetworkOutputStop>>,
    pub(super) output_stop_refusal: AtomicI32,
}

/// Original registered inbound owner and exact live SPSC head.
///
/// This is a local factual observation. It grants no guest delivery or Mode7
/// selection authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetworkInboundHeadObservation {
    pub(crate) ring_index: u32,
    pub(crate) owner_generation: u64,
    pub(crate) src_slot: u32,
    pub(crate) dst_slot: u32,
    pub(crate) read_index: u64,
    pub(crate) frame: FrameEntry,
}

impl LiveNetworkCallbackState {
    pub(super) fn new(
        vm_slot: u32,
        outbound: MappedDirectedRingMut<'_>,
        inbound: MappedDirectedRingMut<'_>,
        rx_queue: QemuCanonicalNetworkRx,
        next_tx_sequence: u32,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        let tx = PluginNetworkTx::from_directed_ring_with_sequence(
            vm_slot,
            outbound.descriptor,
            next_tx_sequence,
        )
        .map_err(|source| LiveVcpuTimeCallbackError::NetworkTx { source })?;
        if inbound.descriptor.src_slot != SLOT_NET_ROUTER as u32
            || inbound.descriptor.dst_slot != vm_slot
        {
            return Err(LiveVcpuTimeCallbackError::WrongInboundNetworkRing {
                expected_src_slot: SLOT_NET_ROUTER as u32,
                expected_dst_slot: vm_slot,
                actual_src_slot: inbound.descriptor.src_slot,
                actual_dst_slot: inbound.descriptor.dst_slot,
                actual_ring_index: inbound.descriptor.index,
            });
        }
        Ok(Self {
            tx,
            restore_tx_sequence: next_tx_sequence,
            rx: PluginNetworkRx::new(),
            rx_queue,
            outbound: StableDirectedRingHandle::new(outbound)?,
            inbound: StableDirectedRingHandle::new(inbound)?,
            tx_callback_active: AtomicBool::new(false),
            rx_delivery_active: AtomicBool::new(false),
            output_stop: Mutex::new(None),
            output_stop_refusal: AtomicI32::new(0),
        })
    }

    pub(super) fn inbound_head_observe(
        &self,
    ) -> Result<Option<NetworkInboundHeadObservation>, LiveVcpuTimeCallbackError> {
        let inbound = self.inbound.inbound();
        let read_index = inbound.header().read_index();
        let head = inbound.header().peek(inbound.entries()).map_err(|source| {
            LiveVcpuTimeCallbackError::InboundFrames {
                source: InboundFrameError::RingOperation {
                    ring_index: self.inbound.descriptor.index,
                    source,
                },
            }
        })?;
        if inbound.header().read_index() != read_index {
            return Ok(None);
        }

        Ok(head.map(|frame| NetworkInboundHeadObservation {
            ring_index: self.inbound.descriptor.index,
            owner_generation: self.inbound.owner_generation,
            src_slot: self.inbound.descriptor.src_slot,
            dst_slot: self.inbound.descriptor.dst_slot,
            read_index,
            frame,
        }))
    }

    pub(super) fn inbound_head_current(
        &self,
        original: &NetworkInboundHeadObservation,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        if original.ring_index != self.inbound.descriptor.index
            || original.owner_generation != self.inbound.owner_generation
            || original.src_slot != self.inbound.descriptor.src_slot
            || original.dst_slot != self.inbound.descriptor.dst_slot
        {
            return Ok(false);
        }

        let inbound = self.inbound.inbound();
        if inbound.header().read_index() != original.read_index {
            return Ok(false);
        }
        let head = inbound.header().peek(inbound.entries()).map_err(|source| {
            LiveVcpuTimeCallbackError::InboundFrames {
                source: InboundFrameError::RingOperation {
                    ring_index: original.ring_index,
                    source,
                },
            }
        })?;
        Ok(inbound.header().read_index() == original.read_index
            && head.as_ref() == Some(&original.frame))
    }
}

pub(in crate::runtime) trait LiveFaultCommandControl {
    fn initialize(&mut self) -> Result<(), crate::fault_command::FaultCommandBridgeError>;

    fn pump(
        &mut self,
        logical_icount_offset: u64,
        raw_icount: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError>;

    fn pump_with_offset_reader(
        &mut self,
        raw_icount: u64,
        offset_reader: &dyn Fn() -> Result<u64, crate::fault_command::FaultCommandBridgeError>,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        self.pump(offset_reader()?, raw_icount)
    }

    fn pump_through_frontier(
        &mut self,
        logical_icount_offset: u64,
        raw_icount: u64,
        frontier: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError>;

    fn pump_through_frontier_with_offset_reader(
        &mut self,
        raw_icount: u64,
        frontier: u64,
        offset_reader: &dyn Fn() -> Result<u64, crate::fault_command::FaultCommandBridgeError>,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        self.pump_through_frontier(offset_reader()?, raw_icount, frontier)
    }

    fn dispatch_node_boundary(
        &mut self,
        raw_icount: u64,
    ) -> Result<(), crate::fault_command::FaultCommandBridgeError>;

    fn drain_publications(
        &mut self,
        logical_icount_offset: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError>;

    fn command_frontier_is_settled(&self, frontier: u64) -> bool;
}

impl LiveFaultCommandControl for FaultCommandBridge {
    fn initialize(&mut self) -> Result<(), crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::initialize(self)
    }

    fn pump(
        &mut self,
        logical_icount_offset: u64,
        raw_icount: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::pump(self, logical_icount_offset, raw_icount)
    }

    fn pump_with_offset_reader(
        &mut self,
        raw_icount: u64,
        offset_reader: &dyn Fn() -> Result<u64, crate::fault_command::FaultCommandBridgeError>,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::pump_with_offset_reader(self, raw_icount, offset_reader)
    }

    fn pump_through_frontier(
        &mut self,
        logical_icount_offset: u64,
        raw_icount: u64,
        frontier: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::pump_through_frontier(self, logical_icount_offset, raw_icount, frontier)
    }

    fn pump_through_frontier_with_offset_reader(
        &mut self,
        raw_icount: u64,
        frontier: u64,
        offset_reader: &dyn Fn() -> Result<u64, crate::fault_command::FaultCommandBridgeError>,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::pump_through_frontier_with_offset_reader(
            self,
            raw_icount,
            frontier,
            offset_reader,
        )
    }

    fn dispatch_node_boundary(
        &mut self,
        raw_icount: u64,
    ) -> Result<(), crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::dispatch_node_boundary(self, raw_icount)
    }

    fn drain_publications(
        &mut self,
        logical_icount_offset: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        FaultCommandBridge::drain_publications(self, logical_icount_offset)
    }

    fn command_frontier_is_settled(&self, frontier: u64) -> bool {
        FaultCommandBridge::command_frontier_is_settled(self, frontier)
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct TestFaultCommandObservation {
    pub(super) pumped_frontier: Option<u64>,
    pub(super) boundary_dispatched: bool,
    pub(super) publications_drained: bool,
}

#[cfg(test)]
pub(super) struct TestFaultCommandBridge {
    pub(super) observation: Arc<Mutex<TestFaultCommandObservation>>,
    pub(super) advance_tick_on_pump: Option<i64>,
}

#[cfg(test)]
impl TestFaultCommandBridge {
    pub(super) fn empty() -> Self {
        Self {
            observation: Arc::new(Mutex::new(TestFaultCommandObservation::default())),
            advance_tick_on_pump: None,
        }
    }

    pub(super) fn advancing_to(tick: i64) -> Self {
        Self {
            advance_tick_on_pump: Some(tick),
            ..Self::empty()
        }
    }

    pub(super) fn observed() -> (Self, Arc<Mutex<TestFaultCommandObservation>>) {
        let observation = Arc::new(Mutex::new(TestFaultCommandObservation::default()));
        (
            Self {
                observation: Arc::clone(&observation),
                advance_tick_on_pump: None,
            },
            observation,
        )
    }
}

#[cfg(test)]
impl LiveFaultCommandControl for TestFaultCommandBridge {
    fn initialize(&mut self) -> Result<(), crate::fault_command::FaultCommandBridgeError> {
        Ok(())
    }

    fn pump(
        &mut self,
        _logical_icount_offset: u64,
        _raw_icount: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        Ok(true)
    }

    fn pump_with_offset_reader(
        &mut self,
        _raw_icount: u64,
        offset_reader: &dyn Fn() -> Result<u64, crate::fault_command::FaultCommandBridgeError>,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        offset_reader()?;
        if let Some(tick) = self.advance_tick_on_pump.take() {
            tests::TEST_SIM_TICK.set(tick);
        }
        offset_reader()?;
        Ok(true)
    }

    fn pump_through_frontier(
        &mut self,
        _logical_icount_offset: u64,
        _raw_icount: u64,
        frontier: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        if frontier == 0 {
            self.observation
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pumped_frontier = Some(frontier);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn dispatch_node_boundary(
        &mut self,
        _raw_icount: u64,
    ) -> Result<(), crate::fault_command::FaultCommandBridgeError> {
        let mut observation = self
            .observation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        observation.boundary_dispatched = observation.pumped_frontier.is_some();
        Ok(())
    }

    fn drain_publications(
        &mut self,
        _logical_icount_offset: u64,
    ) -> Result<bool, crate::fault_command::FaultCommandBridgeError> {
        let mut observation = self
            .observation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        observation.publications_drained = observation.boundary_dispatched;
        Ok(observation.publications_drained)
    }

    fn command_frontier_is_settled(&self, frontier: u64) -> bool {
        let observation = self
            .observation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        observation.pumped_frontier == Some(frontier)
            && observation.boundary_dispatched
            && observation.publications_drained
    }
}
