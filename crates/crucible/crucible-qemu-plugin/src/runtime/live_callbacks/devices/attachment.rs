//! Registration-time construction of the live device callback aggregate.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use crate::{PluginBlockIo, PluginDeviceIoFreeze, PluginNinePIo, PluginStorageHistoryLimits};

use super::{LiveDeviceCallbackError, LiveDeviceCallbackState, LiveDirectedRingPair};
use crate::runtime::live_callbacks::{
    LiveVcpuTimeCallbackError, LiveVcpuTimeCallbackState, StableRingHeaderHandle,
};

impl LiveDeviceCallbackState {
    #[cfg(test)]
    pub(super) fn new(
        vm_slot: u32,
        block_rings: LiveDirectedRingPair,
        ninep_rings: LiveDirectedRingPair,
        accelerator_generation: u64,
        accelerator_rings: crucible_qemu_shmem::DetachedPluginAcceleratorRings,
    ) -> Result<Self, LiveDeviceCallbackError> {
        Self::new_with_history_limits(
            vm_slot,
            block_rings,
            ninep_rings,
            0,
            PluginStorageHistoryLimits::compiled_maximum(),
            accelerator_generation,
            accelerator_rings,
            Arc::new(AtomicUsize::new(0)),
        )
    }

    // crucible-lint: allow rust-allow -- device state construction binds fixed per-family rings, limits, and shared pending counter.
    #[allow(
        clippy::too_many_arguments,
        reason = "device state construction binds fixed per-family rings, history limits, and shared pending counter"
    )]
    pub(super) fn new_with_history_limits(
        vm_slot: u32,
        block_rings: LiveDirectedRingPair,
        ninep_rings: LiveDirectedRingPair,
        ninep_next_request_id: u32,
        storage_history_limits: PluginStorageHistoryLimits,
        accelerator_generation: u64,
        accelerator_rings: crucible_qemu_shmem::DetachedPluginAcceleratorRings,
        block_completed_pending: Arc<AtomicUsize>,
    ) -> Result<Self, LiveDeviceCallbackError> {
        let block = PluginBlockIo::from_directed_rings_with_history_limits(
            vm_slot,
            block_rings.outbound.descriptor,
            block_rings.inbound.descriptor,
            storage_history_limits,
        )
        .map_err(|source| LiveDeviceCallbackError::Block { source })?;
        let ninep = PluginNinePIo::from_directed_rings_with_next_request_id(
            vm_slot,
            ninep_rings.outbound.descriptor,
            ninep_rings.inbound.descriptor,
            ninep_next_request_id,
        )
        .map_err(|source| LiveDeviceCallbackError::NineP { source })?;
        Ok(Self {
            freeze: PluginDeviceIoFreeze::new(),
            block,
            block_rings,
            block_tokens: BTreeMap::new(),
            block_completed: BTreeMap::new(),
            block_completed_pending,
            block_reissue_preserve: BTreeSet::new(),
            pending_block_event: None,
            ninep,
            restore_ninep_next_request_id: ninep_next_request_id,
            ninep_rings,
            ninep_tokens: BTreeMap::new(),
            accelerator_generation,
            accelerator_rings,
            accelerator_pending: BTreeMap::new(),
            accelerator_completed: BTreeMap::new(),
            accelerator_cancelled: BTreeMap::new(),
            accelerator_restore_staging: None,
        })
    }
}

impl LiveVcpuTimeCallbackState {
    #[cfg(test)]
    pub(super) fn attach_devices(
        mut self,
        vm_slot: u32,
        block: LiveDirectedRingPair,
        ninep: LiveDirectedRingPair,
        accelerator_generation: u64,
        accelerator_rings: crucible_qemu_shmem::DetachedPluginAcceleratorRings,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        self = self.attach_devices_with_history_limits(
            vm_slot,
            block,
            ninep,
            0,
            PluginStorageHistoryLimits::compiled_maximum(),
            accelerator_generation,
            accelerator_rings,
        )?;
        Ok(self)
    }

    // crucible-lint: allow rust-allow -- device registration transfers fixed per-family rings and continuation cursors.
    #[allow(
        clippy::too_many_arguments,
        reason = "device registration transfers fixed per-family rings, history limits, and continuation cursors"
    )]
    pub(in crate::runtime) fn attach_devices_with_history_limits(
        mut self,
        vm_slot: u32,
        block: LiveDirectedRingPair,
        ninep: LiveDirectedRingPair,
        ninep_next_request_id: u32,
        storage_history_limits: PluginStorageHistoryLimits,
        accelerator_generation: u64,
        accelerator_rings: crucible_qemu_shmem::DetachedPluginAcceleratorRings,
    ) -> Result<Self, LiveVcpuTimeCallbackError> {
        let block_outbound_header = block.outbound.header;
        let block_inbound_header = block.inbound.header;
        let ninep_inbound_header = ninep.inbound.header;
        self.devices = Some(Mutex::new(
            LiveDeviceCallbackState::new_with_history_limits(
                vm_slot,
                block,
                ninep,
                ninep_next_request_id,
                storage_history_limits,
                accelerator_generation,
                accelerator_rings,
                Arc::clone(&self.block_completed_pending),
            )
            .map_err(LiveVcpuTimeCallbackError::live_device)?,
        ));
        self.block_outbound_ring = Some(StableRingHeaderHandle::new(block_outbound_header));
        self.block_inbound_ring = Some(StableRingHeaderHandle::new(block_inbound_header));
        self.ninep_inbound_ring = Some(StableRingHeaderHandle::new(ninep_inbound_header));
        Ok(self)
    }
}
