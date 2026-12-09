//! Shared ownership handle for an authoritative live block-device continuation.

use super::*;

/// Shared ownership of one authoritative live block-device continuation.
///
/// Servicers retain ring ownership while the lifecycle uses this handle to
/// stage atomic transactions spanning two independently owned block devices.
#[derive(Clone)]
pub struct QemuSharedBlockDevice {
    inner: Arc<QemuSharedBlockDeviceInner>,
}

pub(super) struct QemuSharedBlockDeviceInner {
    device: Mutex<BlockDevice>,
    notification: Mutex<QemuBlockDeviceNotification>,
}

pub(super) struct QemuBlockDeviceNotification {
    region: MappedSetupRegion,
    vm_slot: u32,
    wake: Option<Arc<File>>,
}

impl QemuSharedBlockDevice {
    pub(super) fn new(
        device: BlockDevice,
        notification_region: MappedSetupRegion,
        vm_slot: u32,
    ) -> Self {
        Self {
            inner: Arc::new(QemuSharedBlockDeviceInner {
                device: Mutex::new(device),
                notification: Mutex::new(QemuBlockDeviceNotification {
                    region: notification_region,
                    vm_slot,
                    wake: None,
                }),
            }),
        }
    }

    pub(super) fn lock(&self) -> Result<MutexGuard<'_, BlockDevice>, QemuLiveBlockIoServicerError> {
        self.inner
            .device
            .lock()
            .map_err(|_| QemuLiveBlockIoServicerError::DeviceLockPoisoned)
    }

    pub(crate) fn attach_notification_wake(
        &self,
        wake: Arc<File>,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        let mut notification = self
            .inner
            .notification
            .lock()
            .map_err(|_| QemuLiveBlockIoServicerError::NotificationLockPoisoned)?;
        if notification.wake.is_some() {
            return Err(QemuLiveBlockIoServicerError::NotificationWakeAlreadyAttached);
        }
        notification.wake = Some(wake);
        Ok(())
    }

    /// Returns whether two handles own the same authoritative device.
    #[must_use]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Inspects exact controller-visible bytes without changing cache policy state.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when the
    /// authoritative device lock is poisoned, or
    /// [`QemuLiveBlockIoServicerError::Device`] when the range is invalid.
    pub fn inspect_storage_visible(
        &self,
        offset: u64,
        count: u32,
    ) -> Result<Vec<u8>, QemuLiveBlockIoServicerError> {
        self.lock()?
            .inspect_storage_visible(offset, count)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the authoritative guest-visible device length.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when the
    /// authoritative device lock is poisoned.
    pub fn storage_length(&self) -> Result<u64, QemuLiveBlockIoServicerError> {
        Ok(self.lock()?.length())
    }

    /// Resolves the logical bytes produced by this device's discard contract.
    ///
    /// # Errors
    ///
    /// Returns a lock error or the authoritative device's range/alignment error.
    pub fn storage_array_discard_replacement(
        &self,
        request: &BlockRequest,
    ) -> Result<Option<Vec<u8>>, QemuLiveBlockIoServicerError> {
        self.lock()?
            .storage_array_discard_replacement(request)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Schedules or returns this logical device's next array rebuild chunk.
    ///
    /// # Errors
    ///
    /// Returns a lock error or an invalid rebuild-service error.
    pub fn next_storage_array_rebuild_opportunity(
        &self,
        now_tick: u64,
        chunk_bytes: u64,
        bytes_per_second: u64,
        operations_per_second: Option<u64>,
    ) -> Result<
        Option<crucible_device::block::BlockArrayRebuildOpportunity>,
        QemuLiveBlockIoServicerError,
    > {
        self.lock()?
            .next_storage_array_rebuild_opportunity(
                now_tick,
                chunk_bytes,
                bytes_per_second,
                operations_per_second,
            )
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Retires one evaluated failed rebuild attempt while preserving its bytes.
    ///
    /// # Errors
    ///
    /// Returns a lock error or a stale rebuild-opportunity error.
    pub fn defer_storage_array_rebuild(
        &self,
        opportunity: &crucible_device::block::BlockArrayRebuildOpportunity,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.lock()?
            .defer_storage_array_rebuild(opportunity)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Pauses one scheduled rebuild while its member or path is unavailable.
    ///
    /// # Errors
    ///
    /// Returns a lock error or a stale rebuild-opportunity error.
    pub fn pause_storage_array_rebuild(
        &self,
        now_tick: u64,
        opportunity: &crucible_device::block::BlockArrayRebuildOpportunity,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        self.lock()?
            .pause_storage_array_rebuild(now_tick, opportunity)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Atomically writes one evaluated rebuild chunk to its member and retires it.
    ///
    /// # Errors
    ///
    /// Returns identity, lock, notification, member-mutation, or stale-cursor
    /// errors without committing either device.
    pub fn install_storage_array_rebuild(
        &self,
        source_id: ContentHash,
        destination: &Self,
        destination_id: ContentHash,
        opportunity: &crucible_device::block::BlockArrayRebuildOpportunity,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        if source_id == destination_id || self.ptr_eq(destination) {
            return Err(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch);
        }
        let mut handles = [
            (source_id, self.clone()),
            (destination_id, destination.clone()),
        ];
        handles.sort_by_key(|(id, _)| *id);
        let mut devices = handles
            .iter()
            .map(|(_, handle)| handle.lock())
            .collect::<Result<Vec<_>, _>>()?;
        let prior = devices
            .iter()
            .map(|device| (*device).clone())
            .collect::<Vec<_>>();
        let mut staged = prior.clone();
        let source_index = usize::from(handles[0].0 != source_id);
        let destination_index = 1 - source_index;
        let prior_deadline = prior[destination_index].next_exact_local_event();
        staged[destination_index]
            .apply_storage_external_mutation(
                opportunity.sequence,
                opportunity.ready_ticks,
                BlockRequest::write(
                    u32::try_from(opportunity.sequence).unwrap_or(u32::MAX),
                    opportunity.start_byte,
                    opportunity.bytes.clone(),
                ),
            )
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        staged[source_index]
            .complete_storage_array_rebuild(opportunity)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let deadline = staged[destination_index].next_exact_local_event();
        for (device, next) in devices.iter_mut().zip(staged) {
            **device = next;
        }
        if let Err(error) = destination.publish_remote_mutation(deadline, prior_deadline) {
            for (device, before) in devices.iter_mut().zip(prior) {
                **device = before;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Returns the destination's actual durable cache frontier.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when the
    /// authoritative device lock is poisoned.
    pub fn actual_durable_frontier(&self) -> Result<u64, QemuLiveBlockIoServicerError> {
        Ok(self.lock()?.storage_fault_state().actual_durable_frontier())
    }

    /// Returns the aggregate pending count and largest retained request extent.
    ///
    /// # Errors
    ///
    /// Returns a lock or device-state error when the usage cannot be read.
    pub fn pending_operation_usage(&self) -> Result<(u64, u64), QemuLiveBlockIoServicerError> {
        self.lock()?
            .storage_fault_state()
            .pending_operation_usage()
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })
    }

    /// Returns the number and digest of live volatile-cache entries.
    ///
    /// This observation does not alter replacement order or any durability
    /// frontier, so production evidence collection cannot perturb execution.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when the
    /// authoritative device lock is poisoned.
    pub fn volatile_cache_evidence(
        &self,
    ) -> Result<(usize, [u8; 32]), QemuLiveBlockIoServicerError> {
        let device = self.lock()?;
        let state = device.storage_fault_state();
        Ok((
            state.volatile_entries().len(),
            state.volatile_entries_digest(),
        ))
    }

    /// Applies one asynchronous controller transition to the live device.
    ///
    /// The complete device is staged before commit. Publication of a changed
    /// completion horizon wakes the owning runtime; if publication fails, the
    /// exact pre-transition device state is restored.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when the
    /// authoritative device lock is poisoned, a notification error when the
    /// owning runtime cannot be awakened, or
    /// [`QemuLiveBlockIoServicerError::Device`] when the transition is invalid.
    pub fn apply_storage_boundary_mutations(
        &self,
        volatile_sequences: &[u64],
        controller_transitions: &[(ResolvedBlockControllerTransition, u64)],
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        let mut device = self.lock()?;
        let prior = device.clone();
        let prior_deadline = prior.next_exact_local_event();
        device
            .lose_storage_volatile(volatile_sequences)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        for (transition, boundary_nanos) in controller_transitions {
            device
                .apply_storage_controller_transition(transition, *boundary_nanos)
                .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        }
        let deadline = device.next_exact_local_event();
        if let Err(error) = self.publish_remote_mutation(deadline, prior_deadline) {
            *device = prior;
            return Err(error);
        }
        Ok(())
    }

    /// Returns whether this device has acknowledged an external dependency at
    /// its configured controller, volatile-cache, or durable-media stage.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when the
    /// authoritative device lock is poisoned.
    pub fn satisfies_external_durability(
        &self,
        dependency: BlockExternalDurabilityDependency,
    ) -> Result<bool, QemuLiveBlockIoServicerError> {
        self.lock().map(|device| {
            device
                .storage_fault_state()
                .completion_frontier(dependency.required_durability)
                >= dependency.required_frontier
        })
    }

    /// Atomically installs one persist-phase write redirected to another device.
    ///
    /// Locks are acquired in canonical content-hash order. The underlying
    /// transaction clones both complete devices and commits neither unless the
    /// destination mutation, deadline publication, and runtime wake all succeed.
    /// The returned dependency gates source completion on the destination's
    /// configured normal completion frontier, while the destination is scheduled
    /// at the source persistence opportunity's exact virtual-time coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::DeviceLockPoisoned`] when either
    /// device lock is poisoned, or [`QemuLiveBlockIoServicerError::Device`]
    /// when the transaction does not exactly match the resolved destination or
    /// either device rejects its staged transition.
    pub fn install_cross_device_misdirected_persistence(
        &self,
        source_id: ContentHash,
        destination: &Self,
        destination_id: ContentHash,
        resolved: ResolvedBlockRequestPersistenceDirective,
    ) -> Result<BlockExternalDurabilityDependency, QemuLiveBlockIoServicerError> {
        if source_id == destination_id || self.ptr_eq(destination) {
            return Err(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch);
        }
        let remote_boundary = resolved.opportunity.ready_ticks;
        let dependency = if source_id < destination_id {
            let mut source_device = self.lock()?;
            let mut destination_device = destination.lock()?;
            let prior_source = source_device.clone();
            let prior_destination = destination_device.clone();
            let prior_deadline = prior_destination.next_exact_local_event();
            let dependency = match install_cross_device_misdirected_persistence(
                &mut source_device,
                &mut destination_device,
                resolved,
                destination_id.bytes,
            ) {
                Ok(dependency) => dependency,
                Err(source) => return Err(QemuLiveBlockIoServicerError::Device { source }),
            };
            let deadline = destination_device
                .next_exact_local_event()
                .or(Some(remote_boundary));
            if let Err(error) = destination.publish_remote_mutation(deadline, prior_deadline) {
                *source_device = prior_source;
                *destination_device = prior_destination;
                return Err(error);
            }
            dependency
        } else {
            let mut destination_device = destination.lock()?;
            let mut source_device = self.lock()?;
            let prior_source = source_device.clone();
            let prior_destination = destination_device.clone();
            let prior_deadline = prior_destination.next_exact_local_event();
            let dependency = match install_cross_device_misdirected_persistence(
                &mut source_device,
                &mut destination_device,
                resolved,
                destination_id.bytes,
            ) {
                Ok(dependency) => dependency,
                Err(source) => return Err(QemuLiveBlockIoServicerError::Device { source }),
            };
            let deadline = destination_device
                .next_exact_local_event()
                .or(Some(remote_boundary));
            if let Err(error) = destination.publish_remote_mutation(deadline, prior_deadline) {
                *source_device = prior_source;
                *destination_device = prior_destination;
                return Err(error);
            }
            dependency
        };
        Ok(dependency)
    }

    /// Atomically applies one logical array mutation across an ordered device set.
    ///
    /// `destinations` contains `(device identity, handle, ordered requests)` and
    /// must be in unique identity order. A destination's requests must all have
    /// the logical operation and strictly increasing offsets, except that flush
    /// has exactly one zero-range request. Every complete device is cloned while
    /// all locks are held; the logical source and all destinations commit only
    /// after every destination accepts its exact mutation. Runtime notifications
    /// are then published for every changed destination. A notification failure
    /// restores every device and republishes the prior horizons.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch`]
    /// for aliases or noncanonical destination order, a lock/notification error
    /// for host ownership failures, or [`QemuLiveBlockIoServicerError::Device`]
    /// when any real block device rejects the transaction.
    pub fn install_multi_device_mutation(
        &self,
        source_id: ContentHash,
        destinations: &[(ContentHash, QemuSharedBlockDevice, Vec<BlockRequest>)],
        dirty_writes: &[BlockArrayDirtyRange],
        mut resolved: ResolvedBlockRequestPersistenceDirective,
    ) -> Result<Vec<BlockExternalDurabilityDependency>, QemuLiveBlockIoServicerError> {
        if destinations.is_empty()
            || destinations.windows(2).any(|pair| pair[0].0 >= pair[1].0)
            || destinations
                .iter()
                .any(|(id, handle, _)| *id == source_id || self.ptr_eq(handle))
            || destinations
                .iter()
                .enumerate()
                .any(|(index, (_, handle, _))| {
                    destinations[index + 1..]
                        .iter()
                        .any(|(_, other, _)| handle.ptr_eq(other))
                })
        {
            return Err(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch);
        }
        let remote_boundary = resolved.opportunity.ready_ticks;
        let mut handles = Vec::with_capacity(destinations.len() + 1);
        handles.push((source_id, self.clone()));
        handles.extend(
            destinations
                .iter()
                .map(|(id, handle, _)| (*id, handle.clone())),
        );
        handles.sort_by_key(|(id, _)| *id);
        let mut devices = handles
            .iter()
            .map(|(_, handle)| handle.lock())
            .collect::<Result<Vec<_>, _>>()?;
        let prior = devices
            .iter()
            .map(|device| (*device).clone())
            .collect::<Vec<_>>();
        let mut staged = prior.clone();
        let prior_deadlines = prior
            .iter()
            .map(BlockDevice::next_exact_local_event)
            .collect::<Vec<_>>();
        let source_index = handles
            .binary_search_by_key(&source_id, |(id, _)| *id)
            .map_err(|_| QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch)?;
        if dirty_writes.windows(2).any(|pair| {
            (pair[0].member_ordinal, pair[0].start_byte)
                >= (pair[1].member_ordinal, pair[1].start_byte)
        }) {
            return Err(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch);
        }
        let mut dependencies = Vec::with_capacity(destinations.len());
        for (destination_id, _, requests) in destinations {
            let destination_index = handles
                .binary_search_by_key(destination_id, |(id, _)| *id)
                .map_err(|_| QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch)?;
            let logical_op = resolved.opportunity.request.op;
            if requests.is_empty()
                || requests.iter().any(|request| {
                    request.op != logical_op
                        && !(logical_op == crucible_device::block::BlockOp::Discard
                            && request.op == crucible_device::block::BlockOp::Write)
                })
                || (resolved.opportunity.request.op == crucible_device::block::BlockOp::Flush
                    && requests.len() != 1)
                || (resolved.opportunity.request.op != crucible_device::block::BlockOp::Flush
                    && requests
                        .windows(2)
                        .any(|pair| pair[0].offset >= pair[1].offset))
            {
                return Err(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch);
            }
            let mut required_durability = None;
            let mut required_frontier = 0_u64;
            for request in requests {
                let (durability, frontier) = staged[destination_index]
                    .apply_storage_external_mutation(
                        resolved.directive.request_sequence,
                        resolved.opportunity.ready_ticks,
                        request.clone(),
                    )
                    .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
                required_durability = Some(durability);
                required_frontier = required_frontier.max(frontier);
            }
            dependencies.push(BlockExternalDurabilityDependency {
                destination_device: destination_id.bytes,
                required_durability: required_durability
                    .ok_or(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch)?,
                required_frontier,
            });
        }
        match resolved.opportunity.request.op {
            crucible_device::block::BlockOp::Write | crucible_device::block::BlockOp::Discard => {
                resolved.directive.write_disposition = BlockFaultWriteDisposition::Lost;
            }
            crucible_device::block::BlockOp::Flush => {
                resolved.directive.flush_disposition =
                    crucible_device::block::BlockFaultFlushDisposition::Lie;
            }
            crucible_device::block::BlockOp::Read | crucible_device::block::BlockOp::GetLength => {
                return Err(QemuLiveBlockIoServicerError::CrossDeviceIdentityMismatch);
            }
        }
        resolved.directive.external_durability_dependencies = dependencies.clone();
        for dirty in dirty_writes {
            staged[source_index]
                .record_storage_array_dirty_range(
                    dirty.member_ordinal,
                    dirty.start_byte,
                    dirty.bytes.clone(),
                    resolved.opportunity.ready_ticks,
                )
                .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        }
        staged[source_index]
            .install_storage_request_persistence_directive(resolved)
            .map_err(|source| QemuLiveBlockIoServicerError::Device { source })?;
        let deadlines = staged
            .iter()
            .enumerate()
            .map(|(index, device)| {
                device
                    .next_exact_local_event()
                    .or_else(|| (index != source_index).then_some(remote_boundary))
            })
            .collect::<Vec<_>>();
        for (device, next) in devices.iter_mut().zip(staged) {
            **device = next;
        }
        for (index, (_, handle)) in handles.iter().enumerate() {
            if index == source_index {
                continue;
            }
            if let Err(error) =
                handle.publish_remote_mutation(deadlines[index], prior_deadlines[index])
            {
                for (device, before) in devices.iter_mut().zip(prior.iter()) {
                    **device = before.clone();
                }
                for (rollback_index, (_, rollback_handle)) in handles.iter().enumerate() {
                    if rollback_index != source_index {
                        let _ = rollback_handle.publish_remote_mutation(
                            prior_deadlines[rollback_index],
                            deadlines[rollback_index],
                        );
                    }
                }
                return Err(error);
            }
        }
        Ok(dependencies)
    }

    pub(super) fn publish_remote_mutation(
        &self,
        deadline: Option<u64>,
        rollback_deadline: Option<u64>,
    ) -> Result<(), QemuLiveBlockIoServicerError> {
        let notification = self
            .inner
            .notification
            .lock()
            .map_err(|_| QemuLiveBlockIoServicerError::NotificationLockPoisoned)?;
        let wake = notification
            .wake
            .clone()
            .ok_or(QemuLiveBlockIoServicerError::NotificationWakeMissing)?;
        let slot = notification
            .region
            .node_slot(notification.vm_slot)
            .map_err(|source| QemuLiveBlockIoServicerError::RegionAccess { source })?;
        slot.store_device_completion_deadline_tick(deadline.unwrap_or(0));
        if let Err(source) = slot.wake_for_frame_delivery() {
            slot.store_device_completion_deadline_tick(rollback_deadline.unwrap_or(0));
            return Err(QemuLiveBlockIoServicerError::Device {
                source: DeviceError::from(source),
            });
        }
        let mut wake = wake.as_ref();
        if let Err(source) = wake.write_all(&1_u64.to_ne_bytes()) {
            slot.store_device_completion_deadline_tick(rollback_deadline.unwrap_or(0));
            return Err(QemuLiveBlockIoServicerError::NotificationWake { source });
        }
        Ok(())
    }
}
