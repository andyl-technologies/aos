//! Storage-array policy, rebuild, and multi-target read/write coordination.

use super::*;

impl ProductionBlockFaultCoordinator {
    pub(super) fn active_array_policy(
        &self,
        actions: &[ResolvedBindingAction],
    ) -> Result<Option<crucible_qemu_host::ResolvedStorageArrayPolicy>, StorageFaultResolutionError>
    {
        let mut policies = actions
            .iter()
            .filter(|action| {
                matches!(
                    action.effect.specification(),
                    EffectSpecification::Storage(StorageEffectSpecification::ArrayState { .. })
                )
            })
            .map(|action| resolve_storage_array_policy(&self.world, action))
            .collect::<Result<Vec<_>, _>>()?;
        policies.dedup();
        if policies.len() > 1 {
            return Err(StorageFaultResolutionError::UnsupportedTarget);
        }
        if let Some(policy) = policies.pop() {
            return Ok(Some(policy));
        }
        self.baseline_array_id
            .as_deref()
            .map(FaultObjectId::parse)
            .transpose()
            .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?
            .map(|array| resolve_storage_array_baseline(&self.world, &array))
            .transpose()
    }

    pub(super) fn current_array_policy(
        &self,
    ) -> Result<Option<crucible_qemu_host::ResolvedStorageArrayPolicy>, QemuAsyncDriverRuntimeError>
    {
        let runtime = self.runtime.lock().map_err(|_| {
            storage_error(
                "resolve active storage array policy",
                "production fault runtime lock is poisoned",
            )
        })?;
        let mut actions = Vec::new();
        for target in &self.array_targets {
            actions.extend(
                runtime
                    .host_state()
                    .matching(target, FaultPhase::Persist)
                    .cloned(),
            );
        }
        drop(runtime);
        super::fault_implementation::require_storage_actions_implemented(actions.iter()).map_err(
            |error| {
                storage_error(
                    "resolve active storage array policy",
                    format!(
                        "storage action is absent from the production implementation registry: {error}"
                    ),
                )
            },
        )?;
        self.active_array_policy(&actions)
            .map_err(|error| storage_error("resolve active storage array policy", error))
    }

    pub(super) fn current_array_rebuild_service(
        &self,
    ) -> Result<
        Option<crucible_qemu_host::ResolvedStorageRebuildService>,
        QemuAsyncDriverRuntimeError,
    > {
        let runtime = self.runtime.lock().map_err(|_| {
            storage_error(
                "resolve shared array rebuild service",
                "production fault runtime lock is poisoned",
            )
        })?;
        let mut actions = Vec::new();
        for target in self
            .opportunity_targets
            .iter()
            .chain(self.array_targets.iter())
        {
            actions.extend(
                runtime
                    .host_state()
                    .matching(target, FaultPhase::Queue)
                    .cloned(),
            );
        }
        drop(runtime);
        super::fault_implementation::require_storage_actions_implemented(actions.iter()).map_err(
            |error| {
                storage_error(
                    "resolve shared array rebuild service",
                    format!(
                        "storage action is absent from the production implementation registry: {error}"
                    ),
                )
            },
        )?;
        resolve_storage_array_rebuild_service(&self.world, &actions)
            .map_err(|error| storage_error("resolve shared array rebuild service", error))
    }

    pub(super) fn evaluate_array_phase(
        &mut self,
        request: &BlockRequest,
        request_sequence: u64,
        wire_digest: [u8; 32],
        phase: FaultPhase,
        coordinate: FaultCoordinate,
        trace: StorageOpportunityTraceContext,
    ) -> Result<Option<crucible_qemu_host::ResolvedStorageArrayPolicy>, QemuAsyncDriverRuntimeError>
    {
        let mut actions = Vec::new();
        for target in self.array_targets.clone() {
            let opportunity = block_request_fault_opportunity(
                target,
                request,
                wire_digest,
                phase,
                coordinate,
                request_sequence,
            )
            .map_err(|error| storage_error("construct storage array opportunity", error))?;
            actions.extend(self.evaluate_phase(&opportunity, Some(trace))?.actions);
        }
        self.active_array_policy(&actions)
            .map_err(|error| storage_error("resolve storage array policy", error))
    }

    pub(super) fn service_array_rebuild(
        &mut self,
        servicer: &QemuLiveBlockIoServicer,
        now_ticks: u64,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let policy = self.current_array_policy()?;
        let Some(policy) = policy else {
            return Ok(());
        };
        let source = servicer.shared_device();
        let shared_service = self.current_array_rebuild_service()?;
        let rebuild_rate =
            shared_service
                .as_ref()
                .map_or(policy.rebuild.bytes_per_second.get(), |service| {
                    policy
                        .rebuild
                        .bytes_per_second
                        .get()
                        .min(service.bytes_per_second)
                });
        let rebuild_iops = shared_service
            .as_ref()
            .and_then(|service| service.operations_per_second);
        let rebuild_queue_depth = shared_service
            .as_ref()
            .map_or(policy.rebuild.queue_depth.get(), |service| {
                policy.rebuild.queue_depth.get().min(service.queue_depth)
            });
        for _ in 0..rebuild_queue_depth {
            let (pending_operations, largest_request) = source
                .pending_operation_usage()
                .map_err(|error| storage_error("admit storage array rebuild", error))?;
            reserve_storage_resource(
                "storage_pending_operations",
                pending_operations,
                1,
                self.resource_limits,
            )?;
            reserve_storage_resource(
                "storage_request_bytes",
                0,
                largest_request.max(policy.rebuild.chunk_bytes.get()),
                self.resource_limits,
            )?;
            let Some(rebuild) = source
                .next_storage_array_rebuild_opportunity(
                    now_ticks,
                    policy.rebuild.chunk_bytes.get(),
                    rebuild_rate,
                    rebuild_iops,
                )
                .map_err(|error| storage_error("schedule storage array rebuild", error))?
            else {
                break;
            };
            let member = policy
                .members
                .iter()
                .find(|member| member.ordinal == rebuild.member_ordinal)
                .ok_or_else(|| {
                    storage_error(
                        "resolve storage array rebuild member",
                        "dirty range names no declared array member",
                    )
                })?;
            if !member.online || policy.online_paths == 0 {
                source
                    .pause_storage_array_rebuild(now_ticks, &rebuild)
                    .map_err(|error| storage_error("pause storage array rebuild", error))?;
                break;
            }
            let target = ResolvedFaultTarget::StorageArray {
                array: policy.array.clone(),
                member_or_path: member.member.clone(),
            };
            let opportunity =
                storage_array_rebuild_fault_opportunity(target, &rebuild).map_err(|error| {
                    storage_error("construct storage array rebuild opportunity", error)
                })?;
            let evaluation = self.evaluate_phase(&opportunity, None)?;
            let failure_actions = evaluation.actions.iter().filter(|action| {
                matches!(
                    action.effect.specification(),
                    EffectSpecification::Storage(
                        StorageEffectSpecification::OperationFailure { .. }
                    )
                )
            });
            if resolve_storage_array_rebuild_failure(
                &self.world,
                &opportunity,
                self.context,
                &rebuild,
                failure_actions,
            )
            .map_err(|error| storage_error("resolve storage array rebuild failure", error))?
            .is_some()
            {
                source
                    .defer_storage_array_rebuild(&rebuild)
                    .map_err(|error| storage_error("defer failed storage array rebuild", error))?;
                continue;
            }
            let destination = self
                .devices
                .lock()
                .map_err(|_| {
                    storage_error(
                        "resolve storage array rebuild member",
                        "authoritative block-device registry is poisoned",
                    )
                })?
                .get(&member.device)
                .cloned()
                .ok_or_else(|| {
                    storage_error(
                        "resolve storage array rebuild member",
                        format!(
                            "World block device {} has no live runtime",
                            member.device.to_hex()
                        ),
                    )
                })?;
            source
                .install_storage_array_rebuild(
                    self.attached_device_hash()?,
                    &destination,
                    member.device,
                    &rebuild,
                )
                .map_err(|error| storage_error("commit storage array rebuild", error))?;
        }
        Ok(())
    }

    pub(super) fn compose_array_phase(
        &self,
        directive: &mut crucible_device::block::ResolvedBlockFaultDirective,
        policy: Option<&crucible_qemu_host::ResolvedStorageArrayPolicy>,
        request: &BlockRequest,
        phase: FaultPhase,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let Some(policy) = policy else {
            return Ok(());
        };
        if request.op == BlockOp::Read && phase == FaultPhase::Resolve {
            match self.array_read_transform(policy, request) {
                Ok(bytes) => directive
                    .read_transforms
                    .push(BlockFaultReadTransform::Replace { bytes }),
                Err(StorageArrayError::QuorumUnavailable) => {
                    directive.error_result = Some(policy.failure_result)
                }
                Err(error) => return Err(storage_error("read storage array", error)),
            }
        }
        Ok(())
    }

    pub(super) fn array_read_transform(
        &self,
        policy: &crucible_qemu_host::ResolvedStorageArrayPolicy,
        request: &BlockRequest,
    ) -> Result<Vec<u8>, StorageArrayError> {
        if policy.online_paths == 0 {
            return Err(StorageArrayError::QuorumUnavailable);
        }
        let devices = self
            .devices
            .lock()
            .map_err(|_| StorageArrayError::MemberRead {
                ordinal: 0,
                message: String::from("authoritative block-device registry is poisoned"),
            })?;
        read_storage_array(
            policy,
            request.offset,
            request.count,
            &request
                .encode()
                .map_err(|error| StorageArrayError::MemberRead {
                    ordinal: 0,
                    message: error.to_string(),
                })?,
            &BTreeMap::new(),
            |device, offset, count| {
                devices
                    .get(&device)
                    .cloned()
                    .ok_or_else(|| {
                        format!("World block device {} has no live runtime", device.to_hex())
                    })?
                    .inspect_storage_visible(offset, count)
                    .map_err(|error| error.to_string())
            },
        )
    }

    pub(super) fn array_write_destinations(
        &self,
        policy: &crucible_qemu_host::ResolvedStorageArrayPolicy,
        request: &BlockRequest,
        dirty_ticks: u64,
    ) -> Result<StorageArrayWriteDestinations, StorageArrayError> {
        if policy.online_paths == 0 {
            return Err(StorageArrayError::QuorumUnavailable);
        }
        let devices = self
            .devices
            .lock()
            .map_err(|_| StorageArrayError::MemberRead {
                ordinal: 0,
                message: String::from("authoritative block-device registry is poisoned"),
            })?;
        let plan = plan_storage_array_write(
            policy,
            request.offset,
            &request.data,
            |device, offset, count| {
                devices
                    .get(&device)
                    .cloned()
                    .ok_or_else(|| {
                        format!("World block device {} has no live runtime", device.to_hex())
                    })?
                    .inspect_storage_visible(offset, count)
                    .map_err(|error| error.to_string())
            },
        )?;
        let mut grouped = BTreeMap::<ContentHash, Vec<BlockRequest>>::new();
        for write in plan.writes {
            grouped
                .entry(write.device)
                .or_default()
                .push(BlockRequest::write(
                    request.request_id,
                    write.offset,
                    write.bytes,
                ));
        }
        let dirty_writes = plan
            .dirty_writes
            .into_iter()
            .map(|write| crucible_device::block::BlockArrayDirtyRange {
                member_ordinal: write.ordinal,
                start_byte: write.offset,
                bytes: write.bytes,
                generation: 0,
                dirty_ticks,
            })
            .collect();
        let destinations =
            grouped
                .into_iter()
                .map(|(device, writes)| {
                    let handle = devices.get(&device).cloned().ok_or_else(|| {
                        StorageArrayError::MemberRead {
                            ordinal: 0,
                            message: format!(
                                "World block device {} has no live runtime",
                                device.to_hex()
                            ),
                        }
                    })?;
                    Ok((device, handle, writes))
                })
                .collect::<Result<Vec<_>, _>>()?;
        Ok((destinations, dirty_writes))
    }

    pub(super) fn array_flush_destinations(
        &self,
        policy: &crucible_qemu_host::ResolvedStorageArrayPolicy,
        request_id: u32,
    ) -> Result<Vec<(ContentHash, QemuSharedBlockDevice, Vec<BlockRequest>)>, StorageArrayError>
    {
        if policy.online_paths == 0
            || policy.members.iter().filter(|member| member.online).count()
                < usize::from(policy.write_quorum)
        {
            return Err(StorageArrayError::QuorumUnavailable);
        }
        let devices = self
            .devices
            .lock()
            .map_err(|_| StorageArrayError::MemberRead {
                ordinal: 0,
                message: String::from("authoritative block-device registry is poisoned"),
            })?;
        policy
            .members
            .iter()
            .filter(|member| member.online)
            .map(|member| {
                let handle = devices.get(&member.device).cloned().ok_or_else(|| {
                    StorageArrayError::MemberRead {
                        ordinal: member.ordinal,
                        message: format!(
                            "World block device {} has no live runtime",
                            member.device.to_hex()
                        ),
                    }
                })?;
                Ok((member.device, handle, vec![BlockRequest::flush(request_id)]))
            })
            .collect()
    }

    pub(super) fn array_discard_destinations(
        &self,
        policy: &crucible_qemu_host::ResolvedStorageArrayPolicy,
        request: &BlockRequest,
        logical: &QemuSharedBlockDevice,
        dirty_ticks: u64,
    ) -> Result<StorageArrayWriteDestinations, StorageArrayError> {
        let bytes = logical
            .storage_array_discard_replacement(request)
            .map_err(|error| StorageArrayError::MemberRead {
                ordinal: 0,
                message: error.to_string(),
            })?
            .map_or_else(|| self.array_read_transform(policy, request), Ok)?;
        let mut write = request.clone();
        write.op = BlockOp::Write;
        write.data = bytes;
        self.array_write_destinations(policy, &write, dirty_ticks)
    }
}
