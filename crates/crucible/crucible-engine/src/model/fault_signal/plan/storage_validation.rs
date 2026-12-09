//! Storage effect policy-reference validation against a scenario [`World`].
//!
//! Verifies that every storage effect binding references declared world storage
//! devices, policy artifacts, program event exports, and in-bounds block ranges
//! compatible with the resolved targets.

use std::collections::BTreeSet;

use crate::model::{
    StoragePolicyArtifactClass as Class, StoragePolicyArtifactKind, StoragePolicyDirtyEviction,
    StoragePolicyDuplicateCompletion, StoragePolicyResult, StoragePolicyTypedResult,
    WorldStorageKind,
};

use super::super::*;
use super::PolicyRefValidator;

impl PolicyRefValidator<'_> {
    pub(super) fn validate_storage_effect_policy_references(
        &self,
        programs: &[SignalProgram],
    ) -> Result<(), FaultSignalAuthoringError> {
        let EffectSpecification::Storage(specification) = self.binding.effect().specification()
        else {
            return Ok(());
        };
        let topology = self.topology();

        match specification {
            StorageEffectSpecification::Service { service_policy, .. } => {
                self.require_storage(service_policy, Class::Service, "service_policy")?;
            }
            StorageEffectSpecification::OperationFailure { status, .. } => {
                self.require_typed_result(status, "status", Some(false))?;
            }
            StorageEffectSpecification::StallTimeout {
                recovery_event,
                timeout_result,
                ..
            } => {
                self.require_typed_result(timeout_result, "timeout_result", Some(false))?;
                if let Some(recovery_event) = recovery_event {
                    self.require_program_node(programs, recovery_event, "recovery_event")?;
                }
            }
            StorageEffectSpecification::FlushDisposition {
                kind,
                status,
                recovery_event,
                ..
            } => {
                self.require_typed_result(
                    status,
                    "status",
                    Some(!matches!(
                        kind,
                        StorageFlushKind::Error | StorageFlushKind::Stall
                    )),
                )?;
                if let Some(recovery_event) = recovery_event {
                    self.require_program_node(programs, recovery_event, "recovery_event")?;
                }
            }
            StorageEffectSpecification::DuplicateCompletion {
                copies,
                gap_nanos,
                protocol_policy,
            } => {
                if copies.get() > 256 || gap_nanos.checked_mul(u64::from(copies.get())).is_none() {
                    return Err(self.storage_err(
                        format!("{}x{}", copies.get(), gap_nanos),
                        "copies/gap_nanos",
                        "at most 256 copies with representable cumulative delay",
                        None,
                    ));
                }
                let declaration = self.require_storage(
                    protocol_policy,
                    Class::DuplicateCompletion,
                    "protocol_policy",
                )?;
                if let StoragePolicyArtifactKind::DuplicateCompletion(
                    StoragePolicyDuplicateCompletion::ProtocolError { result },
                ) = &declaration.artifact
                {
                    self.require_typed_result(result, "protocol_policy.result", Some(false))?;
                }
            }
            StorageEffectSpecification::ReadTransform { mutation } => match mutation {
                StorageReadMutation::Stale { version } => {
                    let declaration =
                        self.require_storage(version, Class::Bytes, "mutation.version")?;
                    let bytes = match &declaration.artifact {
                        StoragePolicyArtifactKind::Bytes { bytes } => Some(bytes.len()),
                        _ => None,
                    };
                    if self.selected_maximum_request_bytes().is_none_or(|maximum| {
                        bytes.is_none_or(|bytes| u64::try_from(bytes).unwrap_or(u64::MAX) < maximum)
                    }) {
                        return Err(self.storage_err(
                            version.as_str(),
                            "mutation.version",
                            "byte artifact large enough for every legal selected read",
                            Some(Class::Bytes.as_str()),
                        ));
                    }
                }
                StorageReadMutation::Misdirected {
                    source_device,
                    source_range,
                } => {
                    self.require_block_range(
                        source_device,
                        *source_range,
                        "mutation.source_range",
                    )?;
                    if self
                        .selected_maximum_request_bytes()
                        .is_none_or(|maximum| source_range.length() < maximum)
                    {
                        return Err(self.storage_err(
                            source_range.length().to_string(),
                            "mutation.source_range.length",
                            "range large enough for every legal selected request",
                            None,
                        ));
                    }
                }
                StorageReadMutation::BitFlip { range, mask } => {
                    let minimum_read = self.selected_block_contracts().and_then(|contracts| {
                        contracts
                            .iter()
                            .map(|device| u64::from(device.persistence.logical_block_bytes))
                            .min()
                    });
                    if u64::try_from(mask.decoded_len()).ok() != Some(range.length())
                        || minimum_read.is_none_or(|minimum| range.end() > minimum)
                    {
                        return Err(self.storage_err(
                            format!("{}+{}", range.start(), range.length()),
                            "mutation.range/mask",
                            "equal-length mask fitting every legal selected read",
                            None,
                        ));
                    }
                }
            },
            StorageEffectSpecification::WriteDisposition {
                disposition,
                acknowledged_status,
            } => {
                self.require_typed_result(acknowledged_status, "acknowledged_status", None)?;
                if let StorageWriteDispositionKind::Misdirected {
                    destination_device,
                    destination_range,
                } = disposition
                {
                    self.require_block_range(
                        destination_device,
                        *destination_range,
                        "disposition.destination_range",
                    )?;
                    if self
                        .selected_maximum_request_bytes()
                        .is_none_or(|maximum| destination_range.length() < maximum)
                    {
                        return Err(self.storage_err(
                            destination_range.length().to_string(),
                            "disposition.destination_range.length",
                            "range large enough for every legal selected request",
                            None,
                        ));
                    }
                }
            }
            StorageEffectSpecification::PersistenceOrder { ordering_rule, .. } => {
                self.require_storage(ordering_rule, Class::Persistence, "ordering_rule")?;
            }
            StorageEffectSpecification::VolatileCache {
                capacity_bytes,
                cache_policy,
            } => {
                let declaration =
                    self.require_storage(cache_policy, Class::Cache, "cache_policy")?;
                if let StoragePolicyArtifactKind::Cache(policy) = &declaration.artifact
                    && let StoragePolicyDirtyEviction::Fail { result } = &policy.dirty_eviction
                {
                    self.require_typed_result(
                        result,
                        "cache_policy.dirty_eviction.result",
                        Some(false),
                    )?;
                }
                if self.selected_block_contracts().is_none_or(|contracts| {
                    contracts.iter().any(|device| {
                        capacity_bytes.get() > device.persistence.volatile_cache_bytes
                    })
                }) {
                    return Err(self.storage_err(
                        capacity_bytes.get().to_string(),
                        "capacity_bytes",
                        "capacity at or below every selected device volatile-cache bound",
                        None,
                    ));
                }
            }
            StorageEffectSpecification::VolatileCacheLoss { selector, .. } => {
                if let StorageVolatileCacheLossSelector::RangeIntersection { range } = selector {
                    let valid = self
                        .binding
                        .selector()
                        .resolved()
                        .targets()
                        .iter()
                        .all(|target| {
                            let hash = match target {
                                ResolvedFaultTarget::BlockDevice { device }
                                | ResolvedFaultTarget::BlockRange { device, .. } => device,
                                _ => return false,
                            };
                            let Some(node) = self
                                .world
                                .io_nodes()
                                .find(|node| node.fault_target_hash() == *hash)
                            else {
                                return false;
                            };
                            topology.storage_devices.iter().any(|device| {
                                let block = u64::from(device.persistence.logical_block_bytes);
                                device.device.as_str() == node.id.name.as_str()
                                    && device.kind == WorldStorageKind::Block
                                    && range.end() <= device.persistence.length_bytes
                                    && range.start().is_multiple_of(block)
                                    && range.length().is_multiple_of(block)
                            })
                        });
                    if !valid {
                        return Err(self.storage_err(
                            format!("{}+{}", range.start(), range.length()),
                            "selector.range",
                            "in-bounds logical-block-aligned range on every selected block device",
                            None,
                        ));
                    }
                }
            }
            StorageEffectSpecification::FlashState {
                erase_block_bytes,
                program_page_bytes,
                endurance_cycles,
                retention_rule,
                read_disturb_rule,
                program_erase_rule,
                ..
            } => {
                self.require_storage(retention_rule, Class::Retention, "retention_rule")?;
                self.require_storage(read_disturb_rule, Class::ReadDisturb, "read_disturb_rule")?;
                self.require_storage(
                    program_erase_rule,
                    Class::ProgramErase,
                    "program_erase_rule",
                )?;
                if self.selected_block_contracts().is_none_or(|contracts| {
                    contracts.iter().any(|device| {
                        device.media.flash_geometry()
                            != Some((
                                erase_block_bytes.get(),
                                u32::try_from(program_page_bytes.get()).unwrap_or(u32::MAX),
                                endurance_cycles.get(),
                            ))
                    })
                }) {
                    return Err(self.storage_err(
                        format!(
                            "{}/{}/{}",
                            erase_block_bytes.get(),
                            program_page_bytes.get(),
                            endurance_cycles.get()
                        ),
                        "flash geometry",
                        "exact Flash media geometry on every selected block device",
                        None,
                    ));
                }
            }
            StorageEffectSpecification::ControllerLifecycle {
                transition,
                transition_policy,
                namespaces,
                paths,
            } => {
                let declaration = self.require_storage(
                    transition_policy,
                    Class::ControllerTransition,
                    "transition_policy",
                )?;
                let transition_matches = matches!(
                    &declaration.artifact,
                    StoragePolicyArtifactKind::ControllerTransition(policy)
                        if policy.transition == *transition
                );
                if !transition_matches {
                    return Err(self.storage_err(
                        transition_policy.as_str(),
                        "transition_policy.transition",
                        format!("policy for {transition:?}"),
                        Some(Class::ControllerTransition.as_str()),
                    ));
                }
                let targeted = self
                    .binding
                    .selector()
                    .resolved()
                    .targets()
                    .iter()
                    .filter_map(|target| match target {
                        ResolvedFaultTarget::StorageController { controller, .. } => {
                            Some(controller.as_str())
                        }
                        _ => None,
                    })
                    .collect::<BTreeSet<_>>();
                let exact_controller_targets = targeted.len()
                    == self.binding.selector().resolved().targets().len()
                    && !targeted.is_empty();
                let owned = exact_controller_targets
                    && targeted.iter().all(|controller_id| {
                        topology
                            .storage_controllers
                            .iter()
                            .find(|controller| controller.id.as_str() == *controller_id)
                            .is_some_and(|controller| {
                                let declared_namespaces = controller
                                    .namespaces
                                    .iter()
                                    .map(|namespace| namespace.id.as_str())
                                    .collect::<BTreeSet<_>>();
                                let declared_paths = controller
                                    .paths
                                    .iter()
                                    .map(|path| path.id.as_str())
                                    .collect::<BTreeSet<_>>();
                                namespaces.as_slice().iter().all(|namespace| {
                                    declared_namespaces.contains(namespace.as_str())
                                }) && paths
                                    .as_slice()
                                    .iter()
                                    .all(|path| declared_paths.contains(path.as_str()))
                            })
                    });
                if !owned {
                    return Err(self.storage_err(
                        "controller lifecycle set",
                        "namespaces/paths",
                        "namespaces and paths owned by every selected World controller",
                        None,
                    ));
                }
            }
            StorageEffectSpecification::ArrayState {
                layout,
                member_path_state,
                selection_policy,
                rebuild_service,
                consistency_policy,
                failure_result,
            } => {
                let array = topology
                    .storage_arrays
                    .iter()
                    .find(|array| array.id.as_str() == layout.as_str());
                let selected_targets = self.binding.selector().resolved().targets();
                let exact_array_targets = !selected_targets.is_empty()
                    && selected_targets.iter().all(|target| {
                        matches!(
                            target,
                            ResolvedFaultTarget::StorageArray { array, .. }
                                if array.as_str() == layout.as_str()
                        )
                    });
                let Some(array) = array.filter(|_| exact_array_targets) else {
                    return Err(self.storage_err(
                        layout.as_str(),
                        "layout",
                        "world storage array",
                        None,
                    ));
                };
                let state_declaration = self.require_storage(
                    member_path_state,
                    Class::ArrayState,
                    "member_path_state",
                )?;
                let expected_members = array
                    .members
                    .iter()
                    .map(|member| member.id.as_str())
                    .collect::<Vec<_>>();
                let expected_paths = array
                    .paths
                    .iter()
                    .map(|path| path.id.as_str())
                    .collect::<Vec<_>>();
                let state_matches = match &state_declaration.artifact {
                    StoragePolicyArtifactKind::ArrayState { members, paths } => {
                        members
                            .iter()
                            .map(|member| member.member.as_str())
                            .eq(expected_members)
                            && paths
                                .iter()
                                .map(|path| path.path.as_str())
                                .eq(expected_paths)
                    }
                    _ => false,
                };
                if !state_matches {
                    return Err(self.storage_err(
                        member_path_state.as_str(),
                        "member_path_state",
                        "array_state containing every and only the selected array's members and paths",
                        Some(Class::ArrayState.as_str()),
                    ));
                }
                self.require_storage(selection_policy, Class::ArraySelection, "selection_policy")?;
                self.require_storage(rebuild_service, Class::Rebuild, "rebuild_service")?;
                self.require_storage(
                    consistency_policy,
                    Class::ArrayConsistency,
                    "consistency_policy",
                )?;
                let failure_declaration =
                    self.require_storage(failure_result, Class::TypedResult, "failure_result")?;
                let block_failure = matches!(
                    failure_declaration.artifact,
                    StoragePolicyArtifactKind::TypedResult(StoragePolicyTypedResult::Block {
                        result
                    }) if result != StoragePolicyResult::Success
                );
                if !block_failure {
                    return Err(self.storage_err(
                        failure_result.as_str(),
                        "failure_result",
                        "non-success block typed_result",
                        Some(Class::TypedResult.as_str()),
                    ));
                }
            }
            StorageEffectSpecification::NinePResult {
                kind,
                errno,
                version,
                object,
                ..
            } => match kind {
                NinePResultKind::Errno => {
                    if errno.is_none_or(|errno| errno <= 0) {
                        return Err(self.storage_err(
                            errno.unwrap_or_default().to_string(),
                            "errno",
                            "positive Linux errno",
                            None,
                        ));
                    }
                }
                NinePResultKind::Stale => {
                    let version = version.as_ref().ok_or_else(|| {
                        self.storage_err("absent", "version", "ninep_object", None)
                    })?;
                    self.require_storage(version, Class::NinePObject, "version")?;
                }
                NinePResultKind::Misdirected => {
                    let object = object.as_ref().ok_or_else(|| {
                        self.storage_err("absent", "object", "ninep_object", None)
                    })?;
                    self.require_storage(object, Class::NinePObject, "object")?;
                }
            },
            StorageEffectSpecification::NinePVisibility {
                update,
                visibility_event,
                visibility_policy,
                ..
            } => {
                self.require_storage(update, Class::NinePObject, "update")?;
                self.require_storage(
                    visibility_policy,
                    Class::NinePVisibility,
                    "visibility_policy",
                )?;
                if let Some(visibility_event) = visibility_event {
                    self.require_program_node(programs, visibility_event, "visibility_event")?;
                }
            }
            StorageEffectSpecification::ReportedCapacity { length_bytes, .. } => {
                if self.selected_block_contracts().is_none_or(|contracts| {
                    contracts.iter().any(|device| {
                        length_bytes.get() > device.persistence.length_bytes
                            || !length_bytes
                                .get()
                                .is_multiple_of(u64::from(device.persistence.logical_block_bytes))
                    })
                }) {
                    return Err(self.storage_err(
                        length_bytes.get().to_string(),
                        "length_bytes",
                        "logical-block-aligned capacity at or below every selected block device",
                        None,
                    ));
                }
            }
            StorageEffectSpecification::MediaRange { range, .. } => {
                if self.selected_block_contracts().is_none_or(|contracts| {
                    contracts
                        .iter()
                        .any(|device| range.end() > device.persistence.length_bytes)
                }) {
                    return Err(self.storage_err(
                        format!("{}+{}", range.start(), range.length()),
                        "range",
                        "in-bounds range on every selected block device",
                        None,
                    ));
                }
            }
            StorageEffectSpecification::Availability { .. }
            | StorageEffectSpecification::Latency { .. }
            | StorageEffectSpecification::CompletionReorder { .. } => {}
        }
        Ok(())
    }

    fn require_storage_device(
        &self,
        reference: &FaultObjectId,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        if self.topology().storage_devices.iter().any(|device| {
            device.device.as_str() == reference.as_str() && device.kind == WorldStorageKind::Block
        }) {
            return Ok(());
        }
        Err(self.storage_err(
            reference.as_str(),
            field,
            "world block storage device",
            None,
        ))
    }

    fn require_program_node(
        &self,
        programs: &[SignalProgram],
        reference: &FaultObjectId,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        let exists = programs
            .iter()
            .find(|program| program.id() == self.binding.program())
            .and_then(|program| {
                let id = SignalId::parse(reference.as_str()).ok()?;
                program.exported_shape(&id)
            })
            .is_some_and(|shape| matches!(shape.value_type, SignalValueType::Event(_)));
        if exists {
            return Ok(());
        }
        Err(self.storage_err(
            reference.as_str(),
            field,
            "exported event signal in the binding program",
            None,
        ))
    }

    fn require_block_range(
        &self,
        reference: &FaultObjectId,
        range: ByteRange,
        field: &'static str,
    ) -> Result<(), FaultSignalAuthoringError> {
        self.require_storage_device(reference, field)?;
        let valid = self
            .topology()
            .storage_devices
            .iter()
            .find(|device| device.device.as_str() == reference.as_str())
            .is_some_and(|device| {
                let block = u64::from(device.persistence.logical_block_bytes);
                range.end() <= device.persistence.length_bytes
                    && range.start().is_multiple_of(block)
                    && range.length().is_multiple_of(block)
            });
        if valid {
            return Ok(());
        }
        Err(self.storage_err(
            reference.as_str(),
            field,
            "in-bounds logical-block-aligned world block range",
            None,
        ))
    }

    fn selected_block_contracts(&self) -> Option<Vec<&crate::model::WorldStorageFaultDevice>> {
        let topology = self.topology();
        self.binding
            .selector()
            .resolved()
            .targets()
            .iter()
            .map(|target| {
                let hash = match target {
                    ResolvedFaultTarget::BlockDevice { device }
                    | ResolvedFaultTarget::BlockRange { device, .. } => device,
                    _ => return None,
                };
                let node = self
                    .world
                    .io_nodes()
                    .find(|node| node.fault_target_hash() == *hash)?;
                topology.storage_devices.iter().find(|device| {
                    device.device.as_str() == node.id.name.as_str()
                        && device.kind == WorldStorageKind::Block
                })
            })
            .collect::<Option<Vec<_>>>()
            .filter(|contracts| !contracts.is_empty())
    }

    fn selected_maximum_request_bytes(&self) -> Option<u64> {
        let topology = self.topology();
        self.binding
            .selector()
            .resolved()
            .targets()
            .iter()
            .map(|target| {
                let (hash, selected_length) = match target {
                    ResolvedFaultTarget::BlockDevice { device } => (device, None),
                    ResolvedFaultTarget::BlockRange {
                        device,
                        length_bytes,
                        ..
                    } => (device, Some(*length_bytes)),
                    _ => return None,
                };
                let node = self
                    .world
                    .io_nodes()
                    .find(|node| node.fault_target_hash() == *hash)?;
                let contract = topology.storage_devices.iter().find(|device| {
                    device.device.as_str() == node.id.name.as_str()
                        && device.kind == WorldStorageKind::Block
                })?;
                Some(
                    selected_length
                        .unwrap_or(contract.persistence.maximum_request_bytes)
                        .min(contract.persistence.maximum_request_bytes),
                )
            })
            .collect::<Option<Vec<_>>>()
            .filter(|lengths| !lengths.is_empty())
            .and_then(|lengths| lengths.into_iter().max())
    }

    fn require_typed_result(
        &self,
        reference: &FaultObjectId,
        field: &'static str,
        success: Option<bool>,
    ) -> Result<(), FaultSignalAuthoringError> {
        let declaration = self.require_storage(reference, Class::TypedResult, field)?;
        let StoragePolicyArtifactKind::TypedResult(result) = &declaration.artifact else {
            return Err(self.storage_err(
                reference.as_str(),
                field,
                "typed result",
                Some(declaration.artifact.class().as_str()),
            ));
        };
        let ninep = self
            .binding
            .selector()
            .resolved()
            .targets()
            .iter()
            .all(|target| target.kind() == FaultTargetKind::NinePDevice);
        let block = self
            .binding
            .selector()
            .resolved()
            .targets()
            .iter()
            .all(|target| target.kind() != FaultTargetKind::NinePDevice);
        let protocol_matches = matches!(result, StoragePolicyTypedResult::NineP { .. }) && ninep
            || matches!(result, StoragePolicyTypedResult::Block { .. }) && block;
        let success_matches = match (success, result) {
            (None, _) => true,
            (Some(expected), StoragePolicyTypedResult::Block { result }) => {
                (*result == StoragePolicyResult::Success) == expected
            }
            (Some(false), StoragePolicyTypedResult::NineP { .. }) => true,
            (Some(true), StoragePolicyTypedResult::NineP { .. }) => false,
        };
        if protocol_matches && success_matches {
            return Ok(());
        }
        Err(self.storage_err(
            reference.as_str(),
            field,
            "typed result matching target protocol and result context",
            Some(declaration.artifact.class().as_str()),
        ))
    }
}
