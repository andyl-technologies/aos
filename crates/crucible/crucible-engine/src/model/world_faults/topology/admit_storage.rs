//! Storage device, controller, array, node capability, and fault-domain admission.

use super::helpers::*;
use super::*;

impl WorldFaultTopology {
    pub(super) fn admit_validate_storage_and_domains(
        &self,
        world: &World,
        io_nodes: &BTreeMap<&str, WorldDeviceKind>,
        fault_domains: &BTreeSet<SignalId>,
    ) -> Result<(), WorldFaultTopologyError> {
        let mut declared_storage_devices = BTreeSet::new();
        for storage in &self.storage_devices {
            require(
                declared_storage_devices.insert(&storage.device),
                "duplicate storage device contract",
            )?;
            require_all(
                &storage.fault_domains,
                fault_domains,
                "storage device fault domain",
            )?;
            let family = io_nodes
                .get(storage.device.as_str())
                .ok_or_else(|| invalid("storage device"))?;
            require(
                matches!(
                    (family, storage.kind),
                    (WorldDeviceKind::Block, WorldStorageKind::Block)
                        | (WorldDeviceKind::NineP, WorldStorageKind::NineP)
                ),
                "storage device kind",
            )?;
            let node = world
                .io_nodes()
                .find(|node| node.id.name == storage.device.as_str())
                .ok_or_else(|| invalid("storage device"))?;
            if let WorldIoNodeKind::Block { base_length, .. } = &node.kind {
                require(
                    storage.persistence.length_bytes == *base_length,
                    "storage device length",
                )?;
            }
            storage.validate()?;
            if let WorldStorageMedia::Remote { protocol } = &storage.media {
                require(
                    self.storage_policy_artifacts.iter().any(|artifact| {
                        artifact.id.as_str() == protocol.as_str()
                            && artifact.artifact.class()
                                == StoragePolicyArtifactClass::RemoteProtocol
                    }),
                    "storage remote media protocol",
                )?;
            }
        }
        let storage_devices = self
            .storage_devices
            .iter()
            .map(|item| item.device.clone())
            .collect::<BTreeSet<_>>();
        let storage_device_contracts = self
            .storage_devices
            .iter()
            .map(|item| (item.device.as_str(), item))
            .collect::<BTreeMap<_, _>>();
        let path_policy_exists = |policy: &SignalId| {
            self.storage_policy_artifacts.iter().any(|artifact| {
                artifact.id.as_str() == policy.as_str()
                    && artifact.artifact.class() == StoragePolicyArtifactClass::Path
            })
        };
        for controller in &self.storage_controllers {
            require(
                controller.semantic_version == 1,
                "storage controller semantic version",
            )?;
            require_all(
                &controller.fault_domains,
                fault_domains,
                "storage controller fault domain",
            )?;
            require(
                !controller.namespaces.is_empty(),
                "storage controller namespaces",
            )?;
            for namespace in &controller.namespaces {
                require(
                    storage_devices.contains(&namespace.device),
                    "storage controller namespace device",
                )?;
                let device = storage_device_contracts
                    .get(namespace.device.as_str())
                    .ok_or_else(|| invalid("storage controller namespace device"))?;
                require(
                    device.kind == WorldStorageKind::Block
                        && namespace.capacity_bytes > 0
                        && namespace.capacity_bytes <= device.persistence.length_bytes
                        && namespace
                            .capacity_bytes
                            .is_multiple_of(u64::from(device.persistence.logical_block_bytes)),
                    "storage namespace capacity and geometry",
                )?;
            }
            require(!controller.paths.is_empty(), "storage controller paths")?;
            for path in &controller.paths {
                require(path.queue_depth > 0, "storage controller path queue depth")?;
                require(
                    path_policy_exists(&path.policy),
                    "storage controller path policy",
                )?;
            }
        }
        let mut array_logical_devices = BTreeSet::new();
        let mut array_member_devices = BTreeSet::new();
        for array in &self.storage_arrays {
            require(
                array.semantic_version == 1,
                "storage array semantic version",
            )?;
            require_all(
                &array.fault_domains,
                fault_domains,
                "storage array fault domain",
            )?;
            require(
                storage_device_contracts
                    .get(array.device.as_str())
                    .is_some_and(|device| device.kind == WorldStorageKind::Block),
                "storage array logical device",
            )?;
            require(
                array_logical_devices.insert(array.device.clone()),
                "storage array logical device ownership",
            )?;
            require(!array.members.is_empty(), "storage array members")?;
            hard_count(&array.members, "storage array members", 4_096)?;
            let minimum_members = match array.layout {
                WorldStorageArrayLayout::Mirror | WorldStorageArrayLayout::Stripe => 1,
                WorldStorageArrayLayout::SingleParity => 3,
                WorldStorageArrayLayout::DualParity => 4,
            };
            require(
                array.members.len() >= minimum_members,
                "storage array layout member count",
            )?;
            require(
                array.chunk_bytes.is_power_of_two(),
                "storage array chunk geometry",
            )?;
            require(array.read_quorum > 0, "storage array read quorum")?;
            require(array.write_quorum > 0, "storage array write quorum")?;
            require(
                usize::from(array.read_quorum) <= array.members.len()
                    && usize::from(array.write_quorum) <= array.members.len(),
                "storage array quorum",
            )?;
            let member_devices = array
                .members
                .iter()
                .map(|member| member.device.clone())
                .collect::<BTreeSet<_>>();
            require(
                member_devices.len() == array.members.len(),
                "storage array backing devices",
            )?;
            require(
                member_devices
                    .iter()
                    .all(|device| array_member_devices.insert(device.clone())),
                "storage array backing device ownership",
            )?;
            for member in &array.members {
                require(
                    member.device != array.device
                        && storage_devices.contains(&member.device)
                        && storage_device_contracts
                            .get(member.device.as_str())
                            .is_some_and(|device| device.kind == WorldStorageKind::Block),
                    "storage array member device",
                )?;
            }
            let ordinals = array
                .members
                .iter()
                .map(|member| member.ordinal)
                .collect::<BTreeSet<_>>();
            require(
                ordinals.len() == array.members.len()
                    && ordinals
                        .iter()
                        .enumerate()
                        .all(|(expected, ordinal)| usize::from(*ordinal) == expected),
                "storage array member ordinal",
            )?;
            let logical_length = storage_device_contracts
                .get(array.device.as_str())
                .map(|device| device.persistence.length_bytes)
                .ok_or_else(|| invalid("storage array logical capacity"))?;
            let minimum_member_length = array
                .members
                .iter()
                .filter_map(|member| storage_device_contracts.get(member.device.as_str()))
                .map(|device| device.persistence.length_bytes)
                .min()
                .ok_or_else(|| invalid("storage array member capacity"))?;
            let data_members = match array.layout {
                WorldStorageArrayLayout::Mirror => 1_u64,
                WorldStorageArrayLayout::Stripe => array.members.len() as u64,
                WorldStorageArrayLayout::SingleParity => array.members.len() as u64 - 1,
                WorldStorageArrayLayout::DualParity => array.members.len() as u64 - 2,
            };
            let stripe_capacity = minimum_member_length
                .checked_div(array.chunk_bytes)
                .and_then(|chunks| chunks.checked_mul(array.chunk_bytes))
                .and_then(|member_bytes| member_bytes.checked_mul(data_members))
                .ok_or_else(|| invalid("storage array capacity overflow"))?;
            require(
                logical_length <= stripe_capacity,
                "storage array logical capacity",
            )?;
            for path in &array.paths {
                require(path.queue_depth > 0, "storage array path queue depth")?;
                require(
                    path_policy_exists(&path.policy),
                    "storage array path policy",
                )?;
            }
            let state = self
                .storage_policy_artifact(&array.member_path_state)
                .ok_or_else(|| invalid("storage array member/path state"))?;
            let StoragePolicyArtifactKind::ArrayState { members, paths } = &state.artifact else {
                return Err(invalid("storage array member/path state"));
            };
            require(
                members
                    .iter()
                    .map(|member| member.member.as_str())
                    .eq(array.members.iter().map(|member| member.id.as_str()))
                    && paths
                        .iter()
                        .map(|path| path.path.as_str())
                        .eq(array.paths.iter().map(|path| path.id.as_str())),
                "storage array complete member/path state",
            )?;
            require(
                self.storage_policy_artifact(&array.selection_policy)
                    .is_some_and(|artifact| {
                        matches!(
                            artifact.artifact,
                            StoragePolicyArtifactKind::ArraySelection(_)
                        )
                    }),
                "storage array selection policy",
            )?;
            require(
                self.storage_policy_artifact(&array.rebuild_service)
                    .is_some_and(|artifact| {
                        matches!(artifact.artifact, StoragePolicyArtifactKind::Rebuild(_))
                    }),
                "storage array rebuild service",
            )?;
            require(
                self.storage_policy_artifact(&array.consistency_policy)
                    .is_some_and(|artifact| {
                        matches!(
                            artifact.artifact,
                            StoragePolicyArtifactKind::ArrayConsistency(_)
                        )
                    }),
                "storage array consistency policy",
            )?;
            require(
                self.storage_policy_artifact(&array.failure_result)
                    .is_some_and(|artifact| {
                        matches!(
                            artifact.artifact,
                            StoragePolicyArtifactKind::TypedResult(
                                StoragePolicyTypedResult::Block { result }
                            ) if result != StoragePolicyResult::Success
                        )
                    }),
                "storage array failure result",
            )?;
        }
        require(
            array_logical_devices.is_disjoint(&array_member_devices),
            "storage array logical and backing device roles",
        )?;
        let mut declared_node_capabilities = BTreeSet::new();
        for capabilities in &self.node_capabilities {
            require(
                declared_node_capabilities.insert(&capabilities.node),
                "duplicate node capability contract",
            )?;
            let node = world
                .vm_nodes()
                .iter()
                .find(|node| node.id.name == capabilities.node.as_str())
                .ok_or_else(|| invalid("node capability node"))?;
            require(
                capabilities.architecture.matches_vm(node.arch),
                "node capability architecture",
            )?;
            capabilities.validate()?;
            for interrupt in &capabilities.interrupts {
                require(
                    interrupt
                        .target_vcpus
                        .iter()
                        .all(|vcpu| *vcpu < u32::from(node.smp_vcpus)),
                    "node interrupt target vCPU",
                )?;
            }
        }

        let targets = self.all_target_refs();
        for domain in &self.fault_domains {
            require(!domain.targets.is_empty(), "fault domain targets")?;
            bounded(&domain.targets, "fault domain targets")?;
            for target in &domain.targets {
                require(targets.contains(target), "fault domain target")?;
                require(
                    self.target_fault_domains(target).contains(&domain.id),
                    "fault domain inverse membership",
                )?;
            }
        }
        for target in targets {
            for domain in self.target_fault_domains(&target) {
                let declaration = self
                    .fault_domain(domain)
                    .ok_or_else(|| invalid("fault domain membership"))?;
                require(
                    declaration
                        .targets
                        .iter()
                        .any(|declared| same_target_object(declared, &target)),
                    "fault domain inverse target",
                )?;
            }
        }
        Ok(())
    }
}
