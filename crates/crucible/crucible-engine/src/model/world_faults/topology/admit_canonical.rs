//! Topology hard-count bounds, canonical sorting, and nested policy validation.

use super::helpers::*;
use super::routing::expand_direct_segment_paths;
use super::*;

impl WorldFaultTopology {
    pub(super) fn admit_canonicalize_and_validate_policies(
        &mut self,
        world: &World,
    ) -> Result<(), WorldFaultTopologyError> {
        hard_count(&self.fault_domains, "fault domains", 65_536)?;
        hard_count(&self.network_interfaces, "network interfaces", 65_536)?;
        hard_count(&self.network_segments, "network segments", 262_144)?;
        hard_count(&self.network_media, "network media", 16_384)?;
        hard_count(&self.network_forwarders, "network forwarders", 32_768)?;
        hard_count(&self.network_queues, "network queues", 262_144)?;
        expand_direct_segment_paths(self, world)?;
        hard_count(&self.network_paths, "network paths", 262_144)?;
        hard_count(&self.network_attachments, "network attachments", 65_536)?;
        hard_count(&self.network_contact_plans, "network contact plans", 65_536)?;
        hard_count(
            &self.network_policy_artifacts,
            "network policy artifacts",
            HARD_NETWORK_POLICY_ARTIFACTS,
        )?;
        hard_count(&self.mobile_endpoints, "mobile endpoints", 65_536)?;
        hard_count(&self.storage_devices, "storage devices", 16_384)?;
        hard_count(&self.storage_controllers, "storage controllers", 16_384)?;
        hard_count(&self.storage_arrays, "storage arrays", 16_384)?;
        hard_count(
            &self.storage_policy_artifacts,
            "storage policy artifacts",
            HARD_STORAGE_POLICY_ARTIFACTS,
        )?;
        hard_count(&self.node_capabilities, "node capabilities", 16_384)?;
        canonicalize_by_id(&mut self.fault_domains, WorldFaultDomain::id)?;
        canonicalize_by_id(&mut self.network_interfaces, WorldNetworkInterface::id)?;
        canonicalize_by_id(&mut self.network_segments, WorldNetworkSegment::id)?;
        canonicalize_by_id(&mut self.network_media, WorldNetworkMedium::id)?;
        canonicalize_by_id(&mut self.network_forwarders, WorldNetworkForwarder::id)?;
        canonicalize_by_id(&mut self.network_queues, WorldNetworkQueue::id)?;
        canonicalize_by_id(&mut self.network_paths, WorldNetworkPath::id)?;
        canonicalize_by_id(&mut self.network_attachments, WorldNetworkAttachment::id)?;
        canonicalize_by_id(&mut self.network_contact_plans, WorldNetworkContactPlan::id)?;
        self.network_policy_artifacts
            .sort_by(|left, right| left.id.cmp(&right.id));
        require(
            !self
                .network_policy_artifacts
                .windows(2)
                .any(|pair| pair[0].id == pair[1].id),
            "network policy artifact identity",
        )?;
        for artifact in &self.network_policy_artifacts {
            artifact.validate()?;
        }
        for artifact in &self.network_policy_artifacts {
            match &artifact.artifact {
                NetworkPolicyArtifactKind::ContactPlan { intervals } => {
                    for interval in intervals {
                        require(
                            self.network_policy_artifact(&interval.capacity_profile)
                                .is_some_and(|capacity| {
                                    capacity.artifact.class()
                                        == NetworkPolicyArtifactClass::ServiceCurve
                                }),
                            "network contact capacity profile",
                        )?;
                    }
                }
                NetworkPolicyArtifactKind::MediumAccess(policy) => {
                    if let Some(key) = &policy.arbitration_key {
                        require(
                            self.network_policy_artifact(key).is_some_and(|key| {
                                key.artifact.class() == NetworkPolicyArtifactClass::PacketKey
                            }),
                            "network medium arbitration key",
                        )?;
                    }
                    if let Some(transform) = policy
                        .contention
                        .as_ref()
                        .and_then(|contention| contention.undetected_transform.as_ref())
                    {
                        require(
                            self.network_policy_artifact(transform)
                                .is_some_and(|transform| {
                                    matches!(
                                        &transform.artifact,
                                        NetworkPolicyArtifactKind::ByteTemplate { bytes }
                                            if !bytes.is_empty()
                                    )
                                }),
                            "network medium undetected transform",
                        )?;
                    }
                }
                NetworkPolicyArtifactKind::Overflow {
                    typed_error: Some(typed_error),
                    ..
                } => {
                    require(
                        self.network_policy_artifact(typed_error)
                            .is_some_and(|result| {
                                matches!(
                                    result.artifact.class(),
                                    NetworkPolicyArtifactClass::ControlResult
                                        | NetworkPolicyArtifactClass::TypedResponse
                                )
                            }),
                        "network overflow typed error",
                    )?;
                }
                _ => {}
            }
        }
        canonicalize_by_id(&mut self.mobile_endpoints, WorldMobileEndpoint::id)?;
        canonicalize_by_id(&mut self.storage_devices, WorldStorageFaultDevice::id)?;
        canonicalize_by_id(&mut self.storage_controllers, WorldStorageController::id)?;
        canonicalize_by_id(&mut self.storage_arrays, WorldStorageArray::id)?;
        self.storage_policy_artifacts
            .sort_by(|left, right| left.id.cmp(&right.id));
        require(
            !self
                .storage_policy_artifacts
                .windows(2)
                .any(|pair| pair[0].id == pair[1].id),
            "storage policy artifact identity",
        )?;
        for artifact in &self.storage_policy_artifacts {
            artifact.validate()?;
        }
        for artifact in &self.storage_policy_artifacts {
            match &artifact.artifact {
                StoragePolicyArtifactKind::Cache(StoragePolicyCache {
                    dirty_eviction: StoragePolicyDirtyEviction::Fail { result },
                    ..
                }) => {
                    validate_storage_policy_reference(
                        self,
                        result,
                        StoragePolicyArtifactClass::TypedResult,
                        "storage nested typed result",
                    )?;
                    require(
                        self.storage_policy_artifact(result)
                            .is_some_and(|artifact| {
                                matches!(
                                    artifact.artifact,
                                    StoragePolicyArtifactKind::TypedResult(
                                        StoragePolicyTypedResult::Block { result }
                                    ) if result != StoragePolicyResult::Success
                                )
                            }),
                        "storage cache failure result",
                    )?;
                }
                StoragePolicyArtifactKind::DuplicateCompletion(
                    StoragePolicyDuplicateCompletion::ProtocolError { result },
                ) => {
                    validate_storage_policy_reference(
                        self,
                        result,
                        StoragePolicyArtifactClass::TypedResult,
                        "storage nested typed result",
                    )?;
                    require(
                        self.storage_policy_artifact(result)
                            .is_some_and(|artifact| {
                                !matches!(
                                    artifact.artifact,
                                    StoragePolicyArtifactKind::TypedResult(
                                        StoragePolicyTypedResult::Block {
                                            result: StoragePolicyResult::Success
                                        }
                                    )
                                )
                            }),
                        "storage duplicate protocol error result",
                    )?;
                }
                StoragePolicyArtifactKind::DuplicateCompletion(
                    StoragePolicyDuplicateCompletion::Reset { transition_policy },
                ) => {
                    validate_storage_policy_reference(
                        self,
                        transition_policy,
                        StoragePolicyArtifactClass::ControllerTransition,
                        "storage duplicate controller reset",
                    )?;
                    require(
                        self.storage_policy_artifact(transition_policy)
                            .is_some_and(|artifact| {
                                matches!(
                                    artifact.artifact,
                                    StoragePolicyArtifactKind::ControllerTransition(
                                        StoragePolicyControllerTransition {
                                            transition: StorageControllerTransition::Reset,
                                            ..
                                        }
                                    )
                                )
                            }),
                        "storage duplicate reset transition policy",
                    )?;
                }
                StoragePolicyArtifactKind::ControllerTransition(policy) => {
                    validate_storage_policy_reference(
                        self,
                        &policy.failure_result,
                        StoragePolicyArtifactClass::TypedResult,
                        "storage reset failure result",
                    )?;
                    require(
                        self.storage_policy_artifact(&policy.failure_result)
                            .is_some_and(|artifact| {
                                matches!(
                                    artifact.artifact,
                                    StoragePolicyArtifactKind::TypedResult(
                                        StoragePolicyTypedResult::Block { result }
                                    ) if result != StoragePolicyResult::Success
                                )
                            }),
                        "storage reset failure result",
                    )?;
                }
                _ => {}
            }
        }
        canonicalize_by_id(&mut self.node_capabilities, WorldNodeFaultCapabilities::id)?;

        for domain in &mut self.fault_domains {
            canonicalize_set(&mut domain.targets, "fault domain targets")?;
        }
        for interface in &mut self.network_interfaces {
            canonicalize_set(&mut interface.addresses, "network interface addresses")?;
            canonicalize_set(
                &mut interface.fault_domains,
                "network interface fault domains",
            )?;
        }
        for segment in &mut self.network_segments {
            canonicalize_set(&mut segment.forwarders, "network segment forwarders")?;
            canonicalize_set(&mut segment.fault_domains, "network segment fault domains")?;
        }
        for medium in &mut self.network_media {
            canonicalize_set(&mut medium.resources, "network medium resources")?;
            canonicalize_set(&mut medium.fault_domains, "network medium fault domains")?;
        }
        for forwarder in &mut self.network_forwarders {
            canonicalize_set(&mut forwarder.ports, "network forwarder ports")?;
            canonicalize_set(
                &mut forwarder.fault_domains,
                "network forwarder fault domains",
            )?;
        }
        for queue in &mut self.network_queues {
            canonicalize_set(&mut queue.fault_domains, "network queue fault domains")?;
        }
        for attachment in &mut self.network_attachments {
            canonicalize_set(&mut attachment.candidates, "network attachment candidates")?;
        }
        for storage in &mut self.storage_devices {
            canonicalize_set(&mut storage.fault_domains, "storage device fault domains")?;
        }
        for controller in &mut self.storage_controllers {
            canonicalize_by_id(&mut controller.namespaces, WorldStorageNamespace::id)?;
            canonicalize_by_id(&mut controller.paths, WorldStoragePath::id)?;
            canonicalize_set(
                &mut controller.fault_domains,
                "storage controller fault domains",
            )?;
        }
        for array in &mut self.storage_arrays {
            canonicalize_by_id(&mut array.members, WorldStorageArrayMember::id)?;
            canonicalize_by_id(&mut array.paths, WorldStoragePath::id)?;
            canonicalize_set(&mut array.fault_domains, "storage array fault domains")?;
        }
        for capabilities in &mut self.node_capabilities {
            canonicalize_by_id(&mut capabilities.registers, WorldNodeRegister::id)?;
            for register in &mut capabilities.registers {
                canonicalize_set(&mut register.model_phases, "register model phases")?;
                canonicalize_set(&mut register.side_effects, "register side effects")?;
            }
            canonicalize_by_id(&mut capabilities.address_spaces, WorldNodeAddressSpace::id)?;
            canonicalize_by_id(&mut capabilities.interrupts, WorldNodeInterrupt::id)?;
            canonicalize_by_id(&mut capabilities.clock_sources, WorldNodeClockSource::id)?;
            canonicalize_by_id(&mut capabilities.accelerators, WorldNodeAccelerator::id)?;
            for interrupt in &mut capabilities.interrupts {
                canonicalize_set(&mut interrupt.target_vcpus, "interrupt target vCPUs")?;
            }
        }
        Ok(())
    }
}
