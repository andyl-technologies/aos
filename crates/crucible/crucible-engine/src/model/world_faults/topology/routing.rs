//! Network path expansion, route-stage fault target resolution, and target enumeration.

use super::helpers::*;
use super::*;

impl WorldFaultTopology {
    /// Returns the named fault domain, if declared.
    #[must_use]
    pub fn fault_domain(&self, id: &SignalId) -> Option<&WorldFaultDomain> {
        self.fault_domains.iter().find(|domain| &domain.id == id)
    }

    /// Returns the named network path, if declared.
    #[must_use]
    pub fn network_path(&self, id: &SignalId) -> Option<&WorldNetworkPath> {
        self.network_paths.iter().find(|path| &path.id == id)
    }

    /// Returns the directed endpoint pair traversed by a declared path.
    ///
    /// # Errors
    ///
    /// Returns [`WorldFaultTopologyError::Invalid`] when the path is absent or
    /// does not contain validated endpoint interfaces.
    pub fn network_path_endpoints(
        &self,
        path_version: &FaultObjectId,
        direction: FaultDirection,
    ) -> Result<(SignalId, SignalId), WorldFaultTopologyError> {
        let path = self
            .network_paths
            .iter()
            .find(|path| path.id.as_str() == path_version.as_str())
            .ok_or_else(|| invalid("network path endpoint path"))?;
        require(
            path.direction == direction,
            "network path endpoint direction",
        )?;
        let (entry, exit) = network_path_endpoint_interfaces(self, path)?;
        let entry = self
            .network_interfaces
            .iter()
            .find(|interface| &interface.id == entry)
            .ok_or_else(|| invalid("network path endpoint interface"))?;
        let exit = self
            .network_interfaces
            .iter()
            .find(|interface| &interface.id == exit)
            .ok_or_else(|| invalid("network path endpoint interface"))?;
        Ok((entry.endpoint.clone(), exit.endpoint.clone()))
    }

    /// Resolves every fault-addressable stage on one directed World link.
    ///
    /// The returned order is the physical traversal order: source interface,
    /// segment, medium resources, forwarders, attachment machines, active
    /// contacts, and destination interface. Queues and paths are not inferred
    /// from shared ownership or partial containment; they enter traversal only
    /// through an explicitly selected ordered path. Each object appears at most
    /// once. An empty fault topology returns an empty route so ordinary worlds
    /// do not acquire implicit fault objects.
    ///
    /// # Errors
    ///
    /// Returns [`WorldFaultTopologyError::Invalid`] when a nonempty registry
    /// does not contain exactly one segment for the endpoint pair or a
    /// validated identifier cannot be converted to a fault target.
    pub fn network_route_fault_targets(
        &self,
        source: &str,
        destination: &str,
        virtual_ticks: u64,
    ) -> Result<Vec<WorldNetworkRouteFaultTarget>, WorldFaultTopologyError> {
        self.network_route_fault_targets_with_path(source, destination, virtual_ticks, None)
    }

    /// Resolves a directed World link through one explicitly selected path.
    ///
    /// A `None` override preserves canonical lowest-ID path selection. This is
    /// the only route-resolution entry point used by a committed dynamic route
    /// transition; the selected path must still describe the same directed
    /// segment as the scheduler-validated endpoint route.
    ///
    /// # Errors
    ///
    /// Returns [`WorldFaultTopologyError::Invalid`] under the ordinary route
    /// errors or when `path_version` does not name a compatible declared path.
    pub fn network_route_fault_targets_with_path(
        &self,
        source: &str,
        destination: &str,
        virtual_ticks: u64,
        path_version: Option<&FaultObjectId>,
    ) -> Result<Vec<WorldNetworkRouteFaultTarget>, WorldFaultTopologyError> {
        if self.network_interfaces.is_empty() && self.network_segments.is_empty() {
            return Ok(Vec::new());
        }
        let interfaces = self
            .network_interfaces
            .iter()
            .map(|interface| (&interface.id, &interface.endpoint))
            .collect::<BTreeMap<_, _>>();
        let path_matches_endpoints = |path: &WorldNetworkPath| {
            let Ok((entry, exit)) = network_path_endpoint_interfaces(self, path) else {
                return false;
            };
            interfaces
                .get(entry)
                .is_some_and(|owner| owner.as_str() == source)
                && interfaces
                    .get(exit)
                    .is_some_and(|owner| owner.as_str() == destination)
        };
        let selected_path = match path_version {
            Some(path_version) => self
                .network_paths
                .iter()
                .find(|path| {
                    path.id.as_str() == path_version.as_str() && path_matches_endpoints(path)
                })
                .ok_or_else(|| invalid("network route path override"))?,
            None => self
                .network_paths
                .iter()
                .filter(|path| path_matches_endpoints(path))
                .min_by(|left, right| left.id.cmp(&right.id))
                .ok_or_else(|| invalid("network route path"))?,
        };
        let (source_interface, destination_interface) =
            network_path_endpoint_interfaces(self, selected_path)?;
        let direction = selected_path.direction;
        let source_endpoint = fault_object_id_from_signal(
            interfaces
                .get(source_interface)
                .ok_or_else(|| invalid("network route source interface"))?,
        )?;
        let destination_endpoint = fault_object_id_from_signal(
            interfaces
                .get(destination_interface)
                .ok_or_else(|| invalid("network route destination interface"))?,
        )?;
        let mut route = vec![WorldNetworkRouteFaultTarget {
            target: ResolvedFaultTarget::NetworkInterface {
                endpoint: source_endpoint.clone(),
                interface: fault_object_id_from_signal(source_interface)?,
            },
            operation: FaultOperation::NetworkTransmit,
            direction: FaultDirection::Egress,
        }];
        route.push(WorldNetworkRouteFaultTarget {
            target: ResolvedFaultTarget::NetworkPath {
                path_version: fault_object_id_from_signal(&selected_path.id)?,
                direction,
            },
            operation: FaultOperation::NetworkTraverse,
            direction,
        });
        let mut selected_segments = BTreeSet::new();
        for hop in &selected_path.hops {
            match hop {
                WorldNetworkPathHop::Segment {
                    segment,
                    direction: segment_direction,
                } => {
                    selected_segments.insert(segment);
                    push_network_segment_route_stages(
                        self,
                        &mut route,
                        segment,
                        *segment_direction,
                    )?;
                }
                WorldNetworkPathHop::Forwarder { forwarder } => {
                    route.push(WorldNetworkRouteFaultTarget {
                        target: ResolvedFaultTarget::NetworkForwarder {
                            forwarder: fault_object_id_from_signal(forwarder)?,
                        },
                        operation: FaultOperation::NetworkLookup,
                        direction,
                    });
                }
                WorldNetworkPathHop::Queue { queue } => {
                    let queue = self
                        .network_queues
                        .iter()
                        .find(|candidate| &candidate.id == queue)
                        .ok_or_else(|| invalid("selected network path queue"))?;
                    route.push(WorldNetworkRouteFaultTarget {
                        target: ResolvedFaultTarget::NetworkQueue {
                            owner: fault_object_id_from_signal(&queue.owner)?,
                            queue: fault_object_id_from_signal(&queue.id)?,
                        },
                        operation: FaultOperation::NetworkEnqueue,
                        direction,
                    });
                }
            }
        }
        for attachment in &self.network_attachments {
            if (attachment.interface == *source_interface
                || attachment.interface == *destination_interface)
                && attachment
                    .candidates
                    .iter()
                    .any(|candidate| selected_segments.contains(candidate))
            {
                let (endpoint, interface_direction) = if attachment.interface == *source_interface {
                    (source_endpoint.clone(), FaultDirection::Egress)
                } else {
                    (destination_endpoint.clone(), FaultDirection::Ingress)
                };
                route.push(WorldNetworkRouteFaultTarget {
                    target: ResolvedFaultTarget::NetworkAttachment {
                        endpoint,
                        interface: fault_object_id_from_signal(&attachment.interface)?,
                        attachment: fault_object_id_from_signal(&attachment.id)?,
                    },
                    operation: FaultOperation::NetworkAssociate,
                    direction: interface_direction,
                });
            }
        }
        let endpoint_pair = canonical_name_pair(source, destination);
        for plan in &self.network_contact_plans {
            if canonical_name_pair(plan.endpoint_a.as_str(), plan.endpoint_b.as_str())
                != endpoint_pair
            {
                continue;
            }
            for contact in &plan.contacts {
                if contact.start_ticks <= virtual_ticks && virtual_ticks < contact.end_ticks {
                    route.push(WorldNetworkRouteFaultTarget {
                        target: ResolvedFaultTarget::NetworkContact {
                            plan: fault_object_id_from_signal(&plan.id)?,
                            endpoint_a: fault_object_id_from_signal(&plan.endpoint_a)?,
                            endpoint_b: fault_object_id_from_signal(&plan.endpoint_b)?,
                            contact: fault_object_id_from_signal(&contact.id)?,
                        },
                        operation: FaultOperation::NetworkTransmit,
                        direction,
                    });
                }
            }
        }
        route.push(WorldNetworkRouteFaultTarget {
            target: ResolvedFaultTarget::NetworkInterface {
                endpoint: destination_endpoint,
                interface: fault_object_id_from_signal(destination_interface)?,
            },
            operation: FaultOperation::NetworkReceive,
            direction: FaultDirection::Ingress,
        });
        let mut seen = BTreeSet::new();
        route.retain(|stage| seen.insert(stage.clone()));
        Ok(route)
    }

    pub(super) fn target_fault_domains(&self, target: &WorldFaultTargetRef) -> &[SignalId] {
        match target {
            WorldFaultTargetRef::NetworkInterface { interface } => self
                .network_interfaces
                .iter()
                .find(|item| &item.id == interface)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::NetworkSegment { segment, .. } => self
                .network_segments
                .iter()
                .find(|item| &item.id == segment)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::NetworkMedium { medium, .. } => self
                .network_media
                .iter()
                .find(|item| &item.id == medium)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::NetworkForwarder { forwarder } => self
                .network_forwarders
                .iter()
                .find(|item| &item.id == forwarder)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::NetworkQueue { queue } => self
                .network_queues
                .iter()
                .find(|item| &item.id == queue)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::BlockDevice { device }
            | WorldFaultTargetRef::NinePDevice { device } => self
                .storage_devices
                .iter()
                .find(|item| &item.device == device)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::StorageController { controller, .. } => self
                .storage_controllers
                .iter()
                .find(|item| &item.id == controller)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::StorageArray { array, .. } => self
                .storage_arrays
                .iter()
                .find(|item| &item.id == array)
                .map_or(&[], |item| item.fault_domains.as_slice()),
            WorldFaultTargetRef::NetworkPath { .. }
            | WorldFaultTargetRef::NetworkAttachment { .. }
            | WorldFaultTargetRef::NetworkContact { .. }
            | WorldFaultTargetRef::Node { .. } => &[],
        }
    }

    pub(super) fn all_target_refs(&self) -> BTreeSet<WorldFaultTargetRef> {
        let mut targets = BTreeSet::new();
        targets.extend(self.network_interfaces.iter().map(|item| {
            WorldFaultTargetRef::NetworkInterface {
                interface: item.id.clone(),
            }
        }));
        targets.extend(self.network_segments.iter().flat_map(|item| {
            [FaultDirection::AToB, FaultDirection::BToA].map(|direction| {
                WorldFaultTargetRef::NetworkSegment {
                    segment: item.id.clone(),
                    direction,
                }
            })
        }));
        targets.extend(self.network_media.iter().flat_map(|item| {
            item.resources
                .iter()
                .map(|resource| WorldFaultTargetRef::NetworkMedium {
                    medium: item.id.clone(),
                    resource: resource.clone(),
                })
        }));
        targets.extend(self.network_forwarders.iter().map(|item| {
            WorldFaultTargetRef::NetworkForwarder {
                forwarder: item.id.clone(),
            }
        }));
        targets.extend(
            self.network_queues
                .iter()
                .map(|item| WorldFaultTargetRef::NetworkQueue {
                    queue: item.id.clone(),
                }),
        );
        targets.extend(self.network_paths.iter().flat_map(|item| {
            [FaultDirection::AToB, FaultDirection::BToA].map(|direction| {
                WorldFaultTargetRef::NetworkPath {
                    path: item.id.clone(),
                    direction,
                }
            })
        }));
        targets.extend(self.network_attachments.iter().map(|item| {
            WorldFaultTargetRef::NetworkAttachment {
                attachment: item.id.clone(),
            }
        }));
        targets.extend(self.network_contact_plans.iter().flat_map(|plan| {
            plan.contacts
                .iter()
                .map(|contact| WorldFaultTargetRef::NetworkContact {
                    plan: plan.id.clone(),
                    contact: contact.id.clone(),
                })
        }));
        targets.extend(self.storage_devices.iter().map(|item| match item.kind {
            WorldStorageKind::Block => WorldFaultTargetRef::BlockDevice {
                device: item.device.clone(),
            },
            WorldStorageKind::NineP => WorldFaultTargetRef::NinePDevice {
                device: item.device.clone(),
            },
        }));
        targets.extend(self.storage_controllers.iter().flat_map(|controller| {
            controller
                .namespaces
                .iter()
                .map(|namespace| WorldFaultTargetRef::StorageController {
                    controller: controller.id.clone(),
                    namespace_or_path: namespace.id.clone(),
                })
                .chain(
                    controller
                        .paths
                        .iter()
                        .map(|path| WorldFaultTargetRef::StorageController {
                            controller: controller.id.clone(),
                            namespace_or_path: path.id.clone(),
                        }),
                )
        }));
        targets.extend(self.storage_arrays.iter().flat_map(|array| {
            array
                .members
                .iter()
                .map(|member| WorldFaultTargetRef::StorageArray {
                    array: array.id.clone(),
                    member_or_path: member.id.clone(),
                })
                .chain(
                    array
                        .paths
                        .iter()
                        .map(|path| WorldFaultTargetRef::StorageArray {
                            array: array.id.clone(),
                            member_or_path: path.id.clone(),
                        }),
                )
        }));
        targets.extend(
            self.node_capabilities
                .iter()
                .map(|item| WorldFaultTargetRef::Node {
                    node: item.node.clone(),
                }),
        );
        targets
    }
}

pub(super) fn expand_direct_segment_paths(
    topology: &mut WorldFaultTopology,
    world: &World,
) -> Result<(), WorldFaultTopologyError> {
    let interface_owners = topology
        .network_interfaces
        .iter()
        .map(|interface| (interface.id.clone(), interface.endpoint.clone()))
        .collect::<BTreeMap<_, _>>();
    let world_pairs = world
        .links()
        .iter()
        .map(|link| {
            let (left, right) = link.endpoints();
            canonical_name_pair(&left.name, &right.name)
        })
        .collect::<BTreeSet<_>>();
    let mut generated = Vec::new();
    for segment in &topology.network_segments {
        let Some(owner_a) = interface_owners.get(&segment.interface_a) else {
            return Err(invalid("network direct path interface_a"));
        };
        let Some(owner_b) = interface_owners.get(&segment.interface_b) else {
            return Err(invalid("network direct path interface_b"));
        };
        if !world_pairs.contains(&canonical_name_pair(owner_a.as_str(), owner_b.as_str())) {
            continue;
        }
        for (hop_direction, source, destination) in [
            (FaultDirection::AToB, owner_a, owner_b),
            (FaultDirection::BToA, owner_b, owner_a),
        ] {
            let direction = if source < destination {
                FaultDirection::AToB
            } else {
                FaultDirection::BToA
            };
            let already_declared = topology.network_paths.iter().any(|path| {
                path.direction == direction
                    && network_path_endpoint_interfaces(topology, path)
                        .ok()
                        .and_then(|(entry, exit)| {
                            Some((interface_owners.get(entry)?, interface_owners.get(exit)?))
                        })
                        .is_some_and(|(entry, exit)| entry == source && exit == destination)
            });
            if already_declared {
                continue;
            }
            let material = format!(
                "segment={};direction={}",
                segment.id,
                hop_direction.as_str()
            );
            let digest = ContentHash::from_canonical_material(
                "crucible.world-network-direct-path.v1",
                &material,
            );
            let id = SignalId::parse(format!("direct-path-{}", digest.to_hex()))
                .map_err(|_error| invalid("network direct path identity"))?;
            generated.push(WorldNetworkPath {
                id,
                direction,
                hops: vec![WorldNetworkPathHop::Segment {
                    segment: segment.id.clone(),
                    direction: hop_direction,
                }],
                mtu_bytes: segment.mtu_bytes,
            });
        }
    }
    topology.network_paths.extend(generated);
    Ok(())
}

pub(super) fn network_path_endpoint_interfaces<'a>(
    topology: &'a WorldFaultTopology,
    path: &'a WorldNetworkPath,
) -> Result<(&'a SignalId, &'a SignalId), WorldFaultTopologyError> {
    let mut first = None;
    let mut last = None;
    for hop in &path.hops {
        let WorldNetworkPathHop::Segment { segment, direction } = hop else {
            continue;
        };
        let segment = topology
            .network_segments
            .iter()
            .find(|candidate| &candidate.id == segment)
            .ok_or_else(|| invalid("network path endpoint segment"))?;
        let (entry, exit) = match direction {
            FaultDirection::AToB => (&segment.interface_a, &segment.interface_b),
            FaultDirection::BToA => (&segment.interface_b, &segment.interface_a),
            FaultDirection::Ingress
            | FaultDirection::Egress
            | FaultDirection::Read
            | FaultDirection::Write => {
                return Err(invalid("network path endpoint direction"));
            }
        };
        first.get_or_insert(entry);
        last = Some(exit);
    }
    let first = first.ok_or_else(|| invalid("network path endpoint segment"))?;
    let last = last.ok_or_else(|| invalid("network path endpoint segment"))?;
    if first == last {
        return Err(invalid("network path endpoint direction"));
    }
    Ok((first, last))
}
pub(super) fn push_network_segment_route_stages(
    topology: &WorldFaultTopology,
    route: &mut Vec<WorldNetworkRouteFaultTarget>,
    segment: &SignalId,
    direction: FaultDirection,
) -> Result<(), WorldFaultTopologyError> {
    let segment = topology
        .network_segments
        .iter()
        .find(|candidate| &candidate.id == segment)
        .ok_or_else(|| invalid("selected network path segment"))?;
    route.push(WorldNetworkRouteFaultTarget {
        target: ResolvedFaultTarget::NetworkSegment {
            segment: fault_object_id_from_signal(&segment.id)?,
            direction,
        },
        operation: FaultOperation::NetworkTraverse,
        direction,
    });
    if let Some(medium_id) = &segment.medium {
        let medium = topology
            .network_media
            .iter()
            .find(|medium| &medium.id == medium_id)
            .ok_or_else(|| invalid("network route medium"))?;
        for resource in &medium.resources {
            route.push(WorldNetworkRouteFaultTarget {
                target: ResolvedFaultTarget::NetworkMedium {
                    medium: fault_object_id_from_signal(&medium.id)?,
                    resource: fault_object_id_from_signal(resource)?,
                },
                operation: FaultOperation::NetworkContend,
                direction,
            });
        }
    }
    Ok(())
}
