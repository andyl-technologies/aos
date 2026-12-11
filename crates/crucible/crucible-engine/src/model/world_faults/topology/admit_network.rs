//! Network interface, segment, medium, forwarder, queue, path, and contact admission.

use super::helpers::*;
use super::routing::network_path_endpoint_interfaces;
use super::*;

impl WorldFaultTopology {
    pub(super) fn admit_validate_network(
        &self,
        world: &World,
        vm_nodes: &BTreeSet<&str>,
        fault_domains: &BTreeSet<SignalId>,
    ) -> Result<(), WorldFaultTopologyError> {
        let interfaces = ids(&self.network_interfaces);
        let segments = ids(&self.network_segments);
        let media = ids(&self.network_media);
        let forwarders = ids(&self.network_forwarders);
        let queues = ids(&self.network_queues);

        for interface in &self.network_interfaces {
            require_all(
                &interface.fault_domains,
                fault_domains,
                "network interface fault domain",
            )?;
        }

        for interface in &self.network_interfaces {
            require(
                vm_nodes.contains(interface.endpoint.as_str())
                    || forwarders.contains(&interface.endpoint),
                "network interface endpoint",
            )?;
        }
        for segment in &self.network_segments {
            require_all(
                &segment.fault_domains,
                fault_domains,
                "network segment fault domain",
            )?;
            require(
                segment.interface_a != segment.interface_b,
                "network segment self-loop",
            )?;
            require(
                interfaces.contains(&segment.interface_a),
                "network segment interface_a",
            )?;
            require(
                interfaces.contains(&segment.interface_b),
                "network segment interface_b",
            )?;
            require(
                segment.minimum_latency_nanos > 0,
                "network segment minimum latency",
            )?;
            require(segment.mtu_bytes > 0, "network segment MTU")?;
            if let Some(reference) = &segment.medium {
                require(media.contains(reference), "network segment medium")?;
            }
            require_all(
                &segment.forwarders,
                &forwarders,
                "network segment forwarder",
            )?;
        }
        for medium in &self.network_media {
            require_all(
                &medium.fault_domains,
                fault_domains,
                "network medium fault domain",
            )?;
            require(!medium.resources.is_empty(), "network medium resources")?;
            hard_count(&medium.resources, "network medium resources", 16_384)?;
            require(
                self.network_policy_artifacts.iter().any(|artifact| {
                    artifact.id.as_str() == medium.access_policy.as_str()
                        && artifact.artifact.class() == NetworkPolicyArtifactClass::MediumAccess
                }),
                "network medium access policy",
            )?;
        }
        for forwarder in &self.network_forwarders {
            require_all(
                &forwarder.fault_domains,
                fault_domains,
                "network forwarder fault domain",
            )?;
            require(!forwarder.ports.is_empty(), "network forwarder ports")?;
            require_all(&forwarder.ports, &interfaces, "network forwarder port")?;
            require(
                forwarder.table_capacity > 0,
                "network forwarder table capacity",
            )?;
        }
        for queue in &self.network_queues {
            require_all(
                &queue.fault_domains,
                fault_domains,
                "network queue fault domain",
            )?;
            require(queue.capacity_packets > 0, "network queue capacity")?;
            require(
                interfaces.contains(&queue.owner)
                    || media.contains(&queue.owner)
                    || forwarders.contains(&queue.owner),
                "network queue owner",
            )?;
        }
        for path in &self.network_paths {
            require(!path.hops.is_empty(), "network path hops")?;
            require(path.mtu_bytes > 0, "network path MTU")?;
            require(
                matches!(path.direction, FaultDirection::AToB | FaultDirection::BToA),
                "network path direction",
            )?;
            hard_count(&path.hops, "network path hops", 1_024)?;
            let mut previous_exit: Option<&SignalId> = None;
            let mut first_entry: Option<&SignalId> = None;
            let mut forwarding_ports: Option<&[SignalId]> = None;
            for hop in &path.hops {
                match hop {
                    WorldNetworkPathHop::Segment { segment, direction } => {
                        let declaration = self
                            .network_segments
                            .iter()
                            .find(|candidate| &candidate.id == segment)
                            .ok_or_else(|| invalid("network path segment"))?;
                        let (entry, exit) = match direction {
                            FaultDirection::AToB => {
                                (&declaration.interface_a, &declaration.interface_b)
                            }
                            FaultDirection::BToA => {
                                (&declaration.interface_b, &declaration.interface_a)
                            }
                            _ => return Err(invalid("network path direction")),
                        };
                        first_entry.get_or_insert(entry);
                        if let Some(ports) = forwarding_ports.take() {
                            require(ports.contains(entry), "network path forwarder egress")?;
                        } else if let Some(previous) = previous_exit {
                            require(previous == entry, "network path continuity")?;
                        }
                        previous_exit = Some(exit);
                    }
                    WorldNetworkPathHop::Forwarder { forwarder } => {
                        require(
                            forwarding_ports.is_none(),
                            "network path adjacent forwarders",
                        )?;
                        let declaration = self
                            .network_forwarders
                            .iter()
                            .find(|candidate| &candidate.id == forwarder)
                            .ok_or_else(|| invalid("network path forwarder"))?;
                        if let Some(previous) = previous_exit {
                            require(
                                declaration.ports.contains(previous),
                                "network path forwarder ingress",
                            )?;
                        }
                        forwarding_ports = Some(&declaration.ports);
                    }
                    WorldNetworkPathHop::Queue { queue } => {
                        require(queues.contains(queue), "network path queue")?;
                    }
                }
            }
            require(
                forwarding_ports.is_none(),
                "network path trailing forwarder",
            )?;
            let entry = first_entry.ok_or_else(|| invalid("network path entry"))?;
            let exit = previous_exit.ok_or_else(|| invalid("network path exit"))?;
            let entry_owner = self
                .network_interfaces
                .iter()
                .find(|interface| &interface.id == entry)
                .map(|interface| &interface.endpoint)
                .ok_or_else(|| invalid("network path entry interface"))?;
            let exit_owner = self
                .network_interfaces
                .iter()
                .find(|interface| &interface.id == exit)
                .map(|interface| &interface.endpoint)
                .ok_or_else(|| invalid("network path exit interface"))?;
            require(
                vm_nodes.contains(entry_owner.as_str()) && vm_nodes.contains(exit_owner.as_str()),
                "network path endpoint owner",
            )?;
            require(entry_owner != exit_owner, "network path endpoint self-loop")?;
            let expected_direction = if entry_owner < exit_owner {
                FaultDirection::AToB
            } else {
                FaultDirection::BToA
            };
            require(
                path.direction == expected_direction,
                "network path declared direction",
            )?;
        }
        if !self.network_interfaces.is_empty() || !self.network_segments.is_empty() {
            let interface_endpoints = self
                .network_interfaces
                .iter()
                .map(|interface| (&interface.id, &interface.endpoint))
                .collect::<BTreeMap<_, _>>();
            let mut declared_pairs = BTreeSet::new();
            for segment in &self.network_segments {
                let endpoint_a = interface_endpoints
                    .get(&segment.interface_a)
                    .ok_or_else(|| invalid("network segment interface_a"))?;
                let endpoint_b = interface_endpoints
                    .get(&segment.interface_b)
                    .ok_or_else(|| invalid("network segment interface_b"))?;
                if vm_nodes.contains(endpoint_a.as_str()) && vm_nodes.contains(endpoint_b.as_str())
                {
                    declared_pairs.insert(canonical_name_pair(
                        endpoint_a.as_str(),
                        endpoint_b.as_str(),
                    ));
                }
            }
            for path in &self.network_paths {
                let (entry, exit) = network_path_endpoint_interfaces(self, path)?;
                let endpoint_a = interface_endpoints
                    .get(entry)
                    .ok_or_else(|| invalid("network path entry interface"))?;
                let endpoint_b = interface_endpoints
                    .get(exit)
                    .ok_or_else(|| invalid("network path exit interface"))?;
                declared_pairs.insert(canonical_name_pair(
                    endpoint_a.as_str(),
                    endpoint_b.as_str(),
                ));
            }
            let world_pairs = world
                .links()
                .iter()
                .map(|link| {
                    let (endpoint_a, endpoint_b) = link.endpoints();
                    canonical_name_pair(&endpoint_a.name, &endpoint_b.name)
                })
                .collect::<BTreeSet<_>>();
            require(
                world_pairs.is_subset(&declared_pairs),
                "network path and world link correspondence",
            )?;
        }
        for attachment in &self.network_attachments {
            require(
                interfaces.contains(&attachment.interface),
                "network attachment interface",
            )?;
            require(
                !attachment.candidates.is_empty(),
                "network attachment candidates",
            )?;
            require_all(
                &attachment.candidates,
                &segments,
                "network attachment candidate",
            )?;
            require(
                attachment.semantic_version == 1,
                "network attachment semantic version",
            )?;
            require(
                FaultObjectId::parse(attachment.technology.as_str().to_owned()).is_ok(),
                "network attachment technology",
            )?;
        }
        for plan in &self.network_contact_plans {
            require(
                vm_nodes.contains(plan.endpoint_a.as_str()),
                "contact endpoint_a",
            )?;
            require(
                vm_nodes.contains(plan.endpoint_b.as_str()),
                "contact endpoint_b",
            )?;
            require(
                plan.endpoint_a < plan.endpoint_b,
                "contact plan endpoint order",
            )?;
            require(!plan.contacts.is_empty(), "contact plan contacts")?;
            hard_count(&plan.contacts, "network contact entries", 16_777_216)?;
            let mut previous_end = 0;
            let mut contact_ids = BTreeSet::new();
            for contact in &plan.contacts {
                require(contact_ids.insert(&contact.id), "duplicate contact ID")?;
                require(contact.start_ticks < contact.end_ticks, "contact interval")?;
                require(contact.start_ticks >= previous_end, "contact ordering")?;
                previous_end = contact.end_ticks;
            }
        }
        let mut mobile_nodes = BTreeSet::new();
        for endpoint in &self.mobile_endpoints {
            require(
                vm_nodes.contains(endpoint.node.as_str()),
                "mobile endpoint node",
            )?;
            require(
                mobile_nodes.insert(&endpoint.node),
                "duplicate mobile endpoint node",
            )?;
        }
        let _ = queues;
        Ok(())
    }
}
