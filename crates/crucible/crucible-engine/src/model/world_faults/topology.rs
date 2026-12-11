//! Executable world declarations addressed by signal-driven fault bindings.
//!
//! The ordinary VM, I/O-node, and point-to-point link declarations describe
//! processes and scheduler participants. This module describes the stable
//! hardware and networking objects inside that world which fault selectors may
//! address. These declarations are immutable, validated, and included in world
//! identity; runtime state is stored by the owning adapter instead.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use super::*;

/// Hard maximum number of declarations in any one world fault registry table.
pub const HARD_WORLD_FAULT_DECLARATIONS_PER_KIND: usize = 262_144;
/// Hard maximum number of references carried by one world fault declaration.
pub const HARD_WORLD_FAULT_REFERENCES_PER_DECLARATION: usize = 16_384;

/// One exact fault-addressable stage traversed by a routed network frame.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorldNetworkRouteFaultTarget {
    /// Fully resolved world object that owns the opportunity.
    pub target: ResolvedFaultTarget,
    /// Closed operation performed at this route stage.
    pub operation: FaultOperation,
    /// Direction visible to opportunity filters.
    pub direction: FaultDirection,
}

impl WorldNetworkRouteFaultTarget {
    /// Returns the ordered phases exposed by this route stage.
    #[must_use]
    pub const fn phases(&self) -> &'static [FaultPhase] {
        match self.target.kind() {
            FaultTargetKind::NetworkInterface => &[
                FaultPhase::Produce,
                FaultPhase::Admit,
                FaultPhase::Queue,
                FaultPhase::Resolve,
                FaultPhase::Deliver,
            ],
            FaultTargetKind::NetworkSegment => &[
                FaultPhase::Admit,
                FaultPhase::Queue,
                FaultPhase::Resolve,
                FaultPhase::Deliver,
            ],
            FaultTargetKind::NetworkMedium | FaultTargetKind::NetworkQueue => {
                &[FaultPhase::Admit, FaultPhase::Queue, FaultPhase::Resolve]
            }
            FaultTargetKind::NetworkForwarder | FaultTargetKind::NetworkPath => {
                &[FaultPhase::Admit, FaultPhase::Resolve]
            }
            FaultTargetKind::NetworkAttachment | FaultTargetKind::NetworkContact => {
                &[FaultPhase::Resolve]
            }
            _ => &[],
        }
    }
}

/// Complete immutable world registry used by fault selectors and adapters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldFaultTopology {
    /// Named fault domains which resolve to finite typed target sets.
    pub fault_domains: Vec<WorldFaultDomain>,
    /// Network interfaces owned by VM endpoints.
    pub network_interfaces: Vec<WorldNetworkInterface>,
    /// Directed-capable physical or logical network segments.
    pub network_segments: Vec<WorldNetworkSegment>,
    /// Shared or point-to-point transmission media.
    pub network_media: Vec<WorldNetworkMedium>,
    /// Switches, routers, gateways, and other forwarding elements.
    pub network_forwarders: Vec<WorldNetworkForwarder>,
    /// Bounded queues owned by interfaces, media, or forwarders.
    pub network_queues: Vec<WorldNetworkQueue>,
    /// Ordered routes through declared segments and forwarders.
    pub network_paths: Vec<WorldNetworkPath>,
    /// Association state machines for intermittently attached endpoints.
    pub network_attachments: Vec<WorldNetworkAttachment>,
    /// Scheduled contact plans for delay/disruption-tolerant links.
    pub network_contact_plans: Vec<WorldNetworkContactPlan>,
    /// Closed policy and lookup declarations referenced by network effects.
    pub network_policy_artifacts: Vec<WorldNetworkPolicyArtifact>,
    /// Mobile endpoints whose truth trajectory is supplied by a signal.
    pub mobile_endpoints: Vec<WorldMobileEndpoint>,
    /// Durability and media contracts for deterministic block/9p nodes.
    pub storage_devices: Vec<WorldStorageFaultDevice>,
    /// Storage controllers, namespaces, and access paths.
    pub storage_controllers: Vec<WorldStorageController>,
    /// Storage arrays and their member/path topology.
    pub storage_arrays: Vec<WorldStorageArray>,
    /// Closed policy declarations referenced by storage and 9p effects.
    pub storage_policy_artifacts: Vec<WorldStoragePolicyArtifact>,
    /// Live-QEMU capability contracts for VM nodes.
    pub node_capabilities: Vec<WorldNodeFaultCapabilities>,
}

impl WorldFaultTopology {
    /// Returns one scenario-owned network policy declaration by stable ID.
    #[must_use]
    pub fn network_policy_artifact(
        &self,
        id: &FaultObjectId,
    ) -> Option<&WorldNetworkPolicyArtifact> {
        self.network_policy_artifacts
            .binary_search_by(|candidate| candidate.id.cmp(id))
            .ok()
            .map(|index| &self.network_policy_artifacts[index])
    }

    /// Returns one scenario-owned storage policy declaration by stable ID.
    #[must_use]
    pub fn storage_policy_artifact(
        &self,
        id: &FaultObjectId,
    ) -> Option<&WorldStoragePolicyArtifact> {
        self.storage_policy_artifacts
            .binary_search_by(|candidate| candidate.id.cmp(id))
            .ok()
            .map(|index| &self.storage_policy_artifacts[index])
    }

    /// Returns whether the registry contains no fault-addressable declarations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Computes the content address of the complete canonical registry.
    ///
    /// # Errors
    ///
    /// Returns [`WorldFaultTopologyError::Codec`] if the closed registry cannot
    /// be encoded by its derived canonical JSON representation.
    pub fn content_hash(&self) -> Result<ContentHash, WorldFaultTopologyError> {
        let mut bytes = b"crucible.model.world-fault-topology.v1\0".to_vec();
        bytes.extend_from_slice(&self.canonical_bytes()?);
        Ok(ContentHash::from_bytes(&bytes))
    }

    /// Encodes the canonical registry payload used by world persistence.
    ///
    /// # Errors
    ///
    /// Returns [`WorldFaultTopologyError::Codec`] if the closed derived schema
    /// cannot be encoded.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, WorldFaultTopologyError> {
        serde_json::to_vec(self).map_err(|error| WorldFaultTopologyError::Codec(error.to_string()))
    }

    /// Validates and canonicalizes a complete world fault registry.
    ///
    /// # Errors
    ///
    /// Returns [`WorldFaultTopologyError`] for duplicate IDs, excessive
    /// collections, dangling references, self-references, invalid geometry, or
    /// a sensor-backed field which is specification-only in schema v3.
    pub fn admit(mut self, world: &World) -> Result<Self, WorldFaultTopologyError> {
        self.admit_canonicalize_and_validate_policies(world)?;

        let vm_nodes = world
            .vm_nodes()
            .iter()
            .map(|node| node.id.name.as_str())
            .collect::<BTreeSet<_>>();
        let io_nodes = world
            .io_nodes()
            .map(|node| (node.id.name.as_str(), node.kind.family()))
            .collect::<BTreeMap<_, _>>();
        let fault_domains = helpers::ids(&self.fault_domains);

        self.admit_validate_network(world, &vm_nodes, &fault_domains)?;
        self.admit_validate_storage_and_domains(world, &io_nodes, &fault_domains)?;
        Ok(self)
    }
}

mod admit_canonical;
mod admit_network;
mod admit_storage;
mod helpers;
mod routing;

pub use helpers::WorldFaultTopologyError;
pub(super) use helpers::hard_count;
pub(in crate::model) use helpers::{invalid, require};
