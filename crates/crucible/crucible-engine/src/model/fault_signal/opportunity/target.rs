//! Canonical fault object identifiers, directions, and resolved target identities.

use std::fmt;

use super::{ContentHash, FaultContractError, FaultTargetKind};

/// Maximum bytes in an author-supplied fault identifier.
pub const FAULT_ID_MAX_BYTES: usize = 96;

/// A canonical identifier used by targets, bindings, and adapter-owned objects.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct FaultObjectId(String);

impl FaultObjectId {
    /// Parses a lower-case, hyphen-separated identifier.
    ///
    /// # Errors
    ///
    /// Returns [`FaultContractError::InvalidId`] if `value` is empty, too long,
    /// non-ASCII, begins with a non-letter, ends with a non-alphanumeric byte,
    /// contains an unsupported byte, or contains adjacent hyphens.
    pub fn parse(value: impl Into<String>) -> Result<Self, FaultContractError> {
        let value = value.into();
        if !valid_id(&value) {
            return Err(FaultContractError::InvalidId { value });
        }
        Ok(Self(value))
    }

    /// Returns the canonical identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> serde::Deserialize<'de> for FaultObjectId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = crate::model::fault_signal::fallible_decode::deserialize_string(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for FaultObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn valid_id(value: &str) -> bool {
    if value.is_empty() || value.len() > FAULT_ID_MAX_BYTES || !value.is_ascii() {
        return false;
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut previous_hyphen = false;
    for byte in bytes {
        let hyphen = *byte == b'-';
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || hyphen)
            || (hyphen && previous_hyphen)
        {
            return false;
        }
        previous_hyphen = hyphen;
    }
    true
}

/// A direction attached to an opportunity when the operation is directional.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum FaultDirection {
    /// From endpoint A toward endpoint B.
    AToB,
    /// From endpoint B toward endpoint A.
    BToA,
    /// Into the named target.
    Ingress,
    /// Out of the named target.
    Egress,
    /// A read from a target into its consumer.
    Read,
    /// A write from a producer into its target.
    Write,
}

impl FaultDirection {
    /// Returns the canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AToB => "a_to_b",
            Self::BToA => "b_to_a",
            Self::Ingress => "ingress",
            Self::Egress => "egress",
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// A fully resolved, capability-checked target identity.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum ResolvedFaultTarget {
    /// One endpoint interface.
    NetworkInterface {
        /// Endpoint identity.
        endpoint: FaultObjectId,
        /// Interface identity.
        interface: FaultObjectId,
    },
    /// One directed segment.
    NetworkSegment {
        /// Segment identity.
        segment: FaultObjectId,
        /// Direction through the segment.
        direction: FaultDirection,
    },
    /// One medium channel or resource.
    NetworkMedium {
        /// Medium identity.
        medium: FaultObjectId,
        /// Channel or resource identity.
        resource: FaultObjectId,
    },
    /// One queue owned by a forwarder or medium.
    NetworkQueue {
        /// Queue owner identity.
        owner: FaultObjectId,
        /// Queue identity within the owner.
        queue: FaultObjectId,
    },
    /// One forwarding device.
    NetworkForwarder {
        /// Forwarder identity.
        forwarder: FaultObjectId,
    },
    /// One path version and direction.
    NetworkPath {
        /// Immutable path-version identity.
        path_version: FaultObjectId,
        /// Direction through the path.
        direction: FaultDirection,
    },
    /// One endpoint attachment.
    NetworkAttachment {
        /// Endpoint identity.
        endpoint: FaultObjectId,
        /// Interface identity.
        interface: FaultObjectId,
        /// Attachment identity.
        attachment: FaultObjectId,
    },
    /// One contact between two endpoints.
    NetworkContact {
        /// Contact-plan identity.
        plan: FaultObjectId,
        /// First endpoint identity in canonical endpoint order.
        endpoint_a: FaultObjectId,
        /// Second endpoint identity in canonical endpoint order.
        endpoint_b: FaultObjectId,
        /// Contact identity.
        contact: FaultObjectId,
    },
    /// One block or flash device.
    BlockDevice {
        /// Device content identity.
        device: ContentHash,
    },
    /// One byte-addressed block range.
    BlockRange {
        /// Device content identity.
        device: ContentHash,
        /// First byte in the range.
        start_byte: u64,
        /// Positive range length.
        length_bytes: u64,
    },
    /// One storage controller namespace or path.
    StorageController {
        /// Controller identity.
        controller: FaultObjectId,
        /// Namespace or path identity.
        namespace_or_path: FaultObjectId,
    },
    /// One array member or path.
    StorageArray {
        /// Array identity.
        array: FaultObjectId,
        /// Member or path identity.
        member_or_path: FaultObjectId,
    },
    /// One 9p device.
    NinePDevice {
        /// Device content identity.
        device: ContentHash,
    },
    /// One emulated node.
    Node {
        /// Node identity.
        node: FaultObjectId,
    },
    /// One vCPU in a node.
    Vcpu {
        /// Node identity.
        node: FaultObjectId,
        /// Stable vCPU index.
        vcpu: u32,
    },
    /// One architecture-resolved register bit range.
    Register {
        /// Node identity.
        node: FaultObjectId,
        /// Stable vCPU index.
        vcpu: u32,
        /// Architecture registry identity.
        architecture: FaultObjectId,
        /// Architecture register identity.
        register: FaultObjectId,
        /// First selected bit.
        first_bit: u16,
        /// Positive selected bit count.
        bit_count: u16,
    },
    /// One guest physical or virtual memory range.
    MemoryRange {
        /// Node identity.
        node: FaultObjectId,
        /// Declared address-space identity.
        address_space: FaultObjectId,
        /// First address in the declared guest address space.
        guest_address: u64,
        /// Stable vCPU translation context for a virtual address.
        vcpu: Option<u32>,
        /// Positive range length.
        length_bytes: u64,
    },
    /// One fully routed interrupt identity.
    Interrupt {
        /// Node identity.
        node: FaultObjectId,
        /// Interrupt controller identity.
        controller: FaultObjectId,
        /// Interrupt source identity.
        source: FaultObjectId,
        /// Stable target vCPU index.
        target_vcpu: u32,
        /// Architecture interrupt vector or type number.
        vector: u32,
    },
    /// One guest-visible clock source.
    ClockSource {
        /// Node identity.
        node: FaultObjectId,
        /// Clock-source identity.
        source: FaultObjectId,
    },
    /// One accelerator device.
    Accelerator {
        /// Node identity.
        node: FaultObjectId,
        /// Bus/device/function or declared device identity.
        device: FaultObjectId,
    },
}

impl ResolvedFaultTarget {
    /// Returns the registered target kind.
    #[must_use]
    pub const fn kind(&self) -> FaultTargetKind {
        match self {
            Self::NetworkInterface { .. } => FaultTargetKind::NetworkInterface,
            Self::NetworkSegment { .. } => FaultTargetKind::NetworkSegment,
            Self::NetworkMedium { .. } => FaultTargetKind::NetworkMedium,
            Self::NetworkQueue { .. } => FaultTargetKind::NetworkQueue,
            Self::NetworkForwarder { .. } => FaultTargetKind::NetworkForwarder,
            Self::NetworkPath { .. } => FaultTargetKind::NetworkPath,
            Self::NetworkAttachment { .. } => FaultTargetKind::NetworkAttachment,
            Self::NetworkContact { .. } => FaultTargetKind::NetworkContact,
            Self::BlockDevice { .. } => FaultTargetKind::BlockDevice,
            Self::BlockRange { .. } => FaultTargetKind::BlockRange,
            Self::StorageController { .. } => FaultTargetKind::StorageController,
            Self::StorageArray { .. } => FaultTargetKind::StorageArray,
            Self::NinePDevice { .. } => FaultTargetKind::NinePDevice,
            Self::Node { .. } => FaultTargetKind::Node,
            Self::Vcpu { .. } => FaultTargetKind::Vcpu,
            Self::Register { .. } => FaultTargetKind::Register,
            Self::MemoryRange { .. } => FaultTargetKind::MemoryRange,
            Self::Interrupt { .. } => FaultTargetKind::Interrupt,
            Self::ClockSource { .. } => FaultTargetKind::ClockSource,
            Self::Accelerator { .. } => FaultTargetKind::Accelerator,
        }
    }

    /// Validates range and ordering invariants that are not encoded by types.
    ///
    /// # Errors
    ///
    /// Returns [`FaultContractError::InvalidTarget`] for a zero-sized range,
    /// overflowing range, empty register selection, invalid register bit end,
    /// non-network direction, or non-canonical contact endpoint order.
    pub fn validate(&self) -> Result<(), FaultContractError> {
        match self {
            Self::NetworkSegment { direction, .. } | Self::NetworkPath { direction, .. } => {
                if !matches!(direction, FaultDirection::AToB | FaultDirection::BToA) {
                    return Err(FaultContractError::InvalidTarget { kind: self.kind() });
                }
            }
            Self::NetworkContact {
                endpoint_a,
                endpoint_b,
                ..
            } if endpoint_a >= endpoint_b => {
                return Err(FaultContractError::InvalidTarget { kind: self.kind() });
            }
            Self::BlockRange {
                start_byte,
                length_bytes,
                ..
            }
            | Self::MemoryRange {
                guest_address: start_byte,
                length_bytes,
                ..
            } if *length_bytes == 0 || start_byte.checked_add(*length_bytes).is_none() => {
                return Err(FaultContractError::InvalidTarget { kind: self.kind() });
            }
            Self::MemoryRange {
                address_space,
                vcpu,
                ..
            } if !matches!(
                (address_space.as_str(), vcpu),
                ("gpa", None) | ("gva", Some(_))
            ) =>
            {
                return Err(FaultContractError::InvalidTarget { kind: self.kind() });
            }
            Self::Register {
                first_bit,
                bit_count,
                ..
            } if *bit_count == 0 || first_bit.checked_add(*bit_count).is_none() => {
                return Err(FaultContractError::InvalidTarget { kind: self.kind() });
            }
            _ => {}
        }
        Ok(())
    }
}
