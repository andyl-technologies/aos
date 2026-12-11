//! Bounded immutable payload metadata attached to fault opportunities.

use super::{ContentHash, FaultContractError, FaultObjectId};

/// Maximum nested scheduler-owned protocol expansions for one network frame.
pub const HARD_NETWORK_PROTOCOL_EXPANSION_DEPTH: usize = 256;
/// Maximum nested scheduler-generated reverse-path responses.
pub const HARD_NETWORK_RESPONSE_DEPTH: u8 = 8;
/// Maximum policy-authorized forwarding mutations in one frame ancestry.
pub const HARD_NETWORK_FORWARDING_MUTATION_DEPTH: u8 = 64;

/// Bounded immutable metadata needed to distinguish and validate an operation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum OpportunityPayload {
    /// No additional identity-bearing metadata is required.
    None,
    /// Network-frame identity and immutable payload summary.
    NetworkFrame {
        /// Stable producer identity.
        producer: FaultObjectId,
        /// Stable selected recipient or multicast-group identity.
        destination: FaultObjectId,
        /// Producer-owned monotonically recorded frame sequence.
        producer_sequence: u64,
        /// Nested scheduler-owned protocol-expansion ordinals.
        #[serde(deserialize_with = "crate::model::fault_signal::fallible_decode::deserialize_vec")]
        protocol_expansion_path: Vec<u16>,
        /// Number of scheduler-generated responses in this frame's ancestry.
        generated_response_depth: u8,
        /// Opportunity that generated this frame, absent for guest frames.
        generated_response_cause: Option<ContentHash>,
        /// Ordered opportunities that changed this frame's World route.
        #[serde(deserialize_with = "crate::model::fault_signal::fallible_decode::deserialize_vec")]
        forwarding_mutation_path: Vec<ContentHash>,
        /// Frame length in bytes.
        length_bytes: u64,
        /// Digest of immutable frame bytes or normalized fields.
        payload_digest: ContentHash,
    },
    /// Network-control request and its untransformed typed result.
    NetworkControl {
        /// World-declared technology contract.
        technology: FaultObjectId,
        /// Stable control-event sequence owned by the service queue.
        event_sequence: u64,
        /// Digest of the immutable typed request.
        request_digest: ContentHash,
        /// Schema of the successful operation result.
        result_schema: FaultObjectId,
        /// Digest of the untransformed successful result.
        result_digest: ContentHash,
    },
    /// Storage-request byte range and immutable request identity.
    StorageRequest {
        /// Adapter-owned request sequence.
        request_sequence: u64,
        /// First addressed byte, when the operation has a range.
        start_byte: Option<u64>,
        /// Positive addressed length, when the operation has a range.
        length_bytes: Option<u64>,
        /// Digest of write data or immutable typed request fields.
        request_digest: ContentHash,
    },
    /// Storage completion identity after device mutation and before publication.
    StorageCompletion {
        /// Adapter-owned request sequence.
        request_sequence: u64,
        /// First addressed byte, when the operation has a range.
        start_byte: Option<u64>,
        /// Positive addressed length, when the operation has a range.
        length_bytes: Option<u64>,
        /// Digest of the immutable original request.
        request_digest: ContentHash,
        /// Closed block response status wire byte.
        response_status: u8,
        /// Digest of the complete encoded response, including error or data bytes.
        response_digest: ContentHash,
    },
    /// Decoded instruction identity.
    Instruction {
        /// Program counter before the instruction.
        program_counter: u64,
        /// Stable translated-block identity.
        translated_block: ContentHash,
        /// Digest of normalized instruction bytes and decode fields.
        instruction_digest: ContentHash,
    },
    /// Memory-access identity.
    MemoryAccess {
        /// Resolved guest physical address.
        guest_physical_address: u64,
        /// Positive access width in bytes.
        width_bytes: u32,
    },
    /// Interrupt-delivery identity.
    Interrupt {
        /// Interrupt source identity.
        source: FaultObjectId,
        /// Stable target vCPU index.
        target_vcpu: u32,
        /// Architecture vector or interrupt type number.
        vector: u32,
    },
    /// Accelerator-job identity and immutable result summary.
    AcceleratorJob {
        /// Adapter-owned job sequence.
        job_sequence: u64,
        /// Digest of immutable job fields.
        job_digest: ContentHash,
    },
}

impl OpportunityPayload {
    pub(super) fn validate(&self) -> Result<(), FaultContractError> {
        match self {
            Self::NetworkFrame {
                protocol_expansion_path,
                generated_response_depth,
                forwarding_mutation_path,
                ..
            } if protocol_expansion_path.len() > HARD_NETWORK_PROTOCOL_EXPANSION_DEPTH
                || *generated_response_depth > HARD_NETWORK_RESPONSE_DEPTH
                || forwarding_mutation_path.len()
                    > usize::from(HARD_NETWORK_FORWARDING_MUTATION_DEPTH) =>
            {
                return Err(FaultContractError::InvalidPayload);
            }
            Self::StorageRequest {
                start_byte,
                length_bytes,
                ..
            }
            | Self::StorageCompletion {
                start_byte,
                length_bytes,
                ..
            } => match (start_byte, length_bytes) {
                (None, None) => {}
                (Some(start), Some(length))
                    if *length > 0 && start.checked_add(*length).is_some() => {}
                _ => return Err(FaultContractError::InvalidPayload),
            },
            Self::MemoryAccess { width_bytes, .. } if *width_bytes == 0 => {
                return Err(FaultContractError::InvalidPayload);
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn append_canonical(&self, material: &mut String) {
        match self {
            Self::None => material.push_str("none;"),
            Self::NetworkFrame {
                producer,
                destination,
                producer_sequence,
                protocol_expansion_path,
                generated_response_depth,
                generated_response_cause,
                forwarding_mutation_path,
                length_bytes,
                payload_digest,
            } => {
                material.push_str("network_frame;");
                push_text(material, producer.as_str());
                push_text(material, destination.as_str());
                push_u64(material, *producer_sequence);
                push_u64(
                    material,
                    u64::try_from(protocol_expansion_path.len()).unwrap_or(u64::MAX),
                );
                for ordinal in protocol_expansion_path {
                    push_u64(material, u64::from(*ordinal));
                }
                push_u64(material, u64::from(*generated_response_depth));
                match generated_response_cause {
                    Some(cause) => push_text(material, &cause.to_hex()),
                    None => material.push_str("none;"),
                }
                push_u64(
                    material,
                    u64::try_from(forwarding_mutation_path.len()).unwrap_or(u64::MAX),
                );
                for cause in forwarding_mutation_path {
                    push_text(material, &cause.to_hex());
                }
                push_u64(material, *length_bytes);
                push_text(material, &payload_digest.to_hex());
            }
            Self::StorageRequest {
                request_sequence,
                start_byte,
                length_bytes,
                request_digest,
            } => {
                material.push_str("storage_request;");
                push_u64(material, *request_sequence);
                push_optional_u64(material, *start_byte);
                push_optional_u64(material, *length_bytes);
                push_text(material, &request_digest.to_hex());
            }
            Self::StorageCompletion {
                request_sequence,
                start_byte,
                length_bytes,
                request_digest,
                response_status,
                response_digest,
            } => {
                material.push_str("storage_completion;");
                push_u64(material, *request_sequence);
                push_optional_u64(material, *start_byte);
                push_optional_u64(material, *length_bytes);
                push_text(material, &request_digest.to_hex());
                push_u64(material, u64::from(*response_status));
                push_text(material, &response_digest.to_hex());
            }
            Self::NetworkControl {
                technology,
                event_sequence,
                request_digest,
                result_schema,
                result_digest,
            } => {
                material.push_str("network_control;");
                push_text(material, technology.as_str());
                push_u64(material, *event_sequence);
                push_text(material, &request_digest.to_hex());
                push_text(material, result_schema.as_str());
                push_text(material, &result_digest.to_hex());
            }
            Self::Instruction {
                program_counter,
                translated_block,
                instruction_digest,
            } => {
                material.push_str("instruction;");
                push_u64(material, *program_counter);
                push_text(material, &translated_block.to_hex());
                push_text(material, &instruction_digest.to_hex());
            }
            Self::MemoryAccess {
                guest_physical_address,
                width_bytes,
            } => {
                material.push_str("memory_access;");
                push_u64(material, *guest_physical_address);
                push_u64(material, u64::from(*width_bytes));
            }
            Self::Interrupt {
                source,
                target_vcpu,
                vector,
            } => {
                material.push_str("interrupt;");
                push_text(material, source.as_str());
                push_u64(material, u64::from(*target_vcpu));
                push_u64(material, u64::from(*vector));
            }
            Self::AcceleratorJob {
                job_sequence,
                job_digest,
            } => {
                material.push_str("accelerator_job;");
                push_u64(material, *job_sequence);
                push_text(material, &job_digest.to_hex());
            }
        }
    }
}

pub(super) fn push_text(material: &mut String, value: &str) {
    material.push_str(&value.len().to_string());
    material.push(':');
    material.push_str(value);
    material.push(';');
}

pub(super) fn push_u64(material: &mut String, value: u64) {
    material.push_str(&value.to_string());
    material.push(';');
}

pub(super) fn push_optional_u64(material: &mut String, value: Option<u64>) {
    match value {
        Some(value) => {
            material.push_str("some;");
            push_u64(material, value);
        }
        None => material.push_str("none;"),
    }
}
