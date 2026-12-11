//! Stable typed targets and fault-opportunity identities.
//!
//! Production adapters construct an opportunity before evaluating bindings.
//! Its identity contains only canonical modeled context; host addresses,
//! callback order, and thread scheduling cannot enter the digest.

use super::{ContentHash, EffectKind, EffectLifetime, FaultAdapter, FaultPhase, FaultTargetKind};

mod error;
mod operation;
mod payload;
mod target;
mod target_canonical;

pub use error::FaultContractError;
pub use operation::FaultOperation;
pub use payload::{
    HARD_NETWORK_FORWARDING_MUTATION_DEPTH, HARD_NETWORK_PROTOCOL_EXPANSION_DEPTH,
    HARD_NETWORK_RESPONSE_DEPTH, OpportunityPayload,
};
pub use target::{FAULT_ID_MAX_BYTES, FaultDirection, FaultObjectId, ResolvedFaultTarget};
pub use target_canonical::FaultCanonicalMaterialError;

use payload::{push_optional_u64, push_text, push_u64};

/// A scheduler coordinate included in a fault-opportunity identity.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct FaultCoordinate {
    /// Global virtual time in exact logical ticks.
    pub virtual_ticks: u64,
    /// Optional authentic node-local raw retired-instruction sample.
    ///
    /// Idle jumps may advance `virtual_ticks` without retiring instructions,
    /// so this value must never be inferred from the logical tick coordinate.
    pub retired_instructions: Option<u64>,
}

impl FaultCoordinate {
    /// Reports whether `observed` is an exact backend refinement of this coordinate.
    ///
    /// Global virtual time and any authored retired-instruction coordinate are
    /// immutable. A node backend may add an authentic raw retirement sample,
    /// but a virtual-time-only observation remains valid when no such sample
    /// is available.
    #[must_use]
    pub const fn accepts_backend_refinement(self, observed: Self) -> bool {
        self.virtual_ticks == observed.virtual_ticks
            && match self.retired_instructions {
                Some(expected) => match observed.retired_instructions {
                    Some(actual) => actual == expected,
                    None => false,
                },
                None => true,
            }
    }
}

/// Canonical context for one possible effect application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultOpportunity {
    adapter: FaultAdapter,
    target: ResolvedFaultTarget,
    operation: FaultOperation,
    phase: FaultPhase,
    coordinate: FaultCoordinate,
    sequence: u64,
    direction: Option<FaultDirection>,
    payload: OpportunityPayload,
    id: ContentHash,
}

impl FaultOpportunity {
    /// Validates and content-addresses an adapter opportunity.
    ///
    /// # Errors
    ///
    /// Returns [`FaultContractError`] when the target is malformed, the target
    /// and operation belong to different adapters, or payload invariants fail.
    // crucible-lint: allow rust-allow -- an opportunity is the complete typed mutation coordinate and cannot omit an identity field.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target: ResolvedFaultTarget,
        operation: FaultOperation,
        phase: FaultPhase,
        coordinate: FaultCoordinate,
        sequence: u64,
        direction: Option<FaultDirection>,
        payload: OpportunityPayload,
    ) -> Result<Self, FaultContractError> {
        target.validate()?;
        payload.validate()?;
        let adapter = target.kind().adapter();
        if operation.adapter() != adapter {
            return Err(FaultContractError::AdapterMismatch {
                target: adapter,
                operation: operation.adapter(),
            });
        }
        let mut material = String::from("adapter:");
        material.push_str(match adapter {
            FaultAdapter::Network => "network;",
            FaultAdapter::Storage => "storage;",
            FaultAdapter::Node => "node;",
        });
        target.append_canonical(&mut material);
        push_text(&mut material, operation.as_str());
        push_text(&mut material, phase.as_str());
        push_u64(&mut material, coordinate.virtual_ticks);
        push_optional_u64(&mut material, coordinate.retired_instructions);
        push_u64(&mut material, sequence);
        match direction {
            Some(direction) => push_text(&mut material, direction.as_str()),
            None => material.push_str("no_direction;"),
        }
        payload.append_canonical(&mut material);
        let id = ContentHash::from_canonical_material("crucible.fault-opportunity.v2", &material);
        Ok(Self {
            adapter,
            target,
            operation,
            phase,
            coordinate,
            sequence,
            direction,
            payload,
            id,
        })
    }

    /// Returns the owning production adapter.
    #[must_use]
    pub const fn adapter(&self) -> FaultAdapter {
        self.adapter
    }

    /// Returns the resolved target.
    #[must_use]
    pub const fn target(&self) -> &ResolvedFaultTarget {
        &self.target
    }

    /// Returns the closed adapter operation.
    #[must_use]
    pub const fn operation(&self) -> FaultOperation {
        self.operation
    }

    /// Returns the application phase.
    #[must_use]
    pub const fn phase(&self) -> FaultPhase {
        self.phase
    }

    /// Returns the scheduler coordinate.
    #[must_use]
    pub const fn coordinate(&self) -> FaultCoordinate {
        self.coordinate
    }

    /// Returns the adapter-owned stable operation sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the optional typed direction.
    #[must_use]
    pub const fn direction(&self) -> Option<FaultDirection> {
        self.direction
    }

    /// Returns the immutable bounded payload metadata.
    #[must_use]
    pub const fn payload(&self) -> &OpportunityPayload {
        &self.payload
    }

    /// Returns the content identity of the complete opportunity context.
    #[must_use]
    pub const fn id(&self) -> ContentHash {
        self.id
    }

    /// Returns the coordinate-independent identity of a network frame.
    ///
    /// The key includes the producer, destination, producer sequence, protocol
    /// expansion ancestry, and immutable bytes. It deliberately excludes
    /// scheduler time so a captured frame can be aligned after replay timing
    /// changes.
    #[must_use]
    pub fn network_frame_key(&self) -> Option<ContentHash> {
        let OpportunityPayload::NetworkFrame {
            producer,
            destination,
            producer_sequence,
            protocol_expansion_path,
            generated_response_depth,
            generated_response_cause,
            forwarding_mutation_path,
            length_bytes,
            payload_digest,
        } = &self.payload
        else {
            return None;
        };
        let mut material = String::new();
        push_text(&mut material, producer.as_str());
        push_text(&mut material, destination.as_str());
        push_u64(&mut material, *producer_sequence);
        push_u64(&mut material, protocol_expansion_path.len() as u64);
        for ordinal in protocol_expansion_path {
            push_u64(&mut material, u64::from(*ordinal));
        }
        push_u64(&mut material, u64::from(*generated_response_depth));
        match generated_response_cause {
            Some(cause) => push_text(&mut material, &cause.to_hex()),
            None => material.push_str("no_generated_cause;"),
        }
        push_u64(&mut material, forwarding_mutation_path.len() as u64);
        for mutation in forwarding_mutation_path {
            push_text(&mut material, &mutation.to_hex());
        }
        push_u64(&mut material, *length_bytes);
        push_text(&mut material, &payload_digest.to_hex());
        Some(ContentHash::from_canonical_material(
            "crucible.network-frame-key.v1",
            &material,
        ))
    }

    /// Returns the stable producer/direction sequence alignment key for a frame.
    #[must_use]
    pub fn network_producer_direction_key(&self) -> Option<ContentHash> {
        let OpportunityPayload::NetworkFrame {
            producer,
            producer_sequence,
            ..
        } = &self.payload
        else {
            return None;
        };
        let mut material = String::new();
        push_text(&mut material, producer.as_str());
        push_text(
            &mut material,
            self.direction.map_or("none", FaultDirection::as_str),
        );
        push_u64(&mut material, *producer_sequence);
        Some(ContentHash::from_canonical_material(
            "crucible.network-producer-direction-sequence.v1",
            &material,
        ))
    }
}

#[cfg(test)]
#[path = "opportunity/tests.rs"]
mod tests;
