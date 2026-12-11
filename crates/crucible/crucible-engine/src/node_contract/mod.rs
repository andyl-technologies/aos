//! Backend-neutral [`SimulationNode`] contract and [`WorldActivationBarrier`]
//! coordinating whole-world activation across heterogeneous exact and quantized
//! simulation nodes.
//!
//! This module sits in `crucible-engine` so scheduler and session components
//! can drive any compliant node provider (QEMU-SIM, gem5+DMTCP, opt-in KVM
//! quantized compute, or remote CNP/1 peers) through one uniform lifecycle
//! interface without importing backend-specific details.

mod barrier;
mod node;
#[cfg(test)]
mod tests;

pub use barrier::{
    BarrierState, WorldActivationBarrier, WorldActivationFailure, WorldActivationReceipt,
    WorldTimingSummary,
};
pub use node::{
    NodeCapabilities, NodeCheckpoint, NodeContractError, NodeStepOutcome, SimulationNode,
};
