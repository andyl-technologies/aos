//! Lean host RAM policy, cgroup-v2 memory control rendering, and byte budgets.
//!
//! This module replaces ad-hoc resident memory ceilings with explicit,
//! validated host RAM controls:
//! - [`RamPolicy`] defines the aggregate host RAM budget, per-VM soft and hard
//!   resident ceilings, [`SwapMode`], and the paused-boundary cold-page
//!   eviction threshold.
//! - [`CgroupMemoryControls`] renders canonical cgroup-v2 `memory.max`,
//!   `memory.high`, and `memory.swap.max` values for Linux attempt containment.
//! - [`MemoryBudget`] and [`MemoryBudgetPermit`] provide a thread-safe RAII
//!   byte-budget semaphore with automatic drop reclamation.

mod budget;
mod policy;

#[cfg(test)]
mod tests;

pub use budget::{MemoryBudget, MemoryBudgetError, MemoryBudgetPermit};
pub use policy::{CgroupMemoryControls, RamPolicy, RamPolicyError, SwapMode};
