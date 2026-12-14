//! Process-neutral production-world continuation for QEMU hot fork.
//!
//! A hot-fork child inherits guest memory from each paused source QEMU, but it
//! does not inherit the host scheduler, network, trigger, assertion, selectable,
//! or fault owners. This module captures that complete host continuation at one
//! exact world boundary. The opaque token is the semantic half of a future
//! atomic world-fork transaction; it grants no process launch, child admission,
//! mutable run-directory, or source-template recovery authority.

use super::*;

mod boundary;
mod capture;
mod continuation;
pub(super) mod disk_basis;
mod native_disk_seal;
mod resource_usage;
mod source_world;

pub use boundary::{
    ProductionVmExactHotForkSourceBoundary, ProductionVmHotForkIoNodeBoundary,
    ProductionVmHotForkIoNodeKind, ProductionVmHotForkNodeBoundary,
    ProductionVmHotForkNodeServiceState,
};
use capture::hot_fork_boundary_error;
pub use continuation::ProductionVmHotForkWorldContinuation;
use disk_basis::ProductionVmHotForkDiskBasis;
pub use resource_usage::ProductionVmHotForkSourceWorldResourceUsage;
pub use source_world::{
    ProductionVmHotForkSourceWorld, ProductionVmHotForkSourceWorldPreparationFailure,
};

#[cfg(any(test, feature = "test-support"))]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub(super) use test_support::record_hot_fork_adoption_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use test_support::{
    hot_fork_adoption_count_for_test, prepared_hot_fork_source_world_for_test,
    prepared_multi_node_hot_fork_source_world_for_scenario_for_test,
    prepared_multi_node_hot_fork_source_world_for_test,
    prepared_multi_node_hot_fork_source_world_with_powered_off_for_scenario_for_test,
    prepared_multi_node_hot_fork_source_world_with_time_limit_for_scenario_for_test,
    production_permanently_failed_loop_for_scenario_for_test,
    production_permanently_failed_loop_for_test, reset_hot_fork_adoption_count_for_test,
};

#[cfg(test)]
#[path = "hot_fork/tests.rs"]
mod tests;
