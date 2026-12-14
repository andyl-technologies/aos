//! Whole-world retained-source selection, launch, execution, and recovery.
//!
//! The production factory checks out one complete prepared source world before
//! installing target resources, launches every retained node into one atomic
//! assembly, and hands only the complete assembly to the production lifecycle
//! installer. The runner starts from the captured scheduler boundary, performs
//! ordinary modeled execution, shuts down every adopted node, and retains the
//! source and aggregate target authorities until durable publication.

mod launch;
mod rollback;
mod runner;
mod source_provider;
mod traits;

#[cfg(test)]
use rollback::{HotForkRollbackChild, rollback_hot_fork_children};
pub(crate) use runner::{
    AttemptWorkerFailureExt, QemuHotForkWorldExecutionAttempt, QemuHotForkWorldExecutionRunner,
    QemuHotForkWorldExecutionRunnerError,
};
pub use source_provider::QemuHotForkSourceWorldBoundary;
#[cfg(test)]
pub(crate) use source_provider::QemuSingleHotForkSourceWorldProvider;
pub(crate) use source_provider::{
    QemuHotForkSourceWorldCheckoutIdentity, QemuHotForkSourceWorldKey,
    QemuHotForkSourceWorldProvider, source_world_provider_sealed,
};
pub use traits::QemuHotForkWorldLifecycleFactory;
#[cfg(test)]
use traits::QemuProductionHotForkWorldLifecycleFactoryError;
pub(crate) use traits::{
    QemuHotForkWorldLifecycleOwner, QemuHotForkWorldLifecycleStart,
    QemuProductionHotForkWorldLifecycleFactory,
};

#[cfg(test)]
#[path = "qemu_hot_fork_world_factory/tests.rs"]
mod tests;
