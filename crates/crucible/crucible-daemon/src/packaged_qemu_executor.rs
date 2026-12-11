//! Packaged production-QEMU executor composition for local campaigns.
//!
//! This module joins the durable assignment ledger, repository-backed
//! admission, fixed semantic worker pool, guarded fresh-QEMU runner, and
//! managed executor endpoint behind one owner. Each worker routes a durable
//! version-nine root exclusively through the guarded production-resume path;
//! fresh execution never substitutes for an invalid root. The advertised
//! public production preparation captures an authenticated native baked
//! genesis for every scenario in its closed catalog, installs one concrete
//! replay-oracle promotion owner per fixed semantic worker, and advertises
//! exact restore only with that complete owner set. Test-only composition
//! helpers can still omit promotion deliberately.

mod admission;
pub mod authority_journal;
mod compose;
mod config;
mod error;
mod exact_pin_materializer;
mod handle;
mod hot_fork;
mod status;
#[cfg(test)]
mod tests;

use admission::PackagedAttemptAdmission;
pub use authority_journal::RunAuthorityJournalError;
pub(crate) use compose::prepare_packaged_qemu_executor;
use compose::{
    PACKAGED_NATIVE_NAMESPACES, PackagedCampaignBasis, compose_packaged_qemu_executor_with_builders,
};
#[cfg(test)]
use compose::{
    admit_packaged_hot_fork_source_basis, authenticate_packaged_campaigns,
    charge_packaged_scenario_catalog_bytes, reconcile_packaged_native_catalogs,
};
pub(crate) use config::PackagedQemuExecutorStorage;
pub use config::{
    MAX_PACKAGED_SCENARIO_CATALOG_BYTES, PackagedQemuExecutorConfig,
    PackagedQemuExecutorConfigError, PackagedQemuHotForkConfig, PackagedQemuHotForkConfigError,
};
pub use error::{PackagedNativeCatalogRecoveryError, PackagedQemuExecutorError};
pub use exact_pin_materializer::PackagedExactPinMaterializerError;
#[cfg(test)]
use handle::PackagedQemuExecutorCompletionGuard;
pub use handle::{
    AttachedPackagedQemuExecutor, PackagedQemuExecutor, PackagedQemuExecutorCompletion,
    PackagedQemuExecutorJoinError, PackagedQemuExecutorJoinFailures,
    PackagedQemuExecutorStartError,
};
pub use hot_fork::PackagedQemuHotForkSourceShutdownError;
#[cfg(test)]
pub(crate) use hot_fork::PackagedQemuInitialExecutionRunner;
#[cfg(test)]
pub(crate) use status::MAX_PACKAGED_ATTEMPT_FAILURE_DIAGNOSTIC_BYTES;
use status::PackagedStatusLifecycleFactory;
pub(crate) use status::packaged_attempt_failure_diagnostic;
#[cfg(test)]
use status::{
    OperationalPhase, PackagedStatusAttemptWorker, PackagedWorldLifecyclePhase,
    PackagedWorldLifecycleTracker, operational_phase, successive_actor_snapshots,
};
#[cfg(test)]
pub(crate) use tests::compose_packaged_qemu_executor_for_scenarios;
