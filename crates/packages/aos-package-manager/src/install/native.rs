//! Native evaluation and transaction publication for signed registry installs.

pub(crate) mod configuration;
mod discovery;
mod lifecycle;
mod module_upgrade;
mod prepare;
mod realize;

#[cfg(test)]
mod tests;

pub(crate) use lifecycle::{prune, reconfigure, recover, rollback_locked};
pub use lifecycle::{
    append_runtime_snapshot, packaged_path, probe_rollback, reconfigure_at, rollback,
};
pub(crate) use module_upgrade::{prepare_module_upgrade, realize_module_upgrades};
pub(crate) use prepare::{Prepared, prepare, validate_package_envelopes};
pub(crate) use realize::realize_modules;

// Sibling submodules (`configuration`, `module_upgrade`) reuse these entry points.
use prepare::prepare_with_inputs;
use realize::discover_modules;
