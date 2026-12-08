//! `apm upgrade` — move installed packages to their registry candidates.
//!
//! A package is *upgradable* when it was explicitly installed via apm and
//! its source registry now offers the same name at a different store-path
//! hash (a new version or a rebuild). Held packages and `--exclude`d names
//! are reported as held back instead of upgraded.
//!
//! Selected explicit packages also refresh compatible ranged interface
//! dependencies while retaining their original signed payload envelopes.
//! Held, excluded, and unselected owners preserve their exact dependency
//! choices. An unchanged selected closure does not create a generation.
//!
//! The upgrade itself follows the same pipeline as install: resolve the new
//! closures, enforce the sysroot lock, download/verify/import only the
//! missing NARs, then create a new profile generation that carries forward
//! the untouched roots, drops roots made obsolete by the upgrade (those not
//! needed by any remaining package's closure), adds the new GC roots,
//! rewrites the package metadata, rebuilds the merged FHS tree, and switches
//! atomically. The previous generation remains intact for `apm rollback`.

mod acquire;
mod apply;
mod module_upgrade;
mod output;
mod plan;

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashSet};

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_format::consumer::PackageMeta;

use crate::install::SecondaryArtifactDownload;

use super::config::ApmConfig;
use super::download::ResolvedDownload;
use super::profile::Profile;
use super::registry::RegistrySet;
use super::sysroot_lock::IgnoreSysrootLock;

pub use plan::{filter_held_and_excluded, find_upgradable};

/// An upgrade candidate: a package with a newer root.
pub struct UpgradeCandidate {
    /// Package name.
    pub name: String,
    /// Currently installed version.
    pub old_version: String,
    /// Version offered by the registry.
    pub new_version: String,
    /// Store-path hash of the installed package.
    pub old_store_hash: String,
    /// The registry's current metadata for the package.
    pub new_meta: PackageMeta,
    /// Name of the registry the package was installed from.
    pub registry: String,
}

/// Borrowed inputs forwarded across the internal stages of [`run`].
struct UpgradeRequest<'a> {
    config: &'a ApmConfig,
    packages: &'a [String],
    exclude: &'a [String],
    dry_run: bool,
    yes: bool,
    ignore_lock: &'a IgnoreSysrootLock,
}

/// Resolved upgrade plan handed from `plan_upgrade` to `acquire_upgrade`
/// and `commit_upgrade`.
struct PlannedUpgrade {
    inspect_profile: Profile,
    _profile_guard: Option<crate::profile::ProfileMutationGuard>,
    installed: Vec<InstalledPackageRecord>,
    registries: RegistrySet,
    to_upgrade: Vec<UpgradeCandidate>,
    held_back: Vec<UpgradeCandidate>,
    allowed_names: BTreeSet<String>,
    all_new_metas: Vec<PackageMeta>,
    upgrade_closures: Vec<(String, Vec<PackageMeta>)>,
    native_closures: Vec<super::resolve::ResolvedClosure>,
    obsolete_hashes: HashSet<String>,
    secondary_artifacts: Vec<SecondaryArtifactDownload>,
    temporary_roots: Option<aos_deployment::store::temp_roots::TemporaryRoots>,
    trust_roots: Vec<(String, String)>,
    resolved: Vec<ResolvedDownload>,
}

enum UpgradePlanOutcome {
    EarlyReturn,
    Ready(Box<PlannedUpgrade>),
}

struct AcquiredUpgrade {
    downloaded_count: usize,
    imported_count: usize,
    realized_modules: Vec<(String, PackageMeta)>,
}

/// Run `apm upgrade [packages]`.
///
/// Compares installed packages against the registry to find upgradable ones,
/// then downloads, verifies, imports, and switches to a new generation.
/// Compatible interface dependencies may change even when payloads do not.
///
/// With `packages` non-empty, only those names are considered; `exclude`
/// names are held back; `dry_run` stops after printing the plan; `yes`
/// skips the confirmation prompt; `ignore_lock` selectively waives sysroot
/// lock violations.
///
/// # Errors
///
/// Returns an error if the profile or registry caches cannot be loaded, the
/// user declines the confirmation prompt, a sysroot-lock violation is not
/// waived, closure resolution / download / hash verification / NAR import
/// fails, or the new generation cannot be created, populated, or switched to.
pub async fn run(
    config: &ApmConfig,
    packages: &[String],
    exclude: &[String],
    dry_run: bool,
    yes: bool,
    ignore_lock: &IgnoreSysrootLock,
    printer: &Printer,
) -> Result<()> {
    let request = UpgradeRequest {
        config,
        packages,
        exclude,
        dry_run,
        yes,
        ignore_lock,
    };

    let mut planned = match plan::plan_upgrade(&request, printer).await? {
        UpgradePlanOutcome::EarlyReturn => return Ok(()),
        UpgradePlanOutcome::Ready(planned) => *planned,
    };

    let acquired = acquire::acquire_upgrade(&request, &mut planned, printer).await?;
    apply::commit_upgrade(&request, planned, acquired, printer)
}
