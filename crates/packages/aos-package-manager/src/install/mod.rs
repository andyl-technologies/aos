//! User-scope package installation (`apm install`, `apm reinstall`).
//!
//! [`run`] coordinates the three-stage consumer install pipeline against the
//! active profile:
//!
//! 1. **Plan** ([`plan`]) — load registry metadata from the scope's cache,
//!    resolve each requested package to a [`ResolvedClosure`], check
//!    sysroot-containment and sysroot-lock policy, verify cached provenance,
//!    fetch narinfos, print the summary, and confirm.
//! 2. **Acquire** ([`acquire`]) — download missing NARs, verify compressed and
//!    NAR hashes against the signed trust graph, import into the store (unless
//!    `--download-only`), and realize native deployment modules.
//! 3. **Commit** ([`commit`]) — create the next profile generation, carry
//!    forward GC roots from the previous one (minus obsolete closure members),
//!    write per-path [`InstalledPackageRecord`] records (preserving explicit
//!    and held flags across reinstalls), build the merged FHS tree, and
//!    atomically switch the profile's `current` link.
//!
//! Image/sysroot installs (`apm image install`) are handled by
//! `aos-image-rollout`. Profile installs handled here can still target the
//! system profile.
//!
//! Submodules:
//! - `plan`: stage 1 planning, closure resolution, secondary-artifact tracking,
//!   and profile-root helpers.
//! - `acquire`: stage 2 acquisition and standalone native package acquisition.
//! - `commit`: stage 3 generation assembly, metadata writes, and atomic switch.
//! - `provenance`: cached provenance, transparency log, and signing-key checks.
//! - `output`: human summaries and JSON result payloads.
//! - [`native`]: native deployment module preparation and profile commit.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_format::consumer::PackageMeta;

use super::config::ApmConfig;
use super::download::ResolvedDownload;
use super::registry::RegistrySet;
use super::resolve::ResolvedClosure;
use super::sysroot_lock::IgnoreSysrootLock;

pub(crate) mod acquire;
mod commit;
pub mod native;
mod output;
mod plan;
mod provenance;

pub use plan::load_registries;
pub(crate) use plan::{
    SecondaryArtifactDownload, build_secondary_artifact_download_requests,
    copy_roots_except_hashes, dedupe_download_requests, installed_flags_by_name,
    push_secondary_artifact, verify_secondary_artifact_downloads,
};
pub(crate) use provenance::verify_package_provenance_entries_from_cache_with_policy;

use acquire::acquire_install;
use commit::commit_install;
use plan::plan_install;

#[cfg(test)]
use {
    crate::download::DownloadRequest,
    crate::platform::native_platform,
    aos_deployment_format::inventory::PackageInventoryDetails,
    aos_nar::info as narinfo,
    output::{InstallResultSummary, install_result_json, install_size_summary},
    plan::{
        build_download_requests, collect_secondary_artifacts, ensure_reinstall_targets_installed,
        installed_flags_by_hash, obsolete_installed_hashes,
        obsolete_installed_hashes_after_install, partition_base_provided_closures,
        prune_dependency_members, requested_closures_already_installed, resolve_install_closures,
    },
    provenance::verify_install_provenance_from_cache,
    std::collections::HashSet,
    std::path::Path,
};

static ENFORCE_SYSROOT_LOCK: IgnoreSysrootLock = IgnoreSysrootLock::Enforce;

/// Configuration options for [`run`].
///
/// Groups the install behavioral switches by name so callers never pass
/// positional boolean flags.
#[derive(Debug, Clone)]
pub struct InstallOptions<'a> {
    /// Restrict resolution to a single named registry.
    pub registry_filter: Option<&'a str>,
    /// Re-resolve and re-download every requested package even if already present.
    pub reinstall: bool,
    /// Require every requested package to already be installed.
    pub require_installed: bool,
    /// Download and verify archives without importing or updating the profile.
    pub download_only: bool,
    /// Skip transitive dependencies (they must already exist in the store).
    pub no_deps: bool,
    /// Plan the install and print the summary without modifying disk or store.
    pub dry_run: bool,
    /// Skip interactive confirmation prompts.
    pub yes: bool,
    /// Policy controlling sysroot-lock divergence checks.
    pub ignore_lock: &'a IgnoreSysrootLock,
}

impl Default for InstallOptions<'_> {
    fn default() -> Self {
        Self {
            registry_filter: None,
            reinstall: false,
            require_installed: false,
            download_only: false,
            no_deps: false,
            dry_run: false,
            yes: false,
            ignore_lock: &ENFORCE_SYSROOT_LOCK,
        }
    }
}

/// Resolved install plan handed from `plan::plan_install` to
/// `acquire::acquire_install` and `commit::commit_install`.
pub(super) struct PlannedInstall {
    pub(super) registries: RegistrySet,
    pub(super) _profile_guard: Option<crate::profile::ProfileMutationGuard>,
    pub(super) installed: Vec<InstalledPackageRecord>,
    pub(super) closures: Vec<ResolvedClosure>,
    pub(super) secondary_artifacts: Vec<SecondaryArtifactDownload>,
    pub(super) temporary_roots: Option<aos_deployment::store::temp_roots::TemporaryRoots>,
    pub(super) trust_roots: Vec<(String, String)>,
    pub(super) engine: std::sync::Arc<aos_transfer::TransferEngine>,
    pub(super) resolved: Vec<ResolvedDownload>,
}

pub(super) enum InstallPlanOutcome {
    EarlyReturn,
    Ready(Box<PlannedInstall>),
}

pub(super) struct AcquiredInstall {
    pub(super) downloaded_count: usize,
    pub(super) imported_count: usize,
    pub(super) realized_modules: Vec<(String, PackageMeta)>,
}

pub(super) enum AcquireOutcome {
    DownloadOnlyDone,
    Acquired(AcquiredInstall),
}

/// Run `apm install <packages>`.
///
/// Full pipeline: `plan_install` -> `acquire_install` -> `commit_install`
/// (see the module docs for the step-by-step description). With
/// `options.reinstall` every requested package must already be installed and
/// is re-resolved from its original source registry;
/// `options.require_installed` enforces the same precondition without forcing
/// a re-download decision. In JSON output mode a machine-readable result
/// object is emitted alongside the human output.
///
/// # Errors
///
/// Returns an error when:
///
/// - a requested package cannot be resolved, or (for reinstalls) is not
///   currently installed;
/// - the sysroot-lock check finds un-ignored violations;
/// - `--no-deps` is given but a skipped dependency is missing from the store;
/// - narinfo fetch, NAR download, hash verification, or store import fails;
/// - profile generation creation, metadata writes, FHS-tree construction, or
///   the final generation switch fails;
/// - the user declines the confirmation prompt
///   ([`crate::error::PackageError::UserCancelled`]).
pub async fn run(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    printer: &Printer,
) -> Result<()> {
    let mut plan = match plan_install(config, packages, options, printer).await? {
        InstallPlanOutcome::EarlyReturn => return Ok(()),
        InstallPlanOutcome::Ready(plan) => *plan,
    };

    let acquired = match acquire_install(config, packages, options, &mut plan, printer).await? {
        AcquireOutcome::DownloadOnlyDone => return Ok(()),
        AcquireOutcome::Acquired(acquired) => acquired,
    };

    commit_install(config, packages, options, plan, acquired, printer).await
}

#[cfg(test)]
mod tests;
