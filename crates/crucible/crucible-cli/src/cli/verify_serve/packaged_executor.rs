//! Host-deployment resolution and packaged-executor adapter for local QEMU execution.
//!
//! Normal CLI workflows default to strictly non-root unprivileged execution
//! backed by a disk-resident private attempt root. Operators opt into guarded
//! custody explicitly through `--campaign-deployment <PATH>` or
//! `CRUCIBLE_CAMPAIGN_DEPLOYMENT=<PATH>`, which fail closed when missing,
//! empty, mutable, or malformed.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Take};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use serde::Deserialize;

use super::*;

const PACKAGED_EXECUTOR_SCHEMA: &str = "crucible.campaign-packaged-executor";
const PACKAGED_EXECUTOR_VERSION: u32 = 2;
const MAX_PACKAGED_EXECUTOR_CONFIG_BYTES: usize = 64 * 1024;
const DEFAULT_PACKAGED_RUN_INTERVAL_ICOUNT: u64 = 1_000_000;
const GUARDED_RUN_QEMU_PROFILE: &str = "deterministic-tcg-v1";
const CAMPAIGN_DEPLOYMENT_ENV: &str = "CRUCIBLE_CAMPAIGN_DEPLOYMENT";
const LOCAL_ATTEMPT_ROOT_ENV: &str = "CRUCIBLE_LOCAL_ATTEMPT_ROOT";
const XDG_CACHE_HOME_ENV: &str = "XDG_CACHE_HOME";
const HOME_ENV: &str = "HOME";
const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;
const DEFAULT_UNPRIVILEGED_MIN_VCPUS: u32 = 16;
const DEFAULT_UNPRIVILEGED_MAX_VCPUS: u32 = 64;
const DEFAULT_UNPRIVILEGED_RESIDENT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const DEFAULT_UNPRIVILEGED_DISK_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const DEFAULT_UNPRIVILEGED_EXECUTION_QUANTA: u64 = 1_000_000;
const DEFAULT_UNPRIVILEGED_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_UNPRIVILEGED_EXECUTOR_SLOTS: u32 = 4;
const DEFAULT_UNPRIVILEGED_MAX_WORKERS: usize = 4;
const DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT_MS: u64 = 5_000;

/// Keeps packaged campaign RUNs bounded without reducing the terminal ceiling.
pub(super) fn production_rendezvous_interval(
    requested: Option<u64>,
    packaged: bool,
) -> Option<u64> {
    // Conditions, checkpoint requests, and resource checks run at modeled
    // boundaries. Without rendezvous, an isolated VM can consume the complete
    // forty-billion-instruction CLI run allowance before returning to them.
    requested.or_else(|| packaged.then_some(DEFAULT_PACKAGED_RUN_INTERVAL_ICOUNT))
}

/// Authored host-isolation mode for a packaged-executor deployment file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum DeploymentIsolation {
    Unprivileged,
    Guarded,
}

/// Authored deployment contract; unknown fields fail closed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackagedExecutorDeployment {
    schema: String,
    version: u32,
    #[serde(default)]
    isolation: Option<DeploymentIsolation>,
    #[serde(default)]
    cgroup_root: Option<PathBuf>,
    #[serde(default)]
    run_root: Option<PathBuf>,
    #[serde(default)]
    attempt_namespace: Option<String>,
    #[serde(default)]
    first_project_id: Option<u32>,
    #[serde(default)]
    project_id_count: Option<u32>,
    #[serde(default)]
    child_user_id: Option<u32>,
    #[serde(default)]
    child_group_id: Option<u32>,
    #[serde(default)]
    maximum_tasks: Option<u32>,
    #[serde(default)]
    maximum_inodes: Option<u64>,
    #[serde(default)]
    finish_timeout_ms: Option<u64>,
    #[serde(default)]
    maximum_slots: Option<u32>,
    #[serde(default)]
    maximum_vcpus: Option<u32>,
    #[serde(default)]
    maximum_resident_bytes: Option<u64>,
    #[serde(default)]
    maximum_disk_bytes: Option<u64>,
    #[serde(default)]
    maximum_execution_quanta: Option<u64>,
    #[serde(default)]
    maximum_checkpoint_bytes: Option<u64>,
    #[serde(default)]
    worker_count: Option<usize>,
    #[serde(default)]
    host_architecture: Option<String>,
    #[serde(default)]
    qemu_profile: Option<String>,
    #[serde(default)]
    operations: Option<PackagedExecutorOperationsDeployment>,
    hot_fork: Option<PackagedHotForkDeployment>,
    guest_selectable_boundary_diagnostics: Option<GuestSelectableBoundaryDiagnosticsDeployment>,
    #[serde(default)]
    verify_determinism_findings: bool,
    #[serde(default)]
    rendezvous_interval_icount: Option<u64>,
    #[serde(default)]
    run_ceiling_ticks: Option<u64>,
    #[serde(default)]
    completion_timeout_ms: Option<u64>,
    #[serde(default)]
    pids_max: Option<u32>,
}

/// Required fixed bounds for coordinator and executor service work.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackagedExecutorOperationsDeployment {
    listener_workers: usize,
    pending_connections: usize,
    requests_per_connection: usize,
    accept_poll_interval_ms: u64,
    exchange_read_timeout_ms: u64,
    exchange_write_timeout_ms: u64,
    runtime_poll_interval_ms: u64,
    planner_scan_limit: u32,
    planner_input_bytes: u64,
    planner_fuel: u64,
    executor_scan_limit: usize,
    worker_slots_per_campaign: u32,
}

/// Optional retained-source policy; absence keeps hot-fork execution disabled.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackagedHotForkDeployment {
    maximum_templates: usize,
    maximum_template_bytes: u64,
    maximum_expected_private_dirty_bytes: u64,
    maximum_processes: u32,
    maximum_virtual_cpus: u32,
    maximum_descriptors: u32,
    maximum_overlays: u32,
    maximum_forks_per_window: u32,
    fork_rate_window_ms: u64,
    shutdown_step_timeout_ms: u64,
    host_io_timeout_ms: u64,
}

/// Optional bounded emission for guest-selectable source and replay coordinates.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestSelectableBoundaryDiagnosticsDeployment {
    maximum_events: usize,
}

enum ValidatedHostSpec {
    Guarded(crucible_daemon::LinuxQemuAttemptHostConfig),
    Unprivileged {
        run_root: Option<PathBuf>,
        attempt_namespace: String,
        finish_timeout: Duration,
        pids_max: Option<u32>,
    },
}

struct ValidatedPackagedExecutorDeployment {
    host_spec: ValidatedHostSpec,
    capacity: crucible_daemon::ExecutorCapacity,
    maximum_checkpoint_bytes: u64,
    worker_count: usize,
    host_architecture: String,
    qemu_profile: String,
    operations: PackagedExecutorOperations,
    hot_fork: Option<PackagedHotForkDeployment>,
    guest_selectable_boundary_diagnostics:
        Option<crucible_daemon::GuestSelectableBoundaryDiagnosticConfig>,
    verify_determinism_findings: bool,
    rendezvous_interval_icount: Option<u64>,
    run_ceiling_ticks: Option<u64>,
    completion_timeout: Option<Duration>,
}

/// Host containment, resource ceilings, and run-state policy for one CLI QEMU workflow.
pub(crate) struct CliAttemptDeployment {
    pub(crate) host: crucible_daemon::QemuAttemptHostConfig,
    pub(crate) resources: crucible_campaign::AttemptResourceLimits,
    pub(crate) run_state_root: PathBuf,
    pub(crate) verify_determinism_findings: bool,
    pub(crate) maximum_checkpoint_bytes: Option<u64>,
    pub(crate) rendezvous_interval_icount: Option<u64>,
    pub(crate) run_ceiling_ticks: Option<u64>,
    pub(crate) completion_timeout: Option<Duration>,
}

impl CliAttemptDeployment {
    /// Applies deployment lifecycle defaults and then explicit CLI execution overrides.
    #[must_use]
    pub(crate) fn apply_lifecycle_overrides(
        &self,
        mut lifecycle: crucible_daemon::ProductionVmLifecycleConfig,
        execution_limits: &ExecutionLimitOverrides,
        resource_limits: &UnprivilegedResourceOverrides,
    ) -> crucible_daemon::ProductionVmLifecycleConfig {
        if let Some(interval) = self.rendezvous_interval_icount {
            lifecycle = lifecycle.with_rendezvous_interval_ticks(interval);
        }
        if let Some(ceiling) = self.run_ceiling_ticks {
            lifecycle = lifecycle.with_run_ceiling_ticks(ceiling);
        }
        if let Some(timeout) = self.completion_timeout {
            lifecycle = lifecycle.with_completion_timeout(timeout);
        }
        let lifecycle = execution_limits.apply_to_lifecycle(lifecycle);
        resource_limits.apply_to_lifecycle(lifecycle)
    }
}

/// Prepared packaged executor and its authenticated coordinator tuning.
pub(super) struct PreparedCliPackagedExecutor {
    pub(super) executor: crucible_daemon::AttachedPackagedQemuExecutor,
    operations: PackagedExecutorOperations,
}

#[derive(Clone, Copy)]
struct PackagedExecutorOperations {
    server: crucible_daemon::ExecutorLoopbackServerConfig,
    exchange_timeouts: crucible_daemon::LoopbackExecutorTimeouts,
    runtime: crucible_daemon::CampaignRuntimeConfig,
    planner_scan_limit: u32,
    planner_input_bytes: u64,
    planner_fuel: u64,
    executor_scan_limit: usize,
    worker_slots_per_campaign: Option<u32>,
}

impl PreparedCliPackagedExecutor {
    pub(super) fn runtime_config(
        &self,
        campaign: crucible_campaign::CampaignName,
        planner: crucible_daemon::CanonicalPlannerProcessConfig,
    ) -> Result<crucible_daemon::CanonicalCampaignRuntimeConfig, CliError> {
        let operations = self.operations;
        let budget = crucible_campaign::PlanningBudget::new(
            1,
            1,
            operations.planner_scan_limit,
            operations.planner_input_bytes,
            operations.planner_fuel,
        )
        .map_err(|error| serve_error(format!("campaign planner budget error: {error}")))?;
        crucible_daemon::CanonicalCampaignRuntimeConfig::new(
            campaign,
            planner,
            operations.planner_scan_limit,
            budget,
            None,
            crucible_campaign::ExecutionRetentionIntent::RetainOnFailure,
            operations.executor_scan_limit,
            operations.worker_slots_per_campaign,
            operations.runtime,
        )
        .map(|config| config.with_executor_timeouts(operations.exchange_timeouts))
        .map_err(|error| serve_error(format!("campaign runtime configuration error: {error}")))
    }
}

/// Resolves an explicitly requested campaign-deployment file path, if any.
///
/// Precedence is `--campaign-deployment <PATH>` over
/// `CRUCIBLE_CAMPAIGN_DEPLOYMENT=<PATH>`. When neither is set, returns
/// `Ok(None)` so normal execution stays strictly unprivileged without reading
/// ambient files under `/etc`.
///
/// # Errors
///
/// Returns [`CliError`] when an explicit flag path or environment value is
/// empty.
// crucible-lint: allow host-nondeterminism-state -- deployment discovery selects operational host authority and never enters modeled campaign identity.
pub(crate) fn resolve_optional_campaign_deployment_path(
    explicit: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    let environment = std::env::var_os(CAMPAIGN_DEPLOYMENT_ENV);
    resolve_campaign_deployment_path(explicit, environment.as_deref())
}

fn resolve_campaign_deployment_path(
    explicit: Option<&Path>,
    environment: Option<&OsStr>,
) -> Result<Option<PathBuf>, CliError> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(serve_error(
                "--campaign-deployment is empty; pass an authorized packaged-executor deployment file",
            ));
        }
        return Ok(Some(path.to_path_buf()));
    }
    if let Some(value) = environment {
        if value.is_empty() {
            return Err(serve_error(format!(
                "{CAMPAIGN_DEPLOYMENT_ENV} is empty; set it to an authorized packaged-executor deployment file",
            )));
        }
        return Ok(Some(PathBuf::from(value)));
    }

    Ok(None)
}

/// Resolves a disk-backed attempt root for strictly non-root QEMU execution.
///
/// Precedence:
/// 1. `CRUCIBLE_LOCAL_ATTEMPT_ROOT` when set (fails closed if empty or RAM-backed).
/// 2. `<artifact_dir>/attempts` when `artifact_dir` resides on disk.
/// 3. `$XDG_CACHE_HOME/crucible/attempts` or `$HOME/.cache/crucible/attempts`
///    when disk-backed.
/// 4. `/var/tmp/crucible-attempts-<euid>` when disk-backed.
///
/// # Errors
///
/// Returns [`CliError`] when `CRUCIBLE_LOCAL_ATTEMPT_ROOT` is empty or
/// RAM-backed, when the current working directory cannot be determined for a
/// relative path, or when no disk-backed fallback location exists.
// crucible-lint: allow host-nondeterminism-state -- attempt-root placement selects host scratch storage and never enters modeled campaign identity.
pub(crate) fn resolve_unprivileged_attempt_root(artifact_dir: &Path) -> Result<PathBuf, CliError> {
    resolve_unprivileged_attempt_root_in(artifact_dir, "attempts")
}

// crucible-lint: allow host-nondeterminism-state -- attempt-root placement selects host scratch storage and never enters modeled campaign identity.
fn resolve_unprivileged_attempt_root_in(
    base_dir: &Path,
    subdir: &str,
) -> Result<PathBuf, CliError> {
    let explicit_env = std::env::var_os(LOCAL_ATTEMPT_ROOT_ENV);
    let xdg_cache = std::env::var_os(XDG_CACHE_HOME_ENV);
    let home = std::env::var_os(HOME_ENV);
    let euid = rustix::process::geteuid().as_raw();
    resolve_unprivileged_attempt_root_with_probe(
        base_dir,
        subdir,
        explicit_env.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
        euid,
        is_ram_backed_path,
    )
}

fn resolve_unprivileged_attempt_root_with_probe(
    base_dir: &Path,
    subdir: &str,
    explicit_env: Option<&OsStr>,
    xdg_cache: Option<&OsStr>,
    home: Option<&OsStr>,
    euid: u32,
    mut is_ram_backed: impl FnMut(&Path) -> Result<bool, CliError>,
) -> Result<PathBuf, CliError> {
    if let Some(value) = explicit_env {
        if value.is_empty() {
            return Err(serve_error(format!(
                "{LOCAL_ATTEMPT_ROOT_ENV} is empty; set it to a disk-backed directory",
            )));
        }
        let explicit_path = absolutize_lexical(Path::new(value))?;
        if is_ram_backed(&explicit_path)? {
            return Err(serve_error(format!(
                "{LOCAL_ATTEMPT_ROOT_ENV} `{}` resides on tmpfs or ramfs; VM overlays require a disk-backed filesystem",
                explicit_path.display(),
            )));
        }
        return Ok(explicit_path);
    }

    let base_candidate = absolutize_lexical(base_dir)?.join(subdir);
    if matches!(is_ram_backed(&base_candidate), Ok(false)) {
        return Ok(base_candidate);
    }

    let cache_candidate = match xdg_cache.filter(|value| !value.is_empty()) {
        Some(xdg) => Some(absolutize_lexical(Path::new(xdg))?.join("crucible/attempts")),
        None => home
            .filter(|value| !value.is_empty())
            .map(|dir| {
                absolutize_lexical(Path::new(dir)).map(|abs| abs.join(".cache/crucible/attempts"))
            })
            .transpose()?,
    };
    if let Some(candidate) = cache_candidate
        && matches!(is_ram_backed(&candidate), Ok(false))
    {
        return Ok(candidate);
    }

    let var_tmp_candidate = PathBuf::from(format!("/var/tmp/crucible-attempts-{euid}"));
    if matches!(is_ram_backed(&var_tmp_candidate), Ok(false)) {
        return Ok(var_tmp_candidate);
    }

    Err(serve_error(format!(
        "no disk-backed attempt root is available (checked `{}`, user cache, and `{}`); set {LOCAL_ATTEMPT_ROOT_ENV} to a disk-backed directory",
        base_candidate.display(),
        var_tmp_candidate.display(),
    )))
}

/// Returns the default `<base_dir>/run-state` path as an absolute path.
///
/// # Errors
///
/// Returns [`CliError`] when `base_dir` is relative and the current working
/// directory cannot be read.
pub(crate) fn default_run_state_root(base_dir: &Path) -> Result<PathBuf, CliError> {
    Ok(absolutize_lexical(base_dir)?.join("run-state"))
}

/// Resolves the host containment, resource ceilings, and default run-state
/// directory for a CLI QEMU command.
///
/// When `--campaign-deployment` or `CRUCIBLE_CAMPAIGN_DEPLOYMENT` is set, the
/// referenced deployment file is loaded and strictly validated. Otherwise,
/// returns a strictly non-root unprivileged host configuration with a
/// disk-backed attempt root.
///
/// # Errors
///
/// Returns [`CliError`] when an explicit deployment is empty, missing,
/// unreadable, mutable, malformed, or incompatible with this host, or when no
/// disk-backed unprivileged attempt root can be resolved.
// crucible-lint: allow host-nondeterminism-state -- host capability resolution governs local process containment and never enters modeled campaign identity.
pub(crate) fn resolve_cli_attempt_deployment(
    explicit: Option<&Path>,
    artifact_dir: &Path,
) -> Result<CliAttemptDeployment, CliError> {
    resolve_cli_attempt_deployment_with_overrides(
        explicit,
        artifact_dir,
        &UnprivilegedResourceOverrides::default(),
    )
}

/// Resolves host containment and resource ceilings with optional CLI overrides.
///
/// # Errors
///
/// Returns [`CliError`] when deployment resolution fails or an explicit override
/// violates attempt resource bounds.
// crucible-lint: allow host-nondeterminism-state -- host capability resolution governs local process containment and never enters modeled campaign identity.
pub(crate) fn resolve_cli_attempt_deployment_with_overrides(
    explicit: Option<&Path>,
    artifact_dir: &Path,
    overrides: &UnprivilegedResourceOverrides,
) -> Result<CliAttemptDeployment, CliError> {
    let mut deployment = if let Some(path) = resolve_optional_campaign_deployment_path(explicit)? {
        load_cli_attempt_deployment(&path, artifact_dir)?
    } else {
        let attempt_root = resolve_unprivileged_attempt_root(artifact_dir)?;
        let run_state_root = default_run_state_root(artifact_dir)?;
        let namespace = default_unprivileged_attempt_namespace();
        let finish_timeout = overrides
            .finish_timeout
            .unwrap_or(crucible_daemon::DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT);
        let host = crucible_daemon::UnprivilegedAttemptHostConfig::new(
            attempt_root,
            namespace,
            finish_timeout,
        )
        .map(crucible_daemon::QemuAttemptHostConfig::Unprivileged)
        .map_err(|error| serve_error(format!("unprivileged attempt host policy error: {error}")))?;
        let resources = crucible_campaign::AttemptResourceLimits::new(
            default_unprivileged_vcpus(),
            overrides
                .max_resident_bytes
                .unwrap_or(DEFAULT_UNPRIVILEGED_RESIDENT_BYTES),
            overrides
                .max_disk_bytes
                .unwrap_or(DEFAULT_UNPRIVILEGED_DISK_BYTES),
            DEFAULT_UNPRIVILEGED_EXECUTION_QUANTA,
        )
        .map_err(|error| serve_error(format!("unprivileged resource limits error: {error}")))?;

        return Ok(CliAttemptDeployment {
            host,
            resources,
            run_state_root,
            verify_determinism_findings: false,
            maximum_checkpoint_bytes: overrides.max_checkpoint_bytes,
            rendezvous_interval_icount: None,
            run_ceiling_ticks: None,
            completion_timeout: None,
        });
    };

    if overrides.max_resident_bytes.is_some() || overrides.max_disk_bytes.is_some() {
        deployment.resources = crucible_campaign::AttemptResourceLimits::new(
            deployment.resources.maximum_vcpus(),
            overrides
                .max_resident_bytes
                .unwrap_or_else(|| deployment.resources.maximum_resident_bytes()),
            overrides
                .max_disk_bytes
                .unwrap_or_else(|| deployment.resources.maximum_disk_bytes()),
            deployment.resources.maximum_execution_quanta(),
        )
        .map_err(|error| {
            serve_error(format!("campaign executor resource limits error: {error}"))
        })?;
    }
    if let Some(checkpoint_bytes) = overrides.max_checkpoint_bytes {
        if checkpoint_bytes > deployment.resources.maximum_disk_bytes() {
            return Err(usage_error(
                "--max-checkpoint-bytes must not exceed the attempt disk ceiling",
            ));
        }
        deployment.maximum_checkpoint_bytes = Some(checkpoint_bytes);
    }
    if let Some(finish_timeout) = overrides.finish_timeout
        && let crucible_daemon::QemuAttemptHostConfig::Unprivileged(config) = &deployment.host
    {
        let updated = crucible_daemon::UnprivilegedAttemptHostConfig::new(
            config.run_root().to_path_buf(),
            config.attempt_namespace().to_owned(),
            finish_timeout,
        )
        .and_then(|value| value.with_pids_max(config.pids_max()))
        .and_then(|value| value.with_cgroup_drain_deadline(config.cgroup_drain_deadline()))
        .map_err(|error| serve_error(format!("unprivileged attempt host policy error: {error}")))?;
        deployment.host = crucible_daemon::QemuAttemptHostConfig::Unprivileged(updated);
    }

    Ok(deployment)
}

/// Loads and validates one explicit deployment file for a CLI QEMU workflow.
///
/// # Errors
///
/// Returns [`CliError`] when the deployment file or its resource policy is
/// malformed, mutable by another user, incompatible with the host architecture
/// or QEMU profile, or outside the supported bounds.
pub(crate) fn load_cli_attempt_deployment(
    path: &Path,
    artifact_dir: &Path,
) -> Result<CliAttemptDeployment, CliError> {
    let deployment = load_validated_deployment(path)?;
    if deployment.host_architecture != std::env::consts::ARCH {
        return Err(serve_error(format!(
            "campaign deployment host architecture `{}` does not match this `{}` host",
            deployment.host_architecture,
            std::env::consts::ARCH,
        )));
    }
    if deployment.qemu_profile != GUARDED_RUN_QEMU_PROFILE {
        return Err(serve_error(format!(
            "campaign deployment QEMU profile `{}` is unsupported; guarded run requires `{GUARDED_RUN_QEMU_PROFILE}`",
            deployment.qemu_profile,
        )));
    }

    let host = materialize_host_config(&deployment.host_spec, artifact_dir, "attempts")?;
    let resources = crucible_campaign::AttemptResourceLimits::new(
        deployment.capacity.maximum_vcpus(),
        deployment.capacity.maximum_resident_bytes(),
        deployment.capacity.maximum_disk_bytes(),
        deployment.capacity.maximum_execution_quanta(),
    )
    .map_err(|error| serve_error(format!("campaign executor resource limits error: {error}")))?;
    let run_state_root = default_run_state_root(artifact_dir)?;

    Ok(CliAttemptDeployment {
        host,
        resources,
        run_state_root,
        verify_determinism_findings: deployment.verify_determinism_findings,
        maximum_checkpoint_bytes: Some(deployment.maximum_checkpoint_bytes),
        rendezvous_interval_icount: deployment.rendezvous_interval_icount,
        run_ceiling_ticks: deployment.run_ceiling_ticks,
        completion_timeout: deployment.completion_timeout,
    })
}

pub(super) fn prepare_cli_packaged_executor(
    prepared: &crucible_daemon::PreparedCampaignLocalService,
    args: &ServeArgs,
    campaigns: std::collections::BTreeSet<crucible_campaign::CampaignName>,
    executor_socket: &Path,
    deployment_path: &Path,
    lifecycle: &crucible_daemon::ProductionVmLifecycleConfig,
) -> Result<PreparedCliPackagedExecutor, CliError> {
    let state = args
        .campaign_state
        .as_ref()
        .ok_or_else(|| serve_error("campaign packaged executor has no state directory"))?;
    let deployment = load_validated_deployment(deployment_path)?;
    let host = materialize_host_config(&deployment.host_spec, state, "executor-attempts")?;
    let hot_fork = deployment_hot_fork_policy(deployment.hot_fork.as_ref(), lifecycle)?;
    prepare_cli_packaged_executor_from_spec(
        prepared,
        state,
        campaigns,
        executor_socket,
        lifecycle,
        PackagedExecutorSpec {
            host,
            capacity: deployment.capacity,
            maximum_checkpoint_bytes: deployment.maximum_checkpoint_bytes,
            worker_count: deployment.worker_count,
            host_architecture: deployment.host_architecture,
            qemu_profile: deployment.qemu_profile,
            operations: deployment.operations,
            hot_fork,
            guest_selectable_diagnostics: deployment.guest_selectable_boundary_diagnostics,
            verify_determinism_findings: deployment.verify_determinism_findings,
            rendezvous_interval_icount: deployment.rendezvous_interval_icount,
            run_ceiling_ticks: deployment.run_ceiling_ticks,
            completion_timeout: deployment.completion_timeout,
        },
    )
}

/// Prepares an unprivileged packaged QEMU executor with zero deployment TOML.
///
/// Uses a disk-backed attempt root under `<campaign_state>/executor-attempts`
/// (with the standard disk-backed fallback when `<campaign_state>` resides on
/// tmpfs), `<campaign_state>/run-state` as the default run-state root, and
/// bounded default worker, slot, checkpoint, and coordinator limits.
///
/// # Errors
///
/// Returns [`CliError`] when the campaign state directory is missing, no
/// disk-backed attempt root can be resolved, or executor startup fails.
// crucible-lint: allow host-nondeterminism-state -- unprivileged executor startup selects local host scratch paths and worker bounds, never modeled campaign identity.
pub(super) fn prepare_cli_packaged_executor_unprivileged(
    prepared: &crucible_daemon::PreparedCampaignLocalService,
    args: &ServeArgs,
    campaigns: std::collections::BTreeSet<crucible_campaign::CampaignName>,
    executor_socket: &Path,
    lifecycle: &crucible_daemon::ProductionVmLifecycleConfig,
) -> Result<PreparedCliPackagedExecutor, CliError> {
    let state = args
        .campaign_state
        .as_ref()
        .ok_or_else(|| serve_error("campaign packaged executor has no state directory"))?;
    let overrides = args.resource_limits.to_overrides()?;
    let attempt_root = resolve_unprivileged_attempt_root_in(state, "executor-attempts")?;
    let finish_timeout = overrides
        .finish_timeout
        .unwrap_or(crucible_daemon::DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT);
    let host = crucible_daemon::UnprivilegedAttemptHostConfig::new(
        attempt_root,
        default_unprivileged_attempt_namespace(),
        finish_timeout,
    )
    .map(crucible_daemon::QemuAttemptHostConfig::Unprivileged)
    .map_err(|error| serve_error(format!("campaign executor host policy error: {error}")))?;
    let maximum_slots = overrides.executor_slots.unwrap_or_else(|| {
        let workers = overrides
            .max_workers
            .unwrap_or_else(default_unprivileged_worker_count);
        DEFAULT_UNPRIVILEGED_EXECUTOR_SLOTS
            .max(u32::try_from(workers).unwrap_or(DEFAULT_UNPRIVILEGED_EXECUTOR_SLOTS))
    });
    let worker_count = overrides.max_workers.unwrap_or_else(|| {
        default_unprivileged_worker_count()
            .min(usize::try_from(maximum_slots).unwrap_or(usize::MAX).max(1))
    });
    let maximum_resident_bytes = overrides
        .max_resident_bytes
        .unwrap_or(DEFAULT_UNPRIVILEGED_RESIDENT_BYTES);
    let maximum_disk_bytes = overrides
        .max_disk_bytes
        .unwrap_or(DEFAULT_UNPRIVILEGED_DISK_BYTES);
    let maximum_checkpoint_bytes = overrides
        .max_checkpoint_bytes
        .unwrap_or_else(|| maximum_disk_bytes.min(DEFAULT_UNPRIVILEGED_CHECKPOINT_BYTES));
    if maximum_checkpoint_bytes > maximum_disk_bytes {
        return Err(usage_error(
            "--max-checkpoint-bytes must not exceed the writable-disk capacity",
        ));
    }
    let capacity = crucible_daemon::ExecutorCapacity::new(
        maximum_slots,
        default_unprivileged_vcpus(),
        maximum_resident_bytes,
        maximum_disk_bytes,
        DEFAULT_UNPRIVILEGED_EXECUTION_QUANTA,
    )
    .map_err(|error| serve_error(format!("campaign executor capacity error: {error}")))?;
    let operations = deployment_operations_from(
        &default_unprivileged_operations(maximum_slots),
        maximum_slots,
    )?;

    prepare_cli_packaged_executor_from_spec(
        prepared,
        state,
        campaigns,
        executor_socket,
        lifecycle,
        PackagedExecutorSpec {
            host,
            capacity,
            maximum_checkpoint_bytes,
            worker_count,
            host_architecture: std::env::consts::ARCH.to_owned(),
            qemu_profile: GUARDED_RUN_QEMU_PROFILE.to_owned(),
            operations,
            hot_fork: None,
            guest_selectable_diagnostics: None,
            verify_determinism_findings: false,
            rendezvous_interval_icount: None,
            run_ceiling_ticks: None,
            completion_timeout: None,
        },
    )
}

struct PackagedExecutorSpec {
    host: crucible_daemon::QemuAttemptHostConfig,
    capacity: crucible_daemon::ExecutorCapacity,
    maximum_checkpoint_bytes: u64,
    worker_count: usize,
    host_architecture: String,
    qemu_profile: String,
    operations: PackagedExecutorOperations,
    hot_fork: Option<crucible_daemon::PackagedQemuHotForkConfig>,
    guest_selectable_diagnostics: Option<crucible_daemon::GuestSelectableBoundaryDiagnosticConfig>,
    verify_determinism_findings: bool,
    rendezvous_interval_icount: Option<u64>,
    run_ceiling_ticks: Option<u64>,
    completion_timeout: Option<Duration>,
}

fn prepare_cli_packaged_executor_from_spec(
    prepared: &crucible_daemon::PreparedCampaignLocalService,
    state: &Path,
    campaigns: std::collections::BTreeSet<crucible_campaign::CampaignName>,
    executor_socket: &Path,
    lifecycle: &crucible_daemon::ProductionVmLifecycleConfig,
    spec: PackagedExecutorSpec,
) -> Result<PreparedCliPackagedExecutor, CliError> {
    let user_id = rustix::process::geteuid().as_raw();
    let group_id = rustix::process::getegid().as_raw();
    let endpoint = crucible_daemon::ExecutorLoopbackEndpointConfig::new(
        executor_socket,
        user_id,
        group_id,
        0o600,
    )
    .map_err(|error| serve_error(format!("campaign executor endpoint error: {error}")))?;
    let store_namespace = packaged_store_namespace(state);
    let daemon_epoch = fresh_daemon_epoch()?;
    // Packaged campaigns bound attempts by explicit stop conditions, policy
    // virtual timeouts, and quantum budgets; keep the lifecycle safety ceiling
    // above multi-second workloads (e.g., 240-request Envoy failover flights)
    // instead of clamping them to the 5 s single-guest CLI default.
    const PACKAGED_CAMPAIGN_MIN_RUN_CEILING_TICKS: u64 = 60_000_000_000_000;
    let lifecycle = if lifecycle.signal_artifacts().is_none() {
        lifecycle
            .clone()
            .with_signal_artifacts(std::sync::Arc::new(crucible_engine::MemoryDagStore::new()))
    } else {
        lifecycle.clone()
    };
    let run_ceiling = spec.run_ceiling_ticks.unwrap_or_else(|| {
        lifecycle
            .run_ceiling_ticks()
            .max(PACKAGED_CAMPAIGN_MIN_RUN_CEILING_TICKS)
    });
    let mut lifecycle = lifecycle.with_run_ceiling_ticks(run_ceiling);
    if let Some(interval) = spec.rendezvous_interval_icount {
        lifecycle = lifecycle.with_rendezvous_interval_ticks(interval);
    }
    if let Some(timeout) = spec.completion_timeout {
        lifecycle = lifecycle.with_completion_timeout(timeout);
    }
    let mut config = crucible_daemon::PackagedQemuExecutorConfig::new(
        campaigns,
        endpoint,
        spec.operations.server,
        state.join("executor-ledger"),
        spec.maximum_checkpoint_bytes,
        daemon_epoch,
        spec.capacity,
        spec.worker_count,
        spec.host_architecture,
        spec.qemu_profile,
        store_namespace,
        lifecycle,
        spec.host,
    )
    .map_err(|error| serve_error(format!("campaign executor configuration error: {error}")))?;
    if let Some(hot_fork) = spec.hot_fork {
        config = config.with_hot_fork_sources(hot_fork);
    }
    if let Some(diagnostics) = spec.guest_selectable_diagnostics {
        config = config.with_guest_selectable_boundary_diagnostics(diagnostics);
    }
    if spec.verify_determinism_findings {
        config = config.with_determinism_finding_verification();
    }
    let executor = prepared
        .prepare_packaged_executor(config)
        .map_err(|error| {
            serve_error(format!(
                "campaign executor preparation error: {}",
                preparation_error_chain(&error)
            ))
        })?;
    let executor = crucible_daemon::AttachedPackagedQemuExecutor::start(executor)
        .map_err(|error| serve_error(format!("campaign executor startup error: {error}")))?;
    Ok(PreparedCliPackagedExecutor {
        executor,
        operations: spec.operations,
    })
}

fn default_unprivileged_vcpus() -> u32 {
    let available = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(DEFAULT_UNPRIVILEGED_MIN_VCPUS as usize);
    u32::try_from(available)
        .unwrap_or(DEFAULT_UNPRIVILEGED_MAX_VCPUS)
        .clamp(
            DEFAULT_UNPRIVILEGED_MIN_VCPUS,
            DEFAULT_UNPRIVILEGED_MAX_VCPUS,
        )
}

fn default_unprivileged_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .clamp(1, DEFAULT_UNPRIVILEGED_MAX_WORKERS)
}

fn default_unprivileged_attempt_namespace() -> String {
    format!("crucible-{}", std::process::id())
}

fn default_unprivileged_operations(maximum_slots: u32) -> PackagedExecutorOperationsDeployment {
    PackagedExecutorOperationsDeployment {
        listener_workers: 4,
        pending_connections: 16,
        requests_per_connection: 4096,
        accept_poll_interval_ms: 10,
        exchange_read_timeout_ms: 30_000,
        exchange_write_timeout_ms: 30_000,
        runtime_poll_interval_ms: 100,
        planner_scan_limit: crucible_daemon::DEFAULT_CANONICAL_PLANNER_SCAN_LIMIT,
        planner_input_bytes: crucible_daemon::DEFAULT_CANONICAL_PLANNER_INPUT_BYTES,
        planner_fuel: 1025,
        executor_scan_limit: crucible_daemon::DEFAULT_CANONICAL_EXECUTOR_SCAN_LIMIT,
        worker_slots_per_campaign: maximum_slots
            .clamp(1, crucible_campaign::MAX_CAMPAIGN_SUPERVISOR_WORKER_SLOTS),
    }
}

fn materialize_host_config(
    spec: &ValidatedHostSpec,
    fallback_base_dir: &Path,
    fallback_subdir: &str,
) -> Result<crucible_daemon::QemuAttemptHostConfig, CliError> {
    match spec {
        ValidatedHostSpec::Guarded(config) => Ok(crucible_daemon::QemuAttemptHostConfig::Guarded(
            config.clone(),
        )),
        ValidatedHostSpec::Unprivileged {
            run_root,
            attempt_namespace,
            finish_timeout,
            pids_max,
        } => {
            let resolved_root = match run_root {
                Some(path) => path.clone(),
                None => resolve_unprivileged_attempt_root_in(fallback_base_dir, fallback_subdir)?,
            };
            let mut config = crucible_daemon::UnprivilegedAttemptHostConfig::new(
                resolved_root,
                attempt_namespace.clone(),
                *finish_timeout,
            )
            .map_err(|error| {
                serve_error(format!("campaign executor host policy error: {error}"))
            })?;
            if let Some(pids_max) = *pids_max {
                config = config.with_pids_max(pids_max).map_err(|error| {
                    serve_error(format!("campaign executor host policy error: {error}"))
                })?;
            }
            Ok(crucible_daemon::QemuAttemptHostConfig::Unprivileged(config))
        }
    }
}

fn deployment_operations_from(
    operations: &PackagedExecutorOperationsDeployment,
    maximum_slots: u32,
) -> Result<PackagedExecutorOperations, CliError> {
    let exchange_timeouts = crucible_daemon::LoopbackExecutorTimeouts::new(
        deployment_timeout(
            "executor exchange read",
            operations.exchange_read_timeout_ms,
        )?,
        deployment_timeout(
            "executor exchange write",
            operations.exchange_write_timeout_ms,
        )?,
    )
    .map_err(|error| serve_error(format!("campaign executor exchange policy error: {error}")))?;
    let server = crucible_daemon::ExecutorLoopbackServerConfig::new(
        operations.listener_workers,
        operations.pending_connections,
        operations.requests_per_connection,
        deployment_timeout("executor accept poll", operations.accept_poll_interval_ms)?,
        exchange_timeouts,
    )
    .map_err(|error| serve_error(format!("campaign executor listener policy error: {error}")))?;
    let runtime = crucible_daemon::CampaignRuntimeConfig::new(deployment_timeout(
        "runtime fallback poll",
        operations.runtime_poll_interval_ms,
    )?)
    .map_err(|error| serve_error(format!("campaign runtime cadence error: {error}")))?;
    crucible_campaign::PlanningBudget::new(
        1,
        1,
        operations.planner_scan_limit,
        operations.planner_input_bytes,
        operations.planner_fuel,
    )
    .map_err(|error| serve_error(format!("campaign planner budget error: {error}")))?;
    if operations.planner_scan_limit > crucible_campaign::MAX_PLANNER_SCAN_PAGE_ITEMS
        || operations.planner_input_bytes
            > crucible_campaign::MAX_RETAINED_PLANNER_REQUEST_BYTES as u64
        || operations.executor_scan_limit == 0
        || operations.executor_scan_limit > crucible_campaign::MAX_ATTEMPT_QUEUE_SCAN_PAGE_ITEMS
        || operations.worker_slots_per_campaign == 0
        || operations.worker_slots_per_campaign
            > crucible_campaign::MAX_CAMPAIGN_SUPERVISOR_WORKER_SLOTS
        || operations.worker_slots_per_campaign > maximum_slots
    {
        return Err(serve_error(
            "campaign packaged-executor coordinator policy exceeds fixed protocol bounds",
        ));
    }

    Ok(PackagedExecutorOperations {
        server,
        exchange_timeouts,
        runtime,
        planner_scan_limit: operations.planner_scan_limit,
        planner_input_bytes: operations.planner_input_bytes,
        planner_fuel: operations.planner_fuel,
        executor_scan_limit: operations.executor_scan_limit,
        worker_slots_per_campaign: Some(operations.worker_slots_per_campaign),
    })
}

fn deployment_guest_selectable_boundary_diagnostics(
    diagnostics: Option<&GuestSelectableBoundaryDiagnosticsDeployment>,
) -> Result<Option<crucible_daemon::GuestSelectableBoundaryDiagnosticConfig>, CliError> {
    diagnostics
        .map(|diagnostics| {
            crucible_daemon::GuestSelectableBoundaryDiagnosticConfig::new(
                diagnostics.maximum_events,
            )
            .map_err(|error| {
                serve_error(format!(
                    "campaign guest-selectable boundary diagnostic policy error: {error}"
                ))
            })
        })
        .transpose()
}

fn deployment_hot_fork_policy(
    policy: Option<&PackagedHotForkDeployment>,
    lifecycle: &crucible_daemon::ProductionVmLifecycleConfig,
) -> Result<Option<crucible_daemon::PackagedQemuHotForkConfig>, CliError> {
    let Some(policy) = policy else {
        return Ok(None);
    };
    let maximum_resources = crucible_daemon::HotCheckpointResourceProfile::new(
        policy.maximum_template_bytes,
        policy.maximum_expected_private_dirty_bytes,
        policy.maximum_processes,
        policy.maximum_virtual_cpus,
        policy.maximum_descriptors,
        policy.maximum_overlays,
    )
    .map_err(|error| serve_error(format!("campaign hot-fork resource policy error: {error}")))?;
    let fork_rate_window_nanos = policy
        .fork_rate_window_ms
        .checked_mul(1_000_000)
        .ok_or_else(|| serve_error("campaign hot-fork rate window overflows nanoseconds"))?;
    let limits = crucible_daemon::HotCheckpointLimits::new(
        policy.maximum_templates,
        maximum_resources,
        policy.maximum_forks_per_window,
        fork_rate_window_nanos,
    )
    .map_err(|error| serve_error(format!("campaign hot-fork limit policy error: {error}")))?;
    let shutdown_wait =
        deployment_timeout("hot-fork shutdown step", policy.shutdown_step_timeout_ms)?;
    let host_io_timeout = deployment_timeout("hot-fork host I/O", policy.host_io_timeout_ms)?;
    let hot_fork = crucible_daemon::PackagedQemuHotForkConfig::authenticate(
        lifecycle,
        limits,
        crucible_daemon::HotCheckpointHotnessSignals::new(),
        shutdown_wait,
        host_io_timeout,
    )
    .map_err(|error| serve_error(format!("campaign hot-fork policy error: {error}")))?;

    Ok(Some(hot_fork))
}

fn deployment_timeout(role: &str, milliseconds: u64) -> Result<Duration, CliError> {
    let timeout = Duration::from_millis(milliseconds);
    if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
        return Err(serve_error(format!(
            "campaign {role} timeout is outside 1ms..=1h"
        )));
    }
    Ok(timeout)
}

fn require_guarded_field<T>(value: Option<T>, field: &str) -> Result<T, CliError> {
    value.ok_or_else(|| {
        serve_error(format!(
            "guarded campaign packaged-executor deployment is missing required field `{field}`"
        ))
    })
}

fn validate_deployment(
    deployment: PackagedExecutorDeployment,
) -> Result<ValidatedPackagedExecutorDeployment, CliError> {
    if deployment.schema != PACKAGED_EXECUTOR_SCHEMA
        || deployment.version != PACKAGED_EXECUTOR_VERSION
    {
        return Err(serve_error(
            "campaign packaged-executor deployment has an unsupported schema or version",
        ));
    }

    let isolation = match (deployment.isolation, deployment.cgroup_root.is_some()) {
        (Some(DeploymentIsolation::Guarded), _) | (None, true) => DeploymentIsolation::Guarded,
        (Some(DeploymentIsolation::Unprivileged), _) => DeploymentIsolation::Unprivileged,
        (None, false) => {
            return Err(serve_error(
                "campaign packaged-executor deployment must set `isolation` or provide guarded `cgroup_root`",
            ));
        }
    };

    match isolation {
        DeploymentIsolation::Guarded => validate_guarded_deployment(deployment),
        DeploymentIsolation::Unprivileged => validate_unprivileged_deployment(deployment),
    }
}

fn validate_guarded_deployment(
    deployment: PackagedExecutorDeployment,
) -> Result<ValidatedPackagedExecutorDeployment, CliError> {
    if deployment.pids_max.is_some() {
        return Err(serve_error(
            "guarded campaign packaged-executor deployment uses `maximum_tasks` instead of `pids_max`",
        ));
    }

    let cgroup_root = require_guarded_field(deployment.cgroup_root, "cgroup_root")?;
    let run_root = require_guarded_field(deployment.run_root, "run_root")?;
    let attempt_namespace =
        require_guarded_field(deployment.attempt_namespace, "attempt_namespace")?;
    let first_project_id = require_guarded_field(deployment.first_project_id, "first_project_id")?;
    let project_id_count = require_guarded_field(deployment.project_id_count, "project_id_count")?;
    let child_user_id = require_guarded_field(deployment.child_user_id, "child_user_id")?;
    let child_group_id = require_guarded_field(deployment.child_group_id, "child_group_id")?;
    let maximum_tasks = require_guarded_field(deployment.maximum_tasks, "maximum_tasks")?;
    let maximum_inodes = require_guarded_field(deployment.maximum_inodes, "maximum_inodes")?;
    let finish_timeout_ms =
        require_guarded_field(deployment.finish_timeout_ms, "finish_timeout_ms")?;
    let maximum_slots = require_guarded_field(deployment.maximum_slots, "maximum_slots")?;
    let maximum_vcpus = require_guarded_field(deployment.maximum_vcpus, "maximum_vcpus")?;
    let maximum_resident_bytes =
        require_guarded_field(deployment.maximum_resident_bytes, "maximum_resident_bytes")?;
    let maximum_disk_bytes =
        require_guarded_field(deployment.maximum_disk_bytes, "maximum_disk_bytes")?;
    let maximum_execution_quanta = require_guarded_field(
        deployment.maximum_execution_quanta,
        "maximum_execution_quanta",
    )?;
    let maximum_checkpoint_bytes = require_guarded_field(
        deployment.maximum_checkpoint_bytes,
        "maximum_checkpoint_bytes",
    )?;
    let worker_count = require_guarded_field(deployment.worker_count, "worker_count")?;
    let host_architecture =
        require_guarded_field(deployment.host_architecture, "host_architecture")?;
    let qemu_profile = require_guarded_field(deployment.qemu_profile, "qemu_profile")?;
    let operations_raw = require_guarded_field(deployment.operations, "operations")?;

    if project_id_count < maximum_slots {
        return Err(serve_error(
            "campaign packaged-executor project-ID count is below its slot ceiling",
        ));
    }
    let finish_timeout = validate_finish_timeout(finish_timeout_ms)?;
    let host = crucible_daemon::LinuxQemuAttemptHostConfig::new(
        cgroup_root,
        run_root,
        attempt_namespace,
        first_project_id,
        project_id_count,
        child_user_id,
        child_group_id,
        maximum_tasks,
        maximum_inodes,
        finish_timeout,
    )
    .map_err(|error| serve_error(format!("campaign executor host policy error: {error}")))?;

    validate_common_deployment_bounds(CommonDeploymentBounds {
        host_spec: ValidatedHostSpec::Guarded(host),
        maximum_slots,
        maximum_vcpus,
        maximum_resident_bytes,
        maximum_disk_bytes,
        maximum_execution_quanta,
        maximum_checkpoint_bytes,
        worker_count,
        host_architecture,
        qemu_profile,
        operations_raw: &operations_raw,
        hot_fork: deployment.hot_fork,
        guest_selectable_boundary_diagnostics: deployment
            .guest_selectable_boundary_diagnostics
            .as_ref(),
        verify_determinism_findings: deployment.verify_determinism_findings,
        rendezvous_interval_icount: deployment.rendezvous_interval_icount,
        run_ceiling_ticks: deployment.run_ceiling_ticks,
        completion_timeout_ms: deployment.completion_timeout_ms,
    })
}

fn validate_unprivileged_deployment(
    deployment: PackagedExecutorDeployment,
) -> Result<ValidatedPackagedExecutorDeployment, CliError> {
    for (present, field) in [
        (deployment.cgroup_root.is_some(), "cgroup_root"),
        (deployment.first_project_id.is_some(), "first_project_id"),
        (deployment.project_id_count.is_some(), "project_id_count"),
        (deployment.child_user_id.is_some(), "child_user_id"),
        (deployment.child_group_id.is_some(), "child_group_id"),
        (deployment.maximum_tasks.is_some(), "maximum_tasks"),
        (deployment.maximum_inodes.is_some(), "maximum_inodes"),
    ] {
        if present {
            return Err(serve_error(format!(
                "unprivileged campaign packaged-executor deployment cannot set guarded-only field `{field}`"
            )));
        }
    }

    let attempt_namespace = deployment
        .attempt_namespace
        .unwrap_or_else(default_unprivileged_attempt_namespace);
    let finish_timeout_ms = deployment
        .finish_timeout_ms
        .unwrap_or(DEFAULT_UNPRIVILEGED_FINISH_TIMEOUT_MS);
    let finish_timeout = validate_finish_timeout(finish_timeout_ms)?;

    let validation_config = if let Some(run_root) = deployment.run_root.as_ref() {
        crucible_daemon::UnprivilegedAttemptHostConfig::new(
            run_root.clone(),
            attempt_namespace.clone(),
            finish_timeout,
        )
    } else {
        // Validate namespace and finish_timeout eagerly against the same contract.
        crucible_daemon::UnprivilegedAttemptHostConfig::new(
            PathBuf::from("/var/tmp/crucible-validation"),
            attempt_namespace.clone(),
            finish_timeout,
        )
    }
    .map_err(|error| serve_error(format!("campaign executor host policy error: {error}")))?;
    if let Some(pids_max) = deployment.pids_max {
        validation_config.with_pids_max(pids_max).map_err(|error| {
            serve_error(format!("campaign executor host policy error: {error}"))
        })?;
    }

    let default_workers = default_unprivileged_worker_count();
    let maximum_slots = deployment.maximum_slots.unwrap_or_else(|| {
        let workers_u32 = deployment
            .worker_count
            .and_then(|count| u32::try_from(count).ok())
            .unwrap_or(DEFAULT_UNPRIVILEGED_EXECUTOR_SLOTS);
        DEFAULT_UNPRIVILEGED_EXECUTOR_SLOTS.max(workers_u32)
    });
    let worker_count = deployment.worker_count.unwrap_or_else(|| {
        default_workers.min(usize::try_from(maximum_slots).unwrap_or(usize::MAX).max(1))
    });
    let maximum_vcpus = deployment
        .maximum_vcpus
        .unwrap_or_else(default_unprivileged_vcpus);
    let maximum_resident_bytes = deployment
        .maximum_resident_bytes
        .unwrap_or(DEFAULT_UNPRIVILEGED_RESIDENT_BYTES);
    let maximum_disk_bytes = deployment
        .maximum_disk_bytes
        .unwrap_or(DEFAULT_UNPRIVILEGED_DISK_BYTES);
    let maximum_execution_quanta = deployment
        .maximum_execution_quanta
        .unwrap_or(DEFAULT_UNPRIVILEGED_EXECUTION_QUANTA);
    let maximum_checkpoint_bytes = deployment
        .maximum_checkpoint_bytes
        .unwrap_or_else(|| maximum_disk_bytes.min(DEFAULT_UNPRIVILEGED_CHECKPOINT_BYTES));
    let host_architecture = deployment
        .host_architecture
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
    let qemu_profile = deployment
        .qemu_profile
        .unwrap_or_else(|| GUARDED_RUN_QEMU_PROFILE.to_owned());
    let operations_raw = deployment
        .operations
        .unwrap_or_else(|| default_unprivileged_operations(maximum_slots));

    validate_common_deployment_bounds(CommonDeploymentBounds {
        host_spec: ValidatedHostSpec::Unprivileged {
            run_root: deployment.run_root,
            attempt_namespace,
            finish_timeout,
            pids_max: deployment.pids_max,
        },
        maximum_slots,
        maximum_vcpus,
        maximum_resident_bytes,
        maximum_disk_bytes,
        maximum_execution_quanta,
        maximum_checkpoint_bytes,
        worker_count,
        host_architecture,
        qemu_profile,
        operations_raw: &operations_raw,
        hot_fork: deployment.hot_fork,
        guest_selectable_boundary_diagnostics: deployment
            .guest_selectable_boundary_diagnostics
            .as_ref(),
        verify_determinism_findings: deployment.verify_determinism_findings,
        rendezvous_interval_icount: deployment.rendezvous_interval_icount,
        run_ceiling_ticks: deployment.run_ceiling_ticks,
        completion_timeout_ms: deployment.completion_timeout_ms,
    })
}

struct CommonDeploymentBounds<'a> {
    host_spec: ValidatedHostSpec,
    maximum_slots: u32,
    maximum_vcpus: u32,
    maximum_resident_bytes: u64,
    maximum_disk_bytes: u64,
    maximum_execution_quanta: u64,
    maximum_checkpoint_bytes: u64,
    worker_count: usize,
    host_architecture: String,
    qemu_profile: String,
    operations_raw: &'a PackagedExecutorOperationsDeployment,
    hot_fork: Option<PackagedHotForkDeployment>,
    guest_selectable_boundary_diagnostics: Option<&'a GuestSelectableBoundaryDiagnosticsDeployment>,
    verify_determinism_findings: bool,
    rendezvous_interval_icount: Option<u64>,
    run_ceiling_ticks: Option<u64>,
    completion_timeout_ms: Option<u64>,
}

fn validate_common_deployment_bounds(
    bounds: CommonDeploymentBounds<'_>,
) -> Result<ValidatedPackagedExecutorDeployment, CliError> {
    let CommonDeploymentBounds {
        host_spec,
        maximum_slots,
        maximum_vcpus,
        maximum_resident_bytes,
        maximum_disk_bytes,
        maximum_execution_quanta,
        maximum_checkpoint_bytes,
        worker_count,
        host_architecture,
        qemu_profile,
        operations_raw,
        hot_fork,
        guest_selectable_boundary_diagnostics,
        verify_determinism_findings,
        rendezvous_interval_icount,
        run_ceiling_ticks,
        completion_timeout_ms,
    } = bounds;
    if rendezvous_interval_icount == Some(0) {
        return Err(serve_error(
            "campaign packaged-executor rendezvous_interval_icount must be greater than zero",
        ));
    }
    if run_ceiling_ticks == Some(0) {
        return Err(serve_error(
            "campaign packaged-executor run_ceiling_ticks must be greater than zero",
        ));
    }
    let completion_timeout = match completion_timeout_ms {
        Some(0) => {
            return Err(serve_error(
                "campaign packaged-executor completion_timeout_ms must be greater than zero",
            ));
        }
        Some(ms) => Some(Duration::from_millis(ms)),
        None => None,
    };
    if maximum_checkpoint_bytes > maximum_disk_bytes {
        return Err(serve_error(
            "campaign packaged-executor checkpoint ceiling exceeds writable-disk capacity",
        ));
    }
    if maximum_checkpoint_bytes == 0 {
        return Err(serve_error(
            "campaign packaged-executor checkpoint byte ceiling is zero",
        ));
    }
    if worker_count == 0 || worker_count > usize::try_from(maximum_slots).unwrap_or(usize::MAX) {
        return Err(serve_error(
            "campaign packaged-executor worker count is outside its slot ceiling",
        ));
    }
    let capacity = crucible_daemon::ExecutorCapacity::new(
        maximum_slots,
        maximum_vcpus,
        maximum_resident_bytes,
        maximum_disk_bytes,
        maximum_execution_quanta,
    )
    .map_err(|error| serve_error(format!("campaign executor capacity error: {error}")))?;
    let guest_selectable_boundary_diagnostics =
        deployment_guest_selectable_boundary_diagnostics(guest_selectable_boundary_diagnostics)?;
    let operations = deployment_operations_from(operations_raw, maximum_slots)?;

    Ok(ValidatedPackagedExecutorDeployment {
        host_spec,
        capacity,
        maximum_checkpoint_bytes,
        worker_count,
        host_architecture,
        qemu_profile,
        operations,
        hot_fork,
        guest_selectable_boundary_diagnostics,
        verify_determinism_findings,
        rendezvous_interval_icount,
        run_ceiling_ticks,
        completion_timeout,
    })
}

fn validate_finish_timeout(milliseconds: u64) -> Result<Duration, CliError> {
    let finish_timeout = Duration::from_millis(milliseconds);
    if finish_timeout.is_zero() || finish_timeout > Duration::from_secs(60 * 60) {
        return Err(serve_error(
            "campaign packaged-executor finish timeout is outside 1ms..=1h",
        ));
    }
    Ok(finish_timeout)
}

fn load_validated_deployment(path: &Path) -> Result<ValidatedPackagedExecutorDeployment, CliError> {
    let deployment = load_deployment(path)?;
    validate_deployment(deployment)
}

/// Keeps nested startup causes visible without unbounded diagnostic traversal.
fn preparation_error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = String::new();
    let mut current = Some(error);
    for _ in 0..12 {
        let Some(error) = current else { break };
        if !message.is_empty() {
            message.push_str("; caused by: ");
        }
        message.extend(error.to_string().chars().take(1024));
        current = error.source();
    }
    if current.is_some() {
        message.push_str("; further causes omitted");
    }
    message
}

fn packaged_store_namespace(state: &Path) -> crucible_campaign::CampaignHash {
    crucible_campaign::CampaignHash::derive(
        "crucible.campaign.packaged-executor-store.v2",
        state.as_os_str().as_encoded_bytes(),
    )
}

fn is_authorized_deployment_ownership_and_mode(
    file_uid: u32,
    file_gid: u32,
    raw_mode: u32,
    euid: u32,
    egid: u32,
) -> bool {
    let mode = raw_mode & 0o7777;
    let owner_only = file_uid == euid && file_gid == egid && mode == 0o600;
    let root_immutable_to_others = file_uid == 0 && file_gid == 0 && (mode & 0o7022) == 0;
    owner_only || root_immutable_to_others
}

fn is_authorized_deployment_metadata(metadata: &fs::Metadata, euid: u32, egid: u32) -> bool {
    metadata.is_file()
        && metadata.len() <= MAX_PACKAGED_EXECUTOR_CONFIG_BYTES as u64
        && is_authorized_deployment_ownership_and_mode(
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
            euid,
            egid,
        )
}

fn load_deployment(path: &Path) -> Result<PackagedExecutorDeployment, CliError> {
    let before = fs::symlink_metadata(path).map_err(|error| {
        serve_error(format!(
            "campaign packaged-executor metadata error for {}: {error}",
            path.display()
        ))
    })?;
    let user_id = rustix::process::geteuid().as_raw();
    let group_id = rustix::process::getegid().as_raw();
    if !is_authorized_deployment_metadata(&before, user_id, group_id) {
        return Err(serve_error(
            "campaign packaged-executor deployment is not an exact-owner mode-0600 bounded file or read-only root-owned (0:0) file",
        ));
    }
    let mut file: File = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| {
        serve_error(format!(
            "campaign packaged-executor open error for {}: {error}",
            path.display()
        ))
    })?
    .into();
    let after = file.metadata().map_err(|error| {
        serve_error(format!(
            "campaign packaged-executor opened metadata error for {}: {error}",
            path.display()
        ))
    })?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || !is_authorized_deployment_metadata(&after, user_id, group_id)
    {
        return Err(serve_error(
            "campaign packaged-executor deployment changed while opening",
        ));
    }

    let mut bytes = Vec::with_capacity(after.len() as usize);
    let mut bounded: Take<&mut File> =
        std::io::Read::by_ref(&mut file).take((MAX_PACKAGED_EXECUTOR_CONFIG_BYTES + 1) as u64);
    bounded.read_to_end(&mut bytes).map_err(|error| {
        serve_error(format!(
            "campaign packaged-executor read error for {}: {error}",
            path.display()
        ))
    })?;
    if bytes.len() > MAX_PACKAGED_EXECUTOR_CONFIG_BYTES {
        return Err(serve_error(
            "campaign packaged-executor deployment exceeds 64 KiB",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| serve_error("campaign packaged-executor deployment is not UTF-8"))?;
    toml::from_str(text).map_err(|error| {
        serve_error(format!(
            "campaign packaged-executor TOML is invalid: {error}"
        ))
    })
}

fn absolutize_lexical(path: &Path) -> Result<PathBuf, CliError> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| serve_error(format!("read current working directory: {error}")))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        normalized.push("/");
    }
    Ok(normalized)
}

fn is_ram_backed_path(path: &Path) -> Result<bool, CliError> {
    for ancestor in path.ancestors() {
        match rustix::fs::statfs(ancestor) {
            Ok(filesystem) => {
                let magic = i64::from(filesystem.f_type);
                return Ok(magic == TMPFS_MAGIC || magic == RAMFS_MAGIC);
            }
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => continue,
            Err(error) => {
                return Err(serve_error(format!(
                    "inspect filesystem for `{}`: {error}",
                    ancestor.display()
                )));
            }
        }
    }
    Err(serve_error(format!(
        "no existing ancestor directory found for `{}`",
        path.display()
    )))
}

fn fresh_daemon_epoch() -> Result<crucible_campaign::DaemonEpoch, CliError> {
    let bytes = aos_crypto::nonce::try_random_bytes::<16>()
        .map_err(|error| serve_error(format!("campaign executor entropy error: {error}")))?;
    crucible_campaign::DaemonEpoch::from_bytes(bytes)
        .map_err(|error| serve_error(format!("campaign executor epoch error: {error}")))
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- fixtures use panic shortcuts for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[derive(Debug)]
    struct CyclicCause;

    impl std::fmt::Display for CyclicCause {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("bounded cause")
        }
    }

    impl std::error::Error for CyclicCause {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self)
        }
    }

    #[test]
    fn preparation_diagnostics_bound_cyclic_and_long_causes() {
        let cycle = preparation_error_chain(&CyclicCause);
        assert_eq!(cycle.matches("bounded cause").count(), 12);
        assert!(cycle.ends_with("further causes omitted"));
        let long = std::io::Error::other("x".repeat(4096));
        assert_eq!(preparation_error_chain(&long).len(), 1024);
    }

    fn authored_without_operations() -> String {
        String::from(
            r#"schema = "crucible.campaign-packaged-executor"
version = 2
cgroup_root = "/sys/fs/cgroup/crucible"
run_root = "/var/lib/crucible/attempts"
attempt_namespace = "campaign-local"
first_project_id = 10000
project_id_count = 4
child_user_id = 2000
child_group_id = 2000
maximum_tasks = 64
maximum_inodes = 4096
finish_timeout_ms = 30000
maximum_slots = 2
maximum_vcpus = 4
maximum_resident_bytes = 1073741824
maximum_disk_bytes = 2147483648
maximum_execution_quanta = 100000
verify_determinism_findings = false
maximum_checkpoint_bytes = 1073741824
worker_count = 2
host_architecture = "x86_64"
qemu_profile = "deterministic-tcg-v1"
"#,
        )
        .replace(
            "host_architecture = \"x86_64\"",
            &format!("host_architecture = \"{}\"", std::env::consts::ARCH),
        )
    }

    fn authored() -> String {
        format!(
            "{}\n[operations]\n\
             listener_workers = 6\n\
             pending_connections = 48\n\
             requests_per_connection = 512\n\
             accept_poll_interval_ms = 25\n\
             exchange_read_timeout_ms = 45000\n\
             exchange_write_timeout_ms = 20000\n\
             runtime_poll_interval_ms = 250\n\
             planner_scan_limit = 256\n\
             planner_input_bytes = 8388608\n\
             planner_fuel = 257\n\
             executor_scan_limit = 384\n\
             worker_slots_per_campaign = 2\n",
            authored_without_operations()
        )
    }

    fn authored_unprivileged() -> String {
        String::from(
            r#"schema = "crucible.campaign-packaged-executor"
version = 2
isolation = "unprivileged"
"#,
        )
    }

    fn authored_hot_fork() -> String {
        format!(
            "{}\n[hot_fork]\n\
             maximum_templates = 2\n\
             maximum_template_bytes = 1073741824\n\
             maximum_expected_private_dirty_bytes = 536870912\n\
             maximum_processes = 8\n\
             maximum_virtual_cpus = 8\n\
             maximum_descriptors = 4096\n\
             maximum_overlays = 16\n\
             maximum_forks_per_window = 8\n\
             fork_rate_window_ms = 1000\n\
             shutdown_step_timeout_ms = 1000\n\
             host_io_timeout_ms = 30000\n",
            authored()
        )
    }

    fn authored_guest_selectable_diagnostics(maximum_events: usize) -> String {
        format!(
            "{}\n[guest_selectable_boundary_diagnostics]\nmaximum_events = {maximum_events}\n",
            authored()
        )
    }

    fn hot_fork_artifacts(directory: &Path) -> crucible_daemon::ProductionVmLifecycleConfig {
        let qemu = directory.join("bin/qemu-system-x86_64");
        let plugin = directory.join("lib/libcrucible-qemu-plugin.so");
        let qemu_marker = directory.join("share/aos/crucible/qemu-build-identity.env");
        let plugin_marker = directory.join("nix-support/crucible-qemu-plugin-build-info");
        for path in [&qemu, &plugin, &qemu_marker, &plugin_marker] {
            fs::create_dir_all(path.parent().expect("artifact parent"))
                .expect("create artifact parent");
        }
        fs::write(&qemu, b"qemu").expect("write QEMU artifact");
        fs::write(&plugin, b"plugin").expect("write plugin artifact");
        let abi_version = crucible_engine::SHMEM_ABI_VERSION;
        let abi = format!("crucible-shmem-abi-v{abi_version}");
        fs::write(
            qemu_marker,
            format!(
                "qemu_sim_capability=qemu-crucible\n\
                 qemu_crucible_atomic_patch_applied=true\n\
                 qemu_plugins_enabled=true\n\
                 qemu_build_id=qemu-build-v1\n\
                 qemu_atomic_patch_hash=sha256:patch\n\
                 qemu_shmem_abi_version={abi_version}\n\
                 qemu_shmem_abi={abi}\n\
                 qemu_shmem_header=include/aos/crucible/crucible_shmem_abi.h\n\
                 qemu_shmem_header_hash=sha256:header\n"
            ),
        )
        .expect("write QEMU marker");
        fs::write(
            plugin_marker,
            format!(
                "plugin_abi={abi}\n\
                 qemu_build_id=qemu-build-v1\n\
                 shmem_abi_version={abi_version}\n\
                 shmem_abi={abi}\n\
                 shmem_generated_header_hash=sha256:header\n"
            ),
        )
        .expect("write plugin marker");
        crucible_daemon::ProductionVmLifecycleConfig::new(
            &qemu,
            &plugin,
            directory.join("kernel"),
            directory.join("root"),
            directory.join("run-state"),
        )
    }

    #[test]
    fn packaged_executor_deployment_is_strict_and_owner_only() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("executor.toml");
        fs::write(&path, authored()).expect("write deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");

        let deployment = load_validated_deployment(&path).expect("load validated deployment");
        assert_eq!(deployment.worker_count, 2);
        assert!(!deployment.verify_determinism_findings);
        assert_eq!(deployment.operations.server.connection_workers(), 6);
        assert_eq!(
            deployment.operations.runtime.poll_interval(),
            Duration::from_millis(250)
        );
        assert_eq!(deployment.operations.worker_slots_per_campaign, Some(2));
        let guarded =
            load_cli_attempt_deployment(&path, directory.path()).expect("load guarded deployment");
        assert_eq!(
            guarded.host.isolation_mode(),
            crucible_daemon::AttemptIsolationMode::Guarded
        );
        assert_eq!(guarded.resources.maximum_vcpus(), 4);
        assert_eq!(guarded.resources.maximum_disk_bytes(), 2_147_483_648);
        assert!(!guarded.verify_determinism_findings);

        let missing_ops: PackagedExecutorDeployment =
            toml::from_str(&authored_without_operations()).expect("parse without operations");
        assert!(validate_deployment(missing_ops).is_err());

        fs::write(&path, authored().replace("version = 2", "version = 1"))
            .expect("write superseded deployment");
        assert!(load_validated_deployment(&path).is_err());

        if rustix::process::geteuid().as_raw() != 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
                .expect("weaken deployment mode");
            assert!(load_deployment(&path).is_err());
        }
    }

    #[test]
    fn deployment_file_authorization_accepts_owner_0600_and_root_read_only() {
        assert!(is_authorized_deployment_ownership_and_mode(
            1000, 1000, 0o100600, 1000, 1000
        ));
        assert!(!is_authorized_deployment_ownership_and_mode(
            1000, 1000, 0o100644, 1000, 1000
        ));
        assert!(!is_authorized_deployment_ownership_and_mode(
            1000, 1000, 0o100600, 2000, 2000
        ));
        assert!(is_authorized_deployment_ownership_and_mode(
            0, 0, 0o100644, 1000, 1000
        ));
        assert!(is_authorized_deployment_ownership_and_mode(
            0, 0, 0o100640, 1000, 1000
        ));
        assert!(is_authorized_deployment_ownership_and_mode(
            0, 0, 0o100444, 1000, 1000
        ));
        assert!(!is_authorized_deployment_ownership_and_mode(
            0, 0, 0o100664, 1000, 1000
        ));
        assert!(!is_authorized_deployment_ownership_and_mode(
            0, 0, 0o100646, 1000, 1000
        ));
        assert!(!is_authorized_deployment_ownership_and_mode(
            0, 1000, 0o100644, 1000, 1000
        ));
    }

    #[test]
    fn unprivileged_deployment_toml_defaults_cleanly_and_rejects_guarded_fields() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("unprivileged.toml");
        fs::write(&path, authored_unprivileged()).expect("write unprivileged deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");

        let validated =
            load_validated_deployment(&path).expect("load minimal unprivileged deployment");
        assert_eq!(validated.qemu_profile, GUARDED_RUN_QEMU_PROFILE);
        assert_eq!(validated.host_architecture, std::env::consts::ARCH);
        assert!(validated.worker_count >= 1);
        assert!(
            validated.operations.worker_slots_per_campaign
                <= Some(validated.capacity.maximum_concurrent_executions())
        );

        let loaded = load_cli_attempt_deployment(&path, directory.path())
            .expect("materialize unprivileged deployment");
        assert_eq!(
            loaded.host.isolation_mode(),
            crucible_daemon::AttemptIsolationMode::Unprivileged
        );
        assert_eq!(loaded.host.guarded_child_group_id(), None);
        assert_eq!(loaded.run_state_root, directory.path().join("run-state"));

        for guarded_field in [
            "cgroup_root = \"/sys/fs/cgroup/crucible\"",
            "first_project_id = 10000",
            "project_id_count = 4",
            "child_user_id = 2000",
            "child_group_id = 2000",
            "maximum_tasks = 64",
            "maximum_inodes = 4096",
        ] {
            let invalid = format!("{}{guarded_field}\n", authored_unprivileged());
            let parsed: PackagedExecutorDeployment =
                toml::from_str(&invalid).expect("syntactically valid TOML");
            assert!(
                validate_deployment(parsed).is_err(),
                "unprivileged deployment accepted guarded-only field `{guarded_field}`"
            );
        }
    }

    #[test]
    fn resolve_cli_attempt_deployment_defaults_to_unprivileged_and_honors_explicit_guarded() {
        let directory = tempfile::tempdir().expect("artifact directory");
        let guarded_path = directory.path().join("guarded.toml");
        fs::write(&guarded_path, authored()).expect("write guarded deployment");
        fs::set_permissions(&guarded_path, fs::Permissions::from_mode(0o600))
            .expect("secure guarded deployment");

        let guarded = resolve_cli_attempt_deployment(Some(&guarded_path), directory.path())
            .expect("explicit guarded deployment");
        assert_eq!(
            guarded.host.isolation_mode(),
            crucible_daemon::AttemptIsolationMode::Guarded
        );
        assert_eq!(guarded.host.guarded_child_group_id(), Some(2000));
        assert_eq!(guarded.run_state_root, directory.path().join("run-state"));

        let missing = resolve_cli_attempt_deployment(
            Some(&directory.path().join("missing.toml")),
            directory.path(),
        );
        assert!(missing.is_err());

        if std::env::var_os(CAMPAIGN_DEPLOYMENT_ENV).is_none() {
            let default_deployment = resolve_cli_attempt_deployment(None, directory.path())
                .expect("default unprivileged deployment");
            assert_eq!(
                default_deployment.host.isolation_mode(),
                crucible_daemon::AttemptIsolationMode::Unprivileged
            );
            assert_eq!(default_deployment.host.guarded_child_group_id(), None);
            assert_eq!(
                default_deployment.resources.maximum_resident_bytes(),
                DEFAULT_UNPRIVILEGED_RESIDENT_BYTES
            );
            assert_eq!(
                default_deployment.resources.maximum_disk_bytes(),
                DEFAULT_UNPRIVILEGED_DISK_BYTES
            );
            assert_eq!(
                default_deployment.resources.maximum_execution_quanta(),
                DEFAULT_UNPRIVILEGED_EXECUTION_QUANTA
            );
            assert_eq!(
                default_deployment.run_state_root,
                directory.path().join("run-state")
            );
        }
    }

    #[test]
    fn resolve_unprivileged_attempt_root_falls_back_off_tmpfs() {
        let tmpfs_artifact = Path::new("/tmp/crucible-artifacts");
        let xdg = OsStr::new("/home/user/.xdg-cache");
        let home = OsStr::new("/home/user");

        // 1. Explicit env wins when disk-backed; fails closed when empty or tmpfs.
        let explicit = resolve_unprivileged_attempt_root_with_probe(
            tmpfs_artifact,
            "attempts",
            Some(OsStr::new("/var/lib/custom-attempts")),
            Some(xdg),
            Some(home),
            1000,
            |path| Ok(path.starts_with("/tmp")),
        )
        .expect("explicit disk-backed attempt root");
        assert_eq!(explicit, PathBuf::from("/var/lib/custom-attempts"));

        assert!(
            resolve_unprivileged_attempt_root_with_probe(
                tmpfs_artifact,
                "attempts",
                Some(OsStr::new("")),
                Some(xdg),
                Some(home),
                1000,
                |_| Ok(false),
            )
            .is_err()
        );
        assert!(
            resolve_unprivileged_attempt_root_with_probe(
                tmpfs_artifact,
                "attempts",
                Some(OsStr::new("/tmp/ram-attempts")),
                Some(xdg),
                Some(home),
                1000,
                |path| Ok(path.starts_with("/tmp")),
            )
            .is_err()
        );

        // 2. Disk-backed artifact_dir uses <artifact_dir>/attempts.
        let disk_artifact = resolve_unprivileged_attempt_root_with_probe(
            Path::new("/data/work/.crucible"),
            "attempts",
            None,
            Some(xdg),
            Some(home),
            1000,
            |path| Ok(path.starts_with("/tmp")),
        )
        .expect("disk-backed artifact dir");
        assert_eq!(
            disk_artifact,
            PathBuf::from("/data/work/.crucible/attempts")
        );

        // 3. tmpfs artifact_dir falls back to $XDG_CACHE_HOME/crucible/attempts.
        let xdg_fallback = resolve_unprivileged_attempt_root_with_probe(
            tmpfs_artifact,
            "attempts",
            None,
            Some(xdg),
            Some(home),
            1000,
            |path| Ok(path.starts_with("/tmp")),
        )
        .expect("XDG cache fallback");
        assert_eq!(
            xdg_fallback,
            PathBuf::from("/home/user/.xdg-cache/crucible/attempts")
        );

        // 4. Without XDG_CACHE_HOME, falls back to $HOME/.cache/crucible/attempts.
        let home_fallback = resolve_unprivileged_attempt_root_with_probe(
            tmpfs_artifact,
            "attempts",
            None,
            None,
            Some(home),
            1000,
            |path| Ok(path.starts_with("/tmp")),
        )
        .expect("HOME cache fallback");
        assert_eq!(
            home_fallback,
            PathBuf::from("/home/user/.cache/crucible/attempts")
        );

        // 5. When both artifact_dir and cache are tmpfs, falls back to /var/tmp/crucible-attempts-<euid>.
        let var_tmp_fallback = resolve_unprivileged_attempt_root_with_probe(
            tmpfs_artifact,
            "attempts",
            None,
            Some(OsStr::new("/tmp/xdg")),
            Some(OsStr::new("/tmp/home")),
            65534,
            |path| Ok(path.starts_with("/tmp")),
        )
        .expect("/var/tmp fallback");
        assert_eq!(
            var_tmp_fallback,
            PathBuf::from("/var/tmp/crucible-attempts-65534")
        );

        // 6. Fails closed if every candidate is RAM-backed.
        assert!(
            resolve_unprivileged_attempt_root_with_probe(
                tmpfs_artifact,
                "attempts",
                None,
                Some(xdg),
                Some(home),
                65534,
                |_| Ok(true),
            )
            .is_err()
        );
    }

    #[test]
    fn packaged_determinism_finding_verification_is_explicit() {
        let deployment: PackagedExecutorDeployment = toml::from_str(&authored().replace(
            "verify_determinism_findings = false",
            "verify_determinism_findings = true",
        ))
        .expect("determinism verification deployment");

        assert!(deployment.verify_determinism_findings);
    }

    #[test]
    fn packaged_operational_policy_configures_every_bounded_runtime_layer() {
        let deployment: PackagedExecutorDeployment =
            toml::from_str(&authored()).expect("operational deployment");
        let validated = validate_deployment(deployment).expect("valid operational policy");
        let operations = validated.operations;

        assert_eq!(operations.server.connection_workers(), 6);
        assert_eq!(operations.server.pending_connections(), 48);
        assert_eq!(operations.server.maximum_requests_per_connection(), 512);
        assert_eq!(
            operations.server.accept_poll_interval(),
            Duration::from_millis(25)
        );
        assert_eq!(operations.exchange_timeouts.read(), Duration::from_secs(45));
        assert_eq!(
            operations.exchange_timeouts.write(),
            Duration::from_secs(20)
        );
        assert_eq!(
            operations.runtime.poll_interval(),
            Duration::from_millis(250)
        );
        assert_eq!(operations.planner_scan_limit, 256);
        assert_eq!(operations.planner_input_bytes, 8 * 1024 * 1024);
        assert_eq!(operations.planner_fuel, 257);
        assert_eq!(operations.executor_scan_limit, 384);
        assert_eq!(operations.worker_slots_per_campaign, Some(2));
    }

    #[test]
    fn packaged_operational_policy_rejects_unbounded_or_zero_values() {
        for (needle, replacement) in [
            ("listener_workers = 6", "listener_workers = 0"),
            (
                "runtime_poll_interval_ms = 250",
                "runtime_poll_interval_ms = 60001",
            ),
            ("planner_scan_limit = 256", "planner_scan_limit = 0"),
            (
                "planner_input_bytes = 8388608",
                "planner_input_bytes = 33554433",
            ),
            ("planner_fuel = 257", "planner_fuel = 0"),
            ("executor_scan_limit = 384", "executor_scan_limit = 10001"),
            (
                "worker_slots_per_campaign = 2",
                "worker_slots_per_campaign = 3",
            ),
        ] {
            let authored = authored().replace(needle, replacement);
            let deployment: PackagedExecutorDeployment =
                toml::from_str(&authored).expect("syntactically valid operational deployment");
            assert!(
                validate_deployment(deployment).is_err(),
                "accepted {replacement}"
            );
        }
    }

    #[test]
    fn guarded_campaign_determinism_finding_verification_is_explicit() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("executor.toml");
        let deployment = authored().replace(
            "verify_determinism_findings = false",
            "verify_determinism_findings = true",
        );
        fs::write(&path, deployment).expect("write deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");

        let guarded =
            load_cli_attempt_deployment(&path, directory.path()).expect("load guarded deployment");

        assert!(guarded.verify_determinism_findings);
    }

    #[test]
    fn packaged_hot_fork_policy_authenticates_artifacts_and_explicit_limits() {
        let directory = tempfile::tempdir().expect("hot-fork deployment directory");
        let path = directory.path().join("executor.toml");
        fs::write(&path, authored_hot_fork()).expect("write hot-fork deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("secure hot-fork deployment");
        let deployment = load_validated_deployment(&path).expect("load hot-fork deployment");
        let lifecycle = hot_fork_artifacts(directory.path());

        let policy = deployment_hot_fork_policy(deployment.hot_fork.as_ref(), &lifecycle)
            .expect("authenticate hot-fork policy")
            .expect("hot-fork policy present");

        assert_eq!(policy.limits().maximum_templates(), 2);
        assert_eq!(policy.limits().maximum_forks_per_window(), 8);
        assert_eq!(policy.limits().fork_rate_window_nanos(), 1_000_000_000);
    }

    #[test]
    fn guest_selectable_boundary_diagnostic_policy_is_optional_and_bounded() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("executor.toml");
        fs::write(&path, authored_guest_selectable_diagnostics(256))
            .expect("write diagnostic deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");

        let deployment = load_validated_deployment(&path).expect("validated deployment");
        let diagnostics = deployment
            .guest_selectable_boundary_diagnostics
            .expect("enabled diagnostic policy");

        assert_eq!(diagnostics.maximum_events(), 256);

        fs::write(&path, authored_guest_selectable_diagnostics(0))
            .expect("write invalid diagnostic deployment");
        assert!(load_validated_deployment(&path).is_err());

        fs::write(
            &path,
            authored_guest_selectable_diagnostics(
                crucible_daemon::MAX_GUEST_SELECTABLE_BOUNDARY_DIAGNOSTIC_EVENTS + 1,
            ),
        )
        .expect("write excessive diagnostic deployment");
        assert!(load_validated_deployment(&path).is_err());
    }

    #[test]
    fn guarded_campaign_run_rejects_an_unsupported_qemu_profile() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("executor.toml");
        let deployment = authored().replace(
            "qemu_profile = \"deterministic-tcg-v1\"",
            "qemu_profile = \"nondeterministic-host-v1\"",
        );
        fs::write(&path, deployment).expect("write deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");

        let error = load_cli_attempt_deployment(&path, directory.path())
            .err()
            .expect("unsupported guarded QEMU profile");
        assert!(
            error
                .to_string()
                .contains("QEMU profile `nondeterministic-host-v1` is unsupported")
        );
    }

    #[test]
    fn guarded_campaign_run_rejects_a_mismatched_host_architecture() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("executor.toml");
        let deployment = authored().replace(
            &format!("host_architecture = \"{}\"", std::env::consts::ARCH),
            "host_architecture = \"incompatible-test-host\"",
        );
        fs::write(&path, deployment).expect("write deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");

        let error = load_cli_attempt_deployment(&path, directory.path())
            .err()
            .expect("mismatched guarded host architecture");
        assert!(
            error
                .to_string()
                .contains("host architecture `incompatible-test-host` does not match")
        );
    }

    #[test]
    fn campaign_deployment_resolution_has_explicit_environment_and_system_precedence() {
        let explicit = Path::new("/explicit/campaign.toml");
        let environment = OsStr::new("/environment/campaign.toml");
        assert_eq!(
            resolve_campaign_deployment_path(Some(explicit), Some(environment))
                .expect("explicit deployment"),
            Some(explicit.to_path_buf())
        );
        assert_eq!(
            resolve_campaign_deployment_path(None, Some(environment))
                .expect("environment deployment"),
            Some(PathBuf::from("/environment/campaign.toml"))
        );
        assert_eq!(
            resolve_campaign_deployment_path(None, None)
                .expect("unprivileged default without ambient /etc auto-read"),
            None
        );

        assert!(resolve_campaign_deployment_path(Some(Path::new("")), None).is_err());
        let empty_env = resolve_campaign_deployment_path(None, Some(OsStr::new("")))
            .expect_err("empty environment variable must fail closed");
        assert!(empty_env.to_string().contains(CAMPAIGN_DEPLOYMENT_ENV));
    }

    #[test]
    fn packaged_runs_default_to_bounded_rendezvous_without_overriding_explicit_policy() {
        assert_eq!(production_rendezvous_interval(None, false), None);
        assert_eq!(production_rendezvous_interval(None, true), Some(1_000_000));
        for packaged in [false, true] {
            assert_eq!(
                production_rendezvous_interval(Some(100), packaged),
                Some(100)
            );
            assert_eq!(
                production_rendezvous_interval(Some(2_000_000), packaged),
                Some(2_000_000)
            );
        }
    }

    #[test]
    fn packaged_executor_deployment_rejects_unknown_fields() {
        let directory = tempfile::tempdir().expect("deployment directory");
        let path = directory.path().join("executor.toml");
        fs::write(&path, format!("{}unknown = true\n", authored())).expect("write deployment");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secure deployment");
        assert!(load_deployment(&path).is_err());
    }

    #[test]
    fn packaged_executor_store_namespace_is_stable_for_one_state_root() {
        let state = Path::new("/var/lib/crucible/campaign-state");
        assert_eq!(
            packaged_store_namespace(state),
            packaged_store_namespace(state)
        );
        assert_ne!(
            packaged_store_namespace(state),
            packaged_store_namespace(Path::new("/var/lib/crucible/other-state"))
        );
    }
}
