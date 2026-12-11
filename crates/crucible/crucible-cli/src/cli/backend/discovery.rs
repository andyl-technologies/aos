//! Hermetic QEMU and plugin discovery, ABI compatibility checks, and version helpers.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct QemuDiscoveryCandidate {
    pub(in super::super) path: PathBuf,
    pub(in super::super) source: QemuDiscoverySource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct QemuArtifactIdentity {
    pub(in super::super) qemu_build_id: String,
    pub(in super::super) qemu_atomic_patch_hash: String,
    pub(in super::super) plugin_abi: String,
    pub(in super::super) shmem_abi_version: String,
}

pub(in super::super) trait QemuDiscoveryEnvironment {
    fn variable(&self, name: &'static str) -> Option<String>;
}

#[derive(Default)]
pub(in super::super) struct ProcessQemuDiscoveryEnvironment;

impl QemuDiscoveryEnvironment for ProcessQemuDiscoveryEnvironment {
    fn variable(&self, name: &'static str) -> Option<String> {
        std::env::var(name)
            .ok()
            .filter(|value| !value.trim().is_empty())
    }
}

pub(in super::super) trait AosQemuPackageSet {
    fn qemu_path(&self) -> Option<PathBuf>;

    fn plugin_path(&self) -> Option<PathBuf>;
}

#[derive(Default)]
pub(in super::super) struct CompileTimeAosQemuPackageSet;

impl AosQemuPackageSet for CompileTimeAosQemuPackageSet {
    fn qemu_path(&self) -> Option<PathBuf> {
        option_env!("CRUCIBLE_AOS_QEMU").map(PathBuf::from)
    }

    fn plugin_path(&self) -> Option<PathBuf> {
        option_env!("CRUCIBLE_AOS_PLUGIN").map(PathBuf::from)
    }
}

#[cfg(test)]
#[derive(Default)]
pub(in super::super) struct NoAosQemuPackageSet;

#[cfg(test)]
impl AosQemuPackageSet for NoAosQemuPackageSet {
    fn qemu_path(&self) -> Option<PathBuf> {
        None
    }

    fn plugin_path(&self) -> Option<PathBuf> {
        None
    }
}

pub(in super::super) fn require_qemu_artifacts(
    cli: &Cli,
    environment: &impl QemuDiscoveryEnvironment,
    package_set: &impl AosQemuPackageSet,
) -> Result<ResolvedLocalBackend, CliError> {
    discover_qemu_artifacts(cli, environment, package_set)?.ok_or_else(|| {
        qemu_backend_config_error(format!(
            "--backend qemu could not discover both patched QEMU and plugin; {}",
            qemu_discovery_order_help()
        ))
    })
}

pub(in super::super) fn discover_qemu_artifacts(
    cli: &Cli,
    environment: &impl QemuDiscoveryEnvironment,
    package_set: &impl AosQemuPackageSet,
) -> Result<Option<ResolvedLocalBackend>, CliError> {
    let qemu = select_qemu_candidate(
        cli.qemu.as_ref(),
        environment.variable(CRUCIBLE_QEMU_ENV),
        package_set.qemu_path(),
    );
    let plugin = select_plugin_candidate(
        cli.plugin.as_ref(),
        environment.variable(CRUCIBLE_PLUGIN_ENV),
        package_set.plugin_path(),
    );
    let (Some(qemu), Some(plugin)) = (qemu, plugin) else {
        return Ok(None);
    };
    let identity = validate_qemu_artifacts(&qemu.path, &plugin.path)?;
    Ok(Some(ResolvedLocalBackend::Qemu {
        qemu: qemu.path,
        plugin: plugin.path,
        qemu_build_id: identity.qemu_build_id,
        qemu_atomic_patch_hash: identity.qemu_atomic_patch_hash,
        plugin_abi: identity.plugin_abi,
        shmem_abi_version: identity.shmem_abi_version,
        qemu_source: qemu.source,
        plugin_source: plugin.source,
    }))
}

pub(in super::super) fn select_qemu_candidate(
    flag: Option<&PathBuf>,
    environment: Option<String>,
    package_set: Option<PathBuf>,
) -> Option<QemuDiscoveryCandidate> {
    select_qemu_discovery_candidate(flag, environment, package_set)
}

pub(in super::super) fn select_plugin_candidate(
    flag: Option<&PathBuf>,
    environment: Option<String>,
    package_set: Option<PathBuf>,
) -> Option<QemuDiscoveryCandidate> {
    select_qemu_discovery_candidate(flag, environment, package_set)
}

pub(in super::super) fn select_qemu_discovery_candidate(
    flag: Option<&PathBuf>,
    environment: Option<String>,
    package_set: Option<PathBuf>,
) -> Option<QemuDiscoveryCandidate> {
    if let Some(path) = flag {
        return Some(QemuDiscoveryCandidate {
            path: path.clone(),
            source: QemuDiscoverySource::Flag,
        });
    }
    if let Some(value) = environment.filter(|value| !value.trim().is_empty()) {
        return Some(QemuDiscoveryCandidate {
            path: PathBuf::from(value),
            source: QemuDiscoverySource::Environment,
        });
    }
    package_set.map(|path| QemuDiscoveryCandidate {
        path,
        source: QemuDiscoverySource::AosPackageSet,
    })
}

pub(in super::super) fn validate_qemu_artifacts(
    qemu: &Path,
    plugin: &Path,
) -> Result<QemuArtifactIdentity, CliError> {
    validate_readable_file_artifact("patched QEMU", qemu)?;
    validate_readable_file_artifact("plugin", plugin)?;
    probe_qemu_executable(qemu)?;
    probe_qemu_plugin(plugin)?;
    let qemu_marker = read_qemu_build_marker(qemu)?;
    let plugin_marker = read_plugin_build_marker(plugin)?;
    let required_plugin_abi = required_qemu_plugin_abi();
    if plugin_marker.plugin_abi != required_plugin_abi {
        return Err(qemu_backend_config_error(format!(
            "plugin `{}` advertises ABI `{}` but this CLI requires `{}`; {}",
            plugin.display(),
            plugin_marker.plugin_abi,
            required_plugin_abi,
            qemu_discovery_order_help()
        )));
    }
    if plugin_marker.qemu_build_id != qemu_marker.raw_build_id {
        return Err(qemu_backend_config_error(format!(
            "plugin `{}` was built for QEMU identity `{}` but patched QEMU `{}` advertises `{}`; {}",
            plugin.display(),
            plugin_marker.qemu_build_id,
            qemu.display(),
            qemu_marker.raw_build_id,
            qemu_discovery_order_help()
        )));
    }
    if qemu_marker.shmem_abi != plugin_marker.plugin_abi {
        return Err(qemu_backend_config_error(format!(
            "patched QEMU `{}` advertises shmem ABI `{}` but plugin `{}` advertises `{}`; {}",
            qemu.display(),
            qemu_marker.shmem_abi,
            plugin.display(),
            plugin_marker.plugin_abi,
            qemu_discovery_order_help()
        )));
    }
    if plugin_marker.shmem_abi != plugin_marker.plugin_abi {
        return Err(qemu_backend_config_error(format!(
            "plugin `{}` advertises plugin ABI `{}` but its shmem ABI marker is `{}`; {}",
            plugin.display(),
            plugin_marker.plugin_abi,
            plugin_marker.shmem_abi,
            qemu_discovery_order_help()
        )));
    }
    if qemu_marker.shmem_abi_version != plugin_marker.shmem_abi_version {
        return Err(qemu_backend_config_error(format!(
            "patched QEMU `{}` advertises shmem ABI version `{}` but plugin `{}` advertises `{}`; {}",
            qemu.display(),
            qemu_marker.shmem_abi_version,
            plugin.display(),
            plugin_marker.shmem_abi_version,
            qemu_discovery_order_help()
        )));
    }
    if qemu_marker.shmem_header_hash != plugin_marker.shmem_header_hash {
        return Err(qemu_backend_config_error(format!(
            "patched QEMU `{}` advertises shmem header hash `{}` but plugin `{}` was built with `{}`; {}",
            qemu.display(),
            qemu_marker.shmem_header_hash,
            plugin.display(),
            plugin_marker.shmem_header_hash,
            qemu_discovery_order_help()
        )));
    }
    Ok(QemuArtifactIdentity {
        qemu_build_id: qemu_marker.artifact_build_id,
        qemu_atomic_patch_hash: qemu_marker.qemu_atomic_patch_hash,
        plugin_abi: plugin_marker.plugin_abi,
        shmem_abi_version: plugin_marker.shmem_abi_version,
    })
}

pub(in super::super) fn validate_readable_file_artifact(
    label: &'static str,
    path: &Path,
) -> Result<(), CliError> {
    if !path.is_file() {
        return Err(qemu_backend_config_error(format!(
            "--backend qemu cannot read {label} artifact `{}`: not a regular file; {}",
            path.display(),
            qemu_discovery_order_help()
        )));
    }
    fs::File::open(path).map_err(|error| {
        qemu_backend_config_error(format!(
            "--backend qemu cannot read {label} artifact `{}`: {error}; {}",
            path.display(),
            qemu_discovery_order_help()
        ))
    })?;
    Ok(())
}

pub(in super::super) fn qemu_backend_config_error(reason: impl Into<String>) -> CliError {
    CliError::Backend(reason.into())
}

pub(in super::super) fn required_qemu_plugin_abi() -> String {
    shmem_abi_label_for_version(&crucible_engine::SHMEM_ABI_VERSION.to_string())
}

pub(in super::super) fn shmem_abi_label_for_version(version: &str) -> String {
    format!("{CRUCIBLE_QEMU_PLUGIN_ABI_PREFIX}{version}")
}

pub(in super::super) fn current_guest_host_protocol_version() -> String {
    CONTROL_PROTOCOL_VERSION.to_string()
}

pub(in super::super) fn current_rpc_abi_version() -> String {
    format!("{RPC_PROTOCOL_MAJOR}.{RPC_PROTOCOL_MINOR}.{RPC_PROTOCOL_PATCH}")
}

pub(in super::super) fn current_rpc_abi_build() -> String {
    RPC_PROTOCOL_BUILD.to_string()
}

#[cfg(any(test, feature = "test-double"))]
pub(in super::super) fn qemu_discovery_order_help() -> String {
    format!(
        "discovery order is --qemu/--plugin, {CRUCIBLE_QEMU_ENV}/{CRUCIBLE_PLUGIN_ENV}, then AOS package-set hints {CRUCIBLE_AOS_QEMU_ENV}/{CRUCIBLE_AOS_PLUGIN_ENV}; host $PATH QEMU is never used; supply a matched qemu-crucible/crucible-qemu-plugin pair or use --backend double"
    )
}

#[cfg(not(any(test, feature = "test-double")))]
pub(in super::super) fn qemu_discovery_order_help() -> String {
    format!(
        "discovery order is --qemu/--plugin, {CRUCIBLE_QEMU_ENV}/{CRUCIBLE_PLUGIN_ENV}, then AOS package-set hints {CRUCIBLE_AOS_QEMU_ENV}/{CRUCIBLE_AOS_PLUGIN_ENV}; host $PATH QEMU is never used; supply a matched qemu-crucible/crucible-qemu-plugin pair"
    )
}
