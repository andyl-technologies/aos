//! Build-identity marker parsing for patched QEMU and plugin outputs.

use super::*;

#[derive(Debug)]
pub(in super::super) struct QemuBuildMarker {
    pub(in super::super) raw_build_id: String,
    pub(in super::super) artifact_build_id: String,
    pub(in super::super) qemu_atomic_patch_hash: String,
    pub(in super::super) shmem_abi_version: String,
    pub(in super::super) shmem_abi: String,
    pub(in super::super) shmem_header_hash: String,
}

#[derive(Debug)]
pub(in super::super) struct PluginBuildMarker {
    pub(in super::super) plugin_abi: String,
    pub(in super::super) qemu_build_id: String,
    pub(in super::super) shmem_abi_version: String,
    pub(in super::super) shmem_abi: String,
    pub(in super::super) shmem_header_hash: String,
}

pub(in super::super) fn read_qemu_build_marker(qemu: &Path) -> Result<QemuBuildMarker, CliError> {
    let marker = existing_metadata_path(qemu_build_marker_paths(qemu)).ok_or_else(|| {
        qemu_backend_config_error(format!(
            "patched QEMU `{}` is missing its sim-capability marker `share/aos/crucible/qemu-build-identity.env`; {}",
            qemu.display(),
            qemu_discovery_order_help()
        ))
    })?;
    let fields = read_key_value_metadata(&marker)?;
    let sim_capability = required_metadata_field(&fields, "qemu_sim_capability", &marker)?;
    if sim_capability != "qemu-crucible" {
        return Err(qemu_backend_config_error(format!(
            "QEMU `{}` does not advertise the qemu-crucible sim capability (qemu_sim_capability={sim_capability}); {}",
            qemu.display(),
            qemu_discovery_order_help()
        )));
    }
    let atomic_patch_applied =
        required_metadata_field(&fields, "qemu_crucible_atomic_patch_applied", &marker)?;
    if atomic_patch_applied != "true" {
        return Err(qemu_backend_config_error(format!(
            "QEMU `{}` is not the patched Crucible build (qemu_crucible_atomic_patch_applied={atomic_patch_applied}); {}",
            qemu.display(),
            qemu_discovery_order_help()
        )));
    }
    let plugins_enabled = required_metadata_field(&fields, "qemu_plugins_enabled", &marker)?;
    if plugins_enabled != "true" {
        return Err(qemu_backend_config_error(format!(
            "QEMU `{}` was built without plugin support (qemu_plugins_enabled={plugins_enabled}); {}",
            qemu.display(),
            qemu_discovery_order_help()
        )));
    }
    let raw_build_id = required_metadata_field(&fields, "qemu_build_id", &marker)?;
    let qemu_atomic_patch_hash =
        required_metadata_field(&fields, "qemu_atomic_patch_hash", &marker)?;
    if raw_build_id.is_empty() {
        return Err(qemu_backend_config_error(format!(
            "QEMU marker `{}` has an empty qemu_build_id; {}",
            marker.display(),
            qemu_discovery_order_help()
        )));
    }
    let shmem_abi_version = required_metadata_field(&fields, "qemu_shmem_abi_version", &marker)?;
    let shmem_abi = required_metadata_field(&fields, "qemu_shmem_abi", &marker)?;
    let shmem_header = required_metadata_field(&fields, "qemu_shmem_header", &marker)?;
    let shmem_header_hash = required_metadata_field(&fields, "qemu_shmem_header_hash", &marker)?;
    if qemu_atomic_patch_hash.is_empty()
        || shmem_abi_version.is_empty()
        || shmem_abi.is_empty()
        || shmem_header.is_empty()
        || shmem_header_hash.is_empty()
    {
        return Err(qemu_backend_config_error(format!(
            "QEMU marker `{}` must contain non-empty qemu_atomic_patch_hash, qemu_shmem_abi_version, qemu_shmem_abi, qemu_shmem_header, and qemu_shmem_header_hash; {}",
            marker.display(),
            qemu_discovery_order_help()
        )));
    }
    let expected_shmem_abi = shmem_abi_label_for_version(&shmem_abi_version);
    if shmem_abi != expected_shmem_abi {
        return Err(qemu_backend_config_error(format!(
            "QEMU marker `{}` has qemu_shmem_abi_version `{}` but qemu_shmem_abi `{}`; expected `{}`; {}",
            marker.display(),
            shmem_abi_version,
            shmem_abi,
            expected_shmem_abi,
            qemu_discovery_order_help()
        )));
    }
    let artifact_build_id = if is_content_address(&raw_build_id) {
        raw_build_id.clone()
    } else {
        content_address_bytes(raw_build_id.as_bytes())
    };
    Ok(QemuBuildMarker {
        raw_build_id,
        artifact_build_id,
        qemu_atomic_patch_hash,
        shmem_abi_version,
        shmem_abi,
        shmem_header_hash,
    })
}

pub(in super::super) fn read_plugin_build_marker(
    plugin: &Path,
) -> Result<PluginBuildMarker, CliError> {
    let marker = existing_metadata_path(plugin_build_marker_paths(plugin)).ok_or_else(|| {
        qemu_backend_config_error(format!(
            "plugin `{}` is missing `nix-support/crucible-qemu-plugin-build-info`; {}",
            plugin.display(),
            qemu_discovery_order_help()
        ))
    })?;
    let fields = read_key_value_metadata(&marker)?;
    let plugin_abi = required_metadata_field(&fields, "plugin_abi", &marker)?;
    let qemu_build_id = required_metadata_field(&fields, "qemu_build_id", &marker)?;
    let shmem_abi_version = required_metadata_field(&fields, "shmem_abi_version", &marker)?;
    let shmem_abi = required_metadata_field(&fields, "shmem_abi", &marker)?;
    let shmem_header_hash =
        required_metadata_field(&fields, "shmem_generated_header_hash", &marker)?;
    if plugin_abi.is_empty()
        || qemu_build_id.is_empty()
        || shmem_abi_version.is_empty()
        || shmem_abi.is_empty()
        || shmem_header_hash.is_empty()
    {
        return Err(qemu_backend_config_error(format!(
            "plugin marker `{}` must contain non-empty plugin_abi, qemu_build_id, shmem_abi_version, shmem_abi, and shmem_generated_header_hash; {}",
            marker.display(),
            qemu_discovery_order_help()
        )));
    }
    let expected_shmem_abi = shmem_abi_label_for_version(&shmem_abi_version);
    if shmem_abi != expected_shmem_abi {
        return Err(qemu_backend_config_error(format!(
            "plugin marker `{}` has shmem_abi_version `{}` but shmem_abi `{}`; expected `{}`; {}",
            marker.display(),
            shmem_abi_version,
            shmem_abi,
            expected_shmem_abi,
            qemu_discovery_order_help()
        )));
    }
    Ok(PluginBuildMarker {
        plugin_abi,
        qemu_build_id,
        shmem_abi_version,
        shmem_abi,
        shmem_header_hash,
    })
}

pub(in super::super) fn qemu_build_marker_paths(qemu: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(parent) = qemu.parent() {
        if parent.file_name().and_then(|name| name.to_str()) == Some("bin")
            && let Some(root) = parent.parent()
        {
            paths.push(root.join("share/aos/crucible/qemu-build-identity.env"));
        }
        paths.push(parent.join("qemu-build-identity.env"));
    }
    paths
}

pub(in super::super) fn plugin_build_marker_paths(plugin: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(parent) = plugin.parent() {
        if parent.file_name().and_then(|name| name.to_str()) == Some("lib")
            && let Some(root) = parent.parent()
        {
            paths.push(root.join("nix-support/crucible-qemu-plugin-build-info"));
        }
        paths.push(parent.join("crucible-qemu-plugin-build-info"));
    }
    paths
}

pub(in super::super) fn existing_metadata_path(paths: Vec<PathBuf>) -> Option<PathBuf> {
    paths.into_iter().find(|path| path.is_file())
}

pub(in super::super) fn read_key_value_metadata(
    path: &Path,
) -> Result<BTreeMap<String, String>, CliError> {
    let text = fs::read_to_string(path).map_err(|error| {
        qemu_backend_config_error(format!(
            "cannot read metadata marker `{}`: {error}",
            path.display()
        ))
    })?;
    let mut fields = BTreeMap::new();
    for (line_index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(qemu_backend_config_error(format!(
                "metadata marker `{}` line {} is not key=value",
                path.display(),
                line_index + 1
            )));
        };
        fields.insert(key.trim().to_string(), value.trim().to_string());
    }
    Ok(fields)
}

pub(in super::super) fn required_metadata_field(
    fields: &BTreeMap<String, String>,
    key: &'static str,
    marker: &Path,
) -> Result<String, CliError> {
    fields.get(key).cloned().ok_or_else(|| {
        qemu_backend_config_error(format!(
            "metadata marker `{}` is missing `{key}`; {}",
            marker.display(),
            qemu_discovery_order_help()
        ))
    })
}
