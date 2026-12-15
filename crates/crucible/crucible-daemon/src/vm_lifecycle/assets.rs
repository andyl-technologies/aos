//! Architecture-specific and per-node guest boot assets plus content-reference validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crucible_engine::{ContentHash, NodeId};

use super::*;

/// Immutable boot artifacts selected for one guest architecture.
#[derive(Clone, Debug)]
pub(super) struct ProductionVmGuestAssets {
    pub(super) kernel: PathBuf,
    pub(super) root_image: PathBuf,
    pub(super) kernel_cmdline_prefix: Option<String>,
}

/// Per-node overrides for guest boot artifacts in a production QEMU lifecycle.
///
/// Any `None` field falls back through the content-addressed World artifact
/// store (when the scenario declares a `blake3:` blob reference) and then to
/// the architecture default in [`ProductionVmLifecycleConfig`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProductionVmNodeAssetOverrides {
    /// Optional per-node guest kernel path override.
    pub kernel: Option<PathBuf>,
    /// Optional per-node immutable root-image path override.
    pub root_image: Option<PathBuf>,
    /// Optional per-node initrd path override.
    pub initrd: Option<PathBuf>,
    /// Optional per-node kernel command-line prefix override.
    pub kernel_cmdline_prefix: Option<String>,
    /// Optional per-node root-image format override.
    pub root_image_format: Option<QemuRootImageFormat>,
}

/// Resolved effective boot assets for one concrete World VM node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ResolvedVmGuestAssets {
    pub(super) kernel: PathBuf,
    pub(super) root_image: PathBuf,
    pub(super) initrd: Option<PathBuf>,
    pub(super) kernel_cmdline_prefix: Option<String>,
    pub(super) root_image_format: QemuRootImageFormat,
    /// Authenticated BLAKE3 hash of `root_image` when already hashed during resolution.
    pub(super) authenticated_root_image_hash: Option<ContentHash>,
}

/// Exact configured guest paths selected for one replay architecture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionVmPortableReplayGuestAssetPaths {
    architecture: crucible_engine::VmArchitecture,
    kernel: PathBuf,
    root_image: PathBuf,
    kernel_cmdline_prefix: Option<String>,
}

impl ProductionVmPortableReplayGuestAssetPaths {
    /// Returns the selected guest architecture.
    #[must_use]
    pub const fn architecture(&self) -> crucible_engine::VmArchitecture {
        self.architecture
    }

    /// Returns the exact configured kernel path.
    #[must_use]
    pub fn kernel(&self) -> &Path {
        &self.kernel
    }

    /// Returns the exact configured immutable root-image path.
    #[must_use]
    pub fn root_image(&self) -> &Path {
        &self.root_image
    }

    /// Returns the effective package command-line prefix for this architecture.
    #[must_use]
    pub fn kernel_cmdline_prefix(&self) -> Option<&str> {
        self.kernel_cmdline_prefix.as_deref()
    }
}

/// Exact resolved guest overrides for one VM node in a portable replay capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionVmPortableReplayNodeAssetPaths {
    node: NodeId,
    kernel: Option<PathBuf>,
    root_image: Option<PathBuf>,
    initrd: Option<PathBuf>,
    kernel_cmdline_prefix: Option<String>,
    root_image_format: Option<QemuRootImageFormat>,
}

impl ProductionVmPortableReplayNodeAssetPaths {
    /// Returns the VM node identity these overrides apply to.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        &self.node
    }

    /// Returns the per-node kernel path when it differs from the architecture default.
    #[must_use]
    pub fn kernel(&self) -> Option<&Path> {
        self.kernel.as_deref()
    }

    /// Returns the per-node root-image path when it differs from the architecture default.
    #[must_use]
    pub fn root_image(&self) -> Option<&Path> {
        self.root_image.as_deref()
    }

    /// Returns the per-node initrd path when it differs from the shared initrd.
    #[must_use]
    pub fn initrd(&self) -> Option<&Path> {
        self.initrd.as_deref()
    }

    /// Returns the per-node kernel command-line prefix when overridden.
    #[must_use]
    pub fn kernel_cmdline_prefix(&self) -> Option<&str> {
        self.kernel_cmdline_prefix.as_deref()
    }

    /// Returns the per-node root-image format when it differs from the lifecycle default.
    #[must_use]
    pub const fn root_image_format(&self) -> Option<QemuRootImageFormat> {
        self.root_image_format
    }
}

/// Read-only exact guest deployment selected for a portable replay capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionVmPortableReplayAssetPaths {
    guest_assets: Vec<ProductionVmPortableReplayGuestAssetPaths>,
    initrd: Option<PathBuf>,
    root_image_format: QemuRootImageFormat,
    node_guest_assets: Vec<ProductionVmPortableReplayNodeAssetPaths>,
}

impl ProductionVmPortableReplayAssetPaths {
    /// Returns one sorted, unique asset set for each scenario architecture.
    #[must_use]
    pub fn guest_assets(&self) -> &[ProductionVmPortableReplayGuestAssetPaths] {
        &self.guest_assets
    }

    /// Returns the shared initrd path used by nodes that declare its hash.
    #[must_use]
    pub fn initrd(&self) -> Option<&Path> {
        self.initrd.as_deref()
    }

    /// Returns the immutable root-image format passed to QEMU.
    #[must_use]
    pub const fn root_image_format(&self) -> QemuRootImageFormat {
        self.root_image_format
    }

    /// Returns sorted per-node asset overrides for nodes differing from defaults.
    #[must_use]
    pub fn node_guest_assets(&self) -> &[ProductionVmPortableReplayNodeAssetPaths] {
        &self.node_guest_assets
    }
}

impl ProductionVmLifecycleConfig {
    /// Resolves and validates the exact guest files used by `scenario`.
    ///
    /// The projection owns path values but cannot modify lifecycle selection.
    /// Callers can copy these files into a path-free replay artifact before a
    /// private lifecycle and its deployment paths are released.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when a per-node override names an unknown
    /// VM node, an architecture has no configured assets, or an authored
    /// kernel, root-image, or initrd reference differs from the selected file
    /// and cannot be satisfied from `world_artifacts`.
    pub fn portable_replay_asset_paths(
        &self,
        scenario: &crucible_engine::ScenarioDefForm,
    ) -> Result<ProductionVmPortableReplayAssetPaths, LifecycleApiError> {
        validate_node_guest_asset_keys(scenario.world(), self)?;

        let mut selected = BTreeMap::new();
        let mut selected_initrd = None;
        let mut node_guest_assets = Vec::new();
        for vm in scenario.world().vm_nodes() {
            let arch_default = self.guest_assets.get(&vm.arch).ok_or_else(|| {
                loop_factory_error(format!(
                    "production QEMU lifecycle has no boot artifacts for {:?}",
                    vm.arch
                ))
            })?;
            let resolved = resolve_guest_assets_for_vm(vm, self)?;
            let arch_cmdline = production_kernel_cmdline_prefix(self, vm.arch, arch_default)
                .map(ToOwned::to_owned);

            if let Some(initrd) = &resolved.initrd
                && vm.initrd.is_some()
                && self.initrd.as_deref() == Some(initrd.as_path())
            {
                selected_initrd = Some(initrd.clone());
            }

            let node_kernel = (resolved.kernel != arch_default.kernel).then_some(resolved.kernel);
            let node_root_image =
                (resolved.root_image != arch_default.root_image).then_some(resolved.root_image);
            let node_initrd = resolved.initrd.filter(|path| {
                vm.initrd.is_none() || self.initrd.as_deref() != Some(path.as_path())
            });
            let node_cmdline = (resolved.kernel_cmdline_prefix != arch_cmdline)
                .then_some(resolved.kernel_cmdline_prefix)
                .flatten();
            let node_format = (resolved.root_image_format != self.root_image_format)
                .then_some(resolved.root_image_format);

            if node_kernel.is_some()
                || node_root_image.is_some()
                || node_initrd.is_some()
                || node_cmdline.is_some()
                || node_format.is_some()
            {
                node_guest_assets.push(ProductionVmPortableReplayNodeAssetPaths {
                    node: vm.id.clone(),
                    kernel: node_kernel,
                    root_image: node_root_image,
                    initrd: node_initrd,
                    kernel_cmdline_prefix: node_cmdline,
                    root_image_format: node_format,
                });
            }

            selected
                .entry(vm.arch)
                .or_insert_with(|| ProductionVmPortableReplayGuestAssetPaths {
                    architecture: vm.arch,
                    kernel: arch_default.kernel.clone(),
                    root_image: arch_default.root_image.clone(),
                    kernel_cmdline_prefix: arch_cmdline,
                });
        }
        Ok(ProductionVmPortableReplayAssetPaths {
            guest_assets: selected.into_values().collect(),
            initrd: selected_initrd,
            root_image_format: self.root_image_format,
            node_guest_assets,
        })
    }
}

/// Validates upfront that every `NodeId` key in `config.node_guest_assets`
/// names a VM node declared by `world`.
pub(super) fn validate_node_guest_asset_keys(
    world: &World,
    config: &ProductionVmLifecycleConfig,
) -> Result<(), LifecycleApiError> {
    if config.node_guest_assets.is_empty() {
        return Ok(());
    }
    let declared: BTreeSet<&NodeId> = world.vm_nodes().iter().map(|vm| &vm.id).collect();
    for node in config.node_guest_assets.keys() {
        if !declared.contains(node) {
            return Err(loop_factory_error(format!(
                "per-node guest asset override names unknown VM node `{}`",
                node.name
            )));
        }
    }
    Ok(())
}

/// Resolves effective boot artifacts for `vm` using the three-tier precedence:
///
/// 1. Explicit per-node override in `config.node_guest_assets` (fail-closed
///    BLAKE3-verified against `vm.kernel` / `vm.root_image` / `vm.initrd` when
///    declared).
/// 2. Content-addressed `config.world_artifacts` fallback when the scenario
///    declares a `blake3:` blob reference whose hash differs from the
///    architecture default (or shared initrd), atomically materialized as an
///    immutable `0o444` file under `<run_state_root>/blob-assets/<blake3>.bin`.
/// 3. Architecture default `config.guest_assets[&vm.arch]` and shared
///    `config.initrd`.
pub(super) fn resolve_guest_assets_for_vm(
    vm: &crucible_engine::WorldNode,
    config: &ProductionVmLifecycleConfig,
) -> Result<ResolvedVmGuestAssets, LifecycleApiError> {
    resolve_guest_assets_for_vm_with_authenticated_root(vm, config, None)
}

/// Variant of [`resolve_guest_assets_for_vm`] that accepts an already
/// authenticated hot-fork root-image digest to avoid re-hashing large
/// immutable boot images on hot-fork child adoption.
pub(super) fn resolve_guest_assets_for_vm_with_authenticated_root(
    vm: &crucible_engine::WorldNode,
    config: &ProductionVmLifecycleConfig,
    authenticated_root: Option<(&Path, ContentHash)>,
) -> Result<ResolvedVmGuestAssets, LifecycleApiError> {
    let arch_default = config.guest_assets.get(&vm.arch).ok_or_else(|| {
        loop_factory_error(format!(
            "production QEMU lifecycle has no boot artifacts for {:?}",
            vm.arch
        ))
    })?;
    let node_override = config.node_guest_assets.get(&vm.id);

    let (kernel, _) = resolve_required_guest_blob(
        vm,
        "kernel",
        vm.kernel,
        node_override.and_then(|o| o.kernel.as_deref()),
        &arch_default.kernel,
        config,
        None,
    )?;
    let (root_image, authenticated_root_image_hash) = resolve_required_guest_blob(
        vm,
        "root image",
        vm.root_image,
        node_override.and_then(|o| o.root_image.as_deref()),
        &arch_default.root_image,
        config,
        authenticated_root,
    )?;
    let initrd = resolve_initrd_for_vm(vm, config, node_override)?;
    let kernel_cmdline_prefix = node_override
        .and_then(|o| o.kernel_cmdline_prefix.clone())
        .or_else(|| {
            production_kernel_cmdline_prefix(config, vm.arch, arch_default).map(ToOwned::to_owned)
        });
    let root_image_format = node_override
        .and_then(|o| o.root_image_format)
        .unwrap_or(config.root_image_format);

    Ok(ResolvedVmGuestAssets {
        kernel,
        root_image,
        initrd,
        kernel_cmdline_prefix,
        root_image_format,
        authenticated_root_image_hash,
    })
}

fn resolve_required_guest_blob(
    vm: &crucible_engine::WorldNode,
    label: &'static str,
    declared: Option<crucible_engine::ContentAddressedBlobRef>,
    explicit_override: Option<&Path>,
    arch_default_path: &Path,
    config: &ProductionVmLifecycleConfig,
    authenticated_fast_path: Option<(&Path, ContentHash)>,
) -> Result<(PathBuf, Option<ContentHash>), LifecycleApiError> {
    if let Some(path) = explicit_override {
        if let Some(expected) = declared {
            if let Some((auth_path, auth_hash)) = authenticated_fast_path
                && auth_path == path
            {
                if expected.hash() != auth_hash {
                    return Err(mismatch_error(&vm.id, label, expected, path, auth_hash));
                }
                return Ok((path.to_path_buf(), Some(auth_hash)));
            }
            let actual = hash_guest_asset_file(&vm.id, label, path)?;
            if expected.hash() != actual {
                return Err(mismatch_error(&vm.id, label, expected, path, actual));
            }
            return Ok((path.to_path_buf(), Some(actual)));
        }
        return Ok((path.to_path_buf(), None));
    }

    let Some(expected) = declared else {
        return Ok((arch_default_path.to_path_buf(), None));
    };

    if let Some((auth_path, auth_hash)) = authenticated_fast_path
        && auth_path == arch_default_path
        && auth_hash == expected.hash()
    {
        return Ok((arch_default_path.to_path_buf(), Some(auth_hash)));
    }

    match hash_guest_asset_file(&vm.id, label, arch_default_path) {
        Ok(actual) if actual == expected.hash() => {
            Ok((arch_default_path.to_path_buf(), Some(actual)))
        }
        Ok(actual) => {
            if let Some(materialized) =
                materialize_world_artifact_blob(config, expected.hash(), &vm.id, label)?
            {
                return Ok((materialized, Some(expected.hash())));
            }
            Err(mismatch_error(
                &vm.id,
                label,
                expected,
                arch_default_path,
                actual,
            ))
        }
        Err(read_error) => {
            if let Some(materialized) =
                materialize_world_artifact_blob(config, expected.hash(), &vm.id, label)?
            {
                return Ok((materialized, Some(expected.hash())));
            }
            Err(read_error)
        }
    }
}

fn resolve_initrd_for_vm(
    vm: &crucible_engine::WorldNode,
    config: &ProductionVmLifecycleConfig,
    node_override: Option<&ProductionVmNodeAssetOverrides>,
) -> Result<Option<PathBuf>, LifecycleApiError> {
    if let Some(path) = node_override.and_then(|o| o.initrd.as_deref()) {
        validate_guest_asset_reference(&vm.id, "initrd", vm.initrd, path)?;
        return Ok(Some(path.to_path_buf()));
    }

    let Some(expected) = vm.initrd else {
        return Ok(None);
    };

    if let Some(shared_path) = config.initrd.as_deref() {
        match hash_guest_asset_file(&vm.id, "initrd", shared_path) {
            Ok(actual) if actual == expected.hash() => return Ok(Some(shared_path.to_path_buf())),
            Ok(actual) => {
                if let Some(materialized) =
                    materialize_world_artifact_blob(config, expected.hash(), &vm.id, "initrd")?
                {
                    return Ok(Some(materialized));
                }
                return Err(mismatch_error(
                    &vm.id,
                    "initrd",
                    expected,
                    shared_path,
                    actual,
                ));
            }
            Err(read_error) => {
                if let Some(materialized) =
                    materialize_world_artifact_blob(config, expected.hash(), &vm.id, "initrd")?
                {
                    return Ok(Some(materialized));
                }
                return Err(read_error);
            }
        }
    }

    if let Some(materialized) =
        materialize_world_artifact_blob(config, expected.hash(), &vm.id, "initrd")?
    {
        return Ok(Some(materialized));
    }

    Err(loop_factory_error(format!(
        "QEMU node `{}` declares an initrd {} but no materialized initrd was configured",
        vm.id.name,
        expected.to_uri()
    )))
}

/// Atomically materializes a content-addressed guest asset from
/// `config.world_artifacts` into `<run_state_root>/blob-assets/<blake3>.bin`
/// with read-only `0o444` permissions, reusing an existing file only after
/// verifying its BLAKE3 digest.
fn materialize_world_artifact_blob(
    config: &ProductionVmLifecycleConfig,
    expected: ContentHash,
    node: &NodeId,
    label: &'static str,
) -> Result<Option<PathBuf>, LifecycleApiError> {
    let Some(store) = config.world_artifacts.as_deref() else {
        return Ok(None);
    };
    let blob_dir = config.run_state_root.join("blob-assets");
    let dest = blob_dir.join(format!("{}.bin", expected.to_hex()));

    if dest.exists() {
        let actual = hash_guest_asset_file(node, label, &dest)?;
        if actual != expected {
            return Err(loop_factory_error(format!(
                "cached {label} blob for production node `{}` at {} hashes to blake3:{}, expected blake3:{}",
                node.name,
                dest.display(),
                actual.to_hex(),
                expected.to_hex()
            )));
        }
        return Ok(Some(dest));
    }

    let bytes = match store.get(&expected) {
        Ok(bytes) => bytes,
        Err(crucible_engine::model::DagStoreError::NotFound { .. }) => return Ok(None),
        Err(error) => {
            return Err(loop_factory_error(format!(
                "load {label} blake3:{} for production node `{}` from World artifact store: {error}",
                expected.to_hex(),
                node.name
            )));
        }
    };
    let actual = ContentHash::from_bytes(&bytes);
    if actual != expected {
        return Err(loop_factory_error(format!(
            "World artifact store returned corrupt {label} for production node `{}`: expected blake3:{}, got blake3:{}",
            node.name,
            expected.to_hex(),
            actual.to_hex()
        )));
    }

    fs::create_dir_all(&blob_dir).map_err(|error| {
        loop_factory_error(format!(
            "create blob asset directory {}: {error}",
            blob_dir.display()
        ))
    })?;
    let mut temp = tempfile::Builder::new()
        .prefix(".blob-asset-")
        .tempfile_in(&blob_dir)
        .map_err(|error| {
            loop_factory_error(format!(
                "create temporary {label} blob in {}: {error}",
                blob_dir.display()
            ))
        })?;
    temp.write_all(&bytes).map_err(|error| {
        loop_factory_error(format!(
            "write {label} blob for production node `{}`: {error}",
            node.name
        ))
    })?;
    temp.as_file().sync_all().map_err(|error| {
        loop_factory_error(format!(
            "sync {label} blob for production node `{}`: {error}",
            node.name
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o444)).map_err(|error| {
            loop_factory_error(format!(
                "set read-only permissions on {label} blob for production node `{}`: {error}",
                node.name
            ))
        })?;
    }
    match temp.persist_noclobber(&dest) {
        Ok(_) => Ok(Some(dest)),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = hash_guest_asset_file(node, label, &dest)?;
            if existing != expected {
                return Err(loop_factory_error(format!(
                    "concurrently materialized {label} blob for production node `{}` at {} hashes to blake3:{}, expected blake3:{}",
                    node.name,
                    dest.display(),
                    existing.to_hex(),
                    expected.to_hex()
                )));
            }
            Ok(Some(dest))
        }
        Err(error) => Err(loop_factory_error(format!(
            "persist {label} blob for production node `{}` to {}: {}",
            node.name,
            dest.display(),
            error.error
        ))),
    }
}

fn hash_guest_asset_file(
    node: &NodeId,
    label: &'static str,
    path: &Path,
) -> Result<ContentHash, LifecycleApiError> {
    let file = fs::File::open(path).map_err(|error| {
        loop_factory_error(format!(
            "read {label} for production node `{}` from {}: {error}",
            node.name,
            path.display()
        ))
    })?;
    ContentHash::from_reader(file).map_err(|error| {
        loop_factory_error(format!(
            "hash {label} for production node `{}` from {}: {error}",
            node.name,
            path.display()
        ))
    })
}

fn mismatch_error(
    node: &NodeId,
    label: &'static str,
    expected: crucible_engine::ContentAddressedBlobRef,
    path: &Path,
    actual: ContentHash,
) -> LifecycleApiError {
    loop_factory_error(format!(
        "production node `{}` declares {label} {} but selected file {} hashes to blake3:{}",
        node.name,
        expected.to_uri(),
        path.display(),
        actual.to_hex()
    ))
}

/// Selects the initrd for one node (per-node override, store fallback, or shared initrd).
#[cfg(test)]
pub(super) fn selected_initrd_for_vm(
    vm: &crucible_engine::WorldNode,
    config: &ProductionVmLifecycleConfig,
) -> Result<Option<PathBuf>, LifecycleApiError> {
    resolve_initrd_for_vm(vm, config, config.node_guest_assets.get(&vm.id))
}

/// Selects a command-line prefix without crossing guest architectures.
pub(super) fn production_kernel_cmdline_prefix<'a>(
    config: &'a ProductionVmLifecycleConfig,
    architecture: VmArchitecture,
    guest_assets: &'a ProductionVmGuestAssets,
) -> Option<&'a str> {
    guest_assets.kernel_cmdline_prefix.as_deref().or_else(|| {
        (architecture == config.native_guest_architecture)
            .then_some(config.kernel_cmdline_prefix.as_deref())
            .flatten()
    })
}

fn validate_guest_asset_reference(
    node: &NodeId,
    label: &'static str,
    expected: Option<crucible_engine::ContentAddressedBlobRef>,
    path: &Path,
) -> Result<(), LifecycleApiError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let actual = hash_guest_asset_file(node, label, path)?;
    if expected.hash() != actual {
        return Err(mismatch_error(node, label, expected, path, actual));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn validate_guest_asset_references(
    vm: &crucible_engine::WorldNode,
    guest_assets: &ProductionVmGuestAssets,
) -> Result<(), LifecycleApiError> {
    validate_guest_asset_reference(&vm.id, "kernel", vm.kernel, &guest_assets.kernel)?;
    validate_guest_asset_reference(
        &vm.id,
        "root image",
        vm.root_image,
        &guest_assets.root_image,
    )
}

/// Validates declared kernel and root-image references and returns the
/// authenticated BLAKE3 digest of `root_image` in a single read.
pub(super) fn validate_guest_assets_and_hash_root(
    vm: &crucible_engine::WorldNode,
    kernel: &Path,
    root_image: &Path,
    authenticated_root_hash: Option<ContentHash>,
) -> Result<ContentHash, LifecycleApiError> {
    validate_guest_asset_reference(&vm.id, "kernel", vm.kernel, kernel)?;
    let actual = match authenticated_root_hash {
        Some(hash) => hash,
        None => hash_file(root_image).map_err(|error| {
            loop_factory_error(format!(
                "hash immutable root image for production node `{}` from {}: {error}",
                vm.id.name,
                root_image.display()
            ))
        })?,
    };
    if let Some(expected) = vm.root_image
        && expected.hash() != actual
    {
        return Err(mismatch_error(
            &vm.id,
            "root image",
            expected,
            root_image,
            actual,
        ));
    }
    Ok(actual)
}

/// Validates guest assets on hot-fork child adoption when the large immutable
/// root image has already been authenticated via its pinned disk basis.
///
/// The scenario's `ScenarioDef` identity and the source world's guest config
/// have already been authenticated before child construction. For large
/// kernels (`> IMMUTABLE_STAT_FAST_PATH_MIN_BYTES`), verifying that the kernel
/// path still resolves to a regular file avoids re-hashing tens of megabytes
/// on every fork; small kernels and any declared root-image mismatch are still
/// validated fail-closed.
#[cfg(target_os = "linux")]
pub(super) fn validate_hot_fork_guest_assets_with_authenticated_boot(
    vm: &crucible_engine::WorldNode,
    kernel: &Path,
    root_image: &Path,
    authenticated_boot_content: ContentHash,
) -> Result<ContentHash, LifecycleApiError> {
    if vm.kernel.is_some() {
        let metadata = fs::metadata(kernel).map_err(|error| {
            loop_factory_error(format!(
                "read kernel for production node `{}` from {}: {error}",
                vm.id.name,
                kernel.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(loop_factory_error(format!(
                "kernel for production node `{}` at {} is not a regular file",
                vm.id.name,
                kernel.display()
            )));
        }
        if metadata.len() <= hot_fork::disk_basis::IMMUTABLE_STAT_FAST_PATH_MIN_BYTES {
            validate_guest_asset_reference(&vm.id, "kernel", vm.kernel, kernel)?;
        }
    }
    if let Some(expected) = vm.root_image
        && expected.hash() != authenticated_boot_content
    {
        return Err(mismatch_error(
            &vm.id,
            "root image",
            expected,
            root_image,
            authenticated_boot_content,
        ));
    }
    Ok(authenticated_boot_content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crucible_engine::{
        ContentAddressedBlobRef, Plan, Properties, ReadyPoint, ScenarioDefForm, Seed,
        WhiteBoxPolicy, World, WorldNode,
    };

    fn test_node(kernel: &[u8], root_image: &[u8]) -> WorldNode {
        WorldNode {
            id: NodeId {
                name: String::from("debuggee"),
            },
            arch: VmArchitecture::X86_64,
            memory_mib: 256,
            cmdline: String::from("quiet"),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 0 },
            },
            white_box: WhiteBoxPolicy::Enabled,
            smp_vcpus: 1,
            kernel: Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
                kernel,
            ))),
            root_image: Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
                root_image,
            ))),
            initrd: None,
        }
    }

    #[test]
    fn production_assets_must_match_declared_content_references()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let kernel = directory.path().join("kernel");
        let root_image = directory.path().join("root.img");
        fs::write(&kernel, b"kernel-bytes")?;
        fs::write(&root_image, b"root-image-bytes")?;
        let assets = ProductionVmGuestAssets {
            kernel,
            root_image,
            kernel_cmdline_prefix: None,
        };

        let matching = test_node(b"kernel-bytes", b"root-image-bytes");
        validate_guest_asset_references(&matching, &assets)?;

        let mismatched = test_node(b"different-kernel", b"root-image-bytes");
        let error = validate_guest_asset_references(&mismatched, &assets)
            .err()
            .ok_or("mismatched kernel reference unexpectedly passed")?;
        assert!(error.to_string().contains("declares kernel blake3:"));
        assert!(error.to_string().contains("hashes to blake3:"));
        Ok(())
    }

    #[test]
    fn portable_projection_selects_and_validates_exact_guest_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let kernel = directory.path().join("kernel");
        let root_image = directory.path().join("root.img");
        let initrd = directory.path().join("initrd");
        fs::write(&kernel, b"kernel-bytes")?;
        fs::write(&root_image, b"root-image-bytes")?;
        fs::write(&initrd, b"initrd-bytes")?;

        let mut node = test_node(b"kernel-bytes", b"root-image-bytes");
        node.initrd = Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            b"initrd-bytes",
        )));
        let world = World::from_nodes(vec![node])?;
        let scenario = ScenarioDefForm::from_components(
            &world,
            &Plan::empty(),
            &Properties::empty(),
            Seed::from_u64(1),
        )?;
        let config = ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            &kernel,
            &root_image,
            directory.path().join("run"),
        )
        .with_initrd(&initrd)
        .with_root_image_format(QemuRootImageFormat::Raw);
        let selected = config.portable_replay_asset_paths(&scenario)?;

        assert_eq!(selected.root_image_format(), QemuRootImageFormat::Raw);
        assert_eq!(selected.initrd(), Some(initrd.as_path()));
        assert_eq!(selected.guest_assets().len(), 1);
        assert_eq!(selected.guest_assets()[0].kernel(), kernel.as_path());
        assert_eq!(
            selected.guest_assets()[0].root_image(),
            root_image.as_path()
        );

        fs::write(&initrd, b"changed-initrd")?;
        assert!(config.portable_replay_asset_paths(&scenario).is_err());
        Ok(())
    }

    #[test]
    fn initrd_is_selected_only_for_nodes_that_bind_its_content()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let kernel = directory.path().join("kernel");
        let root_image = directory.path().join("root.img");
        let initrd = directory.path().join("initrd");
        fs::write(&kernel, b"kernel-bytes")?;
        fs::write(&root_image, b"root-image-bytes")?;
        fs::write(&initrd, b"shared-initrd")?;

        let mut bound = test_node(b"kernel-bytes", b"root-image-bytes");
        bound.id.name = String::from("bound");
        bound.initrd = Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            b"shared-initrd",
        )));
        let mut unbound = test_node(b"kernel-bytes", b"root-image-bytes");
        unbound.id.name = String::from("unbound");

        let config = ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            &kernel,
            &root_image,
            directory.path().join("run"),
        )
        .with_initrd(&initrd);
        assert_eq!(
            selected_initrd_for_vm(&bound, &config)?,
            Some(initrd.clone())
        );
        assert_eq!(selected_initrd_for_vm(&unbound, &config)?, None);

        let world = World::from_nodes(vec![bound, unbound])?;
        let scenario = ScenarioDefForm::from_components(
            &world,
            &Plan::empty(),
            &Properties::empty(),
            Seed::from_u64(2),
        )?;
        let selected = config.portable_replay_asset_paths(&scenario)?;
        assert_eq!(selected.initrd(), Some(initrd.as_path()));
        assert!(selected.node_guest_assets().is_empty());
        Ok(())
    }

    #[test]
    fn different_per_node_initrd_identities_fail_closed() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let kernel = directory.path().join("kernel");
        let root_image = directory.path().join("root.img");
        let initrd = directory.path().join("initrd");
        fs::write(&kernel, b"kernel-bytes")?;
        fs::write(&root_image, b"root-image-bytes")?;
        fs::write(&initrd, b"first-initrd")?;

        let mut first = test_node(b"kernel-bytes", b"root-image-bytes");
        first.id.name = String::from("first");
        first.initrd = Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            b"first-initrd",
        )));
        let mut second = test_node(b"kernel-bytes", b"root-image-bytes");
        second.id.name = String::from("second");
        second.initrd = Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            b"second-initrd",
        )));

        let config = ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            &kernel,
            &root_image,
            directory.path().join("run"),
        )
        .with_initrd(&initrd);
        assert_eq!(
            selected_initrd_for_vm(&first, &config)?,
            Some(initrd.clone())
        );
        let error = selected_initrd_for_vm(&second, &config)
            .err()
            .ok_or("different node initrd unexpectedly selected")?;
        assert!(
            error
                .to_string()
                .contains("production node `second` declares initrd")
        );

        let world = World::from_nodes(vec![first, second])?;
        let scenario = ScenarioDefForm::from_components(
            &world,
            &Plan::empty(),
            &Properties::empty(),
            Seed::from_u64(3),
        )?;
        assert!(config.portable_replay_asset_paths(&scenario).is_err());
        Ok(())
    }

    #[test]
    fn single_pass_and_hot_fork_asset_validation_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let kernel = directory.path().join("kernel");
        let root_image = directory.path().join("root.img");
        fs::write(&kernel, b"kernel-bytes")?;
        fs::write(&root_image, b"root-image-bytes")?;

        let matching = test_node(b"kernel-bytes", b"root-image-bytes");
        let expected_root = ContentHash::from_bytes(b"root-image-bytes");
        assert_eq!(
            validate_guest_assets_and_hash_root(&matching, &kernel, &root_image, None)?,
            expected_root
        );

        let wrong_root = test_node(b"kernel-bytes", b"different-root");
        let error = validate_guest_assets_and_hash_root(&wrong_root, &kernel, &root_image, None)
            .err()
            .ok_or("mismatched root image unexpectedly passed single-pass check")?;
        assert!(error.to_string().contains("declares root image blake3:"));

        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &matching,
                    &kernel,
                    &root_image,
                    expected_root
                )?,
                expected_root
            );
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &wrong_root,
                    &kernel,
                    &root_image,
                    expected_root
                )
                .is_err()
            );
            let wrong_small_kernel = test_node(b"different-kernel", b"root-image-bytes");
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &wrong_small_kernel,
                    &kernel,
                    &root_image,
                    expected_root
                )
                .is_err()
            );

            // Missing or non-regular kernel must always fail closed.
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &matching,
                    directory.path(),
                    &root_image,
                    expected_root
                )
                .is_err()
            );
            let missing_kernel = directory.path().join("missing-kernel");
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &matching,
                    &missing_kernel,
                    &root_image,
                    expected_root
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn per_node_overrides_resolve_independently_and_reject_unknown_nodes()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let default_kernel = directory.path().join("default-kernel");
        let default_root = directory.path().join("default-root.img");
        let node_b_kernel = directory.path().join("node-b-kernel");
        let node_b_root = directory.path().join("node-b-root.img");
        let node_b_initrd = directory.path().join("node-b-initrd.img");
        fs::write(&default_kernel, b"default-kernel")?;
        fs::write(&default_root, b"default-root")?;
        fs::write(&node_b_kernel, b"node-b-kernel")?;
        fs::write(&node_b_root, b"node-b-root")?;
        fs::write(&node_b_initrd, b"node-b-initrd")?;

        let mut node_a = test_node(b"default-kernel", b"default-root");
        node_a.id.name = String::from("alpha");
        let mut node_b = test_node(b"node-b-kernel", b"node-b-root");
        node_b.id.name = String::from("beta");
        node_b.initrd = Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            b"node-b-initrd",
        )));

        let world = World::from_nodes(vec![node_a.clone(), node_b.clone()])?;
        let scenario = ScenarioDefForm::from_components(
            &world,
            &Plan::empty(),
            &Properties::empty(),
            Seed::from_u64(42),
        )?;

        let config = ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            &default_kernel,
            &default_root,
            directory.path().join("run"),
        )
        .with_node_kernel(node_b.id.clone(), &node_b_kernel)
        .with_node_root_image(node_b.id.clone(), &node_b_root)
        .with_node_initrd(node_b.id.clone(), &node_b_initrd);

        let resolved_a = resolve_guest_assets_for_vm(&node_a, &config)?;
        assert_eq!(resolved_a.kernel, default_kernel);
        assert_eq!(resolved_a.root_image, default_root);
        assert_eq!(resolved_a.initrd, None);

        let resolved_b = resolve_guest_assets_for_vm(&node_b, &config)?;
        assert_eq!(resolved_b.kernel, node_b_kernel);
        assert_eq!(resolved_b.root_image, node_b_root);
        assert_eq!(resolved_b.initrd.as_deref(), Some(node_b_initrd.as_path()));

        let portable = config.portable_replay_asset_paths(&scenario)?;
        assert_eq!(portable.node_guest_assets().len(), 1);
        assert_eq!(portable.node_guest_assets()[0].node(), &node_b.id);
        assert_eq!(
            portable.node_guest_assets()[0].kernel(),
            Some(node_b_kernel.as_path())
        );
        assert_eq!(
            portable.node_guest_assets()[0].root_image(),
            Some(node_b_root.as_path())
        );
        assert_eq!(
            portable.node_guest_assets()[0].initrd(),
            Some(node_b_initrd.as_path())
        );

        // Unknown NodeId key must fail closed.
        let typo_config = config.clone().with_node_root_image(
            NodeId {
                name: String::from("ghost"),
            },
            &node_b_root,
        );
        let error = typo_config
            .portable_replay_asset_paths(&scenario)
            .err()
            .ok_or("unknown per-node override unexpectedly passed")?;
        assert!(error.to_string().contains("unknown VM node `ghost`"));

        // Mismatched per-node override hash must fail closed even if arch default matches.
        let mismatched = ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            &default_kernel,
            &default_root,
            directory.path().join("run"),
        )
        .with_node_root_image(node_a.id.clone(), &node_b_root);
        assert!(resolve_guest_assets_for_vm(&node_a, &mismatched).is_err());
        Ok(())
    }

    #[test]
    fn world_artifacts_store_fallback_materializes_read_only_blobs_and_reuses_them()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir()?;
        let default_kernel = directory.path().join("default-kernel");
        let default_root = directory.path().join("default-root.img");
        fs::write(&default_kernel, b"default-kernel")?;
        fs::write(&default_root, b"default-root")?;

        let store = Arc::new(crucible_engine::MemoryDagStore::new());
        let custom_root_bytes = b"store-backed-custom-root-image";
        let custom_initrd_bytes = b"store-backed-custom-initrd";
        let custom_root_hash = store.put(custom_root_bytes)?;
        let custom_initrd_hash = store.put(custom_initrd_bytes)?;

        let mut node = test_node(b"default-kernel", custom_root_bytes);
        node.id.name = String::from("db");
        node.initrd = Some(ContentAddressedBlobRef::from_hash(custom_initrd_hash));

        let run_root = directory.path().join("run-state");
        let config = ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            &default_kernel,
            &default_root,
            &run_root,
        )
        .with_world_artifacts(store);

        let first = resolve_guest_assets_for_vm(&node, &config)?;
        let expected_root_path = run_root
            .join("blob-assets")
            .join(format!("{}.bin", custom_root_hash.to_hex()));
        let expected_initrd_path = run_root
            .join("blob-assets")
            .join(format!("{}.bin", custom_initrd_hash.to_hex()));
        assert_eq!(first.kernel, default_kernel);
        assert_eq!(first.root_image, expected_root_path);
        assert_eq!(
            first.initrd.as_deref(),
            Some(expected_initrd_path.as_path())
        );
        assert_eq!(fs::read(&expected_root_path)?, custom_root_bytes);
        assert_eq!(fs::read(&expected_initrd_path)?, custom_initrd_bytes);
        assert_eq!(
            fs::metadata(&expected_root_path)?.permissions().mode() & 0o777,
            0o444
        );
        assert_eq!(
            fs::metadata(&expected_initrd_path)?.permissions().mode() & 0o777,
            0o444
        );

        // Second resolution reuses the existing read-only blob after hash check.
        let second = resolve_guest_assets_for_vm(&node, &config)?;
        assert_eq!(first, second);
        Ok(())
    }
}
