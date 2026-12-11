//! Architecture-specific guest boot assets and content-reference validation.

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

/// Read-only exact guest deployment selected for a portable replay capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionVmPortableReplayAssetPaths {
    guest_assets: Vec<ProductionVmPortableReplayGuestAssetPaths>,
    initrd: Option<PathBuf>,
    root_image_format: QemuRootImageFormat,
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
    /// Returns [`LifecycleApiError`] when an architecture has no configured
    /// assets or an authored kernel, root-image, or initrd reference differs
    /// from the selected file.
    pub fn portable_replay_asset_paths(
        &self,
        scenario: &crucible_engine::ScenarioDefForm,
    ) -> Result<ProductionVmPortableReplayAssetPaths, LifecycleApiError> {
        let mut selected = std::collections::BTreeMap::new();
        let mut selected_initrd = None;
        for vm in scenario.world().vm_nodes() {
            let assets = self.guest_assets.get(&vm.arch).ok_or_else(|| {
                loop_factory_error(format!(
                    "production QEMU lifecycle has no boot artifacts for {:?}",
                    vm.arch
                ))
            })?;
            validate_guest_asset_references(vm, assets)?;
            if let Some(path) = selected_initrd_for_vm(vm, self)? {
                selected_initrd = Some(path.to_path_buf());
            }
            selected
                .entry(vm.arch)
                .or_insert_with(|| ProductionVmPortableReplayGuestAssetPaths {
                    architecture: vm.arch,
                    kernel: assets.kernel.clone(),
                    root_image: assets.root_image.clone(),
                    kernel_cmdline_prefix: production_kernel_cmdline_prefix(self, vm.arch, assets)
                        .map(ToOwned::to_owned),
                });
        }
        Ok(ProductionVmPortableReplayAssetPaths {
            guest_assets: selected.into_values().collect(),
            initrd: selected_initrd,
            root_image_format: self.root_image_format,
        })
    }
}

/// Selects the shared initrd only for a node that binds it by content hash.
pub(super) fn selected_initrd_for_vm<'a>(
    vm: &crucible_engine::WorldNode,
    config: &'a ProductionVmLifecycleConfig,
) -> Result<Option<&'a Path>, LifecycleApiError> {
    let Some(expected) = vm.initrd else {
        return Ok(None);
    };
    let path = config.initrd.as_deref().ok_or_else(|| {
        loop_factory_error(format!(
            "QEMU node `{}` declares an initrd but no materialized initrd was configured",
            vm.id.name
        ))
    })?;
    validate_guest_asset_reference(&vm.id, "initrd", Some(expected), path)?;
    Ok(Some(path))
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
    let file = fs::File::open(path).map_err(|error| {
        loop_factory_error(format!(
            "read {label} for production node `{}` from {}: {error}",
            node.name,
            path.display()
        ))
    })?;
    let actual = ContentHash::from_reader(file).map_err(|error| {
        loop_factory_error(format!(
            "hash {label} for production node `{}` from {}: {error}",
            node.name,
            path.display()
        ))
    })?;
    if expected.hash() != actual {
        return Err(loop_factory_error(format!(
            "production node `{}` declares {label} {} but selected file {} hashes to blake3:{}",
            node.name,
            expected.to_uri(),
            path.display(),
            actual.to_hex()
        )));
    }
    Ok(())
}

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
/// authenticated BLAKE3 digest of `guest_assets.root_image` in a single read.
pub(super) fn validate_guest_assets_and_hash_root(
    vm: &crucible_engine::WorldNode,
    guest_assets: &ProductionVmGuestAssets,
) -> Result<ContentHash, LifecycleApiError> {
    validate_guest_asset_reference(&vm.id, "kernel", vm.kernel, &guest_assets.kernel)?;
    let actual = hash_file(&guest_assets.root_image).map_err(|error| {
        loop_factory_error(format!(
            "hash immutable root image for production node `{}` from {}: {error}",
            vm.id.name,
            guest_assets.root_image.display()
        ))
    })?;
    if let Some(expected) = vm.root_image
        && expected.hash() != actual
    {
        return Err(loop_factory_error(format!(
            "production node `{}` declares root image {} but selected file {} hashes to blake3:{}",
            vm.id.name,
            expected.to_uri(),
            guest_assets.root_image.display(),
            actual.to_hex()
        )));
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
    guest_assets: &ProductionVmGuestAssets,
    authenticated_boot_content: ContentHash,
) -> Result<ContentHash, LifecycleApiError> {
    if vm.kernel.is_some() {
        let metadata = fs::metadata(&guest_assets.kernel).map_err(|error| {
            loop_factory_error(format!(
                "read kernel for production node `{}` from {}: {error}",
                vm.id.name,
                guest_assets.kernel.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(loop_factory_error(format!(
                "kernel for production node `{}` at {} is not a regular file",
                vm.id.name,
                guest_assets.kernel.display()
            )));
        }
        if metadata.len() <= hot_fork::disk_basis::IMMUTABLE_STAT_FAST_PATH_MIN_BYTES {
            validate_guest_asset_reference(&vm.id, "kernel", vm.kernel, &guest_assets.kernel)?;
        }
    }
    if let Some(expected) = vm.root_image
        && expected.hash() != authenticated_boot_content
    {
        return Err(loop_factory_error(format!(
            "production node `{}` declares root image {} but selected file {} hashes to blake3:{}",
            vm.id.name,
            expected.to_uri(),
            guest_assets.root_image.display(),
            authenticated_boot_content.to_hex()
        )));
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
            Some(initrd.as_path())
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
            Some(initrd.as_path())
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
        let assets = ProductionVmGuestAssets {
            kernel: kernel.clone(),
            root_image: root_image.clone(),
            kernel_cmdline_prefix: None,
        };

        let matching = test_node(b"kernel-bytes", b"root-image-bytes");
        let expected_root = ContentHash::from_bytes(b"root-image-bytes");
        assert_eq!(
            validate_guest_assets_and_hash_root(&matching, &assets)?,
            expected_root
        );

        let wrong_root = test_node(b"kernel-bytes", b"different-root");
        let error = validate_guest_assets_and_hash_root(&wrong_root, &assets)
            .err()
            .ok_or("mismatched root image unexpectedly passed single-pass check")?;
        assert!(error.to_string().contains("declares root image blake3:"));

        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &matching,
                    &assets,
                    expected_root
                )?,
                expected_root
            );
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &wrong_root,
                    &assets,
                    expected_root
                )
                .is_err()
            );
            let wrong_small_kernel = test_node(b"different-kernel", b"root-image-bytes");
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &wrong_small_kernel,
                    &assets,
                    expected_root
                )
                .is_err()
            );

            // Missing or non-regular kernel must always fail closed.
            let dir_kernel = ProductionVmGuestAssets {
                kernel: directory.path().to_path_buf(),
                root_image: root_image.clone(),
                kernel_cmdline_prefix: None,
            };
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &matching,
                    &dir_kernel,
                    expected_root
                )
                .is_err()
            );
            let missing_kernel = ProductionVmGuestAssets {
                kernel: directory.path().join("missing-kernel"),
                root_image,
                kernel_cmdline_prefix: None,
            };
            assert!(
                validate_hot_fork_guest_assets_with_authenticated_boot(
                    &matching,
                    &missing_kernel,
                    expected_root
                )
                .is_err()
            );
        }
        Ok(())
    }
}
