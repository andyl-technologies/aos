//! Content-addressed VM launch artifacts and static VM launch configuration.

use crucible_engine::ContentHash;

use super::device_topology::{QEMU_PCI_BUS, QEMU_ROOT_PCI_ADDRESS};
use super::helpers::{
    content_hash_hex, validate_guest_artifact_path, validate_launch_text,
    validate_overlay_file_name,
};
use super::*;

/// An immutable launch artifact resolved from a content-addressed world entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuLaunchArtifact {
    content_hash: ContentHash,
    path: String,
}

impl QemuLaunchArtifact {
    /// Builds an immutable launch artifact from its content hash and AOS store path.
    #[must_use]
    pub fn new(content_hash: ContentHash, path: impl Into<String>) -> Self {
        Self {
            content_hash,
            path: path.into(),
        }
    }

    /// Returns the artifact's content hash.
    #[must_use]
    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the materialized AOS store path passed to QEMU.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    fn validate(&self, field: &'static str) -> Result<(), QemuLaunchCommandError> {
        validate_guest_artifact_path(field, &self.path)
    }
}

/// VM launch inputs derived from one static `World` VM node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuVmLaunchConfig {
    node_id: String,
    kernel: Option<QemuLaunchArtifact>,
    pub(super) root_image: Option<QemuLaunchArtifact>,
    firmware: Option<QemuLaunchArtifact>,
    initrd: Option<QemuLaunchArtifact>,
    root_image_format: QemuRootImageFormat,
    root_overlay_file_name: String,
    root_overlay_absolute_path: Option<std::path::PathBuf>,
    pub(super) crucible_shmem_block: Option<CrucibleShmemBlockDevice>,
    pub(super) crucible_shmem_9p: Option<CrucibleShmem9pDevice>,
    pub(super) crucible_shmem_network: Option<CrucibleShmemNetworkDevice>,
    pub(super) crucible_accelerator: Option<CrucibleAcceleratorDevice>,
}

impl QemuVmLaunchConfig {
    /// Builds a VM launch config from content-addressed kernel and root-image inputs.
    #[must_use]
    pub fn new(
        node_id: impl Into<String>,
        kernel: QemuLaunchArtifact,
        root_image: QemuLaunchArtifact,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            kernel: Some(kernel),
            root_image: Some(root_image),
            firmware: None,
            initrd: None,
            root_image_format: QemuRootImageFormat::Qcow2,
            root_overlay_file_name: DEFAULT_ROOT_OVERLAY_FILE_NAME.to_owned(),
            root_overlay_absolute_path: None,
            crucible_shmem_block: None,
            crucible_shmem_9p: None,
            crucible_shmem_network: None,
            crucible_accelerator: None,
        }
    }

    /// Builds a diskless VM launch config that boots firmware, kernel, and initrd.
    ///
    /// A diskless launch attaches no block device, so a guest that would probe a
    /// virtio-blk root disk during boot never issues block I/O that a runner
    /// without a host block-I/O runtime cannot service.
    #[must_use]
    pub(crate) fn new_diskless(
        node_id: impl Into<String>,
        kernel: QemuLaunchArtifact,
        firmware: QemuLaunchArtifact,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            kernel: Some(kernel),
            root_image: None,
            firmware: Some(firmware),
            initrd: None,
            root_image_format: QemuRootImageFormat::Qcow2,
            root_overlay_file_name: DEFAULT_ROOT_OVERLAY_FILE_NAME.to_owned(),
            root_overlay_absolute_path: None,
            crucible_shmem_block: None,
            crucible_shmem_9p: None,
            crucible_shmem_network: None,
            crucible_accelerator: None,
        }
    }

    /// Builds a firmware-only VM launch config with no direct kernel payload.
    ///
    /// Firmware selects and boots attached devices using their ordinary QEMU
    /// front-ends. This is useful for boot-path validation where `-kernel` would
    /// bypass firmware disk discovery.
    #[must_use]
    pub fn new_firmware_boot(node_id: impl Into<String>, firmware: QemuLaunchArtifact) -> Self {
        Self {
            node_id: node_id.into(),
            kernel: None,
            root_image: None,
            firmware: Some(firmware),
            initrd: None,
            root_image_format: QemuRootImageFormat::Qcow2,
            root_overlay_file_name: DEFAULT_ROOT_OVERLAY_FILE_NAME.to_owned(),
            root_overlay_absolute_path: None,
            crucible_shmem_block: None,
            crucible_shmem_9p: None,
            crucible_shmem_network: None,
            crucible_accelerator: None,
        }
    }

    /// Returns a config with a content-addressed initrd.
    #[must_use]
    pub fn with_initrd(mut self, initrd: QemuLaunchArtifact) -> Self {
        self.initrd = Some(initrd);
        self
    }

    /// Returns a config with the declared immutable root-image format.
    #[must_use]
    pub const fn with_root_image_format(mut self, format: QemuRootImageFormat) -> Self {
        self.root_image_format = format;
        self
    }

    /// Names the exact generation root-overlay path in QEMU's block graph.
    ///
    /// The logical launch hash remains independent of run-directory placement;
    /// the guarded spawn and native block seal authenticate the physical path.
    #[must_use]
    pub fn with_root_overlay_absolute_path(mut self, path: std::path::PathBuf) -> Self {
        self.root_overlay_absolute_path = Some(path);
        self
    }

    /// Returns a config that attaches a crucible-shmem virtio-blk device.
    ///
    /// The device is opened through the typed `-blockdev
    /// driver=crucible-shmem` interface and backed by the host I/O sub-node over
    /// the `SLOT_BLK_IO` shared-memory rings. A config without one emits
    /// byte-identical argv.
    #[must_use]
    pub(crate) fn with_crucible_shmem_block(mut self, device: CrucibleShmemBlockDevice) -> Self {
        self.crucible_shmem_block = Some(device);
        self
    }

    /// Returns the attached crucible-shmem block device, if any.
    #[must_use]
    pub const fn crucible_shmem_block(&self) -> Option<&CrucibleShmemBlockDevice> {
        self.crucible_shmem_block.as_ref()
    }

    /// Returns a config that attaches a crucible-shmem virtio-9p device.
    ///
    /// The device is a stock virtio-9p front-end whose PDUs the carried QEMU
    /// patch forwards to the host 9p servicer over the `SLOT_9P_IO` shared-memory
    /// rings. A config without one emits byte-identical argv.
    #[must_use]
    pub(crate) fn with_crucible_shmem_9p(mut self, device: CrucibleShmem9pDevice) -> Self {
        self.crucible_shmem_9p = Some(device);
        self
    }

    /// Returns the attached crucible-shmem 9p device, if any.
    #[must_use]
    pub const fn crucible_shmem_9p(&self) -> Option<&CrucibleShmem9pDevice> {
        self.crucible_shmem_9p.as_ref()
    }

    /// Returns a config that attaches a hostless Crucible virtio-net device.
    ///
    /// The loaded plugin intercepts guest TX and delivers scheduled RX through
    /// shared-memory rings. The QEMU hub port has no external backend.
    #[must_use]
    pub(crate) fn with_crucible_shmem_network(
        mut self,
        device: CrucibleShmemNetworkDevice,
    ) -> Self {
        self.crucible_shmem_network = Some(device);
        self
    }

    /// Returns the attached Crucible network device, if any.
    #[must_use]
    pub const fn crucible_shmem_network(&self) -> Option<&CrucibleShmemNetworkDevice> {
        self.crucible_shmem_network.as_ref()
    }

    /// Returns a config with a deterministic accelerator co-simulation device.
    #[must_use]
    pub(crate) fn with_crucible_accelerator(mut self, device: CrucibleAcceleratorDevice) -> Self {
        self.crucible_accelerator = Some(device);
        self
    }

    /// Returns the attached deterministic accelerator, if present.
    #[must_use]
    pub const fn crucible_accelerator(&self) -> Option<&CrucibleAcceleratorDevice> {
        self.crucible_accelerator.as_ref()
    }

    /// Returns the static scenario node identifier.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the directly loaded kernel artifact, if one is configured.
    #[must_use]
    pub const fn kernel(&self) -> Option<&QemuLaunchArtifact> {
        self.kernel.as_ref()
    }

    /// Returns the content-addressed root-image artifact, if the launch has a disk.
    #[must_use]
    pub const fn root_image(&self) -> Option<&QemuLaunchArtifact> {
        self.root_image.as_ref()
    }

    /// Returns the pinned content-addressed firmware artifact, if any.
    #[must_use]
    pub const fn firmware(&self) -> Option<&QemuLaunchArtifact> {
        self.firmware.as_ref()
    }

    /// Returns the optional content-addressed initrd artifact.
    #[must_use]
    pub const fn initrd(&self) -> Option<&QemuLaunchArtifact> {
        self.initrd.as_ref()
    }

    /// Returns canonical world-derived launch material for scenario identity.
    #[must_use]
    pub fn launch_hash_material(&self) -> String {
        let mut lines = vec![
            "crucible.qemu-vm-launch.v1".to_owned(),
            format!("node_id={}", self.node_id),
        ];
        match &self.kernel {
            Some(kernel) => {
                lines.push(format!(
                    "kernel_hash={}",
                    content_hash_hex(kernel.content_hash)
                ));
                lines.push(format!("kernel_path={}", kernel.path));
            }
            None => lines.push("kernel=firmware-boot".to_owned()),
        }
        if let Some(firmware) = &self.firmware {
            lines.push(format!(
                "firmware_hash={}",
                content_hash_hex(firmware.content_hash)
            ));
            lines.push(format!("firmware_path={}", firmware.path));
        }
        match &self.root_image {
            Some(root_image) => {
                lines.push(format!(
                    "root_image_hash={}",
                    content_hash_hex(root_image.content_hash)
                ));
                lines.push(format!("root_image_path={}", root_image.path));
                if self.root_image_format == QemuRootImageFormat::Raw {
                    lines.push("root_image_format=raw".to_owned());
                }
                lines.push("root_disk_policy=copy-on-write-overlay".to_owned());
                lines.push(format!("root_overlay_file={}", self.root_overlay_file_name));
                lines.push(format!("root_drive_id={ROOT_DRIVE_ID}"));
                lines.push(format!("root_device_id={ROOT_DEVICE_ID}"));
                lines.push("root_device_model=virtio-blk-pci".to_owned());
            }
            None => lines.push("root_disk_policy=diskless".to_owned()),
        }
        if let Some(initrd) = &self.initrd {
            lines.push(format!(
                "initrd_hash={}",
                content_hash_hex(initrd.content_hash)
            ));
            lines.push(format!("initrd_path={}", initrd.path));
        } else {
            lines.push("initrd=none".to_owned());
        }
        // Emitted only when a device is attached: a launch without one keeps a
        // byte-identical identity string, so the frozen fingerprint gates that
        // never attach a crucible-shmem device do not drift.
        if let Some(device) = &self.crucible_shmem_block {
            device.append_hash_material(&mut lines);
        }
        if let Some(device) = &self.crucible_shmem_9p {
            device.append_hash_material(&mut lines);
        }
        if let Some(device) = &self.crucible_shmem_network {
            device.append_hash_material(&mut lines);
        }
        if let Some(device) = &self.crucible_accelerator {
            device.append_hash_material(&mut lines);
        }
        lines.join("\n")
    }

    pub(super) fn qemu_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        args.extend([
            "-blockdev".to_owned(),
            format!(
                "driver=qcow2,node-name={VMSTATE_DRIVE_ID},file.driver=file,file.filename={DEFAULT_VMSTATE_FILE_NAME}"
            ),
        ]);
        if let Some(firmware) = &self.firmware {
            args.extend(["-bios".to_owned(), firmware.path.clone()]);
        }
        if let Some(kernel) = &self.kernel {
            args.extend(["-kernel".to_owned(), kernel.path.clone()]);
        }
        if let Some(root_image) = &self.root_image {
            let root_overlay = self.root_overlay_absolute_path.as_ref().map_or_else(
                || self.root_overlay_file_name.clone(),
                |path| path.to_string_lossy().into_owned(),
            );
            args.extend([
                "-drive".to_owned(),
                format!(
                    "id={ROOT_DRIVE_ID},node-name={ROOT_OVERLAY_NODE_NAME},file={},backing.driver={},backing.file.driver=file,backing.file.filename={},if=none,format=qcow2,cache=none,aio=threads,discard=unmap",
                    root_overlay,
                    self.root_image_format.qemu_driver(),
                    root_image.path
                ),
                "-device".to_owned(),
                format!(
                    "virtio-blk-pci,drive={ROOT_DRIVE_ID},id={ROOT_DEVICE_ID},bus={QEMU_PCI_BUS},addr={QEMU_ROOT_PCI_ADDRESS}"
                ),
            ]);
        }
        if let Some(initrd) = &self.initrd {
            args.extend(["-initrd".to_owned(), initrd.path.clone()]);
        }
        if let Some(device) = &self.crucible_shmem_block {
            device.append_qemu_args(&mut args);
        }
        if let Some(device) = &self.crucible_shmem_9p {
            device.append_qemu_args(&mut args);
        }
        if let Some(device) = &self.crucible_shmem_network {
            device.append_qemu_args(&mut args);
        }
        if let Some(device) = &self.crucible_accelerator {
            device.append_qemu_args(&mut args);
        }
        args
    }

    pub(super) fn validate(&self) -> Result<(), QemuLaunchCommandError> {
        validate_launch_text("node_id", &self.node_id)?;
        if let Some(kernel) = &self.kernel {
            kernel.validate("kernel_path")?;
        }
        if let Some(firmware) = &self.firmware {
            firmware.validate("firmware_path")?;
        }
        if let Some(root_image) = &self.root_image {
            root_image.validate("root_image_path")?;
            validate_overlay_file_name(&self.root_overlay_file_name)?;
            if let Some(path) = &self.root_overlay_absolute_path {
                let text = path.to_string_lossy();
                if !path.is_absolute()
                    || path.file_name().and_then(std::ffi::OsStr::to_str)
                        != Some(self.root_overlay_file_name.as_str())
                    || text.contains(',')
                    || text.contains('\n')
                    || text.contains('\0')
                {
                    return Err(QemuLaunchCommandError::InvalidOverlayFileName {
                        file_name: text.into_owned(),
                    });
                }
            }
        }
        if let Some(initrd) = &self.initrd {
            if self.kernel.is_none() {
                return Err(QemuLaunchCommandError::InitrdWithoutKernel);
            }
            initrd.validate("initrd_path")?;
        }
        if let Some(device) = &self.crucible_shmem_block {
            device.validate()?;
        }
        if let Some(device) = &self.crucible_shmem_9p {
            device.validate()?;
        }
        if let Some(device) = &self.crucible_shmem_network {
            device.validate()?;
        }
        if let Some(device) = &self.crucible_accelerator {
            device.validate()?;
        }
        Ok(())
    }
}
