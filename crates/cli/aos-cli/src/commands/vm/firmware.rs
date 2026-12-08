//! UEFI firmware discovery and per-VM variable store initialization.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::cli::VmRunArgs;

use super::{VmArchitecture, canonical_regular_file, set_private_file_permissions};

fn resolve_firmware(
    explicit: Option<&Path>,
    variable: &str,
    candidates: &[&str],
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return canonical_regular_file(path, "firmware");
    }
    for candidate in candidates {
        let path = Path::new(candidate);
        if path.is_file() {
            return canonical_regular_file(path, "firmware");
        }
    }
    bail!(
        "could not find UEFI firmware; set {variable} or pass the corresponding --firmware option"
    )
}

pub(super) fn resolve_firmware_code(
    args: &VmRunArgs,
    architecture: VmArchitecture,
) -> Result<PathBuf> {
    let candidates = match architecture {
        VmArchitecture::X86_64 => &[
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/edk2/x64/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        ][..],
        VmArchitecture::Aarch64 => &[
            "/usr/share/AAVMF/AAVMF_CODE.fd",
            "/usr/share/edk2/aarch64/AAVMF_CODE.fd",
            "/usr/share/edk2/armvirt/AAVMF_CODE.fd",
        ][..],
    };

    resolve_firmware(args.firmware_code.as_deref(), "AOS_OVMF_CODE", candidates)
}

pub(super) fn resolve_firmware_vars_template(
    args: &VmRunArgs,
    architecture: VmArchitecture,
) -> Result<Option<PathBuf>> {
    if architecture == VmArchitecture::Aarch64 {
        return args
            .firmware_vars
            .as_deref()
            .map(|path| canonical_regular_file(path, "firmware variable template"))
            .transpose();
    }

    resolve_firmware(
        args.firmware_vars.as_deref(),
        "AOS_OVMF_VARS",
        &[
            "/usr/share/OVMF/OVMF_VARS.fd",
            "/usr/share/edk2/x64/OVMF_VARS.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ],
    )
    .map(Some)
}

pub(super) fn prepare_firmware_vars(template: Option<&Path>, destination: &Path) -> Result<()> {
    if !destination.exists() {
        if let Some(template) = template {
            fs::copy(template, destination).with_context(|| {
                format!(
                    "copying {} to {}",
                    template.display(),
                    destination.display()
                )
            })?;
        } else {
            // QEMU accepts an empty JSON variable store and fills it on exit.
            // Create it ourselves so private permissions are in place before
            // the emulator opens the persistent state.
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)
                .with_context(|| {
                    format!(
                        "creating empty firmware variable state {}",
                        destination.display()
                    )
                })?;
        }
    }

    set_private_file_permissions(destination)
}
