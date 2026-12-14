//! Checked block-storage resource providers.
//!
//! Native invocation handlers own exact device inspection and mutation through
//! retained cryptsetup, util-linux, systemd, and OpenZFS executables. Pool imports
//! and dataset mounts are removable leases; committed disk layouts retain their
//! durable provenance until an explicit factory reset.

#![forbid(unsafe_code)]

pub mod boot_transaction_storage;
pub mod multicall;
pub mod native_provisioning_marker;
pub mod native_storage_format;
pub mod native_storage_provisioning;
pub mod process;
pub mod zfs_maintenance;
pub mod zfs_memory;
mod zfs_report;

pub mod native_cryptsetup;
pub mod native_state;

pub mod native_zfs_dataset;
pub mod native_zfs_pool;

use std::fs;
use std::path::{Component, Path};

use anyhow::{Context as _, Result, ensure};

/// GPT partition type GUID identifying the AOS one-time provisioning marker.
pub(crate) const PROVISIONING_MARKER_TYPE_GUID: &str = "163bea60-58c7-46e7-b69a-6846a5a688af";

/// Reads UTF-8 text from a `/proc` or `/sys` pseudofile within a strict byte bound.
pub(crate) fn read_bounded_proc_or_sys_text(path: &Path, max_bytes: usize) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let bytes = aos_fs::read_bounded(&mut file, max_bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    String::from_utf8(bytes).with_context(|| format!("decoding {}", path.display()))
}

/// Resolves the parent whole-disk `/dev/<name>` for a normalized root partition path.
pub(crate) fn resolve_root_disk(
    lsblk: &Path,
    root_device: &str,
    remaining_millis: u64,
) -> Result<String> {
    let path = Path::new(root_device);
    ensure!(
        path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "root storage device path is not an absolute normalized path"
    );
    let canonical = fs::canonicalize(path).context("resolving root device")?;
    let canonical_str = canonical
        .to_str()
        .context("root-device path is not valid UTF-8")?;
    let output = process::run_native(
        lsblk,
        &["-ndo", "PKNAME", "--", canonical_str],
        remaining_millis,
    )?;
    ensure!(
        output.status.success(),
        "lsblk could not identify the root disk"
    );
    let parent = String::from_utf8(output.stdout).context("decoding lsblk root-disk output")?;
    let parent = parent.trim();
    ensure!(
        !parent.is_empty()
            && parent
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "lsblk returned an invalid root-disk name"
    );
    Ok(format!("/dev/{parent}"))
}
