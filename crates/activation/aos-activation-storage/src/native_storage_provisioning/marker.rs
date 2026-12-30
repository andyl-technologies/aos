//! Durable GPT provenance marker verification and relabel publication.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use aos_activation::provider::Deadline;

use super::repart::inspect_value;
use super::{Context, Desired, SENTINEL_TYPE_GUID, label_path};

pub(super) struct CheckedMarker {
    pub(super) device: PathBuf,
    pub(super) partition: String,
}

/// Checks the sentinel's identity independently of its globally visible label.
pub(super) fn checked_marker(
    desired: &Desired,
    context: &Context,
    device: &Path,
    disk: &str,
    deadline: Deadline,
    for_mutation: bool,
) -> Result<CheckedMarker> {
    let identity = inspect_value(
        &context.lsblk,
        &["-ndo", "PKNAME,PARTUUID,PARTTYPE", "--"],
        device,
        deadline,
    )?;
    checked_marker_with_identity(desired, device, disk, &identity, for_mutation)
}

/// Validates a sentinel device against an already-queried `PKNAME PARTUUID PARTTYPE` line.
pub(super) fn checked_marker_with_identity(
    desired: &Desired,
    device: &Path,
    disk: &str,
    identity: &str,
    for_mutation: bool,
) -> Result<CheckedMarker> {
    let metadata = fs::metadata(device)?;
    ensure!(
        metadata.file_type().is_block_device(),
        "provisioning marker is not a block device"
    );
    validate_marker_identity(identity, disk, &desired.plan.marker_uuid)?;

    if for_mutation {
        let number = metadata.rdev();
        let device_number = format!(
            "{}:{}",
            rustix::fs::major(number),
            rustix::fs::minor(number)
        );
        let mounts = aos_boot_media::mountinfo::read_current()?;
        ensure!(
            !aos_boot_media::mountinfo::is_device_mounted(&mounts, &device_number),
            "refusing to relabel a mounted provisioning marker"
        );
    }

    Ok(CheckedMarker {
        device: device.to_path_buf(),
        partition: partition_number(device)?,
    })
}

pub(super) fn validate_marker_identity(
    identity: &str,
    disk: &str,
    expected_uuid: &str,
) -> Result<()> {
    let fields = identity.split_ascii_whitespace().collect::<Vec<_>>();
    ensure!(
        fields.len() == 3,
        "provisioning marker identity is incomplete"
    );
    ensure!(
        format!("/dev/{}", fields[0]) == disk,
        "provisioning marker belongs to another disk"
    );
    ensure!(
        fields[1].eq_ignore_ascii_case(expected_uuid),
        "provisioning marker UUID differs from the admitted plan"
    );
    ensure!(
        fields[2].eq_ignore_ascii_case(SENTINEL_TYPE_GUID),
        "provisioning marker has another partition type"
    );
    Ok(())
}

/// Publishes only a sentinel name and refreshes that exact partition's udev data.
pub(super) fn publish_marker(
    context: &Context,
    marker: &CheckedMarker,
    disk: &str,
    label: &str,
    deadline: Deadline,
    mut execute: impl FnMut(&Path, &[&str], u64, &str) -> Result<()>,
) -> Result<()> {
    // The immutable root may already hold another partition on this disk.
    // A label changes no geometry, so avoid BLKRRPART while retaining GPT fsync.
    execute(
        &context.sfdisk,
        &[
            "--no-reread",
            "--no-tell-kernel",
            "--part-label",
            disk,
            &marker.partition,
            label,
        ],
        deadline.remaining_ms()?.min(5_000),
        "relabeling provisioning marker",
    )?;

    let name = marker
        .device
        .file_name()
        .and_then(|name| name.to_str())
        .context("provisioning marker lacks a device name")?;
    let sysname = format!("--sysname-match={name}");
    let device = marker
        .device
        .to_str()
        .context("provisioning marker path is not UTF-8")?;
    execute(
        &context.udevadm,
        &[
            "trigger",
            "--action=change",
            "--subsystem-match=block",
            &sysname,
            "--",
            device,
        ],
        deadline.remaining_ms()?.min(5_000),
        "refreshing provisioning marker observation",
    )
}

pub(super) fn wait_for_label(label: &str, deadline: Deadline) -> Result<PathBuf> {
    let path = label_path(label);
    let _ = writeln!(
        std::io::stderr(),
        "storage: waiting for marker label {label}"
    );
    loop {
        if path.exists() {
            let _ = writeln!(std::io::stderr(), "storage: observed marker label {label}");
            return fs::canonicalize(&path)
                .with_context(|| format!("resolving provisioning label {label}"));
        }
        ensure!(
            !deadline.is_expired(),
            "provisioning marker did not materialize"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

const MAX_SYSFS_PARTITION_BYTES: u64 = 4096;

pub(super) fn partition_number(device: &Path) -> Result<String> {
    let name = device
        .file_name()
        .context("pending marker has no device name")?;
    let path = Path::new("/sys/class/block").join(name).join("partition");
    let bytes = aos_boot_media::read_bounded_file(&path, MAX_SYSFS_PARTITION_BYTES)
        .context("reading pending marker partition number")?;
    let value = String::from_utf8(bytes).context("decoding pending marker partition number")?;
    let value = value.trim();
    ensure!(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "pending marker has an invalid partition number"
    );
    ensure!(
        value.parse::<u32>()? > 0,
        "pending marker is not a partition"
    );
    Ok(value.into())
}
