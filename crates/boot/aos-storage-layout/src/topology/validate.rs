//! Semantic validation rules for MD array members, labels, filesystems, and encryption policy.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::{ArraySpec, PartitionSpec};

use super::{Encryption, LINUX_RAID_TYPE_GUID, SYSTEM_STATE_VOLUME};

/// Longest filesystem label ext4 stores; longer labels are silently truncated
/// by `mkfs.ext4`, which would break mounting by `/dev/disk/by-label`.
const MAX_EXT4_LABEL_BYTES: usize = 16;
/// Longest filesystem label XFS stores; `mkfs.xfs` rejects longer ones.
const MAX_XFS_LABEL_BYTES: usize = 12;

/// Returns the label capacity of a supported volume filesystem.
pub(super) fn max_label_bytes(filesystem: &str) -> Option<usize> {
    match filesystem {
        "ext4" => Some(MAX_EXT4_LABEL_BYTES),
        "xfs" => Some(MAX_XFS_LABEL_BYTES),
        _ => None,
    }
}

/// Returns the filesystem a non-member partition carries.
///
/// The root-disk system-state partition is ext4 unless declared otherwise;
/// every other partition is raw unless it declares a format. Swap is a
/// format but not a volume.
pub(super) fn partition_filesystem<'a>(
    name: &str,
    partition: &'a PartitionSpec,
) -> Option<&'a str> {
    match partition.format.as_deref() {
        Some("swap") => None,
        Some(format) => Some(format),
        None if name == SYSTEM_STATE_VOLUME && partition.device.is_none() => Some("ext4"),
        None => None,
    }
}

pub(super) fn resolve_members(
    partitions: &BTreeMap<String, PartitionSpec>,
    arrays: &BTreeMap<String, ArraySpec>,
) -> Result<BTreeSet<String>> {
    let mut members = BTreeSet::new();
    for (name, array) in arrays {
        let mut seen = BTreeSet::new();
        for member in &array.members {
            if !seen.insert(member.as_str()) {
                bail!("array '{name}' lists member '{member}' more than once");
            }
            let Some(partition) = partitions.get(member) else {
                bail!("array '{name}' member '{member}' is not a declared partition");
            };
            validate_member_partition(member, partition)
                .with_context(|| format!("array '{name}'"))?;
            if !members.insert(member.clone()) {
                bail!("partition '{member}' is a member of more than one array");
            }
        }
    }
    Ok(members)
}

fn validate_member_partition(name: &str, partition: &PartitionSpec) -> Result<()> {
    if partition.format.is_some() {
        bail!(
            "member partition '{name}' must not declare a format; the array carries the filesystem"
        );
    }
    if matches!(partition.encryption.as_deref(), Some("tpm2")) {
        bail!("member partition '{name}' must not declare encryption; encrypt the array instead");
    }
    let lower = partition.partition_type.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "linux-generic" | "linux-raid" | LINUX_RAID_TYPE_GUID
    ) {
        bail!(
            "member partition '{name}' has type '{}', expected linux-generic or linux-raid",
            partition.partition_type
        );
    }
    Ok(())
}

/// The system-state volume is either the root-disk `var` partition or the
/// `var` array that contains it. A `var` array without the root-disk member
/// would leave a second, unrelated ext4 `var` on the boot disk.
pub(super) fn validate_system_state_placement(
    partitions: &BTreeMap<String, PartitionSpec>,
    arrays: &BTreeMap<String, ArraySpec>,
    members: &BTreeSet<String>,
) -> Result<()> {
    let Some(var) = partitions.get(SYSTEM_STATE_VOLUME) else {
        bail!("storage plan must declare the '{SYSTEM_STATE_VOLUME}' partition on the root disk");
    };
    if var.device.is_some() || var.label != SYSTEM_STATE_VOLUME {
        bail!("the '{SYSTEM_STATE_VOLUME}' partition must keep label 'var' on the root disk");
    }
    match arrays.get(SYSTEM_STATE_VOLUME) {
        Some(array) => {
            if !array
                .members
                .iter()
                .any(|member| member == SYSTEM_STATE_VOLUME)
            {
                bail!(
                    "array '{SYSTEM_STATE_VOLUME}' must include the root-disk '{SYSTEM_STATE_VOLUME}' partition as a member"
                );
            }
        }
        None => {
            if members.contains(SYSTEM_STATE_VOLUME) {
                bail!(
                    "the '{SYSTEM_STATE_VOLUME}' partition may only be a member of the '{SYSTEM_STATE_VOLUME}' array"
                );
            }
        }
    }
    Ok(())
}

/// The array name doubles as its filesystem label, so the filesystem's label
/// capacity bounds it; a raw array only needs an md-safe name.
pub(super) fn validate_array_name(
    name: &str,
    format: Option<&str>,
    partition_labels: &BTreeSet<&str>,
) -> Result<()> {
    let limit = format
        .and_then(max_label_bytes)
        .unwrap_or(MAX_EXT4_LABEL_BYTES);
    if name.is_empty()
        || name.len() > limit
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("array name '{name}' must be 1-{limit} ASCII letters, digits, '.', '_' or '-'");
    }
    if partition_labels.contains(name) {
        bail!(
            "array name '{name}' collides with a partition label; both would claim /dev/disk/by-label/{name}"
        );
    }
    Ok(())
}

pub(super) fn validate_level(name: &str, level: &str, member_count: usize) -> Result<()> {
    let minimum = match level {
        "raid0" | "raid1" => 2,
        "raid10" | "raid5" => 3,
        "raid6" => 4,
        other => bail!("array '{name}' has unsupported level '{other}'"),
    };
    if member_count < minimum {
        bail!(
            "array '{name}' level {level} needs at least {minimum} members, found {member_count}"
        );
    }
    Ok(())
}

/// The system-state array is ext4 only: every unit on the boot path, from
/// the seal step to recovery, formats and repairs `/var` as ext4.
pub(super) fn validate_array_filesystem(name: &str, array: &ArraySpec) -> Result<Option<String>> {
    match array.format.as_deref() {
        Some("ext4") => Ok(Some("ext4".into())),
        Some("xfs") if name != SYSTEM_STATE_VOLUME => Ok(Some("xfs".into())),
        None if name != SYSTEM_STATE_VOLUME => Ok(None),
        None | Some("xfs") => bail!("array '{name}' must carry the ext4 system-state filesystem"),
        Some(other) => bail!("array '{name}' uses unsupported format '{other}'"),
    }
}

/// Resolves the declared encryption against image policy.
///
/// `null` means "image policy": TPM-sealed for the system-state volume on a
/// measured-boot image, plain otherwise. A measured-boot image never accepts
/// a plaintext system-state volume, and no image accepts TPM sealing without
/// measured boot, because the seal would bind to nothing meaningful.
pub(super) fn resolve_encryption(
    declared: Option<&str>,
    system_state: bool,
    filesystem: Option<&str>,
    measured_boot: bool,
) -> Result<Encryption> {
    let encryption = match declared {
        None if system_state && measured_boot => Encryption::Tpm2,
        None | Some("none") => Encryption::None,
        Some("tpm2") => Encryption::Tpm2,
        Some(other) => bail!("unsupported encryption '{other}'"),
    };
    match encryption {
        Encryption::Tpm2 if !measured_boot => {
            bail!("tpm2 encryption requires a measured-boot image")
        }
        Encryption::Tpm2 if !matches!(filesystem, Some("ext4" | "xfs")) => {
            bail!("tpm2 encryption is only supported for ext4 and xfs volumes")
        }
        Encryption::None if system_state && measured_boot => {
            bail!("a measured-boot image requires the system-state volume to be encrypted")
        }
        _ => Ok(encryption),
    }
}
