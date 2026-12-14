//! Array and volume resolution for the evaluated `aos.provisioning.storage`
//! projection.
//!
//! The native storage provider owns the partition layer that `systemd-repart` carves.
//! This module owns what sits on top of it: Linux MD arrays bound from
//! declared partitions, and the volumes (a filesystem, optionally inside a
//! TPM-sealed LUKS2 container) that partitions and arrays carry. It validates
//! the topology against the partition layer and renders two line-oriented
//! files for the initrd units that create, assemble, unlock, and mount them.
//!
//! `storage-arrays` lists one array per line:
//!
//! ```text
//! <name>\t<level>\t<member count>\t<member device>,<member device>,...
//! ```
//!
//! `storage-volumes` lists one volume per line:
//!
//! ```text
//! <name>\t<partition|array>\t<device>\t<label>\t<none|tpm2>\t<filesystem|->
//! ```
//!
//! Member and partition devices are `/dev/disk/by-partlabel/<label>` paths;
//! array devices are `/dev/md/<name>`. Both files are tab separated with no
//! quoting because every field is validated to a conservative character set
//! before rendering.
//!
//! Submodules:
//! - `validate`: member, placement, name, RAID-level, filesystem, and encryption checks.

#[cfg(test)]
mod tests;
mod validate;

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};

use super::{PartitionSpec, ProvisioningPlan};

use validate::{
    max_label_bytes, partition_filesystem, resolve_encryption, resolve_members,
    validate_array_filesystem, validate_array_name, validate_level,
    validate_system_state_placement,
};

/// GPT type GUID for a Linux MD RAID member partition.
pub const LINUX_RAID_TYPE_GUID: &str = "a19d880f-05fc-4d3b-a006-743f0f84911e";
/// Rendered array index below the metadata stash.
pub const ARRAYS_FILE: &str = "storage-arrays";
/// Rendered volume index below the metadata stash.
pub const VOLUMES_FILE: &str = "storage-volumes";
/// Logical name of the system-state volume.
pub const SYSTEM_STATE_VOLUME: &str = "var";

const MAX_TEMP_ATTEMPTS: usize = 1024;

/// Encryption applied to a volume after policy defaults are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// The filesystem sits on the raw partition or array.
    None,
    /// LUKS2 with the key sealed to the measured-boot TPM policy.
    Tpm2,
}

impl Encryption {
    /// Returns the stable name used in rendered files and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tpm2 => "tpm2",
        }
    }
}

impl fmt::Display for Encryption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Which layer of the plan carries a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeSource {
    /// A partition carved by `systemd-repart`.
    Partition,
    /// An MD array assembled from partitions.
    Array,
}

impl VolumeSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Partition => "partition",
            Self::Array => "array",
        }
    }
}

/// One MD array after validation against the partition layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArrayLayout {
    /// Logical name; also the md name and `/dev/md/<name>` identity.
    pub name: String,
    /// Validated MD RAID level (`raid1`, `raid10`, ...).
    pub level: String,
    /// Stable member device paths in declaration order.
    pub members: Vec<String>,
}

/// One volume after policy defaults are resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeLayout {
    /// Logical name of the partition or array that carries the volume.
    pub name: String,
    /// Which layer carries the volume.
    pub source: VolumeSource,
    /// Stable block device the volume lives on before any unlock.
    pub device: String,
    /// Filesystem label; the mount identity `/dev/disk/by-label/<label>`.
    pub label: String,
    /// Resolved encryption.
    pub encryption: Encryption,
    /// Filesystem created on the volume, or `None` for a raw device.
    pub filesystem: Option<String>,
}

impl VolumeLayout {
    /// Whether this volume is the system-state volume mounted at `/var`.
    pub fn is_system_state(&self) -> bool {
        self.name == SYSTEM_STATE_VOLUME
    }
}

/// The validated array and volume layers of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Topology {
    /// Logical partition names that are array members.
    pub members: BTreeSet<String>,
    /// Arrays in stable order, the system-state array first.
    pub arrays: Vec<ArrayLayout>,
    /// Volumes in stable order, the system-state volume first.
    pub volumes: Vec<VolumeLayout>,
}

impl Topology {
    /// Returns the resolved encryption of a partition, or `None` when the
    /// partition carries no volume (a member, swap, or raw partition).
    pub fn partition_encryption(&self, name: &str) -> Option<Encryption> {
        self.volumes
            .iter()
            .find(|volume| volume.source == VolumeSource::Partition && volume.name == name)
            .map(|volume| volume.encryption)
    }
}

/// Resolves and validates the array and volume layers of an evaluated plan.
///
/// The partition layer is assumed to have passed its own validation. This
/// function checks that every member names a declared, unformatted,
/// unencrypted partition used by exactly one array; that levels have enough
/// members; that array names cannot collide with partition labels; that the
/// system-state volume keeps its root-disk partition; and that encryption
/// respects the measured-boot policy.
///
/// # Errors
///
/// Returns an error describing the first violated rule.
pub fn resolve_topology(plan: &ProvisioningPlan, measured_boot: bool) -> Result<Topology> {
    let partitions = &plan.storage.partitions;
    let arrays = &plan.storage.arrays;

    let members = resolve_members(partitions, arrays)?;
    validate_system_state_placement(partitions, arrays, &members)?;

    // Only a partition that carries its own filesystem competes for a
    // /dev/disk/by-label name; a member's label never reaches udev's label
    // index, which is why the `var` array may share its member's label.
    let partition_labels: BTreeSet<&str> = partitions
        .iter()
        .filter(|(name, _)| !members.contains(*name))
        .map(|(_, partition)| partition.label.as_str())
        .collect();

    let mut array_layouts = Vec::new();
    let mut volumes = Vec::new();
    for (name, array) in arrays {
        validate_array_name(name, array.format.as_deref(), &partition_labels)?;
        validate_level(name, &array.level, array.members.len())?;
        let member_devices = array
            .members
            .iter()
            .map(|member| partition_device(&partitions[member]))
            .collect();
        array_layouts.push(ArrayLayout {
            name: name.clone(),
            level: array.level.clone(),
            members: member_devices,
        });

        let filesystem = validate_array_filesystem(name, array)?;
        let encryption = resolve_encryption(
            array.encryption.as_deref(),
            name == SYSTEM_STATE_VOLUME,
            filesystem.as_deref(),
            measured_boot,
        )
        .with_context(|| format!("array '{name}'"))?;
        volumes.push(VolumeLayout {
            name: name.clone(),
            source: VolumeSource::Array,
            device: format!("/dev/md/{name}"),
            label: name.clone(),
            encryption,
            filesystem,
        });
    }

    for (name, partition) in partitions {
        if members.contains(name) {
            continue;
        }
        let Some(filesystem) = partition_filesystem(name, partition) else {
            if matches!(partition.encryption.as_deref(), Some("tpm2")) {
                bail!("partition '{name}' declares encryption but carries no filesystem");
            }
            continue;
        };
        if let Some(limit) = max_label_bytes(filesystem)
            && partition.label.len() > limit
        {
            bail!(
                "partition '{name}' label '{}' exceeds the {limit}-byte {filesystem} label limit",
                partition.label
            );
        }
        let encryption = resolve_encryption(
            partition.encryption.as_deref(),
            name == SYSTEM_STATE_VOLUME && partition.device.is_none(),
            Some(filesystem),
            measured_boot,
        )
        .with_context(|| format!("partition '{name}'"))?;
        volumes.push(VolumeLayout {
            name: name.clone(),
            source: VolumeSource::Partition,
            device: partition_device(partition),
            label: partition.label.clone(),
            encryption,
            filesystem: Some(filesystem.to_owned()),
        });
    }

    // The initrd consumes the system-state entry first, and every later
    // consumer benefits from a stable, declaration-independent order.
    array_layouts.sort_by_key(|array| (array.name != SYSTEM_STATE_VOLUME, array.name.clone()));
    volumes.sort_by_key(|volume| (!volume.is_system_state(), volume.name.clone()));

    Ok(Topology {
        members,
        arrays: array_layouts,
        volumes,
    })
}

/// Renders the array and volume indexes below the metadata stash.
///
/// Both files are published atomically via a unique temporary file in
/// `stash_dir`, `sync_all`, and `rename`.
///
/// # Errors
///
/// Returns an error when a file cannot be written, synced, or renamed.
pub fn render_topology(stash_dir: &Path, topology: &Topology) -> Result<Vec<PathBuf>> {
    let mut arrays = String::new();
    for array in &topology.arrays {
        arrays.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            array.name,
            array.level,
            array.members.len(),
            array.members.join(",")
        ));
    }
    let arrays_path = write_atomic_in_dir(stash_dir, ARRAYS_FILE, arrays.as_bytes())
        .context("writing storage array index")?;

    let mut volumes = String::new();
    for volume in &topology.volumes {
        volumes.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            volume.name,
            volume.source.as_str(),
            volume.device,
            volume.label,
            volume.encryption,
            volume.filesystem.as_deref().unwrap_or("-")
        ));
    }
    let volumes_path = write_atomic_in_dir(stash_dir, VOLUMES_FILE, volumes.as_bytes())
        .context("writing storage volume index")?;

    Ok(vec![arrays_path, volumes_path])
}

/// Returns the stable device path of a partition.
pub fn partition_device(partition: &PartitionSpec) -> String {
    format!("/dev/disk/by-partlabel/{}", partition.label)
}

fn write_atomic_in_dir(dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf> {
    static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let target = dir.join(filename);
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".{filename}.tmp-{pid}-{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                opened = Some((file, candidate));
                break;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("creating temporary file {}", candidate.display()));
            }
        }
    }
    let (mut file, temp_path) =
        opened.context("exhausted unique temporary filenames for atomic write")?;

    let publish = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, &target)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = publish {
        let _ = fs::remove_file(&temp_path);
        return Err(error).with_context(|| format!("atomically publishing {}", target.display()));
    }
    Ok(target)
}
