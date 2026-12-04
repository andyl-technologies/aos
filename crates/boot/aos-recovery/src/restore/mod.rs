//! Verifies and restores authenticated system-image bundles from removable media.
//!
//! Transport, component names, destinations, and publication order are fixed.
//! The removable filesystem is mounted read-only, every component is verified
//! before authorization, and only the slot opposite the running recovery copy
//! can be replaced.
//!
//! - [`bundle_verify`] authenticates the signed bundle manifest, exact directory
//!   membership, UKI PE sections, dm-verity coherence, and recovery entries.
//! - [`slot_write`] streams and read-back-verifies the inactive root and verity
//!   block devices.
//! - [`esp_publish`] disarms stale UKIs, stages and publishes paired recovery
//!   and normal boot artifacts, and restores the ESP read-only.

mod bundle_verify;
mod esp_publish;
mod slot_write;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use aos_boot_identity::BootSlot;
use aos_boot_media::device::InstalledLayout;
use aos_boot_media::{MediaError, Tools, digest};

use crate::device::{discover_host_layout, discover_recovery_media};
use crate::maintenance::RestoreAuthorization;
use crate::status::RecoveryCopy;

const MEDIA_MOUNT: &str = "/run/aos-recovery/media";
const BUNDLE_DIR: &str = "/run/aos-recovery/media/aos/recovery";
const ESP_MOUNT: &str = "/run/aos-recovery/esp";

/// Reports a failed authentication, validation, or fixed-destination write.
#[derive(Debug)]
pub enum RestoreError {
    /// A fixed-path filesystem operation failed.
    Io(io::Error),
    /// A fixed helper rejected its input or failed.
    Helper(String),
    /// The signed bundle manifest or directory layout was malformed.
    Manifest(String),
    /// A component differed in type, size, or digest.
    Component(String),
    /// The target ESP or block device did not have the required posture.
    Destination(String),
}

impl fmt::Display for RestoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "restore I/O failure: {error}"),
            Self::Helper(reason) => write!(formatter, "restore helper failed: {reason}"),
            Self::Manifest(reason) => write!(formatter, "bundle manifest rejected: {reason}"),
            Self::Component(reason) => write!(formatter, "bundle component rejected: {reason}"),
            Self::Destination(reason) => {
                write!(formatter, "restore destination rejected: {reason}")
            }
        }
    }
}

impl Error for RestoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for RestoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug)]
struct Component {
    path: PathBuf,
    byte_size: u64,
    sha256: String,
}

/// Retains a fully authenticated, read-only bundle until operator authorization.
#[derive(Debug)]
pub struct VerifiedBundle {
    /// Slot that this bundle is permitted to replace.
    pub target: BootSlot,
    /// Signed release identity displayed before destructive confirmation.
    pub release: String,
    components: BTreeMap<String, Component>,
    host: InstalledLayout,
}

impl VerifiedBundle {
    /// Writes and read-back-verifies the inactive slot and publishes its boot artifacts.
    ///
    /// The opaque authorization is consumed. Recovery and loader-entry bytes
    /// are published before the new normal counted UKI becomes discoverable.
    ///
    /// # Errors
    ///
    /// Returns [`RestoreError`] on any target validation, write, sync,
    /// read-back, or ESP read-only restoration failure.
    pub fn restore(self, _authorization: RestoreAuthorization) -> Result<(), RestoreError> {
        esp_publish::mount_esp_read_only(&self.host.esp)?;
        esp_publish::remount_esp(true)?;
        let disarm = esp_publish::disarm_slot_ukis(self.target);
        let restore_after_disarm = esp_publish::remount_esp(false);
        disarm?;
        restore_after_disarm?;

        let (root, hash) = match self.target {
            BootSlot::A => (&self.host.root_a, &self.host.root_a_hash),
            BootSlot::B => (&self.host.root_b, &self.host.root_b_hash),
        };
        slot_write::write_slot_storage(&self, root, hash)?;

        esp_publish::remount_esp(true)?;
        let publication = esp_publish::publish_boot_artifacts(&self)
            .and_then(|()| esp_publish::cleanup_disabled_slot_ukis(self.target));
        let restore = esp_publish::remount_esp(false);
        match (publication, restore) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(restore_error)) => Err(RestoreError::Destination(format!(
                "{error}; ESP also failed to return read-only: {restore_error}"
            ))),
        }
    }
}

/// Mounts and authenticates the fixed offline bundle for the opposite slot.
///
/// # Errors
///
/// Returns [`RestoreError`] unless the removable filesystem, db signature,
/// strict manifest, exact directory members, and every component verify.
pub fn verify_offline_bundle(copy: RecoveryCopy) -> Result<VerifiedBundle, RestoreError> {
    let host =
        discover_host_layout().map_err(|error| RestoreError::Destination(error.to_string()))?;
    let media = discover_recovery_media(&host)
        .map_err(|error| RestoreError::Destination(error.to_string()))?;
    fs::create_dir_all(MEDIA_MOUNT)?;
    mount_media_read_only(&media)?;
    bundle_verify::verify_manifest_signature()?;
    let (release, components) = bundle_verify::parse_manifest()?;
    bundle_verify::verify_exact_directory(&components)?;
    for (id, component) in &components {
        bundle_verify::verify_component(id, component)?;
    }
    let root_hash = bundle_verify::canonical_bundle_root_hash(&components)?;
    for (id, component) in &components {
        if matches!(
            id.as_str(),
            "normal-uki-a" | "normal-uki-b" | "recovery-uki-a" | "recovery-uki-b"
        ) {
            bundle_verify::verify_bundle_uki_identity(id, component, &release, &root_hash)?;
        }
    }
    bundle_verify::verify_bundle_verity(&components, &root_hash)?;
    bundle_verify::verify_recovery_entries(&components, &release)?;
    Ok(VerifiedBundle {
        target: match copy {
            RecoveryCopy::A => BootSlot::B,
            RecoveryCopy::B => BootSlot::A,
        },
        release,
        components,
        host,
    })
}

fn mount_media_read_only(device: &Path) -> Result<(), RestoreError> {
    if mount_is_read_only_filesystem(MEDIA_MOUNT, device, "ext4")? {
        return Ok(());
    }
    let output = Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "ro,nodev,nosuid,noexec"])
        .arg(device)
        .arg(MEDIA_MOUNT)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(RestoreError::Helper(stderr_reason(&output)))
    }
}

fn mount_is_read_only_filesystem(
    mount: &str,
    expected_device: &Path,
    expected_filesystem: &str,
) -> Result<bool, RestoreError> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.get(4) != Some(&mount) {
            continue;
        }
        let read_only = fields
            .get(5)
            .is_some_and(|options| options.split(',').any(|option| option == "ro"));
        let separator = fields.iter().position(|field| *field == "-");
        let filesystem_matches = separator
            .and_then(|index| fields.get(index + 1))
            .is_some_and(|filesystem| *filesystem == expected_filesystem);
        let source = separator.and_then(|index| fields.get(index + 2));
        let source_matches = source
            .and_then(|source| fs::canonicalize(source).ok())
            .zip(fs::canonicalize(expected_device).ok())
            .is_some_and(|(source, expected)| source == expected);
        if !read_only || !filesystem_matches || !source_matches {
            return Err(RestoreError::Destination(format!(
                "{mount} is not the expected read-only {expected_filesystem} device"
            )));
        }
        return Ok(true);
    }
    Ok(false)
}

fn bounded_regular(path: &Path, maximum: u64) -> Result<(), RestoreError> {
    digest::bounded_regular(path, maximum).map_err(component_error)
}

fn sha256(path: &Path) -> Result<String, RestoreError> {
    digest::sha256_file(&Tools::initrd(), path).map_err(component_error)
}

fn component_error(error: MediaError) -> RestoreError {
    match error {
        MediaError::Io(error) => RestoreError::Io(error),
        MediaError::Helper(reason) => RestoreError::Helper(reason),
        other => RestoreError::Component(other.to_string()),
    }
}

fn destination_error(error: MediaError) -> RestoreError {
    match error {
        MediaError::Io(error) => RestoreError::Io(error),
        MediaError::Helper(reason) => RestoreError::Helper(reason),
        other => RestoreError::Destination(other.to_string()),
    }
}

fn sync_path(path: &Path) -> Result<(), RestoreError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn run_success<I, S>(program: &str, args: I) -> Result<(), RestoreError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(RestoreError::Helper(stderr_reason(&output)))
    }
}

fn slot_suffix(slot: BootSlot) -> &'static str {
    match slot {
        BootSlot::A => "a",
        BootSlot::B => "b",
    }
}

fn stderr_reason(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        format!("exit status {}", output.status)
    } else {
        stderr
    }
}
