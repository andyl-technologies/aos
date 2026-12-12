//! Read-only ESP mounting, bounded normal-UKI discovery, and PE section reading.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aos_boot_identity::pe::read_uki_text;
use aos_boot_media::{MediaError, digest, mountinfo, stderr_reason};

use crate::{HELPER_TIMEOUT, run_bounded_helper};

use super::VerificationError;

pub(super) const ESP_MOUNT: &str = "/run/aos-recovery/esp";
pub(super) const MAX_NORMAL_UKIS: usize = 64;
const MAX_UKI_BYTES: u64 = 512 * 1024 * 1024;

pub(super) fn mount_esp_read_only(device: &Path) -> Result<(), VerificationError> {
    let mounts = mountinfo::read_current()?;
    if let Some(entry) = mountinfo::find_by_mount_point(&mounts, ESP_MOUNT)
        .into_iter()
        .next()
    {
        let read_only = entry.has_option("ro");
        let vfat = entry.fs_type == "vfat";
        let source_matches = fs::canonicalize(&entry.source)
            .ok()
            .zip(fs::canonicalize(device).ok())
            .is_some_and(|(source, expected)| source == expected);
        return if read_only && vfat && source_matches {
            Ok(())
        } else {
            Err(VerificationError::Helper(
                "ESP mount exists without the required read-only vfat posture".into(),
            ))
        };
    }

    let mut command = Command::new("/bin/mount");
    command
        .args(["-t", "vfat", "-o", "ro,nodev,nosuid,noexec"])
        .arg(device)
        .arg(ESP_MOUNT);
    let output = run_bounded_helper(&mut command, HELPER_TIMEOUT)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(VerificationError::Helper(stderr_reason(&output)))
    }
}

pub(super) fn matching_ukis(expected_sha256: &str) -> Result<Vec<PathBuf>, VerificationError> {
    let directory = Path::new(ESP_MOUNT).join("EFI/Linux");
    matching_ukis_in(&directory, expected_sha256, sha256)
}

pub(super) fn matching_ukis_in(
    directory: &Path,
    expected_sha256: &str,
    hash_file: impl Fn(&Path) -> Result<String, VerificationError>,
) -> Result<Vec<PathBuf>, VerificationError> {
    let canonical_directory = fs::canonicalize(directory)?;
    let mut matches = Vec::new();
    let mut inspected = 0_usize;

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(OsStr::to_str) != Some("efi") {
            continue;
        }
        inspected += 1;
        if inspected > MAX_NORMAL_UKIS {
            return Err(VerificationError::Helper(format!(
                "ESP contains more than {MAX_NORMAL_UKIS} normal UKIs"
            )));
        }
        let canonical = fs::canonicalize(&path)?;
        if !canonical.starts_with(&canonical_directory) {
            return Err(VerificationError::Helper(
                "normal UKI escaped the fixed ESP directory".into(),
            ));
        }
        bounded_file(&canonical, MAX_UKI_BYTES)?;
        if hash_file(&canonical)? == expected_sha256 {
            matches.push(canonical);
        }
    }
    Ok(matches)
}

fn sha256(path: &Path) -> Result<String, VerificationError> {
    aos_boot_media::digest::sha256_file(&aos_boot_media::Tools::initrd(), path)
        .map_err(|error| VerificationError::Helper(error.to_string()))
}

pub(super) fn extract_text_section(uki: &Path, section: &str) -> Result<String, VerificationError> {
    read_uki_text(uki, section).map_err(|error| VerificationError::Helper(error.to_string()))
}

pub(super) fn bounded_file(path: impl AsRef<Path>, maximum: u64) -> Result<(), VerificationError> {
    digest::bounded_regular(path.as_ref(), maximum).map_err(|error| match error {
        MediaError::Io(io_error) => VerificationError::Io(io_error),
        other => VerificationError::Helper(other.to_string()),
    })
}
