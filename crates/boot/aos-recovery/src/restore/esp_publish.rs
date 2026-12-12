//! ESP disarming, staged boot-artifact publication, and read-only restoration.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;

use aos_boot_identity::{BootSlot, parse_normal, pe::read_uki_text};

use crate::trust;
use crate::{HELPER_TIMEOUT, run_bounded_helper};

use super::{
    Component, ESP_MOUNT, RestoreError, VerifiedBundle, mount_is_read_only_filesystem, run_success,
    sha256, slot_suffix, stderr_reason, sync_path,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PublicationBoundary {
    Staged,
    RecoveryPublished,
    EntryPublished,
    NormalPublished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CleanupBoundary {
    Removed(usize),
}

pub(super) fn publish_boot_artifacts(bundle: &VerifiedBundle) -> Result<(), RestoreError> {
    publish_boot_artifacts_with(
        bundle.target,
        &bundle.release,
        &bundle.components,
        Path::new(ESP_MOUNT),
        verify_installed,
        |_| Ok(()),
    )
}

pub(super) fn publish_boot_artifacts_with<F, V>(
    target: BootSlot,
    release: &str,
    components: &BTreeMap<String, Component>,
    esp_root: &Path,
    mut verify: V,
    mut checkpoint: F,
) -> Result<(), RestoreError>
where
    F: FnMut(PublicationBoundary) -> Result<(), RestoreError>,
    V: FnMut(&Component, &Path) -> Result<(), RestoreError>,
{
    let suffix = slot_suffix(target);
    let staging = esp_root.join("EFI/.aos-staging");
    fs::create_dir_all(&staging)?;
    let component = |id: &str| {
        components
            .get(id)
            .ok_or_else(|| RestoreError::Manifest(format!("component {id} disappeared")))
    };
    let recovery = component(&format!("recovery-uki-{suffix}"))?;
    let recovery_entry = component(&format!("recovery-entry-{suffix}"))?;
    let normal = component(&format!("normal-uki-{suffix}"))?;

    let recovery_temp = staging.join(format!("restore-recovery-{suffix}.efi"));
    let entry_temp = staging.join(format!("restore-recovery-{suffix}.conf"));
    let normal_temp = staging.join(format!("restore-normal-{suffix}.efi"));
    copy_regular(recovery, &recovery_temp)?;
    copy_regular(recovery_entry, &entry_temp)?;
    copy_regular(normal, &normal_temp)?;
    verify(recovery, &recovery_temp)?;
    verify(recovery_entry, &entry_temp)?;
    verify(normal, &normal_temp)?;
    sync_path(&staging)?;
    checkpoint(PublicationBoundary::Staged)?;

    let recovery_destination = esp_root
        .join("EFI/AOS")
        .join(format!("recovery-{suffix}.efi"));
    let entry_destination = esp_root
        .join("loader/entries")
        .join(format!("recovery-{suffix}.conf"));
    fs::create_dir_all(
        recovery_destination.parent().ok_or_else(|| {
            RestoreError::Destination("recovery destination has no parent".into())
        })?,
    )?;
    fs::create_dir_all(entry_destination.parent().ok_or_else(|| {
        RestoreError::Destination("loader entry destination has no parent".into())
    })?)?;
    fs::rename(&recovery_temp, &recovery_destination)?;
    let recovery_parent = recovery_destination
        .parent()
        .ok_or_else(|| RestoreError::Destination("recovery destination has no parent".into()))?;
    sync_path(recovery_parent)?;
    verify(recovery, &recovery_destination)?;
    checkpoint(PublicationBoundary::RecoveryPublished)?;
    fs::rename(&entry_temp, &entry_destination)?;
    let entry_parent = entry_destination.parent().ok_or_else(|| {
        RestoreError::Destination("loader entry destination has no parent".into())
    })?;
    sync_path(entry_parent)?;
    verify(recovery_entry, &entry_destination)?;
    checkpoint(PublicationBoundary::EntryPublished)?;

    let normal_name = format!("aos-restored-{release}-slot-{suffix}+3.efi");
    let normal_destination = esp_root.join("EFI/Linux").join(normal_name);
    fs::create_dir_all(normal_destination.parent().ok_or_else(|| {
        RestoreError::Destination("normal UKI destination has no parent".into())
    })?)?;
    fs::rename(&normal_temp, &normal_destination)?;
    let normal_parent = normal_destination
        .parent()
        .ok_or_else(|| RestoreError::Destination("normal UKI destination has no parent".into()))?;
    sync_path(normal_parent)?;
    verify(normal, &normal_destination)?;
    checkpoint(PublicationBoundary::NormalPublished)?;
    sync_path(esp_root)
}

pub(super) fn disarm_slot_ukis(slot: BootSlot) -> Result<(), RestoreError> {
    disarm_slot_ukis_with(slot, Path::new(ESP_MOUNT), classify_installed_uki)
}

pub(super) fn disarm_slot_ukis_with<F>(
    slot: BootSlot,
    esp_root: &Path,
    mut classify: F,
) -> Result<(), RestoreError>
where
    F: FnMut(&Path) -> Result<BootSlot, RestoreError>,
{
    let linux = esp_root.join("EFI/Linux");
    let staging = esp_root.join("EFI/.aos-staging");
    fs::create_dir_all(&staging)?;
    let disabled_prefix = format!("disabled-restore-{}-", slot_suffix(slot));
    let mut disabled_count = 0_usize;
    for entry in fs::read_dir(&staging)? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(&disabled_prefix)
        {
            continue;
        }
        disabled_count += 1;
        if disabled_count > 64 || !entry.file_type()?.is_file() {
            return Err(RestoreError::Destination(
                "inactive-slot recovery staging is ambiguous".into(),
            ));
        }
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(&linux)? {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || entry.path().extension().and_then(OsStr::to_str) != Some("efi")
        {
            continue;
        }
        candidates.push(entry.path());
        if candidates.len() > 64 {
            return Err(RestoreError::Destination(
                "ESP contains more than 64 normal UKIs".into(),
            ));
        }
    }
    for candidate in candidates {
        if classify(&candidate)? == slot {
            let name = candidate
                .file_name()
                .ok_or_else(|| RestoreError::Destination("normal UKI has no filename".into()))?;
            fs::rename(
                &candidate,
                staging.join(format!("{disabled_prefix}{}", name.to_string_lossy())),
            )?;
        }
    }
    sync_path(&linux)?;
    sync_path(&staging)
}

fn classify_installed_uki(candidate: &Path) -> Result<BootSlot, RestoreError> {
    if trust::verify_uki(candidate).is_err() {
        return Err(RestoreError::Destination(format!(
            "installed normal UKI {} is not authorized by Secure Boot db",
            candidate.display()
        )));
    }
    classify_uki_slot_from_pe(candidate)
}

pub(super) fn classify_uki_slot_from_pe(candidate: &Path) -> Result<BootSlot, RestoreError> {
    let cmdline = read_uki_text(candidate, "cmdline").map_err(|error| {
        RestoreError::Destination(format!(
            "cannot classify normal UKI {}: {error}",
            candidate.display()
        ))
    })?;
    parse_normal(&cmdline)
        .map(|identity| identity.slot)
        .map_err(|error| RestoreError::Destination(error.to_string()))
}

pub(super) fn cleanup_disabled_slot_ukis(slot: BootSlot) -> Result<(), RestoreError> {
    cleanup_disabled_slot_ukis_with(slot, Path::new(ESP_MOUNT), |_| Ok(()))
}

pub(super) fn cleanup_disabled_slot_ukis_with<F>(
    slot: BootSlot,
    esp_root: &Path,
    mut checkpoint: F,
) -> Result<(), RestoreError>
where
    F: FnMut(CleanupBoundary) -> Result<(), RestoreError>,
{
    let staging = esp_root.join("EFI/.aos-staging");
    let disabled_prefix = format!("disabled-restore-{}-", slot_suffix(slot));
    let mut removed = 0_usize;
    for entry in fs::read_dir(&staging)? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(&disabled_prefix)
        {
            continue;
        }
        removed += 1;
        if removed > 128 || !entry.file_type()?.is_file() {
            return Err(RestoreError::Destination(
                "inactive-slot recovery cleanup is ambiguous".into(),
            ));
        }
        fs::remove_file(entry.path())?;
        checkpoint(CleanupBoundary::Removed(removed))?;
    }
    sync_path(&staging)
}

pub(super) fn mount_esp_read_only(device: &Path) -> Result<(), RestoreError> {
    fs::create_dir_all(ESP_MOUNT)?;
    if mount_is_read_only_filesystem(ESP_MOUNT, device, "vfat")? {
        return Ok(());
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
        Err(RestoreError::Helper(stderr_reason(&output)))
    }
}

pub(super) fn remount_esp(writable: bool) -> Result<(), RestoreError> {
    let mode = if writable { "rw" } else { "ro" };
    run_success(
        "/bin/mount",
        [
            "-o",
            &format!("remount,{mode},nodev,nosuid,noexec"),
            ESP_MOUNT,
        ],
    )
}

fn copy_regular(component: &Component, destination: &Path) -> Result<(), RestoreError> {
    let mut input = File::open(&component.path)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(destination)?;
    let copied = io::copy(&mut input, &mut output)?;
    if copied != component.byte_size {
        return Err(RestoreError::Destination("short ESP write".into()));
    }
    output.sync_all()?;
    Ok(())
}

fn verify_installed(component: &Component, destination: &Path) -> Result<(), RestoreError> {
    if fs::metadata(destination)?.len() != component.byte_size
        || sha256(destination)? != component.sha256
    {
        return Err(RestoreError::Destination(
            "ESP artifact failed read-back verification".into(),
        ));
    }
    Ok(())
}
