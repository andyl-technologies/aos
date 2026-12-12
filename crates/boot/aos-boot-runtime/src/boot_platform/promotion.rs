//! Promotion of staged candidate and recovery payloads onto the ESP.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_core::Sha256Digest;
use aos_fs::{FsError, RegularReadOptions, read_regular, read_regular_optional};

use crate::image_profile::{
    BOOT_ROOT, IMAGE_PROFILE, PayloadSource, validate_measurement_sidecars,
};
use crate::recovery::{RecoveryEntry, RecoveryPayload};

use super::storage::remove_regular_payload;
use super::{
    ImageIdentity, InstalledBootEntry, MAX_UKI_BYTES, generation_for, image_state, safe_entry_path,
    stable_entry, write_atomic,
};

const MAX_SIDECAR_BYTES: usize = 64 * 1024;

pub(super) fn checked_staged_bytes(
    evidence: &InstalledBootEntry,
    source: &Path,
) -> Result<Vec<u8>> {
    let size = evidence.uki_byte_size.context("staged UKI size missing")?;
    ensure!(
        size > 0 && size <= MAX_UKI_BYTES,
        "staged UKI exceeds its byte bound"
    );
    let max_bytes = usize::try_from(size).context("staged UKI exceeds addressable memory")?;
    let bytes = match read_regular(source, RegularReadOptions::nofollow(max_bytes)) {
        Ok(bytes) => bytes,
        Err(FsError::NotRegularFile) => bail!("staged UKI is not regular"),
        Err(FsError::ExceedsLimit { .. }) => bail!("staged UKI size changed"),
        Err(error) => return Err(error).context("reading staged UKI"),
    };
    ensure!(bytes.len() as u64 == size, "staged UKI size changed");
    let digest = evidence
        .uki_sha256
        .as_deref()
        .context("staged UKI digest missing")?;
    ensure!(
        Sha256Digest::of_bytes(&bytes).to_string()
            == if digest.starts_with("sha256:") {
                digest.to_owned()
            } else {
                format!("sha256:{digest}")
            },
        "staged UKI digest changed"
    );
    Ok(bytes)
}

pub(super) fn promote_candidate(identity: &ImageIdentity, reset_count: bool) -> Result<()> {
    let state = image_state()?;
    let evidence = &generation_for(&state, identity)?
        .boot_provider_state
        .evidence;
    promote_staged_payload(
        evidence,
        Path::new(BOOT_ROOT),
        Path::new(IMAGE_PROFILE),
        reset_count,
    )
}

pub(super) fn promote_staged_payload(
    evidence: &InstalledBootEntry,
    boot: &Path,
    profile: &Path,
    reset_count: bool,
) -> Result<()> {
    let Some(source) = &evidence.uki_source_path else {
        return Ok(());
    };
    let source = PayloadSource::parse(source)?;
    let PayloadSource::Staged(relative) = &source else {
        return Ok(());
    };
    // Authenticate any declared recovery pair before altering a normal entry.
    let recovery_payload = evidence
        .recovery
        .as_ref()
        .map(|recovery| -> Result<_> {
            recovery
                .validate_identity(evidence.slot.as_deref().context("candidate slot missing")?)?;
            Ok((recovery, recovery.checked_payload(profile, relative)?))
        })
        .transpose()?;
    let source = source.resolve(boot, profile);
    let bytes = checked_staged_bytes(evidence, &source)?;
    let destination = boot.join(safe_entry_path(&evidence.installed_entry)?);
    checked_destination_parent(boot, &destination)?;
    let mut sidecars = Vec::new();
    for suffix in [".measurement", ".measurement.sig"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", source.display()));
        let bytes = match read_regular_optional(
            &sidecar,
            RegularReadOptions::nofollow(MAX_SIDECAR_BYTES),
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(FsError::NotRegularFile) => bail!("staged measurement sidecar is not regular"),
            Err(FsError::ExceedsLimit { .. }) => {
                bail!("staged measurement sidecar exceeds its bound");
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", sidecar.display()));
            }
        };
        sidecars.push((suffix, bytes));
    }
    validate_measurement_sidecars(
        &source,
        sidecars.iter().any(|(suffix, _)| *suffix == ".measurement"),
        sidecars
            .iter()
            .any(|(suffix, _)| *suffix == ".measurement.sig"),
    )?;

    // Recovery is independently durable even when replay finds consumed tries.
    if let Some((recovery, payload)) = &recovery_payload {
        publish_recovery_payload(boot, recovery, payload)?;
    }
    if !prepare_counted_payload(
        destination
            .parent()
            .context("candidate destination has no parent")?,
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .context("candidate name is not UTF-8")?,
        &bytes,
        reset_count,
    )? {
        return Ok(());
    }
    for (suffix, bytes) in sidecars {
        write_atomic(
            &PathBuf::from(format!("{}{suffix}", destination.display())),
            &bytes,
        )?;
    }
    write_atomic(&destination, &bytes)
}

pub(super) fn checked_destination_parent(boot: &Path, destination: &Path) -> Result<()> {
    let parent = destination
        .parent()
        .context("boot payload destination has no parent")?;
    ensure!(
        destination.starts_with(boot) && fs::canonicalize(parent)? == parent,
        "boot payload destination traverses an alias"
    );
    match fs::symlink_metadata(destination) {
        Ok(metadata) => ensure!(
            metadata.is_file(),
            "boot payload destination is not regular"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(super) fn publish_recovery_payload(
    boot: &Path,
    evidence: &RecoveryEntry,
    payload: &RecoveryPayload,
) -> Result<()> {
    let uki = boot.join(&evidence.uki_path);
    let entry = boot.join(&evidence.entry_path);
    checked_destination_parent(boot, &uki)?;
    checked_destination_parent(boot, &entry)?;
    write_atomic(&uki, &payload.uki)?;
    verify_readback(&uki, &payload.uki, "paired recovery UKI read-back differs")?;
    write_atomic(&entry, &payload.entry)?;
    verify_readback(
        &entry,
        &payload.entry,
        "paired recovery entry read-back differs",
    )?;
    Ok(())
}

fn verify_readback(path: &Path, expected: &[u8], mismatch_message: &str) -> Result<()> {
    let actual = match read_regular(path, RegularReadOptions::nofollow(expected.len())) {
        Ok(bytes) => bytes,
        Err(FsError::ExceedsLimit { .. } | FsError::NotRegularFile) => {
            bail!("{mismatch_message}");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading back {}", path.display()));
        }
    };
    ensure!(actual == expected, "{mismatch_message}");
    Ok(())
}

// Replaying the same preferred selection preserves systemd's consumed tries.
// A newly admitted selection from another preferred entry may reset only the
// exact authenticated payload, after removing its old counted variant.
pub(super) fn prepare_counted_payload(
    directory: &Path,
    intended: &str,
    bytes: &[u8],
    reset: bool,
) -> Result<bool> {
    let stable = stable_entry(intended)?;
    let stem = stable.strip_suffix(".efi").context("entry has no suffix")?;
    let mut matches = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("entry name is not UTF-8"))?;
        if name.ends_with(".efi") && (name == stable || name.starts_with(&format!("{stem}+"))) {
            ensure!(
                stable_entry(&name)? == stable,
                "counted entry name is malformed"
            );
            let existing =
                match read_regular(&entry.path(), RegularReadOptions::nofollow(bytes.len())) {
                    Ok(existing) => existing,
                    Err(FsError::ExceedsLimit { .. } | FsError::NotRegularFile) => {
                        bail!("existing counted payload differs from authenticated candidate");
                    }
                    Err(error) => {
                        return Err(error).context("reading existing counted payload");
                    }
                };
            ensure!(
                existing == bytes,
                "existing counted payload differs from authenticated candidate"
            );
            matches.push(entry.path());
        }
    }
    ensure!(
        matches.len() <= 1,
        "candidate has ambiguous counted entries"
    );
    if !reset && !matches.is_empty() {
        return Ok(false);
    }
    for path in matches {
        remove_regular_payload(&path)?;
        for suffix in [".measurement", ".measurement.sig"] {
            remove_regular_payload(&PathBuf::from(format!("{}{suffix}", path.display())))?;
        }
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn prepare_counted_payload_rejects_symlinks_and_oversized_files() {
        let dir = TempDir::new().unwrap();
        let expected = b"authenticated-uki";

        // Matching regular counted entry is preserved when reset is false.
        let counted = dir.path().join("aos-test+3-0.efi");
        fs::write(&counted, expected).unwrap();
        assert!(!prepare_counted_payload(dir.path(), "aos-test.efi", expected, false).unwrap());

        // Oversized entry fails closed without matching.
        fs::write(&counted, vec![b'x'; expected.len() + 64]).unwrap();
        assert!(prepare_counted_payload(dir.path(), "aos-test.efi", expected, false).is_err());

        // Symlinked entry is rejected without following the target.
        fs::remove_file(&counted).unwrap();
        let target = dir.path().join("outside.bin");
        fs::write(&target, expected).unwrap();
        symlink(&target, &counted).unwrap();
        assert!(prepare_counted_payload(dir.path(), "aos-test.efi", expected, false).is_err());
    }
}
