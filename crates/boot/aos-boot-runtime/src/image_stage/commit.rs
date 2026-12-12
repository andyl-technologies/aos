//! Durable slot write, dm-verity verification, and private candidate profile publication.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use aos_fs::{AtomicWriteOptions, Durability, OverwritePolicy, StagedFile};
use serde_json::{Value, json};

use crate::boot_storage::with_writable_boot;
use crate::image_profile::{BOOT_ROOT, IMAGE_PROFILE, candidate_path, private_directory};

use super::artifacts::{PreparedRecovery, VerifiedDisk, VerifiedEfi};
use super::authority::StageAuthority;
use super::block_io::{digest_reader, string, successful, write_block_range};
use super::{Request, Tools, copy_up};

pub(super) fn commit_stage(
    request: &Request,
    tools: &Tools,
    authority: &StageAuthority<'_>,
    disk: &VerifiedDisk,
    efi: &VerifiedEfi,
    destination: &Path,
    hash_destination: &Path,
) -> Result<Value> {
    let running_top = Path::new(string(&request.running, "toplevel")?);
    ensure!(
        fs::read_link("/run/current-system")? == running_top,
        "staging running image differs from the immutable boot identity"
    );
    // The fixed-point image build wires the same immutable initrd into its
    // toplevel and UKI. Read that retained source, independent of EFI names
    // consumed by boot counting or optional bootstrap measurement fields.
    let running_initrd = fs::canonicalize(running_top.join("initrd"))?;
    aos_release_format::artifact::require_store_path(
        running_initrd
            .to_str()
            .context("running initrd is not UTF-8")?,
        false,
    )?;
    let running_inventory =
        crate::initrd_archive::registered_initrd_roots(&running_initrd.join("initrd.img"))?;
    let candidate_inventory = crate::initrd_archive::registered_roots(&efi.uki_path)?;
    let state_directory = crate::initrd_store::writable_state_directory(
        &request.initrd_state_directory,
        &request.initrd_storage_root,
        Path::new(BOOT_ROOT),
    )?;
    // Boot commit restores the ESP read-only. Publish the capsule through its
    // checked /boot view without changing the sealed state directory mount's access.
    with_writable_boot(&tools.mount, || {
        crate::initrd_store::preserve(
            &tools.nix_store,
            &state_directory,
            &request.retained_initrd_store_roots,
            &running_inventory,
            &candidate_inventory,
        )
        .context("publishing retained initrd store capsule")
    })?;
    copy_up::persist(&tools.nix_store, request)?;
    write_block_range(
        &disk.raw_path,
        disk.root_offset,
        destination,
        disk.root_size,
        &disk.root_sha256,
    )?;
    write_block_range(
        &disk.raw_path,
        disk.hash_offset,
        hash_destination,
        disk.hash_size,
        &disk.verity_sha256,
    )?;
    let mut verify = Command::new(&tools.veritysetup);
    verify
        .arg("verify")
        .arg(destination)
        .arg(hash_destination)
        .arg(&disk.root_hash);
    successful(verify)?;
    let source = candidate_path(request.generation)?;
    publish_candidate(
        Path::new(IMAGE_PROFILE),
        request.generation,
        &efi.uki_path,
        efi.sidecars
            .as_ref()
            .map(|(measurement, signature)| (measurement.as_path(), signature.as_path())),
        efi.recovery.as_ref(),
    )?;
    let mut receipt = json!({
        "schema": "aos.image-candidate-staged",
        "generation": request.generation,
        "toplevel": string(&request.candidate, "toplevel")?,
        "boot_artifact_contract": string(&request.candidate, "boot_artifact_contract")?,
        "boot_provider_state": {
            "schema": "aos.systemd.boot-generation-state/v1",
            "evidence": {
                "installed-entry": format!("EFI/Linux/candidate-gen{}+3.efi", request.generation),
                "uki-source-path": source,
                "uki-sha256": efi.uki_sha256,
                "uki-byte-size": efi.uki_size,
                "slot": authority.target.to_ascii_uppercase()
            }
        }
    });
    if let Some(recovery) = &efi.recovery {
        receipt["boot_provider_state"]["evidence"]["recovery"] =
            serde_json::to_value(&recovery.evidence)?;
    }
    Ok(receipt)
}

pub(super) fn publish_candidate(
    profile: &Path,
    generation: u32,
    uki: &Path,
    sidecars: Option<(&Path, &Path)>,
    recovery: Option<&PreparedRecovery>,
) -> Result<()> {
    candidate_path(generation)?;
    let candidates = private_directory(profile, "candidates")?;
    let destination = private_directory(&candidates, &generation.to_string())?;
    let mut sources = vec![(uki, "candidate.efi".to_string())];
    if let Some((measurement, signature)) = sidecars {
        sources.push((measurement, "candidate.efi.measurement".to_string()));
        sources.push((signature, "candidate.efi.measurement.sig".to_string()));
    }
    if let Some(recovery) = recovery {
        let copy = recovery.evidence.copy.to_ascii_lowercase();
        sources.push((&recovery.uki, format!("recovery-{copy}.efi")));
        sources.push((&recovery.entry, format!("recovery-{copy}.conf")));
    }
    for (source, name) in sources {
        let target = destination.join(&name);
        let mut staged = StagedFile::new(&target, AtomicWriteOptions::new().mode(0o600))
            .with_context(|| format!("staging hidden boot artifact {}", target.display()))?;
        io::copy(&mut File::open(source)?, &mut staged)?;
        staged
            .persist(OverwritePolicy::Replace, Durability::Full)
            .with_context(|| format!("publishing hidden boot artifact {}", target.display()))?;
        ensure!(
            digest_reader(&mut File::open(&target)?)? == digest_reader(&mut File::open(source)?)?,
            "hidden boot artifact read-back differs"
        );

        // Remove any stale pre-migration `.{name}.tmp` partial file from an interrupted write.
        let legacy_temp = destination.join(format!(".{name}.tmp"));
        match fs::symlink_metadata(&legacy_temp) {
            Ok(metadata) if metadata.is_file() => fs::remove_file(&legacy_temp)?,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    aos_fs::sync_directory(&destination)?;
    aos_fs::sync_parent(&destination)?;
    Ok(())
}
