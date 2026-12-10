//! Metadata verification, disk decompression, dm-verity validation, and EFI/recovery artifact checks.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_boot_identity::{NormalBootIdentity, parse_normal, pe::read_uki_text};
use aos_release_format::artifact::BundlePath;
use serde_json::{Value, json};

use crate::image_profile::validate_measurement_sidecars;
use crate::recovery::{RecoveryEntry, validate_uki_identity};

use super::authority::StageAuthority;
use super::block_io::{digest_hex, digest_reader, integer, read_bounded, string, verify_range};
use super::{Request, verity};

pub(super) struct PreparedRecovery {
    pub(super) evidence: RecoveryEntry,
    pub(super) uki: PathBuf,
    pub(super) entry: PathBuf,
}

pub(super) struct VerifiedDisk {
    pub(super) raw_path: PathBuf,
    pub(super) root_offset: u64,
    pub(super) root_size: u64,
    pub(super) hash_offset: u64,
    pub(super) hash_size: u64,
    pub(super) root_sha256: String,
    pub(super) verity_sha256: String,
    pub(super) root_hash: String,
}

pub(super) struct VerifiedEfi {
    pub(super) uki_path: PathBuf,
    pub(super) uki_sha256: String,
    pub(super) uki_size: u64,
    pub(super) sidecars: Option<(PathBuf, PathBuf)>,
    pub(super) recovery: Option<PreparedRecovery>,
}

pub(super) fn load_and_verify_metadata(
    request: &Request,
    candidate_version: &str,
) -> Result<Value> {
    let document = request
        .delivery
        .pointer("/artifact_contract/document")
        .context("delivery has no authenticated metadata document")?;
    verify_path(
        &request.metadata,
        integer(document, "byte_size")?,
        string(document, "sha256")?,
    )?;
    ensure!(
        request.artifacts
            == Path::new(string(
                request
                    .delivery
                    .pointer("/artifact_contract/artifacts")
                    .context("delivery has no artifact set")?,
                "store_path"
            )?),
        "staging artifact set differs from signed delivery"
    );
    let metadata: Value = serde_json::from_slice(&read_bounded(&request.metadata, 1024 * 1024)?)?;
    ensure!(
        matches!(
            string(&metadata, "schema_version")?,
            "aos.image.metadata/v1" | "aos.image.metadata/v2"
        ),
        "unknown finalized image metadata"
    );
    ensure!(
        string(&metadata, "version")? == candidate_version,
        "finalized version differs from candidate"
    );
    let logical = metadata
        .pointer("/disk/logical")
        .context("metadata has no logical disk")?;
    ensure!(
        digest_hex(string(logical, "sha256")?)?
            == digest_hex(string(&request.delivery, "logical_disk_sha256")?)?,
        "logical disk identity differs from signed delivery"
    );
    verify_path(
        &request.source,
        integer(&request.delivery, "byte_size")?,
        string(&request.delivery, "sha256")?,
    )?;
    Ok(metadata)
}

pub(super) fn decompress_and_verify_disk(
    request: &Request,
    metadata: &Value,
    scratch: &Path,
) -> Result<VerifiedDisk> {
    let root = metadata
        .get("root")
        .context("metadata has no root identity")?;
    let disk = metadata
        .get("disk")
        .context("metadata has no disk identity")?;
    let logical = disk
        .get("logical")
        .context("metadata has no logical disk")?;

    let raw_path = scratch.join("source.raw");
    let mut raw = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&raw_path)?;
    let input = File::open(&request.source)?;
    let limit = integer(logical, "size_bytes")?;
    let written = aos_archive::decompress_to_writer(
        input,
        &mut raw,
        aos_archive::Codec::Zstd,
        aos_archive::DecodeLimits::new(limit),
    )
    .map_err(|error| match error {
        aos_archive::ArchiveError::ExceedsOutputLimit { .. } => {
            anyhow::anyhow!("raw delivery expands to another length")
        }
        other => anyhow::Error::new(other),
    })?;
    ensure!(written == limit, "raw delivery expands to another length");
    raw.sync_all()?;
    verify_path(&raw_path, limit, string(logical, "sha256")?)?;

    let layout = disk
        .get("layout")
        .context("metadata has no partition geometry")?;
    // Finalized logical disks use the assembly's 512-byte GPT geometry.
    let root_offset = integer(layout, "root_a_start")?
        .checked_mul(512)
        .context("root offset overflow")?;
    let hash_offset = integer(layout, "root_a_hash_start")?
        .checked_mul(512)
        .context("verity offset overflow")?;
    let root_size = integer(root, "filesystem_size_bytes")?;
    let hash_size = integer(root, "verity_size_bytes")?;
    let root_sha256 = string(root, "filesystem_sha256")?;
    let verity_sha256 = string(root, "verity_sha256")?;
    let root_hash = string(root, "root_hash")?;

    verify_range(
        &raw_path,
        root_offset,
        root_size,
        integer(layout, "root_sectors")?,
        root_sha256,
    )?;
    verify_range(
        &raw_path,
        hash_offset,
        hash_size,
        integer(layout, "hash_sectors")?,
        verity_sha256,
    )?;
    verity::verify_verity_ranges(
        &raw_path,
        root_offset,
        root_size,
        hash_offset,
        hash_size,
        root_hash,
    )?;

    Ok(VerifiedDisk {
        raw_path,
        root_offset,
        root_size,
        hash_offset,
        hash_size,
        root_sha256: root_sha256.to_owned(),
        verity_sha256: verity_sha256.to_owned(),
        root_hash: root_hash.to_owned(),
    })
}

pub(super) fn verify_efi_artifacts(
    request: &Request,
    metadata: &Value,
    authority: &StageAuthority<'_>,
    root_hash: &str,
) -> Result<VerifiedEfi> {
    let artifacts = if request.artifacts.join("artifacts").is_dir() {
        request.artifacts.join("artifacts")
    } else {
        request.artifacts.clone()
    };
    let efi = metadata
        .get("efi")
        .context("metadata has no EFI identity")?;
    let normal = efi
        .get(format!("normal_{}", authority.target))
        .context("metadata has no target UKI")?;
    let recovery = prepare_recovery(
        efi,
        &artifacts,
        authority.target,
        authority.candidate_version,
        request.generation,
    )?;
    let fact = normal
        .get("artifact")
        .context("target UKI has no artifact identity")?;
    let uki_path = artifact_path(&artifacts, fact)?;
    let uki_size = integer(fact, "size_bytes")?;
    let uki_sha256 = string(fact, "sha256")?;
    verify_path(&uki_path, uki_size, uki_sha256)?;

    let identity = read_candidate_boot_identity(&uki_path)?;
    ensure!(
        identity.slot != authority.active.slot && identity.root_hash == root_hash,
        "target UKI does not bind the opposite slot and authenticated root"
    );
    let measurement = normal.get("measurement").filter(|value| !value.is_null());
    let signature = normal
        .get("measurement_signature")
        .filter(|value| !value.is_null());
    validate_measurement_sidecars(&uki_path, measurement.is_some(), signature.is_some())?;
    let sidecars = match (measurement, signature) {
        (Some(measurement), Some(signature)) => {
            let measurement_path = artifact_path(&artifacts, measurement)?;
            let signature_path = artifact_path(&artifacts, signature)?;
            for (path, value) in [
                (&measurement_path, measurement),
                (&signature_path, signature),
            ] {
                verify_path(
                    path,
                    integer(value, "size_bytes")?,
                    string(value, "sha256")?,
                )?;
            }
            Some((measurement_path, signature_path))
        }
        _ => None,
    };

    Ok(VerifiedEfi {
        uki_path,
        uki_sha256: uki_sha256.to_owned(),
        uki_size,
        sidecars,
        recovery,
    })
}

pub(super) fn prepare_recovery(
    efi: &Value,
    artifacts: &Path,
    target: &str,
    release: &str,
    generation: u32,
) -> Result<Option<PreparedRecovery>> {
    let copy_a = efi.get("recovery_a").filter(|value| !value.is_null());
    let copy_b = efi.get("recovery_b").filter(|value| !value.is_null());
    ensure!(
        copy_a.is_some() == copy_b.is_some(),
        "candidate metadata has an incomplete recovery pair"
    );
    let Some(fact) = (match target {
        "a" => copy_a,
        "b" => copy_b,
        _ => anyhow::bail!("recovery target has an invalid slot"),
    }) else {
        return Ok(None);
    };
    ensure!(
        copy_a.is_some_and(Value::is_object) && copy_b.is_some_and(Value::is_object),
        "candidate recovery facts are not artifact objects"
    );

    let uki = artifact_path(artifacts, fact)?;
    let byte_size = integer(fact, "size_bytes")?;
    ensure!(
        byte_size > 0 && byte_size <= 512 * 1024 * 1024,
        "candidate recovery UKI exceeds its byte bound"
    );
    let sha256 = string(fact, "sha256")?;
    verify_path(&uki, byte_size, sha256)?;
    let copy = target.to_ascii_uppercase();
    let recovery_abi = validate_uki_identity(&uki, &copy, release)?;
    let evidence = RecoveryEntry {
        copy: copy.clone(),
        uki_path: format!("EFI/AOS/recovery-{target}.efi"),
        entry_path: format!("loader/entries/recovery-{target}.conf"),
        source_path: format!("candidates/{generation}/recovery-{target}.efi"),
        sha256: digest_hex(sha256)?.to_string(),
        byte_size,
        release: release.to_string(),
        recovery_abi,
    };
    evidence.validate_identity(&copy)?;

    let entry = artifact_path(
        artifacts,
        &json!({"path":format!("recovery-{target}.conf")}),
    )?;
    ensure!(
        read_bounded(&entry, 4096)? == evidence.entry_bytes()?,
        "candidate recovery loader entry differs from its authenticated identity"
    );
    Ok(Some(PreparedRecovery {
        evidence,
        uki,
        entry,
    }))
}

/// Resolves a canonical component beneath the authenticated immutable artifact tree.
pub(super) fn artifact_path(root: &Path, fact: &Value) -> Result<PathBuf> {
    let relative = BundlePath::parse(string(fact, "path")?)?;
    let mut path = root.to_path_buf();
    ensure!(
        fs::symlink_metadata(&path)?.is_dir(),
        "artifact root is not a real directory"
    );
    let components = relative.as_str().split('/').collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        path.push(component);
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "artifact path traverses a symlink"
        );
        if index + 1 == components.len() {
            ensure!(
                metadata.is_file(),
                "artifact component is not a regular file"
            );
        } else {
            ensure!(metadata.is_dir(), "artifact path parent is not a directory");
        }
    }
    Ok(path)
}

pub(super) fn read_candidate_boot_identity(path: &Path) -> Result<NormalBootIdentity> {
    // Preflight and staging share this artifact. Reading its identity must not
    // rewrite the PE image or discard its signature, as objcopy can do.
    let cmdline = read_uki_text(path, "cmdline")
        .with_context(|| format!("reading candidate UKI identity from {}", path.display()))?;
    Ok(parse_normal(&cmdline)?)
}

pub(super) fn verify_path(path: &Path, size: u64, digest: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "staged artifact is not a regular file: {}",
        path.display()
    );
    ensure!(
        metadata.len() == size,
        "staged artifact length differs: {}: expected {size} bytes, found {}",
        path.display(),
        metadata.len()
    );
    ensure!(
        digest_reader(&mut file)? == digest_hex(digest)?,
        "staged artifact digest differs: {}",
        path.display()
    );
    Ok(())
}
