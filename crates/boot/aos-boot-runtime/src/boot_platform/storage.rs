//! Boot payload retention, release, and inactive-generation cleanup.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_core::Sha256Digest;
use aos_core::io::{Sha256Writer, copy_bounded, hash_reader_bounded};
use aos_fs::{
    AtomicWriteOptions, Durability, FsError, OverwritePolicy, RegularReadOptions, StagedFile,
    open_regular_nofollow, read_regular, read_regular_optional,
};
use serde::Serialize;

use crate::image_profile::{BOOT_ROOT, IMAGE_PROFILE, PayloadSource, private_directory};

use super::promotion::checked_staged_bytes;
use super::{
    ImageGeneration, ImageIdentity, InstalledBootEntry, MAX_IMAGE_STATE_BYTES, MAX_MANIFEST_BYTES,
    MAX_UKI_BYTES, RETENTION_ROOT, RetentionManifest, RolloutRequest, generation_for, image_state,
    installed_entry, now_millis, safe_entry_path, stable_entry, sync_parent, value, write_atomic,
};

#[derive(Debug, Serialize)]
struct StorageObservation<'a> {
    schema: &'a str,
    state: &'static str,
    #[serde(rename = "payload-digest")]
    payload_digest: Option<Sha256Digest>,
}

pub(super) fn storage_observation(
    observation_schema: &str,
    rollout: &RolloutRequest,
) -> Result<serde_json::Value> {
    let manifest = retention_directory(rollout)?.join("manifest.json");
    match read_regular_optional(&manifest, RegularReadOptions::nofollow(MAX_MANIFEST_BYTES)) {
        Ok(Some(bytes)) => {
            let retained: RetentionManifest = serde_json::from_slice(&bytes)
                .with_context(|| format!("decoding {}", manifest.display()))?;
            validate_retention(rollout, &manifest, &retained)?;
            value(&StorageObservation {
                schema: observation_schema,
                state: "retained",
                payload_digest: Some(Sha256Digest::of_bytes(&bytes)),
            })
        }
        Ok(None) => value(&StorageObservation {
            schema: observation_schema,
            state: "absent",
            payload_digest: None,
        }),
        Err(error) => Err(error).with_context(|| format!("reading {}", manifest.display())),
    }
}

pub(super) fn retention_directory(rollout: &RolloutRequest) -> Result<PathBuf> {
    let digest = Sha256Digest::of_canonical("aos.boot.artifact-storage-request/v1", rollout)?;
    Ok(Path::new(IMAGE_PROFILE)
        .join(RETENTION_ROOT)
        .join(digest.to_string().replace(':', "-")))
}

pub(super) fn retain_payloads(rollout: &RolloutRequest) -> Result<()> {
    let directory = retention_directory(rollout)?;
    let parent = private_directory(Path::new(IMAGE_PROFILE), RETENTION_ROOT)?;
    private_directory(
        &parent,
        directory
            .file_name()
            .and_then(|name| name.to_str())
            .context("retention directory name is not UTF-8")?,
    )?;
    let predecessor_entry = installed_entry(&rollout.predecessor)?;
    let candidate_entry = installed_entry(&rollout.candidate)?;
    let predecessor_digest = copy_identity_payload(
        &rollout.predecessor,
        &predecessor_entry,
        &directory.join("predecessor.efi"),
    )?;
    let candidate_digest = copy_identity_payload(
        &rollout.candidate,
        &candidate_entry,
        &directory.join("candidate.efi"),
    )?;
    let manifest = RetentionManifest {
        schema: "aos.boot.artifact-storage-manifest/v1".to_string(),
        candidate: rollout.candidate.boot_artifact_contract.clone(),
        candidate_entry,
        candidate_sha256: candidate_digest,
        predecessor: rollout.predecessor.boot_artifact_contract.clone(),
        predecessor_entry,
        predecessor_sha256: predecessor_digest,
    };
    write_atomic(
        &directory.join("manifest.json"),
        &aos_core::json::to_vec(&manifest)?,
    )
}

pub(super) fn copy_identity_payload(
    identity: &ImageIdentity,
    entry: &str,
    destination: &Path,
) -> Result<Sha256Digest> {
    let state = image_state()?;
    let evidence = &generation_for(&state, identity)?
        .boot_provider_state
        .evidence;
    if let Some(source) = &evidence.uki_source_path {
        let source = PayloadSource::parse(source)?;
        if matches!(source, PayloadSource::Staged(_)) {
            let bytes = checked_staged_bytes(
                evidence,
                &source.resolve(Path::new(BOOT_ROOT), Path::new(IMAGE_PROFILE)),
            )?;
            let digest = Sha256Digest::of_bytes(&bytes);
            match read_regular_optional(destination, RegularReadOptions::nofollow(bytes.len())) {
                Ok(Some(existing)) => {
                    ensure!(existing == bytes, "retained staged UKI changed");
                }
                Ok(None) => write_atomic(destination, &bytes)?,
                Err(FsError::ExceedsLimit { .. } | FsError::NotRegularFile) => {
                    bail!("retained staged UKI changed");
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("reading retained staged UKI {}", destination.display())
                    });
                }
            }
            return Ok(digest);
        }
    }
    copy_payload(entry, destination)
}

pub(super) fn copy_payload(entry: &str, destination: &Path) -> Result<Sha256Digest> {
    let source = Path::new(BOOT_ROOT).join("EFI/Linux").join(entry);
    let mut source_file = open_regular_nofollow(&source, false)
        .with_context(|| format!("opening {}", source.display()))?;
    match open_regular_nofollow(destination, false) {
        Ok(mut existing) => {
            let (digest, _) = hash_reader_bounded(&mut source_file, MAX_UKI_BYTES)
                .with_context(|| format!("hashing {}", source.display()))?;
            let (existing_digest, _) = hash_reader_bounded(&mut existing, MAX_UKI_BYTES)
                .with_context(|| format!("hashing {}", destination.display()))?;
            ensure!(
                existing_digest == digest,
                "retained boot payload differs from the installed entry"
            );
            return Ok(digest);
        }
        Err(FsError::NotRegularFile) => {
            bail!("retained boot payload is not a regular file");
        }
        Err(error) if error.is_not_found() => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", destination.display()));
        }
    }
    let staged = StagedFile::new(destination, AtomicWriteOptions::new().mode(0o600))
        .with_context(|| format!("staging retained boot payload {}", destination.display()))?;
    let mut writer = Sha256Writer::new(staged);
    copy_bounded(&mut source_file, &mut writer, MAX_UKI_BYTES)
        .with_context(|| format!("copying {}", source.display()))?;
    let (staged, digest, _) = writer.finalize();
    staged
        .persist(OverwritePolicy::FailIfExists, Durability::Full)
        .with_context(|| format!("publishing retained boot payload {}", destination.display()))?;
    Ok(digest)
}

pub(super) fn release_payloads(rollout: &RolloutRequest) -> Result<()> {
    let directory = retention_directory(rollout)?;
    let mut retained = None;
    if directory.exists() {
        let manifest_path = directory.join("manifest.json");
        let bytes = read_regular(
            &manifest_path,
            RegularReadOptions::nofollow(MAX_MANIFEST_BYTES),
        )
        .with_context(|| format!("reading {}", manifest_path.display()))?;
        let manifest: RetentionManifest = serde_json::from_slice(&bytes)?;
        validate_retention(rollout, &manifest_path, &manifest)?;
        retained = Some(manifest);
    }
    if let Some(retained) = retained.as_ref() {
        remove_inactive_payload(rollout, retained)?;
    } else {
        ensure!(
            physical_release_observed(rollout)?,
            "missing retention manifest does not prove physical release"
        );
    }
    match fs::remove_dir_all(&directory) {
        Ok(()) => sync_parent(&directory),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", directory.display())),
    }
}

// A missing private manifest alone cannot authorize discarding a physical
// lease. Its exact inactive generation must already record completed retirement,
// with both normal/counting and hidden payload namespaces durably empty.
pub(super) fn physical_release_observed(rollout: &RolloutRequest) -> Result<bool> {
    let state = image_state()?;
    if now_millis()? < rollout.retention_expires_at_millis {
        return Ok(false);
    }
    let candidate = generation_for(&state, &rollout.candidate)?;
    let predecessor = generation_for(&state, &rollout.predecessor)?;
    let inactive = if state.running == candidate.number {
        predecessor
    } else if state.running == predecessor.number {
        candidate
    } else {
        bail!("running image is outside the checked release pair");
    };
    if !inactive.boot_provider_state.evidence.retired
        || state.pending == Some(inactive.number)
        || state.active_rollout.is_some()
    {
        return Ok(false);
    }
    match fs::symlink_metadata(retention_directory(rollout)?) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    retired_payload_is_absent(Path::new(BOOT_ROOT), Path::new(IMAGE_PROFILE), inactive)
}

pub(super) fn retired_payload_is_absent(
    boot_root: &Path,
    profile: &Path,
    inactive: &ImageGeneration,
) -> Result<bool> {
    let evidence = &inactive.boot_provider_state.evidence;
    let entry = safe_entry_path(&evidence.installed_entry)?;
    let filename = entry
        .file_name()
        .and_then(|name| name.to_str())
        .context("retired generation entry is not UTF-8")?;
    let stable = stable_entry(filename)?;
    let stem = stable.strip_suffix(".efi").context("entry has no suffix")?;
    for member in fs::read_dir(boot_root.join("EFI/Linux"))? {
        let member = member?;
        let name = member.file_name();
        let name = name.to_str().context("boot payload name is not UTF-8")?;
        let payload = name
            .strip_suffix(".measurement.sig")
            .or_else(|| name.strip_suffix(".measurement"))
            .unwrap_or(name);
        if payload == stable
            || (payload.starts_with(&format!("{stem}+")) && payload.ends_with(".efi"))
        {
            stable_entry(payload)?;
            return Ok(false);
        }
    }
    let paths = match staged_payload_paths(evidence, profile)? {
        Some(paths) => paths,
        None => evidence
            .uki_source_path
            .as_deref()
            .map(|source| -> Result<_> {
                let source = PayloadSource::parse(source)?.resolve(boot_root, profile);
                Ok(["", ".measurement", ".measurement.sig"]
                    .iter()
                    .map(|suffix| PathBuf::from(format!("{}{suffix}", source.display())))
                    .collect::<Vec<_>>())
            })
            .transpose()?
            .unwrap_or_default(),
    };
    for path in paths {
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(true)
}

pub(super) fn validate_retention(
    rollout: &RolloutRequest,
    manifest_path: &Path,
    retained: &RetentionManifest,
) -> Result<()> {
    let directory = manifest_path
        .parent()
        .context("retention manifest has no parent")?;
    let metadata = fs::symlink_metadata(directory)?;
    ensure!(
        metadata.file_type().is_dir(),
        "boot payload retention path is not a directory"
    );
    ensure!(
        metadata.permissions().mode() & 0o077 == 0,
        "boot payload retention directory is not private"
    );
    ensure!(
        retained.schema == "aos.boot.artifact-storage-manifest/v1",
        "unsupported boot payload retention manifest"
    );
    ensure!(
        retained.candidate == rollout.candidate.boot_artifact_contract,
        "retained candidate differs from the checked rollout"
    );
    ensure!(
        retained.predecessor == rollout.predecessor.boot_artifact_contract,
        "retained predecessor differs from the checked rollout"
    );
    for (name, expected) in [
        ("candidate.efi", retained.candidate_sha256),
        ("predecessor.efi", retained.predecessor_sha256),
    ] {
        let path = directory.join(name);
        let mut file = match open_regular_nofollow(&path, false) {
            Ok(file) => file,
            Err(FsError::NotRegularFile) => bail!("retained boot payload is not a regular file"),
            Err(error) => {
                return Err(error).with_context(|| format!("opening {}", path.display()));
            }
        };
        ensure!(
            Sha256Digest::from_reader(&mut file)? == expected,
            "retained boot payload digest differs from its manifest"
        );
    }
    Ok(())
}

pub(super) fn remove_inactive_payload(
    rollout: &RolloutRequest,
    retained: &RetentionManifest,
) -> Result<()> {
    let _lock = aos_fs::FileLock::open_private(
        &Path::new(IMAGE_PROFILE).join("candidate-stage.lock"),
        aos_fs::LockMode::TryExclusive,
    )
    .context("another physical image mutation is active")?;
    let state = image_state()?;
    let candidate = generation_for(&state, &rollout.candidate)?;
    let predecessor = generation_for(&state, &rollout.predecessor)?;
    let (inactive, entry) = if state.running == candidate.number {
        (predecessor, &retained.predecessor_entry)
    } else if state.running == predecessor.number {
        (candidate, &retained.candidate_entry)
    } else {
        bail!("running image is outside the checked rollout pair");
    };
    let state_path = Path::new(IMAGE_PROFILE).join("state.json");
    let state_bytes = read_regular(
        &state_path,
        RegularReadOptions::nofollow(MAX_IMAGE_STATE_BYTES),
    )
    .with_context(|| format!("reading {}", state_path.display()))?;
    let mut document: serde_json::Value = serde_json::from_slice(&state_bytes)?;
    ensure!(
        document.get("pending").and_then(serde_json::Value::as_u64)
            != Some(u64::from(inactive.number)),
        "cannot retire a pending boot candidate"
    );
    ensure!(
        document
            .get("active_rollout")
            .is_none_or(serde_json::Value::is_null),
        "cannot retire an active rollout participant"
    );
    staged_payload_paths(
        &inactive.boot_provider_state.evidence,
        Path::new(IMAGE_PROFILE),
    )?;
    let stable = stable_entry(entry)?;
    let stem = stable
        .strip_suffix(".efi")
        .context("invalid inactive entry")?;
    for member in fs::read_dir(Path::new(BOOT_ROOT).join("EFI/Linux"))? {
        let member = member?;
        let Some(name) = member.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let payload = name
            .strip_suffix(".measurement.sig")
            .or_else(|| name.strip_suffix(".measurement"))
            .unwrap_or(&name);
        if payload == stable
            || (payload.starts_with(&format!("{stem}+")) && payload.ends_with(".efi"))
        {
            stable_entry(payload)?;
            remove_regular_payload(&member.path())?;
        }
    }
    // Keep the retained source until no inactive normal entry can be selected.
    remove_staged_payload(
        &inactive.boot_provider_state.evidence,
        Path::new(IMAGE_PROFILE),
    )?;
    // Publish retirement only after inactive physical bytes are durably absent.
    // The historical native sources remain available for profile provenance.
    let generations = document
        .get_mut("generations")
        .and_then(serde_json::Value::as_array_mut)
        .context("image state omits generation index")?;
    let generation = generations
        .iter_mut()
        .find(|generation| {
            generation.get("number").and_then(serde_json::Value::as_u64)
                == Some(u64::from(inactive.number))
        })
        .context("inactive generation disappeared")?;
    let evidence = generation
        .pointer_mut("/boot_provider_state/evidence")
        .and_then(serde_json::Value::as_object_mut)
        .context("inactive generation omits evidence")?;
    evidence.insert("retired".into(), serde_json::Value::Bool(true));
    write_atomic(&state_path, &serde_json::to_vec(&document)?)
}

pub(super) fn staged_payload_paths(
    evidence: &InstalledBootEntry,
    profile: &Path,
) -> Result<Option<Vec<PathBuf>>> {
    let Some(source) = &evidence.uki_source_path else {
        return Ok(None);
    };
    let PayloadSource::Staged(relative) = PayloadSource::parse(source)? else {
        return Ok(None);
    };
    let source = profile.join(&relative);
    let mut paths = ["", ".measurement", ".measurement.sig"]
        .iter()
        .map(|suffix| PathBuf::from(format!("{}{suffix}", source.display())))
        .collect::<Vec<_>>();
    if let Some(recovery) = &evidence.recovery {
        recovery.validate_identity(evidence.slot.as_deref().context("candidate slot missing")?)?;
        let (uki, entry) = recovery.staged_paths(&relative)?;
        paths.extend([profile.join(uki), profile.join(entry)]);
    }
    Ok(Some(paths))
}

pub(super) fn remove_staged_payload(evidence: &InstalledBootEntry, profile: &Path) -> Result<()> {
    let Some(paths) = staged_payload_paths(evidence, profile)? else {
        return Ok(());
    };
    ensure!(
        fs::canonicalize(profile)? == profile,
        "staged payload profile traverses an alias"
    );
    let parent = paths[0].parent().context("staged payload has no parent")?;
    let candidates = parent.parent().context("staged generation has no parent")?;
    for directory in [candidates, parent] {
        match fs::symlink_metadata(directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir() && fs::canonicalize(directory)? == directory,
                "staged payload parent is not a canonical real directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
    // Validate every owned member before deleting any normal or recovery source.
    for path in &paths {
        match fs::symlink_metadata(path) {
            Ok(metadata) => ensure!(metadata.is_file(), "inactive staged payload is not regular"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    for path in &paths {
        remove_regular_payload(path)?;
    }
    fs::remove_dir(parent)?;
    sync_parent(parent)
}

pub(super) fn remove_regular_payload(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "inactive boot payload is not regular");
            fs::remove_file(path)?;
            sync_parent(path)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
