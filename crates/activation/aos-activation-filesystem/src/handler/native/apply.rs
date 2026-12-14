//! Claimed filesystem entry creation, updates, moves, and quarantined removal.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::Invocation as NativeInvocation;
use aos_core::Sha256Digest;
use rustix::fs::fstat;
use rustix::process::{Gid, Uid};
use serde_json::json;

use crate::handler::{
    StorageOwnership, allocate_file_nofollow, apply_metadata, copy_file_atomic_guarded,
    create_directory_nofollow, open_directory_nofollow, parse_mode, remove_directory_guarded,
    symlink_tree_atomic, sync_parent, write_private_record,
};

use super::NativeFilesystem;
use super::claims::{Claim, Input};

impl NativeFilesystem {
    pub(super) fn handle_remove(
        &self,
        input: &Input,
        claim_path: &Path,
        claim: Option<&Claim>,
    ) -> Result<serde_json::Value> {
        if let Some(claim) = claim {
            if claim.path == input.path {
                if let Some(previous_path) = &claim.previous_path
                    && previous_path != &claim.path
                {
                    let previous_kind = claim
                        .previous_kind
                        .as_deref()
                        .unwrap_or(claim.kind.as_str());
                    self.validate_path(previous_path, previous_kind == "symlink-tree")?;
                    let previous_claim = Claim {
                        path: previous_path.clone(),
                        kind: previous_kind.to_owned(),
                        ..claim.clone()
                    };
                    self.remove(previous_path, Some(&previous_claim))?;
                }
                self.remove(&input.path, Some(claim))?;
            } else if claim.pending && claim.previous_path.as_deref() == Some(input.path.as_path())
            {
                self.validate_path(&claim.path, claim.kind == "symlink-tree")?;
                self.remove(&claim.path, Some(claim))?;
                let previous_kind = claim
                    .previous_kind
                    .as_deref()
                    .unwrap_or(claim.kind.as_str());
                let previous_claim = Claim {
                    path: input.path.clone(),
                    kind: previous_kind.to_owned(),
                    ..claim.clone()
                };
                self.remove(&input.path, Some(&previous_claim))?;
            } else {
                self.remove(&input.path, Some(claim))?;
            }
        } else {
            self.remove(&input.path, None)?;
        }
        match fs::remove_file(claim_path) {
            Ok(()) => File::open(&self.state_root)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(json!({}))
    }

    pub(super) fn handle_apply(
        &self,
        operation: &str,
        invocation: &NativeInvocation,
        input: &Input,
        claim_path: &Path,
        claim: Option<&Claim>,
    ) -> Result<serde_json::Value> {
        let mode = parse_mode(&input.mode)?;
        let ownership = self.ownership(input)?;
        self.validate_input(input, mode)?;
        self.check_claim_conflicts(invocation, input, claim)?;

        // Validate existing filesystem entries and determine any path
        // retired by a move before persisting the pending claim.
        let previous = match claim {
            None => {
                ensure!(
                    matches!(
                        fs::symlink_metadata(&input.path),
                        Err(error) if error.kind() == io::ErrorKind::NotFound
                    ),
                    "existing filesystem path has no ownership claim"
                );
                None
            }
            Some(existing) if existing.path == input.path => {
                match fs::symlink_metadata(&input.path) {
                    Ok(metadata) => self.ensure_entry_kind(&metadata, existing)?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                if let Some(previous_path) = existing
                    .previous_path
                    .as_ref()
                    .filter(|path| *path != &input.path)
                {
                    let previous_kind = existing
                        .previous_kind
                        .as_deref()
                        .unwrap_or(existing.kind.as_str());
                    self.validate_path(previous_path, previous_kind == "symlink-tree")?;
                    Some((previous_path.clone(), previous_kind.to_owned()))
                } else {
                    None
                }
            }
            Some(existing) => {
                if existing.previous_path.as_deref() != Some(input.path.as_path()) {
                    ensure!(
                        matches!(
                            fs::symlink_metadata(&input.path),
                            Err(error) if error.kind() == io::ErrorKind::NotFound
                        ),
                        "replacement filesystem path has no ownership claim"
                    );
                }
                self.validate_path(&existing.path, existing.kind == "symlink-tree")?;
                if let Some(older_path) = existing
                    .previous_path
                    .as_ref()
                    .filter(|path| *path != &existing.path && *path != &input.path)
                {
                    let older_kind = existing
                        .previous_kind
                        .as_deref()
                        .unwrap_or(existing.kind.as_str());
                    self.validate_path(older_path, older_kind == "symlink-tree")?;
                    let older_claim = Claim {
                        path: older_path.clone(),
                        kind: older_kind.to_owned(),
                        ..existing.clone()
                    };
                    self.remove(older_path, Some(&older_claim))?;
                }
                Some((existing.path.clone(), existing.kind.clone()))
            }
        };

        // Persist and fsync the pending claim BEFORE mutating the live
        // filesystem so a crash after creation never leaves an
        // unclaimed path that blocks recovery.
        let pending = Claim {
            id: invocation.id.clone(),
            revision: invocation.revision.clone(),
            path: input.path.clone(),
            kind: input.kind.clone(),
            mode,
            uid: ownership.uid.map(Uid::as_raw),
            gid: ownership.gid.map(Gid::as_raw),
            digest: None,
            pending: true,
            previous_path: previous.as_ref().map(|(path, _)| path.clone()),
            previous_kind: previous.as_ref().map(|(_, kind)| kind.clone()),
        };
        write_private_record(&self.state_root, claim_path, &pending)?;

        if operation == "privilegedExecutable" {
            create_directory_nofollow(
                Path::new("/run/wrappers/bin"),
                0o755,
                StorageOwnership {
                    uid: Some(Uid::ROOT),
                    gid: Some(Gid::ROOT),
                },
                true,
            )?;
        }
        if let Some((old_path, old_kind)) = previous {
            let old_claim = Claim {
                path: old_path,
                kind: old_kind,
                ..pending.clone()
            };
            self.remove(&old_claim.path, Some(&old_claim))?;
        }
        let installed = self.apply(invocation, input, Some(&pending))?;
        write_private_record(&self.state_root, claim_path, &installed)?;
        self.outputs(&invocation.id, &input.path)
    }

    fn apply(
        &self,
        invocation: &NativeInvocation,
        input: &Input,
        claim: Option<&Claim>,
    ) -> Result<Claim> {
        let mode = parse_mode(&input.mode)?;
        let ownership = self.ownership(input)?;
        let expected_identity = if let Some(claim) = claim {
            ensure!(
                claim.id == invocation.id,
                "filesystem claim belongs to another effect"
            );
            match fs::symlink_metadata(&input.path) {
                Ok(metadata) => {
                    ensure!(
                        claim.path == input.path,
                        "existing filesystem path has no ownership claim"
                    );
                    self.ensure_entry_kind(&metadata, claim)?;
                    Some((metadata.dev(), metadata.ino()))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };

        let digest = match input.kind.as_str() {
            "directory" => {
                ensure!(
                    input.source_path.is_none(),
                    "directory input has a file source"
                );
                if let Some(expected) = expected_identity {
                    let descriptor = open_directory_nofollow(&input.path)?;
                    let metadata = fstat(&descriptor)?;
                    ensure!(
                        (metadata.st_dev, metadata.st_ino) == expected,
                        "directory changed before mutation"
                    );
                    apply_metadata(&descriptor, mode, ownership)?;
                } else {
                    create_directory_nofollow(&input.path, mode, ownership, false)?;
                }
                None
            }
            "empty-file" => {
                ensure!(
                    input.source_path.is_none(),
                    "mutable file input has a source"
                );
                allocate_file_nofollow(&input.path, mode, ownership, expected_identity)?;
                None
            }
            "copied-file" => {
                let source = input
                    .source_path
                    .as_ref()
                    .context("copied entry has no source")?;
                let digest = copy_file_atomic_guarded(
                    source,
                    &input.path,
                    input.max_bytes,
                    mode,
                    ownership,
                    expected_identity,
                )?;
                Some(digest)
            }
            "symlink-tree" => {
                ensure!(
                    mode == 0o777,
                    "symlink modes are fixed; source tree retains its immutable modes"
                );
                let source = input
                    .source_path
                    .as_ref()
                    .context("tree entry has no source")?;
                ensure!(
                    source.is_absolute()
                        && self
                            .immutable_roots
                            .iter()
                            .any(|root| source.starts_with(root)),
                    "tree source is outside retained immutable roots"
                );
                let canonical = fs::canonicalize(source)?;
                ensure!(
                    self.immutable_roots
                        .iter()
                        .any(|root| canonical.starts_with(root))
                        && fs::metadata(&canonical)?.is_dir(),
                    "tree source is not an immutable directory"
                );
                symlink_tree_atomic(&canonical, &input.path, ownership, expected_identity)?;
                Some(Sha256Digest::of_bytes(
                    canonical.as_os_str().as_encoded_bytes(),
                ))
            }
            _ => bail!("invalid filesystem entry kind"),
        };
        sync_parent(&input.path)?;
        Ok(Claim {
            id: invocation.id.clone(),
            revision: invocation.revision.clone(),
            path: input.path.clone(),
            kind: input.kind.clone(),
            mode,
            uid: ownership.uid.map(Uid::as_raw),
            gid: ownership.gid.map(Gid::as_raw),
            digest,
            pending: false,
            previous_path: None,
            previous_kind: None,
        })
    }

    fn remove(&self, path: &Path, claim: Option<&Claim>) -> Result<()> {
        let Some(claim) = claim else {
            ensure!(
                matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound),
                "refusing to remove an unclaimed path"
            );
            return Ok(());
        };
        ensure!(claim.path == path, "removal path differs from claim");
        let quarantine = path.with_file_name(format!(
            ".aos-native-release-{}",
            Sha256Digest::of_bytes(claim.id.as_bytes()).hex()
        ));
        let expected_identity = match fs::symlink_metadata(path) {
            Ok(metadata) => {
                self.ensure_entry_kind(&metadata, claim)?;
                let renamed = rustix::fs::renameat_with(
                    rustix::fs::CWD,
                    path,
                    rustix::fs::CWD,
                    &quarantine,
                    rustix::fs::RenameFlags::NOREPLACE,
                );
                if renamed == Err(rustix::io::Errno::XDEV) && claim.kind == "directory" {
                    // OverlayFS may refuse to rename an inherited directory.
                    // Keep the claim until descriptor-bound removal completes;
                    // interrupted removal can resume at the same owned path.
                    ensure!(
                        matches!(fs::symlink_metadata(&quarantine), Err(error) if error.kind() == io::ErrorKind::NotFound),
                        "filesystem release quarantine already exists"
                    );
                    remove_directory_guarded(path, (metadata.dev(), metadata.ino()))?;
                    sync_parent(path)?;
                    return Ok(());
                }
                renamed?;
                sync_parent(path)?;
                Some((metadata.dev(), metadata.ino()))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        match fs::symlink_metadata(&quarantine) {
            Ok(metadata) => {
                self.ensure_entry_kind(&metadata, claim)?;
                if let Some(expected) = expected_identity {
                    ensure!(
                        (metadata.dev(), metadata.ino()) == expected,
                        "filesystem entry changed before release"
                    );
                }
                if claim.kind == "directory" {
                    fs::remove_dir_all(&quarantine)?;
                } else {
                    fs::remove_file(&quarantine)?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // An interrupted unlink may already have removed both paths. A retry
        // must still make that removal durable before releasing the claim.
        sync_parent(path)?;
        Ok(())
    }
}
