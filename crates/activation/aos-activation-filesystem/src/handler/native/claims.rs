//! Durable path claims, input validation, ownership resolution, and conflict checks.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::Invocation as NativeInvocation;
use aos_core::Sha256Digest;
use rustix::process::{Gid, Uid};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::handler::{
    StorageOwnership, inspect_regular_file_nofollow, open_directory_nofollow, read_private_record,
    resolve_identity, validate_provider_owned_path, validate_storage_claim,
};

use super::NativeFilesystem;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    pub(super) id: String,
    pub(super) revision: String,
    pub(super) path: PathBuf,
    pub(super) kind: String,
    pub(super) mode: u32,
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    pub(super) digest: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) previous_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) previous_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Input {
    pub(super) path: PathBuf,
    pub(super) mode: String,
    pub(super) owner: Option<String>,
    pub(super) group: Option<String>,
    #[serde(default = "directory_kind")]
    pub(super) kind: String,
    pub(super) source_path: Option<PathBuf>,
    #[serde(default = "default_max_bytes")]
    pub(super) max_bytes: u64,
    pub(super) parent_resource: Option<String>,
}

fn directory_kind() -> String {
    "directory".into()
}

pub(super) fn default_max_bytes() -> u64 {
    16 * 1024 * 1024
}

impl NativeFilesystem {
    pub(super) fn validate_path(&self, path: &Path, allow_symlink: bool) -> Result<()> {
        let roots = self.roots.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        if allow_symlink {
            ensure!(
                path.is_absolute()
                    && path
                        .components()
                        .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                    && !roots.contains(&path)
                    && roots.iter().any(|root| path.starts_with(root)),
                "tree destination is not a normalized mutable entry path"
            );
            // The final entry is deliberately a link; every containing directory
            // still has to be opened without following links.
            open_directory_nofollow(path.parent().context("tree entry has no parent")?)?;
        } else {
            validate_provider_owned_path(path, &roots)?;
        }
        ensure!(
            !path.starts_with(&self.state_root) && !self.state_root.starts_with(path),
            "filesystem path overlaps claim storage"
        );
        Ok(())
    }

    pub(super) fn claim_path(&self, id: &str) -> PathBuf {
        self.state_root.join(format!(
            "{}.json",
            Sha256Digest::of_bytes(id.as_bytes()).hex()
        ))
    }

    pub(super) fn ownership(&self, input: &Input) -> Result<StorageOwnership> {
        Ok(StorageOwnership {
            uid: input
                .owner
                .as_ref()
                .map(|name| {
                    resolve_identity(Path::new("/etc/passwd"), name, 2, "user").map(Uid::from_raw)
                })
                .transpose()?,
            gid: input
                .group
                .as_ref()
                .map(|name| {
                    resolve_identity(Path::new("/etc/group"), name, 2, "group").map(Gid::from_raw)
                })
                .transpose()?,
        })
    }

    pub(super) fn validate_input(&self, input: &Input, mode: u32) -> Result<()> {
        match input.kind.as_str() {
            "directory" => {
                ensure!(
                    input.source_path.is_none(),
                    "directory input has a file source"
                );
            }
            "empty-file" => {
                ensure!(
                    input.source_path.is_none(),
                    "mutable file input has a source"
                );
            }
            "copied-file" => {
                let source = input
                    .source_path
                    .as_ref()
                    .context("copied entry has no source")?;
                inspect_regular_file_nofollow(source, input.max_bytes)?;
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
            }
            _ => bail!("invalid filesystem entry kind"),
        }
        Ok(())
    }

    pub(super) fn check_claim_conflicts(
        &self,
        invocation: &NativeInvocation,
        input: &Input,
        claim: Option<&Claim>,
    ) -> Result<()> {
        for entry in fs::read_dir(&self.state_root)? {
            let entry = entry?;
            if entry
                .path()
                .extension()
                .is_none_or(|extension| extension != "json")
            {
                continue;
            }
            let other: Claim = read_private_record(&entry.path(), "filesystem ownership claim")?
                .context("claim disappeared under the mutation lock")?;
            if other.id != invocation.id {
                let authorized_parent = input.path.starts_with(&other.path)
                    && input.path != other.path
                    && other.kind == "directory"
                    && invocation.effect.dependencies.contains(&other.id)
                    && input.parent_resource.as_ref() == Some(&other.id);
                // Updating an owned directory preserves its existing children.
                // Only an existing same-path claim grants this; new allocations
                // still require explicit parent authorization and reject overlap.
                let retained_children = input.kind == "directory"
                    && claim
                        .is_some_and(|claim| claim.path == input.path && claim.kind == "directory")
                    && other.path != input.path
                    && other.path.starts_with(&input.path);
                if authorized_parent {
                    let metadata = fs::symlink_metadata(&other.path)
                        .context("inspecting explicitly authorized parent directory")?;
                    self.ensure_entry_kind(&metadata, &other)?;
                } else if !retained_children {
                    validate_storage_claim(&input.path, [other.path.clone()])?;
                }
                if let Some(other_previous) = &other.previous_path {
                    validate_storage_claim(&input.path, [other_previous.clone()])?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn ensure_entry_kind(&self, metadata: &fs::Metadata, claim: &Claim) -> Result<()> {
        ensure!(
            match claim.kind.as_str() {
                "directory" => metadata.is_dir() && !metadata.file_type().is_symlink(),
                "copied-file" | "empty-file" => {
                    metadata.is_file() && !metadata.file_type().is_symlink()
                }
                "symlink-tree" => metadata.file_type().is_symlink(),
                _ => false,
            },
            "filesystem entry differs from its durable path claim"
        );
        Ok(())
    }

    pub(super) fn outputs(&self, id: &str, path: &Path) -> Result<serde_json::Value> {
        Ok(json!({
            "path": path.to_str().context("filesystem path is not UTF-8")?,
            "resource": id,
        }))
    }
}
