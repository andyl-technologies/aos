//! Extraction of verified git trees (packages, store maps, provenance, and cache trust) into local cache.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use anyhow::{Context, Result, bail};

use crate::provenance::{self, PACKAGE_PROVENANCE_TRANSPARENCY_LOG};
use crate::registry::repo;
use crate::types::validate_attestation_provenance_ref;

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;

/// Extract package TOML files from a git tree into the output directory.
///
/// Uses `git archive` to export the `packages/` directory from the commit
/// and extract it into the output directory.
pub(super) async fn extract_packages(
    repo_dir: &Path,
    commit: &str,
    output_dir: &Path,
) -> Result<()> {
    extract_tree_dir(repo_dir, commit, "packages", output_dir, true).await
}

/// Materializes the verified registry identity and roster beside provenance.
///
/// Install-time verification binds signing keys and builder identities to the
/// committed registry name, which may differ from the consumer's local alias.
/// These inputs must accompany provenance in the authenticated cache tree.
pub(super) async fn extract_registry_cache_trust(
    repo_dir: &Path,
    commit: &str,
    registry_cache_dir: &Path,
) -> Result<()> {
    tokio::fs::create_dir_all(registry_cache_dir)
        .await
        .with_context(|| format!("creating {}", registry_cache_dir.display()))?;
    for file in ["registry.toml", "keys.toml"] {
        // Replace stale files and symlinks before materializing authenticated
        // bytes, and remove old identities when the selected commit lacks one.
        remove_cached_registry_artifact_target(&registry_cache_dir.join(file)).await?;
        extract_optional_root_file(repo_dir, commit, registry_cache_dir, file).await?;
    }

    Ok(())
}

/// Extract the `store/` realisation graph from a git tree.
///
/// Presence semantics matter here: a registry without a committed `store/`
/// tree must yield NO local `store/` directory - an empty directory would
/// read as a present-but-empty (i.e. malformed/stripped) graph and flip
/// consumer enforcement on against a legacy registry.
pub(super) async fn extract_store(repo_dir: &Path, commit: &str, output_dir: &Path) -> Result<()> {
    extract_tree_dir(repo_dir, commit, "store", output_dir, false).await
}

/// Extract registry-hosted package provenance statements from a git tree.
///
/// Generated statements live under the conventional `provenance/` tree, but
/// older and manually-authored package metadata may point at any safe relative
/// `*.jsonl` artifact path. Sync materializes both forms under the registry
/// cache root so install-time verification can read the declared path without
/// network access.
pub(super) async fn extract_provenance(
    repo_dir: &Path,
    commit: &str,
    packages_dir: &Path,
    registry_cache_dir: &Path,
) -> Result<()> {
    extract_provenance_tree(repo_dir, commit, &registry_cache_dir.join("provenance")).await?;

    let declared_refs = collect_declared_provenance_refs(packages_dir).await?;
    prune_cached_extra_provenance_artifacts(registry_cache_dir, &declared_refs).await?;
    let mut artifact_paths: Vec<String> = declared_refs.iter().cloned().collect();
    if !declared_refs.is_empty() {
        artifact_paths.push(PACKAGE_PROVENANCE_TRANSPARENCY_LOG.to_string());
    }
    // Load and validate the replacement set before touching matching cache files.
    // Any failure still removes every declared artifact, so stale provenance
    // cannot survive an unsuccessful refresh.
    let artifacts = repo::read_required_blobs_at(repo_dir, commit, &artifact_paths).await;
    let artifacts = match artifacts {
        Ok(artifacts) => artifacts,
        Err(error) => {
            clear_provenance_artifacts(&artifact_paths, registry_cache_dir).await?;
            return Err(error);
        }
    };
    if let Some(log_bytes) = artifacts.get(PACKAGE_PROVENANCE_TRANSPARENCY_LOG) {
        let validation = std::str::from_utf8(log_bytes)
            .context("reading package transparency log as UTF-8")
            .and_then(provenance::validate_transparency_log);
        if let Err(error) = validation {
            clear_provenance_artifacts(&artifact_paths, registry_cache_dir).await?;
            return Err(error).context("validating package transparency log");
        }
    }
    for (provenance_ref, bytes) in artifacts {
        if let Err(error) =
            write_required_registry_blob(&provenance_ref, &bytes, registry_cache_dir).await
        {
            clear_provenance_artifacts(&artifact_paths, registry_cache_dir).await?;
            return Err(error);
        }
    }

    Ok(())
}

/// Extract the generated `provenance/` tree from a registry commit.
///
/// Presence semantics match `store/`: a registry without a committed
/// `provenance/` tree must yield no local directory, and dropping the tree
/// upstream must remove stale local statements.
pub(super) async fn extract_provenance_tree(
    repo_dir: &Path,
    commit: &str,
    output_dir: &Path,
) -> Result<()> {
    extract_tree_dir(repo_dir, commit, "provenance", output_dir, false).await
}

/// Collect provenance references declared by package TOML files.
pub(super) async fn collect_declared_provenance_refs(
    packages_dir: &Path,
) -> Result<BTreeSet<String>> {
    let mut refs = BTreeSet::new();
    let mut buckets = match tokio::fs::read_dir(packages_dir).await {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(refs),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("reading packages directory {}", packages_dir.display()));
        }
    };

    while let Some(bucket) = buckets
        .next_entry()
        .await
        .with_context(|| format!("reading packages directory {}", packages_dir.display()))?
    {
        let bucket_type = bucket
            .file_type()
            .await
            .with_context(|| format!("reading package bucket {}", bucket.path().display()))?;
        if !bucket_type.is_dir() {
            continue;
        }

        let bucket_path = bucket.path();
        let mut packages = tokio::fs::read_dir(&bucket_path)
            .await
            .with_context(|| format!("reading package bucket {}", bucket_path.display()))?;
        while let Some(package) = packages
            .next_entry()
            .await
            .with_context(|| format!("reading package bucket {}", bucket_path.display()))?
        {
            let path = package.path();
            let package_type = package
                .file_type()
                .await
                .with_context(|| format!("reading package metadata {}", path.display()))?;
            if !package_type.is_file()
                || path.extension().and_then(|ext| ext.to_str()) != Some("toml")
            {
                continue;
            }
            let read_path = path.clone();
            let content = tokio::task::spawn_blocking(move || {
                aos_fs::read_regular_to_string(
                    &read_path,
                    aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
                )
                .with_context(|| format!("reading package metadata {}", read_path.display()))
            })
            .await
            .context("joining package metadata read task")??;
            refs.extend(collect_provenance_refs_from_toml(&content, &path)?);
        }
    }

    Ok(refs)
}

/// Collect provenance references from one package TOML document.
pub(super) fn collect_provenance_refs_from_toml(
    content: &str,
    source: &Path,
) -> Result<BTreeSet<String>> {
    let value = content
        .parse::<toml::Value>()
        .with_context(|| format!("parsing package metadata {}", source.display()))?;
    let mut refs = BTreeSet::new();

    let Some(versions) = value.get("versions").and_then(toml::Value::as_array) else {
        return Ok(refs);
    };

    for version in versions {
        let Some(platforms) = version.get("platforms").and_then(toml::Value::as_table) else {
            continue;
        };
        for (platform, entry) in platforms {
            let Some(provenance) = entry.get("provenance") else {
                continue;
            };
            let Some(provenance_ref) = provenance.as_str() else {
                bail!(
                    "attestation provenance in {} for platform '{}' must be a string",
                    source.display(),
                    platform,
                );
            };
            validate_attestation_provenance_ref(provenance_ref).with_context(|| {
                format!(
                    "validating attestation provenance in {} for platform '{}'",
                    source.display(),
                    platform,
                )
            })?;
            refs.insert(provenance_ref.to_string());
        }
    }

    Ok(refs)
}

/// Remove stale non-generated provenance JSONL artifacts from the cache.
pub(super) async fn prune_cached_extra_provenance_artifacts(
    registry_cache_dir: &Path,
    declared_refs: &BTreeSet<String>,
) -> Result<()> {
    let mut stack = vec![registry_cache_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let mut entries = match tokio::fs::read_dir(&dir).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading registry cache {}", dir.display()));
            }
        };

        while let Some(entry) = entries
            .next_entry()
            .await
            .with_context(|| format!("reading registry cache {}", dir.display()))?
        {
            let path = entry.path();
            let file_type = entry
                .file_type()
                .await
                .with_context(|| format!("reading cached artifact {}", path.display()))?;
            let Some(relative_ref) = registry_cache_relative_ref(registry_cache_dir, &path) else {
                continue;
            };
            if cache_tree_is_owned_elsewhere(&relative_ref) {
                continue;
            }
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            if !relative_ref.ends_with(".jsonl") || declared_refs.contains(&relative_ref) {
                continue;
            }
            tokio::fs::remove_file(&path).await.with_context(|| {
                format!("removing stale provenance artifact {}", path.display())
            })?;
        }
    }

    Ok(())
}

/// Invalidates the complete declared set after a failed artifact refresh.
pub(super) async fn clear_provenance_artifacts(
    paths: &[String],
    registry_cache_dir: &Path,
) -> Result<()> {
    for tree_path in paths {
        validate_extractable_registry_blob_ref(tree_path)?;
        ensure_registry_artifact_parent(registry_cache_dir, tree_path).await?;
        remove_cached_registry_artifact_target(&registry_cache_dir.join(tree_path)).await?;
    }
    Ok(())
}

/// Write one content-verified registry artifact blob atomically into the cache root.
pub(super) async fn write_required_registry_blob(
    tree_path: &str,
    content: &[u8],
    registry_cache_dir: &Path,
) -> Result<()> {
    validate_extractable_registry_blob_ref(tree_path)?;
    let output_path = registry_cache_dir.join(Path::new(tree_path));
    ensure_registry_artifact_parent(registry_cache_dir, tree_path).await?;
    let content_owned = content.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if cached_artifact_matches(&output_path, &content_owned)? {
            return Ok(());
        }
        if let Ok(meta) = std::fs::symlink_metadata(&output_path)
            && meta.is_dir()
        {
            bail!(
                "cached registry artifact '{}' must be a file",
                output_path.display()
            );
        }

        aos_fs::write_atomic(
            &output_path,
            &content_owned,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("persisting registry artifact {}", output_path.display()))
    })
    .await
    .context("joining registry artifact persistence task")??;
    Ok(())
}

/// Compares an ordinary cached artifact without following symlinks or opening FIFOs.
pub(super) fn cached_artifact_matches(path: &Path, content: &[u8]) -> Result<bool> {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return Ok(false);
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !metadata.is_file() || metadata.len() != content.len() as u64 {
        return Ok(false);
    }
    match aos_core::io::read_bounded(file, content.len()) {
        Ok(cached) => Ok(cached == content),
        Err(aos_core::io::BoundedReadError::ExceedsLimit { .. }) => Ok(false),
        Err(aos_core::io::BoundedReadError::Io(err)) => {
            Err(err).with_context(|| format!("reading {}", path.display()))
        }
    }
}

pub(super) fn validate_extractable_registry_blob_ref(tree_path: &str) -> Result<()> {
    if tree_path == PACKAGE_PROVENANCE_TRANSPARENCY_LOG {
        return Ok(());
    }
    validate_attestation_provenance_ref(tree_path)
}

/// Ensure the parent directories for a cached registry artifact are real dirs.
pub(super) async fn ensure_registry_artifact_parent(
    registry_cache_dir: &Path,
    tree_path: &str,
) -> Result<()> {
    let mut current = registry_cache_dir.to_path_buf();
    let Some(parent) = Path::new(tree_path).parent() else {
        return Ok(());
    };
    for component in parent.components() {
        let Component::Normal(part) = component else {
            bail!("registry artifact path '{tree_path}' must not contain '.', '..', or prefixes");
        };
        current.push(part);
        match tokio::fs::symlink_metadata(&current).await {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!(
                    "cached registry artifact parent '{}' must not be a symlink",
                    current.display()
                );
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                bail!(
                    "cached registry artifact parent '{}' must be a directory",
                    current.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                tokio::fs::create_dir(&current)
                    .await
                    .with_context(|| format!("creating {}", current.display()))?;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("reading cached artifact parent {}", current.display())
                });
            }
        }
    }
    Ok(())
}

/// Remove a stale cached artifact target before validating the new commit blob.
pub(super) async fn remove_cached_registry_artifact_target(output_path: &Path) -> Result<()> {
    match tokio::fs::symlink_metadata(output_path).await {
        Ok(meta) if meta.is_dir() => {
            bail!(
                "cached registry artifact '{}' must be a file",
                output_path.display()
            );
        }
        Ok(_) => {
            tokio::fs::remove_file(output_path).await.with_context(|| {
                format!("removing stale registry artifact {}", output_path.display())
            })?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("reading cached registry artifact {}", output_path.display())
            });
        }
    }
    Ok(())
}

/// Convert a cache path back to a slash-separated registry artifact ref.
pub(super) fn registry_cache_relative_ref(
    registry_cache_dir: &Path,
    path: &Path,
) -> Option<String> {
    let relative = path.strip_prefix(registry_cache_dir).ok()?;
    let mut parts = Vec::new();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return None;
        };
        parts.push(part.to_str()?.to_string());
    }
    Some(parts.join("/"))
}

/// `true` when a cache subtree is managed by another extraction step.
pub(super) fn cache_tree_is_owned_elsewhere(relative_ref: &str) -> bool {
    matches!(
        relative_ref.split('/').next(),
        Some("packages" | "store" | "provenance" | "repo.git" | "transparency")
    )
}

/// Replace `output_dir` with the contents of `commit:tree_path/`.
///
/// The repository layer verifies and reuses identical cached trees, replacing
/// mismatches so deletions propagate. When the tree path is absent from the commit,
/// `create_empty_when_absent` selects between leaving an empty directory
/// (the historical behavior for `packages/`) and leaving no directory at
/// all (required for `store/`, where presence is meaningful).
pub(super) async fn extract_tree_dir(
    repo_dir: &Path,
    commit: &str,
    tree_path: &str,
    output_dir: &Path,
    create_empty_when_absent: bool,
) -> Result<()> {
    // libgit2 tree walk replaces `git archive <commit> <tree_path>/ | tar -x
    // --strip-components=1`: it materializes `commit:tree_path/` directly,
    // preserving file modes and symlinks, and handles the absent-path case via
    // `create_empty_when_absent`.
    repo::extract_tree_dir(
        repo_dir,
        commit,
        tree_path,
        output_dir,
        create_empty_when_absent,
    )
    .await
    .with_context(|| format!("extracting {tree_path} from commit {commit}"))
}

/// Extract repo-root support files into `target_dir`.
///
/// Missing files are non-fatal: `apm install` falls back to the registry URL
/// when no cache config is present, and older registries may not have a
/// committed trust roster. Any stale local copy is removed when the upstream
/// tree no longer contains the file.
///
/// # Errors
///
/// Returns an error if the target directory cannot be created, a `git show`
/// fails for a reason other than the file being absent, or a file cannot be
/// written or removed.
pub async fn extract_registry_root(repo_dir: &Path, commit: &str, target_dir: &Path) -> Result<()> {
    tokio::fs::create_dir_all(target_dir)
        .await
        .with_context(|| format!("creating {}", target_dir.display()))?;

    for file in [
        "registry.toml",
        "keys.toml",
        "sb-certs.toml",
        ".gitattributes",
    ] {
        extract_optional_root_file(repo_dir, commit, target_dir, file).await?;
    }

    Ok(())
}

/// Copy `commit:file` into `target_dir`, removing a stale local copy when
/// the commit no longer contains the file.
pub(super) async fn extract_optional_root_file(
    repo_dir: &Path,
    commit: &str,
    target_dir: &Path,
    file: &str,
) -> Result<()> {
    let dest = target_dir.join(file);
    match repo::read_blob_at(repo_dir, commit, file)
        .await
        .with_context(|| format!("reading {commit}:{file}"))?
    {
        Some(content) => {
            let dest_owned = dest.clone();
            tokio::task::spawn_blocking(move || {
                aos_fs::write_atomic(
                    &dest_owned,
                    &content,
                    aos_fs::AtomicWriteOptions::new().mode(0o644),
                )
                .with_context(|| format!("writing {}", dest_owned.display()))
            })
            .await
            .context("joining registry root file write task")??;
        }
        None => match tokio::fs::remove_file(&dest).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("removing stale {}", dest.display()));
            }
        },
    }
    Ok(())
}

/// Count .toml files in a packages directory.
pub(super) async fn count_toml_files(dir: &Path) -> usize {
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return 0;
    };

    let mut count = 0;
    while let Ok(Some(letter_entry)) = entries.next_entry().await {
        if !letter_entry
            .file_type()
            .await
            .is_ok_and(|file_type| file_type.is_dir())
        {
            continue;
        }
        let letter_path = letter_entry.path();
        let Ok(mut sub) = tokio::fs::read_dir(&letter_path).await else {
            continue;
        };
        while let Ok(Some(entry)) = sub.next_entry().await {
            if entry
                .path()
                .extension()
                .map(|e| e == "toml")
                .unwrap_or(false)
            {
                count += 1;
            }
        }
    }
    count
}
