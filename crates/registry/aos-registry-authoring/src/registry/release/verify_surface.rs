//! Surface digest computation, catalog verification, and materialized release checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_oci_types::CONTAINER_RELEASE_SIDECAR_PATH;
use aos_registry_format::release::RegistryReleaseEntry;
use git2::{Repository, StatusOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::registry::keys;
use crate::registry::parse::{parse_package_file, parse_registry_matching};
use crate::registry::store::StoreMap;
use aos_registry_format::consumer::{package_name_bucket, validate_registry_name};

const DIGEST_DOMAIN: &[u8] = b"aos.registry-release-surface/v1\0";
const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;

/// Digests expected after all entries have been materialized.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySurfaceDigests {
    /// Digest of package, container, documentation, provenance, and transparency data.
    pub catalog: String,
    /// Digest of the complete registry store graph.
    pub store_graph: String,
    /// Digest of registry, trust-roster, Secure Boot, and TUF policy files.
    pub policy: String,
}

/// One exact file in the generated registry static surface.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryStaticSurfaceFile {
    /// Slash-separated origin-relative path.
    pub path: String,
    /// Publication ordering class.
    pub class: String,
    /// Exact byte length.
    pub byte_size: u64,
    /// SHA-256 of the exact upload bytes.
    pub sha256: String,
}

pub(super) fn sha256_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", aos_core::digest::sha256_hex(bytes))
}

pub(super) fn verify_catalog_metadata(directory: &Path) -> Result<()> {
    let registry = crate::registry_ops::local_registry_name(directory)?;
    let trusted_keys = keys::load_keys_toml(directory)?
        .map(|roster| {
            roster
                .active
                .into_iter()
                .map(|entry| entry.key)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    aos_registry_client::registry::tuf::verify_worktree_metadata(
        directory,
        &registry,
        &trusted_keys,
    )
    .context("verifying the candidate catalog TUF metadata before signing")?;
    Ok(())
}

pub(super) fn validate_container_graph(
    directory: &Path,
    release: &str,
    graph: &aos_registry_format::staging::StageContainerGraph,
) -> Result<()> {
    graph.validate(
        &crate::registry::container_stage::graph_objects(graph),
        release,
    )?;
    let sidecar_path = directory.join(CONTAINER_RELEASE_SIDECAR_PATH);
    let sidecar_bytes = aos_fs::read_regular(
        &sidecar_path,
        aos_fs::RegularReadOptions::nofollow(aos_oci_types::limits::MAX_JSON_BYTES),
    )
    .with_context(|| format!("reading container sidecar {}", sidecar_path.display()))?;
    let sidecar = aos_oci_types::ContainerRelease::from_canonical_json(&sidecar_bytes)?;
    if sidecar != graph.release {
        bail!("reviewed container graph differs from its signed catalog sidecar");
    }
    Ok(())
}

/// Collects the exact byte identities of a generated static publication.
///
/// # Errors
///
/// Returns an error for invalid origin paths or unreadable surface bytes.
pub fn collect_static_surface(directory: &Path) -> Result<Vec<RegistryStaticSurfaceFile>> {
    crate::registry::static_upload::collect_static_origin_files(directory)?
        .into_iter()
        .map(|file| {
            let (byte_size, sha256) = sha256_file(&file.source)?;
            Ok(RegistryStaticSurfaceFile {
                path: file.relative_path,
                class: format!("{:?}", file.class).to_ascii_lowercase(),
                byte_size,
                sha256,
            })
        })
        .collect()
}

pub(super) fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let file = aos_fs::open_regular(path, aos_fs::OpenRegularOptions::nofollow())
        .with_context(|| format!("opening {}", path.display()))?;
    let expected_size = file.metadata()?.len();
    let (digest, observed_size) =
        aos_core::io::hash_reader(&file).with_context(|| format!("hashing {}", path.display()))?;
    if observed_size != expected_size || file.metadata()?.len() != expected_size {
        bail!("file changed while hashing: {}", path.display());
    }
    Ok((observed_size, digest.to_string()))
}

pub(super) fn validate_source(source: &Path, base_commit: &str, release: &str) -> Result<()> {
    let repository = Repository::open(source)
        .with_context(|| format!("opening source registry {}", source.display()))?;
    require_clean(&repository)?;
    require_head(source, base_commit)?;
    if repository
        .find_reference(&format!("refs/tags/{release}"))
        .is_ok()
    {
        bail!("registry release tag '{release}' already exists");
    }
    Ok(())
}

pub(super) fn require_clean(repository: &Repository) -> Result<()> {
    let mut options = StatusOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false);
    if !repository.statuses(Some(&mut options))?.is_empty() {
        bail!("source registry worktree is not clean");
    }
    Ok(())
}

pub(super) fn require_head(directory: &Path, expected: &str) -> Result<()> {
    let repository = Repository::open(directory)
        .with_context(|| format!("opening registry {}", directory.display()))?;
    let actual = repository.head()?.peel_to_commit()?.id().to_string();
    if actual != expected {
        bail!("registry HEAD mismatch: expected {expected}, found {actual}");
    }
    Ok(())
}

pub(super) fn require_worktree_changes(directory: &Path) -> Result<()> {
    let repository = Repository::open(directory)?;
    let mut options = StatusOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false);
    if repository.statuses(Some(&mut options))?.is_empty() {
        bail!("registry release transaction produced no changes");
    }
    Ok(())
}

pub(super) fn validate_materialized_entries(
    directory: &Path,
    entries: &[RegistryReleaseEntry],
) -> Result<()> {
    let store_map = StoreMap::load(directory).context("loading prepared registry store graph")?;
    let platforms = entries
        .iter()
        .map(|entry| entry.platform.as_str())
        .collect::<BTreeSet<_>>();
    for platform in platforms {
        let (_, _, versions) = parse_registry_matching(directory, platform, None)
            .with_context(|| format!("validating prepared {platform} catalog"))?;
        for entry in entries
            .iter()
            .filter(|entry| entry.platform == platform && entry.output == "out")
        {
            let found = versions.iter().any(|meta| {
                meta.name == entry.name
                    && meta.version == entry.version
                    && meta.platform == entry.platform
                    && meta.store_path == entry.store_path
            });
            if !found {
                bail!("prepared registry is missing exact entry '{}'", entry.id);
            }
        }
    }

    for entry in entries {
        let package_path = directory
            .join("packages")
            .join(package_name_bucket(&entry.name))
            .join(format!("{}.toml", entry.name));
        let content = aos_fs::read_regular_to_string(
            &package_path,
            aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
        )
        .with_context(|| format!("reading prepared package {}", package_path.display()))?;
        let package = parse_package_file(&content)
            .with_context(|| format!("parsing prepared package {}", package_path.display()))?;
        let version = package
            .versions
            .iter()
            .find(|version| version.version == entry.version)
            .with_context(|| format!("prepared registry is missing exact entry '{}'", entry.id))?;
        let platform = version
            .platforms
            .get(&entry.platform)
            .with_context(|| format!("prepared registry is missing exact entry '{}'", entry.id))?;
        let actual = if entry.output == "out" {
            Some(&platform.store_path)
        } else {
            platform
                .named_outputs
                .get(&entry.output)
                .map(|metadata| &metadata.store_path)
        };
        if actual != Some(&entry.store_path) {
            bail!("prepared registry is missing exact entry '{}'", entry.id);
        }
        for artifact in [
            &platform.deployment,
            &platform.module_documentation,
            &platform.qualification,
        ]
        .into_iter()
        .flatten()
        {
            artifact.validate()?;
            let hash = aos_registry_format::store::store_path_hash(&artifact.store_path)?;
            let record = store_map
                .get(hash)
                .context("native artifact is absent from the signed store graph")?;
            let matches = record.realisations.iter().any(|realization| {
                let mut references = realization
                    .deps
                    .iter()
                    .map(|edge| edge.dep_ia.clone())
                    .collect::<Vec<_>>();
                references.sort();
                references.dedup();
                realization
                    .nar
                    .matches(&artifact.nar_hash, artifact.nar_size)
                    && references == artifact.references
            });
            if !matches {
                bail!(
                    "native artifact byte identity or reference edges differ from the signed store graph"
                );
            }
        }
        if entry.output == "out" {
            let expected_named_outputs = entries
                .iter()
                .filter(|candidate| {
                    candidate.name == entry.name
                        && candidate.version == entry.version
                        && candidate.platform == entry.platform
                        && candidate.output != "out"
                })
                .map(|candidate| (candidate.output.clone(), candidate.store_path.clone()))
                .collect::<BTreeMap<_, _>>();
            if platform
                .named_outputs
                .iter()
                .map(|(name, metadata)| (name.clone(), metadata.store_path.clone()))
                .collect::<BTreeMap<_, _>>()
                != expected_named_outputs
            {
                bail!(
                    "prepared registry named outputs differ for {}/{}/{}",
                    entry.name,
                    entry.version,
                    entry.platform
                );
            }
        }
        if store_map.is_present() {
            let store_hash = aos_registry_format::store::store_path_hash(&entry.store_path)
                .with_context(|| format!("entry '{}' has an invalid store path", entry.id))?;
            if store_map
                .get(store_hash)
                .is_none_or(|record| record.blessed_nars().is_empty())
            {
                bail!(
                    "prepared registry store graph is missing blessed bytes for entry '{}'",
                    entry.id
                );
            }
        }
    }
    Ok(())
}

/// Verifies exact package coordinates and store paths in a registry tree.
///
/// # Errors
///
/// Returns an error when a platform catalog is invalid or an expected entry
/// is absent or bound to different bytes.
pub fn verify_release_entries(directory: &Path, entries: &[RegistryReleaseEntry]) -> Result<()> {
    validate_materialized_entries(directory, entries)
}

pub(super) fn registry_surface_digests(directory: &Path) -> Result<RegistrySurfaceDigests> {
    Ok(RegistrySurfaceDigests {
        catalog: digest_roots(
            directory,
            "catalog",
            &[
                "packages",
                "docs",
                "provenance",
                "transparency",
                "containers",
            ],
        )?,
        store_graph: digest_roots(directory, "store-graph", &["store"])?,
        policy: digest_roots(
            directory,
            "policy",
            &["registry.toml", "keys.toml", "sb-certs.toml", "tuf"],
        )?,
    })
}

pub(super) fn set_container_release(directory: &Path, bytes: Option<&[u8]>) -> Result<()> {
    let path = directory.join(CONTAINER_RELEASE_SIDECAR_PATH);
    let Some(parent) = container_release_parent(directory, bytes.is_some())? else {
        return Ok(());
    };
    if bytes.is_none() {
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                fs::remove_file(&path).with_context(|| {
                    format!("removing stale container sidecar {}", path.display())
                })?;
                File::open(parent)?.sync_all()?;
            }
            Ok(_) => bail!(
                "container sidecar destination is not a regular file: {}",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        return Ok(());
    }
    let bytes = bytes.context("container sidecar bytes disappeared")?;
    if let Ok(metadata) = fs::symlink_metadata(&path)
        && !metadata.file_type().is_file()
    {
        bail!(
            "container sidecar destination is not a regular file: {}",
            path.display()
        );
    }
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening container sidecar {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn container_release_parent(directory: &Path, create: bool) -> Result<Option<PathBuf>> {
    let mut current = directory.to_path_buf();
    for component in ["containers", "v1"] {
        let parent = current.clone();
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!(
                "container sidecar parent is not a directory: {}",
                current.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => {
                return Ok(None);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).with_context(|| {
                    format!("creating container sidecar parent {}", current.display())
                })?;
                File::open(&parent)?.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Some(current))
}

pub(super) fn digest_roots(directory: &Path, surface: &str, roots: &[&str]) -> Result<String> {
    let mut files = Vec::new();
    for root in roots {
        collect_files(directory, &directory.join(root), &mut files)?;
    }
    files.sort();

    let mut digest = Sha256::new();
    digest.update(DIGEST_DOMAIN);
    digest.update((surface.len() as u64).to_be_bytes());
    digest.update(surface.as_bytes());
    for path in files {
        let relative = path
            .strip_prefix(directory)
            .context("registry surface path escaped its root")?;
        let relative = relative
            .to_str()
            .context("registry surface path is not valid UTF-8")?;
        digest.update((relative.len() as u64).to_be_bytes());
        digest.update(relative.as_bytes());

        let mut file = File::open(&path)
            .with_context(|| format!("opening registry surface {}", path.display()))?;
        let size = file.metadata()?.len();
        digest.update(size.to_be_bytes());
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
    }
    Ok(format!("sha256:{}", hex::encode(digest.finalize())))
}

pub(super) fn collect_files(root: &Path, path: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        bail!("registry surface contains symlink: {}", path.display());
    }
    if metadata.is_file() {
        require_single_link(&metadata, path)?;
        files.push(path.to_path_buf());
        return Ok(());
    }
    if !metadata.is_dir() {
        bail!("registry surface contains special file: {}", path.display());
    }

    let mut children = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    children.sort();
    for child in children {
        if !child.starts_with(root) {
            bail!("registry surface path escaped its root");
        }
        collect_files(root, &child, files)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn require_single_link(metadata: &fs::Metadata, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    if metadata.nlink() != 1 {
        bail!(
            "registry surface file has multiple hard links: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn require_single_link(_metadata: &fs::Metadata, _path: &Path) -> Result<()> {
    Ok(())
}

pub(super) fn require_sha256(value: &str, label: &str) -> Result<()> {
    let Some(hex) = value.strip_prefix("sha256:") else {
        bail!("{label} must use sha256:<lowercase-hex>");
    };
    if hex.len() != 64 || !hex.bytes().all(is_lower_hex) {
        bail!("{label} must use sha256:<lowercase-hex>");
    }
    Ok(())
}

pub(super) fn validate_registry_identity(value: &str) -> Result<()> {
    let Some((scope, name)) = value.split_once('/') else {
        bail!("registry identity must be SCOPE/NAME");
    };
    if name.contains('/') {
        bail!("registry identity must contain exactly one slash");
    }
    validate_registry_name(scope).context("validating registry scope")?;
    validate_registry_name(name).context("validating registry name")?;
    Ok(())
}

pub(super) fn require_git_oid(value: &str) -> Result<()> {
    if !aos_core::digest::is_lower_hex_len(value, 64) {
        bail!("canonical registry base commit must be a lowercase SHA-256 Git oid");
    }
    Ok(())
}

pub(super) const fn is_lower_hex(byte: u8) -> bool {
    aos_core::digest::is_lower_hex_byte(byte)
}

pub(super) const fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
}

pub(super) const fn is_output_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
}
