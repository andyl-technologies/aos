//! Provenance statement, transparency log, and registry key verification for installs.
//!
//! Reads cached provenance artifacts safely (rejecting symlinks and path
//! traversal via component-wise `symlink_metadata` + `O_NOFOLLOW`), binds
//! verification to the committed registry identity in `registry.toml`, and
//! validates key lifetimes against the transparency log sequence.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use aos_registry_format::consumer::{
    PackageMeta, RegistryRootConfig, validate_attestation_provenance_ref, validate_registry_name,
};

use crate::config::ApmConfig;
use crate::provenance;
use crate::registry::keys;
use crate::resolve::ResolvedClosure;

#[cfg(test)]
pub(super) fn verify_install_provenance_from_cache(
    registry_cache_root: &Path,
    closures: &[ResolvedClosure],
) -> Result<usize> {
    verify_package_provenance_entries_from_cache_inner(
        registry_cache_root,
        closures.iter().flat_map(|closure| {
            closure
                .closure
                .iter()
                .map(|meta| (closure.registry_name.as_str(), meta))
        }),
    )
}

pub(super) fn verify_install_provenance_from_cache_with_policy(
    config: &ApmConfig,
    closures: &[ResolvedClosure],
) -> Result<usize> {
    verify_package_provenance_entries_from_cache_inner(
        &config.cache_path(),
        closures.iter().flat_map(|closure| {
            closure
                .closure
                .iter()
                .map(|meta| (closure.registry_name.as_str(), meta))
        }),
    )
}

pub(crate) fn verify_package_provenance_entries_from_cache_with_policy<'a>(
    config: &ApmConfig,
    entries: impl IntoIterator<Item = (&'a str, &'a PackageMeta)>,
) -> Result<usize> {
    verify_package_provenance_entries_from_cache_inner(&config.cache_path(), entries)
}

fn verify_package_provenance_entries_from_cache_inner<'a>(
    registry_cache_root: &Path,
    entries: impl IntoIterator<Item = (&'a str, &'a PackageMeta)>,
) -> Result<usize> {
    let mut verified = 0;
    let mut transparency_logs = HashMap::<String, String>::new();
    let mut trusted_keys = HashMap::<String, RegistryProvenanceTrust>::new();

    for (registry_name, meta) in entries {
        let Some(provenance_ref) = meta.attestation.provenance.as_deref() else {
            continue;
        };
        ensure_safe_provenance_ref(provenance_ref)?;
        let (path, jsonl) =
            read_provenance_artifact(registry_cache_root, registry_name, provenance_ref)?;
        let registry_trusted_keys = match trusted_keys.entry(registry_name.to_string()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(
                read_registry_provenance_trusted_keys(registry_cache_root, registry_name)?,
            ),
        };
        let key_id = provenance::verify_package_statement(
            meta,
            &registry_trusted_keys.registry_name,
            &jsonl,
            &registry_trusted_keys.keys,
        )
        .with_context(|| format!("verifying provenance artifact {}", path.display()))?;
        let transparency_log = match transparency_logs.entry(registry_name.to_string()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let (_, log) = read_registry_cache_artifact(
                    registry_cache_root,
                    registry_name,
                    provenance::PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
                    "package transparency log",
                )?;
                entry.insert(log)
            }
        };
        let sequence =
            provenance::verify_transparency_log_inclusion(meta, &jsonl, transparency_log)
                .with_context(|| {
                    format!(
                        "verifying transparency inclusion for provenance artifact {}",
                        path.display()
                    )
                })?;
        provenance::verify_key_allowed_for_transparency_sequence(
            &registry_trusted_keys.keys,
            &key_id,
            sequence,
        )
        .with_context(|| format!("verifying provenance key lifetime for {}", path.display()))?;
        verified += 1;
    }

    Ok(verified)
}

pub(crate) fn read_provenance_artifact(
    registry_cache_root: &Path,
    registry_name: &str,
    provenance_ref: &str,
) -> Result<(PathBuf, String)> {
    ensure_safe_provenance_ref(provenance_ref)?;
    read_registry_cache_artifact(
        registry_cache_root,
        registry_name,
        provenance_ref,
        "provenance artifact",
    )
}

/// Binds provenance verification to the identity in the cached registry manifest.
struct RegistryProvenanceTrust {
    registry_name: String,
    keys: Vec<provenance::TrustedProvenanceKey>,
}

fn read_registry_provenance_trusted_keys(
    registry_cache_root: &Path,
    registry_alias: &str,
) -> Result<RegistryProvenanceTrust> {
    let (manifest_path, manifest) = read_registry_cache_artifact(
        registry_cache_root,
        registry_alias,
        "registry.toml",
        "registry manifest",
    )?;
    let manifest: RegistryRootConfig = toml::from_str(&manifest)
        .with_context(|| format!("parsing {}", manifest_path.display()))?;
    let registry_name = manifest.registry.name;
    validate_registry_name(&registry_name)?;

    // Cache directories and operator policies use the local alias. Signing
    // keys and builder identities belong to the committed registry identity.
    let (path, content) = read_registry_cache_artifact(
        registry_cache_root,
        registry_alias,
        "keys.toml",
        "keys.toml",
    )?;
    let roster: keys::KeysToml =
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;
    if roster.schema != keys::KEYS_TOML_SCHEMA {
        anyhow::bail!(
            "unsupported keys.toml schema {}: expected {}",
            roster.schema,
            keys::KEYS_TOML_SCHEMA
        );
    }
    if roster.active.is_empty() {
        anyhow::bail!(
            "registry '{}' has provenance but no active keys in keys.toml",
            registry_name
        );
    }
    let mut trusted = Vec::with_capacity(roster.active.len());
    for entry in &roster.active {
        if keys::is_revoked(&roster, &entry.id) {
            anyhow::bail!(
                "registry '{}' key id '{}' is both active and revoked in keys.toml",
                registry_name,
                entry.id
            );
        }
        let (entry_registry, _algorithm, _public_key) =
            crate::security::parse_signing_key(&entry.key)
                .with_context(|| format!("invalid active key '{}'", entry.id))?;
        if entry_registry != registry_name {
            anyhow::bail!(
                "active provenance key '{}' belongs to registry '{}', expected '{}'",
                entry.id,
                entry_registry,
                registry_name
            );
        }
        trusted.push(provenance::TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: entry.key.clone(),
            retired_before_sequence: None,
        });
    }
    for entry in &roster.revoked {
        let Some(key) = entry.key.as_ref() else {
            continue;
        };
        let retired_before_sequence = entry.provenance_before_sequence.with_context(|| {
            format!(
                "revoked provenance key '{}' declares key material without provenance-before-sequence",
                entry.id
            )
        })?;
        let (entry_registry, _algorithm, _public_key) = crate::security::parse_signing_key(key)
            .with_context(|| format!("invalid revoked key '{}'", entry.id))?;
        if entry_registry != registry_name {
            anyhow::bail!(
                "revoked provenance key '{}' belongs to registry '{}', expected '{}'",
                entry.id,
                entry_registry,
                registry_name
            );
        }
        trusted.push(provenance::TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: key.clone(),
            retired_before_sequence: Some(retired_before_sequence),
        });
    }
    Ok(RegistryProvenanceTrust {
        registry_name,
        keys: trusted,
    })
}

fn read_registry_cache_artifact(
    registry_cache_root: &Path,
    registry_name: &str,
    artifact_ref: &str,
    label: &str,
) -> Result<(PathBuf, String)> {
    validate_registry_name(registry_name)?;
    let registry_root = registry_cache_root.join(registry_name);
    let registry_meta = std::fs::symlink_metadata(&registry_root)
        .with_context(|| format!("reading registry cache {}", registry_root.display()))?;
    if registry_meta.file_type().is_symlink() {
        anyhow::bail!(
            "registry cache '{}' must not be a symlink",
            registry_root.display()
        );
    }
    if !registry_meta.is_dir() {
        anyhow::bail!(
            "registry cache '{}' is not a directory",
            registry_root.display()
        );
    }
    let mut path = registry_root.clone();
    let mut components = Path::new(artifact_ref).components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(part) = component else {
            anyhow::bail!("{label} path '{artifact_ref}' must not contain '.', '..', or prefixes");
        };
        path.push(part);
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading {label} {}", path.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "{label} path '{}' must not contain symlinks: {}",
                artifact_ref,
                path.display()
            );
        }
        if components.peek().is_some() {
            if !meta.is_dir() {
                anyhow::bail!("{label} parent '{}' is not a directory", path.display());
            }
        } else if !meta.is_file() {
            anyhow::bail!("{label} '{}' is not a regular file", path.display());
        }
    }

    let registry_root = registry_root
        .canonicalize()
        .with_context(|| format!("canonicalizing registry cache {}", registry_root.display()))?;
    let canonical_path = path
        .canonicalize()
        .with_context(|| format!("canonicalizing {label} {}", path.display()))?;
    if !canonical_path.starts_with(&registry_root) {
        anyhow::bail!(
            "{label} '{}' escapes registry cache '{}'",
            canonical_path.display(),
            registry_root.display()
        );
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    let mut content = String::new();
    file.read_to_string(&mut content)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    Ok((path, content))
}

fn ensure_safe_provenance_ref(path: &str) -> Result<()> {
    validate_attestation_provenance_ref(path)
}
