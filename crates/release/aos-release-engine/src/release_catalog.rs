//! Local construction and signed surface emission of `aos.release.catalog/v1`.
//!
//! During registry finalization (`finalize_registry`), the release engine
//! already has the complete finalized registry worktree, committed package
//! TOMLs, store realization records, container sidecar, system image delivery
//! metadata, and local native documentation outputs on disk. This module
//! extracts all of them once into one compact canonical [`ReleaseCatalogV1`],
//! signs it under the release's registry authority, and installs the signed
//! envelope at `<git_dir>/releases/<class>/<version>/release-catalog.json` so
//! `assemble` and `surface_layout` project it directly onto the release
//! surface.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use aos_module_docs::runtime::RuntimeDocument;
use aos_oci_types::{CONTAINER_RELEASE_SIDECAR_PATH, ContainerRelease, to_canonical_json};
use aos_registry_authoring::registry::objectstore;
use aos_registry_authoring::registry::release::RegistryStaticSurfaceFile;
use aos_registry_format::manifest::{
    NativeArtifactMeta, PackageToml, ReferenceField, RegistryRootConfig, parse_package_file,
};
use aos_registry_format::store::{self, StoreEntry};
use aos_release_format::catalog::{
    CatalogContainerReleaseV1, CatalogImageFormatV1, CatalogNativeDocumentationV1,
    CatalogObjectRefV1, CatalogRegistryMetadataV1, CatalogSearchDocumentV1, CatalogSystemImageV1,
    MAX_RELEASE_CATALOG_BYTES, RELEASE_CATALOG_V1, ReleaseCatalogV1, SignedReleaseCatalogV1,
    catalog_path,
};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleaseClass;
use sha2::{Digest as _, Sha256};

/// Map of verified predecessor documentation rows indexed by
/// `(package, version, platform)`.
pub type PredecessorDocumentationMap =
    BTreeMap<(String, String, String), CatalogNativeDocumentationV1>;

/// Loads and cryptographically verifies a predecessor signed
/// `release-catalog.json` against the prepared registry's active trust roster
/// (and any explicit `fallback_trusted_keys`), returning its pre-extracted
/// documentation rows for safe carry-forward when unchanged.
///
/// # Errors
///
/// Returns an error if the file is unreadable, oversized, non-canonical, fails
/// Ed25519 SSHSIG verification under the active trust roster, or belongs to a
/// different registry.
pub fn load_verified_predecessor_docs(
    catalog_file: &Path,
    prepared_registry: &Path,
    expected_registry: &str,
    fallback_trusted_keys: &[String],
) -> Result<PredecessorDocumentationMap> {
    let bytes = aos_fs::read_regular(
        catalog_file,
        aos_fs::RegularReadOptions::nofollow(MAX_RELEASE_CATALOG_BYTES),
    )
    .with_context(|| {
        format!(
            "reading predecessor release catalog {}",
            catalog_file.display()
        )
    })?;

    let mut trusted_keys = fallback_trusted_keys.to_vec();
    let keys_path = prepared_registry.join("keys.toml");
    if keys_path.is_file() {
        let keys_toml = fs::read_to_string(&keys_path)
            .with_context(|| format!("reading {}", keys_path.display()))?;
        let keys: aos_registry_format::manifest::KeysToml =
            toml::from_str(&keys_toml).context("parsing prepared keys.toml")?;
        for active in keys.active {
            if !trusted_keys.contains(&active.key) {
                trusted_keys.push(active.key);
            }
        }
    }

    let mut expected_registries = vec![expected_registry.to_owned()];
    let root_toml_path = prepared_registry.join("registry.toml");
    if root_toml_path.is_file()
        && let Ok(content) = fs::read_to_string(&root_toml_path)
        && let Ok(root) = toml::from_str::<RegistryRootConfig>(&content)
        && !expected_registries.contains(&root.registry.name)
    {
        expected_registries.push(root.registry.name);
    }

    let preview: SignedReleaseCatalogV1 =
        aos_release_format::canonical::from_slice(&bytes, "predecessor release catalog")?;
    let expected_refs: Vec<&str> = expected_registries.iter().map(String::as_str).collect();
    let (verified, _signer) = SignedReleaseCatalogV1::parse_and_verify(
        &bytes,
        &expected_refs,
        &preview.payload.version,
        &preview.payload.registry_commit,
        Some(preview.payload.release_class),
        &trusted_keys,
    )
    .with_context(|| {
        format!(
            "verifying predecessor release catalog {}",
            catalog_file.display()
        )
    })?;

    Ok(verified
        .payload
        .native_documentation
        .into_iter()
        .map(|doc| {
            (
                (
                    doc.package.clone(),
                    doc.version.clone(),
                    doc.platform.clone(),
                ),
                doc,
            )
        })
        .collect())
}

/// Builds a validated unsigned [`ReleaseCatalogV1`] directly from the finalized
/// local registry worktree and optional static cache directory.
///
/// Pre-extracts native documentation search rows locally from `cache_dir` (when
/// provided) or directly from `<store_path>/options.json`, verifying exact
/// `(document_sha256, document_size)` and package identity before including
/// them.
///
/// # Errors
///
/// Returns an error if `registry.toml`, any package TOML, store realization
/// record, container sidecar, or native documentation document is missing,
/// unreadable, malformed, or fails cryptographic digest validation.
pub fn build_release_catalog_from_local_tree(
    prepared_registry: &Path,
    cache_dir: Option<&Path>,
    registry_identity: &str,
    release_id: &str,
    version: &str,
    release_class: ReleaseClass,
    registry_commit: &str,
) -> Result<ReleaseCatalogV1> {
    build_release_catalog_from_local_tree_with_predecessor(
        prepared_registry,
        cache_dir,
        &BTreeMap::new(),
        registry_identity,
        release_id,
        version,
        release_class,
        registry_commit,
    )
}

/// Builds a validated unsigned [`ReleaseCatalogV1`] from the finalized local
/// registry worktree, optional static cache / bundle directory, and verified
/// predecessor documentation rows.
///
/// # Errors
///
/// Returns an error if `registry.toml`, any package TOML, store realization
/// record, container sidecar, or native documentation document is missing,
/// unreadable, malformed, or fails cryptographic digest validation.
#[allow(clippy::too_many_arguments)]
pub fn build_release_catalog_from_local_tree_with_predecessor(
    prepared_registry: &Path,
    cache_dir: Option<&Path>,
    predecessor_docs: &PredecessorDocumentationMap,
    registry_identity: &str,
    release_id: &str,
    version: &str,
    release_class: ReleaseClass,
    registry_commit: &str,
) -> Result<ReleaseCatalogV1> {
    let root_toml_path = prepared_registry.join("registry.toml");
    let root_toml = fs::read_to_string(&root_toml_path)
        .with_context(|| format!("reading {}", root_toml_path.display()))?;
    let root: RegistryRootConfig =
        toml::from_str(&root_toml).context("parsing finalized registry.toml")?;

    let mut packages = load_local_packages(prepared_registry)?;
    let store_records = load_local_store_records(prepared_registry)?;
    if !store_records.is_empty() {
        enrich_packages_from_store(&mut packages, &store_records)?;
    }
    packages.sort_by(|left, right| left.package.name.cmp(&right.package.name));

    let native_documentation =
        extract_local_native_documentation(&packages, cache_dir, predecessor_docs)?;
    let container_release = load_local_container_release(prepared_registry)?;
    let system_images = extract_system_images(&packages, version)?;

    let catalog = ReleaseCatalogV1 {
        schema_version: RELEASE_CATALOG_V1.to_owned(),
        registry: registry_identity.to_owned(),
        release_id: release_id.to_owned(),
        version: version.to_owned(),
        release_class,
        registry_commit: registry_commit.to_owned(),
        default_release: root.registry.default_release.clone(),
        registry_metadata: Some(CatalogRegistryMetadataV1 {
            name: root.registry.name,
            description: root.registry.description,
            readme: root.registry.readme,
            default_release: root.registry.default_release,
        }),
        packages,
        native_documentation,
        container_release,
        system_images,
    };
    catalog.validate()?;
    Ok(catalog)
}

/// Writes a signed [`SignedReleaseCatalogV1`] into the prepared registry's Git
/// directory at `releases/<class>/<version>/release-catalog.json` and returns
/// its exact [`RegistryStaticSurfaceFile`] entry.
///
/// If the file already exists with identical bytes (for example during an
/// idempotent transaction resume), it is preserved without error; if it exists
/// with different bytes, this function fails closed.
///
/// # Errors
///
/// Returns an error if serialization fails, the Git directory cannot be
/// resolved, an existing file has conflicting bytes, or filesystem writes fail.
pub fn write_signed_release_catalog_to_git_dir(
    prepared_registry: &Path,
    envelope: &SignedReleaseCatalogV1,
) -> Result<RegistryStaticSurfaceFile> {
    let relative = catalog_path(envelope.payload.release_class, &envelope.payload.version);
    let bytes = envelope.to_canonical_bytes()?;
    let sha256 = Sha256Digest::of_bytes(&bytes);
    let git_dir = objectstore::repo_git_dir(prepared_registry)?;
    let destination = git_dir.join(&relative);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating release catalog dir {}", parent.display()))?;
    }
    if destination.exists() {
        let existing = fs::read(&destination).with_context(|| {
            format!("reading existing release catalog {}", destination.display())
        })?;
        ensure!(
            existing == bytes,
            "existing release catalog at {} differs from the newly signed catalog",
            destination.display()
        );
    } else {
        aos_fs::write_new(&destination, &bytes, 0o644)
            .with_context(|| format!("writing signed release catalog {}", destination.display()))?;
    }

    Ok(RegistryStaticSurfaceFile {
        path: relative,
        class: "immutable".to_owned(),
        byte_size: u64::try_from(bytes.len())?,
        sha256: sha256.to_string(),
    })
}

fn load_local_packages(prepared_registry: &Path) -> Result<Vec<PackageToml>> {
    let packages_dir = prepared_registry.join("packages");
    if !packages_dir.exists() {
        return Ok(Vec::new());
    }
    let mut packages = Vec::new();
    for bucket_entry in fs::read_dir(&packages_dir)
        .with_context(|| format!("reading {}", packages_dir.display()))?
    {
        let bucket_path = bucket_entry?.path();
        if !bucket_path.is_dir() {
            continue;
        }
        for file_entry in fs::read_dir(&bucket_path)
            .with_context(|| format!("reading {}", bucket_path.display()))?
        {
            let file_path = file_entry?.path();
            if !file_path.is_file()
                || file_path.extension().and_then(|ext| ext.to_str()) != Some("toml")
            {
                continue;
            }
            let content = fs::read_to_string(&file_path)
                .with_context(|| format!("reading {}", file_path.display()))?;
            let package = parse_package_file(&content)
                .with_context(|| format!("parsing {}", file_path.display()))?;
            packages.push(package);
        }
    }
    Ok(packages)
}

fn load_local_store_records(prepared_registry: &Path) -> Result<BTreeMap<String, StoreEntry>> {
    let store_dir = prepared_registry.join(store::STORE_DIR);
    if !store_dir.exists() {
        return Ok(BTreeMap::new());
    }
    let mut records = BTreeMap::new();
    for shard_entry in
        fs::read_dir(&store_dir).with_context(|| format!("reading {}", store_dir.display()))?
    {
        let shard_path = shard_entry?.path();
        if !shard_path.is_dir() {
            continue;
        }
        for file_entry in fs::read_dir(&shard_path)
            .with_context(|| format!("reading {}", shard_path.display()))?
        {
            let file_path = file_entry?.path();
            if !file_path.is_file() {
                continue;
            }
            let Some(name) = file_path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let content = fs::read_to_string(&file_path)
                .with_context(|| format!("reading store record {}", file_path.display()))?;
            let entry = store::parse_entry(&content)
                .with_context(|| format!("parsing store record {}", file_path.display()))?;
            records.insert(name.to_owned(), entry);
        }
    }
    Ok(records)
}

fn enrich_packages_from_store(
    packages: &mut [PackageToml],
    store: &BTreeMap<String, StoreEntry>,
) -> Result<()> {
    for package in packages {
        for version in &mut package.versions {
            for (platform, artifact) in &mut version.platforms {
                let hash =
                    aos_core::store_path::extract_store_hash_unvalidated(&artifact.store_path);
                let record = store.get(hash).with_context(|| {
                    format!(
                        "package {} {} {platform} has no signed store record for {hash}",
                        package.package.name, version.version
                    )
                })?;
                let Some(nar) = record.blessed_nars().into_iter().next() else {
                    bail!(
                        "package {} {} {platform} store record {hash} has no blessed NAR",
                        package.package.name,
                        version.version
                    );
                };
                if !artifact.nar_hash.is_empty() {
                    ensure!(
                        nar.matches(&artifact.nar_hash, artifact.nar_size),
                        "package {} {} {platform} NAR metadata disagrees with signed store record {hash}",
                        package.package.name,
                        version.version
                    );
                }
                artifact.nar_hash = nar.nar_hash();
                artifact.nar_size = nar.size;

                for (output, metadata) in &artifact.named_outputs {
                    let output_hash =
                        aos_core::store_path::extract_store_hash_unvalidated(&metadata.store_path);
                    let output_record = store.get(output_hash).with_context(|| {
                        format!(
                            "package {} {} {platform} named output {output} has no signed store record for {output_hash}",
                            package.package.name, version.version
                        )
                    })?;
                    ensure!(
                        !output_record.blessed_nars().is_empty(),
                        "package {} {} {platform} named output {output} store record {output_hash} has no blessed NAR",
                        package.package.name,
                        version.version
                    );
                }

                let dependencies = record.dep_ias();
                match &mut artifact.references {
                    ReferenceField::Hashes(hashes) if hashes.is_empty() => *hashes = dependencies,
                    ReferenceField::Gate(gate) if gate.hashes.is_empty() => {
                        gate.hashes = dependencies;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn extract_local_native_documentation(
    packages: &[PackageToml],
    cache_dir: Option<&Path>,
    predecessor_docs: &PredecessorDocumentationMap,
) -> Result<Vec<CatalogNativeDocumentationV1>> {
    let mut docs = Vec::new();
    for package in packages {
        for version in &package.versions {
            for (platform, entry) in &version.platforms {
                let Some(artifact) = &entry.module_documentation else {
                    continue;
                };
                artifact.validate().with_context(|| {
                    format!(
                        "validating module_documentation metadata for {}@{} ({platform})",
                        package.package.name, version.version
                    )
                })?;

                let coord = (
                    package.package.name.clone(),
                    version.version.clone(),
                    platform.clone(),
                );
                if let Some(prev) = predecessor_docs.get(&coord)
                    && prev.store_path == artifact.store_path
                    && prev.nar_hash == artifact.nar_hash
                    && prev.nar_size == artifact.nar_size
                    && prev.document_sha256 == artifact.document_sha256
                    && prev.document_size == artifact.document_size
                {
                    docs.push(prev.clone());
                    continue;
                }

                let document_bytes = read_local_documentation_json(artifact, cache_dir)
                    .with_context(|| {
                        format!(
                            "reading local documentation artifact for {}@{} ({platform})",
                            package.package.name, version.version
                        )
                    })?;
                ensure!(
                    document_bytes.len() <= aos_module_docs::MAX_DOCUMENT_BYTES
                        && document_bytes.len() as u64 == artifact.document_size
                        && hex::encode(Sha256::digest(&document_bytes))
                            == store::canonical_digest_hex(&artifact.document_sha256)?,
                    "local documentation options.json bytes disagree with signed metadata for {}@{} ({platform})",
                    package.package.name,
                    version.version
                );
                let runtime_doc = RuntimeDocument::from_json(&document_bytes)?;
                runtime_doc.verify_package_identity(
                    &package.package.name,
                    &version.version,
                    platform,
                )?;
                let search_documents = runtime_doc
                    .search_documents()
                    .into_iter()
                    .map(|row| CatalogSearchDocumentV1 {
                        kind: row.kind,
                        key: row.key,
                        title: row.title,
                        summary: row.summary,
                        terms: row.terms,
                    })
                    .collect::<Vec<_>>();
                let has_ability_operations =
                    search_documents.iter().any(|row| row.kind == "operation");
                docs.push(CatalogNativeDocumentationV1 {
                    package: package.package.name.clone(),
                    version: version.version.clone(),
                    platform: platform.clone(),
                    store_path: artifact.store_path.clone(),
                    nar_hash: artifact.nar_hash.clone(),
                    nar_size: artifact.nar_size,
                    document_sha256: artifact.document_sha256.clone(),
                    document_size: artifact.document_size,
                    has_ability_operations,
                    search_documents,
                });
            }
        }
    }
    docs.sort_by(|left, right| {
        (&left.package, &left.version, &left.platform).cmp(&(
            &right.package,
            &right.version,
            &right.platform,
        ))
    });
    Ok(docs)
}

fn read_local_documentation_json(
    artifact: &NativeArtifactMeta,
    cache_dir: Option<&Path>,
) -> Result<Vec<u8>> {
    // 1. Prefer the local Nix store output when present on the build/finalize host.
    let direct_path = Path::new(&artifact.store_path).join("options.json");
    if direct_path.is_file() {
        return fs::read(&direct_path)
            .with_context(|| format!("reading {}", direct_path.display()));
    }

    // 2. Fall back to a static cache directory (`<hash>.narinfo` + `<url>`)
    //    or an assembled release bundle (`cache/narinfo/<hash>.narinfo` + `cache/<url>`).
    if let Some(cache_dir) = cache_dir {
        let store_hash = store::store_path_hash(&artifact.store_path)?;
        let flat_narinfo = cache_dir.join(format!("{store_hash}.narinfo"));
        let bundle_narinfo = cache_dir
            .join("cache")
            .join("narinfo")
            .join(format!("{store_hash}.narinfo"));
        let (narinfo_path, nar_base) = if flat_narinfo.is_file() {
            (flat_narinfo, cache_dir.to_path_buf())
        } else if bundle_narinfo.is_file() {
            (bundle_narinfo, cache_dir.join("cache"))
        } else {
            bail!(
                "local documentation narinfo for '{}' was not found under '{}'",
                artifact.store_path,
                cache_dir.display()
            );
        };
        let narinfo_text = fs::read_to_string(&narinfo_path)
            .with_context(|| format!("reading {}", narinfo_path.display()))?;
        let info = aos_nar::info::parse(&narinfo_text)
            .with_context(|| format!("parsing {}", narinfo_path.display()))?;
        ensure!(
            info.store_path == artifact.store_path && info.compression == "none",
            "local cache narinfo '{}' does not match uncompressed documentation artifact",
            narinfo_path.display()
        );
        let nar_path = if nar_base.join(&info.url).is_file() {
            nar_base.join(&info.url)
        } else {
            cache_dir.join(&info.url)
        };
        let nar_bytes =
            fs::read(&nar_path).with_context(|| format!("reading {}", nar_path.display()))?;
        ensure!(
            nar_bytes.len() as u64 == artifact.nar_size
                && hex::encode(Sha256::digest(&nar_bytes))
                    == store::canonical_digest_hex(&artifact.nar_hash)?,
            "local documentation NAR '{}' disagrees with signed nar_hash/nar_size",
            nar_path.display()
        );
        let doc = aos_module_docs::decode_native_documentation_nar(&nar_bytes)?;
        return Ok(doc.to_vec());
    }

    bail!(
        "local documentation options.json is absent at '{}' and no cache directory or verified predecessor catalog supplied it",
        direct_path.display()
    )
}

fn load_local_container_release(
    prepared_registry: &Path,
) -> Result<Option<CatalogContainerReleaseV1>> {
    let sidecar_path = prepared_registry.join(CONTAINER_RELEASE_SIDECAR_PATH);
    if !sidecar_path.is_file() {
        return Ok(None);
    }
    let bytes =
        fs::read(&sidecar_path).with_context(|| format!("reading {}", sidecar_path.display()))?;
    let document = ContainerRelease::from_json(&bytes)
        .with_context(|| format!("parsing {}", sidecar_path.display()))?;
    ensure!(
        to_canonical_json(&document)? == bytes,
        "committed {CONTAINER_RELEASE_SIDECAR_PATH} must use canonical JSON"
    );
    let catalog_digest = hex::encode(Sha256::digest(&bytes));
    Ok(Some(CatalogContainerReleaseV1 {
        document,
        catalog_digest,
    }))
}

fn extract_system_images(
    packages: &[PackageToml],
    release_version: &str,
) -> Result<Vec<CatalogSystemImageV1>> {
    let mut grouped: BTreeMap<
        (String, String),
        (String, CatalogObjectRefV1, Vec<CatalogImageFormatV1>),
    > = BTreeMap::new();

    for package in packages.iter().filter(|package| package.package.sysroot) {
        for version in &package.versions {
            if version.version != release_version {
                continue;
            }
            for (platform, entry) in &version.platforms {
                for image in &entry.images {
                    if image.delivery.is_store_only() {
                        continue;
                    }
                    image.validate_delivery(&version.version, platform)?;
                    let key = (package.package.name.clone(), platform.clone());
                    let doc = &image.delivery.artifact_contract.document;
                    let metadata_ref = CatalogObjectRefV1 {
                        object_key: doc.object_key.clone(),
                        store_path: doc.store_path.clone(),
                        sha256: doc.sha256.clone(),
                        byte_size: doc.byte_size,
                        media_type: doc.media_type.clone(),
                    };
                    let format_entry = CatalogImageFormatV1 {
                        format: image.format.clone(),
                        store_path: image.store_path.clone(),
                        nar_hash: image.nar_hash.clone(),
                        nar_size: image.nar_size,
                        object_key: image.delivery.object_key.clone(),
                        sha256: image.delivery.sha256.clone(),
                        byte_size: image.delivery.byte_size,
                        media_type: image.delivery.media_type.clone(),
                        filename: image.delivery.filename.clone(),
                        compression: image.delivery.compression,
                        compatible_targets: image.delivery.compatible_targets.clone(),
                        delivery: image.delivery.clone(),
                    };
                    match grouped.entry(key) {
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert((
                                image.delivery.logical_disk_sha256.clone(),
                                metadata_ref,
                                vec![format_entry],
                            ));
                        }
                        std::collections::btree_map::Entry::Occupied(mut slot) => {
                            ensure!(
                                slot.get().0 == image.delivery.logical_disk_sha256,
                                "system image {} ({platform}) formats disagree on logical_disk_sha256",
                                package.package.name
                            );
                            slot.get_mut().2.push(format_entry);
                        }
                    }
                }
            }
        }
    }

    let mut images = Vec::with_capacity(grouped.len());
    for ((system_variant, platform), (logical_disk_sha256, metadata, mut formats)) in grouped {
        formats.sort_by(|left, right| left.format.cmp(&right.format));
        images.push(CatalogSystemImageV1 {
            system_variant,
            platform,
            logical_disk_sha256,
            metadata,
            formats,
        });
    }
    Ok(images)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_registry_format::sshsig;
    use ed25519_dalek::SigningKey;

    fn make_doc_nar(doc_json: &[u8]) -> Vec<u8> {
        let mut nar = Vec::new();
        let mut push_str = |bytes: &[u8]| {
            nar.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            nar.extend_from_slice(bytes);
            while nar.len() % 8 != 0 {
                nar.push(0);
            }
        };
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"options.json",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"contents",
            doc_json,
            b")",
            b")",
            b")",
        ] {
            push_str(token);
        }
        nar
    }

    #[test]
    fn local_tree_emits_verified_signed_release_catalog_with_preextracted_docs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo_dir = temp.path().join("registry");
        let cache_dir = temp.path().join("cache");
        fs::create_dir_all(repo_dir.join("packages/00"))?;
        fs::create_dir_all(cache_dir.join("nar"))?;
        let init_status = std::process::Command::new("git")
            .current_dir(&repo_dir)
            .args(["init", "--object-format=sha256"])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .context("initializing temporary sha256 git repository")?;
        ensure!(
            init_status.success(),
            "git init failed in release_catalog test"
        );

        let doc_json = br#"{"schema":"aos.module.documentation","scope":["package","demo"],"system":"x86_64-linux","packages":[{"name":"demo","version":"2026.9.0"}],"options":[],"abilities":{}}"#;
        let doc_nar = make_doc_nar(doc_json);
        let doc_nar_sha = hex::encode(Sha256::digest(&doc_nar));
        let doc_json_sha = hex::encode(Sha256::digest(doc_json));
        let doc_hash = "1".repeat(32);
        let doc_store_path = format!("/nix/store/{doc_hash}-demo-docs");
        let nar_rel = format!("nar/{doc_nar_sha}.nar");
        fs::write(cache_dir.join(&nar_rel), &doc_nar)?;
        fs::write(
            cache_dir.join(format!("{doc_hash}.narinfo")),
            format!(
                "StorePath: {doc_store_path}\nURL: {nar_rel}\nCompression: none\nFileHash: sha256:{doc_nar_sha}\nFileSize: {}\nNarHash: sha256:{doc_nar_sha}\nNarSize: {}\n",
                doc_nar.len(),
                doc_nar.len()
            ),
        )?;

        fs::write(
            repo_dir.join("registry.toml"),
            "[registry]\nname = \"andyl/main\"\ndescription = \"Main\"\n",
        )?;
        fs::write(
            repo_dir.join("packages/00/demo.toml"),
            format!(
                r#"[package]
name = "demo"
description = "Demo pkg"
license = "MIT"
maintainer = "test"

[[versions]]
version = "2026.9.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/{pkg_hash}-demo"
nar_hash = "sha256:{nar_sha}"
nar_size = 42
closure_size = 42
source_drv = ""
source_nar_hash = ""
requires-features = ["native-package-modules-v1"]

[versions.platforms.x86_64-linux.references]
requires-features = ["native-package-modules-v1"]
hashes = []

[versions.platforms.x86_64-linux.deployment]
store_path = "{doc_store_path}"
nar_hash = "sha256:{doc_nar_sha}"
nar_size = {doc_nar_len}
references = []
document_sha256 = "sha256:{doc_json_sha}"
document_size = {doc_json_len}

[versions.platforms.x86_64-linux.module_documentation]
store_path = "{doc_store_path}"
nar_hash = "sha256:{doc_nar_sha}"
nar_size = {doc_nar_len}
references = []
document_sha256 = "sha256:{doc_json_sha}"
document_size = {doc_json_len}
"#,
                pkg_hash = "2".repeat(32),
                nar_sha = "a".repeat(64),
                doc_nar_len = doc_nar.len(),
                doc_json_len = doc_json.len(),
            ),
        )?;

        let commit = "b".repeat(64);
        let catalog = build_release_catalog_from_local_tree(
            &repo_dir,
            Some(&cache_dir),
            "andyl/main",
            "release-2026.9.0",
            "2026.9.0",
            ReleaseClass::Stable,
            &commit,
        )?;
        assert_eq!(catalog.packages.len(), 1);
        assert_eq!(catalog.native_documentation.len(), 1);
        assert_eq!(catalog.native_documentation[0].package, "demo");
        assert!(!catalog.native_documentation[0].search_documents.is_empty());

        let key = SigningKey::from_bytes(&[88; 32]);
        let trusted = vec![sshsig::trusted_key_line("release", &key.verifying_key())];
        let signed = SignedReleaseCatalogV1::sign_with_key(catalog, &key)?;
        let surface_file = write_signed_release_catalog_to_git_dir(&repo_dir, &signed)?;
        assert_eq!(
            surface_file.path,
            "releases/stable/2026.9.0/release-catalog.json"
        );
        assert_eq!(surface_file.class, "immutable");

        let written = fs::read(repo_dir.join(".git").join(&surface_file.path))?;
        let (verified, _) = SignedReleaseCatalogV1::parse_and_verify(
            &written,
            &["andyl/main"],
            "2026.9.0",
            &commit,
            Some(ReleaseClass::Stable),
            &trusted,
        )?;
        assert_eq!(verified.payload.packages.len(), 1);

        // Verified predecessor carry-forward resolves unchanged cross-arch /
        // historical documentation even when neither `/nix/store` nor a local
        // cache directory is provided!
        let predecessor_path = repo_dir.join(".git").join(&surface_file.path);
        let predecessor_docs =
            load_verified_predecessor_docs(&predecessor_path, &repo_dir, "andyl/main", &trusted)?;
        let carried = build_release_catalog_from_local_tree_with_predecessor(
            &repo_dir,
            None,
            &predecessor_docs,
            "andyl/main",
            "release-2026.9.1",
            "2026.9.1",
            ReleaseClass::Stable,
            &"c".repeat(64),
        )?;
        assert_eq!(carried.native_documentation.len(), 1);
        assert_eq!(
            carried.native_documentation[0].document_sha256,
            verified.payload.native_documentation[0].document_sha256
        );
        Ok(())
    }
}
