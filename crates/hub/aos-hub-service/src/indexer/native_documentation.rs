//! Authenticated native reference reads shared by release admission and browsing.
//!
//! Catalog metadata originates in a verified release tree. Every object read
//! rechecks the signed directory NAR and the exact `options.json` byte identity.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use aos_module_docs::runtime::RuntimeDocument;
use aos_registry_format::manifest::NativeArtifactMeta;
#[cfg(feature = "full-service")]
use aos_registry_format::manifest::PackageToml;
use sha2::{Digest, Sha256};

/// Maximum size accepted for a documentation or image narinfo file.
pub(super) const MAX_IMAGE_NARINFO_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub(super) struct DocumentationNarInfo {
    pub(super) store_path: String,
    pub(super) url: String,
    pub(super) compression: String,
    pub(super) file_hash: String,
    pub(super) file_size: u64,
    pub(super) nar_hash: String,
    pub(super) nar_size: u64,
    pub(super) references: Vec<String>,
}

pub(super) fn parse_documentation_narinfo(text: &str) -> Result<DocumentationNarInfo> {
    let mut fields = BTreeMap::<&str, &str>::new();
    let mut references = Vec::new();
    let mut references_seen = false;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name == "References" {
            ensure!(!references_seen, "documentation narinfo repeats References");
            references_seen = true;
            // Signed locators retain hashes; narinfo normally adds store names.
            references = value
                .split_whitespace()
                .map(narinfo_reference_hash)
                .collect::<Result<Vec<_>>>()?;
            continue;
        }
        if matches!(
            name,
            "StorePath" | "URL" | "Compression" | "FileHash" | "FileSize" | "NarHash" | "NarSize"
        ) {
            ensure!(
                fields.insert(name, value).is_none(),
                "documentation narinfo repeats {name}"
            );
        }
    }
    let required = |name| {
        fields
            .get(name)
            .copied()
            .with_context(|| format!("documentation narinfo has no {name}"))
    };
    Ok(DocumentationNarInfo {
        store_path: required("StorePath")?.to_string(),
        url: required("URL")?.to_string(),
        compression: required("Compression")?.to_string(),
        file_hash: required("FileHash")?.to_string(),
        file_size: required("FileSize")?
            .parse()
            .context("documentation narinfo has an invalid FileSize")?,
        nar_hash: required("NarHash")?.to_string(),
        nar_size: required("NarSize")?
            .parse()
            .context("documentation narinfo has an invalid NarSize")?,
        references,
    })
}

use crate::fetch::{DocumentationInspectionRequest, SurfaceFetch};

/// Projects a standard narinfo reference onto the signed store-hash identity.
///
/// # Errors
/// Rejects malformed hashes, empty names and noncanonical store basenames.
pub(super) fn narinfo_reference_hash(reference: &str) -> Result<String> {
    let hash = match reference.split_once('-') {
        Some((hash, name)) => {
            ensure!(
                aos_core::store_path::is_valid_store_name(name),
                "documentation narinfo has an invalid reference name"
            );
            hash
        }
        None => reference,
    };
    ensure!(
        aos_core::nix_base32::is_store_hash(hash),
        "documentation narinfo has an invalid reference hash"
    );
    Ok(hash.to_owned())
}

/// Fetches a native reference bound to an exact authenticated release coordinate.
///
/// # Errors
/// Returns an error for missing objects, invalid transport or archive hashes,
/// mismatched references, malformed native declarations, or identity drift.
pub async fn fetch_native_documentation_content(
    fetch: &dyn SurfaceFetch,
    package: &str,
    version: &str,
    platform: &str,
    artifact: &NativeArtifactMeta,
) -> Result<(Vec<u8>, RuntimeDocument)> {
    artifact.validate()?;

    // Hybrid reads keep archive transfer and parsing on the storage Worker.
    // Native receives only the exact signed document needed for rendering.
    if fetch.storage_local_documentation_inspection() {
        let bytes = fetch
            .package_documentation_content(package, version, platform, artifact)
            .await?;
        let document =
            validate_native_documentation_content(&bytes, package, version, platform, artifact)?;
        return Ok((bytes, document));
    }

    let hash = aos_registry_format::store::store_path_hash(&artifact.store_path)?;
    let key = format!("{hash}.narinfo");
    let bytes = fetch
        .fetch_bounded(&key, MAX_IMAGE_NARINFO_BYTES)
        .await?
        .context("native documentation narinfo is unavailable")?;
    let narinfo = parse_documentation_narinfo(std::str::from_utf8(&bytes)?)?;
    let mut references = narinfo.references.clone();
    references.sort();
    ensure!(
        narinfo.store_path == artifact.store_path
            && narinfo.compression == "none"
            && references == artifact.references
            && narinfo.nar_size == artifact.nar_size
            && aos_registry_format::store::canonical_digest_hex(&narinfo.nar_hash)?
                == aos_registry_format::store::canonical_digest_hex(&artifact.nar_hash)?,
        "native documentation narinfo differs from its authenticated locator"
    );
    ensure!(
        narinfo.url.starts_with("nar/")
            && narinfo.url.ends_with(".nar")
            && narinfo
                .url
                .split('/')
                .all(|component| !component.is_empty() && component != "." && component != ".."),
        "native documentation narinfo URL is unsafe"
    );
    ensure!(
        artifact.nar_size <= 32 * 1024 * 1024,
        "native documentation NAR exceeds its size limit"
    );
    let nar = fetch
        .fetch_bounded(&narinfo.url, usize::try_from(artifact.nar_size)?)
        .await?
        .context("native documentation NAR is unavailable")?;
    let digest = hex::encode(Sha256::digest(&nar));
    ensure!(
        nar.len() as u64 == artifact.nar_size
            && nar.len() as u64 == narinfo.file_size
            && digest == aos_registry_format::store::canonical_digest_hex(&artifact.nar_hash)?
            && digest == aos_registry_format::store::canonical_digest_hex(&narinfo.file_hash)?,
        "native documentation archive byte identity differs"
    );
    let document_bytes = aos_module_docs::decode_native_documentation_nar(&nar)?;
    let document = validate_native_documentation_content(
        document_bytes,
        package,
        version,
        platform,
        artifact,
    )?;
    Ok((document_bytes.to_vec(), document))
}

/// Validates exact document bytes against their signed release coordinate.
///
/// # Errors
/// Returns an error for oversized bytes, a mismatched digest or size, malformed
/// Native declarations, or a package, version, or platform mismatch.
pub fn validate_native_documentation_content(
    document_bytes: &[u8],
    package: &str,
    version: &str,
    platform: &str,
    artifact: &NativeArtifactMeta,
) -> Result<RuntimeDocument> {
    artifact.validate()?;
    ensure!(
        document_bytes.len() <= aos_module_docs::MAX_DOCUMENT_BYTES
            && document_bytes.len() as u64 == artifact.document_size
            && hex::encode(Sha256::digest(document_bytes))
                == aos_registry_format::store::canonical_digest_hex(&artifact.document_sha256)?,
        "native documentation document byte identity differs"
    );
    let document = RuntimeDocument::from_json(document_bytes)?;
    document.verify_package_identity(package, version, platform)?;
    Ok(document)
}

/// Fetches and checks a native release reference for rendering.
///
/// # Errors
/// Returns the same archive, document, and coordinate errors as the content reader.
pub async fn fetch_native_documentation(
    fetch: &dyn SurfaceFetch,
    package: &str,
    version: &str,
    platform: &str,
    artifact: &NativeArtifactMeta,
) -> Result<RuntimeDocument> {
    Ok(
        fetch_native_documentation_content(fetch, package, version, platform, artifact)
            .await?
            .1,
    )
}

/// Maximum concurrent local documentation archive fetches when storage-local
/// batched inspection is not used.
#[cfg(feature = "full-service")]
const LOCAL_DOCUMENTATION_FETCH_CONCURRENCY: usize = 8;

/// Exact authenticated cache key covering package coordinates and the full
/// signed [`NativeArtifactMeta`] contract.
#[cfg(feature = "full-service")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VerifiedDocCacheKey {
    package: String,
    version: String,
    platform: String,
    store_path: String,
    nar_hash: String,
    nar_size: u64,
    document_sha256: String,
    document_size: u64,
    references: Vec<String>,
}

#[cfg(feature = "full-service")]
impl VerifiedDocCacheKey {
    fn new(package: &str, version: &str, platform: &str, artifact: &NativeArtifactMeta) -> Self {
        Self {
            package: package.to_owned(),
            version: version.to_owned(),
            platform: platform.to_owned(),
            store_path: artifact.store_path.clone(),
            nar_hash: artifact.nar_hash.clone(),
            nar_size: artifact.nar_size,
            document_sha256: artifact.document_sha256.clone(),
            document_size: artifact.document_size,
            references: artifact.references.clone(),
        }
    }
}

/// Maximum documentation artifacts cached across releases within one index pass.
#[cfg(feature = "full-service")]
const MAX_RUN_DOCUMENTATION_CACHE_ENTRIES: usize = 4_096;

/// Approximate memory ceiling for [`RunDocumentationCache`] across one index pass.
#[cfg(feature = "full-service")]
const MAX_RUN_DOCUMENTATION_CACHE_BYTES: usize = 32 * 1024 * 1024;

#[cfg(feature = "full-service")]
fn estimate_search_documents_bytes(docs: &[aos_module_docs::SearchDocument]) -> usize {
    docs.iter()
        .map(|doc| {
            std::mem::size_of::<aos_module_docs::SearchDocument>()
                + doc.kind.len()
                + doc.key.len()
                + doc.title.len()
                + doc.summary.len()
                + doc.owner.as_ref().map_or(0, String::len)
                + doc
                    .path
                    .as_ref()
                    .map_or(0, |segs| segs.iter().map(String::len).sum::<usize>())
                + doc.terms.len()
        })
        .sum()
}

#[cfg(feature = "full-service")]
#[derive(Default)]
struct RunDocumentationCacheState {
    entries: BTreeMap<VerifiedDocCacheKey, Vec<aos_module_docs::SearchDocument>>,
    approx_bytes: usize,
}

#[cfg(feature = "full-service")]
impl RunDocumentationCacheState {
    fn get(&self, key: &VerifiedDocCacheKey) -> Option<&Vec<aos_module_docs::SearchDocument>> {
        self.entries.get(key)
    }

    fn insert_bounded(
        &mut self,
        key: VerifiedDocCacheKey,
        search: Vec<aos_module_docs::SearchDocument>,
    ) {
        if self.entries.contains_key(&key) {
            return;
        }
        let added = estimate_search_documents_bytes(&search)
            .saturating_add(std::mem::size_of::<VerifiedDocCacheKey>());
        if self.entries.len() >= MAX_RUN_DOCUMENTATION_CACHE_ENTRIES
            || self.approx_bytes.saturating_add(added) > MAX_RUN_DOCUMENTATION_CACHE_BYTES
        {
            return;
        }
        self.approx_bytes = self.approx_bytes.saturating_add(added);
        self.entries.insert(key, search);
    }
}

/// Verified documentation projections memoized across releases within one index
/// pass, keyed by exact package coordinates and full [`NativeArtifactMeta`].
#[cfg(feature = "full-service")]
#[derive(Default)]
pub(super) struct RunDocumentationCache {
    gate: futures_util::lock::Mutex<RunDocumentationCacheState>,
}

#[cfg(feature = "full-service")]
pub(super) async fn verify_native_documentation_incremental(
    fetch: &dyn SurfaceFetch,
    packages: &[PackageToml],
    base_packages: Option<&[PackageToml]>,
    reusable: &BTreeMap<(String, String, String), aos_hub_db::db::NativeDocumentationIndex>,
    run_cache: &RunDocumentationCache,
) -> Result<Vec<aos_hub_db::db::NativeDocumentationIndex>> {
    let mut base_artifacts: BTreeMap<(String, String, String), &NativeArtifactMeta> =
        BTreeMap::new();
    if let Some(base_packages) = base_packages {
        for package in base_packages {
            for version in &package.versions {
                for (platform, entry) in &version.platforms {
                    if let Some(artifact) = &entry.module_documentation {
                        base_artifacts.insert(
                            (
                                package.package.name.clone(),
                                version.version.clone(),
                                platform.clone(),
                            ),
                            artifact,
                        );
                    }
                }
            }
        }
    }

    // Hold the within-run documentation cache gate while planning and fetching
    // uncached documents: each pass already fans out batches concurrently across
    // the storage boundary, so serializing releases here prevents overlapping
    // releases from inspecting identical unchanged artifacts twice.
    let mut cached = run_cache.gate.lock().await;

    struct PendingDoc<'a> {
        output_index: usize,
        cache_key: VerifiedDocCacheKey,
        request: DocumentationInspectionRequest<'a>,
    }

    let mut documents: Vec<Option<aos_hub_db::db::NativeDocumentationIndex>> = Vec::new();
    let mut pending: Vec<PendingDoc<'_>> = Vec::new();
    let mut seen_pending: BTreeSet<VerifiedDocCacheKey> = BTreeSet::new();
    let mut unique_requests: Vec<PendingDoc<'_>> = Vec::new();

    for package in packages {
        for version in &package.versions {
            for (platform, entry) in &version.platforms {
                let Some(artifact) = &entry.module_documentation else {
                    continue;
                };
                // Always validate the full NativeArtifactMeta contract
                // before considering any incremental cache reuse.
                artifact.validate()?;
                let key = (
                    package.package.name.clone(),
                    version.version.clone(),
                    platform.clone(),
                );
                let cache_key = VerifiedDocCacheKey::new(
                    &package.package.name,
                    &version.version,
                    platform,
                    artifact,
                );

                if let Some(search) = cached.get(&cache_key) {
                    documents.push(Some(aos_hub_db::db::NativeDocumentationIndex {
                        package: package.package.name.clone(),
                        version: version.version.clone(),
                        platform: platform.clone(),
                        document_sha256: artifact.document_sha256.clone(),
                        store_path: artifact.store_path.clone(),
                        search: search.clone(),
                    }));
                    continue;
                }
                if base_artifacts.get(&key) == Some(&artifact)
                    && let Some(prior) = reusable.get(&key)
                    && prior.document_sha256 == artifact.document_sha256
                    && prior.store_path == artifact.store_path
                {
                    cached.insert_bounded(cache_key, prior.search.clone());
                    documents.push(Some(prior.clone()));
                    continue;
                }

                let output_index = documents.len();
                documents.push(None);
                let item = PendingDoc {
                    output_index,
                    cache_key: cache_key.clone(),
                    request: DocumentationInspectionRequest {
                        package_name: &package.package.name,
                        package_version: &version.version,
                        platform,
                        artifact,
                    },
                };
                if seen_pending.insert(cache_key) {
                    unique_requests.push(item);
                } else {
                    pending.push(item);
                }
            }
        }
    }

    if !unique_requests.is_empty() {
        let inspected: Vec<Vec<aos_module_docs::SearchDocument>> =
            if fetch.storage_local_documentation_inspection() {
                let requests: Vec<DocumentationInspectionRequest<'_>> =
                    unique_requests.iter().map(|item| item.request).collect();
                let projections = fetch.inspect_package_documentation_batch(&requests).await?;
                ensure!(
                    projections.len() == unique_requests.len(),
                    "batched native documentation inspection returned an incomplete result"
                );
                unique_requests
                    .iter()
                    .zip(projections)
                    .map(|(item, projection)| {
                        ensure!(
                            projection.document_sha256 == item.request.artifact.document_sha256,
                            "native documentation projection digest differs"
                        );
                        Ok(projection.search)
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                let mut local_results = Vec::with_capacity(unique_requests.len());
                for chunk in unique_requests.chunks(LOCAL_DOCUMENTATION_FETCH_CONCURRENCY) {
                    let chunk_results =
                        futures_util::future::try_join_all(chunk.iter().map(|item| async move {
                            Ok::<_, anyhow::Error>(
                                fetch_native_documentation(
                                    fetch,
                                    item.request.package_name,
                                    item.request.package_version,
                                    item.request.platform,
                                    item.request.artifact,
                                )
                                .await?
                                .search_documents(),
                            )
                        }))
                        .await?;
                    local_results.extend(chunk_results);
                }
                local_results
            };

        let mut freshly_inspected: BTreeMap<VerifiedDocCacheKey, usize> = BTreeMap::new();
        for (item, search) in unique_requests.into_iter().zip(inspected) {
            cached.insert_bounded(item.cache_key.clone(), search.clone());
            if !pending.is_empty() {
                freshly_inspected.insert(item.cache_key, item.output_index);
            }
            documents[item.output_index] = Some(aos_hub_db::db::NativeDocumentationIndex {
                package: item.request.package_name.to_owned(),
                version: item.request.package_version.to_owned(),
                platform: item.request.platform.to_owned(),
                document_sha256: item.request.artifact.document_sha256.clone(),
                store_path: item.request.artifact.store_path.clone(),
                search,
            });
        }
        for item in pending {
            let search = if let Some(search) = cached.get(&item.cache_key) {
                search.clone()
            } else {
                let first_index = *freshly_inspected
                    .get(&item.cache_key)
                    .context("deduplicated native documentation projection disappeared")?;
                documents[first_index]
                    .as_ref()
                    .context("deduplicated native documentation entry disappeared")?
                    .search
                    .clone()
            };
            documents[item.output_index] = Some(aos_hub_db::db::NativeDocumentationIndex {
                package: item.request.package_name.to_owned(),
                version: item.request.package_version.to_owned(),
                platform: item.request.platform.to_owned(),
                document_sha256: item.request.artifact.document_sha256.clone(),
                store_path: item.request.artifact.store_path.clone(),
                search,
            });
        }
    }

    documents
        .into_iter()
        .map(|entry| entry.context("missing native documentation projection"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Fetch(BTreeMap<String, Vec<u8>>);

    #[async_trait::async_trait]
    impl SurfaceFetch for Fetch {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.0.get(path).cloned())
        }

        fn describe(&self) -> String {
            "native-documentation-test".into()
        }
    }

    fn string(nar: &mut Vec<u8>, bytes: &[u8]) {
        nar.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        nar.extend_from_slice(bytes);
        while nar.len() % 8 != 0 {
            nar.push(0);
        }
    }

    #[tokio::test]
    async fn native_admission_rechecks_directory_document_and_release_coordinates() {
        let bytes = br#"{"schema":"aos.module.documentation","scope":["package","sample"],"system":"x86_64-linux","packages":[{"name":"sample","version":"1"}],"options":[],"abilities":{}}"#;
        let mut nar = Vec::new();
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
            bytes,
            b")",
            b")",
            b")",
        ] {
            string(&mut nar, token);
        }
        let nar_digest = hex::encode(Sha256::digest(&nar));
        let artifact = NativeArtifactMeta {
            store_path: "/nix/store/11111111111111111111111111111111-options".into(),
            nar_hash: format!("sha256:{nar_digest}"),
            nar_size: nar.len() as u64,
            references: vec!["2".repeat(32)],
            document_sha256: format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
            document_size: bytes.len() as u64,
        };
        let narinfo = format!(
            "StorePath: {}\nURL: nar/options.nar\nCompression: none\nFileHash: {}\nFileSize: {}\nNarHash: {}\nNarSize: {}\nReferences: {}-source\n",
            artifact.store_path,
            artifact.nar_hash,
            artifact.nar_size,
            artifact.nar_hash,
            artifact.nar_size,
            artifact.references[0]
        );
        let mut fetch = Fetch(BTreeMap::from([
            (
                "11111111111111111111111111111111.narinfo".into(),
                narinfo.into_bytes(),
            ),
            ("nar/options.nar".into(), nar),
        ]));

        let document = fetch_native_documentation(&fetch, "sample", "1", "x86_64-linux", &artifact)
            .await
            .unwrap();
        assert_eq!(document.reference().unwrap().packages[0].version, "1");
        let mut changed_references = artifact.clone();
        changed_references.references = vec!["3".repeat(32)];
        assert!(
            fetch_native_documentation(&fetch, "sample", "1", "x86_64-linux", &changed_references,)
                .await
                .is_err()
        );
        assert!(
            fetch_native_documentation(&fetch, "sample", "2", "x86_64-linux", &artifact)
                .await
                .is_err()
        );
        assert!(
            fetch_native_documentation(&fetch, "sample", "1", "aarch64-linux", &artifact)
                .await
                .is_err()
        );

        fetch.0.get_mut("nar/options.nar").unwrap().push(0);
        assert!(
            fetch_native_documentation(&fetch, "sample", "1", "x86_64-linux", &artifact)
                .await
                .is_err()
        );
    }

    #[test]
    fn narinfo_references_require_canonical_names_and_store_hashes() {
        let hash = "2".repeat(32);
        assert_eq!(narinfo_reference_hash(&hash).unwrap(), hash);
        assert_eq!(
            narinfo_reference_hash(&format!("{hash}-source")).unwrap(),
            hash
        );
        for reference in [
            format!("{hash}-"),
            format!("{hash}-../source"),
            format!("/nix/store/{hash}-source"),
            "e".repeat(32),
            "2".repeat(31),
        ] {
            assert!(narinfo_reference_hash(&reference).is_err());
        }
    }

    #[cfg(feature = "full-service")]
    #[tokio::test]
    async fn run_documentation_cache_deduplicates_within_and_across_releases_and_checks_digests() {
        use aos_hub_model::storage::DocumentationInspection;
        use std::sync::Mutex;

        struct BatchDocFetch {
            calls: Mutex<Vec<Vec<String>>>,
            tamper_digest: bool,
        }

        #[async_trait::async_trait]
        impl SurfaceFetch for BatchDocFetch {
            async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
                panic!("unexpected raw fetch for {path}")
            }

            fn storage_local_documentation_inspection(&self) -> bool {
                true
            }

            async fn inspect_package_documentation_batch(
                &self,
                requests: &[DocumentationInspectionRequest<'_>],
            ) -> Result<Vec<DocumentationInspection>> {
                self.calls.lock().unwrap().push(
                    requests
                        .iter()
                        .map(|req| req.package_name.to_owned())
                        .collect(),
                );
                Ok(requests
                    .iter()
                    .map(|req| DocumentationInspection {
                        document_sha256: if self.tamper_digest {
                            format!("sha256:{}", "f".repeat(64))
                        } else {
                            req.artifact.document_sha256.clone()
                        },
                        search: Vec::new(),
                    })
                    .collect())
            }

            fn describe(&self) -> String {
                "batch-doc-test".into()
            }
        }

        let make_pkg = |name: &str, hash_char: char| -> PackageToml {
            let hash: String = std::iter::repeat_n(hash_char, 32).collect();
            let mut pkg: PackageToml = toml::from_str(&format!(
                r#"
[package]
name = "{name}"
description = "Doc test"
license = "MIT"
maintainer = "m"
[[versions]]
version = "1.0.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/{hash}-{name}"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#
            ))
            .unwrap();
            pkg.versions[0]
                .platforms
                .get_mut("x86_64-linux")
                .unwrap()
                .module_documentation = Some(NativeArtifactMeta {
                store_path: format!("/nix/store/{hash}-{name}-options"),
                nar_hash: format!("sha256:{}", "a".repeat(64)),
                nar_size: 128,
                references: Vec::new(),
                document_sha256: format!("sha256:{}", hash_char.to_string().repeat(64)),
                document_size: 64,
            });
            pkg
        };

        // Include a duplicate entry inside the same release plus a second distinct package.
        let release_one = vec![
            make_pkg("alpha", '1'),
            make_pkg("alpha", '1'),
            make_pkg("beta", '2'),
        ];
        let fetch = BatchDocFetch {
            calls: Mutex::new(Vec::new()),
            tamper_digest: false,
        };
        let run_cache = RunDocumentationCache::default();
        let empty = BTreeMap::new();

        let docs1 =
            verify_native_documentation_incremental(&fetch, &release_one, None, &empty, &run_cache)
                .await
                .unwrap();
        assert_eq!(docs1.len(), 3);
        assert_eq!(
            *fetch.calls.lock().unwrap(),
            vec![vec!["alpha".to_string(), "beta".to_string()]],
            "duplicate artifact within one release must be inspected only once"
        );

        // Second release in the same index run shares `alpha` and adds `gamma`.
        let release_two = vec![make_pkg("alpha", '1'), make_pkg("gamma", '3')];
        let docs2 =
            verify_native_documentation_incremental(&fetch, &release_two, None, &empty, &run_cache)
                .await
                .unwrap();
        assert_eq!(docs2.len(), 2);
        assert_eq!(
            *fetch.calls.lock().unwrap(),
            vec![
                vec!["alpha".to_string(), "beta".to_string()],
                vec!["gamma".to_string()],
            ],
            "cross-release RunDocumentationCache must reuse verified alpha without re-inspecting"
        );

        // Tampered digest from storage-local batch inspection must fail closed.
        let tampered_fetch = BatchDocFetch {
            calls: Mutex::new(Vec::new()),
            tamper_digest: true,
        };
        let fresh_cache = RunDocumentationCache::default();
        let err = verify_native_documentation_incremental(
            &tampered_fetch,
            &[make_pkg("alpha", '1')],
            None,
            &empty,
            &fresh_cache,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("digest differs"));
    }
}
