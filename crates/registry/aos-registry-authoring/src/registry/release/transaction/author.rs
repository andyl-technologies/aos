//! Canonical entry authoring through externally backed provenance and native companions.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Result, bail};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::release::RegistryReleaseEntry;
use async_trait::async_trait;

use crate::provenance::ProvenanceSigner;
use crate::registry::store::StoreGraphBatch;
use crate::registry_ops::{BatchAuthoringContext, TransparencyLogBatch};

use super::{RegistryEntryAuthor, RegistryPackagePublication, is_native_companion};

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;

/// Authors planned package entries concurrently through externally backed
/// provenance, deduplicated store-graph batching, and deterministic
/// transparency-log chaining.
pub struct CanonicalRegistryEntryAuthor<'a> {
    config: &'a ApmConfig,
    registry: &'a str,
    publications: &'a BTreeMap<String, RegistryPackagePublication>,
    entries: Vec<RegistryReleaseEntry>,
    signer: &'a dyn ProvenanceSigner,
    printer: &'a aos_cli_ui::output::Printer,
    /// Optional exact `(nar_hash, nar_size)` expectations keyed by store path
    /// (typically derived from the frozen build report) for fail-closed reuse.
    expected_nars: BTreeMap<String, (String, u64)>,
    /// Store metadata shared by every entry, whose closures overlap heavily.
    store: crate::registry_ops::StoreQueries,
    /// Race-free in-memory batch for shared `store/<shard>/<ia_hash>` records.
    store_batch: StoreGraphBatch,
    /// Deterministic batch for `transparency/package-provenance.jsonl` entries.
    transparency_batch: TransparencyLogBatch,
    /// Cached `registry_content_addressed(isolated)` setting loaded once in
    /// `prepare_entries`.
    content_addressed: AtomicBool,
    /// Set once `validate_external_provenance_signer` passes in `prepare_entries`.
    signer_validated: AtomicBool,
}

impl<'a> CanonicalRegistryEntryAuthor<'a> {
    /// Creates an author bound to one registry and closed metadata map.
    #[must_use]
    pub fn new(
        config: &'a ApmConfig,
        registry: &'a str,
        publications: &'a BTreeMap<String, RegistryPackagePublication>,
        entries: &[RegistryReleaseEntry],
        signer: &'a dyn ProvenanceSigner,
        printer: &'a aos_cli_ui::output::Printer,
    ) -> Self {
        Self {
            config,
            registry,
            publications,
            entries: entries.to_vec(),
            signer,
            printer,
            expected_nars: BTreeMap::new(),
            store: crate::registry_ops::StoreQueries::new(),
            store_batch: StoreGraphBatch::new(),
            transparency_batch: TransparencyLogBatch::new(),
            content_addressed: AtomicBool::new(false),
            signer_validated: AtomicBool::new(false),
        }
    }

    /// Binds expected `(nar_hash, nar_size)` identities per store path so
    /// incremental and predecessor reuse checks verify exact NAR bytes
    /// fail-closed without invoking Nix.
    #[must_use]
    pub fn with_expected_nars(mut self, expected_nars: BTreeMap<String, (String, u64)>) -> Self {
        self.expected_nars = expected_nars;
        self
    }

    fn batch_context(&self) -> BatchAuthoringContext<'_> {
        BatchAuthoringContext {
            store_batch: &self.store_batch,
            transparency_batch: &self.transparency_batch,
            content_addressed: self.content_addressed.load(Ordering::Acquire),
            signer_prevalidated: self.signer_validated.load(Ordering::Acquire),
            lock_held: true,
        }
    }
}

#[async_trait]
impl RegistryEntryAuthor for CanonicalRegistryEntryAuthor<'_> {
    fn package_publication(&self, package: &str) -> Option<&RegistryPackagePublication> {
        self.publications.get(package)
    }

    fn provenance_key_id(&self) -> Option<&str> {
        Some(self.signer.key_id())
    }

    fn expected_nar_identity(&self, store_path: &str) -> Option<(&str, u64)> {
        self.expected_nars
            .get(store_path)
            .map(|(nar_hash, nar_size)| (nar_hash.as_str(), *nar_size))
    }

    fn prepare_entries(
        &mut self,
        isolated_registry: &Path,
        entries: &[RegistryReleaseEntry],
    ) -> Result<()> {
        crate::registry_ops::validate_external_provenance_signer(isolated_registry, self.signer)?;
        self.signer_validated.store(true, Ordering::Release);
        self.content_addressed.store(
            crate::registry_ops::registry_content_addressed(isolated_registry),
            Ordering::Release,
        );
        crate::registry_ops::preload_canonical_release_entries(
            &self.store,
            isolated_registry,
            entries,
            self.printer,
        )
    }

    async fn author_entry(
        &self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
    ) -> Result<()> {
        let batch = self.batch_context();
        if is_native_companion(&entry.output) {
            return self
                .author_native_companion(isolated_registry, entry, &batch)
                .await;
        }
        if entry.output != "out" {
            let named_output = crate::registry_ops::CanonicalNamedOutput {
                dir: isolated_registry,
                registry: self.registry,
                store_path: &entry.store_path,
                package: &entry.name,
                version: &entry.version,
                platform: &entry.platform,
                output: &entry.output,
            };
            return crate::registry_ops::publish_canonical_named_output_with_batch(
                &named_output,
                &self.store,
                Some(&batch),
                self.printer,
            )
            .with_context(|| format!("authoring release entry '{}'", entry.id));
        }

        let publication = self
            .publications
            .get(&entry.name)
            .with_context(|| format!("missing publication metadata for {}", entry.name))?;
        validate_publication(publication, &entry.name)?;
        let maintainer = publication.maintainers.join(", ");
        let target = crate::registry_ops::RegistryPublishTarget {
            config: self.config,
            dir: isolated_registry,
            name: self.registry,
            store: &self.store,
            printer: self.printer,
        };
        let canonical_entry = crate::registry_ops::CanonicalReleaseEntry {
            store_path: &entry.store_path,
            package: &entry.name,
            version: &entry.version,
            platform: &entry.platform,
            description: &publication.description,
            homepage: publication.homepage.as_deref(),
            license: &publication.license_expression,
            maintainer: &maintainer,
        };
        crate::registry_ops::publish_canonical_release_entry_with_batch(
            &target,
            &canonical_entry,
            self.signer,
            Some(&batch),
        )
        .await
    }

    fn finish_entries(&mut self, isolated_registry: &Path) -> Result<()> {
        self.store_batch
            .flush(isolated_registry)
            .context("flushing batched store/ realisation records")?;
        self.transparency_batch
            .flush(isolated_registry)
            .context("flushing batched package provenance transparency log entries")?;
        Ok(())
    }
}

impl CanonicalRegistryEntryAuthor<'_> {
    async fn author_native_companion(
        &self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
        batch: &BatchAuthoringContext<'_>,
    ) -> Result<()> {
        let coordinate = self
            .entries
            .iter()
            .filter(|candidate| {
                candidate.name == entry.name
                    && candidate.version == entry.version
                    && candidate.platform == entry.platform
            })
            .collect::<Vec<_>>();
        let selected_output = entry
            .output
            .strip_prefix("deploymentArtifact.")
            .unwrap_or("out");
        let deployment_output = if selected_output == "out" {
            "deploymentArtifact".to_string()
        } else {
            format!("deploymentArtifact.{selected_output}")
        };
        let deployment = coordinate
            .iter()
            .find(|candidate| candidate.output == deployment_output)
            .context("native release documentation lacks its deployment artifact")?;
        let documentation = coordinate
            .iter()
            .find(|candidate| candidate.output == "documentationArtifact");
        let qualification = coordinate
            .iter()
            .find(|candidate| candidate.output == "qualificationArtifact");
        let outputs = coordinate
            .iter()
            .filter(|candidate| {
                !is_native_companion(&candidate.output) && candidate.output != "module"
            })
            .map(|candidate| (candidate.output.clone(), candidate.store_path.clone()))
            .collect();

        let package_coordinate = crate::registry_ops::PackageCoordinate {
            name: &entry.name,
            version: &entry.version,
            platform: &entry.platform,
        };
        crate::registry_ops::publish_native_documents_with_batch(
            isolated_registry,
            &crate::registry_ops::NativeDocumentsInput {
                coordinate: package_coordinate,
                outputs: &outputs,
                deployment_path: &deployment.store_path,
                documentation_path: documentation.map(|candidate| candidate.store_path.as_str()),
                qualification_path: qualification.map(|candidate| candidate.store_path.as_str()),
            },
            &self.store,
            Some(batch.store_batch),
            self.printer,
        )?;
        if entry.output.starts_with("deploymentArtifact") {
            crate::registry_ops::publish_output_evidence_with_batch(
                &crate::registry_ops::OutputEvidenceTarget {
                    directory: isolated_registry,
                    registry: self.registry,
                    coordinate: package_coordinate,
                    output: selected_output,
                },
                self.signer,
                &self.store,
                &entry.output,
                Some(batch),
            )
            .await?;
        }

        let path = isolated_registry
            .join("packages")
            .join(aos_registry_format::consumer::package_name_bucket(
                &entry.name,
            ))
            .join(format!("{}.toml", entry.name));
        let read_path = path.clone();
        let content = tokio::task::spawn_blocking(move || {
            aos_fs::read_regular_to_string(
                &read_path,
                aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
            )
            .with_context(|| format!("reading {}", read_path.display()))
        })
        .await
        .context("package TOML reader worker panicked")??;
        let package = aos_registry_format::manifest::parse_package_file(&content)?;
        if let Some(metadata) = package
            .versions
            .iter()
            .find(|version| version.version == entry.version)
            .and_then(|version| version.platforms.get(&entry.platform))
            .and_then(|platform| platform.qualification.as_ref())
        {
            let document = aos_deployment::artifact::read_qualification(
                metadata,
                &entry.name,
                &entry.version,
            )?;
            for binding in document.artifacts() {
                let candidates = self
                    .entries
                    .iter()
                    .filter(|candidate| {
                        candidate.name == binding.selector.package
                            && candidate.output == binding.selector.output
                            && candidate.platform == entry.platform
                    })
                    .collect::<Vec<_>>();
                // Dependencies retained only through the companion NAR are
                // already fixed by its evaluated selector bindings. Explicit
                // release entries must agree with those same frozen roots.
                if !candidates.is_empty() {
                    anyhow::ensure!(
                        candidates
                            .iter()
                            .all(|candidate| candidate.store_path == binding.path),
                        "qualification selector differs from the frozen release output"
                    );
                }
            }
        }
        let content = crate::registry_ops::record_named_output(
            &content,
            &entry.name,
            &entry.version,
            &entry.platform,
            &entry.output,
            &entry.store_path,
        )?;
        crate::fs_io::write_atomic_async(
            &path,
            content.into_bytes(),
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .await?;
        Ok(())
    }
}

pub(super) fn validate_publication(
    publication: &RegistryPackagePublication,
    package: &str,
) -> Result<()> {
    if publication.description.trim().is_empty()
        || publication.license_expression.trim().is_empty()
        || publication.maintainers.is_empty()
        || publication.maintainers.iter().any(|maintainer| {
            maintainer.trim().is_empty() || maintainer.chars().any(char::is_control)
        })
        || publication.description.chars().any(char::is_control)
        || publication.license_expression.chars().any(char::is_control)
        || publication.homepage.as_ref().is_some_and(|homepage| {
            homepage.trim().is_empty() || homepage.chars().any(char::is_control)
        })
    {
        bail!("invalid publication metadata for package {package}");
    }
    Ok(())
}
