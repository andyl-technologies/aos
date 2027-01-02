//! Disposable native search projections pinned to authenticated release catalogs.
//!
//! Search rows are generated from the shared runtime reader during admission.
//! They cannot authenticate or replace the canonical immutable document.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result, ensure};
use aos_module_docs::SearchDocument;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Database, extend_multirow_insert_owned};
use crate::backend::Statement;

/// Describes one native reference's generated search projection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeDocumentationIndex {
    /// Identifies the owning package.
    pub package: String,
    /// Identifies the exact package version.
    pub version: String,
    /// Identifies the target platform.
    pub platform: String,
    /// Identifies the signed exact document bytes.
    pub document_sha256: String,
    /// Identifies the authenticated immutable documentation root.
    pub store_path: String,
    /// Contains mechanically generated package, option, and operation entries.
    pub search: Vec<SearchDocument>,
}

/// Holds the exact native document locator selected from a completed signed release.
#[derive(Debug, Clone)]
pub struct NativeDocumentationLocator {
    /// Names the selected release.
    pub release: String,
    /// Identifies its verified commit.
    pub commit: String,
    /// Identifies its verified annotated tag.
    pub tag_oid: String,
    /// Identifies the completed immutable artifact snapshot.
    pub snapshot_id: String,
    /// Names the package.
    pub package: String,
    /// Identifies its version.
    pub version: String,
    /// Identifies its target platform.
    pub platform: String,
    /// Retains its authenticated directory locator.
    pub artifact: aos_registry_format::manifest::NativeArtifactMeta,
}

/// Immutable identity of one completed release's browse catalog and snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NativeReleaseCatalogIdentity {
    /// Identifies the verified release commit.
    pub commit: String,
    /// Identifies the verified annotated release tag.
    pub tag_oid: String,
    /// Identifies the completed immutable artifact snapshot.
    pub snapshot_id: String,
    /// Identifies the snapshot's verified artifact manifest digest.
    pub manifest_digest: String,
    /// Identifies the retained browse catalog digest.
    pub catalog_digest: String,
}

/// Batch-loaded authenticated documentation locators for one release platform's
/// packages that declare native ability operations.
#[derive(Debug, Clone)]
pub struct NativeReleaseAbilityLocators {
    /// Names the selected release.
    pub release: String,
    /// Identifies the release's immutable catalog and snapshot state.
    pub catalog_identity: NativeReleaseCatalogIdentity,
    /// Names the resolved target platform.
    pub platform: String,
    /// Lists all distinct documented platforms in lexical order for this release.
    pub platforms: Vec<String>,
    /// Lists authenticated locators on `platform` with at least one operation declaration.
    pub locators: Vec<NativeDocumentationLocator>,
}

/// Couples a bounded search projection to its authenticated release identity.
#[derive(Debug)]
pub struct NativeDocumentationSearchDocument {
    /// Names the release that authenticates the projection.
    pub release: String,
    /// Identifies the release commit.
    pub commit: String,
    /// Contains the checked search projection.
    pub document: NativeDocumentationIndex,
}

impl Database {
    /// Resolves one native document by digest through a completed release snapshot.
    ///
    /// # Errors
    /// Returns an error for damaged catalogs or database failures.
    pub async fn native_documentation_locator_by_digest(
        &self,
        registry_id: i64,
        document_sha256: &str,
    ) -> Result<Option<NativeDocumentationLocator>> {
        let row = self.backend.query_opt(
            "SELECT rel.semver, rel.commit_oid, rel.tag_oid, snapshot.snapshot_id,
                    docs.package_name, docs.package_version, docs.platform, docs.store_path
             FROM release_native_documentation docs
             JOIN releases rel
               ON rel.registry_id = docs.registry_id AND rel.commit_oid = docs.source_commit
             JOIN release_artifact_snapshot_heads head
               ON head.registry_id = rel.registry_id AND head.release_id = rel.id
             JOIN release_artifact_snapshots snapshot
               ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
              AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
              AND snapshot.state = 'complete'
             JOIN release_artifacts artifact
               ON artifact.snapshot_id = snapshot.snapshot_id
              AND artifact.package_name = docs.package_name
              AND artifact.package_version = docs.package_version
              AND artifact.platform = docs.platform
              AND artifact.artifact_kind = 'output' AND artifact.store_path = docs.store_path
             WHERE docs.registry_id = ?1 AND docs.document_sha256 = ?2
             ORDER BY rel.id DESC
             LIMIT 1",
            &vals![registry_id, document_sha256],
        ).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let release: String = row.get(0)?;
        let package: String = row.get(4)?;
        let version: String = row.get(5)?;
        let platform: String = row.get(6)?;
        let store_path: String = row.get(7)?;
        let catalog = self
            .release_browse_packages(registry_id, &release)
            .await?
            .context("native documentation release catalog is unavailable")?;
        let artifact = native_documentation_artifact(&catalog, &package, &version, &platform)
            .context("native documentation has no authenticated catalog locator")?;
        ensure!(
            artifact.document_sha256 == document_sha256 && artifact.store_path == store_path,
            "native documentation identity differs"
        );

        Ok(Some(NativeDocumentationLocator {
            release,
            commit: row.get(1)?,
            tag_oid: row.get(2)?,
            snapshot_id: row.get(3)?,
            package,
            version,
            platform,
            artifact: artifact.clone(),
        }))
    }

    /// Loads at most `limit` native projections from completed releases.
    ///
    /// A `None` result means the registry exceeds the caller's work budget.
    ///
    /// # Errors
    /// Returns an error for damaged catalogs, projection corruption, or database failures.
    pub async fn bounded_native_documentation_search(
        &self,
        registry_id: i64,
        limit: usize,
    ) -> Result<Option<Vec<NativeDocumentationSearchDocument>>> {
        let query_limit = i64::try_from(limit)?.saturating_add(1);
        let rows = self.backend.query(
            "SELECT rel.semver, rel.commit_oid, docs.package_name, docs.package_version,
                    docs.platform, docs.document_sha256, docs.store_path,
                    docs.search_json, docs.content_digest
             FROM release_native_documentation docs
             JOIN releases rel
               ON rel.registry_id = docs.registry_id AND rel.commit_oid = docs.source_commit
             JOIN release_artifact_snapshot_heads head
               ON head.registry_id = rel.registry_id AND head.release_id = rel.id
             JOIN release_artifact_snapshots snapshot
               ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
              AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
              AND snapshot.state = 'complete'
             JOIN release_artifacts artifact
               ON artifact.snapshot_id = snapshot.snapshot_id
              AND artifact.package_name = docs.package_name
              AND artifact.package_version = docs.package_version
              AND artifact.platform = docs.platform
              AND artifact.artifact_kind = 'output' AND artifact.store_path = docs.store_path
             WHERE docs.registry_id = ?1
             ORDER BY rel.id DESC, docs.package_name, docs.package_version, docs.platform
             LIMIT ?2",
            &vals![registry_id, query_limit],
        ).await?;
        if rows.len() > limit {
            return Ok(None);
        }

        let mut catalogs: std::collections::BTreeMap<
            String,
            (
                Vec<aos_registry_format::manifest::PackageToml>,
                std::collections::BTreeMap<String, usize>,
            ),
        > = std::collections::BTreeMap::new();
        let mut documents = Vec::with_capacity(rows.len());
        for row in rows {
            let release: String = row.get(0)?;
            if !catalogs.contains_key(&release) {
                let catalog = self
                    .release_browse_packages(registry_id, &release)
                    .await?
                    .context("native documentation release catalog is unavailable")?;
                let by_name = catalog
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| (entry.package.name.clone(), index))
                    .collect();
                catalogs.insert(release.clone(), (catalog, by_name));
            }
            let package: String = row.get(2)?;
            let version: String = row.get(3)?;
            let platform: String = row.get(4)?;
            let document_sha256: String = row.get(5)?;
            let store_path: String = row.get(6)?;
            let search_json: String = row.get(7)?;
            let content_digest: String = row.get(8)?;
            ensure!(
                hex::encode(Sha256::digest(search_json.as_bytes())) == content_digest,
                "native search projection digest differs"
            );
            let (catalog, by_name) = catalogs
                .get(&release)
                .context("release catalog disappeared")?;
            let artifact = by_name
                .get(&package)
                .and_then(|&index| catalog.get(index))
                .and_then(|entry| entry.versions.iter().find(|entry| entry.version == version))
                .and_then(|entry| entry.platforms.get(&platform))
                .and_then(|entry| entry.module_documentation.as_ref())
                .context("native search projection has no authenticated catalog locator")?;
            ensure!(
                artifact.document_sha256 == document_sha256 && artifact.store_path == store_path,
                "native search projection document identity differs"
            );
            documents.push(NativeDocumentationSearchDocument {
                release,
                commit: row.get(1)?,
                document: NativeDocumentationIndex {
                    package,
                    version,
                    platform,
                    document_sha256,
                    store_path,
                    search: serde_json::from_str(&search_json)?,
                },
            });
        }

        Ok(Some(documents))
    }

    /// Loads the immutable identity of one completed release's browse catalog.
    ///
    /// Returns `None` when the release does not exist or its artifact snapshot
    /// is not complete. Callers use this single lightweight lookup to validate
    /// in-memory caches keyed by immutable release state.
    ///
    /// # Errors
    /// Returns an error on database failure or malformed row values.
    pub async fn native_release_catalog_identity(
        &self,
        registry_id: i64,
        release: &str,
    ) -> Result<Option<NativeReleaseCatalogIdentity>> {
        let row = self
            .backend
            .query_opt(
                "SELECT rel.commit_oid, rel.tag_oid, snapshot.snapshot_id,
                        snapshot.manifest_digest, catalog.content_digest
                 FROM releases rel
                 JOIN release_browse_catalogs catalog
                   ON catalog.registry_id = rel.registry_id AND catalog.source_commit = rel.commit_oid
                 JOIN release_artifact_snapshot_heads head
                   ON head.registry_id = rel.registry_id AND head.release_id = rel.id
                 JOIN release_artifact_snapshots snapshot
                   ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
                  AND snapshot.registry_id = rel.registry_id AND snapshot.release_id = rel.id
                  AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
                  AND snapshot.state = 'complete'
                 WHERE rel.registry_id = ?1 AND rel.semver = ?2",
                &vals![registry_id, release],
            )
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(NativeReleaseCatalogIdentity {
            commit: row.get(0)?,
            tag_oid: row.get(1)?,
            snapshot_id: row.get(2)?,
            manifest_digest: row.get(3)?,
            catalog_digest: row.get(4)?,
        }))
    }

    /// Loads one completed release's catalog alongside its immutable identity.
    async fn release_catalog_with_identity(
        &self,
        registry_id: i64,
        release: &str,
    ) -> Result<
        Option<(
            NativeReleaseCatalogIdentity,
            Vec<aos_registry_format::manifest::PackageToml>,
        )>,
    > {
        let row = self
            .backend
            .query_opt(
                "SELECT rel.commit_oid, rel.tag_oid, snapshot.snapshot_id,
                        snapshot.manifest_digest, catalog.packages_json, catalog.content_digest
                 FROM releases rel
                 JOIN release_browse_catalogs catalog
                   ON catalog.registry_id = rel.registry_id AND catalog.source_commit = rel.commit_oid
                 JOIN release_artifact_snapshot_heads head
                   ON head.registry_id = rel.registry_id AND head.release_id = rel.id
                 JOIN release_artifact_snapshots snapshot
                   ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
                  AND snapshot.registry_id = rel.registry_id AND snapshot.release_id = rel.id
                  AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
                  AND snapshot.state = 'complete'
                 WHERE rel.registry_id = ?1 AND rel.semver = ?2",
                &vals![registry_id, release],
            )
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let bytes: String = row.get(4)?;
        let digest: String = row.get(5)?;
        ensure!(
            hex::encode(Sha256::digest(bytes.as_bytes())) == digest,
            "release browse catalog digest mismatch"
        );
        let catalog: Vec<aos_registry_format::manifest::PackageToml> =
            serde_json::from_str(&bytes).context("invalid release browse catalog")?;
        Ok(Some((
            NativeReleaseCatalogIdentity {
                commit: row.get(0)?,
                tag_oid: row.get(1)?,
                snapshot_id: row.get(2)?,
                manifest_digest: row.get(3)?,
                catalog_digest: digest,
            },
            catalog,
        )))
    }

    /// Resolves one locator within a single already-loaded completed release catalog.
    async fn find_locator_in_release(
        &self,
        release: &str,
        identity: &NativeReleaseCatalogIdentity,
        catalog: &[aos_registry_format::manifest::PackageToml],
        package: &str,
        version: &str,
        platform: &str,
    ) -> Result<Option<NativeDocumentationLocator>> {
        let Some(package_entry) = catalog.iter().find(|entry| entry.package.name == package) else {
            return Ok(None);
        };
        for selected_version in package_entry
            .versions
            .iter()
            .rev()
            .filter(|entry| version.is_empty() || entry.version == version)
        {
            for (selected_platform, entry) in selected_version
                .platforms
                .iter()
                .filter(|(name, _)| platform.is_empty() || *name == platform)
            {
                let Some(artifact) = &entry.module_documentation else {
                    continue;
                };
                let present = self
                    .backend
                    .query_opt(
                        "SELECT 1
                         FROM release_artifacts
                         WHERE snapshot_id = ?1
                           AND package_name = ?2
                           AND package_version = ?3
                           AND platform = ?4
                           AND store_path = ?5
                           AND artifact_kind = 'output'",
                        &vals![
                            identity.snapshot_id,
                            package_entry.package.name,
                            selected_version.version,
                            selected_platform,
                            artifact.store_path
                        ],
                    )
                    .await?;
                if present.is_none() {
                    continue;
                }
                return Ok(Some(NativeDocumentationLocator {
                    release: release.to_owned(),
                    commit: identity.commit.clone(),
                    tag_oid: identity.tag_oid.clone(),
                    snapshot_id: identity.snapshot_id.clone(),
                    package: package_entry.package.name.clone(),
                    version: selected_version.version.clone(),
                    platform: selected_platform.clone(),
                    artifact: artifact.clone(),
                }));
            }
        }
        Ok(None)
    }

    /// Resolves native documentation only through completed authenticated releases.
    ///
    /// # Errors
    /// Returns an error for damaged catalogs or database failures.
    pub async fn native_documentation_locator(
        &self,
        registry_id: i64,
        package: &str,
        version: &str,
        platform: &str,
        release: Option<&str>,
    ) -> Result<Option<NativeDocumentationLocator>> {
        if let Some(exact_release) = release {
            let Some((identity, catalog)) = self
                .release_catalog_with_identity(registry_id, exact_release)
                .await?
            else {
                return Ok(None);
            };
            return self
                .find_locator_in_release(
                    exact_release,
                    &identity,
                    &catalog,
                    package,
                    version,
                    platform,
                )
                .await;
        }

        let mut releases = self.list_releases(registry_id).await?;
        let preferred = self.default_browse_release(registry_id).await?;
        if let Some(preferred) = preferred {
            releases.sort_by_key(|entry| entry.semver != preferred);
        }
        for selected in &releases {
            let Some((identity, catalog)) = self
                .release_catalog_with_identity(registry_id, &selected.semver)
                .await?
            else {
                continue;
            };
            if let Some(locator) = self
                .find_locator_in_release(
                    &selected.semver,
                    &identity,
                    &catalog,
                    package,
                    version,
                    platform,
                )
                .await?
            {
                return Ok(Some(locator));
            }
        }
        Ok(None)
    }

    /// Batch-loads authenticated documentation locators for one release platform's
    /// packages that declare native ability operations, plus every documented
    /// platform in that release, in two SQL queries regardless of package count.
    ///
    /// Verifies catalog digest, projection digests, artifact identities, and
    /// projection completeness identically to [`Self::native_documentation_at_release`].
    /// Packages whose verified search projection contains zero `"operation"`
    /// entries are omitted from `locators` so callers avoid fetching blobs that
    /// declare no abilities.
    ///
    /// Returns `None` when the release has no complete catalog, no documented
    /// platforms, or does not contain `selected_platform`.
    ///
    /// # Errors
    /// Returns an error for corrupted catalogs, mismatched digests, incomplete
    /// search projections, or database failures.
    pub async fn native_release_ability_locators(
        &self,
        registry_id: i64,
        release: &str,
        selected_platform: &str,
    ) -> Result<Option<NativeReleaseAbilityLocators>> {
        let Some((catalog_identity, catalog)) = self
            .release_catalog_with_identity(registry_id, release)
            .await?
        else {
            return Ok(None);
        };
        let artifact_index = index_native_documentation_artifacts(&catalog)?;
        let rows = self
            .backend
            .query(
                "SELECT docs.package_name, docs.package_version, docs.platform,
                        docs.document_sha256, docs.search_json, docs.content_digest,
                        artifact.store_path
                 FROM releases rel
                 JOIN release_native_documentation docs
                   ON docs.registry_id = rel.registry_id AND docs.source_commit = rel.commit_oid
                 JOIN release_artifact_snapshot_heads head
                   ON head.registry_id = rel.registry_id AND head.release_id = rel.id
                 JOIN release_artifact_snapshots snapshot
                   ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
                  AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
                  AND snapshot.state = 'complete'
                 JOIN release_artifacts artifact
                   ON artifact.snapshot_id = snapshot.snapshot_id
                  AND artifact.package_name = docs.package_name
                  AND artifact.package_version = docs.package_version
                  AND artifact.platform = docs.platform
                  AND artifact.artifact_kind = 'output' AND artifact.store_path = docs.store_path
                 WHERE rel.registry_id = ?1
                   AND rel.semver = ?2
                   AND rel.commit_oid = ?3
                   AND rel.tag_oid = ?4
                   AND snapshot.snapshot_id = ?5
                 ORDER BY docs.package_name, docs.package_version, docs.platform",
                &vals![
                    registry_id,
                    release,
                    catalog_identity.commit,
                    catalog_identity.tag_oid,
                    catalog_identity.snapshot_id
                ],
            )
            .await?;

        ensure!(
            rows.len() == artifact_index.len(),
            "native search projection is incomplete"
        );

        let mut distinct_platforms = BTreeSet::new();
        let mut verified_rows = Vec::with_capacity(rows.len());
        for row in rows {
            let package: String = row.get(0)?;
            let version: String = row.get(1)?;
            let platform: String = row.get(2)?;
            let document_sha256: String = row.get(3)?;
            let search_json: String = row.get(4)?;
            let digest: String = row.get(5)?;
            let store_path: String = row.get(6)?;
            ensure!(
                hex::encode(Sha256::digest(search_json.as_bytes())) == digest,
                "native search projection digest differs"
            );
            let artifact = artifact_index
                .get(&(package.as_str(), version.as_str(), platform.as_str()))
                .copied()
                .context("native search projection has no authenticated catalog locator")?;
            ensure!(
                artifact.document_sha256 == document_sha256 && artifact.store_path == store_path,
                "native search projection document identity differs"
            );
            distinct_platforms.insert(platform.clone());
            verified_rows.push((package, version, platform, search_json, artifact));
        }

        let platforms: Vec<String> = distinct_platforms.into_iter().collect();
        let target_platform = if selected_platform.is_empty() {
            let Some(first) = platforms.first() else {
                return Ok(None);
            };
            first.clone()
        } else if platforms.iter().any(|value| value == selected_platform) {
            selected_platform.to_owned()
        } else {
            return Ok(None);
        };

        // Pin each package on `target_platform` to its single newest version in
        // this release before inspecting ability projections so historical
        // versions retained in a package TOML never emit duplicate locators or
        // leak superseded ability declarations.
        let mut latest_by_package: BTreeMap<
            String,
            (
                String,
                String,
                String,
                &aos_registry_format::manifest::NativeArtifactMeta,
            ),
        > = BTreeMap::new();
        for (package, version, platform, search_json, artifact) in verified_rows {
            if platform != target_platform {
                continue;
            }
            let replace = match latest_by_package.get(&package) {
                Some((existing_version, _, _, _)) => {
                    compare_package_versions(&version, existing_version).is_gt()
                }
                None => true,
            };
            if replace {
                latest_by_package.insert(package, (version, platform, search_json, artifact));
            }
        }

        let mut locators = Vec::new();
        for (package, (version, platform, search_json, artifact)) in latest_by_package {
            // Fast prefilter before deserializing search rows: a serialized
            // SearchDocument cannot have `kind == "operation"` without this
            // JSON string literal. Any candidate is still parsed and checked
            // structurally so prose mentioning "operation" never causes a false
            // positive.
            if !search_json.contains("\"operation\"") {
                continue;
            }
            let search: Vec<SearchDocument> = serde_json::from_str(&search_json)?;
            if !search.iter().any(|entry| {
                entry.kind == "operation"
                    && entry
                        .owner
                        .as_deref()
                        .is_none_or(|owner| owner == package.as_str())
            }) {
                continue;
            }
            locators.push(NativeDocumentationLocator {
                release: release.to_owned(),
                commit: catalog_identity.commit.clone(),
                tag_oid: catalog_identity.tag_oid.clone(),
                snapshot_id: catalog_identity.snapshot_id.clone(),
                package,
                version,
                platform,
                artifact: artifact.clone(),
            });
        }

        Ok(Some(NativeReleaseAbilityLocators {
            release: release.to_owned(),
            catalog_identity,
            platform: target_platform,
            platforms,
            locators,
        }))
    }

    /// Retains native search projections for one verified committed catalog.
    ///
    /// # Errors
    /// Returns an error for invalid projection serialization or database failures.
    pub async fn retain_native_documentation(
        &self,
        registry_id: i64,
        source_commit: &str,
        documents: &[NativeDocumentationIndex],
    ) -> Result<()> {
        let mut statements = vec![Statement::new(
            "DELETE FROM release_native_documentation WHERE registry_id = ?1 AND source_commit = ?2",
            vals![registry_id, source_commit].to_vec(),
        )];
        let mut rows = Vec::with_capacity(documents.len());
        for document in documents {
            let search_json = serde_json::to_string(&document.search)?;
            let content_digest = hex::encode(Sha256::digest(search_json.as_bytes()));
            rows.push(vals![
                registry_id,
                source_commit,
                document.package,
                document.version,
                document.platform,
                document.document_sha256,
                document.store_path,
                search_json,
                content_digest
            ]);
        }
        extend_multirow_insert_owned(
            &mut statements,
            "INSERT INTO release_native_documentation
             (registry_id, source_commit, package_name, package_version, platform,
              document_sha256, store_path, search_json, content_digest)",
            rows,
            "",
        )?;
        self.backend.batch(&statements).await?;
        Ok(())
    }

    /// Loads native search projections together with the exact completed release
    /// catalog identity that authenticated them.
    ///
    /// Both queries are pinned to the same `(commit_oid, tag_oid, snapshot_id)`
    /// read from the completed release snapshot so concurrent snapshot advances
    /// cannot mix catalog and projection rows across revisions.
    ///
    /// # Errors
    /// Returns an error for missing catalog rows, duplicate catalog locators,
    /// projection corruption, or database failures.
    pub async fn native_documentation_at_release_with_identity(
        &self,
        registry_id: i64,
        release: &str,
    ) -> Result<(NativeReleaseCatalogIdentity, Vec<NativeDocumentationIndex>)> {
        let (catalog_identity, catalog) = self
            .release_catalog_with_identity(registry_id, release)
            .await?
            .context("native documentation release catalog is unavailable")?;
        let artifact_index = index_native_documentation_artifacts(&catalog)?;
        let rows = self
            .backend
            .query(
                "SELECT docs.package_name, docs.package_version, docs.platform,
                        docs.document_sha256, docs.search_json, docs.content_digest,
                        artifact.store_path
                 FROM releases rel
                 JOIN release_native_documentation docs
                   ON docs.registry_id = rel.registry_id AND docs.source_commit = rel.commit_oid
                 JOIN release_artifact_snapshot_heads head
                   ON head.registry_id = rel.registry_id AND head.release_id = rel.id
                 JOIN release_artifact_snapshots snapshot
                   ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
                  AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
                  AND snapshot.state = 'complete'
                 JOIN release_artifacts artifact
                   ON artifact.snapshot_id = snapshot.snapshot_id
                  AND artifact.package_name = docs.package_name
                  AND artifact.package_version = docs.package_version
                  AND artifact.platform = docs.platform
                  AND artifact.artifact_kind = 'output' AND artifact.store_path = docs.store_path
                 WHERE rel.registry_id = ?1
                   AND rel.semver = ?2
                   AND rel.commit_oid = ?3
                   AND rel.tag_oid = ?4
                   AND snapshot.snapshot_id = ?5
                 ORDER BY docs.package_name, docs.package_version, docs.platform",
                &vals![
                    registry_id,
                    release,
                    catalog_identity.commit,
                    catalog_identity.tag_oid,
                    catalog_identity.snapshot_id
                ],
            )
            .await?;
        let mut documents = Vec::with_capacity(rows.len());
        for row in rows {
            let package: String = row.get(0)?;
            let version: String = row.get(1)?;
            let platform: String = row.get(2)?;
            let document_sha256: String = row.get(3)?;
            let search_json: String = row.get(4)?;
            let digest: String = row.get(5)?;
            let store_path: String = row.get(6)?;
            ensure!(
                hex::encode(Sha256::digest(search_json.as_bytes())) == digest,
                "native search projection digest differs"
            );
            let artifact = artifact_index
                .get(&(package.as_str(), version.as_str(), platform.as_str()))
                .copied()
                .context("native search projection has no authenticated catalog locator")?;
            ensure!(
                artifact.document_sha256 == document_sha256 && artifact.store_path == store_path,
                "native search projection document identity differs"
            );
            documents.push(NativeDocumentationIndex {
                package,
                version,
                platform,
                document_sha256,
                store_path,
                search: serde_json::from_str(&search_json)?,
            });
        }
        ensure!(
            documents.len() == artifact_index.len(),
            "native search projection is incomplete"
        );
        Ok((catalog_identity, documents))
    }

    /// Loads native search projections from an exact completed release snapshot.
    ///
    /// # Errors
    /// Returns an error for missing catalog rows, duplicate catalog locators,
    /// projection corruption, or database failures.
    pub async fn native_documentation_at_release(
        &self,
        registry_id: i64,
        release: &str,
    ) -> Result<Vec<NativeDocumentationIndex>> {
        Ok(self
            .native_documentation_at_release_with_identity(registry_id, release)
            .await?
            .1)
    }

    /// Lists sorted `(platform, document_sha256)` pairs for one package version
    /// authenticated by an exact completed release snapshot.
    ///
    /// Returns an empty list when the release has no complete catalog or the
    /// package version has no authenticated native documentation on any
    /// platform in that release.
    ///
    /// # Errors
    /// Returns an error for damaged catalogs, mismatched projection identities,
    /// or database failures.
    pub async fn native_documentation_platforms_for_package(
        &self,
        registry_id: i64,
        package: &str,
        version: &str,
        release: &str,
    ) -> Result<Vec<(String, String)>> {
        let Some((catalog_identity, catalog)) = self
            .release_catalog_with_identity(registry_id, release)
            .await?
        else {
            return Ok(Vec::new());
        };
        let rows = self
            .backend
            .query(
                "SELECT docs.platform, docs.document_sha256, docs.store_path
                 FROM releases rel
                 JOIN release_native_documentation docs
                   ON docs.registry_id = rel.registry_id AND docs.source_commit = rel.commit_oid
                 JOIN release_artifact_snapshot_heads head
                   ON head.registry_id = rel.registry_id AND head.release_id = rel.id
                 JOIN release_artifact_snapshots snapshot
                   ON snapshot.snapshot_id = head.complete_artifact_snapshot_id
                  AND snapshot.source_commit = rel.commit_oid AND snapshot.verified_tag_oid = rel.tag_oid
                  AND snapshot.state = 'complete'
                 JOIN release_artifacts artifact
                   ON artifact.snapshot_id = snapshot.snapshot_id
                  AND artifact.package_name = docs.package_name
                  AND artifact.package_version = docs.package_version
                  AND artifact.platform = docs.platform
                  AND artifact.artifact_kind = 'output' AND artifact.store_path = docs.store_path
                 WHERE rel.registry_id = ?1
                   AND rel.semver = ?2
                   AND rel.commit_oid = ?3
                   AND rel.tag_oid = ?4
                   AND snapshot.snapshot_id = ?5
                   AND docs.package_name = ?6
                   AND docs.package_version = ?7
                 ORDER BY docs.platform ASC",
                &vals![
                    registry_id,
                    release,
                    catalog_identity.commit,
                    catalog_identity.tag_oid,
                    catalog_identity.snapshot_id,
                    package,
                    version
                ],
            )
            .await?;

        let mut platforms = Vec::with_capacity(rows.len());
        for row in rows {
            let platform: String = row.get(0)?;
            let document_sha256: String = row.get(1)?;
            let store_path: String = row.get(2)?;
            let artifact = native_documentation_artifact(&catalog, package, version, &platform)
                .context("native documentation platform has no authenticated catalog locator")?;
            ensure!(
                artifact.document_sha256 == document_sha256 && artifact.store_path == store_path,
                "native documentation platform identity differs"
            );
            platforms.push((platform, document_sha256));
        }

        Ok(platforms)
    }
}

fn index_native_documentation_artifacts<'a>(
    catalog: &'a [aos_registry_format::manifest::PackageToml],
) -> Result<
    HashMap<(&'a str, &'a str, &'a str), &'a aos_registry_format::manifest::NativeArtifactMeta>,
> {
    let mut index = HashMap::new();
    for package in catalog {
        for version in &package.versions {
            for (platform, entry) in &version.platforms {
                if let Some(artifact) = entry.module_documentation.as_ref() {
                    ensure!(
                        index
                            .insert(
                                (
                                    package.package.name.as_str(),
                                    version.version.as_str(),
                                    platform.as_str(),
                                ),
                                artifact,
                            )
                            .is_none(),
                        "duplicate native documentation locator in release browse catalog"
                    );
                }
            }
        }
    }
    Ok(index)
}

/// Compares two package version strings using SemVer precedence when both
/// parse as SemVer, falling back to segment-aware numeric/lexical ordering.
fn compare_package_versions(left: &str, right: &str) -> std::cmp::Ordering {
    fn split_version(version: &str) -> Vec<(u8, u64, &str)> {
        version
            .split(['.', '-', '+'])
            .map(|part| match part.parse::<u64>() {
                Ok(num) => (0u8, num, ""),
                Err(_) => (1u8, 0u64, part),
            })
            .collect()
    }

    match (semver::Version::parse(left), semver::Version::parse(right)) {
        (Ok(a), Ok(b)) => a.cmp(&b).then_with(|| left.cmp(right)),
        _ => split_version(left)
            .cmp(&split_version(right))
            .then_with(|| left.cmp(right)),
    }
}

fn native_documentation_artifact<'a>(
    catalog: &'a [aos_registry_format::manifest::PackageToml],
    package: &str,
    version: &str,
    platform: &str,
) -> Option<&'a aos_registry_format::manifest::NativeArtifactMeta> {
    catalog
        .iter()
        .find(|entry| entry.package.name == package)
        .and_then(|entry| entry.versions.iter().find(|entry| entry.version == version))
        .and_then(|entry| entry.platforms.get(platform))
        .and_then(|entry| entry.module_documentation.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    use crate::db::fixtures::count_queries;
    use crate::db::{IndexSnapshot, ReleaseArtifactSnapshot, ReleaseRow};

    #[tokio::test]
    async fn native_search_requires_complete_release_and_exact_projection_identity() {
        let db = Database::open_in_memory().await.unwrap();
        let registry = db
            .register_registry("native-reference", &[], false)
            .await
            .unwrap();
        let mut package: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "sample"
description = "Native sample"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/00000000000000000000000000000000-sample"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        let locator = aos_registry_format::manifest::NativeArtifactMeta {
            store_path: "/nix/store/11111111111111111111111111111111-options".into(),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 512,
            references: Vec::new(),
            document_sha256: format!("sha256:{}", "1".repeat(64)),
            document_size: 100,
        };
        package.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(locator.clone());
        let documents = vec![NativeDocumentationIndex {
            package: "sample".into(),
            version: "1".into(),
            platform: "x86_64-linux".into(),
            document_sha256: locator.document_sha256.clone(),
            store_path: locator.store_path.clone(),
            search: Vec::new(),
        }];
        db.retain_release_browse_catalog(registry, "native-commit", &[package], None)
            .await
            .unwrap();
        db.retain_native_documentation(registry, "native-commit", &documents)
            .await
            .unwrap();
        assert!(
            db.native_documentation_at_release(registry, "1.0.0")
                .await
                .is_err()
        );

        let artifacts = vec![crate::db::ReleaseSnapshotArtifact {
            package_name: "sample".into(),
            package_version: "1".into(),
            platform: "x86_64-linux".into(),
            artifact_kind: "output".into(),
            store_path: locator.store_path,
            store_hash: "11111111111111111111111111111111".into(),
        }];
        let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));
        let snapshot = IndexSnapshot {
            commit: "native-commit".into(),
            name: "Native reference".into(),
            releases: vec![ReleaseRow {
                semver: "1.0.0".into(),
                tag_oid: "native-tag".into(),
                commit_oid: "native-commit".into(),
                signer: Some("maintainer".into()),
                tagged_at: Some(1),
                pack_present: true,
            }],
            release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                release_tag: "1.0.0".into(),
                source_commit: "native-commit".into(),
                verified_tag_oid: "native-tag".into(),
                manifest_digest,
                artifacts,
                container_release: None,
            }],
            ..IndexSnapshot::default()
        };
        db.apply_snapshot(registry, &snapshot).await.unwrap();

        let found = db
            .native_documentation_at_release(registry, "1.0.0")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].package, "sample");

        let (db, queries) = count_queries(db);
        let locator = db
            .native_documentation_locator_by_digest(registry, &documents[0].document_sha256)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        assert_eq!(locator.release, "1.0.0");
        assert_eq!(locator.commit, "native-commit");

        queries.store(0, Ordering::Relaxed);
        assert!(
            db.native_documentation_locator_by_digest(registry, "sha256:missing")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(queries.load(Ordering::Relaxed), 1);

        queries.store(0, Ordering::Relaxed);
        let bounded = db
            .bounded_native_documentation_search(registry, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        assert_eq!(bounded.len(), 1);
        assert_eq!(bounded[0].release, "1.0.0");
        assert!(
            db.bounded_native_documentation_search(registry, 0)
                .await
                .unwrap()
                .is_none()
        );

        db.backend.execute("UPDATE release_native_documentation SET document_sha256 = 'wrong' WHERE registry_id = ?1",&vals![registry]).await.unwrap();
        assert!(
            db.native_documentation_at_release(registry, "1.0.0")
                .await
                .is_err()
        );
        assert!(
            db.bounded_native_documentation_search(registry, 1)
                .await
                .is_err()
        );
        assert!(
            db.native_release_ability_locators(registry, "1.0.0", "")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn native_release_ability_locators_batches_queries_and_skips_zero_operation_packages() {
        let db = Database::open_in_memory().await.unwrap();
        let registry = db
            .register_registry("batch-abilities", &[], false)
            .await
            .unwrap();

        let mut packages = Vec::new();
        let mut documents = Vec::new();
        let mut artifacts = Vec::new();
        for index in 0..40_usize {
            let name = format!("pkg-{index:02}");
            let store_hash = format!("{index:032x}");
            let store_path = format!("/nix/store/{store_hash}-{name}-doc");
            let doc_digest = format!("sha256:{index:064x}");
            let nar_digest = format!("sha256:{:064x}", index + 1000);
            let mut package: aos_registry_format::manifest::PackageToml = toml::from_str(&format!(
                r#"
[package]
name = "{name}"
description = "Package {index}"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.0.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/{index:032x}-{name}"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#
            ))
            .unwrap();
            let locator = aos_registry_format::manifest::NativeArtifactMeta {
                store_path: store_path.clone(),
                nar_hash: nar_digest,
                nar_size: 512,
                references: Vec::new(),
                document_sha256: doc_digest.clone(),
                document_size: 120,
            };
            package.versions[0]
                .platforms
                .get_mut("x86_64-linux")
                .unwrap()
                .module_documentation = Some(locator);
            packages.push(package);

            // Only 3 packages declare operations; 1 package mentions "operation"
            // only in option prose (must not trigger a false positive).
            let mut search = vec![SearchDocument {
                kind: "package".into(),
                key: name.clone(),
                title: name.clone(),
                summary: "1.0.0".into(),
                terms: std::collections::BTreeMap::new(),
                owner: None,
                path: None,
            }];
            if matches!(index, 3 | 17 | 29) {
                search.push(SearchDocument {
                    kind: "operation".into(),
                    key: "4:demo.run".into(),
                    title: "demo.run".into(),
                    summary: "Run demo operation".into(),
                    terms: std::collections::BTreeMap::new(),
                    owner: None,
                    path: None,
                });
            } else if index == 5 {
                search.push(SearchDocument {
                    kind: "option".into(),
                    key: "service.note".into(),
                    title: "service.note".into(),
                    summary: "Describes an \"operation\" without declaring one".into(),
                    terms: std::collections::BTreeMap::new(),
                    owner: None,
                    path: None,
                });
            }
            documents.push(NativeDocumentationIndex {
                package: name.clone(),
                version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: doc_digest,
                store_path: store_path.clone(),
                search,
            });
            artifacts.push(crate::db::ReleaseSnapshotArtifact {
                package_name: name,
                package_version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path,
                store_hash,
            });
        }

        // Add one aarch64-linux package with zero operations to verify distinct platform list.
        let arm_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let arm_store_path = format!("/nix/store/{arm_hash}-arm-only-doc");
        let arm_digest = format!("sha256:{}", "b".repeat(64));
        let mut arm_pkg: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "arm-only"
description = "ARM package"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.0.0"
[versions.platforms.aarch64-linux]
store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-arm-only"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        arm_pkg.versions[0]
            .platforms
            .get_mut("aarch64-linux")
            .unwrap()
            .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
            store_path: arm_store_path.clone(),
            nar_hash: format!("sha256:{}", "c".repeat(64)),
            nar_size: 256,
            references: Vec::new(),
            document_sha256: arm_digest.clone(),
            document_size: 90,
        });
        packages.push(arm_pkg);
        documents.push(NativeDocumentationIndex {
            package: "arm-only".into(),
            version: "1.0.0".into(),
            platform: "aarch64-linux".into(),
            document_sha256: arm_digest,
            store_path: arm_store_path.clone(),
            search: Vec::new(),
        });
        artifacts.push(crate::db::ReleaseSnapshotArtifact {
            package_name: "arm-only".into(),
            package_version: "1.0.0".into(),
            platform: "aarch64-linux".into(),
            artifact_kind: "output".into(),
            store_path: arm_store_path,
            store_hash: arm_hash,
        });

        artifacts.sort_by(|left, right| {
            (
                &left.package_name,
                &left.package_version,
                &left.platform,
                &left.artifact_kind,
                &left.store_path,
                &left.store_hash,
            )
                .cmp(&(
                    &right.package_name,
                    &right.package_version,
                    &right.platform,
                    &right.artifact_kind,
                    &right.store_path,
                    &right.store_hash,
                ))
        });
        let commit = "d".repeat(40);
        db.retain_release_browse_catalog(registry, &commit, &packages, Some("2.0.0"))
            .await
            .unwrap();
        db.retain_native_documentation(registry, &commit, &documents)
            .await
            .unwrap();
        let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));
        db.apply_snapshot(
            registry,
            &IndexSnapshot {
                commit: commit.clone(),
                name: "Batch abilities".into(),
                releases: vec![ReleaseRow {
                    semver: "2.0.0".into(),
                    tag_oid: "e".repeat(40),
                    commit_oid: commit.clone(),
                    signer: Some("maintainer".into()),
                    tagged_at: Some(1),
                    pack_present: true,
                }],
                release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                    release_tag: "2.0.0".into(),
                    source_commit: commit.clone(),
                    verified_tag_oid: "e".repeat(40),
                    manifest_digest,
                    artifacts,
                    container_release: None,
                }],
                ..IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let (db, queries) = count_queries(db);

        // 1. Catalog identity lookup takes exactly 1 SQL query.
        let identity = db
            .native_release_catalog_identity(registry, "2.0.0")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 1);
        assert_eq!(identity.commit, commit);

        // 2. Batch ability locator lookup across 41 packages takes exactly 2 SQL queries.
        queries.store(0, Ordering::Relaxed);
        let x86 = db
            .native_release_ability_locators(registry, "2.0.0", "x86_64-linux")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            queries.load(Ordering::Relaxed),
            2,
            "batch ability locators must stay O(1) SQL queries regardless of package count"
        );
        assert_eq!(x86.platform, "x86_64-linux");
        assert_eq!(x86.platforms, vec!["aarch64-linux", "x86_64-linux"]);
        let names: Vec<&str> = x86.locators.iter().map(|l| l.package.as_str()).collect();
        assert_eq!(names, vec!["pkg-03", "pkg-17", "pkg-29"]);

        // 3. Empty platform selects lexically first platform (aarch64-linux), which has 0 ops.
        queries.store(0, Ordering::Relaxed);
        let default_plat = db
            .native_release_ability_locators(registry, "2.0.0", "")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        assert_eq!(default_plat.platform, "aarch64-linux");
        assert!(default_plat.locators.is_empty());

        // 4. Unknown platform returns None.
        assert!(
            db.native_release_ability_locators(registry, "2.0.0", "riscv64-linux")
                .await
                .unwrap()
                .is_none()
        );

        // 5. Exact-release single locator takes 2 SQL queries (not 4).
        queries.store(0, Ordering::Relaxed);
        let single = db
            .native_documentation_locator(
                registry,
                "pkg-17",
                "1.0.0",
                "x86_64-linux",
                Some("2.0.0"),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        assert_eq!(single.package, "pkg-17");
        assert_eq!(single.release, "2.0.0");

        // 6. native_documentation_at_release_with_identity returns the exact
        //    pinned catalog identity in 2 SQL queries.
        queries.store(0, Ordering::Relaxed);
        let (returned_identity, returned_docs) = db
            .native_documentation_at_release_with_identity(registry, "2.0.0")
            .await
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        assert_eq!(returned_identity, identity);
        assert_eq!(returned_docs.len(), 41);

        // 7. Duplicate (package, version, platform) locators in a malformed
        //    browse catalog fail closed instead of silently overwriting.
        let mut duplicated_catalog = packages.clone();
        duplicated_catalog.push(packages[0].clone());
        db.retain_release_browse_catalog(registry, &commit, &duplicated_catalog, Some("2.0.0"))
            .await
            .unwrap();
        assert!(
            db.native_release_ability_locators(registry, "2.0.0", "x86_64-linux")
                .await
                .is_err(),
            "duplicate catalog locator must fail closed in native_release_ability_locators"
        );
        assert!(
            db.native_documentation_at_release_with_identity(registry, "2.0.0")
                .await
                .is_err(),
            "duplicate catalog locator must fail closed in native_documentation_at_release_with_identity"
        );
    }

    #[tokio::test]
    async fn retain_native_documentation_batches_multirow_inserts_and_completeness_check() {
        let db = Database::open_in_memory().await.unwrap();
        let registry = db
            .register_registry("native-batch-docs", &[], false)
            .await
            .unwrap();

        let mut packages = Vec::with_capacity(25);
        let mut documents = Vec::with_capacity(25);
        let mut artifacts = Vec::with_capacity(25);
        for index in 0..25 {
            let pkg_name = format!("pkg-{index:02}");
            let store_hash = format!("{index:032x}");
            let store_path = format!("/nix/store/{store_hash}-{pkg_name}-options");
            let doc_sha = format!("sha256:{index:064x}");
            let mut package: aos_registry_format::manifest::PackageToml = toml::from_str(&format!(
                r#"
[package]
name = "{pkg_name}"
description = "Doc package {index}"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.0.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/00000000000000000000000000000000-{pkg_name}"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#
            ))
            .unwrap();
            package.versions[0]
                .platforms
                .get_mut("x86_64-linux")
                .unwrap()
                .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
                store_path: store_path.clone(),
                nar_hash: format!("sha256:{}", "0".repeat(64)),
                nar_size: 256,
                references: Vec::new(),
                document_sha256: doc_sha.clone(),
                document_size: 64,
            });
            packages.push(package);
            documents.push(NativeDocumentationIndex {
                package: pkg_name.clone(),
                version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: doc_sha,
                store_path: store_path.clone(),
                search: Vec::new(),
            });
            artifacts.push(crate::db::ReleaseSnapshotArtifact {
                package_name: pkg_name,
                package_version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path,
                store_hash,
            });
        }
        artifacts.sort_by(|l, r| {
            (
                &l.package_name,
                &l.package_version,
                &l.platform,
                &l.artifact_kind,
                &l.store_path,
                &l.store_hash,
            )
                .cmp(&(
                    &r.package_name,
                    &r.package_version,
                    &r.platform,
                    &r.artifact_kind,
                    &r.store_path,
                    &r.store_hash,
                ))
        });

        db.retain_release_browse_catalog(registry, "batch-commit", &packages, None)
            .await
            .unwrap();
        db.retain_release_notes(registry, "batch-tag", "Notes")
            .await
            .unwrap();
        db.retain_native_documentation(registry, "batch-commit", &documents)
            .await
            .unwrap();

        let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));
        let snapshot = IndexSnapshot {
            commit: "batch-commit".into(),
            public_catalog_commit: Some("batch-commit".into()),
            public_catalog_release: Some("1.0.0".into()),
            name: "Batch docs".into(),
            releases: vec![ReleaseRow {
                semver: "1.0.0".into(),
                tag_oid: "batch-tag".into(),
                commit_oid: "batch-commit".into(),
                signer: Some("maintainer".into()),
                tagged_at: Some(1),
                pack_present: true,
            }],
            release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                release_tag: "1.0.0".into(),
                source_commit: "batch-commit".into(),
                verified_tag_oid: "batch-tag".into(),
                manifest_digest,
                artifacts,
                container_release: None,
            }],
            ..IndexSnapshot::default()
        };
        db.apply_snapshot(registry, &snapshot).await.unwrap();

        let (db, queries) = count_queries(db);
        assert!(
            db.release_browse_projection_complete(registry)
                .await
                .unwrap()
        );
        assert_eq!(
            queries.load(Ordering::Relaxed),
            1,
            "completeness check must execute in one SQL query without deserializing catalogs"
        );

        let loaded = db
            .native_documentation_at_release(registry, "1.0.0")
            .await
            .unwrap();
        assert_eq!(loaded.len(), 25);

        // Removing one documentation row makes the projection incomplete.
        db.backend
            .execute(
                "DELETE FROM release_native_documentation
                 WHERE registry_id = ?1 AND package_name = 'pkg-00'",
                &vals![registry],
            )
            .await
            .unwrap();
        assert!(
            !db.release_browse_projection_complete(registry)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn native_documentation_platforms_for_package_returns_sorted_siblings_scoped_to_release()
    {
        let db = Database::open_in_memory().await.unwrap();
        let registry = db
            .register_registry("sibling-platforms", &[], false)
            .await
            .unwrap();

        let mk_meta = |hash_ch: char, digest_ch: char| {
            let store_hash = hash_ch.to_string().repeat(32);
            let store_path = format!("/nix/store/{store_hash}-nginx-doc");
            let document_sha256 = format!("sha256:{}", digest_ch.to_string().repeat(64));
            let meta = aos_registry_format::manifest::NativeArtifactMeta {
                store_path: store_path.clone(),
                nar_hash: format!("sha256:{}", "0".repeat(64)),
                nar_size: 256,
                references: Vec::new(),
                document_sha256: document_sha256.clone(),
                document_size: 64,
            };
            (store_hash, store_path, document_sha256, meta)
        };

        // Release 1.0.0: nginx 1.27.0 on x86_64-linux and aarch64-linux (inserted out of lexical order),
        // plus nginx 1.26.0 on riscv64-linux and curl 1.27.0 on x86_64-linux.
        let (x86_hash, x86_path, x86_digest, x86_meta) = mk_meta('1', 'a');
        let (arm_hash, arm_path, arm_digest, arm_meta) = mk_meta('2', 'b');
        let (rv_hash, rv_path, rv_digest, rv_meta) = mk_meta('3', 'c');
        let (curl_hash, curl_path, curl_digest, curl_meta) = mk_meta('4', 'd');

        let mut nginx_v1: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "nginx"
description = "HTTP server"
license = "BSD-2-Clause"
maintainer = "maintainer"
[[versions]]
version = "1.27.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/11111111111111111111111111111111-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
[versions.platforms.aarch64-linux]
store_path = "/nix/store/22222222222222222222222222222222-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
[[versions]]
version = "1.26.0"
[versions.platforms.riscv64-linux]
store_path = "/nix/store/33333333333333333333333333333333-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        nginx_v1.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(x86_meta);
        nginx_v1.versions[0]
            .platforms
            .get_mut("aarch64-linux")
            .unwrap()
            .module_documentation = Some(arm_meta);
        nginx_v1.versions[1]
            .platforms
            .get_mut("riscv64-linux")
            .unwrap()
            .module_documentation = Some(rv_meta);

        let mut curl_v1: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "curl"
description = "URL transfer tool"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.27.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/44444444444444444444444444444444-curl"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        curl_v1.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(curl_meta);

        let docs_v1 = vec![
            NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.27.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: x86_digest.clone(),
                store_path: x86_path.clone(),
                search: Vec::new(),
            },
            NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.27.0".into(),
                platform: "aarch64-linux".into(),
                document_sha256: arm_digest.clone(),
                store_path: arm_path.clone(),
                search: Vec::new(),
            },
            NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.26.0".into(),
                platform: "riscv64-linux".into(),
                document_sha256: rv_digest,
                store_path: rv_path.clone(),
                search: Vec::new(),
            },
            NativeDocumentationIndex {
                package: "curl".into(),
                version: "1.27.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: curl_digest,
                store_path: curl_path.clone(),
                search: Vec::new(),
            },
        ];
        let mut artifacts_v1 = vec![
            crate::db::ReleaseSnapshotArtifact {
                package_name: "nginx".into(),
                package_version: "1.27.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path: x86_path,
                store_hash: x86_hash,
            },
            crate::db::ReleaseSnapshotArtifact {
                package_name: "nginx".into(),
                package_version: "1.27.0".into(),
                platform: "aarch64-linux".into(),
                artifact_kind: "output".into(),
                store_path: arm_path,
                store_hash: arm_hash,
            },
            crate::db::ReleaseSnapshotArtifact {
                package_name: "nginx".into(),
                package_version: "1.26.0".into(),
                platform: "riscv64-linux".into(),
                artifact_kind: "output".into(),
                store_path: rv_path,
                store_hash: rv_hash,
            },
            crate::db::ReleaseSnapshotArtifact {
                package_name: "curl".into(),
                package_version: "1.27.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path: curl_path,
                store_hash: curl_hash,
            },
        ];
        artifacts_v1.sort_by(|l, r| {
            (
                &l.package_name,
                &l.package_version,
                &l.platform,
                &l.artifact_kind,
                &l.store_path,
                &l.store_hash,
            )
                .cmp(&(
                    &r.package_name,
                    &r.package_version,
                    &r.platform,
                    &r.artifact_kind,
                    &r.store_path,
                    &r.store_hash,
                ))
        });

        // Release 2.0.0: nginx 1.27.0 only on x86_64-linux with a different digest.
        let (v2_hash, v2_path, v2_digest, v2_meta) = mk_meta('5', 'e');
        let mut nginx_v2: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "nginx"
description = "HTTP server"
license = "BSD-2-Clause"
maintainer = "maintainer"
[[versions]]
version = "1.27.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/55555555555555555555555555555555-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        nginx_v2.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(v2_meta);
        let docs_v2 = vec![NativeDocumentationIndex {
            package: "nginx".into(),
            version: "1.27.0".into(),
            platform: "x86_64-linux".into(),
            document_sha256: v2_digest.clone(),
            store_path: v2_path.clone(),
            search: Vec::new(),
        }];
        let artifacts_v2 = vec![crate::db::ReleaseSnapshotArtifact {
            package_name: "nginx".into(),
            package_version: "1.27.0".into(),
            platform: "x86_64-linux".into(),
            artifact_kind: "output".into(),
            store_path: v2_path,
            store_hash: v2_hash,
        }];

        let commit_v1 = "1".repeat(40);
        let commit_v2 = "2".repeat(40);
        db.retain_release_browse_catalog(registry, &commit_v1, &[nginx_v1, curl_v1], Some("1.0.0"))
            .await
            .unwrap();
        db.retain_native_documentation(registry, &commit_v1, &docs_v1)
            .await
            .unwrap();
        db.retain_release_browse_catalog(registry, &commit_v2, &[nginx_v2], Some("2.0.0"))
            .await
            .unwrap();
        db.retain_native_documentation(registry, &commit_v2, &docs_v2)
            .await
            .unwrap();

        let manifest_v1 = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts_v1).unwrap()));
        let manifest_v2 = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts_v2).unwrap()));
        db.apply_snapshot(
            registry,
            &IndexSnapshot {
                commit: commit_v2.clone(),
                name: "Sibling platforms".into(),
                releases: vec![
                    ReleaseRow {
                        semver: "1.0.0".into(),
                        tag_oid: "a".repeat(40),
                        commit_oid: commit_v1.clone(),
                        signer: Some("maintainer".into()),
                        tagged_at: Some(1),
                        pack_present: true,
                    },
                    ReleaseRow {
                        semver: "2.0.0".into(),
                        tag_oid: "b".repeat(40),
                        commit_oid: commit_v2.clone(),
                        signer: Some("maintainer".into()),
                        tagged_at: Some(2),
                        pack_present: true,
                    },
                ],
                release_artifact_snapshots: vec![
                    ReleaseArtifactSnapshot {
                        release_tag: "1.0.0".into(),
                        source_commit: commit_v1,
                        verified_tag_oid: "a".repeat(40),
                        manifest_digest: manifest_v1,
                        artifacts: artifacts_v1,
                        container_release: None,
                    },
                    ReleaseArtifactSnapshot {
                        release_tag: "2.0.0".into(),
                        source_commit: commit_v2,
                        verified_tag_oid: "b".repeat(40),
                        manifest_digest: manifest_v2,
                        artifacts: artifacts_v2,
                        container_release: None,
                    },
                ],
                ..IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let (db, queries) = count_queries(db);
        let siblings_v1 = db
            .native_documentation_platforms_for_package(registry, "nginx", "1.27.0", "1.0.0")
            .await
            .unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        assert_eq!(
            siblings_v1,
            vec![
                ("aarch64-linux".to_string(), arm_digest),
                ("x86_64-linux".to_string(), x86_digest),
            ]
        );

        let siblings_v2 = db
            .native_documentation_platforms_for_package(registry, "nginx", "1.27.0", "2.0.0")
            .await
            .unwrap();
        assert_eq!(siblings_v2, vec![("x86_64-linux".to_string(), v2_digest)]);

        assert!(
            db.native_documentation_platforms_for_package(registry, "nginx", "1.27.0", "9.9.9")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            db.native_documentation_platforms_for_package(registry, "missing", "1.27.0", "1.0.0")
                .await
                .unwrap()
                .is_empty()
        );

        // Tampering with a stored digest fails closed.
        db.backend
            .execute(
                "UPDATE release_native_documentation
                 SET document_sha256 = 'sha256:tampered'
                 WHERE registry_id = ?1 AND package_name = 'nginx' AND platform = 'aarch64-linux'",
                &vals![registry],
            )
            .await
            .unwrap();
        assert!(
            db.native_documentation_platforms_for_package(registry, "nginx", "1.27.0", "1.0.0")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn native_release_ability_locators_pins_each_package_to_newest_version() {
        let db = Database::open_in_memory().await.unwrap();
        let registry = db
            .register_registry("pinned-abilities", &[], false)
            .await
            .unwrap();
        let commit = "d".repeat(40);
        let tag_oid = "e".repeat(40);

        let make_locator = |tag: char| {
            let store_hash = tag.to_string().repeat(32);
            let store_path = format!("/nix/store/{store_hash}-nginx-doc");
            let doc_sha = format!("sha256:{}", tag.to_string().repeat(64));
            let nar_sha = format!("sha256:{}", tag.to_string().repeat(64));
            (
                store_hash,
                aos_registry_format::manifest::NativeArtifactMeta {
                    store_path,
                    nar_hash: nar_sha,
                    nar_size: 256,
                    references: Vec::new(),
                    document_sha256: doc_sha,
                    document_size: 120,
                },
            )
        };

        let (h_old, loc_old) = make_locator('1');
        let (h_new, loc_new) = make_locator('2');
        let (h_drop_old, loc_drop_old) = make_locator('3');
        let (h_drop_new, loc_drop_new) = make_locator('4');

        let mut nginx: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "nginx"
description = "HTTP server"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.9.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/11111111111111111111111111111111-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
[[versions]]
version = "1.10.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/22222222222222222222222222222222-nginx"
nar_hash = "sha256:bb"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        nginx.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(loc_old.clone());
        nginx.versions[1]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(loc_new.clone());

        // Package whose older version had an operation but whose newest version
        // dropped it must not emit the superseded version.
        let mut retired: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "retired-op"
description = "Retired op package"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.0.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/33333333333333333333333333333333-retired"
nar_hash = "sha256:cc"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
[[versions]]
version = "2.0.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/44444444444444444444444444444444-retired"
nar_hash = "sha256:dd"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        retired.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(loc_drop_old.clone());
        retired.versions[1]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(loc_drop_new.clone());

        let op_row = |owner: &str| SearchDocument {
            kind: "operation".into(),
            key: "7:serviceensure".into(),
            title: "service.ensure".into(),
            summary: "Ensure service".into(),
            terms: std::collections::BTreeMap::new(),
            owner: Some(owner.into()),
            path: None,
        };

        let docs = vec![
            NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.9.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: loc_old.document_sha256.clone(),
                store_path: loc_old.store_path.clone(),
                search: vec![op_row("nginx")],
            },
            NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.10.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: loc_new.document_sha256.clone(),
                store_path: loc_new.store_path.clone(),
                search: vec![op_row("nginx")],
            },
            NativeDocumentationIndex {
                package: "retired-op".into(),
                version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: loc_drop_old.document_sha256.clone(),
                store_path: loc_drop_old.store_path.clone(),
                search: vec![op_row("retired-op")],
            },
            NativeDocumentationIndex {
                package: "retired-op".into(),
                version: "2.0.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: loc_drop_new.document_sha256.clone(),
                store_path: loc_drop_new.store_path.clone(),
                search: Vec::new(),
            },
        ];

        let mut artifacts = vec![
            crate::db::ReleaseSnapshotArtifact {
                package_name: "nginx".into(),
                package_version: "1.10.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path: loc_new.store_path.clone(),
                store_hash: h_new,
            },
            crate::db::ReleaseSnapshotArtifact {
                package_name: "nginx".into(),
                package_version: "1.9.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path: loc_old.store_path.clone(),
                store_hash: h_old,
            },
            crate::db::ReleaseSnapshotArtifact {
                package_name: "retired-op".into(),
                package_version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path: loc_drop_old.store_path.clone(),
                store_hash: h_drop_old,
            },
            crate::db::ReleaseSnapshotArtifact {
                package_name: "retired-op".into(),
                package_version: "2.0.0".into(),
                platform: "x86_64-linux".into(),
                artifact_kind: "output".into(),
                store_path: loc_drop_new.store_path.clone(),
                store_hash: h_drop_new,
            },
        ];
        artifacts.sort_by(|a, b| {
            (
                &a.package_name,
                &a.package_version,
                &a.platform,
                &a.artifact_kind,
                &a.store_path,
                &a.store_hash,
            )
                .cmp(&(
                    &b.package_name,
                    &b.package_version,
                    &b.platform,
                    &b.artifact_kind,
                    &b.store_path,
                    &b.store_hash,
                ))
        });
        let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));

        db.retain_release_browse_catalog(registry, &commit, &[nginx, retired], None)
            .await
            .unwrap();
        db.retain_native_documentation(registry, &commit, &docs)
            .await
            .unwrap();
        db.apply_snapshot(
            registry,
            &IndexSnapshot {
                commit: commit.clone(),
                name: "Pinned abilities".into(),
                releases: vec![ReleaseRow {
                    semver: "2026.9.0".into(),
                    tag_oid: tag_oid.clone(),
                    commit_oid: commit.clone(),
                    signer: Some("maintainer".into()),
                    tagged_at: Some(1),
                    pack_present: true,
                }],
                release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                    release_tag: "2026.9.0".into(),
                    source_commit: commit,
                    verified_tag_oid: tag_oid,
                    manifest_digest,
                    artifacts,
                    container_release: None,
                }],
                ..IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let batch = db
            .native_release_ability_locators(registry, "2026.9.0", "x86_64-linux")
            .await
            .unwrap()
            .expect("locators");
        assert_eq!(batch.locators.len(), 1);
        assert_eq!(batch.locators[0].package, "nginx");
        assert_eq!(batch.locators[0].version, "1.10.0");
        assert_eq!(
            batch.locators[0].artifact.document_sha256,
            loc_new.document_sha256
        );
    }
}
