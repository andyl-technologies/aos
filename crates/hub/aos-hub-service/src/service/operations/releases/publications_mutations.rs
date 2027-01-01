//! Publications mutations in the releases capability.

use super::*;

/// Maximum concurrent documentation artifact fetches when assembling a cold
/// release ability graph.
const NATIVE_DOCUMENTATION_FETCH_CONCURRENCY: usize = 16;

impl RpcService {
    /// Fetches and verifies one immutable native documentation artifact through
    /// the bounded content-addressed LRU cache.
    ///
    /// Cache keys bind `(registry_id, store_path, nar_hash, document_sha256)`.
    /// Every cache hit still checks locator validity, exact document byte size,
    /// and package/version/platform identity.
    ///
    /// # Errors
    /// Returns an error for invalid locators, missing objects, hash mismatches,
    /// malformed declarations, or coordinate drift.
    pub(crate) async fn fetch_native_documentation_content_cached(
        &self,
        registry_id: i64,
        package: &str,
        version: &str,
        platform: &str,
        artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    ) -> Result<Arc<native_doc_cache::CachedNativeDocumentation>, RpcError> {
        artifact.validate().map_err(RpcError::internal)?;
        let cache_key = native_doc_cache::NativeDocCacheKey {
            registry_id,
            store_path: artifact.store_path.clone(),
            nar_hash: artifact.nar_hash.clone(),
            document_sha256: artifact.document_sha256.clone(),
        };
        if let Some(cached) = self.native_doc_caches.documents.get(&cache_key) {
            let size_ok = cached.bytes.len() as u64 == artifact.document_size;
            if size_ok
                && cached
                    .document
                    .verify_package_identity(package, version, platform)
                    .is_ok()
            {
                return Ok(cached);
            }
        }

        let fetch =
            self.topology_surface_fetcher(aos_hub_db::db::SurfaceTarget::Registry(registry_id));
        let (bytes, document) =
            crate::indexer::native_documentation::fetch_native_documentation_content(
                fetch.as_ref(),
                package,
                version,
                platform,
                artifact,
            )
            .await
            .map_err(RpcError::internal)?;
        let estimated_bytes = bytes.len().saturating_mul(2).max(1);
        let entry = Arc::new(native_doc_cache::CachedNativeDocumentation { bytes, document });
        self.native_doc_caches
            .documents
            .insert(cache_key, Arc::clone(&entry), estimated_bytes);
        Ok(entry)
    }

    /// Loads one completed release's verified native documentation search index
    /// through the bounded in-memory LRU cache, validated against the live
    /// database catalog identity on every call.
    ///
    /// # Errors
    /// Returns an error for missing catalogs, projection corruption, or
    /// database failures.
    pub(crate) async fn native_documentation_at_release_cached(
        &self,
        registry_id: i64,
        release: &str,
    ) -> Result<Arc<Vec<aos_hub_db::db::NativeDocumentationIndex>>, RpcError> {
        let Some(catalog_identity) = self
            .db
            .native_release_catalog_identity(registry_id, release)
            .await
            .map_err(RpcError::internal)?
        else {
            return Err(RpcError::internal(anyhow::anyhow!(
                "native documentation release catalog is unavailable"
            )));
        };
        let cache_key = native_doc_cache::ReleaseDocIndexCacheKey {
            registry_id,
            release: release.to_owned(),
            catalog_identity,
        };
        if let Some(cached) = self.native_doc_caches.release_doc_indexes.get(&cache_key) {
            return Ok(cached);
        }

        let (returned_identity, documents) = self
            .db
            .native_documentation_at_release_with_identity(registry_id, release)
            .await
            .map_err(RpcError::internal)?;
        let insert_key = native_doc_cache::ReleaseDocIndexCacheKey {
            registry_id,
            release: release.to_owned(),
            catalog_identity: returned_identity,
        };
        let estimated_bytes = native_doc_cache::estimate_doc_index_bytes(&documents);
        let entry = Arc::new(documents);
        self.native_doc_caches.release_doc_indexes.insert(
            insert_key,
            Arc::clone(&entry),
            estimated_bytes,
        );
        Ok(entry)
    }

    /// Loads one release platform's checked native ability graph, distinct
    /// platform list, canonical JSON bytes, and ETag through the bounded LRU
    /// cache, using batch SQL and bounded-concurrency artifact fetches on a
    /// cold miss.
    ///
    /// # Errors
    /// Returns `NotFound` when the release or platform has no complete
    /// documentation catalog, and `Internal` for corrupted artifacts or
    /// database failures.
    pub(crate) async fn native_release_graph_bundle_for_registry(
        &self,
        registry_id: i64,
        release: &str,
        selected_platform: &str,
    ) -> Result<Arc<native_doc_cache::CachedNativeReleaseGraph>, RpcError> {
        use aos_module_docs::runtime::deployment::{
            NativePackageIdentity, NativeReleaseGraph, ReleasedReference,
        };

        let Some(catalog_identity) = self
            .db
            .native_release_catalog_identity(registry_id, release)
            .await
            .map_err(RpcError::internal)?
        else {
            return Err(RpcError::not_found("native release references"));
        };

        let lookup_key = native_doc_cache::ReleaseGraphCacheKey {
            registry_id,
            release: release.to_owned(),
            platform: selected_platform.to_owned(),
            catalog_identity: catalog_identity.clone(),
        };
        if let Some(cached) = self.native_doc_caches.release_graphs.get(&lookup_key) {
            return Ok(cached);
        }

        let Some(batch) = self
            .db
            .native_release_ability_locators(registry_id, release, selected_platform)
            .await
            .map_err(RpcError::internal)?
        else {
            return Err(RpcError::not_found("native release references"));
        };

        let resolved_key = native_doc_cache::ReleaseGraphCacheKey {
            registry_id,
            release: release.to_owned(),
            platform: batch.platform.clone(),
            catalog_identity: batch.catalog_identity.clone(),
        };
        let default_platform_key =
            selected_platform
                .is_empty()
                .then(|| native_doc_cache::ReleaseGraphCacheKey {
                    registry_id,
                    release: release.to_owned(),
                    platform: String::new(),
                    catalog_identity: batch.catalog_identity.clone(),
                });
        if let Some(default_key) = default_platform_key.as_ref()
            && let Some(cached) = self.native_doc_caches.release_graphs.get(&resolved_key)
        {
            let estimated_bytes = cached
                .canonical_json
                .len()
                .saturating_mul(2)
                .saturating_add(cached.summary.estimated_bytes())
                .max(1);
            self.native_doc_caches.release_graphs.insert(
                default_key.clone(),
                Arc::clone(&cached),
                estimated_bytes,
            );
            return Ok(cached);
        }

        let platform = batch.platform;
        let mut fetched: Vec<(
            ReleasedReference,
            Arc<native_doc_cache::CachedNativeDocumentation>,
        )> = futures_util::stream::iter(batch.locators)
            .map(|locator| {
                let platform = platform.clone();
                async move {
                    let cached = self
                        .fetch_native_documentation_content_cached(
                            registry_id,
                            &locator.package,
                            &locator.version,
                            &platform,
                            &locator.artifact,
                        )
                        .await?;
                    let reference_json =
                        String::from_utf8(cached.bytes.clone()).map_err(RpcError::internal)?;
                    let document_sha256 =
                        aos_core::Sha256Digest::parse(&locator.artifact.document_sha256)
                            .map_err(RpcError::internal)?;
                    Ok::<_, RpcError>((
                        ReleasedReference {
                            identity: NativePackageIdentity {
                                registry_commit: locator.commit,
                                package: locator.package,
                                version: locator.version,
                                platform,
                                document_sha256,
                            },
                            reference_json,
                        },
                        cached,
                    ))
                }
            })
            .buffer_unordered(NATIVE_DOCUMENTATION_FETCH_CONCURRENCY)
            .try_collect()
            .await?;

        fetched.sort_by(|(left, _), (right, _)| {
            (&left.identity.package, &left.identity.version)
                .cmp(&(&right.identity.package, &right.identity.version))
        });

        let summary = Arc::new(native_doc_cache::AbilityIndexSummary::from_checked_refs(
            fetched
                .iter()
                .enumerate()
                .map(|(index, (reference, cached))| (index, reference, &cached.document)),
            fetched.len(),
        ));
        let references: Vec<ReleasedReference> = fetched
            .into_iter()
            .map(|(reference, _)| reference)
            .collect();

        let graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: release.to_owned(),
            registry_commit: batch.catalog_identity.commit,
            platform: platform.clone(),
            references,
        };
        let canonical_json = graph.canonical_bytes().map_err(RpcError::internal)?;
        let etag = aos_core::Sha256Digest::of_bytes(&canonical_json).to_string();
        let estimated_bytes = canonical_json
            .len()
            .saturating_mul(2)
            .saturating_add(summary.estimated_bytes())
            .max(1);
        let bundle = Arc::new(native_doc_cache::CachedNativeReleaseGraph {
            graph,
            summary,
            platforms: batch.platforms,
            canonical_json,
            etag,
        });

        self.native_doc_caches.release_graphs.insert(
            resolved_key,
            Arc::clone(&bundle),
            estimated_bytes,
        );
        if let Some(default_key) = default_platform_key {
            self.native_doc_caches.release_graphs.insert(
                default_key,
                Arc::clone(&bundle),
                estimated_bytes,
            );
        }
        Ok(bundle)
    }

    /// Applies one reviewed organization-domain release exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error when the claim changed or atomic apply fails.
    pub async fn apply_release_organization_domain(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        const KIND: &str = "release_organization_domain";
        let claims = self
            .require_control_plan_permission(auth, &req.plan_id, Permission::IamAdmin)
            .await?;

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: OrganizationDomainPlanInput| async move {
                let org = self
                    .db
                    .org_by_slug(&input.org_slug)
                    .await
                    .map_err(RpcError::internal)?
                    .filter(|org| org.id == input.org_id)
                    .ok_or_else(|| {
                        RpcError::FailedPrecondition("organization changed after planning".into())
                    })?;
                let scope = Scope::parse(&org.stable_id);
                self.require_permission(&claims, Permission::IamAdmin, &scope)
                    .await?;
                let current = self
                    .db
                    .org_domain(&input.domain)
                    .await
                    .map_err(RpcError::internal)?
                    .filter(|record| record.org_id == org.id)
                    .ok_or_else(|| {
                        RpcError::FailedPrecondition("domain claim disappeared".into())
                    })?;
                if current.resource_version != input.baseline_resource_version.unwrap_or(-1)
                    || current.incarnation_id != input.baseline_incarnation_id
                {
                    return Err(RpcError::FailedPrecondition(
                        "domain claim changed after planning".into(),
                    ));
                }
                let response = pb::DeleteTopologyResourceResponse { deleted: true };
                let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
                let event_id = control_audit_event_id("domain:release", &plan.plan_id);
                let commit = Self::atomic_plan_commit(
                    &plan,
                    &claims,
                    &req.idempotency_key,
                    Some(&req.confirmation_hash),
                    &result_json,
                    clock::now_unix_secs(),
                )?;
                if let Err(error) = self
                    .db
                    .apply_org_domain_release_plan(
                        &current,
                        scope.as_str(),
                        &commit,
                        &claims.sub,
                        &event_id,
                    )
                    .await
                {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    return Err(RpcError::FailedPrecondition(format!(
                        "domain claim changed after planning: {error:#}"
                    )));
                }
                Ok(response)
            },
        )
        .await
    }
}
