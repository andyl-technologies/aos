//! Catalogue selection for a currently authenticated protected copy profile.
//!
//! Physical keys outside the logical catalogue remain counted unknown. They
//! cannot acquire source authority from discovery or matching LIST metadata.
//! Every catalogue object uses the claimed adapter, including retained replay;
//! the parent controller then performs its normal full destination inventory.

use super::*;
use crate::fetch::SurfaceListPage;
use crate::surface_write::PlacementCopyPolicy;

impl PlacementScanController {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn copy_catalogue_objects(
        &self,
        operation: &TopologyOperationRecord,
        claim_token: &str,
        source: &SurfacePlacementRecord,
        destination: &SurfacePlacementRecord,
        fetch: &dyn SurfaceFetch,
        destination_fetch: &dyn SurfaceFetch,
        writes: &dyn SurfaceWriteProvider,
        surface: SurfaceTarget,
        catalogue: Vec<SurfaceObjectRecord>,
        first_page: SurfaceListPage,
        page_limit: usize,
        max_pages: usize,
        policy: &PlacementCopyPolicy,
        policy_path: &str,
    ) -> Result<serde_json::Value> {
        let known = catalogue
            .iter()
            .map(|object| object.object_key.as_str())
            .collect::<BTreeSet<_>>();
        for object in &catalogue {
            anyhow::ensure!(
                object.content_hash.is_some() && object.size.is_some_and(|size| size >= 0),
                "protected placement copy requires every current catalogue hash and size"
            );
        }

        let mut cursor = None;
        let mut page = Some(first_page);
        let mut prior_path: Option<String> = None;
        let mut budget = SurfaceListingBudget::default();
        let mut evidence = BTreeMap::new();
        let mut unknown_objects = 0_i64;
        let mut unknown_sample = Vec::new();
        for page_number in 1..=max_pages {
            let current = match page.take() {
                Some(page) => page,
                None => fetch.list_page("", cursor.as_deref(), page_limit).await?,
            };
            current.validate(page_limit, "", cursor.as_deref())?;
            for path in current.paths {
                anyhow::ensure!(
                    prior_path.as_ref().is_none_or(|prior| prior < &path),
                    "protected copy source returned keys out of global order"
                );
                budget.record(&path)?;
                prior_path = Some(path.clone());
                if known.contains(path.as_str()) {
                    if let Some(value) = current.evidence.get(&path) {
                        evidence.insert(path, value.clone());
                    }
                } else {
                    unknown_objects = unknown_objects
                        .checked_add(1)
                        .context("protected copy unknown count overflow")?;
                    if unknown_sample.len() < PLACEMENT_SCAN_ISSUE_SAMPLE_LIMIT {
                        unknown_sample.push(path);
                    }
                }
            }
            cursor = current.next_cursor;
            if cursor.is_none() {
                break;
            }
            if page_number == max_pages {
                bail!("protected placement copy exceeded the page limit");
            }
        }

        let cache_quota_target = self.binary_cache_replication_quota_org(surface).await?;
        let ref_edges = if let Some((cache_id, _)) = cache_quota_target {
            self.db.cache_object_reference_edges(cache_id).await?
        } else {
            Vec::new()
        };
        let mut ordered_catalogue: Vec<&SurfaceObjectRecord> = catalogue.iter().collect();
        sort_replication_items_references_first(
            &mut ordered_catalogue,
            |object| object.object_key.as_str(),
            &ref_edges,
        );

        let mut copied_bytes = 0_u64;
        for object in ordered_catalogue {
            let declared_size = object.size.context("trusted size disappeared")?;
            let intended_hash = object
                .content_hash
                .as_deref()
                .and_then(normalize_sha256_hex);
            let (nar_dep_key, ref_narinfo_keys) = self
                .resolve_replication_narinfo_dependencies(
                    cache_quota_target,
                    fetch,
                    &object.object_key,
                )
                .await?;
            let copy_context = aos_hub_db::db::CacheReplicationCopyContext {
                operation_id: operation.operation_id.clone(),
                source_placement_id: source.id,
                source_expected_etag: evidence
                    .get(&object.object_key)
                    .map(|item| item.strong_etag.clone()),
            };
            let ticket = self
                .begin_replication_cache_ticket(
                    cache_quota_target,
                    destination,
                    &object.object_key,
                    declared_size,
                    intended_hash.as_deref(),
                    nar_dep_key.as_deref(),
                    &ref_narinfo_keys,
                    Some(&copy_context),
                )
                .await?;
            // The adapter checks the pinned installed profile in its existing
            // authenticated per-object metadata exchange before effects/replay.
            let copy_result: Result<u64> = async {
                let size = writes
                    .copy_placement_object_with_policy(
                        operation,
                        claim_token,
                        source,
                        destination,
                        &object.object_key,
                        evidence.get(&object.object_key),
                        Some(policy),
                    )
                    .await?
                    .context("protected placement copy refuses a Native body fallback")?;
                anyhow::ensure!(
                    u64::try_from(declared_size)? == size,
                    "protected copy receipt differs from trusted catalogue size"
                );
                Ok(size)
            }
            .await;
            let size = self
                .finish_replication_cache_ticket(ticket, destination_fetch, copy_result)
                .await?;
            copied_bytes = copied_bytes
                .checked_add(size)
                .context("protected placement copy byte count overflow")?;
        }

        anyhow::ensure!(
            writes
                .placement_copy_policy(operation, claim_token, source, destination, policy_path)
                .await?
                .as_ref()
                == Some(policy),
            "installed protected placement copy policy changed"
        );
        anyhow::ensure!(
            self.db.list_active_surface_objects(surface).await? == catalogue,
            "logical catalogue changed during protected placement copy"
        );
        Ok(serde_json::json!({
            "source": source.name,
            "destination": destination.name,
            "copiedObjects": catalogue.len(),
            "copiedBytes": copied_bytes,
            "reusedObjects": 0,
            "unknownSourceObjects": unknown_objects,
            "unknownSourceSample": unknown_sample,
            "catalogueOnly": true,
            "profileDigest": policy.profile_digest,
        }))
    }
}
