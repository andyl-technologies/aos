//! Durable physical-placement copy and inventory execution.
//!
//! A placement is selectable only after the controller has enumerated its
//! backend and reconciled every active logical object with byte evidence from
//! that exact placement. Registry and binary-cache scans compare the physical
//! keyset with the existing logical catalog. Replication and repair first make
//! an additive physical copy, then run that same exact inventory before the
//! destination becomes selectable. Cache discovery and normalization remain
//! owned by the independently fenced cache-inventory controller.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use futures_util::TryStreamExt as _;

use crate::fetch::MAX_SURFACE_LIST_PAGE_OBJECTS;
use crate::fetch::MAX_SURFACE_LIST_PAGES;
use crate::fetch::SurfaceFetch;
use crate::fetch::SurfaceListedEvidence;
use crate::fetch::SurfaceListingBudget;
use crate::fetch::SurfaceProvider;
use crate::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS;
use crate::fetch::WORKER_MAX_SURFACE_LIST_PAGES;
use crate::surface_write::SurfaceWrite;
use crate::surface_write::SurfaceWriteProvider;
use aos_hub_db::db::Database;
use aos_hub_db::db::MAX_PLACEMENT_SCAN_PRESENCE_BATCH;
use aos_hub_db::db::PlacementScanPresence;
use aos_hub_db::db::ReusablePlacementEvidence;
use aos_hub_db::db::SurfaceObjectRecord;
use aos_hub_db::db::SurfacePlacementRecord;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_db::db::TopologyOperationRecord;
use aos_hub_model::clock;
use aos_hub_model::storage::PartTag;

const CLAIM_LEASE_SECONDS: i64 = 600;
const CLAIM_HEARTBEAT_SECONDS: u64 = 60;
const COPY_PART_BYTES: usize = 8 * 1024 * 1024;
const COPY_PART_UPLOAD_ATTEMPTS: u32 = 3;
const COPY_PART_RETRY_DELAY_MILLIS: u64 = 250;
const PLACEMENT_SCAN_ISSUE_SAMPLE_LIMIT: usize = 20;

mod copy_policy;

#[derive(Debug)]
struct CopyPolicyFence {
    source: SurfacePlacementRecord,
    path: String,
    policy: crate::surface_write::PlacementCopyPolicy,
}

#[derive(Debug)]
struct PlacementCopyExecution {
    detail: serde_json::Value,
    policy_fence: Option<CopyPolicyFence>,
}

/// Executes reviewed physical-placement copy and scan operations.
pub struct PlacementScanController {
    db: Arc<Database>,
    surfaces: Arc<dyn SurfaceProvider>,
    writes: Option<Arc<dyn SurfaceWriteProvider>>,
}

impl PlacementScanController {
    /// Creates a placement operation controller over one database and surface provider.
    #[must_use]
    pub fn new(db: Arc<Database>, surfaces: Arc<dyn SurfaceProvider>) -> Self {
        Self {
            db,
            surfaces,
            writes: None,
        }
    }

    /// Adds the physical write port required by replication and repair operations.
    #[must_use]
    pub fn with_writes(mut self, writes: Arc<dyn SurfaceWriteProvider>) -> Self {
        self.writes = Some(writes);
        self
    }

    /// Claims and executes at most the requested number of due placement operations.
    ///
    /// # Errors
    ///
    /// Returns an error when operation inventory, claiming, copy or scan
    /// execution, or terminal-state persistence fails.
    pub async fn run_due(&self, limit: usize) -> Result<usize> {
        self.run_due_with_copy_support(limit, true).await
    }

    /// Claims only read-only scans when no storage-local copy writer exists.
    ///
    /// # Errors
    ///
    /// Returns an error when a scan claim, observation, or result write fails.
    pub async fn run_due_scans_only(&self, limit: usize) -> Result<usize> {
        self.run_due_with_copy_support(limit, false).await
    }

    async fn run_due_with_copy_support(&self, limit: usize, include_copies: bool) -> Result<usize> {
        if self.db.is_restore_reconciliation_pending().await? {
            return Ok(0);
        }
        let now = clock::now_unix_secs();
        let due = if include_copies {
            self.db
                .due_surface_placement_scan_operations(now, limit)
                .await?
        } else {
            self.db
                .due_surface_placement_scan_only_operations(now, limit)
                .await?
        };
        let incarnation = self.db.deployment_incarnation().await?;
        let mut completed = 0;
        for operation in due {
            let claim_token = aos_hub_db::db::format_incarnation_claim_token(
                incarnation,
                &uuid::Uuid::new_v4().simple().to_string(),
            )?;
            let Some(claimed) = self
                .db
                .claim_surface_placement_scan_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    &claim_token,
                    CLAIM_LEASE_SECONDS,
                )
                .await?
            else {
                continue;
            };
            if let Err(error) = self
                .run_claimed_with_heartbeat(&claimed, &claim_token)
                .await
            {
                self.record_failure(&claimed, &claim_token, &error).await?;
            }
            completed += 1;
        }
        Ok(completed)
    }

    async fn run_claimed_with_heartbeat(
        &self,
        operation: &TopologyOperationRecord,
        claim_token: &str,
    ) -> Result<()> {
        let mut scan = Box::pin(self.run_claimed(operation, claim_token));
        loop {
            let heartbeat = Box::pin(clock::sleep(std::time::Duration::from_secs(
                CLAIM_HEARTBEAT_SECONDS,
            )));
            match futures_util::future::select(scan, heartbeat).await {
                futures_util::future::Either::Left((result, _)) => return result,
                futures_util::future::Either::Right(((), pending_scan)) => {
                    self.db
                        .heartbeat_surface_placement_scan_operation(
                            &operation.operation_id,
                            operation.resource_version,
                            claim_token,
                            clock::now_unix_secs(),
                            CLAIM_LEASE_SECONDS,
                        )
                        .await?;
                    scan = pending_scan;
                }
            }
        }
    }

    async fn run_claimed(
        &self,
        operation: &TopologyOperationRecord,
        claim_token: &str,
    ) -> Result<()> {
        let placement = self
            .db
            .surface_placement_by_operation_target(&operation.primary_target_stable_id)
            .await?
            .context("placement operation target no longer exists")?;
        if placement.resource_version != operation.primary_target_generation_key {
            bail!("placement operation target topology changed after scheduling");
        }

        let copy_detail = match operation.operation_kind.as_str() {
            "scan_placement" => None,
            "replicate_placement" | "repair_placement" => Some(
                self.copy_to_placement(operation, claim_token, &placement)
                    .await?,
            ),
            kind => bail!("unsupported physical placement operation '{kind}'"),
        };
        let mut detail = if let Some(registry_id) = placement.registry_id {
            self.scan_catalog_placement(
                &placement,
                SurfaceTarget::Registry(registry_id),
                operation,
                claim_token,
            )
            .await?
        } else if let Some(cache_id) = placement.cache_id {
            self.scan_catalog_placement(
                &placement,
                SurfaceTarget::BinaryCache(cache_id),
                operation,
                claim_token,
            )
            .await?
        } else {
            bail!("placement operation target has no surface");
        };
        if let Some(copy_execution) = copy_detail {
            // The final inventory awaited provider and SQL work. Its completion
            // cannot extend the lifetime of the earlier installed-policy sample.
            self.recheck_copy_policy(
                operation,
                claim_token,
                &placement,
                copy_execution.policy_fence.as_ref(),
            )
            .await?;
            detail["copy"] = copy_execution.detail;
        }
        let now = clock::now_unix_secs();
        let total = detail
            .get("catalogObjects")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let terminalized = self
            .db
            .finish_claimed_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                claim_token,
                "succeeded",
                total,
                Some(total),
                &detail.to_string(),
                None,
                now,
            )
            .await?;
        if !terminalized {
            bail!("placement scan claim expired or was replaced before completion");
        }
        Ok(())
    }

    async fn copy_to_placement(
        &self,
        operation: &TopologyOperationRecord,
        claim_token: &str,
        destination: &SurfacePlacementRecord,
    ) -> Result<PlacementCopyExecution> {
        let source_target = self
            .db
            .topology_operation_targets(&operation.operation_id)
            .await?
            .into_iter()
            .find(|target| target.role == "source")
            .context("physical placement copy has no sealed source target")?;
        let source = self
            .db
            .surface_placement_by_operation_target(&source_target.stable_id)
            .await?
            .context("physical placement copy source no longer exists")?;
        if source.resource_version != source_target.generation_key {
            bail!("physical placement copy source topology changed after scheduling");
        }
        let writes = self
            .writes
            .as_ref()
            .context("physical placement copy has no configured write provider")?;
        let fetch = self.surfaces.placement_fetcher(&source).await?;
        let destination_fetch = self.surfaces.placement_fetcher(destination).await?;
        let page_limit = if cfg!(target_arch = "wasm32") {
            WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS
        } else {
            MAX_SURFACE_LIST_PAGE_OBJECTS
        };
        let max_pages = if cfg!(target_arch = "wasm32") {
            WORKER_MAX_SURFACE_LIST_PAGES
        } else {
            MAX_SURFACE_LIST_PAGES
        };
        let surface = match (source.registry_id, source.cache_id) {
            (Some(id), None) => SurfaceTarget::Registry(id),
            (None, Some(id)) => SurfaceTarget::BinaryCache(id),
            _ => bail!("placement copy source has no exact logical surface"),
        };
        let catalogue = self.db.list_active_surface_objects(surface).await?;
        let first_page = fetch.list_page("", None, page_limit).await?;
        first_page.validate(page_limit, "", None)?;
        let policy_path = catalogue
            .first()
            .map(|object| object.object_key.clone())
            .or_else(|| first_page.paths.first().cloned());
        let policy = match policy_path.as_deref() {
            Some(path) => {
                writes
                    .placement_copy_policy(operation, claim_token, &source, destination, path)
                    .await?
            }
            None => None,
        };
        if policy.as_ref().is_some_and(|policy| policy.catalogue_only) {
            let detail = self
                .copy_catalogue_objects(
                    operation,
                    claim_token,
                    &source,
                    destination,
                    fetch.as_ref(),
                    destination_fetch.as_ref(),
                    writes.as_ref(),
                    surface,
                    catalogue,
                    first_page,
                    page_limit,
                    max_pages,
                    policy.as_ref().context("copy policy absent")?,
                    policy_path.as_deref().context("copy policy path absent")?,
                )
                .await?;
            return Ok(PlacementCopyExecution {
                detail,
                policy_fence: Some(CopyPolicyFence {
                    source,
                    path: policy_path.context("copy policy path absent")?,
                    policy: policy.context("copy policy absent")?,
                }),
            });
        }
        let destination_evidence = collect_listing_evidence(
            destination_fetch.as_ref(),
            page_limit,
            max_pages,
            "destination",
        )
        .await?;
        let cache_quota_target = self.binary_cache_replication_quota_org(surface).await?;
        let catalogue_sizes = catalogue
            .iter()
            .filter_map(|object| object.size.map(|size| (object.object_key.clone(), size)))
            .collect::<BTreeMap<_, _>>();
        let catalogue_hashes = catalogue
            .iter()
            .filter_map(|object| {
                object
                    .content_hash
                    .as_ref()
                    .map(|hash| (object.object_key.clone(), hash.clone()))
            })
            .collect::<BTreeMap<_, _>>();
        let mut cursor = None;
        let mut prior_path: Option<String> = None;
        let mut budget = SurfaceListingBudget::default();
        let mut pages = 0_usize;
        let mut first_page = Some(first_page);
        let mut enumerated: Vec<(String, Option<SurfaceListedEvidence>)> = Vec::new();
        loop {
            pages = pages
                .checked_add(1)
                .context("placement copy page overflow")?;
            if pages > max_pages {
                bail!("placement copy exceeded the page limit");
            }
            let page = match first_page.take() {
                Some(page) => page,
                None => fetch.list_page("", cursor.as_deref(), page_limit).await?,
            };
            page.validate(page_limit, "", cursor.as_deref())?;
            let source_evidence = page.evidence;
            for path in page.paths {
                if prior_path.as_ref().is_some_and(|prior| prior >= &path) {
                    bail!("placement copy source returned keys out of global order");
                }
                budget.record(&path)?;
                prior_path = Some(path.clone());
                let evidence = source_evidence.get(&path).cloned();
                enumerated.push((path, evidence));
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        // Always copy NAR payloads before .narinfo metadata, and order
        // `.narinfo` metadata references-first using `cache_object_references`
        // so readers on the destination never observe a `.narinfo` pointing to
        // an absent NAR or an absent referenced store path.
        let ref_edges = if let Some((cache_id, _)) = cache_quota_target {
            self.db.cache_object_reference_edges(cache_id).await?
        } else {
            Vec::new()
        };
        sort_replication_items_references_first(
            &mut enumerated,
            |(path, _)| path.as_str(),
            &ref_edges,
        );

        let mut destination_sql_present = if let Some((cache_id, _)) = cache_quota_target {
            self.db
                .cache_placement_known_present_keys(cache_id, destination.id)
                .await?
        } else {
            BTreeSet::new()
        };

        let mut writer: Option<Box<dyn SurfaceWrite>> = None;
        let mut copied_objects = 0_i64;
        let mut copied_bytes = 0_u64;
        let mut reused_objects = 0_i64;
        for (path, source_item_evidence) in enumerated {
            // RUN-9 / RUN-14 / RUN-17: fence every physical copy against scan
            // claim takeover/expiry, post-restore incarnation bump, and
            // concurrent source or destination placement topology changes.
            let claim_live = self
                .db
                .verify_surface_placement_scan_claim(
                    &operation.operation_id,
                    operation.resource_version,
                    claim_token,
                    clock::now_unix_secs(),
                )
                .await?;
            if !claim_live {
                bail!(
                    "placement copy scan claim expired, was taken over, or was fenced by restore"
                );
            }
            let current_source = self
                .db
                .surface_placement(source.id)
                .await?
                .context("placement copy source disappeared during copy")?;
            let current_dest = self
                .db
                .surface_placement(destination.id)
                .await?
                .context("placement copy destination disappeared during copy")?;
            if current_source.resource_version != source.resource_version
                || current_dest.resource_version != destination.resource_version
                || current_dest.desired_state == "offline"
            {
                bail!("placement copy source or destination state/version changed concurrently");
            }

            let sql_present_allows_reuse =
                cache_quota_target.is_none() || destination_sql_present.contains(&path);
            if sql_present_allows_reuse
                && matching_listing_evidence(
                    source_item_evidence.as_ref(),
                    destination_evidence.get(&path),
                )?
            {
                if policy.is_some() {
                    anyhow::ensure!(
                        writes
                            .placement_copy_policy(
                                operation,
                                claim_token,
                                &source,
                                destination,
                                &path
                            )
                            .await?
                            == policy,
                        "installed placement copy policy changed before LIST reuse"
                    );
                }
                reused_objects = reused_objects
                    .checked_add(1)
                    .context("placement copy reuse count overflow")?;
                continue;
            }
            let declared_size = source_item_evidence
                .as_ref()
                .map(|evidence| evidence.size)
                .or_else(|| catalogue_sizes.get(&path).copied())
                .unwrap_or(0);
            let expected_catalog_hash = catalogue_hashes.get(&path).map(String::as_str);
            let intended_hash = expected_catalog_hash.and_then(normalize_sha256_hex);
            let (nar_dep_key, ref_narinfo_keys) = self
                .resolve_replication_narinfo_dependencies(cache_quota_target, fetch.as_ref(), &path)
                .await?;
            let copy_context = aos_hub_db::db::CacheReplicationCopyContext {
                operation_id: operation.operation_id.clone(),
                source_placement_id: source.id,
                source_expected_etag: source_item_evidence
                    .as_ref()
                    .map(|evidence| evidence.strong_etag.clone()),
            };
            let ticket = self
                .begin_replication_cache_ticket(
                    cache_quota_target,
                    destination,
                    &path,
                    declared_size,
                    intended_hash.as_deref(),
                    nar_dep_key.as_deref(),
                    &ref_narinfo_keys,
                    Some(&copy_context),
                )
                .await?;
            let expected_catalog_size = catalogue_sizes
                .get(&path)
                .copied()
                .and_then(|size| u64::try_from(size).ok());
            let copy_result: Result<u64> = async {
                match writes
                    .copy_placement_object_with_policy(
                        operation,
                        claim_token,
                        &source,
                        destination,
                        &path,
                        source_item_evidence.as_ref(),
                        policy.as_ref(),
                    )
                    .await?
                {
                    Some(size) => Ok(size),
                    None => {
                        if writer.is_none() {
                            writer = Some(writes.placement_writer(destination).await?);
                        }
                        let writer = writer
                            .as_deref()
                            .context("placement copy writer was not initialized")?;
                        copy_surface_object_verified(
                            fetch.as_ref(),
                            writer,
                            &path,
                            expected_catalog_hash,
                            expected_catalog_size,
                        )
                        .await
                    }
                }
            }
            .await;
            let size = self
                .finish_replication_cache_ticket(ticket, destination_fetch.as_ref(), copy_result)
                .await?;
            destination_sql_present.insert(path);
            copied_objects = copied_objects
                .checked_add(1)
                .context("placement copy object count overflow")?;
            copied_bytes = copied_bytes
                .checked_add(size)
                .context("placement copy byte count overflow")?;
        }
        if let Some(path) = policy_path.as_deref() {
            anyhow::ensure!(
                writes
                    .placement_copy_policy(operation, claim_token, &source, destination, path)
                    .await?
                    == policy,
                "installed placement copy policy changed during enumeration"
            );
        }
        let detail = serde_json::json!({
            "source": source.name,
            "destination": destination.name,
            "copiedObjects": copied_objects,
            "copiedBytes": copied_bytes,
            "reusedObjects": reused_objects,
        });
        let policy_fence = policy
            .zip(policy_path)
            .map(|(policy, path)| CopyPolicyFence {
                source,
                path,
                policy,
            });
        Ok(PlacementCopyExecution {
            detail,
            policy_fence,
        })
    }

    async fn binary_cache_replication_quota_org(
        &self,
        surface: SurfaceTarget,
    ) -> Result<Option<(i64, Option<i64>)>> {
        let SurfaceTarget::BinaryCache(cache_id) = surface else {
            return Ok(None);
        };
        let cache = self
            .db
            .binary_cache_by_id(cache_id)
            .await?
            .context("binary cache disappeared during placement replication")?;
        Ok(Some((cache_id, cache.org_id)))
    }

    async fn resolve_replication_narinfo_dependencies(
        &self,
        cache_quota_target: Option<(i64, Option<i64>)>,
        source_fetch: &dyn SurfaceFetch,
        object_key: &str,
    ) -> Result<(Option<String>, Vec<String>)> {
        let Some((cache_id, _)) = cache_quota_target else {
            return Ok((None, Vec::new()));
        };
        let Some(store_hash) = object_key.strip_suffix(".narinfo") else {
            return Ok((None, Vec::new()));
        };
        if store_hash.contains('/') {
            return Ok((None, Vec::new()));
        }
        if let Some((nar_key, refs)) = self
            .db
            .cache_narinfo_dependencies(cache_id, store_hash)
            .await?
        {
            return Ok((Some(nar_key), refs));
        }
        let Some(bytes) = source_fetch
            .fetch_bounded(object_key, aos_hub_model::storage::MAX_CACHE_NARINFO_BYTES)
            .await?
        else {
            return Ok((None, Vec::new()));
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Ok((None, Vec::new()));
        };
        let Some(parsed) = aos_hub_model::cache::parse_cache_narinfo(
            cache_id,
            store_hash,
            text,
            clock::now_unix_secs(),
        ) else {
            return Ok((None, Vec::new()));
        };
        let refs = parsed
            .references
            .into_iter()
            .filter(|ref_hash| ref_hash != store_hash)
            .map(|ref_hash| format!("{ref_hash}.narinfo"))
            .collect();
        Ok((Some(parsed.nar_url), refs))
    }

    #[allow(clippy::too_many_arguments)]
    async fn begin_replication_cache_ticket(
        &self,
        cache_quota_target: Option<(i64, Option<i64>)>,
        destination: &SurfacePlacementRecord,
        object_key: &str,
        declared_size: i64,
        intended_object_hash: Option<&str>,
        nar_object_key: Option<&str>,
        referenced_narinfo_keys: &[String],
        copy_context: Option<&aos_hub_db::db::CacheReplicationCopyContext>,
    ) -> Result<Option<aos_hub_db::db::CacheWriteTicketRecord>> {
        let Some((cache_id, org_id)) = cache_quota_target else {
            return Ok(None);
        };
        let now = clock::now_unix_secs();
        let ticket_id = format!(
            "{}{}",
            aos_hub_db::db::CACHE_REPLICATION_WRITE_TICKET_PREFIX,
            uuid::Uuid::new_v4().simple()
        );
        let quota_delta_bytes = if org_id.is_some() { declared_size } else { 0 };
        self.db
            .begin_cache_replication_write_ticket(
                &ticket_id,
                cache_id,
                destination.id,
                destination.resource_version,
                object_key,
                declared_size,
                org_id,
                quota_delta_bytes,
                0,
                now.saturating_add(CLAIM_LEASE_SECONDS),
                now,
                intended_object_hash,
                nar_object_key,
                referenced_narinfo_keys,
                copy_context,
            )
            .await
            .map(Some)
    }

    async fn finish_replication_cache_ticket(
        &self,
        ticket: Option<aos_hub_db::db::CacheWriteTicketRecord>,
        destination_fetch: &dyn SurfaceFetch,
        copy_result: Result<u64>,
    ) -> Result<u64> {
        let now = clock::now_unix_secs();
        match copy_result {
            Ok(size) => {
                let observed_size =
                    i64::try_from(size).context("replicated cache object size overflowed")?;
                if let Some(ticket) = ticket {
                    self.db
                        .complete_cache_replication_write_ticket(
                            &ticket.ticket_id,
                            ticket.resource_version,
                            observed_size,
                            now,
                        )
                        .await?;
                }
                Ok(size)
            }
            Err(error) => {
                if let Some(ticket) = ticket
                    && let Err(settle_error) = self
                        .settle_failed_replication_cache_ticket(&ticket, destination_fetch, now)
                        .await
                {
                    tracing::warn!(
                        ticket_id = %ticket.ticket_id,
                        error = %format!("{settle_error:#}"),
                        "failed to settle cache replication write ticket after copy failure"
                    );
                    return Err(error.context(format!(
                        "replication copy failed and settling write ticket '{}' also failed: {settle_error:#}",
                        ticket.ticket_id
                    )));
                }
                Err(error)
            }
        }
    }

    /// Settles a failed or timed-out placement copy via destination read-back
    /// before releasing or committing its write ticket (`CACHE-31`).
    async fn settle_failed_replication_cache_ticket(
        &self,
        ticket: &aos_hub_db::db::CacheWriteTicketRecord,
        destination_fetch: &dyn SurfaceFetch,
        now: i64,
    ) -> Result<()> {
        match destination_fetch
            .inventory_evidence(&ticket.object_key)
            .await
        {
            Ok(None) if ticket.prior_object.is_none() => {
                self.db
                    .abort_cache_write_ticket(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        "failed",
                        now,
                    )
                    .await
            }
            Ok(Some(observed))
                if ticket.prior_object.as_ref().is_some_and(|prior| {
                    prior.size == observed.size
                        && crate::cache_scan::sha256_hash_matches(&prior.sha256, &observed.sha256)
                        && prior.strong_etag.as_deref().is_none_or(|expected| {
                            observed.strong_etag.as_deref() == Some(expected)
                        })
                }) =>
            {
                self.db
                    .abort_cache_write_ticket(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        "failed",
                        now,
                    )
                    .await
            }
            Ok(Some(observed))
                if observed.size == ticket.declared_size
                    && ticket
                        .intended_object_hash
                        .as_deref()
                        .is_some_and(|expected| {
                            crate::cache_scan::sha256_hash_matches(expected, &observed.sha256)
                        }) =>
            {
                // Destination read-back confirmed the intended bytes landed
                // despite the copy error; commit the ticket so quota and
                // location charges remain exact.
                self.db
                    .complete_cache_replication_write_ticket(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        observed.size,
                        now,
                    )
                    .await
            }
            Ok(_) | Err(_) => {
                // Destination read-back failed or observed an ambiguous object:
                // preserve quota and GC fencing conservatively until inventory
                // reconciles the key.
                self.db
                    .mark_cache_write_ticket_uncertain(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        now,
                    )
                    .await
            }
        }
    }

    async fn recheck_copy_policy(
        &self,
        operation: &TopologyOperationRecord,
        claim_token: &str,
        destination: &SurfacePlacementRecord,
        fence: Option<&CopyPolicyFence>,
    ) -> Result<()> {
        if let Some(fence) = fence {
            let writes = self
                .writes
                .as_ref()
                .context("copy write provider disappeared")?;
            anyhow::ensure!(
                writes
                    .placement_copy_policy(
                        operation,
                        claim_token,
                        &fence.source,
                        destination,
                        &fence.path
                    )
                    .await?
                    .as_ref()
                    == Some(&fence.policy),
                "installed placement copy policy changed during final inventory"
            );
        }
        Ok(())
    }

    async fn scan_catalog_placement(
        &self,
        placement: &SurfacePlacementRecord,
        surface: SurfaceTarget,
        operation: &TopologyOperationRecord,
        claim_token: &str,
    ) -> Result<serde_json::Value> {
        let initial_observation = placement
            .observation_version
            .context("placement has no observation resource")?;
        let scanning = self
            .db
            .begin_surface_placement_scan(
                placement.id,
                placement.resource_version,
                initial_observation,
                &operation.operation_id,
                operation.resource_version,
                claim_token,
            )
            .await?;
        let scanning_observation = scanning
            .observation_version
            .context("scanning placement lost its observation resource")?;
        let reusable = self
            .db
            .reusable_placement_scan_evidence(placement.id)
            .await?
            .into_iter()
            .map(|evidence| (evidence.surface_object_id, evidence))
            .collect::<BTreeMap<_, _>>();
        let objects = self.db.list_active_surface_objects(surface).await?;
        let catalog_objects = i64::try_from(objects.len()).context("catalog size overflowed")?;
        let mut catalog = objects
            .into_iter()
            .map(|object| (object.object_key.clone(), object))
            .collect::<BTreeMap<_, _>>();

        let fetch = self
            .surfaces
            .placement_fetcher(placement)
            .await
            .with_context(|| format!("opening placement '{}'", placement.name))?;
        let page_limit = if cfg!(target_arch = "wasm32") {
            WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS
        } else {
            MAX_SURFACE_LIST_PAGE_OBJECTS
        };
        let max_pages = if cfg!(target_arch = "wasm32") {
            WORKER_MAX_SURFACE_LIST_PAGES
        } else {
            MAX_SURFACE_LIST_PAGES
        };
        let mut cursor = None;
        let mut prior_path: Option<String> = None;
        let mut listed = BTreeSet::new();
        let mut budget = SurfaceListingBudget::default();
        let mut pages = 0_usize;
        let mut unknown = 0_i64;
        let mut corrupt = 0_i64;
        let mut corrupt_samples = Vec::new();
        let mut reused = 0_i64;
        let observed_at = clock::now_unix_secs();

        loop {
            pages = pages
                .checked_add(1)
                .context("placement scan page overflow")?;
            if pages > max_pages {
                bail!("placement scan exceeded the page limit");
            }
            let page = fetch
                .list_page("", cursor.as_deref(), page_limit)
                .await
                .with_context(|| format!("listing placement '{}'", placement.name))?;
            page.validate(page_limit, "", cursor.as_deref())?;
            let listed_evidence = page.evidence;
            let mut page_presences = Vec::with_capacity(page.paths.len());
            for path in page.paths {
                if prior_path.as_ref().is_some_and(|prior| prior >= &path) {
                    bail!("placement returned keys out of global order");
                }
                budget.record(&path)?;
                prior_path = Some(path.clone());
                listed.insert(path.clone());

                let Some(object) = catalog.remove(&path) else {
                    unknown += 1;
                    continue;
                };
                if let Some(presence) = reusable_listing_presence(
                    &object,
                    listed_evidence.get(&path),
                    reusable.get(&object.id),
                ) {
                    reused += 1;
                    page_presences.push((object.resource_version, presence));
                    continue;
                }
                let expected_size = u64::try_from(
                    object
                        .size
                        .context("placement catalog object has no expected size")?,
                )
                .context("placement catalog object has a negative size")?;
                let evidence = fetch
                    .inventory_evidence_bounded(&path, expected_size)
                    .await?
                    .with_context(|| format!("listed placement object '{path}' disappeared"))?;
                let valid = object_matches_evidence(&object, &evidence.sha256, evidence.size);
                if !valid {
                    corrupt += 1;
                    if corrupt_samples.len() < PLACEMENT_SCAN_ISSUE_SAMPLE_LIMIT {
                        corrupt_samples.push(path.clone());
                    }
                }
                page_presences.push((
                    object.resource_version,
                    PlacementScanPresence {
                        provider_version: evidence.provider_version,
                        surface_object_id: object.id,
                        state: if valid { "present" } else { "corrupt" }.to_string(),
                        observed_hash: Some(if valid {
                            object
                                .content_hash
                                .clone()
                                .context("valid catalog object has no content hash")?
                        } else {
                            format!("sha256:{}", hex::encode(evidence.sha256))
                        }),
                        observed_size: Some(evidence.size),
                        etag: evidence.strong_etag,
                    },
                ));
            }
            for presences in page_presences.chunks(MAX_PLACEMENT_SCAN_PRESENCE_BATCH) {
                self.db
                    .record_surface_placement_scan_presences(
                        placement.id,
                        placement.resource_version,
                        scanning_observation,
                        &operation.operation_id,
                        operation.resource_version,
                        claim_token,
                        presences,
                        observed_at,
                    )
                    .await?;
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        let missing = i64::try_from(catalog.len()).context("missing object count overflowed")?;
        let missing_samples = catalog
            .keys()
            .take(PLACEMENT_SCAN_ISSUE_SAMPLE_LIMIT)
            .cloned()
            .collect::<Vec<_>>();
        for objects in catalog
            .values()
            .collect::<Vec<_>>()
            .chunks(MAX_PLACEMENT_SCAN_PRESENCE_BATCH)
        {
            let missing_presences = objects
                .iter()
                .map(|object| {
                    (
                        object.resource_version,
                        PlacementScanPresence {
                            provider_version: None,
                            surface_object_id: object.id,
                            state: "missing".to_string(),
                            observed_hash: None,
                            observed_size: None,
                            etag: None,
                        },
                    )
                })
                .collect::<Vec<_>>();
            self.db
                .record_surface_placement_scan_presences(
                    placement.id,
                    placement.resource_version,
                    scanning_observation,
                    &operation.operation_id,
                    operation.resource_version,
                    claim_token,
                    &missing_presences,
                    observed_at,
                )
                .await?;
        }

        // Completeness is defined against the logical catalog. Providers may
        // contain control-plane objects such as draft refs that deliberately
        // are not part of a published surface catalog. Keep reporting those
        // objects for audit and cleanup, but do not make a byte-complete
        // placement permanently ineligible for reads.
        let complete = corrupt == 0 && missing == 0;
        self.db
            .finish_surface_placement_scan(
                placement.id,
                placement.resource_version,
                scanning_observation,
                &operation.operation_id,
                operation.resource_version,
                claim_token,
                if complete { "ready" } else { "degraded" },
                if complete { "complete" } else { "partial" },
            )
            .await?;

        Ok(serde_json::json!({
            "phase": "complete",
            "catalogObjects": catalog_objects,
            "listedObjects": listed.len(),
            "unknownObjects": unknown,
            "missingObjects": missing,
            "missingObjectSamples": missing_samples,
            "corruptObjects": corrupt,
            "corruptObjectSamples": corrupt_samples,
            "strongVersionObjects": reused,
        }))
    }

    async fn record_failure(
        &self,
        claimed: &TopologyOperationRecord,
        claim_token: &str,
        error: &anyhow::Error,
    ) -> Result<()> {
        let current = self
            .db
            .topology_operation(&claimed.operation_id)
            .await?
            .context("claimed placement scan operation disappeared")?;
        if current.state != "running" || current.resource_version != claimed.resource_version {
            return Ok(());
        }
        let now = clock::now_unix_secs();
        let message = crate::jobs::redacted_operation_failure(&format!("{error:#}"));
        self.db
            .finish_claimed_surface_placement_scan_operation(
                &current.operation_id,
                current.resource_version,
                claim_token,
                "failed",
                current.progress_current,
                current.progress_total,
                &current.detail_json,
                Some(&message),
                now,
            )
            .await?;
        Ok(())
    }
}

/// Normalizes an optional catalog hash (`sha256:<hex>` or raw 64-char hex) to
/// lowercase 64-char hex suitable for `cache_write_tickets.intended_object_hash`.
fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.strip_prefix("sha256:").unwrap_or(raw).trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Orders replication copy keys so binary-cache NAR payloads (`nar/`) are always
/// materialized before `.narinfo` metadata files that reference them.
fn replication_copy_priority(path: &str) -> u8 {
    if path.starts_with("nar/") {
        0
    } else if path.ends_with(".narinfo") {
        2
    } else {
        1
    }
}

/// Orders replication items so `nar/` payloads come first, auxiliary files next,
/// and `.narinfo` metadata files last in references-first topological order
/// according to `ref_edges` (`(referrer_store_hash, referenced_store_hash)`).
pub(super) fn sort_replication_items_references_first<T>(
    items: &mut Vec<T>,
    key_of: impl Fn(&T) -> &str,
    ref_edges: &[(String, String)],
) {
    let mut nar_and_other = Vec::new();
    let mut narinfos = Vec::new();
    for item in std::mem::take(items) {
        if key_of(&item).ends_with(".narinfo") {
            narinfos.push(item);
        } else {
            nar_and_other.push(item);
        }
    }
    nar_and_other.sort_by(|left, right| {
        let left_key = key_of(left);
        let right_key = key_of(right);
        replication_copy_priority(left_key)
            .cmp(&replication_copy_priority(right_key))
            .then_with(|| left_key.cmp(right_key))
    });

    // Map each present `.narinfo` store hash to its item index so topological
    // ordering stays deterministic and handles any cycles cleanly.
    narinfos.sort_by(|left, right| key_of(left).cmp(key_of(right)));
    let hash_to_index: BTreeMap<String, usize> = narinfos
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            key_of(item)
                .strip_suffix(".narinfo")
                .map(|hash| (hash.to_owned(), index))
        })
        .collect();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); narinfos.len()];
    let mut in_degree: Vec<usize> = vec![0; narinfos.len()];
    let mut seen_edges = BTreeSet::new();
    for (referrer_hash, referenced_hash) in ref_edges {
        if let (Some(&referrer_idx), Some(&referenced_idx)) = (
            hash_to_index.get(referrer_hash.as_str()),
            hash_to_index.get(referenced_hash.as_str()),
        ) && referrer_idx != referenced_idx
            && seen_edges.insert((referenced_idx, referrer_idx))
        {
            dependents[referenced_idx].push(referrer_idx);
            in_degree[referrer_idx] += 1;
        }
    }
    let mut ready = BTreeSet::new();
    for (index, &degree) in in_degree.iter().enumerate() {
        if degree == 0 {
            ready.insert(index);
        }
    }
    let mut ordered_indices = Vec::with_capacity(narinfos.len());
    while let Some(index) = ready.pop_first() {
        ordered_indices.push(index);
        for &dependent in &dependents[index] {
            in_degree[dependent] -= 1;
            if in_degree[dependent] == 0 {
                ready.insert(dependent);
            }
        }
    }
    if ordered_indices.len() < narinfos.len() {
        for (index, &degree) in in_degree.iter().enumerate() {
            if degree > 0 {
                ordered_indices.push(index);
            }
        }
    }
    let mut slots: Vec<Option<T>> = narinfos.into_iter().map(Some).collect();
    items.extend(nar_and_other);
    for index in ordered_indices {
        if let Some(item) = slots[index].take() {
            items.push(item);
        }
    }
}

async fn collect_listing_evidence(
    fetch: &dyn SurfaceFetch,
    page_limit: usize,
    max_pages: usize,
    role: &str,
) -> Result<BTreeMap<String, SurfaceListedEvidence>> {
    let mut cursor = None;
    let mut prior_path: Option<String> = None;
    let mut budget = SurfaceListingBudget::default();
    let mut evidence = BTreeMap::new();
    let mut pages = 0_usize;
    loop {
        pages = pages
            .checked_add(1)
            .with_context(|| format!("placement copy {role} page overflow"))?;
        if pages > max_pages {
            bail!("placement copy {role} exceeded the page limit");
        }
        let page = fetch.list_page("", cursor.as_deref(), page_limit).await?;
        page.validate(page_limit, "", cursor.as_deref())?;
        for path in &page.paths {
            if prior_path.as_ref().is_some_and(|prior| prior >= path) {
                bail!("placement copy {role} returned keys out of global order");
            }
            budget.record(path)?;
            prior_path = Some(path.clone());
        }
        evidence.extend(page.evidence);
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    Ok(evidence)
}

fn matching_listing_evidence(
    source: Option<&SurfaceListedEvidence>,
    destination: Option<&SurfaceListedEvidence>,
) -> Result<bool> {
    let Some((source, destination)) = source.zip(destination) else {
        return Ok(false);
    };
    if source.size != destination.size {
        return Ok(false);
    }
    let source_etag = aos_hub_model::delivery_http::strong_if_match_etag(&source.strong_etag)?;
    let destination_etag =
        aos_hub_model::delivery_http::strong_if_match_etag(&destination.strong_etag)?;
    Ok(source_etag == destination_etag)
}

async fn copy_surface_object_verified(
    fetch: &dyn SurfaceFetch,
    writer: &dyn SurfaceWrite,
    path: &str,
    expected_catalog_hash: Option<&str>,
    expected_catalog_size: Option<u64>,
) -> Result<u64> {
    use sha2::{Digest as _, Sha256};

    let read = fetch
        .fetch_stream(path, None)
        .await?
        .with_context(|| format!("placement copy source object '{path}' disappeared"))?;
    let expected = read.total;
    if let Some(catalog_size) = expected_catalog_size
        && catalog_size != expected
    {
        bail!("placement copy source object '{path}' size does not match catalog");
    }
    let mut stream = read.body.into_data_stream();
    if expected <= COPY_PART_BYTES as u64 {
        let capacity = usize::try_from(expected).context("placement copy object is too large")?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .context("allocating bounded placement copy object")?;
        let mut hasher = Sha256::new();
        while let Some(chunk) = stream.try_next().await? {
            let next = bytes
                .len()
                .checked_add(chunk.len())
                .context("placement copy object size overflowed")?;
            if next > capacity {
                bail!("placement copy source object '{path}' exceeded its declared size");
            }
            hasher.update(&chunk);
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() != capacity {
            bail!("placement copy source object '{path}' did not match its declared size");
        }
        if let Some(expected_hash) = expected_catalog_hash {
            let digest: [u8; 32] = hasher.finalize().into();
            if !crate::cache_scan::sha256_hash_matches(expected_hash, &digest) {
                bail!("placement copy source object '{path}' failed catalog SHA-256 verification");
            }
        }
        writer.write(path, &bytes).await?;
        return Ok(expected);
    }
    if writer.multipart_protocol_version() != Some(1) {
        bail!("placement copy destination does not support multipart protocol v1");
    }

    let upload_id = writer.create_multipart(path).await?;
    let result: Result<(Vec<PartTag>, u64)> = async {
        let mut parts = Vec::new();
        let mut pending = Vec::with_capacity(COPY_PART_BYTES);
        let mut received = 0_u64;
        while let Some(chunk) = stream.try_next().await? {
            received = received
                .checked_add(u64::try_from(chunk.len())?)
                .context("placement copy object size overflowed")?;
            if received > expected {
                bail!("placement copy source object '{path}' exceeded its declared size");
            }
            let mut offset = 0;
            while offset < chunk.len() {
                let take = (COPY_PART_BYTES - pending.len()).min(chunk.len() - offset);
                pending.extend_from_slice(&chunk[offset..offset + take]);
                offset += take;
                if pending.len() == COPY_PART_BYTES {
                    let part_number = u32::try_from(parts.len() + 1)?;
                    parts.push(
                        upload_copy_part(writer, path, &upload_id, part_number, &pending).await?,
                    );
                    pending.clear();
                }
            }
        }
        if received != expected {
            bail!("placement copy source object '{path}' did not match its declared size");
        }
        if !pending.is_empty() {
            let part_number = u32::try_from(parts.len() + 1)?;
            parts.push(upload_copy_part(writer, path, &upload_id, part_number, &pending).await?);
        }
        Ok((parts, received))
    }
    .await;
    match result {
        Ok((parts, received)) => {
            if let Err(error) = writer.complete_multipart(path, &upload_id, &parts).await {
                if let Err(abort_error) = writer.abort_multipart(path, &upload_id).await {
                    tracing::warn!(
                        path,
                        upload_id,
                        error = %abort_error,
                        "failed to abort multipart upload after completion error"
                    );
                }
                return Err(error);
            }
            writer.settle_multipart(path, &upload_id).await?;
            Ok(received)
        }
        Err(error) => {
            if let Err(abort_error) = writer.abort_multipart(path, &upload_id).await {
                tracing::warn!(
                    path,
                    upload_id,
                    error = %abort_error,
                    "failed to abort multipart upload after stream failure"
                );
            }
            Err(error)
        }
    }
}

async fn upload_copy_part(
    writer: &dyn SurfaceWrite,
    path: &str,
    upload_id: &str,
    part_number: u32,
    bytes: &[u8],
) -> Result<PartTag> {
    let mut attempt = 1_u32;
    loop {
        match writer
            .upload_part(path, upload_id, part_number, bytes)
            .await
        {
            Ok(tag) => return Ok(tag),
            Err(error) if attempt >= COPY_PART_UPLOAD_ATTEMPTS => {
                return Err(error).with_context(|| {
                    format!("uploading placement copy part {part_number} after {attempt} attempts")
                });
            }
            Err(_) => {
                clock::sleep(std::time::Duration::from_millis(
                    COPY_PART_RETRY_DELAY_MILLIS * u64::from(attempt),
                ))
                .await;
                attempt += 1;
            }
        }
    }
}

fn object_matches_evidence(
    object: &SurfaceObjectRecord,
    digest: &[u8; 32],
    observed_size: i64,
) -> bool {
    object.size == Some(observed_size)
        && object
            .content_hash
            .as_deref()
            .is_some_and(|expected| crate::cache_scan::sha256_hash_matches(expected, digest))
}

fn reusable_listing_presence(
    object: &SurfaceObjectRecord,
    listed: Option<&SurfaceListedEvidence>,
    prior: Option<&ReusablePlacementEvidence>,
) -> Option<PlacementScanPresence> {
    let listed = listed?;
    let prior = prior?;
    if prior.state != "present"
        || object.content_hash.is_none()
        || prior.observed_hash != object.content_hash
        || prior.observed_size != object.size
        || object.size != Some(listed.size)
    {
        return None;
    }

    let listed_etag =
        aos_hub_model::delivery_http::strong_if_match_etag(&listed.strong_etag).ok()?;
    let prior_etag =
        aos_hub_model::delivery_http::strong_if_match_etag(prior.etag.as_deref()?).ok()?;
    if listed_etag != prior_etag || listed.provider_version != prior.provider_version {
        return None;
    }

    Some(PlacementScanPresence {
        provider_version: listed.provider_version.clone(),
        surface_object_id: object.id,
        state: "present".into(),
        observed_hash: object.content_hash.clone(),
        observed_size: object.size,
        etag: Some(listed_etag),
    })
}

/// Summary of one bounded [`PlacementDrainController`] pass (`RUN-9`, `RUN-17`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlacementDrainReport {
    /// Placements with `desired_state = 'draining'` inspected in this pass.
    pub draining_scanned: usize,
    /// Unreplicated live objects verified and replicated onto an active sibling.
    pub objects_replicated: usize,
    /// Draining placements whose live objects all have fresh verified copies on
    /// active siblings and are therefore ready for safe deletion.
    pub drain_ready: usize,
    /// Draining placements blocked because no healthy active sibling exists on
    /// the same surface.
    pub blocked_no_sibling: usize,
    /// Draining placements that hit a replication or verification error.
    pub failed: usize,
}

/// Drives verified copy replication out of placements marked
/// `desired_state = 'draining'` onto healthy active sibling placements and
/// reports drain readiness (`RUN-9`, `RUN-17`).
pub struct PlacementDrainController {
    db: Arc<Database>,
    surfaces: Arc<dyn SurfaceProvider>,
    writes: Option<Arc<dyn SurfaceWriteProvider>>,
    max_verification_age_secs: i64,
    objects_per_placement: usize,
}

impl PlacementDrainController {
    /// Creates a drain controller sharing the Hub database and surface provider.
    #[must_use]
    pub fn new(db: Arc<Database>, surfaces: Arc<dyn SurfaceProvider>) -> Self {
        Self {
            db,
            surfaces,
            writes: None,
            max_verification_age_secs: aos_hub_db::db::MAX_COPY_VERIFICATION_AGE_SECS,
            objects_per_placement: MAX_PLACEMENT_SCAN_PRESENCE_BATCH,
        }
    }

    /// Attaches the physical write provider required to copy unreplicated live
    /// objects onto healthy active sibling placements.
    #[must_use]
    pub fn with_writes(mut self, writes: Arc<dyn SurfaceWriteProvider>) -> Self {
        self.writes = Some(writes);
        self
    }

    /// Overrides the verification freshness window (seconds) used to classify
    /// sibling copies as fresh (`RUN-17`).
    #[must_use]
    pub fn with_max_verification_age_secs(mut self, secs: i64) -> Self {
        self.max_verification_age_secs = secs.max(0);
        self
    }

    /// Scans up to `limit` draining placements, replicates unreplicated live
    /// objects onto healthy active siblings with SHA-256 verification, and
    /// returns a [`PlacementDrainReport`] summarizing drain readiness.
    ///
    /// # Errors
    ///
    /// Returns an error if listing draining placements fails. Per-placement
    /// replication failures are logged and counted in
    /// [`PlacementDrainReport::failed`] so one unhealthy placement cannot
    /// block draining other placements.
    pub async fn run_due(&self, limit: usize) -> Result<PlacementDrainReport> {
        self.run_due_at(clock::now_unix_secs(), limit).await
    }

    /// Executes one bounded drain pass at explicit Unix timestamp `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if listing draining placements from the database fails.
    pub async fn run_due_at(&self, now: i64, limit: usize) -> Result<PlacementDrainReport> {
        let mut report = PlacementDrainReport::default();
        if self.db.is_restore_reconciliation_pending().await? {
            return Ok(report);
        }
        let draining = self.db.list_draining_surface_placements(limit).await?;
        let freshness_cutoff = now.saturating_sub(self.max_verification_age_secs);

        for placement in draining {
            report.draining_scanned = report.draining_scanned.saturating_add(1);
            match self.drain_one(&placement, now, freshness_cutoff).await {
                Ok(DrainOutcome::Ready) => {
                    report.drain_ready = report.drain_ready.saturating_add(1);
                }
                Ok(DrainOutcome::BlockedNoSibling) => {
                    report.blocked_no_sibling = report.blocked_no_sibling.saturating_add(1);
                }
                Ok(DrainOutcome::Progressed { replicated, ready }) => {
                    report.objects_replicated =
                        report.objects_replicated.saturating_add(replicated);
                    if ready {
                        report.drain_ready = report.drain_ready.saturating_add(1);
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        placement_id = placement.id,
                        placement_name = %placement.name,
                        error = %format!("{error:#}"),
                        "placement drain pass failed"
                    );
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }
        Ok(report)
    }

    async fn drain_one(
        &self,
        draining: &SurfacePlacementRecord,
        now: i64,
        freshness_cutoff: i64,
    ) -> Result<DrainOutcome> {
        let surface = match (draining.registry_id, draining.cache_id) {
            (Some(id), None) => SurfaceTarget::Registry(id),
            (None, Some(id)) => SurfaceTarget::BinaryCache(id),
            _ => bail!(
                "draining placement {} has malformed surface ownership",
                draining.id
            ),
        };
        let unreplicated = self
            .db
            .list_unreplicated_live_objects_on_placement(
                draining.id,
                freshness_cutoff,
                self.objects_per_placement,
            )
            .await?;
        if unreplicated.is_empty() {
            return Ok(DrainOutcome::Ready);
        }

        let siblings = self.db.list_surface_placements(surface).await?;
        let Some(destination) = siblings.into_iter().find(|candidate| {
            candidate.id != draining.id
                && candidate.desired_state == "active"
                && matches!(candidate.state.as_str(), "ready" | "degraded" | "pending")
        }) else {
            return Ok(DrainOutcome::BlockedNoSibling);
        };
        let writes = self
            .writes
            .as_ref()
            .context("placement drain controller has no configured write provider")?;
        let fetch = self.surfaces.placement_fetcher(draining).await?;
        let writer = writes.placement_writer(&destination).await?;

        let mut replicated = 0usize;
        for object in &unreplicated {
            // RUN-9 / RUN-17: re-verify source and destination placement state
            // and resource_version before writing physical bytes, and fence the
            // presence commit in SQL on both placements.
            let current_draining = self
                .db
                .surface_placement(draining.id)
                .await?
                .context("draining placement disappeared during drain pass")?;
            let current_destination = self
                .db
                .surface_placement(destination.id)
                .await?
                .context("drain destination placement disappeared during drain pass")?;
            if current_draining.desired_state != "draining"
                || current_draining.resource_version != draining.resource_version
                || current_destination.desired_state != "active"
                || current_destination.resource_version != destination.resource_version
            {
                bail!("placement state or resource_version changed concurrently during drain");
            }
            let (observed_hash, observed_size) =
                copy_and_verify_drain_object(fetch.as_ref(), writer.as_ref(), object).await?;
            self.db
                .record_verified_drain_copy_presence_fenced(
                    surface,
                    draining.id,
                    draining.resource_version,
                    destination.id,
                    destination.resource_version,
                    object,
                    &observed_hash,
                    observed_size,
                    now,
                )
                .await?;
            replicated = replicated.saturating_add(1);
        }

        let remaining = self
            .db
            .list_unreplicated_live_objects_on_placement(draining.id, freshness_cutoff, 1)
            .await?;
        Ok(DrainOutcome::Progressed {
            replicated,
            ready: remaining.is_empty(),
        })
    }
}

enum DrainOutcome {
    Ready,
    BlockedNoSibling,
    Progressed { replicated: usize, ready: bool },
}

/// Streams an unreplicated object from a draining placement, verifies its
/// catalogued byte size and SHA-256 digest before writing, writes to the
/// healthy active destination sibling, and returns `(sha256_hex, size)`.
async fn copy_and_verify_drain_object(
    fetch: &dyn SurfaceFetch,
    writer: &dyn SurfaceWrite,
    object: &aos_hub_db::db::UnreplicatedPlacementObject,
) -> Result<(String, i64)> {
    use sha2::{Digest as _, Sha256};

    let path = &object.object_key;
    let read = fetch
        .fetch_stream(path, None)
        .await?
        .with_context(|| format!("draining source object '{path}' disappeared"))?;
    let expected = read.total;
    if let Some(catalog_size) = object.size
        && u64::try_from(catalog_size).ok() != Some(expected)
    {
        bail!("draining source object '{path}' size does not match catalog");
    }
    let capacity = usize::try_from(expected).context("draining object exceeds buffer capacity")?;
    let mut stream = read.body.into_data_stream();
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .context("allocating draining copy buffer")?;
    let mut hasher = Sha256::new();
    while let Some(chunk) = stream.try_next().await? {
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .context("draining object size overflowed")?;
        if next > capacity {
            bail!("draining source object '{path}' exceeded declared length");
        }
        hasher.update(&chunk);
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != capacity {
        bail!("draining source object '{path}' truncated during read");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if let Some(expected_hash) = object.content_hash.as_deref()
        && !crate::cache_scan::sha256_hash_matches(expected_hash, &digest)
    {
        bail!("draining source object '{path}' failed SHA-256 verification");
    }
    writer.write(path, &bytes).await?;
    let observed_size = i64::try_from(expected).context("draining object size overflowed i64")?;
    Ok((hex::encode(digest), observed_size))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::fetch::SurfaceFetch;
    use crate::fetch::SurfaceListPage;
    use crate::surface_write::SurfaceWrite;
    use aos_hub_db::db::NewSurfacePlacementSpec;
    use aos_hub_db::db::NewTopologyOperation;
    use aos_hub_db::db::NewTopologyOperationTarget;
    use aos_hub_db::db::NewTopologyOperationTargetRef;
    use aos_hub_db::db::SetSurfaceObject;
    use aos_hub_model::domain::Permission;
    use sha2::{Digest as _, Sha256};

    struct EmptySurfaceProvider;

    struct FailingSurfaceProvider {
        message: String,
    }

    struct EmptySurface;

    struct ListedSurfaceProvider {
        body_reads: Arc<AtomicUsize>,
    }

    struct ListedSurface {
        body_reads: Arc<AtomicUsize>,
    }

    struct LargeSurfaceProvider {
        paths: Arc<Vec<String>>,
    }

    struct LargeSurface {
        paths: Arc<Vec<String>>,
    }

    #[derive(Clone, Default)]
    struct CopySurfaceProvider {
        objects: Arc<Mutex<HashMap<String, BTreeMap<String, Vec<u8>>>>>,
    }

    struct CopySurface {
        placement: String,
        objects: Arc<Mutex<HashMap<String, BTreeMap<String, Vec<u8>>>>>,
    }

    struct CopySurfaceWriter {
        placement: String,
        objects: Arc<Mutex<HashMap<String, BTreeMap<String, Vec<u8>>>>>,
    }

    struct RetryingMultipartWriter {
        attempts: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for EmptySurfaceProvider {
        async fn placement_fetcher(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            Ok(Box::new(EmptySurface))
        }
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for FailingSurfaceProvider {
        async fn placement_fetcher(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            anyhow::bail!(self.message.clone())
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for EmptySurface {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn list_page(
            &self,
            _prefix: &str,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> Result<SurfaceListPage> {
            Ok(SurfaceListPage {
                paths: Vec::new(),
                evidence: Default::default(),
                next_cursor: None,
            })
        }

        fn describe(&self) -> String {
            "empty test surface".into()
        }
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for ListedSurfaceProvider {
        async fn placement_fetcher(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            Ok(Box::new(ListedSurface {
                body_reads: Arc::clone(&self.body_reads),
            }))
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for ListedSurface {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            self.body_reads.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("listed strong-version evidence should avoid a body read")
        }

        async fn list_page(
            &self,
            _prefix: &str,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> Result<SurfaceListPage> {
            Ok(SurfaceListPage {
                paths: vec!["objects/aa/bb".into()],
                evidence: [(
                    "objects/aa/bb".into(),
                    SurfaceListedEvidence {
                        provider_version: None,
                        size: 7,
                        strong_etag: "provider-version".into(),
                    },
                )]
                .into_iter()
                .collect(),
                next_cursor: None,
            })
        }

        async fn inventory_evidence(
            &self,
            _path: &str,
        ) -> Result<Option<crate::fetch::SurfaceObjectEvidence>> {
            self.body_reads.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("listed strong-version evidence should avoid inventory streaming")
        }

        fn describe(&self) -> String {
            "listed test surface".into()
        }
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for LargeSurfaceProvider {
        async fn placement_fetcher(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            Ok(Box::new(LargeSurface {
                paths: Arc::clone(&self.paths),
            }))
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for LargeSurface {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            Ok(Some(vec![b'x']))
        }

        async fn list_page(
            &self,
            _prefix: &str,
            _cursor: Option<&str>,
            limit: usize,
        ) -> Result<SurfaceListPage> {
            assert!(self.paths.len() <= limit);
            Ok(SurfaceListPage {
                paths: self.paths.as_ref().clone(),
                evidence: Default::default(),
                next_cursor: None,
            })
        }

        async fn inventory_evidence(
            &self,
            _path: &str,
        ) -> Result<Option<crate::fetch::SurfaceObjectEvidence>> {
            Ok(Some(crate::fetch::SurfaceObjectEvidence {
                provider_version: None,
                sha256: Sha256::digest(b"x").into(),
                size: 1,
                strong_etag: None,
            }))
        }

        fn describe(&self) -> String {
            "large test surface".into()
        }
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for CopySurfaceProvider {
        async fn placement_fetcher(
            &self,
            placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            Ok(Box::new(CopySurface {
                placement: placement.name.clone(),
                objects: Arc::clone(&self.objects),
            }))
        }
    }

    #[async_trait::async_trait]
    impl SurfaceWriteProvider for CopySurfaceProvider {
        async fn placement_writer(
            &self,
            placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(CopySurfaceWriter {
                placement: placement.name.clone(),
                objects: Arc::clone(&self.objects),
            }))
        }

        async fn placement_writer_at_revision(
            &self,
            placement: &SurfacePlacementRecord,
            _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            self.placement_writer(placement).await
        }

        async fn placement_deleter(
            &self,
            placement: &SurfacePlacementRecord,
            _expected_binding_resource_version: i64,
            _delete_credential_generation: i64,
        ) -> Result<Box<dyn SurfaceWrite>> {
            self.placement_writer(placement).await
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CopySurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .objects
                .lock()
                .map_err(|_| anyhow::anyhow!("copy surface lock is poisoned"))?
                .get(&self.placement)
                .and_then(|objects| objects.get(path))
                .cloned())
        }

        async fn list_page(
            &self,
            _prefix: &str,
            _cursor: Option<&str>,
            limit: usize,
        ) -> Result<SurfaceListPage> {
            let entries = self
                .objects
                .lock()
                .map_err(|_| anyhow::anyhow!("copy surface lock is poisoned"))?
                .get(&self.placement)
                .map(|objects| {
                    objects
                        .iter()
                        .map(|(path, bytes)| {
                            (
                                path.clone(),
                                SurfaceListedEvidence {
                                    provider_version: None,
                                    size: i64::try_from(bytes.len()).unwrap(),
                                    strong_etag: hex::encode(Sha256::digest(bytes)),
                                },
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            anyhow::ensure!(entries.len() <= limit, "test surface exceeded one page");
            Ok(SurfaceListPage {
                paths: entries.iter().map(|(path, _)| path.clone()).collect(),
                evidence: entries.into_iter().collect(),
                next_cursor: None,
            })
        }

        fn describe(&self) -> String {
            format!("copy test surface {}", self.placement)
        }
    }

    #[async_trait::async_trait]
    impl SurfaceWrite for CopySurfaceWriter {
        async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
            self.objects
                .lock()
                .map_err(|_| anyhow::anyhow!("copy surface lock is poisoned"))?
                .entry(self.placement.clone())
                .or_default()
                .insert(path.to_string(), bytes.to_vec());
            Ok(())
        }

        async fn delete(&self, path: &str) -> Result<()> {
            if let Some(objects) = self
                .objects
                .lock()
                .map_err(|_| anyhow::anyhow!("copy surface lock is poisoned"))?
                .get_mut(&self.placement)
            {
                objects.remove(path);
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl SurfaceWrite for RetryingMultipartWriter {
        async fn write(&self, _path: &str, _bytes: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn delete(&self, _path: &str) -> Result<()> {
            Ok(())
        }

        async fn upload_part(
            &self,
            _path: &str,
            _upload_id: &str,
            part_number: u32,
            _bytes: &[u8],
        ) -> Result<PartTag> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt < COPY_PART_UPLOAD_ATTEMPTS as usize {
                anyhow::bail!("transient upload failure");
            }
            Ok(PartTag {
                part_number,
                etag: "part-etag".into(),
            })
        }
    }

    #[tokio::test]
    async fn multipart_copy_retries_transient_part_uploads() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let writer = RetryingMultipartWriter {
            attempts: Arc::clone(&attempts),
        };

        let tag = upload_copy_part(&writer, "nar/object", "upload-1", 7, b"bytes")
            .await
            .unwrap();

        assert_eq!(tag.part_number, 7);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    async fn scan_fixture(
        slug: &str,
        operation_id: &str,
    ) -> (
        Arc<Database>,
        SurfacePlacementRecord,
        TopologyOperationRecord,
    ) {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org(slug, "Placement scan").await.unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "system", "public", &[], false)
            .await
            .unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                &uuid::Uuid::new_v4().simple().to_string(),
                &org.stable_id,
                "primary",
                "r2",
                None,
                Some("test-bucket"),
                Some(&format!("registries/{slug}/system")),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding_id,
                prefix: format!("registries/{slug}/system"),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let operation = db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: operation_id.into(),
                operation_kind: "scan_placement".into(),
                control_permission: Permission::StorageManage,
                targets: vec![NewTopologyOperationTarget {
                    role: "primary".into(),
                    target: NewTopologyOperationTargetRef::Placement(placement.id),
                    generation_key: placement.resource_version,
                    configuration_digest: String::new(),
                }],
                detail_json: serde_json::json!({"phase":"pending"}).to_string(),
                progress_total: None,
            })
            .await
            .unwrap();
        (db, placement, operation)
    }

    async fn cache_scan_fixture() -> (
        Arc<Database>,
        SurfacePlacementRecord,
        TopologyOperationRecord,
    ) {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db
            .create_org("placement-cache-scan", "Placement cache scan")
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let cache_id = db
            .create_binary_cache(
                Some(org_id),
                "placement-cache",
                "Placement cache",
                "public",
                40,
                "zstd",
                true,
            )
            .await
            .unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                &uuid::Uuid::new_v4().simple().to_string(),
                &org.stable_id,
                "cache-primary",
                "r2",
                None,
                Some("test-bucket"),
                Some("caches/placement-cache"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::BinaryCache(cache_id),
                name: "primary".into(),
                binding_id: binding_id,
                prefix: "caches/placement-cache".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let operation = db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: "scan-cache-placement".into(),
                operation_kind: "scan_placement".into(),
                control_permission: Permission::StorageManage,
                targets: vec![NewTopologyOperationTarget {
                    role: "primary".into(),
                    target: NewTopologyOperationTargetRef::Placement(placement.id),
                    generation_key: placement.resource_version,
                    configuration_digest: String::new(),
                }],
                detail_json: serde_json::json!({"phase":"pending"}).to_string(),
                progress_total: None,
            })
            .await
            .unwrap();
        (db, placement, operation)
    }

    #[test]
    fn evidence_matching_accepts_registry_digest_encodings() {
        let digest: [u8; 32] = Sha256::digest(b"placement").into();
        let hex = hex::encode(digest);
        let sri = base64::engine::general_purpose::STANDARD.encode(digest);
        for content_hash in [
            hex,
            format!("sha256:{}", hex::encode(digest)),
            format!("sha256-{sri}"),
        ] {
            let object = SurfaceObjectRecord {
                id: 1,
                registry_id: Some(1),
                cache_id: None,
                object_key: "HEAD".into(),
                content_hash: Some(content_hash),
                size: Some(9),
                object_kind: "mutable_pointer".into(),
                mutable_publication_id: Some("publication".into()),
                lifecycle_state: "active".into(),
                tombstoned_at: None,
                created_at: 0,
                updated_at: 0,
                resource_version: 1,
            };
            assert!(object_matches_evidence(&object, &digest, 9));
            assert!(!object_matches_evidence(&object, &digest, 8));
        }
    }

    #[test]
    fn listing_reuse_requires_the_exact_prior_provider_version() {
        let object = SurfaceObjectRecord {
            id: 7,
            registry_id: Some(1),
            cache_id: None,
            object_key: "objects/aa/bb".into(),
            content_hash: Some("ab".repeat(32)),
            size: Some(9),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
            lifecycle_state: "active".into(),
            tombstoned_at: None,
            created_at: 0,
            updated_at: 0,
            resource_version: 1,
        };
        let listed = SurfaceListedEvidence {
            provider_version: None,
            size: 9,
            strong_etag: "provider-version".into(),
        };
        let mut prior = ReusablePlacementEvidence {
            provider_version: None,
            surface_object_id: object.id,
            state: "present".into(),
            observed_hash: object.content_hash.clone(),
            observed_size: object.size,
            etag: Some("\"provider-version\"".into()),
        };

        let reused = reusable_listing_presence(&object, Some(&listed), Some(&prior)).unwrap();
        assert_eq!(reused.observed_hash, object.content_hash);
        assert_eq!(reused.etag.as_deref(), Some("\"provider-version\""));

        prior.etag = Some("different-version".into());
        assert!(reusable_listing_presence(&object, Some(&listed), Some(&prior)).is_none());
    }

    #[tokio::test]
    async fn empty_registry_scan_makes_a_new_placement_ready() {
        let (db, placement, operation) =
            scan_fixture("placement-scan", "scan-empty-registry").await;

        let controller =
            PlacementScanController::new(Arc::clone(&db), Arc::new(EmptySurfaceProvider));
        assert_eq!(controller.run_due_scans_only(1).await.unwrap(), 1);

        let operation = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            operation.state, "succeeded",
            "scan failed: {:?}",
            operation.error
        );
        let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        assert_eq!(placement.state, "ready");
        assert_eq!(placement.completeness, "complete");
    }

    #[tokio::test]
    async fn replication_copies_then_verifies_the_destination() {
        let (db, source, _) = scan_fixture("placement-copy", "scan-copy-source").await;
        let registry_id = source.registry_id.unwrap();
        let body = b"ref: refs/heads/main\n".to_vec();
        db.create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: "HEAD".into(),
            content_hash: Some(hex::encode(Sha256::digest(&body))),
            size: Some(i64::try_from(body.len()).unwrap()),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
        let destination = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "canonical".into(),
                binding_id: source.binding_id,
                prefix: "placement-copy/system".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let operation = db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: "replicate-copy-destination".into(),
                operation_kind: "replicate_placement".into(),
                control_permission: Permission::StorageManage,
                targets: vec![
                    NewTopologyOperationTarget {
                        role: "source".into(),
                        target: NewTopologyOperationTargetRef::Placement(source.id),
                        generation_key: source.resource_version,
                        configuration_digest: String::new(),
                    },
                    NewTopologyOperationTarget {
                        role: "primary".into(),
                        target: NewTopologyOperationTargetRef::Placement(destination.id),
                        generation_key: destination.resource_version,
                        configuration_digest: String::new(),
                    },
                ],
                detail_json: serde_json::json!({"phase":"pending"}).to_string(),
                progress_total: None,
            })
            .await
            .unwrap();
        let read_only_due = db
            .due_surface_placement_scan_only_operations(clock::now_unix_secs(), 10)
            .await
            .unwrap();
        assert!(
            read_only_due
                .iter()
                .all(|candidate| candidate.operation_id != operation.operation_id)
        );
        let provider = CopySurfaceProvider::default();
        provider
            .objects
            .lock()
            .unwrap()
            .entry(source.name.clone())
            .or_default()
            .insert("HEAD".into(), body.clone());

        let controller = PlacementScanController::new(Arc::clone(&db), Arc::new(provider.clone()))
            .with_writes(Arc::new(provider.clone()));
        assert_eq!(controller.run_due(2).await.unwrap(), 2);

        let operation = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(operation.state, "succeeded", "{:?}", operation.error);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&operation.detail_json).unwrap()["copy"]["copiedObjects"],
            1
        );
        let destination = db.surface_placement(destination.id).await.unwrap().unwrap();
        assert_eq!(destination.state, "ready");
        assert_eq!(destination.completeness, "complete");
        assert_eq!(provider.objects.lock().unwrap()["canonical"]["HEAD"], body);

        let retry = db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: "replicate-copy-destination-retry".into(),
                operation_kind: "replicate_placement".into(),
                control_permission: Permission::StorageManage,
                targets: vec![
                    NewTopologyOperationTarget {
                        role: "source".into(),
                        target: NewTopologyOperationTargetRef::Placement(source.id),
                        generation_key: source.resource_version,
                        configuration_digest: String::new(),
                    },
                    NewTopologyOperationTarget {
                        role: "primary".into(),
                        target: NewTopologyOperationTargetRef::Placement(destination.id),
                        generation_key: destination.resource_version,
                        configuration_digest: String::new(),
                    },
                ],
                detail_json: serde_json::json!({"phase":"pending"}).to_string(),
                progress_total: None,
            })
            .await
            .unwrap();
        assert_eq!(controller.run_due(1).await.unwrap(), 1);
        let retry = db
            .topology_operation(&retry.operation_id)
            .await
            .unwrap()
            .unwrap();
        let retry_detail = serde_json::from_str::<serde_json::Value>(&retry.detail_json).unwrap();
        assert_eq!(retry_detail["copy"]["copiedObjects"], 0);
        assert_eq!(retry_detail["copy"]["reusedObjects"], 1);
    }

    #[tokio::test]
    async fn native_listing_pages_larger_than_a_presence_batch_complete() {
        let (db, placement, operation) =
            scan_fixture("placement-scan-large-page", "scan-large-page").await;
        let registry_id = placement.registry_id.unwrap();
        let digest = hex::encode(Sha256::digest(b"x"));
        let paths = (0..300)
            .map(|index| format!("objects/{index:04}"))
            .collect::<Vec<_>>();
        for path in &paths {
            db.create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: path.clone(),
                content_hash: Some(digest.clone()),
                size: Some(1),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        }

        let controller = PlacementScanController::new(
            Arc::clone(&db),
            Arc::new(LargeSurfaceProvider {
                paths: Arc::new(paths),
            }),
        );
        assert_eq!(controller.run_due(1).await.unwrap(), 1);

        let operation = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(operation.state, "succeeded", "{:?}", operation.error);
        let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        assert_eq!(placement.state, "ready");
        assert_eq!(placement.completeness, "complete");
    }

    #[tokio::test]
    async fn uncataloged_control_objects_do_not_degrade_a_complete_placement() {
        let (db, placement, operation) =
            scan_fixture("placement-scan-control-object", "scan-control-object").await;
        let registry_id = placement.registry_id.unwrap();
        let catalog_path = "objects/aa/cataloged";
        db.create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: catalog_path.into(),
            content_hash: Some(hex::encode(Sha256::digest(b"x"))),
            size: Some(1),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();

        let controller = PlacementScanController::new(
            Arc::clone(&db),
            Arc::new(LargeSurfaceProvider {
                paths: Arc::new(vec![catalog_path.into(), "refs/hub/changes/draft".into()]),
            }),
        );
        assert_eq!(controller.run_due(1).await.unwrap(), 1);

        let operation = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(operation.state, "succeeded", "{:?}", operation.error);
        let detail: serde_json::Value = serde_json::from_str(&operation.detail_json).unwrap();
        assert_eq!(detail["unknownObjects"], 1);
        let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        assert_eq!(placement.state, "ready");
        assert_eq!(placement.completeness, "complete");
    }

    #[tokio::test]
    async fn cache_scan_marks_a_missing_catalog_object_degraded() {
        let (db, placement, operation) = cache_scan_fixture().await;
        db.create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::BinaryCache(placement.cache_id.unwrap()),
            object_key: "nar/missing.nar.zst".into(),
            content_hash: Some("44".repeat(32)),
            size: Some(1),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();

        let controller =
            PlacementScanController::new(Arc::clone(&db), Arc::new(EmptySurfaceProvider));
        assert_eq!(controller.run_due(1).await.unwrap(), 1);

        let operation = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(operation.state, "succeeded", "{:?}", operation.error);
        let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        assert_eq!(placement.state, "degraded");
        assert_eq!(placement.completeness, "partial");
    }

    #[tokio::test]
    async fn superseded_scan_cannot_fail_the_new_claim() {
        let (db, _placement, operation) = scan_fixture("placement-scan-fence", "scan-fence").await;
        let first_token = "first-scan-claim";
        let claimed = db
            .claim_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                first_token,
                600,
            )
            .await
            .unwrap()
            .unwrap();
        let failed = db
            .update_topology_operation(
                &claimed.operation_id,
                claimed.resource_version,
                "failed",
                0,
                None,
                &claimed.detail_json,
                Some("first claimant failed"),
                claimed.started_at,
                Some(clock::now_unix_secs()),
            )
            .await
            .unwrap();
        let pending = db
            .mutate_topology_operation(
                &failed.operation_id,
                failed.resource_version,
                "retry",
                "scan-fence-retry",
            )
            .await
            .unwrap();
        let replacement = db
            .claim_surface_placement_scan_operation(
                &pending.operation_id,
                pending.resource_version,
                "replacement-scan-claim",
                600,
            )
            .await
            .unwrap()
            .unwrap();

        let controller =
            PlacementScanController::new(Arc::clone(&db), Arc::new(EmptySurfaceProvider));
        controller
            .record_failure(
                &claimed,
                first_token,
                &anyhow::anyhow!("superseded failure"),
            )
            .await
            .unwrap();

        let current = db
            .topology_operation(&claimed.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.state, "running");
        assert_eq!(current.resource_version, replacement.resource_version);
        assert!(current.error.is_none());
    }

    #[tokio::test]
    async fn scan_failure_persists_only_redacted_evidence() {
        let (db, _placement, operation) =
            scan_fixture("placement-scan-redaction", "scan-redaction").await;
        let marker = "signed-capability-marker";
        let provider = FailingSurfaceProvider {
            message: format!(
                "provider request failed: https://storage.example/object?X-Amz-Signature={marker}"
            ),
        };
        let controller = PlacementScanController::new(Arc::clone(&db), Arc::new(provider));

        assert_eq!(controller.run_due(1).await.unwrap(), 1);

        let current = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        let persisted = current.error.unwrap();
        assert!(persisted.starts_with("operation failed; detail redacted; fingerprint="));
        assert!(!persisted.contains(marker));
        assert!(!persisted.contains("storage.example"));
    }

    #[tokio::test]
    async fn heartbeat_keeps_a_long_scan_exclusive_until_its_renewed_deadline() {
        let (db, _placement, operation) =
            scan_fixture("placement-scan-heartbeat", "scan-heartbeat").await;
        let token = "heartbeat-scan-claim";
        let claimed = db
            .claim_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                token,
                600,
            )
            .await
            .unwrap()
            .unwrap();
        let heartbeat_at = clock::now_unix_secs() + 100;
        db.heartbeat_surface_placement_scan_operation(
            &claimed.operation_id,
            claimed.resource_version,
            token,
            heartbeat_at,
            600,
        )
        .await
        .unwrap();

        assert!(
            db.due_surface_placement_scan_operations(heartbeat_at + 599, 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.due_surface_placement_scan_operations(heartbeat_at + 600, 1)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            db.heartbeat_surface_placement_scan_operation(
                &claimed.operation_id,
                claimed.resource_version,
                "wrong-scan-claim",
                heartbeat_at,
                600,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn scan_completion_rejects_a_concurrent_catalog_object() {
        let (db, placement, operation) =
            scan_fixture("placement-scan-catalog", "scan-catalog").await;
        let registry_id = placement.registry_id.unwrap();
        let first = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "objects/first".into(),
                content_hash: Some("11".repeat(32)),
                size: Some(1),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let token = "catalog-scan-claim";
        let claimed = db
            .claim_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                token,
                600,
            )
            .await
            .unwrap()
            .unwrap();
        let scanning = db
            .begin_surface_placement_scan(
                placement.id,
                placement.resource_version,
                placement.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
            )
            .await
            .unwrap();
        db.record_surface_placement_scan_presences(
            placement.id,
            placement.resource_version,
            scanning.observation_version.unwrap(),
            &claimed.operation_id,
            claimed.resource_version,
            token,
            &[(
                first.resource_version,
                PlacementScanPresence {
                    provider_version: None,
                    surface_object_id: first.id,
                    state: "present".into(),
                    observed_hash: first.content_hash,
                    observed_size: first.size,
                    etag: Some("first-version".into()),
                },
            )],
            clock::now_unix_secs(),
        )
        .await
        .unwrap();
        let concurrent = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "objects/concurrent".into(),
                content_hash: Some("22".repeat(32)),
                size: Some(1),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();

        assert!(
            db.finish_surface_placement_scan(
                placement.id,
                placement.resource_version,
                scanning.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
                "ready",
                "complete",
            )
            .await
            .is_err()
        );
        let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        assert_eq!(placement.state, "syncing");
        assert_eq!(placement.completeness, "unknown");

        db.record_surface_placement_scan_presences(
            placement.id,
            placement.resource_version,
            scanning.observation_version.unwrap(),
            &claimed.operation_id,
            claimed.resource_version,
            token,
            &[(
                concurrent.resource_version,
                PlacementScanPresence {
                    provider_version: None,
                    surface_object_id: concurrent.id,
                    state: "corrupt".into(),
                    observed_hash: Some("55".repeat(32)),
                    observed_size: concurrent.size,
                    etag: Some("concurrent-version".into()),
                },
            )],
            clock::now_unix_secs(),
        )
        .await
        .unwrap();
        assert!(
            db.finish_surface_placement_scan(
                placement.id,
                placement.resource_version,
                scanning.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
                "ready",
                "complete",
            )
            .await
            .is_err()
        );
        let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        assert_eq!(placement.state, "syncing");
        db.finish_surface_placement_scan(
            placement.id,
            placement.resource_version,
            scanning.observation_version.unwrap(),
            &claimed.operation_id,
            claimed.resource_version,
            token,
            "degraded",
            "partial",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn scan_presence_rejects_a_superseded_object_revision() {
        let (db, placement, operation) =
            scan_fixture("placement-scan-object-fence", "scan-object-fence").await;
        let object = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(placement.registry_id.unwrap()),
                object_key: "objects/superseded".into(),
                content_hash: Some("33".repeat(32)),
                size: Some(1),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let token = "object-fence-scan-claim";
        let claimed = db
            .claim_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                token,
                600,
            )
            .await
            .unwrap()
            .unwrap();
        let scanning = db
            .begin_surface_placement_scan(
                placement.id,
                placement.resource_version,
                placement.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
            )
            .await
            .unwrap();
        assert!(
            db.tombstone_surface_object(object.id, object.resource_version, clock::now_unix_secs())
                .await
                .unwrap()
        );

        assert!(
            db.record_surface_placement_scan_presences(
                placement.id,
                placement.resource_version,
                scanning.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
                &[(
                    object.resource_version,
                    PlacementScanPresence {
                        provider_version: None,
                        surface_object_id: object.id,
                        state: "present".into(),
                        observed_hash: object.content_hash,
                        observed_size: object.size,
                        etag: Some("superseded-version".into()),
                    }
                )],
                clock::now_unix_secs(),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn scan_presence_batch_rolls_back_when_one_object_is_superseded() {
        let (db, placement, operation) =
            scan_fixture("placement-scan-batch-fence", "scan-batch-fence").await;
        let registry_id = placement.registry_id.unwrap();
        let first = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "objects/first".into(),
                content_hash: Some("44".repeat(32)),
                size: Some(4),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let superseded = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "objects/superseded".into(),
                content_hash: Some("55".repeat(32)),
                size: Some(5),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let token = "batch-fence-scan-claim";
        let claimed = db
            .claim_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                token,
                600,
            )
            .await
            .unwrap()
            .unwrap();
        let scanning = db
            .begin_surface_placement_scan(
                placement.id,
                placement.resource_version,
                placement.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
            )
            .await
            .unwrap();
        assert!(
            db.tombstone_surface_object(
                superseded.id,
                superseded.resource_version,
                clock::now_unix_secs(),
            )
            .await
            .unwrap()
        );

        let presences = vec![
            (
                first.resource_version,
                PlacementScanPresence {
                    provider_version: None,
                    surface_object_id: first.id,
                    state: "present".into(),
                    observed_hash: first.content_hash,
                    observed_size: first.size,
                    etag: Some("first-version".into()),
                },
            ),
            (
                superseded.resource_version,
                PlacementScanPresence {
                    provider_version: None,
                    surface_object_id: superseded.id,
                    state: "present".into(),
                    observed_hash: superseded.content_hash,
                    observed_size: superseded.size,
                    etag: Some("superseded-version".into()),
                },
            ),
        ];
        assert!(
            db.record_surface_placement_scan_presences(
                placement.id,
                placement.resource_version,
                scanning.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                token,
                &presences,
                clock::now_unix_secs(),
            )
            .await
            .is_err()
        );
        assert!(
            db.reusable_placement_scan_evidence(placement.id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn scan_reuses_matching_strong_provider_evidence_without_streaming() {
        let (db, placement, operation) = scan_fixture("placement-scan-reuse", "scan-reuse").await;
        let registry_id = placement.registry_id.unwrap();
        let digest = hex::encode(Sha256::digest(b"payload"));
        let object = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "objects/aa/bb".into(),
                content_hash: Some(digest.clone()),
                size: Some(7),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let seed_token = "seed-scan-claim";
        let claimed = db
            .claim_surface_placement_scan_operation(
                &operation.operation_id,
                operation.resource_version,
                seed_token,
                600,
            )
            .await
            .unwrap()
            .unwrap();
        let scanning = db
            .begin_surface_placement_scan(
                placement.id,
                placement.resource_version,
                placement.observation_version.unwrap(),
                &claimed.operation_id,
                claimed.resource_version,
                seed_token,
            )
            .await
            .unwrap();
        db.record_surface_placement_scan_presences(
            placement.id,
            placement.resource_version,
            scanning.observation_version.unwrap(),
            &claimed.operation_id,
            claimed.resource_version,
            seed_token,
            &[(
                object.resource_version,
                PlacementScanPresence {
                    provider_version: None,
                    surface_object_id: object.id,
                    state: "present".into(),
                    observed_hash: Some(digest),
                    observed_size: Some(7),
                    etag: Some("\"provider-version\"".into()),
                },
            )],
            clock::now_unix_secs(),
        )
        .await
        .unwrap();
        db.finish_surface_placement_scan(
            placement.id,
            placement.resource_version,
            scanning.observation_version.unwrap(),
            &claimed.operation_id,
            claimed.resource_version,
            seed_token,
            "ready",
            "complete",
        )
        .await
        .unwrap();
        let failed = db
            .finish_claimed_surface_placement_scan_operation(
                &claimed.operation_id,
                claimed.resource_version,
                seed_token,
                "failed",
                0,
                None,
                &claimed.detail_json,
                Some("seeded prior evidence"),
                clock::now_unix_secs(),
            )
            .await
            .unwrap();
        assert!(failed);
        let failed = db
            .topology_operation(&claimed.operation_id)
            .await
            .unwrap()
            .unwrap();
        db.mutate_topology_operation(
            &failed.operation_id,
            failed.resource_version,
            "retry",
            "scan-reuse-retry",
        )
        .await
        .unwrap();

        let body_reads = Arc::new(AtomicUsize::new(0));
        let controller = PlacementScanController::new(
            Arc::clone(&db),
            Arc::new(ListedSurfaceProvider {
                body_reads: Arc::clone(&body_reads),
            }),
        );
        assert_eq!(controller.run_due(1).await.unwrap(), 1);
        assert_eq!(body_reads.load(Ordering::SeqCst), 0);

        let operation = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(operation.state, "succeeded", "{:?}", operation.error);
        assert!(operation.detail_json.contains("\"strongVersionObjects\":1"));
    }

    struct ProtectedCopyProvider {
        storage: CopySurfaceProvider,
        policy: crate::surface_write::PlacementCopyPolicy,
        calls: Arc<Mutex<Vec<String>>>,
        policy_reads: AtomicUsize,
        drift_on_read: usize,
        refuse_remote_result: bool,
    }

    #[async_trait::async_trait]
    impl SurfaceWriteProvider for ProtectedCopyProvider {
        async fn placement_writer(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            bail!("protected copy must never initialize a Native body writer")
        }

        async fn placement_writer_at_revision(
            &self,
            placement: &SurfacePlacementRecord,
            _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            self.placement_writer(placement).await
        }

        async fn placement_deleter(
            &self,
            placement: &SurfacePlacementRecord,
            _version: i64,
            _generation: i64,
        ) -> Result<Box<dyn SurfaceWrite>> {
            self.placement_writer(placement).await
        }

        async fn placement_copy_policy(
            &self,
            _operation: &TopologyOperationRecord,
            _claim: &str,
            _source: &SurfacePlacementRecord,
            _destination: &SurfacePlacementRecord,
            _path: &str,
        ) -> Result<Option<crate::surface_write::PlacementCopyPolicy>> {
            let mut policy = self.policy.clone();
            if self.policy_reads.fetch_add(1, Ordering::SeqCst) == self.drift_on_read {
                policy.profile_digest = "b".repeat(64);
            }
            Ok(Some(policy))
        }

        async fn copy_placement_object_claimed(
            &self,
            _operation: &TopologyOperationRecord,
            _claim: &str,
            source: &SurfacePlacementRecord,
            destination: &SurfacePlacementRecord,
            path: &str,
            _listed: Option<&SurfaceListedEvidence>,
        ) -> Result<Option<u64>> {
            self.calls.lock().unwrap().push(path.to_owned());
            if self.refuse_remote_result {
                return Ok(None);
            }
            let mut storage = self.storage.objects.lock().unwrap();
            let bytes = storage
                .get(&source.name)
                .and_then(|objects| objects.get(path))
                .cloned()
                .unwrap_or_else(|| b"known".to_vec());
            storage
                .entry(destination.name.clone())
                .or_default()
                .insert(path.into(), bytes.clone());
            Ok(Some(bytes.len() as u64))
        }
    }

    async fn protected_copy_fixture(
        size: Option<i64>,
    ) -> (
        Arc<Database>,
        SurfacePlacementRecord,
        SurfacePlacementRecord,
        TopologyOperationRecord,
        CopySurfaceProvider,
        ProtectedCopyProvider,
    ) {
        let (db, source, _) = scan_fixture("protected-copy", "protected-copy-scan").await;
        let surface = SurfaceTarget::Registry(source.registry_id.unwrap());
        db.create_surface_object(&SetSurfaceObject {
            surface,
            object_key: "known".into(),
            content_hash: Some(hex::encode(Sha256::digest(b"known"))),
            size,
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
        let destination = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface,
                name: "protected-target".into(),
                binding_id: source.binding_id,
                prefix: "protected-copy/target".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 10,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let operation = db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: "protected-copy-operation".into(),
                operation_kind: "replicate_placement".into(),
                control_permission: Permission::StorageManage,
                targets: vec![
                    NewTopologyOperationTarget {
                        role: "source".into(),
                        target: NewTopologyOperationTargetRef::Placement(source.id),
                        generation_key: source.resource_version,
                        configuration_digest: String::new(),
                    },
                    NewTopologyOperationTarget {
                        role: "primary".into(),
                        target: NewTopologyOperationTargetRef::Placement(destination.id),
                        generation_key: destination.resource_version,
                        configuration_digest: String::new(),
                    },
                ],
                detail_json: "{}".into(),
                progress_total: None,
            })
            .await
            .unwrap();
        let storage = CopySurfaceProvider::default();
        for name in [&source.name, &destination.name] {
            storage
                .objects
                .lock()
                .unwrap()
                .entry(name.clone())
                .or_default()
                .insert("known".into(), b"known".to_vec());
        }
        let provider = ProtectedCopyProvider {
            storage: storage.clone(),
            policy: crate::surface_write::PlacementCopyPolicy {
                profile_digest: "a".repeat(64),
                catalogue_only: true,
            },
            calls: Arc::new(Mutex::new(Vec::new())),
            policy_reads: AtomicUsize::new(0),
            drift_on_read: usize::MAX,
            refuse_remote_result: false,
        };
        (db, source, destination, operation, storage, provider)
    }

    #[tokio::test]
    async fn protected_catalogue_copy_replays_matching_lists_and_reports_unknown_keys() {
        let (db, source, destination, operation, storage, provider) =
            protected_copy_fixture(Some(5)).await;
        storage
            .objects
            .lock()
            .unwrap()
            .get_mut(&source.name)
            .unwrap()
            .insert("uncatalogued-draft".into(), b"unknown".to_vec());
        let calls = provider.calls.clone();
        let controller = PlacementScanController::new(db, Arc::new(storage.clone()))
            .with_writes(Arc::new(provider));

        let detail = controller
            .copy_to_placement(&operation, "actual-controller-fixture", &destination)
            .await
            .unwrap()
            .detail;

        assert_eq!(*calls.lock().unwrap(), ["known"]);
        assert_eq!(detail["reusedObjects"], 0);
        assert_eq!(detail["copiedObjects"], 1);
        assert_eq!(detail["unknownSourceObjects"], 1);
        assert_eq!(
            detail["unknownSourceSample"],
            serde_json::json!(["uncatalogued-draft"])
        );
        assert!(
            !storage.objects.lock().unwrap()[&destination.name].contains_key("uncatalogued-draft")
        );
    }

    #[tokio::test]
    async fn protected_catalogue_copy_replays_every_entry_even_without_source_listing() {
        let (db, source, destination, operation, storage, provider) =
            protected_copy_fixture(Some(5)).await;
        storage
            .objects
            .lock()
            .unwrap()
            .get_mut(&source.name)
            .unwrap()
            .clear();
        let calls = provider.calls.clone();
        let controller =
            PlacementScanController::new(db, Arc::new(storage)).with_writes(Arc::new(provider));
        controller
            .copy_to_placement(&operation, "actual-controller-fixture", &destination)
            .await
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), ["known"]);
    }

    #[tokio::test]
    async fn protected_catalogue_copy_refuses_missing_size_profile_drift_and_body_fallback() {
        for scenario in ["missing-size", "profile-drift", "body-fallback"] {
            let size = (scenario != "missing-size").then_some(5);
            let (db, _, destination, operation, storage, mut provider) =
                protected_copy_fixture(size).await;
            provider.drift_on_read = if scenario == "profile-drift" {
                1
            } else {
                usize::MAX
            };
            provider.refuse_remote_result = scenario == "body-fallback";
            let calls = provider.calls.clone();
            let controller =
                PlacementScanController::new(db, Arc::new(storage)).with_writes(Arc::new(provider));

            let error = controller
                .copy_to_placement(&operation, "actual-controller-fixture", &destination)
                .await
                .unwrap_err();

            assert!(!error.to_string().is_empty());
            assert_eq!(
                calls.lock().unwrap().len(),
                usize::from(scenario == "body-fallback")
            );
        }
    }

    #[tokio::test]
    async fn protected_catalogue_copy_reports_an_unknown_only_source_without_copying_it() {
        let (db, source, destination, operation, storage, provider) =
            protected_copy_fixture(Some(5)).await;
        let surface = SurfaceTarget::Registry(source.registry_id.unwrap());
        let object = db
            .list_active_surface_objects(surface)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert!(
            db.tombstone_surface_object(object.id, object.resource_version, clock::now_unix_secs())
                .await
                .unwrap()
        );
        let calls = provider.calls.clone();
        let controller =
            PlacementScanController::new(db, Arc::new(storage)).with_writes(Arc::new(provider));

        let result = controller
            .copy_to_placement(&operation, "actual-controller-fixture", &destination)
            .await
            .unwrap();

        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(result.detail["copiedObjects"], 0);
        assert_eq!(result.detail["unknownSourceObjects"], 1);
        assert_eq!(
            result.detail["unknownSourceSample"],
            serde_json::json!(["known"])
        );
    }

    #[tokio::test]
    async fn protected_catalogue_copy_rechecks_installed_policy_after_final_inventory() {
        for drift in [false, true] {
            let (db, _, destination, operation, storage, mut provider) =
                protected_copy_fixture(Some(5)).await;
            provider.drift_on_read = if drift { 3 } else { usize::MAX };
            let token = "actual-protected-copy-claim";
            let claimed = db
                .claim_surface_placement_scan_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    token,
                    600,
                )
                .await
                .unwrap()
                .unwrap();
            let controller = PlacementScanController::new(db.clone(), Arc::new(storage))
                .with_writes(Arc::new(provider));

            let result = controller.run_claimed(&claimed, token).await;
            let current = db
                .topology_operation(&operation.operation_id)
                .await
                .unwrap()
                .unwrap();

            if drift {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("during final inventory")
                );
                assert_ne!(current.state, "succeeded");
            } else {
                result.unwrap();
                assert_eq!(current.state, "succeeded");
                let detail: serde_json::Value = serde_json::from_str(&current.detail_json).unwrap();
                assert_eq!(detail["phase"], "complete");
                assert_eq!(detail["copy"]["copiedObjects"], 1);
            }
            assert_eq!(
                db.surface_placement(destination.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .completeness,
                "complete"
            );
        }
    }

    #[tokio::test]
    async fn binary_cache_replication_copies_nars_before_narinfos_with_write_tickets_and_quota() {
        struct OrderedCopySurface {
            placement: String,
            objects: Arc<Mutex<HashMap<String, BTreeMap<String, Vec<u8>>>>>,
            write_order: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SurfaceFetch for OrderedCopySurface {
            async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
                Ok(self
                    .objects
                    .lock()
                    .unwrap()
                    .get(&self.placement)
                    .and_then(|map| map.get(path))
                    .cloned())
            }

            async fn list_page(
                &self,
                _prefix: &str,
                cursor: Option<&str>,
                limit: usize,
            ) -> Result<SurfaceListPage> {
                let paths = self
                    .objects
                    .lock()
                    .unwrap()
                    .get(&self.placement)
                    .map(|map| {
                        map.keys()
                            .filter(|key| cursor.is_none_or(|after| key.as_str() > after))
                            .take(limit)
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                Ok(SurfaceListPage {
                    paths,
                    evidence: BTreeMap::new(),
                    next_cursor: None,
                })
            }

            async fn inventory_evidence(
                &self,
                path: &str,
            ) -> Result<Option<crate::fetch::SurfaceObjectEvidence>> {
                Ok(self
                    .objects
                    .lock()
                    .unwrap()
                    .get(&self.placement)
                    .and_then(|map| map.get(path))
                    .map(|bytes| crate::fetch::SurfaceObjectEvidence {
                        provider_version: None,
                        sha256: Sha256::digest(bytes).into(),
                        size: i64::try_from(bytes.len()).unwrap(),
                        strong_etag: Some(format!("\"{}\"", hex::encode(Sha256::digest(bytes)))),
                    }))
            }

            fn describe(&self) -> String {
                format!("ordered test surface {}", self.placement)
            }
        }

        #[async_trait::async_trait]
        impl SurfaceWrite for OrderedCopySurface {
            async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
                self.write_order.lock().unwrap().push(path.to_string());
                self.objects
                    .lock()
                    .unwrap()
                    .entry(self.placement.clone())
                    .or_default()
                    .insert(path.to_string(), bytes.to_vec());
                Ok(())
            }

            async fn delete(&self, path: &str) -> Result<()> {
                if let Some(map) = self.objects.lock().unwrap().get_mut(&self.placement) {
                    map.remove(path);
                }
                Ok(())
            }
        }

        #[derive(Clone, Default)]
        struct OrderedCopyProvider {
            objects: Arc<Mutex<HashMap<String, BTreeMap<String, Vec<u8>>>>>,
            write_order: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SurfaceProvider for OrderedCopyProvider {
            async fn placement_fetcher(
                &self,
                placement: &SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceFetch>> {
                Ok(Box::new(OrderedCopySurface {
                    placement: placement.name.clone(),
                    objects: Arc::clone(&self.objects),
                    write_order: Arc::clone(&self.write_order),
                }))
            }
        }

        #[async_trait::async_trait]
        impl SurfaceWriteProvider for OrderedCopyProvider {
            async fn placement_writer(
                &self,
                placement: &SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                Ok(Box::new(OrderedCopySurface {
                    placement: placement.name.clone(),
                    objects: Arc::clone(&self.objects),
                    write_order: Arc::clone(&self.write_order),
                }))
            }

            async fn placement_writer_at_revision(
                &self,
                placement: &SurfacePlacementRecord,
                _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                self.placement_writer(placement).await
            }

            async fn placement_deleter(
                &self,
                placement: &SurfacePlacementRecord,
                _expected_binding_resource_version: i64,
                _delete_credential_generation: i64,
            ) -> Result<Box<dyn SurfaceWrite>> {
                self.placement_writer(placement).await
            }
        }

        let (db, source, _scan_op) = cache_scan_fixture().await;
        let cache_id = source.cache_id.unwrap();
        let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
        let org_id = cache.org_id.unwrap();
        // Configure validated write credentials on the binding so real
        // destination cache_write_tickets are created around replicated writes.
        let cred = db
            .set_binding_credential_revision(
                source.binding_id,
                "write",
                "secret://cache-repl/write/v1",
                0,
                &"1".repeat(64),
                "test",
            )
            .await
            .unwrap();
        let cred = db
            .validate_binding_credential_revision(
                source.binding_id,
                "write",
                cred.generation,
                "valid",
                None,
                cred.head_resource_version,
            )
            .await
            .unwrap();
        let rev = db
            .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
                binding_id: source.binding_id,
                write_credential_generation: cred.generation,
                writes_supported: true,
                conditional_writes_supported: true,
                revision_fingerprint: "write-fp".into(),
                capability_fingerprint: "cap-fp".into(),
            })
            .await
            .unwrap();
        db.observe_binding_write_revision(source.binding_id, rev.revision, "valid", None, None)
            .await
            .unwrap();
        let write_state = db
            .binding_write_state(source.binding_id)
            .await
            .unwrap()
            .unwrap();
        db.set_current_binding_write_revision(
            source.binding_id,
            rev.revision,
            write_state.resource_version,
        )
        .await
        .unwrap();

        let destination = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::BinaryCache(cache_id),
                name: "replica".into(),
                binding_id: source.binding_id,
                prefix: "caches/placement-cache-replica".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 1,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();

        let narinfo_key = "000000000000000000000000000000aa.narinfo";
        let nar_key = "nar/000000000000000000000000000000aa.nar.zst";
        let narinfo_bytes =
            b"StorePath: /nix/store/000000000000000000000000000000aa-pkg\n".to_vec();
        let nar_bytes = b"compressed-nar-payload-bytes".to_vec();
        let expected_bytes = i64::try_from(narinfo_bytes.len() + nar_bytes.len()).unwrap();

        for (key, bytes) in [(narinfo_key, &narinfo_bytes), (nar_key, &nar_bytes)] {
            db.create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::BinaryCache(cache_id),
                object_key: key.into(),
                content_hash: Some(hex::encode(Sha256::digest(bytes))),
                size: Some(i64::try_from(bytes.len()).unwrap()),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        }

        let operation = db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: "replicate-cache-ordered".into(),
                operation_kind: "replicate_placement".into(),
                control_permission: Permission::StorageManage,
                targets: vec![
                    NewTopologyOperationTarget {
                        role: "source".into(),
                        target: NewTopologyOperationTargetRef::Placement(source.id),
                        generation_key: source.resource_version,
                        configuration_digest: String::new(),
                    },
                    NewTopologyOperationTarget {
                        role: "primary".into(),
                        target: NewTopologyOperationTargetRef::Placement(destination.id),
                        generation_key: destination.resource_version,
                        configuration_digest: String::new(),
                    },
                ],
                detail_json: serde_json::json!({"phase":"pending"}).to_string(),
                progress_total: None,
            })
            .await
            .unwrap();

        let provider = OrderedCopyProvider::default();
        {
            let mut objects = provider.objects.lock().unwrap();
            let src = objects.entry(source.name.clone()).or_default();
            src.insert(narinfo_key.into(), narinfo_bytes.clone());
            src.insert(nar_key.into(), nar_bytes.clone());
        }
        let usage_before = db.org_usage(org_id).await.unwrap();
        let controller = PlacementScanController::new(Arc::clone(&db), Arc::new(provider.clone()))
            .with_writes(Arc::new(provider.clone()));
        assert_eq!(controller.run_due(2).await.unwrap(), 2);

        let op = db
            .topology_operation(&operation.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(op.state, "succeeded", "{:?}", op.error);

        // CACHE-31: nar/ payload MUST be copied before .narinfo metadata.
        let order = provider.write_order.lock().unwrap().clone();
        assert_eq!(order, vec![nar_key.to_string(), narinfo_key.to_string()]);

        // CACHE-32: destination cache_write_tickets were acquired and completed.
        let tickets: i64 = db
            .fixture_backend()
            .query_opt(
                "SELECT COUNT(*) FROM cache_write_tickets
                 WHERE cache_id = ?1 AND placement_id = ?2 AND state = 'completed'",
                &[
                    aos_hub_db::value::Value::Int(cache_id),
                    aos_hub_db::value::Value::Int(destination.id),
                ],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(tickets, 2);

        // CACHE-33: replicated bytes are accounted in org_usage.
        let usage_after = db.org_usage(org_id).await.unwrap();
        assert_eq!(
            usage_after.used_bytes,
            usage_before.used_bytes + expected_bytes
        );
    }

    #[test]
    fn replication_sort_orders_nars_first_and_narinfos_references_first() {
        // Lexicographically, `aaaa` < `zzzz`, yet `aaaa` references `zzzz`.
        // References-first topological sort MUST place `zzzz.narinfo` BEFORE `aaaa.narinfo`,
        // while keeping `nar/` payloads ahead of all `.narinfo` metadata.
        let mut items = vec![
            "aaaa.narinfo".to_string(),
            "zzzz.narinfo".to_string(),
            "nix-cache-info".to_string(),
            "nar/aaaa.nar.zst".to_string(),
            "nar/zzzz.nar.zst".to_string(),
        ];
        let edges = vec![("aaaa".to_string(), "zzzz".to_string())];
        sort_replication_items_references_first(&mut items, String::as_str, &edges);
        assert_eq!(
            items,
            vec![
                "nar/aaaa.nar.zst",
                "nar/zzzz.nar.zst",
                "nix-cache-info",
                "zzzz.narinfo",
                "aaaa.narinfo",
            ]
        );
    }

    #[tokio::test]
    async fn placement_drain_controller_replicates_to_active_sibling_and_enables_deletion() {
        use sha2::{Digest as _, Sha256};

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("drain-ctrl", "Drain Ctrl").await.unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "drain-reg", "public", &[], false)
            .await
            .unwrap();
        let binding = db
            .ensure_instance_default_binding("local_fs", Some("/tmp/drain-ctrl-test"), None)
            .await
            .unwrap();
        let reg = db.registry_by_id(registry_id).await.unwrap().unwrap();
        db.grant_consumer_scope(
            aos_hub_db::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &reg.owner_scope_key,
            "instance_default",
            "system:test",
            "drain-test",
        )
        .await
        .unwrap();

        let draining = db
            .create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "old-primary".into(),
                binding_id: binding.id,
                prefix: "old".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: false,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(draining.id, "ready", "complete", 1)
            .await
            .unwrap();
        let draining = db.surface_placement(draining.id).await.unwrap().unwrap();

        let body = b"drainable-catalog-payload".to_vec();
        let digest_hex = hex::encode(Sha256::digest(&body));
        let obj = db
            .create_surface_object(&aos_hub_db::db::SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "oci/blobs/sha256/drain-blob".into(),
                content_hash: Some(digest_hex.clone()),
                size: Some(body.len() as i64),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let now = clock::now_unix_secs();
        db.record_verified_drain_copy_presence(
            SurfaceTarget::Registry(registry_id),
            draining.id,
            &aos_hub_db::db::UnreplicatedPlacementObject {
                surface_object_id: obj.id,
                object_key: obj.object_key.clone(),
                content_hash: Some(digest_hex.clone()),
                size: Some(body.len() as i64),
                catalog_object_resource_version: obj.resource_version,
            },
            &digest_hex,
            body.len() as i64,
            now,
        )
        .await
        .unwrap();

        let draining = db
            .update_surface_placement(
                draining.id,
                &aos_hub_db::db::UpdateSurfacePlacementSpec {
                    expected_version: draining.resource_version,
                    desired_state: "draining".into(),
                    desired_read_enabled: false,
                    read_order: 0,
                },
            )
            .await
            .unwrap();

        let store = Arc::new(std::sync::Mutex::new(
            HashMap::<(i64, String), Vec<u8>>::new(),
        ));
        store
            .lock()
            .unwrap()
            .insert((draining.id, obj.object_key.clone()), body.clone());

        struct MapSurface {
            placement_id: i64,
            store: Arc<std::sync::Mutex<HashMap<(i64, String), Vec<u8>>>>,
        }

        #[async_trait::async_trait]
        impl SurfaceFetch for MapSurface {
            async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
                Ok(self
                    .store
                    .lock()
                    .unwrap()
                    .get(&(self.placement_id, path.to_owned()))
                    .cloned())
            }

            async fn fetch_stream(
                &self,
                path: &str,
                _range: Option<(u64, u64)>,
            ) -> Result<Option<crate::fetch::StreamedRead>> {
                let Some(bytes) = self
                    .store
                    .lock()
                    .unwrap()
                    .get(&(self.placement_id, path.to_owned()))
                    .cloned()
                else {
                    return Ok(None);
                };
                let total = bytes.len() as u64;
                Ok(Some(crate::fetch::StreamedRead {
                    body: axum::body::Body::from(bytes),
                    total,
                    range: None,
                    strong_etag: None,
                    snapshot_lease_id: None,
                }))
            }

            fn describe(&self) -> String {
                format!("map-surface-{}", self.placement_id)
            }
        }

        #[async_trait::async_trait]
        impl SurfaceWrite for MapSurface {
            async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
                self.store
                    .lock()
                    .unwrap()
                    .insert((self.placement_id, path.to_owned()), bytes.to_vec());
                Ok(())
            }

            async fn delete(&self, _path: &str) -> Result<()> {
                Ok(())
            }
        }

        struct MapProvider {
            store: Arc<std::sync::Mutex<HashMap<(i64, String), Vec<u8>>>>,
        }

        #[async_trait::async_trait]
        impl SurfaceProvider for MapProvider {
            async fn placement_fetcher(
                &self,
                placement: &SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceFetch>> {
                Ok(Box::new(MapSurface {
                    placement_id: placement.id,
                    store: Arc::clone(&self.store),
                }))
            }
        }

        #[async_trait::async_trait]
        impl SurfaceWriteProvider for MapProvider {
            async fn placement_writer(
                &self,
                placement: &SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                Ok(Box::new(MapSurface {
                    placement_id: placement.id,
                    store: Arc::clone(&self.store),
                }))
            }

            async fn placement_writer_at_revision(
                &self,
                placement: &SurfacePlacementRecord,
                _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                self.placement_writer(placement).await
            }

            async fn placement_deleter(
                &self,
                placement: &SurfacePlacementRecord,
                _expected_binding_resource_version: i64,
                _delete_credential_generation: i64,
            ) -> Result<Box<dyn SurfaceWrite>> {
                self.placement_writer(placement).await
            }

            async fn frozen_placement_deleter(
                &self,
                _access: &aos_hub_model::storage::FrozenSurfaceAccess,
            ) -> Result<Box<dyn SurfaceWrite>> {
                bail!("unused")
            }
        }

        let provider = Arc::new(MapProvider {
            store: Arc::clone(&store),
        });
        let controller =
            PlacementDrainController::new(Arc::clone(&db), provider.clone()).with_writes(provider);

        // Without an active sibling, the only placement cannot drain.
        let blocked = controller.run_due_at(now, 10).await.unwrap();
        assert_eq!(blocked.draining_scanned, 1);
        assert_eq!(blocked.blocked_no_sibling, 1);
        assert_eq!(blocked.drain_ready, 0);

        // Add a healthy active sibling placement; drain controller copies and verifies.
        let sibling = db
            .create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "new-active".into(),
                binding_id: binding.id,
                prefix: "new".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 1,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(sibling.id, "ready", "complete", 1)
            .await
            .unwrap();

        let drained = controller.run_due_at(now, 10).await.unwrap();
        assert_eq!(drained.draining_scanned, 1);
        assert_eq!(drained.objects_replicated, 1);
        assert_eq!(drained.drain_ready, 1);
        assert_eq!(drained.failed, 0);
        assert_eq!(
            store.lock().unwrap().get(&(sibling.id, obj.object_key)),
            Some(&body)
        );

        // Draining placement now has a fresh verified copy on sibling and can be deleted.
        let latest = db.surface_placement(draining.id).await.unwrap().unwrap();
        assert!(
            db.delete_registry_surface_placement(latest.id, latest.resource_version)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn fenced_drain_copy_commit_rejects_concurrent_placement_state_or_version_change() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("drain-fence", "Drain Fence").await.unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "drain-fence-reg", "public", &[], false)
            .await
            .unwrap();
        let binding = db
            .ensure_instance_default_binding("local_fs", Some("/tmp/drain-fence-test"), None)
            .await
            .unwrap();
        let reg = db.registry_by_id(registry_id).await.unwrap().unwrap();
        db.grant_consumer_scope(
            aos_hub_db::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &reg.owner_scope_key,
            "instance_default",
            "system:test",
            "drain-fence-test",
        )
        .await
        .unwrap();
        let draining = db
            .create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "old-draining".into(),
                binding_id: binding.id,
                prefix: "old".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: false,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let draining = db
            .update_surface_placement(
                draining.id,
                &aos_hub_db::db::UpdateSurfacePlacementSpec {
                    expected_version: draining.resource_version,
                    desired_state: "draining".into(),
                    desired_read_enabled: false,
                    read_order: 0,
                },
            )
            .await
            .unwrap();
        let dest = db
            .create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "dest-active".into(),
                binding_id: binding.id,
                prefix: "dest".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 1,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let hash = "a".repeat(64);
        let obj = db
            .create_surface_object(&aos_hub_db::db::SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: "oci/blobs/sha256/fenced".into(),
                content_hash: Some(hash.clone()),
                size: Some(12),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let unreplicated = aos_hub_db::db::UnreplicatedPlacementObject {
            surface_object_id: obj.id,
            object_key: obj.object_key.clone(),
            content_hash: Some(hash.clone()),
            size: Some(12),
            catalog_object_resource_version: obj.resource_version,
        };

        // Stale destination resource_version must fail closed.
        assert!(
            db.record_verified_drain_copy_presence_fenced(
                SurfaceTarget::Registry(registry_id),
                draining.id,
                draining.resource_version,
                dest.id,
                dest.resource_version + 1,
                &unreplicated,
                &hash,
                12,
                2_000,
            )
            .await
            .is_err()
        );

        // Concurrent source state change (`draining` -> `active`) must fail closed.
        db.fixture_backend()
            .execute(
                "UPDATE surface_placements SET desired_state = 'active' WHERE id = ?1",
                &[aos_hub_db::value::Value::Int(draining.id)],
            )
            .await
            .unwrap();
        assert!(
            db.record_verified_drain_copy_presence_fenced(
                SurfaceTarget::Registry(registry_id),
                draining.id,
                draining.resource_version,
                dest.id,
                dest.resource_version,
                &unreplicated,
                &hash,
                12,
                2_000,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn prerestore_placement_scan_claim_token_is_fenced_after_restore_incarnation_bump() {
        let (db, _placement, op) = scan_fixture("scan-inc-reg", "scan-inc-op").await;

        let pre_token = aos_hub_db::db::format_incarnation_claim_token(0, "preclaim123").unwrap();
        let claimed = db
            .claim_surface_placement_scan_operation(
                &op.operation_id,
                op.resource_version,
                &pre_token,
                120,
            )
            .await
            .unwrap()
            .expect("pre-restore claim should succeed");
        assert!(
            db.verify_surface_placement_scan_claim(
                &claimed.operation_id,
                claimed.resource_version,
                &pre_token,
                clock::now_unix_secs(),
            )
            .await
            .unwrap()
        );

        // Apply post-restore fencing -> incarnation bumps to 1, claims cleared,
        // operation reset, quarantine active.
        let fenced = db
            .apply_post_restore_fencing(&aos_hub_db::db::RestoreFencingOptions::default())
            .await
            .unwrap();
        assert_eq!(fenced.deployment_incarnation, 1);

        // Pre-restore claim token can no longer verify, heartbeat, or complete.
        assert!(
            !db.verify_surface_placement_scan_claim(
                &claimed.operation_id,
                claimed.resource_version,
                &pre_token,
                clock::now_unix_secs(),
            )
            .await
            .unwrap()
        );
        assert!(
            db.heartbeat_surface_placement_scan_operation(
                &claimed.operation_id,
                claimed.resource_version,
                &pre_token,
                clock::now_unix_secs(),
                120,
            )
            .await
            .is_err()
        );

        // Reconcile to exit quarantine; claiming with stale incarnation 0 or
        // bare legacy token is still refused, while incarnation 1 succeeds.
        db.reconcile_post_restore(&aos_hub_db::db::PostRestoreReconciliationEvidence {
            expected_incarnation: 1,
            reconciled_at: clock::now_unix_secs(),
            revocation_log: Some(aos_hub_db::db::RestoreRevocationLog::default()),
            ..Default::default()
        })
        .await
        .unwrap();
        let reset_op = db
            .topology_operation(&op.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            db.claim_surface_placement_scan_operation(
                &reset_op.operation_id,
                reset_op.resource_version,
                &pre_token,
                120,
            )
            .await
            .is_err()
        );
        assert!(
            db.claim_surface_placement_scan_operation(
                &reset_op.operation_id,
                reset_op.resource_version,
                "legacy-bare-token",
                120,
            )
            .await
            .is_err()
        );
        let new_token = aos_hub_db::db::format_incarnation_claim_token(1, "postclaim456").unwrap();
        assert!(
            db.claim_surface_placement_scan_operation(
                &reset_op.operation_id,
                reset_op.resource_version,
                &new_token,
                120,
            )
            .await
            .unwrap()
            .is_some()
        );
    }

    #[tokio::test]
    async fn replication_abort_readback_settles_absent_landed_and_ambiguous_outcomes() {
        use crate::fetch::SurfaceObjectEvidence;

        struct ReadbackSurface {
            outcome: std::sync::Mutex<Option<Result<Option<SurfaceObjectEvidence>>>>,
        }

        #[async_trait::async_trait]
        impl SurfaceFetch for ReadbackSurface {
            async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }

            async fn list_page(
                &self,
                _prefix: &str,
                _cursor: Option<&str>,
                _limit: usize,
            ) -> Result<crate::fetch::SurfaceListPage> {
                Ok(crate::fetch::SurfaceListPage {
                    paths: Vec::new(),
                    next_cursor: None,
                    evidence: BTreeMap::new(),
                })
            }

            async fn inventory_evidence(
                &self,
                _path: &str,
            ) -> Result<Option<SurfaceObjectEvidence>> {
                self.outcome
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| Ok(None))
            }

            fn describe(&self) -> String {
                "readback-test-surface".into()
            }
        }

        let (db, dest, _scan_op) = cache_scan_fixture().await;
        let cache_id = dest.cache_id.unwrap();
        let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
        let org_id = cache.org_id.unwrap();

        let cred = db
            .set_binding_credential_revision(
                dest.binding_id,
                "write",
                "secret://rb/write/v1",
                0,
                &"1".repeat(64),
                "test",
            )
            .await
            .unwrap();
        let cred = db
            .validate_binding_credential_revision(
                dest.binding_id,
                "write",
                cred.generation,
                "valid",
                None,
                cred.head_resource_version,
            )
            .await
            .unwrap();
        let rev = db
            .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
                binding_id: dest.binding_id,
                write_credential_generation: cred.generation,
                writes_supported: true,
                conditional_writes_supported: false,
                revision_fingerprint: "rb-rev-fp".into(),
                capability_fingerprint: "rb-cap-fp".into(),
            })
            .await
            .unwrap();
        db.observe_binding_write_revision(dest.binding_id, rev.revision, "valid", None, None)
            .await
            .unwrap();
        let ws = db
            .binding_write_state(dest.binding_id)
            .await
            .unwrap()
            .unwrap();
        db.set_current_binding_write_revision(dest.binding_id, rev.revision, ws.resource_version)
            .await
            .unwrap();

        let surfaces: Arc<dyn SurfaceProvider> = Arc::new(EmptySurfaceProvider);
        let controller = PlacementScanController::new(Arc::clone(&db), surfaces);
        let now = clock::now_unix_secs();
        let ctx = aos_hub_db::db::CacheReplicationCopyContext {
            operation_id: "op-rb".into(),
            source_placement_id: dest.id,
            source_expected_etag: None,
        };

        // 1. Read-back sees absent -> aborts ticket, releases quota, removes copy record.
        let t_absent = db
            .begin_cache_replication_write_ticket(
                "repl:rb-absent",
                cache_id,
                dest.id,
                dest.resource_version,
                "nar/rb-absent.nar.zst",
                100,
                Some(org_id),
                100,
                0,
                now + 300,
                now,
                Some(&"a".repeat(64)),
                None,
                &[],
                Some(&ctx),
            )
            .await
            .unwrap();
        assert_eq!(db.org_usage(org_id).await.unwrap().used_bytes, 100);
        let absent_surface = ReadbackSurface {
            outcome: std::sync::Mutex::new(Some(Ok(None))),
        };
        assert!(
            controller
                .finish_replication_cache_ticket(
                    Some(t_absent.clone()),
                    &absent_surface,
                    Err(anyhow::anyhow!("copy timed out")),
                )
                .await
                .is_err()
        );
        assert_eq!(
            db.cache_write_ticket(&t_absent.ticket_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
        assert_eq!(db.org_usage(org_id).await.unwrap().used_bytes, 0);
        assert!(
            db.cache_replication_copy_record(&t_absent.ticket_id)
                .await
                .unwrap()
                .is_none()
        );

        // 2. Read-back sees exact intended bytes -> completes ticket and retains quota.
        let landed_bytes = b"exact replicated payload bytes!!";
        let landed_hash: [u8; 32] = Sha256::digest(landed_bytes).into();
        let landed_hex = hex::encode(landed_hash);
        let landed_size = i64::try_from(landed_bytes.len()).unwrap();
        let t_landed = db
            .begin_cache_replication_write_ticket(
                "repl:rb-landed",
                cache_id,
                dest.id,
                dest.resource_version,
                "nar/rb-landed.nar.zst",
                landed_size,
                Some(org_id),
                landed_size,
                0,
                now + 300,
                now,
                Some(&landed_hex),
                None,
                &[],
                Some(&ctx),
            )
            .await
            .unwrap();
        let landed_surface = ReadbackSurface {
            outcome: std::sync::Mutex::new(Some(Ok(Some(SurfaceObjectEvidence {
                sha256: landed_hash,
                size: landed_size,
                strong_etag: Some("\"etag-landed\"".into()),
                provider_version: None,
            })))),
        };
        assert!(
            controller
                .finish_replication_cache_ticket(
                    Some(t_landed.clone()),
                    &landed_surface,
                    Err(anyhow::anyhow!("reply dropped after PUT")),
                )
                .await
                .is_err()
        );
        assert_eq!(
            db.cache_write_ticket(&t_landed.ticket_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            "completed"
        );
        assert_eq!(db.org_usage(org_id).await.unwrap().used_bytes, landed_size);
        assert_eq!(
            db.cache_location_quota_charge(cache_id, dest.id, "nar/rb-landed.nar.zst")
                .await
                .unwrap()
                .unwrap()
                .charged_bytes,
            landed_size
        );
        assert!(
            db.cache_replication_copy_record(&t_landed.ticket_id)
                .await
                .unwrap()
                .is_none()
        );

        // 3. Read-back fails -> marks ticket uncertain, conservatively keeping quota charged.
        let t_err = db
            .begin_cache_replication_write_ticket(
                "repl:rb-err",
                cache_id,
                dest.id,
                dest.resource_version,
                "nar/rb-err.nar.zst",
                75,
                Some(org_id),
                75,
                0,
                now + 300,
                now,
                Some(&"d".repeat(64)),
                None,
                &[],
                Some(&ctx),
            )
            .await
            .unwrap();
        let err_surface = ReadbackSurface {
            outcome: std::sync::Mutex::new(Some(Err(anyhow::anyhow!("backend 503")))),
        };
        assert!(
            controller
                .finish_replication_cache_ticket(
                    Some(t_err.clone()),
                    &err_surface,
                    Err(anyhow::anyhow!("copy network reset")),
                )
                .await
                .is_err()
        );
        assert_eq!(
            db.cache_write_ticket(&t_err.ticket_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            "completed"
        );
        assert_eq!(
            db.org_usage(org_id).await.unwrap().used_bytes,
            landed_size + 75
        );
        assert!(
            db.cache_replication_copy_record(&t_err.ticket_id)
                .await
                .unwrap()
                .is_none()
        );
    }
}
