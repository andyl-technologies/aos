//! Binary-cache physical inventory and normalized publication.
//!
//! A cache inventory is cache-wide, but its evidence is placement-scoped.
//! [`rescan_cache`] snapshots every non-offline placement, reuses previously
//! byte-verified evidence when a provider's strong version is unchanged,
//! hashes new or changed objects, publishes one manifest per placement, and
//! advances the cache-wide inventory only after the complete selected set
//! succeeds. Mirrors may have equal manifests; shards are expected to differ.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fetch::MAX_SURFACE_LIST_OBJECTS;
use crate::fetch::MAX_SURFACE_LIST_PATH_BYTES;
use crate::fetch::SurfaceListedEvidence;
use crate::fetch::SurfaceListingBudget;
use crate::fetch::SurfaceObjectEvidence;
use crate::fetch::SurfaceProvider;
use crate::fetch::WORKER_MAX_SURFACE_LIST_OBJECTS;
use crate::fetch::WORKER_MAX_SURFACE_LIST_PATH_BYTES;
use crate::surface_write::SurfaceWriteProvider;
use aos_hub_db::db::BinaryCache;
use aos_hub_db::db::CacheInventoryListedObject;
use aos_hub_db::db::CacheInventoryNarinfoCandidate;
use aos_hub_db::db::CacheObjectPresenceObservation;
use aos_hub_db::db::CacheWriteTicketRecord;
use aos_hub_db::db::Database;
use aos_hub_db::db::ReusablePlacementEvidence;
use aos_hub_db::db::SurfaceObjectRecord;
use aos_hub_db::db::SurfacePlacementRecord;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_db::db::WriteObjectIdentity;
use aos_hub_model::clock;
use aos_hub_model::storage::MultipartAbortOutcome;

/// Maximum expired writes or tombstones cleaned by one scheduled pass.
pub const MAX_CLEANUP_ITEMS_PER_PASS: i64 = 128;

/// Initial keyset position for cache-write recovery across SQLite runtimes.
///
/// Cloudflare's JavaScript boundary preserves integers only through this
/// magnitude. The value remains far below every valid Unix expiration time.
pub(crate) use aos_hub_model::cache::CACHE_WRITE_RECOVERY_CURSOR_START;

/// Maximum placements captured by one atomic cache inventory generation.
pub const MAX_CACHE_INVENTORY_PLACEMENTS: usize = 128;

/// Duration of a cache-inventory ownership lease.
const CACHE_INVENTORY_LEASE_SECS: i64 = 15 * 60;
const CACHE_INVENTORY_HEARTBEAT_SECS: i64 = CACHE_INVENTORY_LEASE_SECS / 3;

const NATIVE_MAX_INVENTORY_RETAINED_BYTES: usize = 512 * 1024 * 1024;
const WORKER_MAX_INVENTORY_RETAINED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Default)]
struct InventoryRetainedBudget {
    bytes: usize,
}

impl InventoryRetainedBudget {
    fn record(&mut self, bytes: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .context("cache inventory retained-memory budget overflowed")?;
        let maximum = if cfg!(target_arch = "wasm32") {
            WORKER_MAX_INVENTORY_RETAINED_BYTES
        } else {
            NATIVE_MAX_INVENTORY_RETAINED_BYTES
        };
        anyhow::ensure!(
            self.bytes <= maximum,
            "cache inventory exceeded the {maximum} byte retained-memory budget"
        );
        Ok(())
    }
}

/// What a [`rescan_cache`] pass changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RescanStats {
    /// Newly activated logical narinfos.
    pub added: usize,
    /// Logical narinfos absent from every selected placement.
    pub removed: usize,
    /// Logical narinfos present on at least one selected placement.
    pub unchanged: usize,
}

const RESCAN_CONTINUATION_VERSION: u8 = 1;
const MAX_RESCAN_CONTINUATION_BYTES: usize = 2_048;
const LISTED_DIGEST_PAGE_SIZE: usize = 500;

/// Conservative per-invocation ceiling for Worker `RescanCache` jobs.
///
/// Bounding each pass to 64 objects keeps R2 GET/LIST and D1 subrequests well
/// below Cloudflare Workers' 1,000-subrequest limit and 4 MiB retained-memory
/// ceiling, even for caches with hundreds or thousands of store paths.
pub const WORKER_RESCAN_CACHE_BUDGET: RescanCacheBudget = RescanCacheBudget {
    max_pages: 4,
    page_size: 64,
    max_objects: 64,
};

/// Per-invocation work ceiling for one bounded [`rescan_cache_bounded`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescanCacheBudget {
    /// Maximum provider listing pages processed in one invocation.
    pub max_pages: usize,
    /// Maximum objects requested per provider listing page.
    pub page_size: usize,
    /// Maximum objects processed across all placements in one invocation.
    pub max_objects: usize,
}

impl RescanCacheBudget {
    /// Validates that every work ceiling is non-zero and bounded.
    ///
    /// # Errors
    ///
    /// Returns an error if any ceiling is zero or exceeds the single-page limit.
    pub fn validate(self) -> Result<()> {
        anyhow::ensure!(
            self.max_pages > 0
                && self.page_size > 0
                && self.page_size <= 500
                && self.max_objects > 0,
            "invalid cache rescan dispatch budget"
        );
        Ok(())
    }
}

/// Phase of a resumable bounded cache rescan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RescanCachePhase {
    /// Enumerating and staging objects across non-offline placements.
    Listing,
    /// Computing deterministic manifests from staged rows and publishing.
    Finalize,
}

/// Opaque cursor carried across bounded [`rescan_cache_bounded`] invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RescanCacheContinuation {
    /// Continuation schema version (currently `1`).
    pub version: u8,
    /// Binary cache id being scanned.
    pub cache_id: i64,
    /// Building cache inventory generation number.
    pub generation: i64,
    /// Lease-fenced owner token for the building generation.
    pub owner_token: String,
    /// Current phase of the rescan.
    pub phase: RescanCachePhase,
    /// Zero-based index into the sorted non-offline placement list.
    pub placement_index: usize,
    /// Placement id at `placement_index` when listing.
    pub placement_id: i64,
    /// Provider listing cursor for the next page on `placement_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_cursor: Option<String>,
    /// Greatest key staged on `placement_id`, used to verify strict key order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_path: Option<String>,
    /// Listing pages completed so far on `placement_id`.
    pub placement_pages: usize,
    /// Aggregate objects listed across all placements so far.
    pub total_objects: usize,
    /// Aggregate UTF-8 key bytes listed across all placements so far.
    pub total_path_bytes: usize,
}

impl RescanCacheContinuation {
    /// Validates intrinsic continuation fields without trusting queue inputs.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported version, invalid ids, or an empty
    /// owner token.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.version == RESCAN_CONTINUATION_VERSION
                && self.cache_id > 0
                && self.generation > 0
                && !self.owner_token.is_empty()
                && self.owner_token.len() <= 64
                && self.placement_id > 0,
            "invalid cache rescan continuation"
        );
        Ok(())
    }

    /// Serializes this continuation into canonical JSON within the queue bound.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the encoded cursor exceeds
    /// 2,048 bytes.
    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let encoded = serde_json::to_string(self)?;
        anyhow::ensure!(
            encoded.len() <= MAX_RESCAN_CONTINUATION_BYTES,
            "cache rescan continuation exceeds the {MAX_RESCAN_CONTINUATION_BYTES}-byte cursor bound"
        );
        Ok(encoded)
    }

    /// Parses and validates a canonical JSON continuation cursor.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, non-canonical, or invalid cursors.
    pub fn decode(cursor: &str) -> Result<Self> {
        anyhow::ensure!(
            !cursor.is_empty() && cursor.len() <= MAX_RESCAN_CONTINUATION_BYTES,
            "cache rescan continuation length is invalid"
        );
        let parsed: Self =
            serde_json::from_str(cursor).context("cache rescan continuation is not valid JSON")?;
        parsed.validate()?;
        anyhow::ensure!(
            serde_json::to_string(&parsed)? == cursor,
            "cache rescan continuation encoding is not canonical"
        );
        Ok(parsed)
    }
}

/// Outcome of one bounded [`rescan_cache_bounded`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RescanCacheProgress {
    /// The inventory completed and published with these logical stats.
    Complete(RescanStats),
    /// The per-invocation budget ended; resume with this continuation cursor.
    Continue(RescanCacheContinuation),
    /// The supplied continuation named a generation that is no longer building.
    Stale,
}

/// Reaps a bounded set of old cache-object tombstones.
///
/// Candidate selection and the reap mutation both re-check physical absence,
/// reference safety, retention age, and the cache epoch. Each successful reap
/// advances the epoch, so it is re-read before the next item.
///
/// # Errors
///
/// Returns an error on database failure or if a selected tombstone becomes
/// ineligible before its guarded mutation commits.
pub async fn reap_due_cache_tombstones(db: &Database, now: i64) -> Result<usize> {
    let candidates = db
        .list_reapable_cache_object_tombstones(now, MAX_CLEANUP_ITEMS_PER_PASS)
        .await?;
    let mut reaped = 0;
    for candidate in candidates {
        let state = db
            .cache_gc_topology_state(candidate.cache_id)
            .await?
            .context("tombstone candidate references an uninitialized cache")?;
        db.reap_cache_object_tombstone(
            candidate.cache_id,
            candidate.cache_object_id,
            candidate.resource_version,
            state.epoch,
            &uuid::Uuid::new_v4().to_string(),
            now,
        )
        .await?;
        reaped += 1;
    }
    Ok(reaped)
}

struct PlacementScan {
    placement: SurfacePlacementRecord,
    content_digest: String,
    object_count: i64,
}

/// Publishes one structurally complete inventory across all online placements.
///
/// The selected placement set and each placement resource version are frozen
/// when the generation begins. Publication fails if topology changes during
/// the scan. Every `present` observation comes from bytes read from that exact
/// placement; expected database hashes are used only after the digest matches.
///
/// # Errors
///
/// Returns an error for topology churn, incomplete enumeration, immutable-key
/// drift, malformed object sizes, storage failures, or persistence failures.
pub async fn rescan_cache(
    db: &Database,
    surfaces: &dyn SurfaceProvider,
    cache: &BinaryCache,
) -> Result<RescanStats> {
    let now = clock::now_unix_secs();
    let placements = db
        .list_surface_placements(SurfaceTarget::BinaryCache(cache.id))
        .await?
        .into_iter()
        .filter(|placement| placement.desired_state != "offline")
        .collect::<Vec<_>>();
    if placements.is_empty() {
        bail!("cache inventory requires at least one non-offline placement");
    }
    if placements.len() > MAX_CACHE_INVENTORY_PLACEMENTS {
        bail!(
            "cache inventory exceeds the {} placement limit",
            MAX_CACHE_INVENTORY_PLACEMENTS
        );
    }

    let _ = db
        .settle_expired_object_deletion_receipts(Some(cache.id), now, 128)
        .await?;
    let initial_state = db
        .cache_gc_topology_state(cache.id)
        .await?
        .context("cache GC topology is not initialized")?;
    let generation = initial_state
        .inventory_generation
        .checked_add(1)
        .context("cache inventory generation overflowed")?;
    let owner_token = uuid::Uuid::new_v4().simple().to_string();
    let lease_expires_at = inventory_lease_deadline(now)?;
    db.begin_cache_inventory_topology(
        cache.id,
        generation,
        initial_state.epoch,
        &owner_token,
        now,
        lease_expires_at,
    )
    .await?;

    let result = build_inventory(
        db,
        surfaces,
        cache,
        placements,
        generation,
        &owner_token,
        now,
    )
    .await;
    if result.is_err()
        && let Err(cleanup_error) = db
            .fail_cache_inventory_topology(cache.id, generation, &owner_token)
            .await
    {
        tracing::warn!(
            cache_id = cache.id,
            generation,
            error = %format!("{cleanup_error:#}"),
            "cache inventory cleanup failed; the ownership lease will permit takeover"
        );
    }
    result
}

/// Advances a binary-cache physical inventory by at most `budget` work units.
///
/// When `continuation` is `None`, this begins a fresh building inventory
/// generation and scans up to `budget.max_pages` / `budget.max_objects`. When
/// the budget is exhausted before every non-offline placement finishes, it
/// returns [`RescanCacheProgress::Continue`] with a compact JSON-serializable
/// [`RescanCacheContinuation`] so the caller (such as a Cloudflare Worker queue
/// consumer) can resume in the next invocation without exceeding subrequest or
/// memory limits.
///
/// # Errors
///
/// Returns an error for invalid budgets/continuations, topology churn,
/// incomplete enumeration, immutable-key drift, storage failures, or database
/// failures. On error, the active building generation is marked failed so a
/// fresh rescan can recover immediately.
pub async fn rescan_cache_bounded(
    db: &Database,
    surfaces: &dyn SurfaceProvider,
    cache: &BinaryCache,
    continuation: Option<&RescanCacheContinuation>,
    budget: RescanCacheBudget,
) -> Result<RescanCacheProgress> {
    budget.validate()?;
    let now = clock::now_unix_secs();
    let placements = db
        .list_surface_placements(SurfaceTarget::BinaryCache(cache.id))
        .await?
        .into_iter()
        .filter(|placement| placement.desired_state != "offline")
        .collect::<Vec<_>>();
    if placements.is_empty() {
        bail!("cache inventory requires at least one non-offline placement");
    }
    if placements.len() > MAX_CACHE_INVENTORY_PLACEMENTS {
        bail!(
            "cache inventory exceeds the {} placement limit",
            MAX_CACHE_INVENTORY_PLACEMENTS
        );
    }

    let state = match continuation {
        Some(cont) => {
            cont.validate()?;
            anyhow::ensure!(
                cont.cache_id == cache.id,
                "cache rescan continuation targets a different cache"
            );
            if !db
                .cache_inventory_generation_building_owned(
                    cache.id,
                    cont.generation,
                    &cont.owner_token,
                )
                .await?
            {
                return Ok(RescanCacheProgress::Stale);
            }
            cont.clone()
        }
        None => {
            let _ = db
                .settle_expired_object_deletion_receipts(Some(cache.id), now, 128)
                .await?;
            let initial_state = db
                .cache_gc_topology_state(cache.id)
                .await?
                .context("cache GC topology is not initialized")?;
            let generation = initial_state
                .inventory_generation
                .checked_add(1)
                .context("cache inventory generation overflowed")?;
            let owner_token = uuid::Uuid::new_v4().simple().to_string();
            let lease_expires_at = inventory_lease_deadline(now)?;
            db.begin_cache_inventory_topology(
                cache.id,
                generation,
                initial_state.epoch,
                &owner_token,
                now,
                lease_expires_at,
            )
            .await?;
            RescanCacheContinuation {
                version: RESCAN_CONTINUATION_VERSION,
                cache_id: cache.id,
                generation,
                owner_token,
                phase: RescanCachePhase::Listing,
                placement_index: 0,
                placement_id: placements[0].id,
                list_cursor: None,
                prior_path: None,
                placement_pages: 0,
                total_objects: 0,
                total_path_bytes: 0,
            }
        }
    };

    let generation = state.generation;
    let owner_token = state.owner_token.clone();
    let result = step_bounded_inventory(db, surfaces, cache, &placements, state, budget, now).await;
    if result.is_err()
        && let Err(cleanup_error) = db
            .fail_cache_inventory_topology(cache.id, generation, &owner_token)
            .await
    {
        tracing::warn!(
            cache_id = cache.id,
            generation,
            error = %format!("{cleanup_error:#}"),
            "bounded cache inventory cleanup failed; the ownership lease will permit takeover"
        );
    }
    result
}

fn inventory_lease_deadline(now: i64) -> Result<i64> {
    now.checked_add(CACHE_INVENTORY_LEASE_SECS)
        .context("cache inventory lease deadline overflowed")
}

/// Recovers at most `limit` expired cache writes across the whole instance.
///
/// A durable keyset cursor makes repeated native and Worker invocations fair
/// without multiplying the budget by the number of caches.
///
/// # Errors
///
/// Returns an error for an invalid limit, stale cursor, or page-level database
/// failure. Per-ticket failures retain their fence and are retried after backoff.
pub async fn recover_expired_cache_writes(
    db: &Database,
    surfaces: &dyn SurfaceProvider,
    writers: &dyn SurfaceWriteProvider,
    now: i64,
    limit: i64,
) -> Result<usize> {
    if !(1..=MAX_CLEANUP_ITEMS_PER_PASS).contains(&limit) {
        bail!("cache write recovery limit must be between 1 and 128");
    }
    let (after_expires_at, after_ticket_id, mut cursor_version) =
        db.cache_write_recovery_cursor().await?;
    let page = db
        .list_expired_cache_write_tickets_global(now, after_expires_at, &after_ticket_id, limit)
        .await?;
    if page.is_empty() {
        if after_expires_at != CACHE_WRITE_RECOVERY_CURSOR_START || !after_ticket_id.is_empty() {
            db.advance_cache_write_recovery_cursor(
                cursor_version,
                CACHE_WRITE_RECOVERY_CURSOR_START,
                "",
                now,
            )
            .await?;
        }
        return Ok(0);
    }
    let mut recovered = 0;
    for ticket in &page {
        match recover_one_cache_write(db, surfaces, writers, ticket, now).await {
            Ok(()) => recovered += 1,
            Err(error) => {
                if let Some(current) = db.cache_write_ticket(&ticket.ticket_id).await?
                    && matches!(
                        current.state.as_str(),
                        "observing" | "active" | "completing"
                    )
                {
                    let detail = crate::jobs::redacted_operation_failure(&format!("{error:#}"));
                    if let Err(defer_error) = db
                        .defer_cache_write_recovery(
                            &ticket.ticket_id,
                            current.resource_version,
                            now,
                            &detail,
                        )
                        .await
                    {
                        tracing::warn!(ticket = %ticket.ticket_id, error = %format!("{defer_error:#}"), "deferring cache write recovery failed");
                    }
                }
                tracing::warn!(ticket = %ticket.ticket_id, error = %crate::jobs::redacted_operation_failure(&format!("{error:#}")), "cache write recovery deferred");
            }
        }
        db.advance_cache_write_recovery_cursor(
            cursor_version,
            ticket.expires_at,
            &ticket.ticket_id,
            now,
        )
        .await?;
        cursor_version += 1;
    }
    Ok(recovered)
}

async fn recover_one_cache_write(
    db: &Database,
    surfaces: &dyn SurfaceProvider,
    writers: &dyn SurfaceWriteProvider,
    ticket: &CacheWriteTicketRecord,
    now: i64,
) -> Result<()> {
    if ticket.state == "observing" {
        return db
            .abort_cache_write_ticket(&ticket.ticket_id, ticket.resource_version, "failed", now)
            .await;
    }
    let multipart = if ticket.upload_kind == "multipart" {
        db.cache_multipart_upload(&ticket.ticket_id).await?
    } else {
        None
    };
    let placement = db
        .surface_placement(ticket.placement_id)
        .await?
        .context("expired cache write ticket references a missing placement")?;
    if ticket.state == "completing" {
        let observed = surfaces
            .placement_fetcher(&placement)
            .await?
            .inventory_evidence(&ticket.object_key)
            .await?;
        let classification = classify_expired_write(
            ticket.prior_object.as_ref(),
            ticket.intended_object_hash.as_deref(),
            ticket.declared_size,
            observed.as_ref(),
        );
        let observed = completing_replacement_evidence(classification, observed.as_ref())
            .context("cache multipart completion remains ambiguous")?;
        let observed = db
            .observe_expired_cache_write_ticket_size(
                &ticket.ticket_id,
                ticket.resource_version,
                observed.size,
                now,
            )
            .await?;
        if multipart.is_some() {
            let _ = db
                .settle_cache_multipart_completed(&ticket.ticket_id, now)
                .await?;
        }
        return db
            .recover_expired_cache_write_ticket(&ticket.ticket_id, observed.resource_version, now)
            .await;
    }
    if ticket.upload_kind == "multipart" && ticket.backend_upload_id.is_none() {
        if let Some(ref upload) = multipart {
            if upload.create_dispatched_at.is_some() && upload.create_closed_at.is_none() {
                let settle_at = upload
                    .create_expires_at
                    .unwrap_or(upload.created_at)
                    .saturating_add(aos_hub_db::db::CACHE_GC_CLOCK_SKEW_SECS);
                if now < settle_at {
                    let _ = db.begin_cache_multipart_abort(&ticket.ticket_id).await;
                    bail!(
                        "multipart create request is still within its expiry+skew settlement window"
                    );
                }
            }
            return db
                .confirm_cache_multipart_abort(
                    &ticket.ticket_id,
                    ticket.resource_version,
                    "failed",
                    now,
                )
                .await;
        }
    }
    let abort_outcome = if let Some(upload_id) = ticket.backend_upload_id.as_deref() {
        if multipart.is_some() {
            let _ = db.begin_cache_multipart_abort(&ticket.ticket_id).await;
        }
        Some(
            writers
                .placement_writer(&placement)
                .await?
                .abort_multipart(&ticket.object_key, upload_id)
                .await
                .with_context(|| format!("aborting expired cache upload '{}'", ticket.ticket_id))?,
        )
    } else {
        None
    };
    let observed = if matches!(
        abort_outcome,
        Some(MultipartAbortOutcome::Aborted | MultipartAbortOutcome::Absent)
    ) {
        None
    } else {
        surfaces
            .placement_fetcher(&placement)
            .await?
            .inventory_evidence(&ticket.object_key)
            .await?
    };
    let classification = classify_expired_write(
        ticket.prior_object.as_ref(),
        ticket.intended_object_hash.as_deref(),
        ticket.declared_size,
        observed.as_ref(),
    );
    match abort_outcome {
        Some(MultipartAbortOutcome::Aborted | MultipartAbortOutcome::Absent) => {
            if multipart.is_some() {
                db.confirm_cache_multipart_abort(
                    &ticket.ticket_id,
                    ticket.resource_version,
                    "failed",
                    now,
                )
                .await
            } else {
                db.abort_cache_write_ticket(
                    &ticket.ticket_id,
                    ticket.resource_version,
                    "failed",
                    now,
                )
                .await
            }
        }
        Some(MultipartAbortOutcome::PossiblyCompleted) | None => {
            if classification == ExpiredWriteClassification::Replacement
                && let Some(observed) = observed.as_ref()
            {
                let observed = db
                    .observe_expired_cache_write_ticket_size(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        observed.size,
                        now,
                    )
                    .await?;
                if multipart.is_some() {
                    let _ = db
                        .settle_cache_multipart_completed(&ticket.ticket_id, now)
                        .await?;
                }
                return db
                    .recover_expired_cache_write_ticket(
                        &ticket.ticket_id,
                        observed.resource_version,
                        now,
                    )
                    .await;
            }
            if multipart.is_some() {
                // Unconfirmed multipart abort on an expired ticket: give up
                // with a durable leak entry once all signed requests have
                // expired past skew, keeping the bytes charged until observed
                // gone (`CACHE-38`).
                let _ = db
                    .give_up_cache_multipart_upload(&ticket.ticket_id, ticket.resource_version, now)
                    .await?;
                return Ok(());
            }
            // Never release an attempted write from absence or an unchanged
            // prior object. Preserve the declaration and GC fence until a
            // complete placement inventory covers the ticket.
            db.mark_cache_write_ticket_uncertain(&ticket.ticket_id, ticket.resource_version, now)
                .await
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpiredWriteClassification {
    NoReplacement,
    Replacement,
}

/// Requires positive object evidence before resolving durable completion intent.
fn completing_replacement_evidence(
    classification: ExpiredWriteClassification,
    observed: Option<&SurfaceObjectEvidence>,
) -> Result<&SurfaceObjectEvidence> {
    if classification != ExpiredWriteClassification::Replacement {
        bail!("authoritative replacement evidence is unavailable");
    }
    observed.context("replacement classification has no object evidence")
}

fn classify_expired_write(
    prior: Option<&WriteObjectIdentity>,
    intended_sha256: Option<&str>,
    _declared_size: i64,
    observed: Option<&SurfaceObjectEvidence>,
) -> ExpiredWriteClassification {
    let Some(observed) = observed else {
        return ExpiredWriteClassification::NoReplacement;
    };
    let observed_sha256 = hex::encode(observed.sha256);
    if prior.is_some_and(|prior| {
        prior.size == observed.size
            && prior.sha256 == observed_sha256
            && match (&prior.strong_etag, &observed.strong_etag) {
                (Some(before), Some(after)) => before == after,
                _ => true,
            }
    }) {
        return ExpiredWriteClassification::NoReplacement;
    }
    if intended_sha256.is_some_and(|intended| intended == observed_sha256) {
        return ExpiredWriteClassification::Replacement;
    }
    // A same-size identity change can be the admitted write after an opaque
    // response or a concurrent replacement. Keep the conservative fence.
    ExpiredWriteClassification::Replacement
}

async fn build_inventory(
    db: &Database,
    surfaces: &dyn SurfaceProvider,
    cache: &BinaryCache,
    placements: Vec<SurfacePlacementRecord>,
    generation: i64,
    owner_token: &str,
    now: i64,
) -> Result<RescanStats> {
    let mut scans = Vec::with_capacity(placements.len());
    let mut aggregate_listing_budget = SurfaceListingBudget::default();
    let mut retained_budget = InventoryRetainedBudget::default();
    let surface_objects = db
        .list_cache_surface_objects(cache.id)
        .await?
        .into_iter()
        .map(|object| (object.object_key.clone(), object))
        .collect::<BTreeMap<_, _>>();
    for placement in placements {
        let reusable = db
            .reusable_placement_scan_evidence(placement.id)
            .await?
            .into_iter()
            .map(|evidence| (evidence.surface_object_id, evidence))
            .collect::<BTreeMap<_, _>>();
        let fetch = surfaces
            .placement_fetcher(&placement)
            .await
            .with_context(|| format!("opening cache placement '{}'", placement.name))?;
        let page_limit = if cfg!(target_arch = "wasm32") {
            crate::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS
        } else {
            crate::fetch::MAX_SURFACE_LIST_PAGE_OBJECTS
        };
        let mut cursor: Option<String> = None;
        let mut prior_path: Option<String> = None;
        let mut pages = 0_usize;
        let mut object_count = 0_i64;
        let mut content_hasher = Sha256::new();
        let mut staged_surface_ids = HashSet::new();
        loop {
            let heartbeat_at = clock::now_unix_secs();
            db.heartbeat_cache_inventory_topology(
                cache.id,
                generation,
                owner_token,
                heartbeat_at,
                inventory_lease_deadline(heartbeat_at)?,
            )
            .await?;
            let mut next_heartbeat_at = heartbeat_at
                .checked_add(CACHE_INVENTORY_HEARTBEAT_SECS)
                .context("cache inventory heartbeat deadline overflowed")?;
            pages = pages
                .checked_add(1)
                .context("cache inventory page count overflowed")?;
            let max_pages = if cfg!(target_arch = "wasm32") {
                crate::fetch::WORKER_MAX_SURFACE_LIST_PAGES
            } else {
                crate::fetch::MAX_SURFACE_LIST_PAGES
            };
            anyhow::ensure!(
                pages <= max_pages,
                "cache inventory exceeded the page limit"
            );
            let page = fetch
                .list_page("", cursor.as_deref(), page_limit)
                .await
                .with_context(|| format!("listing cache placement '{}'", placement.name))?;
            page.validate(page_limit, "", cursor.as_deref())?;
            let listed_evidence = &page.evidence;
            let mut page_observations = Vec::with_capacity(page.paths.len());
            for path in &page.paths {
                let heartbeat_at = clock::now_unix_secs();
                if heartbeat_at >= next_heartbeat_at {
                    db.heartbeat_cache_inventory_topology(
                        cache.id,
                        generation,
                        owner_token,
                        heartbeat_at,
                        inventory_lease_deadline(heartbeat_at)?,
                    )
                    .await?;
                    next_heartbeat_at = heartbeat_at
                        .checked_add(CACHE_INVENTORY_HEARTBEAT_SECS)
                        .context("cache inventory heartbeat deadline overflowed")?;
                }
                anyhow::ensure!(
                    prior_path.as_ref().is_none_or(|prior| prior < path),
                    "cache placement '{}' returned keys out of global order",
                    placement.name
                );
                aggregate_listing_budget.record(path).with_context(|| {
                    format!(
                        "cache-wide inventory exceeded its bound at placement '{}'",
                        placement.name
                    )
                })?;
                object_count = object_count
                    .checked_add(1)
                    .context("cache inventory object count overflowed")?;
                let (observed, reused_from_listing) = match surface_objects.get(path).and_then(
                    |object| {
                        reusable_inventory_evidence(
                            object,
                            listed_evidence.get(path),
                            reusable.get(&object.id),
                        )
                    },
                ) {
                    Some(observed) => (observed, true),
                    None => (
                        fetch
                            .inventory_evidence(path)
                            .await
                            .with_context(|| {
                                format!(
                                    "observing '{path}' in cache placement '{}'",
                                    placement.name
                                )
                            })?
                            .with_context(|| {
                                format!(
                                    "cache placement '{}' listed '{path}' but it disappeared before observation",
                                    placement.name
                                )
                            })?,
                        false,
                    ),
                };
                // Unchanged reused objects already matched `(etag, provider_version, size)`
                // directly from the listing against previously byte-verified placement
                // evidence, so only freshly hashed objects need a post-read confirmation HEAD.
                if !reused_from_listing
                    && (observed.provider_version.is_some()
                        || listed_evidence
                            .get(path)
                            .is_some_and(|listed| listed.provider_version.is_some()))
                {
                    let head = fetch.inventory_head(path).await?.context(
                        "cache object disappeared before guarded inventory confirmation",
                    )?;
                    anyhow::ensure!(
                        observed.provider_version.is_some()
                            && head.provider_version == observed.provider_version
                            && head.strong_etag == observed.strong_etag
                            && head.size == observed.size,
                        "cache object '{path}' changed incarnation during inventory; rescan required"
                    );
                }
                content_hasher.update(path.as_bytes());
                content_hasher.update(b":");
                content_hasher.update(hex::encode(observed.sha256).as_bytes());
                content_hasher.update(b":");
                content_hasher.update(observed.size.to_string().as_bytes());
                content_hasher.update(b":");
                content_hasher.update(observed.strong_etag.as_deref().unwrap_or("-").as_bytes());
                content_hasher.update(b":");
                content_hasher.update(serde_json::to_vec(&observed.provider_version)?);
                content_hasher.update(b"\n");
                prior_path = Some(path.clone());

                page_observations.push((path.clone(), observed));
            }

            let listed_objects = page_observations
                .iter()
                .map(|(path, observed)| CacheInventoryListedObject {
                    object_key: path.clone(),
                    observed_sha256: hex::encode(observed.sha256),
                    observed_size: observed.size,
                    etag: observed.strong_etag.clone(),
                    provider_version: observed.provider_version.clone(),
                })
                .collect::<Vec<_>>();
            db.stage_cache_inventory_listed_objects(
                cache.id,
                generation,
                placement.id,
                owner_token,
                &listed_objects,
            )
            .await?;

            for (path, observed) in &page_observations {
                let staged_surface_object = if let Some(surface_object) = surface_objects.get(path)
                {
                    Some(
                        stage_existing_cache_surface_object(
                            db,
                            cache.id,
                            generation,
                            placement.id,
                            owner_token,
                            surface_object,
                        )
                        .await?,
                    )
                } else {
                    db.cache_staged_surface_object_identity(
                        cache.id,
                        generation,
                        placement.id,
                        owner_token,
                        path,
                    )
                    .await?
                    .map(|(content_hash, size)| StagedCacheSurfaceObject {
                        object_key: path.clone(),
                        content_hash,
                        size,
                    })
                };
                if let Some(staged) = staged_surface_object
                    && staged_surface_ids.insert(staged.object_key.clone())
                {
                    retained_budget.record(staged.object_key.len())?;
                    stage_observed_surface_object(
                        db,
                        cache.id,
                        generation,
                        now,
                        placement.id,
                        owner_token,
                        &staged,
                        observed,
                    )
                    .await?;
                }

                if !path.ends_with(".narinfo") {
                    continue;
                }
                let Some(store_hash) = path.strip_suffix(".narinfo") else {
                    continue;
                };
                if store_hash.contains('/') {
                    continue;
                }
                let Some(bytes) = fetch
                    .fetch_bounded(path, aos_hub_model::storage::MAX_CACHE_NARINFO_BYTES)
                    .await?
                else {
                    bail!(
                        "cache placement '{}' lost narinfo '{path}' during its scan",
                        placement.name
                    );
                };
                let parsed_digest: [u8; 32] = Sha256::digest(&bytes).into();
                if observed.sha256 != parsed_digest
                    || observed.size
                        != i64::try_from(bytes.len()).context("narinfo is too large")?
                {
                    bail!(
                        "cache placement '{}' changed narinfo '{path}' during its scan",
                        placement.name
                    );
                }
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    continue;
                };
                if let Some(object) =
                    aos_hub_model::cache::parse_cache_narinfo(cache.id, store_hash, text, now)
                {
                    let narinfo = stage_cache_surface_object(
                        db,
                        cache.id,
                        generation,
                        placement.id,
                        owner_token,
                        path,
                        &hex::encode(parsed_digest),
                        i64::try_from(bytes.len()).context("narinfo is too large")?,
                    )
                    .await?;
                    if staged_surface_ids.insert(narinfo.object_key.clone()) {
                        retained_budget.record(narinfo.object_key.len())?;
                        stage_observed_surface_object(
                            db,
                            cache.id,
                            generation,
                            now,
                            placement.id,
                            owner_token,
                            &narinfo,
                            observed,
                        )
                        .await?;
                    }
                    let nar = stage_cache_surface_object(
                        db,
                        cache.id,
                        generation,
                        placement.id,
                        owner_token,
                        &object.nar_url,
                        &object.file_hash,
                        object.file_size,
                    )
                    .await?;
                    if let Some((nar_sha256, nar_size, nar_etag, provider_version)) = db
                        .cache_inventory_listed_object_evidence(
                            cache.id,
                            generation,
                            placement.id,
                            owner_token,
                            &object.nar_url,
                        )
                        .await?
                    {
                        let nar_sha256 = hex::decode(nar_sha256)
                            .context("staged NAR evidence hash is not hexadecimal")?;
                        let nar_evidence = SurfaceObjectEvidence {
                            provider_version,
                            sha256: nar_sha256.try_into().map_err(|_| {
                                anyhow::anyhow!("staged NAR evidence hash is not SHA-256")
                            })?,
                            size: nar_size,
                            strong_etag: nar_etag,
                        };
                        if staged_surface_ids.insert(nar.object_key.clone()) {
                            retained_budget.record(nar.object_key.len())?;
                            stage_observed_surface_object(
                                db,
                                cache.id,
                                generation,
                                now,
                                placement.id,
                                owner_token,
                                &nar,
                                &nar_evidence,
                            )
                            .await?;
                        }
                    }
                    let identity_json = serde_json::json!({
                        "compression": &object.compression,
                        "contentAddress": &object.content_address,
                        "deriver": &object.deriver,
                        "fileHash": &object.file_hash,
                        "fileSize": object.file_size,
                        "narHash": &object.nar_hash,
                        "narSize": object.nar_size,
                        "narUrl": &object.nar_url,
                        "references": &object.references,
                        "signature": &object.signature,
                        "storeName": &object.store_name,
                    })
                    .to_string();
                    let identity_digest = hex::encode(Sha256::digest(identity_json.as_bytes()));
                    retained_budget.record(identity_json.len() + object.store_hash.len() + 256)?;
                    db.stage_cache_inventory_narinfo_candidate(
                        owner_token,
                        &CacheInventoryNarinfoCandidate {
                            cache_id: cache.id,
                            generation,
                            placement_id: placement.id,
                            store_hash: object.store_hash,
                            store_name: object.store_name,
                            identity_digest,
                            narinfo_object_key: narinfo.object_key,
                            nar_object_key: nar.object_key,
                            nar_hash: object.nar_hash,
                            nar_size: object.nar_size,
                            file_hash: object.file_hash,
                            file_size: object.file_size,
                            compression: object.compression,
                            deriver: object.deriver,
                            signature: object.signature,
                            content_address: object.content_address,
                            references: object.references,
                            published_at: object.published_at,
                        },
                    )
                    .await?;
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        scans.push(PlacementScan {
            placement,
            content_digest: hex::encode(content_hasher.finalize()),
            object_count,
        });
    }

    let publication_time = clock::now_unix_secs();
    db.heartbeat_cache_inventory_topology(
        cache.id,
        generation,
        owner_token,
        publication_time,
        inventory_lease_deadline(publication_time)?,
    )
    .await?;
    let mut aggregate_entries = Vec::with_capacity(scans.len());
    for scan in &scans {
        db.stage_missing_cache_inventory_observations(
            cache.id,
            generation,
            scan.placement.id,
            owner_token,
            publication_time,
        )
        .await?;
        db.discard_unservable_cache_inventory_candidates(
            cache.id,
            generation,
            scan.placement.id,
            owner_token,
        )
        .await?;
        db.stage_cache_inventory_manifest(
            cache.id,
            generation,
            scan.placement.id,
            owner_token,
            &scan.content_digest,
            scan.object_count,
            publication_time,
        )
        .await?;
        aggregate_entries.push(format!(
            "{}:{}:{}",
            scan.placement.id, scan.placement.resource_version, scan.content_digest
        ));
    }
    aggregate_entries.sort();
    let aggregate_digest = hex::encode(Sha256::digest(aggregate_entries.join("\n").as_bytes()));
    let (added, removed, unchanged) = db
        .cache_inventory_change_counts(cache.id, generation, owner_token)
        .await?;
    let state = db
        .cache_gc_topology_state(cache.id)
        .await?
        .context("cache GC topology is not initialized")?;
    db.publish_cache_inventory_topology(
        cache.id,
        generation,
        owner_token,
        &aggregate_digest,
        state.epoch,
        &uuid::Uuid::new_v4().simple().to_string(),
        publication_time,
    )
    .await?;

    Ok(RescanStats {
        added: usize::try_from(added).context("inventory added count overflowed")?,
        removed: usize::try_from(removed).context("inventory removed count overflowed")?,
        unchanged: usize::try_from(unchanged).context("inventory unchanged count overflowed")?,
    })
}

async fn step_bounded_inventory(
    db: &Database,
    surfaces: &dyn SurfaceProvider,
    cache: &BinaryCache,
    placements: &[SurfacePlacementRecord],
    mut state: RescanCacheContinuation,
    budget: RescanCacheBudget,
    now: i64,
) -> Result<RescanCacheProgress> {
    let generation = state.generation;
    let owner_token = state.owner_token.clone();
    let (max_total_objects, max_total_path_bytes, platform_page_limit, platform_max_pages) =
        if cfg!(target_arch = "wasm32") {
            (
                WORKER_MAX_SURFACE_LIST_OBJECTS,
                WORKER_MAX_SURFACE_LIST_PATH_BYTES,
                crate::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS,
                crate::fetch::WORKER_MAX_SURFACE_LIST_PAGES,
            )
        } else {
            (
                MAX_SURFACE_LIST_OBJECTS,
                MAX_SURFACE_LIST_PATH_BYTES,
                crate::fetch::MAX_SURFACE_LIST_PAGE_OBJECTS,
                crate::fetch::MAX_SURFACE_LIST_PAGES,
            )
        };

    let mut pages_this_pass = 0_usize;
    let mut objects_this_pass = 0_usize;

    while state.phase == RescanCachePhase::Listing {
        if pages_this_pass >= budget.max_pages || objects_this_pass >= budget.max_objects {
            return Ok(RescanCacheProgress::Continue(state));
        }

        let placement = placements
            .get(state.placement_index)
            .context("cache placement list shrank during bounded rescan")?;
        anyhow::ensure!(
            placement.id == state.placement_id,
            "cache placement topology changed during bounded rescan"
        );

        let heartbeat_at = clock::now_unix_secs();
        db.heartbeat_cache_inventory_topology(
            cache.id,
            generation,
            &owner_token,
            heartbeat_at,
            inventory_lease_deadline(heartbeat_at)?,
        )
        .await?;
        let mut next_heartbeat_at = heartbeat_at
            .checked_add(CACHE_INVENTORY_HEARTBEAT_SECS)
            .context("cache inventory heartbeat deadline overflowed")?;

        state.placement_pages = state
            .placement_pages
            .checked_add(1)
            .context("cache inventory page count overflowed")?;
        anyhow::ensure!(
            state.placement_pages <= platform_max_pages,
            "cache inventory exceeded the page limit"
        );

        let remaining_objects = budget.max_objects.saturating_sub(objects_this_pass);
        let page_limit = budget
            .page_size
            .min(remaining_objects)
            .min(platform_page_limit);
        let fetch = surfaces
            .placement_fetcher(placement)
            .await
            .with_context(|| format!("opening cache placement '{}'", placement.name))?;
        let page = fetch
            .list_page("", state.list_cursor.as_deref(), page_limit)
            .await
            .with_context(|| format!("listing cache placement '{}'", placement.name))?;
        page.validate(page_limit, "", state.list_cursor.as_deref())?;

        let surface_objects = db
            .list_cache_surface_objects_by_keys(cache.id, &page.paths)
            .await?
            .into_iter()
            .map(|object| (object.object_key.clone(), object))
            .collect::<BTreeMap<_, _>>();
        let surface_object_ids = surface_objects
            .values()
            .map(|object| object.id)
            .collect::<Vec<_>>();
        let reusable = db
            .reusable_placement_scan_evidence_for_objects(placement.id, &surface_object_ids)
            .await?
            .into_iter()
            .map(|evidence| (evidence.surface_object_id, evidence))
            .collect::<BTreeMap<_, _>>();

        let listed_evidence = &page.evidence;
        let mut retained_budget = InventoryRetainedBudget::default();
        let mut page_observations = Vec::with_capacity(page.paths.len());
        for path in &page.paths {
            let heartbeat_at = clock::now_unix_secs();
            if heartbeat_at >= next_heartbeat_at {
                db.heartbeat_cache_inventory_topology(
                    cache.id,
                    generation,
                    &owner_token,
                    heartbeat_at,
                    inventory_lease_deadline(heartbeat_at)?,
                )
                .await?;
                next_heartbeat_at = heartbeat_at
                    .checked_add(CACHE_INVENTORY_HEARTBEAT_SECS)
                    .context("cache inventory heartbeat deadline overflowed")?;
            }
            anyhow::ensure!(
                state.prior_path.as_ref().is_none_or(|prior| prior < path),
                "cache placement '{}' returned keys out of global order",
                placement.name
            );
            state.total_objects = state
                .total_objects
                .checked_add(1)
                .context("cache inventory object count overflowed")?;
            state.total_path_bytes = state
                .total_path_bytes
                .checked_add(path.len())
                .context("cache inventory path byte count overflowed")?;
            anyhow::ensure!(
                state.total_objects <= max_total_objects
                    && state.total_path_bytes <= max_total_path_bytes,
                "cache-wide inventory exceeded its bound at placement '{}'",
                placement.name
            );

            let (observed, reused_from_listing) = match surface_objects.get(path).and_then(
                |object| {
                    reusable_inventory_evidence(
                        object,
                        listed_evidence.get(path),
                        reusable.get(&object.id),
                    )
                },
            ) {
                Some(observed) => (observed, true),
                None => (
                    fetch
                        .inventory_evidence(path)
                        .await
                        .with_context(|| {
                            format!(
                                "observing '{path}' in cache placement '{}'",
                                placement.name
                            )
                        })?
                        .with_context(|| {
                            format!(
                                "cache placement '{}' listed '{path}' but it disappeared before observation",
                                placement.name
                            )
                        })?,
                    false,
                ),
            };
            if !reused_from_listing
                && (observed.provider_version.is_some()
                    || listed_evidence
                        .get(path)
                        .is_some_and(|listed| listed.provider_version.is_some()))
            {
                let head = fetch
                    .inventory_head(path)
                    .await?
                    .context("cache object disappeared before guarded inventory confirmation")?;
                anyhow::ensure!(
                    observed.provider_version.is_some()
                        && head.provider_version == observed.provider_version
                        && head.strong_etag == observed.strong_etag
                        && head.size == observed.size,
                    "cache object '{path}' changed incarnation during inventory; rescan required"
                );
            }
            state.prior_path = Some(path.clone());
            page_observations.push((path.clone(), observed));
        }

        let listed_objects = page_observations
            .iter()
            .map(|(path, observed)| CacheInventoryListedObject {
                object_key: path.clone(),
                observed_sha256: hex::encode(observed.sha256),
                observed_size: observed.size,
                etag: observed.strong_etag.clone(),
                provider_version: observed.provider_version.clone(),
            })
            .collect::<Vec<_>>();
        db.stage_cache_inventory_listed_objects(
            cache.id,
            generation,
            placement.id,
            &owner_token,
            &listed_objects,
        )
        .await?;

        for (path, observed) in &page_observations {
            let staged_surface_object = if let Some(surface_object) = surface_objects.get(path) {
                Some(
                    stage_existing_cache_surface_object(
                        db,
                        cache.id,
                        generation,
                        placement.id,
                        &owner_token,
                        surface_object,
                    )
                    .await?,
                )
            } else {
                db.cache_staged_surface_object_identity(
                    cache.id,
                    generation,
                    placement.id,
                    &owner_token,
                    path,
                )
                .await?
                .map(|(content_hash, size)| StagedCacheSurfaceObject {
                    object_key: path.clone(),
                    content_hash,
                    size,
                })
            };
            if let Some(staged) = staged_surface_object {
                retained_budget.record(staged.object_key.len())?;
                stage_observed_surface_object_idempotent(
                    db,
                    cache.id,
                    generation,
                    now,
                    placement.id,
                    &owner_token,
                    &staged,
                    observed,
                )
                .await?;
            }

            if !path.ends_with(".narinfo") {
                continue;
            }
            let Some(store_hash) = path.strip_suffix(".narinfo") else {
                continue;
            };
            if store_hash.contains('/') {
                continue;
            }
            let Some(bytes) = fetch
                .fetch_bounded(path, aos_hub_model::storage::MAX_CACHE_NARINFO_BYTES)
                .await?
            else {
                bail!(
                    "cache placement '{}' lost narinfo '{path}' during its scan",
                    placement.name
                );
            };
            let parsed_digest: [u8; 32] = Sha256::digest(&bytes).into();
            if observed.sha256 != parsed_digest
                || observed.size != i64::try_from(bytes.len()).context("narinfo is too large")?
            {
                bail!(
                    "cache placement '{}' changed narinfo '{path}' during its scan",
                    placement.name
                );
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if let Some(object) =
                aos_hub_model::cache::parse_cache_narinfo(cache.id, store_hash, text, now)
            {
                let narinfo = stage_cache_surface_object(
                    db,
                    cache.id,
                    generation,
                    placement.id,
                    &owner_token,
                    path,
                    &hex::encode(parsed_digest),
                    i64::try_from(bytes.len()).context("narinfo is too large")?,
                )
                .await?;
                retained_budget.record(narinfo.object_key.len())?;
                stage_observed_surface_object_idempotent(
                    db,
                    cache.id,
                    generation,
                    now,
                    placement.id,
                    &owner_token,
                    &narinfo,
                    observed,
                )
                .await?;
                let nar = stage_cache_surface_object(
                    db,
                    cache.id,
                    generation,
                    placement.id,
                    &owner_token,
                    &object.nar_url,
                    &object.file_hash,
                    object.file_size,
                )
                .await?;
                if let Some((nar_sha256, nar_size, nar_etag, provider_version)) = db
                    .cache_inventory_listed_object_evidence(
                        cache.id,
                        generation,
                        placement.id,
                        &owner_token,
                        &object.nar_url,
                    )
                    .await?
                {
                    let nar_sha256 = hex::decode(nar_sha256)
                        .context("staged NAR evidence hash is not hexadecimal")?;
                    let nar_evidence = SurfaceObjectEvidence {
                        provider_version,
                        sha256: nar_sha256.try_into().map_err(|_| {
                            anyhow::anyhow!("staged NAR evidence hash is not SHA-256")
                        })?,
                        size: nar_size,
                        strong_etag: nar_etag,
                    };
                    retained_budget.record(nar.object_key.len())?;
                    stage_observed_surface_object_idempotent(
                        db,
                        cache.id,
                        generation,
                        now,
                        placement.id,
                        &owner_token,
                        &nar,
                        &nar_evidence,
                    )
                    .await?;
                }
                let identity_json = serde_json::json!({
                    "compression": &object.compression,
                    "contentAddress": &object.content_address,
                    "deriver": &object.deriver,
                    "fileHash": &object.file_hash,
                    "fileSize": object.file_size,
                    "narHash": &object.nar_hash,
                    "narSize": object.nar_size,
                    "narUrl": &object.nar_url,
                    "references": &object.references,
                    "signature": &object.signature,
                    "storeName": &object.store_name,
                })
                .to_string();
                let identity_digest = hex::encode(Sha256::digest(identity_json.as_bytes()));
                retained_budget.record(identity_json.len() + object.store_hash.len() + 256)?;
                db.stage_cache_inventory_narinfo_candidate(
                    &owner_token,
                    &CacheInventoryNarinfoCandidate {
                        cache_id: cache.id,
                        generation,
                        placement_id: placement.id,
                        store_hash: object.store_hash,
                        store_name: object.store_name,
                        identity_digest,
                        narinfo_object_key: narinfo.object_key,
                        nar_object_key: nar.object_key,
                        nar_hash: object.nar_hash,
                        nar_size: object.nar_size,
                        file_hash: object.file_hash,
                        file_size: object.file_size,
                        compression: object.compression,
                        deriver: object.deriver,
                        signature: object.signature,
                        content_address: object.content_address,
                        references: object.references,
                        published_at: object.published_at,
                    },
                )
                .await?;
            }
        }

        pages_this_pass = pages_this_pass.saturating_add(1);
        objects_this_pass = objects_this_pass.saturating_add(page.paths.len());

        if page.next_cursor.is_some() {
            state.list_cursor = page.next_cursor;
        } else if state.placement_index + 1 < placements.len() {
            state.placement_index += 1;
            state.placement_id = placements[state.placement_index].id;
            state.list_cursor = None;
            state.prior_path = None;
            state.placement_pages = 0;
        } else {
            state.phase = RescanCachePhase::Finalize;
            state.list_cursor = None;
            state.prior_path = None;
            if pages_this_pass >= budget.max_pages || objects_this_pass >= budget.max_objects {
                return Ok(RescanCacheProgress::Continue(state));
            }
        }
    }

    let publication_time = clock::now_unix_secs();
    db.heartbeat_cache_inventory_topology(
        cache.id,
        generation,
        &owner_token,
        publication_time,
        inventory_lease_deadline(publication_time)?,
    )
    .await?;

    let mut aggregate_entries = Vec::with_capacity(placements.len());
    for placement in placements {
        let (content_digest, object_count) = compute_placement_manifest_from_listed(
            db,
            cache.id,
            generation,
            placement.id,
            &owner_token,
        )
        .await?;
        db.stage_missing_cache_inventory_observations(
            cache.id,
            generation,
            placement.id,
            &owner_token,
            publication_time,
        )
        .await?;
        db.discard_unservable_cache_inventory_candidates(
            cache.id,
            generation,
            placement.id,
            &owner_token,
        )
        .await?;
        db.stage_cache_inventory_manifest(
            cache.id,
            generation,
            placement.id,
            &owner_token,
            &content_digest,
            object_count,
            publication_time,
        )
        .await?;
        aggregate_entries.push(format!(
            "{}:{}:{}",
            placement.id, placement.resource_version, content_digest
        ));
    }
    aggregate_entries.sort();
    let aggregate_digest = hex::encode(Sha256::digest(aggregate_entries.join("\n").as_bytes()));
    let (added, removed, unchanged) = db
        .cache_inventory_change_counts(cache.id, generation, &owner_token)
        .await?;
    let gc_state = db
        .cache_gc_topology_state(cache.id)
        .await?
        .context("cache GC topology is not initialized")?;
    db.publish_cache_inventory_topology(
        cache.id,
        generation,
        &owner_token,
        &aggregate_digest,
        gc_state.epoch,
        &uuid::Uuid::new_v4().simple().to_string(),
        publication_time,
    )
    .await?;

    Ok(RescanCacheProgress::Complete(RescanStats {
        added: usize::try_from(added).context("inventory added count overflowed")?,
        removed: usize::try_from(removed).context("inventory removed count overflowed")?,
        unchanged: usize::try_from(unchanged).context("inventory unchanged count overflowed")?,
    }))
}

async fn compute_placement_manifest_from_listed(
    db: &Database,
    cache_id: i64,
    generation: i64,
    placement_id: i64,
    owner_token: &str,
) -> Result<(String, i64)> {
    let mut content_hasher = Sha256::new();
    let mut object_count = 0_i64;
    let mut after_key: Option<String> = None;
    loop {
        let page = db
            .list_cache_inventory_listed_objects_page(
                cache_id,
                generation,
                placement_id,
                owner_token,
                after_key.as_deref(),
                LISTED_DIGEST_PAGE_SIZE,
            )
            .await?;
        if page.is_empty() {
            break;
        }
        for listed in &page {
            content_hasher.update(listed.object_key.as_bytes());
            content_hasher.update(b":");
            content_hasher.update(listed.observed_sha256.as_bytes());
            content_hasher.update(b":");
            content_hasher.update(listed.observed_size.to_string().as_bytes());
            content_hasher.update(b":");
            content_hasher.update(listed.etag.as_deref().unwrap_or("-").as_bytes());
            content_hasher.update(b":");
            content_hasher.update(serde_json::to_vec(&listed.provider_version)?);
            content_hasher.update(b"\n");
            object_count = object_count
                .checked_add(1)
                .context("cache inventory object count overflowed")?;
            after_key = Some(listed.object_key.clone());
        }
        if page.len() < LISTED_DIGEST_PAGE_SIZE {
            break;
        }
    }
    Ok((hex::encode(content_hasher.finalize()), object_count))
}

#[allow(clippy::too_many_arguments)]
async fn stage_observed_surface_object_idempotent(
    db: &Database,
    cache_id: i64,
    generation: i64,
    observed_at: i64,
    placement_id: i64,
    owner_token: &str,
    object: &StagedCacheSurfaceObject,
    observed: &SurfaceObjectEvidence,
) -> Result<()> {
    let expected_hash = &object.content_hash;
    let expected_size = object.size;
    let valid =
        observed.size == expected_size && sha256_hash_matches(expected_hash, &observed.sha256);
    db.stage_cache_object_presence_idempotent(
        owner_token,
        &CacheObjectPresenceObservation {
            cache_id,
            object_key: object.object_key.clone(),
            placement_id,
            state: if valid { "present" } else { "corrupt" }.to_string(),
            observed_hash: Some(if valid {
                expected_hash.to_string()
            } else {
                format!("sha256:{}", hex::encode(observed.sha256))
            }),
            observed_size: Some(observed.size),
            etag: observed.strong_etag.clone(),
            provider_version: observed.provider_version.clone(),
            inventory_generation: generation,
            observed_at,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stage_observed_surface_object(
    db: &Database,
    cache_id: i64,
    generation: i64,
    observed_at: i64,
    placement_id: i64,
    owner_token: &str,
    object: &StagedCacheSurfaceObject,
    observed: &SurfaceObjectEvidence,
) -> Result<()> {
    let expected_hash = &object.content_hash;
    let expected_size = object.size;
    let valid =
        observed.size == expected_size && sha256_hash_matches(expected_hash, &observed.sha256);
    db.stage_cache_object_presence(
        owner_token,
        &CacheObjectPresenceObservation {
            cache_id,
            object_key: object.object_key.clone(),
            placement_id,
            state: if valid { "present" } else { "corrupt" }.to_string(),
            observed_hash: Some(if valid {
                expected_hash.to_string()
            } else {
                format!("sha256:{}", hex::encode(observed.sha256))
            }),
            observed_size: Some(observed.size),
            etag: observed.strong_etag.clone(),
            provider_version: observed.provider_version.clone(),
            inventory_generation: generation,
            observed_at,
        },
    )
    .await
}

fn reusable_inventory_evidence(
    object: &SurfaceObjectRecord,
    listed: Option<&SurfaceListedEvidence>,
    prior: Option<&ReusablePlacementEvidence>,
) -> Option<SurfaceObjectEvidence> {
    let listed = listed?;
    let prior = prior?;
    if prior.state != "present"
        || object.content_hash.is_none()
        || prior.observed_hash != object.content_hash
        || prior.observed_size != object.size
        || object.size != Some(listed.size)
        || prior.provider_version != listed.provider_version
    {
        return None;
    }

    let listed_etag =
        aos_hub_model::delivery_http::strong_if_match_etag(&listed.strong_etag).ok()?;
    let prior_etag =
        aos_hub_model::delivery_http::strong_if_match_etag(prior.etag.as_deref()?).ok()?;
    if listed_etag != prior_etag {
        return None;
    }
    let sha256 = canonical_sha256_digest(prior.observed_hash.as_deref()?)?;

    Some(SurfaceObjectEvidence {
        provider_version: listed.provider_version.clone(),
        sha256,
        size: listed.size,
        strong_etag: Some(listed_etag),
    })
}

fn canonical_sha256_digest(hash: &str) -> Option<[u8; 32]> {
    let hash = hash.trim();
    if let Ok(digest) = aos_core::Sha256Digest::parse_nix_hash(hash) {
        return Some(*digest.as_bytes());
    }
    if hash.len() == 64 {
        return aos_core::Sha256Digest::parse_nix_hash(&format!("sha256:{hash}"))
            .ok()
            .map(|digest| *digest.as_bytes());
    }
    aos_core::Sha256Digest::parse_nix32(hash)
        .ok()
        .map(|digest| *digest.as_bytes())
}

pub(crate) fn sha256_hash_matches(expected: &str, digest: &[u8; 32]) -> bool {
    let target = aos_core::Sha256Digest::from_bytes(*digest);
    if let Ok(parsed) = aos_core::Sha256Digest::parse_nix_hash(expected) {
        return parsed == target;
    }
    expected.len() == 64
        && expected.bytes().all(|byte| byte.is_ascii_hexdigit())
        && expected.eq_ignore_ascii_case(&target.hex())
}

#[derive(Debug, Clone)]
struct StagedCacheSurfaceObject {
    object_key: String,
    content_hash: String,
    size: i64,
}

async fn stage_existing_cache_surface_object(
    db: &Database,
    cache_id: i64,
    generation: i64,
    placement_id: i64,
    owner_token: &str,
    object: &SurfaceObjectRecord,
) -> Result<StagedCacheSurfaceObject> {
    let content_hash = object
        .content_hash
        .clone()
        .context("cache surface object has no expected content hash")?;
    let size = object
        .size
        .context("cache surface object has no expected size")?;
    stage_cache_surface_object(
        db,
        cache_id,
        generation,
        placement_id,
        owner_token,
        &object.object_key,
        &content_hash,
        size,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stage_cache_surface_object(
    db: &Database,
    cache_id: i64,
    generation: i64,
    placement_id: i64,
    owner_token: &str,
    key: &str,
    content_hash: &str,
    size: i64,
) -> Result<StagedCacheSurfaceObject> {
    db.stage_cache_surface_object_identity(
        cache_id,
        generation,
        placement_id,
        owner_token,
        key,
        content_hash,
        size,
    )
    .await?;
    Ok(StagedCacheSurfaceObject {
        object_key: key.to_string(),
        content_hash: content_hash.to_string(),
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use crate::fetch::SurfaceFetch;
    use crate::surface_write::SurfaceDeleteOutcome;
    use crate::surface_write::SurfaceDeletePrecondition;
    use crate::surface_write::SurfaceWrite;

    struct RecoveryFetch {
        evidence: Option<SurfaceObjectEvidence>,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for RecoveryFetch {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn inventory_evidence(&self, _path: &str) -> Result<Option<SurfaceObjectEvidence>> {
            Ok(self.evidence.clone())
        }

        async fn list_page(
            &self,
            _prefix: &str,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> Result<crate::fetch::SurfaceListPage> {
            Ok(crate::fetch::SurfaceListPage {
                paths: Vec::new(),
                evidence: Default::default(),
                next_cursor: None,
            })
        }

        fn describe(&self) -> String {
            "recovery-test".into()
        }
    }

    struct RecoverySurfaces {
        evidence: Mutex<VecDeque<Option<SurfaceObjectEvidence>>>,
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for RecoverySurfaces {
        async fn placement_fetcher(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            let evidence = self.evidence.lock().unwrap().pop_front().flatten();
            Ok(Box::new(RecoveryFetch { evidence }))
        }
    }

    struct RecoveryWriter;

    #[async_trait::async_trait]
    impl SurfaceWrite for RecoveryWriter {
        async fn write(&self, _path: &str, _bytes: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn delete(&self, _path: &str) -> Result<()> {
            Ok(())
        }

        async fn delete_if_matches(
            &self,
            _path: &str,
            _expected: &SurfaceDeletePrecondition,
        ) -> Result<SurfaceDeleteOutcome> {
            Ok(SurfaceDeleteOutcome::NotFound)
        }
    }

    struct RecoveryWriters;

    #[async_trait::async_trait]
    impl SurfaceWriteProvider for RecoveryWriters {
        async fn placement_writer(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(RecoveryWriter))
        }

        async fn placement_writer_at_revision(
            &self,
            _placement: &SurfacePlacementRecord,
            _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(RecoveryWriter))
        }

        async fn placement_deleter(
            &self,
            _placement: &SurfacePlacementRecord,
            _expected_binding_resource_version: i64,
            _delete_credential_generation: i64,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(RecoveryWriter))
        }
    }

    async fn run_recovery_page_and_wrap(db: &Database, surfaces: &RecoverySurfaces, now: i64) {
        let writers = RecoveryWriters;
        recover_expired_cache_writes(db, surfaces, &writers, now, 1)
            .await
            .unwrap();
        // The first call advances beyond the one-item page. The empty second
        // call exercises the durable cursor wrap needed before the next retry.
        recover_expired_cache_writes(db, surfaces, &writers, now, 1)
            .await
            .unwrap();
    }

    fn evidence(bytes: &[u8]) -> SurfaceObjectEvidence {
        SurfaceObjectEvidence {
            provider_version: None,
            sha256: Sha256::digest(bytes).into(),
            size: i64::try_from(bytes.len()).unwrap(),
            strong_etag: None,
        }
    }

    #[test]
    fn expiry_distinguishes_same_size_replacement_from_unchanged_baseline() {
        let old = evidence(b"old");
        let replacement = evidence(b"new");
        let prior = WriteObjectIdentity {
            size: old.size,
            sha256: hex::encode(old.sha256),
            strong_etag: None,
        };
        assert_eq!(
            classify_expired_write(Some(&prior), None, 3, Some(&replacement)),
            ExpiredWriteClassification::Replacement
        );
        assert_eq!(
            classify_expired_write(Some(&prior), None, 3, Some(&old)),
            ExpiredWriteClassification::NoReplacement
        );
    }

    #[test]
    fn expiry_treats_transient_a_to_b_to_a_as_no_current_replacement() {
        let current_a = evidence(b"aaa");
        let prior = WriteObjectIdentity {
            size: current_a.size,
            sha256: hex::encode(current_a.sha256),
            strong_etag: None,
        };
        assert_eq!(
            classify_expired_write(
                Some(&prior),
                Some(&hex::encode(Sha256::digest(b"bbb"))),
                3,
                Some(&current_a)
            ),
            ExpiredWriteClassification::NoReplacement
        );
    }

    #[test]
    fn inventory_reuses_only_exact_strong_provider_versions() {
        let digest: [u8; 32] = Sha256::digest(b"unchanged-cache-object").into();
        let object = SurfaceObjectRecord {
            id: 7,
            registry_id: None,
            cache_id: Some(1),
            object_key: "nar/fixture.nar.zst".into(),
            content_hash: Some(format!("sha256:{}", hex::encode(digest))),
            size: Some(22),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
            lifecycle_state: "active".into(),
            tombstoned_at: None,
            created_at: 0,
            updated_at: 0,
            resource_version: 1,
        };
        let listed = SurfaceListedEvidence {
            size: 22,
            strong_etag: "provider-version".into(),
            provider_version: None,
        };
        let mut prior = ReusablePlacementEvidence {
            surface_object_id: object.id,
            state: "present".into(),
            observed_hash: object.content_hash.clone(),
            observed_size: object.size,
            etag: Some("\"provider-version\"".into()),
            provider_version: None,
        };

        let reused = reusable_inventory_evidence(&object, Some(&listed), Some(&prior)).unwrap();
        assert_eq!(reused.sha256, digest);
        assert_eq!(reused.strong_etag.as_deref(), Some("\"provider-version\""));

        prior.etag = Some("different-version".into());
        assert!(reusable_inventory_evidence(&object, Some(&listed), Some(&prior)).is_none());
    }

    #[test]
    fn cache_inventory_reuse_rejects_identical_bytes_from_another_upload() {
        let digest: [u8; 32] = Sha256::digest(b"same physical bytes").into();
        let object = SurfaceObjectRecord {
            id: 7,
            registry_id: None,
            cache_id: Some(1),
            object_key: "nar/replaced.nar".into(),
            content_hash: Some(format!("sha256:{}", hex::encode(digest))),
            size: Some(19),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
            lifecycle_state: "active".into(),
            tombstoned_at: None,
            created_at: 0,
            updated_at: 0,
            resource_version: 1,
        };
        let listed = SurfaceListedEvidence {
            size: 19,
            strong_etag: "same-etag".into(),
            provider_version: Some("new-upload".into()),
        };
        let mut prior = ReusablePlacementEvidence {
            surface_object_id: 7,
            state: "present".into(),
            observed_hash: object.content_hash.clone(),
            observed_size: object.size,
            etag: Some("same-etag".into()),
            provider_version: Some("old-upload".into()),
        };

        assert!(reusable_inventory_evidence(&object, Some(&listed), Some(&prior)).is_none());
        prior.provider_version = None;
        assert!(reusable_inventory_evidence(&object, Some(&listed), Some(&prior)).is_none());

        prior.provider_version = listed.provider_version.clone();
        let reused = reusable_inventory_evidence(&object, Some(&listed), Some(&prior)).unwrap();
        assert_eq!(reused.provider_version.as_deref(), Some("new-upload"));
        assert_eq!(reused.sha256, digest);
    }

    #[test]
    fn completing_intent_fails_closed_without_positive_replacement_evidence() {
        assert!(
            completing_replacement_evidence(ExpiredWriteClassification::NoReplacement, None,)
                .is_err()
        );
        let replacement = evidence(b"replacement");
        assert_eq!(
            completing_replacement_evidence(
                ExpiredWriteClassification::Replacement,
                Some(&replacement),
            )
            .unwrap(),
            &replacement
        );
    }

    #[tokio::test]
    async fn recovery_controller_converges_when_completion_evidence_is_delayed() {
        let db = Database::open_in_memory().await.unwrap();
        db.install_write_failure_test_tickets().await.unwrap();
        db.prepare_ambiguous_recovery_test_tickets().await.unwrap();
        let replacement = evidence(b"x");
        let surfaces = RecoverySurfaces {
            evidence: Mutex::new([None, None, Some(replacement)].into_iter().collect()),
        };

        for attempt in 0..3 {
            run_recovery_page_and_wrap(&db, &surfaces, 1_000 + attempt * 4_000).await;
        }

        let cache = db
            .test_cache_write_ticket_settlement("cache-multipart-post")
            .await
            .unwrap();
        assert_eq!(cache.state, "completed");
        assert_eq!(cache.quota_state, "committed");
        assert_eq!(cache.active_slot, None);
        assert_eq!(cache.covered_inventory_generation, None);
        assert_eq!(cache.recovery_attempts, 2);
        assert_eq!(db.test_org_usage(1).await.unwrap(), (1, 1));

        let cache = db.binary_cache_by_id(1).await.unwrap().unwrap();
        rescan_cache(&db, &surfaces, &cache).await.unwrap();
        let cache = db
            .test_cache_write_ticket_settlement("cache-multipart-post")
            .await
            .unwrap();
        assert_eq!(cache.covered_inventory_generation, Some(2));
    }

    #[tokio::test]
    async fn recovery_controller_terminalizes_permanent_completion_ambiguity() {
        let db = Database::open_in_memory().await.unwrap();
        db.install_write_failure_test_tickets().await.unwrap();
        db.prepare_ambiguous_recovery_test_tickets().await.unwrap();
        let surfaces = RecoverySurfaces {
            evidence: Mutex::new(std::iter::repeat(None).take(16).collect()),
        };

        for attempt in 0..8 {
            run_recovery_page_and_wrap(&db, &surfaces, 1_000 + attempt * 4_000).await;
        }

        let cache = db
            .test_cache_write_ticket_settlement("cache-multipart-post")
            .await
            .unwrap();
        assert_eq!(cache.state, "completed");
        assert_eq!(cache.quota_state, "committed");
        assert_eq!(cache.active_slot, None);
        assert_eq!(cache.covered_inventory_generation, None);
        assert_eq!(cache.recovery_attempts, 8);
        assert_eq!(db.test_org_usage(1).await.unwrap(), (1, 1));
    }

    #[test]
    fn accepts_supported_narinfo_sha256_encodings() {
        let digest: [u8; 32] = Sha256::digest(b"cache-object").into();
        assert!(sha256_hash_matches(&hex::encode(digest), &digest));
        assert!(sha256_hash_matches(
            &format!("sha256:{}", hex::encode(digest)),
            &digest
        ));
        assert_eq!(
            canonical_sha256_digest(&format!(
                "sha256:{}",
                aos_core::nix_base32::encode_nix_base32(&digest)
            )),
            Some(digest)
        );
        assert!(sha256_hash_matches(
            &format!(
                "sha256:{}",
                aos_core::nix_base32::encode_nix_base32(&digest)
            ),
            &digest
        ));
        assert!(sha256_hash_matches(
            &format!("sha256-{}", aos_core::encoding::encode_base64(&digest)),
            &digest
        ));
    }

    #[test]
    fn rejects_expected_hash_for_different_physical_bytes() {
        let first: [u8; 32] = Sha256::digest(b"first").into();
        let second: [u8; 32] = Sha256::digest(b"second").into();
        assert!(!sha256_hash_matches(
            &format!("sha256:{}", hex::encode(first)),
            &second
        ));
    }

    struct CountingCacheFetch {
        objects: std::sync::Arc<Mutex<BTreeMap<String, (Vec<u8>, Option<String>)>>>,
        evidence_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        head_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        list_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CountingCacheFetch {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .get(path)
                .map(|(bytes, _)| bytes.clone()))
        }

        async fn inventory_evidence(&self, path: &str) -> Result<Option<SurfaceObjectEvidence>> {
            self.evidence_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.objects.lock().unwrap().get(path).map(|(bytes, ver)| {
                let sha256: [u8; 32] = Sha256::digest(bytes).into();
                SurfaceObjectEvidence {
                    provider_version: ver.clone(),
                    sha256,
                    size: i64::try_from(bytes.len()).unwrap(),
                    strong_etag: Some(format!("\"{}\"", hex::encode(sha256))),
                }
            }))
        }

        async fn inventory_head(
            &self,
            path: &str,
        ) -> Result<Option<crate::fetch::SurfaceInventoryHead>> {
            self.head_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.objects.lock().unwrap().get(path).map(|(bytes, ver)| {
                let sha256: [u8; 32] = Sha256::digest(bytes).into();
                crate::fetch::SurfaceInventoryHead {
                    size: i64::try_from(bytes.len()).unwrap(),
                    strong_etag: Some(format!("\"{}\"", hex::encode(sha256))),
                    provider_version: ver.clone(),
                    guarded_source: None,
                }
            }))
        }

        async fn list_page(
            &self,
            _prefix: &str,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<crate::fetch::SurfaceListPage> {
            self.list_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let objects = self.objects.lock().unwrap();
            let mut paths = objects
                .keys()
                .filter(|key| cursor.is_none_or(|after| after < key.as_str()))
                .cloned()
                .collect::<Vec<_>>();
            let next_cursor = (paths.len() > limit).then(|| {
                paths.truncate(limit);
                paths.last().cloned().unwrap()
            });
            let mut evidence = BTreeMap::new();
            for key in &paths {
                let (bytes, ver) = &objects[key];
                let sha256: [u8; 32] = Sha256::digest(bytes).into();
                evidence.insert(
                    key.clone(),
                    SurfaceListedEvidence {
                        size: i64::try_from(bytes.len()).unwrap(),
                        strong_etag: format!("\"{}\"", hex::encode(sha256)),
                        provider_version: ver.clone(),
                    },
                );
            }
            Ok(crate::fetch::SurfaceListPage {
                paths,
                evidence,
                next_cursor,
            })
        }

        fn describe(&self) -> String {
            "counting-cache-test".into()
        }
    }

    struct CountingCacheSurfaces {
        objects: std::sync::Arc<Mutex<BTreeMap<String, (Vec<u8>, Option<String>)>>>,
        evidence_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        head_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        list_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountingCacheSurfaces {
        fn new(objects: BTreeMap<String, (Vec<u8>, Option<String>)>) -> Self {
            Self {
                objects: std::sync::Arc::new(Mutex::new(objects)),
                evidence_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                head_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                list_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for CountingCacheSurfaces {
        async fn placement_fetcher(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            Ok(Box::new(CountingCacheFetch {
                objects: std::sync::Arc::clone(&self.objects),
                evidence_calls: std::sync::Arc::clone(&self.evidence_calls),
                head_calls: std::sync::Arc::clone(&self.head_calls),
                list_calls: std::sync::Arc::clone(&self.list_calls),
            }))
        }
    }

    fn make_store_path_pair(
        index: usize,
        provider_version: Option<&str>,
    ) -> [(String, (Vec<u8>, Option<String>)); 2] {
        // 32-char valid nix base32 store hash.
        let store_hash = format!("{index:032}");
        let nar_bytes = format!("compressed-nar-payload-{index}").into_bytes();
        let nar_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
        let nar_key = format!("nar/{store_hash}.nar.zst");
        let narinfo_key = format!("{store_hash}.narinfo");
        let file_hash_b32 = aos_core::nix_base32::encode_nix_base32(&nar_sha256);
        let narinfo = format!(
            "StorePath: /nix/store/{store_hash}-pkg-{index}\n\
             URL: {nar_key}\n\
             Compression: zstd\n\
             FileHash: sha256:{file_hash_b32}\n\
             FileSize: {}\n\
             NarHash: sha256:{file_hash_b32}\n\
             NarSize: {}\n\
             References: \n",
            nar_bytes.len(),
            nar_bytes.len()
        )
        .into_bytes();
        let version = provider_version.map(str::to_string);
        [
            (narinfo_key, (narinfo, version.clone())),
            (nar_key, (nar_bytes, version)),
        ]
    }

    async fn setup_rescan_cache_fixture() -> (Database, BinaryCache) {
        let db = Database::open_in_memory().await.unwrap();
        let org_id = db.create_org("scan-org", "Scan Org").await.unwrap();
        let cache_id = db
            .create_binary_cache(
                Some(org_id),
                "scan-org/main",
                "main",
                "public",
                40,
                "zstd",
                true,
            )
            .await
            .unwrap();
        let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
        let owner = db.org_by_id(org_id).await.unwrap().unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "scan-binding",
                &owner.stable_id,
                "scan-org",
                "s3",
                None,
                Some("scan-org"),
                Some("cache"),
                Some("https"),
                Some("dns"),
                Some(b"cache.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        db.create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache.id),
            name: "primary".into(),
            binding_id,
            prefix: "cache".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
        (db, cache)
    }

    #[tokio::test]
    async fn rescan_cache_skips_inventory_head_for_reused_versioned_objects() {
        let (db, cache) = setup_rescan_cache_fixture().await;
        let mut objects = BTreeMap::new();
        for (key, value) in make_store_path_pair(1, Some("ver-1")) {
            objects.insert(key, value);
        }
        let surfaces = CountingCacheSurfaces::new(objects);

        // First scan observes and confirms both versioned objects.
        let first = rescan_cache(&db, &surfaces, &cache).await.unwrap();
        assert_eq!(
            first,
            RescanStats {
                added: 1,
                removed: 0,
                unchanged: 0
            }
        );
        assert_eq!(
            surfaces
                .evidence_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(
            surfaces
                .head_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        let state_after_first = db.cache_gc_topology_state(cache.id).await.unwrap().unwrap();
        assert_eq!(state_after_first.epoch, 1);

        // Second scan sees identical listing evidence -> reuses both objects
        // with zero additional inventory_evidence or inventory_head calls, and
        // preserves cache_gc_state.epoch.
        let second = rescan_cache(&db, &surfaces, &cache).await.unwrap();
        assert_eq!(
            second,
            RescanStats {
                added: 0,
                removed: 0,
                unchanged: 1
            }
        );
        assert_eq!(
            surfaces
                .evidence_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(
            surfaces
                .head_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        let state_after_second = db.cache_gc_topology_state(cache.id).await.unwrap().unwrap();
        assert_eq!(state_after_second.epoch, state_after_first.epoch);
        assert_eq!(
            state_after_second.inventory_generation,
            state_after_first.inventory_generation + 1
        );

        // Adding a new store path observes and HEAD-confirms only the 2 new
        // objects, while bumping cache_gc_state.epoch.
        for (key, value) in make_store_path_pair(2, Some("ver-2")) {
            surfaces.objects.lock().unwrap().insert(key, value);
        }
        let third = rescan_cache(&db, &surfaces, &cache).await.unwrap();
        assert_eq!(
            third,
            RescanStats {
                added: 1,
                removed: 0,
                unchanged: 1
            }
        );
        assert_eq!(
            surfaces
                .evidence_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            4
        );
        assert_eq!(
            surfaces
                .head_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            4
        );
        let state_after_third = db.cache_gc_topology_state(cache.id).await.unwrap().unwrap();
        assert_eq!(state_after_third.epoch, state_after_second.epoch + 1);
    }

    #[tokio::test]
    async fn rescan_cache_bounded_paginates_across_invocations_and_prunes_stale() {
        let (db, cache) = setup_rescan_cache_fixture().await;
        let mut objects = BTreeMap::new();
        for index in 1..=10 {
            for (key, value) in make_store_path_pair(index, Some("v1")) {
                objects.insert(key, value);
            }
        }
        let surfaces = CountingCacheSurfaces::new(objects);
        let budget = RescanCacheBudget {
            max_pages: 1,
            page_size: 4,
            max_objects: 4,
        };

        let mut cursor: Option<String> = None;
        let mut passes = 0_usize;
        let mut saved_stale: Option<RescanCacheContinuation> = None;
        let final_stats = loop {
            passes += 1;
            let decoded = cursor
                .as_deref()
                .map(RescanCacheContinuation::decode)
                .transpose()
                .unwrap();
            match rescan_cache_bounded(&db, &surfaces, &cache, decoded.as_ref(), budget)
                .await
                .unwrap()
            {
                RescanCacheProgress::Continue(next) => {
                    if saved_stale.is_none() {
                        saved_stale = Some(next.clone());
                    }
                    let encoded = next.encode().unwrap();
                    assert!(encoded.len() <= MAX_RESCAN_CONTINUATION_BYTES);
                    cursor = Some(encoded);
                }
                RescanCacheProgress::Complete(stats) => break stats,
                RescanCacheProgress::Stale => panic!("active continuation became stale"),
            }
        };

        assert!(passes >= 5, "expected multi-pass pagination, got {passes}");
        assert_eq!(
            final_stats,
            RescanStats {
                added: 10,
                removed: 0,
                unchanged: 0
            }
        );

        // Replaying an earlier continuation after publication returns Stale.
        assert_eq!(
            rescan_cache_bounded(&db, &surfaces, &cache, saved_stale.as_ref(), budget)
                .await
                .unwrap(),
            RescanCacheProgress::Stale
        );

        // A second bounded rescan finds zero changes, reuses every object, and
        // preserves cache_gc_state.epoch.
        let epoch_before = db
            .cache_gc_topology_state(cache.id)
            .await
            .unwrap()
            .unwrap()
            .epoch;
        let head_calls_before = surfaces
            .head_calls
            .load(std::sync::atomic::Ordering::SeqCst);
        let evidence_calls_before = surfaces
            .evidence_calls
            .load(std::sync::atomic::Ordering::SeqCst);

        let mut cursor2: Option<String> = None;
        let noop_stats = loop {
            let decoded = cursor2
                .as_deref()
                .map(RescanCacheContinuation::decode)
                .transpose()
                .unwrap();
            match rescan_cache_bounded(&db, &surfaces, &cache, decoded.as_ref(), budget)
                .await
                .unwrap()
            {
                RescanCacheProgress::Continue(next) => {
                    cursor2 = Some(next.encode().unwrap());
                }
                RescanCacheProgress::Complete(stats) => break stats,
                RescanCacheProgress::Stale => panic!("second bounded scan became stale"),
            }
        };
        assert_eq!(
            noop_stats,
            RescanStats {
                added: 0,
                removed: 0,
                unchanged: 10
            }
        );
        assert_eq!(
            surfaces
                .head_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            head_calls_before
        );
        assert_eq!(
            surfaces
                .evidence_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            evidence_calls_before
        );
        assert_eq!(
            db.cache_gc_topology_state(cache.id)
                .await
                .unwrap()
                .unwrap()
                .epoch,
            epoch_before
        );
    }
}
