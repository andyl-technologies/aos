//! Fetch → verify → load → index orchestration.
//!
//! [`index_registry`] re-walks one registry surface exactly as an `apm`
//! client would and replaces its rebuildable index atomically:
//!
//! 1. Fetch `HEAD` + `info/refs`; the default channel's frontier commit
//!    supplies authenticated roster evolution, never draft package rows.
//! 2. Read the commit loose object; with `require_signatures`, verify its
//!    `gpgsig` SSH signature against the registry's pinned trust anchors
//!    (fail closed — an unverifiable surface is never displayed as fresh).
//! 3. Load the committed tree (`registry.toml`, `keys.toml`, packages,
//!    closures) and extend the trusted set with the verified roster's
//!    active keys, mirroring `apm`'s in-band rotation semantics.
//! 4. Verify every release tag (signature + name binding), rejecting an
//!    advertisement above [`MAX_RELEASE_TAGS`], validate any signed container
//!    sidecar against exact OCI catalog and placement evidence, and probe each
//!    release's per-release `objects/info/packs` for pack presence.
//! 5. Resolve released channel frontier branches through all 256 signed
//!    partitions. Project the default channel's released tree into the public
//!    catalog; authoring branches never supply public package rows.
//! 6. Enforce the anti-rollback floor: a channel whose frontier dropped
//!    below the highest frontier ever indexed is rejected.
//! 7. Write the snapshot and webhook event intents in one transaction, then
//!    raise the floors.
//!
//! Failures are classified by [`index_and_record`]: transport-level fetch
//! failures mark the index *stale* (surface unreachable, last good index
//! kept), anything else marks it *failed* (surface invalid).
//!
//! # One indexer, both shells
//!
//! This module is the single canonical indexer. It is pure logic over the
//! [`SurfaceFetch`] read port and the core
//! [`Database`] write side — no async runtime, filesystem,
//! or HTTP client of its own — so it compiles to `wasm32-unknown-unknown` and
//! runs identically on the native hub (over a `LocalFsFetch`/`HttpFetch`) and in
//! the Cloudflare Worker's Cron job (over an `R2SurfaceFetch`). The accept/reject
//! channel-partition decisions and the anti-rollback floor checks and updates
//! live in the shared indexer implementation; both shells share
//! exactly these rules, so the Worker's eventual index is byte-identical to the
//! native hub's.

#[cfg(test)]
mod canonical_images_tests;
#[cfg(test)]
mod catalog_tests;
mod channels;
mod container;
mod images;
pub mod load;
pub mod native_documentation;
mod pipeline;
mod release_catalog;
mod releases;
mod scrub;
pub(crate) mod staging;
mod staging_cache;
#[cfg(test)]
mod tests;
mod tree_diff;
#[cfg(test)]
mod tree_diff_tests;

pub use self::scrub::{
    StorageScrubAnomaly, StorageScrubAnomalyKind, StorageScrubReport, audit_registry_storage,
};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use tracing::Instrument as _;

use crate::fetch::SurfaceFetch;
use aos_hub_db::db::Database;
use aos_hub_db::db::RegistryRecord;

use self::channels::{append_signing_usage_key, validate_ref_cardinality};
use self::images::verify_system_image_object;
use self::pipeline::index_registry_inner;

/// Maximum branches (channels) processed per index run.
///
/// A hostile or runaway surface advertising thousands of branches would
/// otherwise cost 256 partition fetches each; larger advertisements fail
/// closed rather than publishing incomplete retention inputs.
pub const MAX_BRANCHES: usize = 64;

/// Maximum release tags processed per index run.
///
/// Larger advertisements fail closed rather than publishing incomplete
/// retention inputs.
pub const MAX_RELEASE_TAGS: usize = 1024;

/// Maximum concurrent channel-partition reads during one index pass.
///
/// Each channel has exactly 256 independent signed partitions. Bounded fanout
/// avoids making a complete channel cost hundreds of serial object-store round
/// trips while remaining below Worker subrequest and memory limits.
const CHANNEL_FETCH_CONCURRENCY: usize = 32;

/// Current index schema generation stored in
/// `registry_index.documentation_projection_generation`.
///
/// Incremental Git-tree diffing is only attempted when the existing
/// `registry_index` row matches this schema version; any mismatch forces a
/// full tree walk so new projection columns are always populated completely.
pub const CURRENT_INDEX_SCHEMA_VERSION: i64 = 1;

/// Execution options controlling one registry index pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexOptions {
    /// Bypass incremental Git-tree diffing and walk the complete target tree.
    pub force_full_reindex: bool,
    /// When `true`, a best-effort periodic tick skips cleanly (`pending = true`)
    /// if another replica currently holds the cross-replica
    /// `registry_index_build_heads` lease. Explicit, post-publish, queued
    /// `Job::Reindex`, and CLI callers leave this `false` so contention surfaces
    /// [`IndexBuildLeaseBusy`] rather than silently dropping a required reindex.
    pub skip_if_lease_busy: bool,
    /// When `true`, treat this pass as a periodic/background refresh: if the
    /// registry is already `fresh` at the exact current advertised commit and
    /// hits a transient transport, storage-work, timeout, or busy error, keep
    /// the healthy live browse projection (`fresh`) intact instead of flipping
    /// `registry_index.state` to `failed` or `stale`.
    ///
    /// Real cryptographic/integrity mismatches (wrong SHA-256, invalid
    /// signature, missing required object), new-commit indexing failures,
    /// `force_full_reindex`, and `scrub_storage` still fail closed.
    pub preserve_fresh_on_transient_error: bool,
    /// When `true`, explicitly scrub physical object storage against the
    /// committed catalog (bypassing incremental reuse and SQL
    /// `registry_publication_objects` short-circuiting) to detect out-of-band
    /// storage drift or corruption and fail closed.
    pub scrub_storage: bool,
}

/// Returned when another replica currently holds the active cross-replica
/// `registry_index_build_heads` lease and the caller did not set
/// [`IndexOptions::skip_if_lease_busy`].
#[derive(Debug, thiserror::Error)]
#[error("registry index build lease is currently held by another replica")]
pub struct IndexBuildLeaseBusy;

/// Outcome of one indexing run.
#[derive(Debug)]
pub struct IndexOutcome {
    /// The commit the index was built from.
    pub commit: String,
    /// Number of packages indexed.
    pub packages: usize,
    /// Number of verified releases.
    pub releases: usize,
    /// Number of channels resolved.
    pub channels: usize,
    /// Whether this run took the incremental channel-refresh fast path
    /// (unchanged `info/refs`; only channel partitions re-verified).
    pub incremental: bool,
    /// Whether the registry has no readable surface yet (no `info/refs`, or a
    /// transiently-unavailable backend): a freshly-created registry, or one whose
    /// object store is briefly erroring. A pending run indexes nothing and raises
    /// no events; it is recorded as the benign `pending` state, never `failed`.
    pub pending: bool,
}

/// The [`IndexOutcome`] for a run that indexed nothing because the surface is
/// not (yet) readable — a registry with no published `info/refs`, or one whose
/// backend is transiently unavailable.
fn pending_outcome() -> IndexOutcome {
    IndexOutcome {
        commit: String::new(),
        packages: 0,
        releases: 0,
        channels: 0,
        incremental: false,
        pending: true,
    }
}

/// The [`IndexOutcome`] for a run that *successfully* indexed an empty registry
/// — no surface published yet, so nothing to index, and the run is complete.
///
/// Shaped like [`pending_outcome`] (it indexed nothing, so it raises no
/// `index.completed`/`release.published` events), but it is recorded as the
/// terminal `empty` state rather than `pending`: it is done, not awaiting a
/// retry.
fn empty_outcome() -> IndexOutcome {
    IndexOutcome {
        commit: String::new(),
        packages: 0,
        releases: 0,
        channels: 0,
        incremental: false,
        pending: false,
    }
}

/// Reports whether `err` is a *transient* surface-backend error the platform
/// asks callers to retry, rather than a permanent failure.
///
/// The motivating case is Cloudflare R2 error **10001** ("We encountered an
/// internal error. Please try again."), which the Worker's R2 binding can return
/// for a `get` — including, on some buckets, for an object that is merely absent.
/// Such an error must never be recorded as a permanent `failed` index state (it
/// would leave the registry stuck showing "index failed" until a manual
/// re-index); the indexer treats it like an unavailable surface and retries on
/// the next pass. The match is on the error message because the backend error
/// crosses the [`SurfaceFetch`] boundary as an opaque `anyhow` error.
fn is_transient_backend_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("(10001)") || msg.contains("Please try again") || msg.contains("please try again")
}

/// Reports whether `err` is a retryable transport, timeout, overload, or
/// storage-work error rather than a cryptographic, schema, security, or
/// missing-object integrity failure.
///
/// Missing required objects (`"is unavailable"`, `"is missing"`, `"is absent"`),
/// truncated/corrupt payloads (`UnexpectedEof`), hash mismatches, signature
/// failures, symlink/path-escape errors, size-cap violations, and permanent
/// HTTP 4xx errors always return `false` so fail-closed integrity and security
/// checks are never suppressed.
pub(super) fn is_transient_index_error(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<IndexBuildLeaseBusy>().is_some() {
        return true;
    }

    let lower = format!("{err:#}").to_ascii_lowercase();
    // Evaluate permanent integrity, security, and client/policy error classes
    // first so they can never be reclassified as transient by a wrapper error.
    if [
        "mismatch",
        "corrupt",
        "invalid signature",
        "disagrees",
        "conflicts with",
        "changed after publication",
        "changed while",
        "escapes",
        "exceeds the",
        "-byte cap",
        "unsupported scheme",
        "not valid",
        "http 400",
        "http 401",
        "http 403",
        "http 404",
        "http 410",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return false;
    }

    if aos_hub_model::url_guard::is_fetch_error(err) || is_transient_backend_error(err) {
        return true;
    }

    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::BrokenPipe
            )
        {
            return true;
        }
    }

    [
        "sending storage work plan",
        "timed out",
        "timeout",
        "http 408",
        "http 429",
        "http 500",
        "http 502",
        "http 503",
        "http 504",
        "http 520",
        "http 522",
        "http 524",
        "too many requests",
        "bad gateway",
        "service unavailable",
        "gateway timeout",
        "temporarily unavailable",
        "connection refused",
        "connection reset",
        "connection closed",
        "broken pipe",
        "channel closed",
        "worker is busy",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Index one registered registry, recording failure state on error.
///
/// This is the entry point callers should use: it wraps [`index_registry`]
/// so that any failure is persisted as the registry's index state instead
/// of being lost with the returned error. Transport-level fetch failures
/// (classified via [`aos_hub_model::url_guard::is_fetch_error`]) mark the index
/// `stale`; everything else marks it `failed`.
///
/// # Errors
///
/// Returns the indexing error after recording it.
pub async fn index_and_record(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
) -> Result<IndexOutcome> {
    index_and_record_from_placement(db, fetch, registry, None).await
}

/// Indexes a registry from one known placement and records the resulting state.
///
/// # Errors
///
/// Returns the indexing error after recording it.
pub async fn index_and_record_from_placement(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
) -> Result<IndexOutcome> {
    index_and_record_with_build_owner(db, fetch, registry, indexed_placement_id, None).await
}

/// Indexes a registry from one known placement under an optional active
/// `registry_index_build_heads` lease `(build_id, owner_token)` (`PUB-I1`) and
/// records the resulting state.
///
/// # Errors
///
/// Returns the indexing error after recording it.
pub async fn index_and_record_with_build_owner(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
) -> Result<IndexOutcome> {
    index_and_record_with_options(
        db,
        fetch,
        registry,
        indexed_placement_id,
        build_owner,
        IndexOptions::default(),
    )
    .await
}

/// Indexes a registry from one known placement with explicit [`IndexOptions`]
/// and records the resulting state.
///
/// Cross-replica lease contention ([`IndexBuildLeaseBusy`]) is propagated to
/// the caller without regressing a healthy index to `failed` or failing open
/// index jobs.
///
/// # Errors
///
/// Returns the indexing error after recording failure state (except for
/// retryable [`IndexBuildLeaseBusy`] contention).
pub async fn index_and_record_with_options(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
    options: IndexOptions,
) -> Result<IndexOutcome> {
    if db.registry_has_active_publication(registry.id).await? {
        return Ok(pending_outcome());
    }
    let starting_status = db.index_status(registry.id).await?;
    let starting_generation = starting_status
        .as_ref()
        .map_or(0, |status| status.generation);
    let starting_publication_id = db
        .registry_publication_state(registry.id)
        .await?
        .and_then(|state| state.current_publication_id);
    let mut observed_commit = None;
    match index_registry_with_options_observed(
        db,
        fetch,
        registry,
        indexed_placement_id,
        build_owner,
        options,
        &mut observed_commit,
    )
    .await
    {
        Ok(outcome) => {
            if !outcome.pending {
                let commit = (!outcome.commit.is_empty()).then_some(outcome.commit.as_str());
                let _ = db
                    .settle_open_registry_index_jobs_succeeded(
                        registry.id,
                        starting_publication_id.as_deref(),
                        commit,
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .await;
            }
            Ok(outcome)
        }
        Err(err) => {
            if err.downcast_ref::<IndexBuildLeaseBusy>().is_some() {
                return Err(err);
            }
            let was_fresh = starting_status.as_ref().is_some_and(|status| {
                status.state == "fresh" && status.last_indexed_commit.is_some()
            });
            let commit_unchanged = observed_commit.is_none()
                || observed_commit.as_deref()
                    == starting_status
                        .as_ref()
                        .and_then(|status| status.last_indexed_commit.as_deref());
            if options.preserve_fresh_on_transient_error
                && !options.force_full_reindex
                && !options.scrub_storage
                && was_fresh
                && commit_unchanged
                && is_transient_index_error(&err)
            {
                tracing::warn!(
                    registry_id = registry.id,
                    slug = %registry.slug,
                    commit = ?starting_status.as_ref().and_then(|status| status.last_indexed_commit.as_deref()),
                    preserved_state = "fresh",
                    error = %format!("{err:#}"),
                    "preserving fresh registry index across transient periodic re-check error"
                );
                return Err(err);
            }
            let detail = format!("{err:#}");
            if aos_hub_model::url_guard::is_fetch_error(&err) {
                db.mark_index_stale(registry.id, &detail).await?;
            } else {
                db.mark_index_failed_if_generation(registry.id, starting_generation, &detail)
                    .await?;
            }
            let _ = db
                .settle_open_registry_index_jobs_failed(
                    registry.id,
                    starting_publication_id.as_deref(),
                    &detail,
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await;
            Err(err)
        }
    }
}

/// Reconciles one replica against the already-published signed registry generation.
///
/// This path never mutates global package, release, channel, event, or index
/// visibility. It first proves that the replica advertises the exact indexed
/// refs digest, then re-hashes every signed image root from that placement and
/// records only placement-local presence evidence.
///
/// # Errors
///
/// Returns an error when the replica does not match the published generation,
/// an image object is unavailable or corrupt, or persistence fails.
pub async fn reconcile_registry_replica(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    placement_id: i64,
) -> Result<usize> {
    let expected_refs = db
        .refs_digest(registry.id)
        .await?
        .context("registry has no published refs digest")?;
    let refs = fetch
        .fetch("info/refs")
        .await?
        .context("replica has no info/refs")?;
    let observed_refs = hex::encode(Sha256::digest(&refs));
    anyhow::ensure!(
        observed_refs == expected_refs,
        "replica refs do not match the published registry generation"
    );

    let mut leases = Vec::new();
    let outcome = async {
        let roots = db.list_system_image_roots(registry.id).await?;
        let mut objects = Vec::with_capacity(roots.len());
        for (object_key, sha256, byte_size) in roots {
            objects.push(
                verify_system_image_object(fetch, object_key, sha256, byte_size, &mut leases)
                    .await?,
            );
        }
        if !objects.is_empty() {
            db.record_registry_image_presence(
                registry.id,
                placement_id,
                &objects,
                aos_hub_model::clock::now_unix_secs(),
            )
            .await?;
        }
        Ok::<usize, anyhow::Error>(objects.len())
    }
    .await;
    let release = db.release_image_snapshot_leases(&leases).await;
    match (outcome, release) {
        (Ok(count), Ok(())) => Ok(count),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error.context("releasing replica snapshot leases")),
    }
}

/// Index one registered registry surface into the database.
///
/// # Errors
///
/// Returns an error when the surface is unreachable, malformed, would
/// roll a channel back below its recorded floor, or — with
/// `require_signatures` — fails any signature or name-binding check.
pub async fn index_registry(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
) -> Result<IndexOutcome> {
    index_registry_with_build_owner(db, fetch, registry, indexed_placement_id, None).await
}

/// Indexes one registry under an optional active `registry_index_build_heads`
/// lease `(build_id, owner_token)` (`PUB-I1`), pinning installation to both
/// the pre-fetch `registry_index.generation` and
/// `registry_publication_state.current_publication_id`.
///
/// # Errors
///
/// Returns an error if surface reads, signature/tree verification, build-owner
/// fencing, publication-head pinning, or persistence fail.
pub async fn index_registry_with_build_owner(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
) -> Result<IndexOutcome> {
    index_registry_with_options(
        db,
        fetch,
        registry,
        indexed_placement_id,
        build_owner,
        IndexOptions::default(),
    )
    .await
}

/// Default cross-replica lease duration for unowned `registry_index_build_heads`
/// claims acquired by [`index_registry_with_options`].
///
/// Keeping the lease window at 5 minutes bounds crash recovery when a replica
/// dies mid-build; healthy long-running native builds stay fenced by renewing
/// the lease every [`INDEX_BUILD_LEASE_RENEW_INTERVAL_SECONDS`].
const INDEX_BUILD_LEASE_SECONDS: i64 = 300;

/// Periodic heartbeat renewal interval for auto-claimed
/// `registry_index_build_heads` leases on native targets.
///
/// Runs well below [`INDEX_BUILD_LEASE_SECONDS`] (300 s) to provide multiple
/// renewal opportunities before expiry during cold legacy reindexes while
/// keeping crash recovery fail-closed at 5 minutes.
#[cfg(not(target_arch = "wasm32"))]
const INDEX_BUILD_LEASE_RENEW_INTERVAL_SECONDS: u64 = 60;

/// Deterministic drop guard for the background `registry_index_build_heads`
/// lease renewal task.
///
/// Aborts the spawned Tokio task immediately on drop (normal completion,
/// error, cancellation, or panic) so renewal loops never leak past an index
/// pass.
#[cfg(not(target_arch = "wasm32"))]
struct IndexBuildLeaseHeartbeatGuard {
    handle: tokio::task::JoinHandle<()>,
}

#[cfg(not(target_arch = "wasm32"))]
impl IndexBuildLeaseHeartbeatGuard {
    fn spawn(
        db: &Database,
        registry_id: i64,
        build_id: String,
        owner_token: String,
        lease_seconds: i64,
        renew_interval: std::time::Duration,
    ) -> Self {
        let renewer = db.registry_index_build_lease_renewer();
        let span = tracing::Span::current();
        let handle = tokio::spawn(
            async move {
                let mut interval = tokio::time::interval(renew_interval);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // `tokio::time::interval` fires immediately on the first tick;
                // consume it so the first renewal occurs after `renew_interval`.
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let now = aos_hub_model::clock::now_unix_secs();
                    match renewer
                        .renew(registry_id, &build_id, &owner_token, now, lease_seconds)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                registry_id,
                                build_id = %build_id,
                                "registry index build lease was lost or finished; stopping lease heartbeat"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(
                                registry_id,
                                build_id = %build_id,
                                error = %format!("{err:#}"),
                                "renewing registry index build lease failed; retrying on next tick"
                            );
                        }
                    }
                }
            }
            .instrument(span),
        );
        Self { handle }
    }

    #[cfg(test)]
    fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for IndexBuildLeaseHeartbeatGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Indexes one registry with explicit [`IndexOptions`] (for example, forcing a
/// full tree walk instead of incremental Git-tree diffing).
///
/// Concurrent runs targeting the same `(registry_id, indexed_placement_id)` on
/// the same [`Database`] handle serialize through an in-process single-flight
/// gate and coalesce duplicate triggers whose surface `info/refs` has not
/// advanced. When `build_owner` is `None`, the leader also acquires a
/// cross-process `registry_index_build_heads` lease so multi-replica Native
/// deployments do not execute overlapping walks against the same registry, and
/// on non-wasm32 targets keeps that lease alive with a scoped background
/// heartbeat while preserving the 300 s crash-recovery timeout. (Cloudflare
/// Worker queue jobs supply an explicit `build_owner` under a 900 s
/// isolate-bounded lease.)
///
/// # Errors
///
/// Returns an error if surface reads, signature/tree verification, build-owner
/// fencing, publication-head pinning, or persistence fail.
pub async fn index_registry_with_options(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
    options: IndexOptions,
) -> Result<IndexOutcome> {
    let mut observed_commit = None;
    index_registry_with_options_observed(
        db,
        fetch,
        registry,
        indexed_placement_id,
        build_owner,
        options,
        &mut observed_commit,
    )
    .await
}

async fn index_registry_with_options_observed(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
    options: IndexOptions,
    observed_commit: &mut Option<String>,
) -> Result<IndexOutcome> {
    let span = tracing::info_span!(
        "registry_index",
        index_run = %uuid::Uuid::new_v4().simple(),
        registry_id = registry.id,
        placement_id = ?indexed_placement_id,
        force_full_reindex = options.force_full_reindex,
        scrub_storage = options.scrub_storage,
    );
    async {
        let mut run_guard = db
            .acquire_index_run_guard(registry.id, indexed_placement_id)
            .await?;

        if run_guard.waited_behind_active()
            && !options.force_full_reindex
            && !options.scrub_storage
            && build_owner.is_none()
            && let Some(done) = run_guard.last_completed().cloned()
            && let Some(coalesced) =
                try_coalesce_completed_run(db, registry.id, run_guard.entered_seq(), &done).await?
        {
            tracing::info!(
                coalesced = true,
                commit = %coalesced.commit,
                "coalesced duplicate concurrent registry index run"
            );
            return Ok(coalesced);
        }

        // Claim a cross-replica DB build lease when the caller has not already
        // claimed one (e.g. Worker queue jobs pass an explicit `build_owner`).
        let owned_claim = if build_owner.is_none() && db.index_status(registry.id).await?.is_some()
        {
            let build_id = uuid::Uuid::new_v4().simple().to_string();
            let now = aos_hub_model::clock::now_unix_secs();
            match db
                .claim_registry_index_build(registry.id, &build_id, now, INDEX_BUILD_LEASE_SECONDS)
                .await?
            {
                aos_hub_db::db::RegistryIndexBuildClaim::Acquired {
                    owner_token,
                    base_generation,
                    target_generation,
                } => Some((build_id, owner_token, base_generation, target_generation)),
                aos_hub_db::db::RegistryIndexBuildClaim::Busy => {
                    if options.skip_if_lease_busy
                        && !options.force_full_reindex
                        && !options.scrub_storage
                    {
                        tracing::info!(
                            "skipping best-effort registry index run: another replica holds build lease"
                        );
                        return Ok(pending_outcome());
                    }
                    return Err(IndexBuildLeaseBusy.into());
                }
                aos_hub_db::db::RegistryIndexBuildClaim::AlreadyFinished => {
                    return Ok(pending_outcome());
                }
            }
        } else {
            None
        };

        let effective_owner = match (&build_owner, &owned_claim) {
            (Some(owner), _) => Some(*owner),
            (None, Some((build_id, owner_token, _, _))) => {
                Some((build_id.as_str(), owner_token.as_str()))
            }
            (None, None) => None,
        };

        #[cfg(not(target_arch = "wasm32"))]
        let heartbeat_guard = owned_claim.as_ref().map(|(build_id, owner_token, _, _)| {
            IndexBuildLeaseHeartbeatGuard::spawn(
                db,
                registry.id,
                build_id.clone(),
                owner_token.clone(),
                INDEX_BUILD_LEASE_SECONDS,
                std::time::Duration::from_secs(INDEX_BUILD_LEASE_RENEW_INTERVAL_SECONDS),
            )
        });

        let fetch_started_seq = run_guard.mark_fetch_started();
        let outcome = index_registry_with_leases(
            db,
            fetch,
            registry,
            indexed_placement_id,
            effective_owner,
            options,
            observed_commit,
        )
        .await;

        // Abort the heartbeat before transitioning the build head to its
        // terminal state so a late tick cannot emit a spurious lease-lost
        // warning after work completes.
        #[cfg(not(target_arch = "wasm32"))]
        drop(heartbeat_guard);

        match (&outcome, &owned_claim) {
            (Ok(_), Some((build_id, owner_token, base_generation, target_generation))) => {
                let now = aos_hub_model::clock::now_unix_secs();
                match db.index_status(registry.id).await {
                    Ok(Some(status)) => {
                        let complete_res = db
                            .complete_registry_index_build(
                                registry.id,
                                build_id,
                                owner_token,
                                *base_generation,
                                *target_generation,
                                status.generation,
                                status.content_digest.as_deref(),
                                now,
                            )
                            .await;
                        if let Err(error) = complete_res {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "completing auto-claimed registry index build lease failed; releasing"
                            );
                            let _ = db
                                .fail_registry_index_build(
                                    registry.id,
                                    build_id,
                                    owner_token,
                                    "index build lease completion mismatch",
                                    now,
                                )
                                .await;
                        }
                    }
                    Ok(None) => {
                        tracing::warn!(
                            "auto-claimed registry index build completed without an index status row; releasing lease"
                        );
                        let _ = db
                            .fail_registry_index_build(
                                registry.id,
                                build_id,
                                owner_token,
                                "index status row absent after run",
                                now,
                            )
                            .await;
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "reading index status after run failed; releasing auto-claimed build lease"
                        );
                        let _ = db
                            .fail_registry_index_build(
                                registry.id,
                                build_id,
                                owner_token,
                                "index status lookup failed during lease completion",
                                now,
                            )
                            .await;
                    }
                }
            }
            (Err(err), Some((build_id, owner_token, _, _))) => {
                let detail = format!("{err:#}");
                let truncated: String = detail.chars().take(4_096).collect();
                let message = if truncated.is_empty() {
                    "registry index run failed".to_owned()
                } else {
                    truncated
                };
                let _ = db
                    .fail_registry_index_build(
                        registry.id,
                        build_id,
                        owner_token,
                        &message,
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .await;
            }
            _ => {}
        }

        match &outcome {
            Ok(result) if !result.pending && !result.commit.is_empty() => {
                if let Ok(Some(refs_digest)) = db.refs_digest(registry.id).await {
                    let generation = db
                        .index_status(registry.id)
                        .await
                        .ok()
                        .flatten()
                        .map(|status| status.generation);
                    run_guard.record_completed(aos_hub_db::db::CompletedIndexRun {
                        fetch_started_seq,
                        refs_digest,
                        generation,
                        commit: result.commit.clone(),
                        packages: result.packages,
                        releases: result.releases,
                        channels: result.channels,
                    });
                }
            }
            Ok(_) => {}
            Err(_) => {
                run_guard.clear_completed();
            }
        }

        tracing::info!(success = outcome.is_ok(), "registry index run completed");
        outcome
    }
    .instrument(span)
    .await
}

async fn try_coalesce_completed_run(
    db: &Database,
    registry_id: i64,
    entered_seq: u64,
    done: &aos_hub_db::db::CompletedIndexRun,
) -> Result<Option<IndexOutcome>> {
    // Only coalesce when the waiting follower entered strictly *before* the
    // leader began reading any surface state. A follower that arrived after
    // `fetch_started_seq` may reflect a channel-partition rollout, image or
    // container revalidation, or publication-head update that does not change
    // `info/refs`, so it must run its own pass.
    if entered_seq >= done.fetch_started_seq {
        return Ok(None);
    }

    let current_generation = db
        .index_status(registry_id)
        .await?
        .map(|status| status.generation);
    if current_generation != done.generation {
        return Ok(None);
    }

    Ok(Some(IndexOutcome {
        commit: done.commit.clone(),
        packages: done.packages,
        releases: done.releases,
        channels: done.channels,
        incremental: true,
        pending: false,
    }))
}

// Temporary image verification leases must be released on every terminal walk.
async fn index_registry_with_leases(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
    options: IndexOptions,
    observed_commit: &mut Option<String>,
) -> Result<IndexOutcome> {
    let mut snapshot_leases = Vec::new();
    let outcome = index_registry_inner(
        db,
        fetch,
        registry,
        indexed_placement_id,
        build_owner,
        options,
        observed_commit,
        &mut snapshot_leases,
    )
    .await;
    let release = db.release_image_snapshot_leases(&snapshot_leases).await;
    match (outcome, release) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error.context("releasing image snapshot index leases")),
    }
}
