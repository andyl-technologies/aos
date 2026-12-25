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
mod catalog_tests;
mod channels;
mod container;
mod images;
pub mod load;
pub mod native_documentation;
mod pipeline;
mod releases;
pub(crate) mod staging;
mod staging_cache;
#[cfg(test)]
mod tests;
mod tree_diff;
#[cfg(test)]
mod tree_diff_tests;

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
}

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
    if db.registry_has_active_publication(registry.id).await? {
        return Ok(pending_outcome());
    }
    let starting_generation = db
        .index_status(registry.id)
        .await?
        .map_or(0, |status| status.generation);
    let starting_publication_id = db
        .registry_publication_state(registry.id)
        .await?
        .and_then(|state| state.current_publication_id);
    match index_registry_with_build_owner(db, fetch, registry, indexed_placement_id, build_owner)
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

/// Indexes one registry with explicit [`IndexOptions`] (for example, forcing a
/// full tree walk instead of incremental Git-tree diffing).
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
    let span = tracing::info_span!(
        "registry_index",
        index_run = %uuid::Uuid::new_v4().simple(),
        registry_id = registry.id,
        placement_id = ?indexed_placement_id,
        force_full_reindex = options.force_full_reindex,
    );
    async {
        let outcome = index_registry_with_leases(
            db,
            fetch,
            registry,
            indexed_placement_id,
            build_owner,
            options,
        )
        .await;
        tracing::info!(success = outcome.is_ok(), "registry index run completed");
        outcome
    }
    .instrument(span)
    .await
}

// Temporary image verification leases must be released on every terminal walk.
async fn index_registry_with_leases(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
    options: IndexOptions,
) -> Result<IndexOutcome> {
    let mut snapshot_leases = Vec::new();
    let outcome = index_registry_inner(
        db,
        fetch,
        registry,
        indexed_placement_id,
        build_owner,
        options,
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
