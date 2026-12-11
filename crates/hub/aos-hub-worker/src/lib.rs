//! The Cloudflare Workers runtime for the AOS registry hub.
//!
//! This crate is the Cloudflare Workers deployment of the registry hub —
//! `wasm32-unknown-unknown` via `workers-rs`, with a colocated-SQLite system of
//! record, R2 as zero-egress storage, KV for sessions, and Cron Triggers
//! driving the indexer. The native hub is a sync axum + tokio + rusqlite binary
//! that cannot compile to wasm32, so this is a **separate Worker crate**
//! implementing the Cloudflare deployment. It deliberately reuses the pure,
//! shared crates rather than porting the native hub:
//!
//! - [`aos_registry_format`] — the wasm-clean reader (objects, tags, refs,
//!   Ed25519 verification) the native hub indexer and `apm` already run, reused
//!   verbatim in the Cron indexer ([`indexer`]).
//! - [`aos_hub_service`] — the shared `Database` (schema `MIGRATIONS` + read
//!   queries) the native hub runs. Application requests execute in
//!   resource-affine Durable Objects over [`remotebackend`], while the
//!   authoritative `HubDb` owns checked transactions through
//!   [`sqldobackend`].
//! - The shared machine-object classification in [`aos_hub_model::keymap`] — re-exported
//!   through [`keymap`] for Worker object-key mapping.
//!
//! # Request and storage architecture
//!
//! The data layer is shared with the native hub
//! (`aos_hub_service::Database` over the [`sqldobackend`]), and the **entire
//! request surface is now served by the *same* shared `axum` router the native
//! hub's RPC path mounts** ([`aos_hub_service::connect::router`]) — bridged to
//! the Workers runtime by [`bridge`] over the Worker's
//! [`RpcService`](aos_hub_service::service) (SQLite-DO backend, R2 [`surface`]
//! provider, Durable-Object-backed rate limiter via [`coordinatorobj`]). One
//! router serves three surfaces:
//!
//! - the `aos.hub.v1` RPC surface (`POST
//!   /aos.hub.v1.{Service}/{Method}`) — the write/publish path,
//!   authentication (tokens/sessions/SSO/device-flow), private-registry access
//!   control, and IAM/config/webhook/publish RPCs;
//! - exact domain/IP endpoints and routes, resolved before delegating
//!   to the shared streaming
//!   [`registry_serve`](aos_hub_service::service::RpcService::registry_serve) and
//!   [`cache_serve`](aos_hub_service::service::RpcService::cache_serve) paths over
//!   the placement-aware R2 [`surface`] provider;
//! - the no-JS browse UI and JSON read API (the hub home `/`, the
//!   `/{slug}/-/…` pages, and `/{slug}/-/api/…`), served by
//!   [`aos_hub_service::web`] from the same `RpcService` read methods.
//!
//! All three are single-sourced with the native hub, so the Worker and the hub
//! cannot drift. The `connectrpc` server runtime cannot target wasm, which is
//! why the RPC transport is **Connect-JSON** (plain JSON over HTTP) over
//! ordinary `axum` handlers, with no `connectrpc` runtime on the registry path.
//!
//! Browser authentication and the management application shell are served by
//! the same shared router too: the Worker builds a
//! [`ConsoleDeps`](aos_hub_service::web::console::ConsoleDeps) over its console
//! ports ([`consoleports`]) and merges
//! [`console_router`](aos_hub_service::web::console::console_router) onto the
//! RPC/facade/browse router. The identical hermetic Leptos bundle performs all
//! resource reads and reviewed mutations through `aos.hub.v1` on both
//! runtimes. Registries whose canonical paths contain slashes are offered to
//! the shared nested dispatcher before delivery-route and facade routing.
//!
//! The outer `fetch` handler assigns public requests to deterministic control,
//! tenant, registry, or cache execution objects. Those objects bridge to the
//! shared router and make only short, seal-gated SQL calls to `HubDb`; they do
//! not copy relational state. SQL and administrative endpoints remain
//! pinned to `HubDb`; the seal-gated job endpoint uses the same outer execution
//! path as queue deliveries. The schema is migrated there on first use (no external
//! init step), and the root admin is bootstrapped over a seal-gated endpoint.
//! Cron and queue handlers run outside the database object and likewise keep
//! provider or network I/O outside its serialized request turn. See `README.md`
//! and `docs/engineering/hub/runtime.md`.
//!
//! # Module map
//!
//! Pure, native-testable (compile on every target):
//!
//! - [`keymap`] — R2 key mapping and the facade cache/content classification.
//!
//! The Cron indexer no longer carries a bespoke `Registry` row model or a
//! `indexlogic` rules module: it projects the core
//! [`RegistryRecord`](aos_hub_db::db::RegistryRecord) from the database and runs the
//! shared [`aos_hub_service::indexer`] (the partition target checks, the
//! channel anti-rollback floor, and the snapshot write all live there now), so
//! the Worker's Cron index is byte-identical to the native hub's.
//!
//! Worker glue (wasm32-only, gated behind `#[cfg(target_arch = "wasm32")]`):
//!
//! - `sqldobackend` — the [`aos_hub_db::backend::Backend`] over the `HubDb`
//!   Durable Object's colocated SQLite system of record.
//! - `handlers` — the Wrangler binding names.
//! - `indexer` — the queued reconciler: runs the shared
//!   [`aos_hub_service::indexer`] over each registry's R2 [`surface`] fetcher in
//!   the queue isolate while short SQL operations cross through `remotebackend`.
//! - `remotebackend` — the seal-gated SQL transport used by background jobs;
//!   checked batches remain atomic inside `HubDb`, while provider I/O does not
//!   occupy the database object's request turn.
//! - `requestshard` — deterministic public-request affinity and staged
//!   `off`/`read`/`on` cutover classification.
//! - `bridge` — the hand-rolled `worker`⇄`axum` bridge that runs the shared
//!   Connect-JSON router for the RPC surface directly over `workers-rs` + `tower`.
//! - `surface` — the R2-backed [`aos_hub_service::fetch::SurfaceProvider`]
//!   the shared git/facade read logic uses.
//! - `workerkv` — the Workers KV [`aos_hub_service::kv::KvStore`] for hot
//!   point-key state (sessions/tokens/config/routing), off the read path.
//! - `coordinatorobj` — the `CoordinatorObject` Durable Object and its
//!   `WorkerCoordinator` client: the strongly-consistent
//!   [`aos_hub_service::coordinator::Coordinator`] backing the rate limiter and the
//!   publish lease without a relational write.
//! - `consoleports` — the Worker's console ports: the logging mailer, the
//!   Fetch-API OIDC [`HttpClient`](aos_hub_service::web::console::ports::HttpClient),
//!   and the Cron-deferring [`Reindexer`](aos_hub_service::reindex::Reindexer)
//!   used after reviewed publication writes.
//!
//! # Build and deploy
//!
//! ```text
//! cargo build -p aos-hub-worker --target wasm32-unknown-unknown   # compile check
//! wrangler deploy                                                       # deploy (needs an account)
//! ```
//!
//! The native workspace build only compiles the pure modules; the Worker glue
//! is wasm-only, exactly like the sibling `aos-registry-web` crate, so adding
//! this crate to the workspace members never breaks the native build.

pub mod keymap;

#[cfg(all(any(target_arch = "wasm32", test), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod worker_jobs;

#[cfg(all(any(target_arch = "wasm32", test), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod cache_rescan;

#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod control_receipt;

#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod delivery_ingress;

// The method-agnostic nested-console bridge seam is compiled for the Worker
// and for native unit tests. Keeping the Workers request conversion outside
// this module makes the routing boundary testable without a JS runtime.
#[cfg(all(any(target_arch = "wasm32", test), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod bridge_dispatch;
#[cfg(all(any(target_arch = "wasm32", test), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod maintenance;

#[cfg(target_arch = "wasm32")]
mod authority_issuer_storage;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod binding_custody;
#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) mod upload_gate;
#[cfg(target_arch = "wasm32")]
pub mod bridge;
#[cfg(target_arch = "wasm32")]
pub mod consoleports;
#[cfg(all(any(target_arch = "wasm32", test), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod coordinator_protocol;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod coordinatorobj;
#[cfg(target_arch = "wasm32")]
pub(crate) mod direct_digest;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod direct_guard;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod direct_upload;
#[cfg(target_arch = "wasm32")]
mod oci_cleanup;
#[cfg(all(test, not(target_arch = "wasm32")))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[path = "oci_cleanup/permission.rs"]
mod oci_cleanup_permission_tests;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod oci_cleanup_state;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod oci_document_effect;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod oci_manifest_ingress;
#[cfg(target_arch = "wasm32")]
mod oci_projection;
#[cfg(test)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[path = "oci_projection/lifetime.rs"]
mod oci_projection_lifetime;
#[cfg(target_arch = "wasm32")]
mod oci_sdk_emulation;
#[cfg(target_arch = "wasm32")]
pub use direct_upload::HybridDirectUpload;
#[cfg(all(target_arch = "wasm32", feature = "do-e2e"))]
mod e2e_surface;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod edgeratelimit;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub mod external_object;
#[cfg(all(any(target_arch = "wasm32", test), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod frozen_surface_access;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod handlers;
#[cfg(target_arch = "wasm32")]
mod hybrid;
#[cfg(all(test, not(target_arch = "wasm32")))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[path = "external_object/request_capacity/progress.rs"]
mod provider_response_progress_tests;

#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod runtime_gate;

#[cfg(target_arch = "wasm32")]
mod mirror_live;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[path = "mirror_live/batch.rs"]
mod mirror_live_batch_tests;

#[cfg(target_arch = "wasm32")]
mod digest;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod documentation_projection;

#[cfg(target_arch = "wasm32")]
pub mod hybrid_authority;
#[cfg(target_arch = "wasm32")]
pub mod hybrid_authority_issuer;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_authority_issuer_clock;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_authority_issuer_deadline;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_authority_not_before;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_authority_state;
#[cfg(target_arch = "wasm32")]
pub mod hybrid_binding;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_frozen_cleanup;
#[cfg(target_arch = "wasm32")]
pub mod hybrid_object;
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_object_state;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod indexer;
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod tree_projection;
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod validated_cache;
// Pure (no `worker`/wasm dependency) DO-SQLite placeholder translation, so it
// is unit-tested on the native target too — see [`placeholder`].
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod hybrid_front;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod mirror_import;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub(crate) mod pitr;
#[cfg(feature = "worker-only")]
pub mod placeholder;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod private_namespace;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod r2_adapter;

#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod oci_inventory_plan;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
mod oci_inventory_surface;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
mod remotebackend;
#[cfg(feature = "worker-only")]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod remoteprotocol;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod requestshard;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod secretversions;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod sqldobackend;
#[cfg(target_arch = "wasm32")]
pub mod surface;
#[cfg(target_arch = "wasm32")]
pub mod tracinglog;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod workerkv;
#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
pub mod workerqueue;

/// Derives the stable identity of one registry's current index input.
///
/// Queue envelopes deliberately have unique operation IDs, but several publish
/// or maintenance events may request the same derived index. Fencing builds by
/// the configuration version, publication identity, and selected placement
/// coalesces those duplicates while still admitting a new build whenever an
/// input changes. The placement identity matters during topology cutover: the
/// same publication may become readable from a newly reconciled placement
/// after an earlier source returned an unchanged or stale surface.
/// The format domain also changes when an upgrade adds derived projections;
/// otherwise a finished build would bypass the indexer's completeness checks.
#[cfg(feature = "worker-only")]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn registry_index_build_id(
    registry_id: i64,
    registry_resource_version: i64,
    publication_id: Option<&str>,
    placement_id: i64,
) -> String {
    use sha2::{Digest as _, Sha256};

    let mut digest = Sha256::new();
    // Version 4 retries generations previously marked unchanged while an
    // active publication or unreadable surface actually deferred indexing.
    digest.update(b"aos-registry-index-build-v4\0");
    digest.update(registry_id.to_be_bytes());
    digest.update(registry_resource_version.to_be_bytes());
    digest.update(placement_id.to_be_bytes());
    match publication_id {
        Some(publication_id) => {
            digest.update([1]);
            digest.update(publication_id.as_bytes());
        }
        None => digest.update([0]),
    }
    hex::encode(digest.finalize())
}

/// Keeps deferred index runs retryable instead of recording a completed no-op.
#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
fn completed_index_outcome(
    outcome: aos_hub_service::indexer::IndexOutcome,
) -> anyhow::Result<aos_hub_service::indexer::IndexOutcome> {
    anyhow::ensure!(
        !outcome.pending,
        "registry index is deferred until publication and surface reads are ready"
    );
    Ok(outcome)
}

#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
fn oci_inventory_follow_up(
    envelope: &aos_hub_service::jobs::JobEnvelope,
    cursor: Option<String>,
) -> anyhow::Result<Option<aos_hub_service::jobs::JobEnvelope>> {
    cursor
        .map(|cursor| envelope.continued(aos_hub_service::jobs::Job::InventoryOciProviders, cursor))
        .transpose()
}

/// Follow-up topology passes one deletion wakeup may chain before the
/// operation waits for the next scheduled topology tick.
#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
const MAX_REGISTRY_DELETION_FOLLOW_UPS: u32 = 120;

/// Builds the next topology pass while a registry deletion can continue.
///
/// Deletion operations yield between bounded steps, such as a scheduled
/// placement scan or an inventory continuation. Each follow-up is a
/// deterministic child of its parent, and the chain is bounded so an
/// operation waiting on another collector falls back to the scheduled tick
/// instead of spinning the queue.
#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
fn registry_deletion_follow_up(
    envelope: &aos_hub_service::jobs::JobEnvelope,
    follow_up_due: bool,
) -> anyhow::Result<Option<aos_hub_service::jobs::JobEnvelope>> {
    let sequence = envelope
        .continuation
        .as_ref()
        .map_or(0, |continuation| continuation.sequence);
    if !follow_up_due || sequence >= MAX_REGISTRY_DELETION_FOLLOW_UPS {
        return Ok(None);
    }
    envelope
        .continued(
            aos_hub_service::jobs::Job::RunTopologyProbes,
            "registry-deletion".to_string(),
        )
        .map(Some)
}

#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
fn parse_oci_capability(value: Option<&str>) -> Option<bool> {
    match value {
        None | Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => None,
    }
}

#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
fn scheduled_maintenance_jobs(
    rollout: aos_hub_service::container_rollout::ContainerRollout,
) -> Vec<aos_hub_service::jobs::Job> {
    let mut jobs = vec![
        aos_hub_service::jobs::Job::RunTopologyProbes,
        aos_hub_service::jobs::Job::RecoverCacheWrites,
        aos_hub_service::jobs::Job::RecoverOciUploads,
        aos_hub_service::jobs::Job::RunCacheGc,
        aos_hub_service::jobs::Job::RebuildDirectory,
    ];
    if rollout.garbage_collection {
        jobs.extend([
            aos_hub_service::jobs::Job::InventoryOciProviders,
            aos_hub_service::jobs::Job::ProbeOciConditionalDeletes,
            aos_hub_service::jobs::Job::RunOciGc,
        ]);
    }
    jobs
}

/// Controls which requests the outer Worker may move onto execution shards.
#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestShardingMode {
    Off,
    ReadOnly,
    On,
}

#[cfg(all(any(test, target_arch = "wasm32"), feature = "worker-only"))]
impl RequestShardingMode {
    /// Returns whether a route with the given mutability may use a shard.
    fn allows(self, read_only: bool) -> bool {
        match self {
            Self::Off => false,
            Self::ReadOnly => read_only,
            Self::On => true,
        }
    }
}

#[cfg(all(test, feature = "worker-only"))]
mod index_build_identity_tests {
    use super::{
        MAX_REGISTRY_DELETION_FOLLOW_UPS, RequestShardingMode, completed_index_outcome,
        oci_inventory_follow_up, parse_oci_capability, registry_deletion_follow_up,
        registry_index_build_id, scheduled_maintenance_jobs,
    };

    #[test]
    fn pending_index_runs_are_retryable_but_empty_indexes_can_finish() {
        let outcome = |pending| aos_hub_service::indexer::IndexOutcome {
            commit: String::new(),
            packages: 0,
            releases: 0,
            channels: 0,
            incremental: false,
            pending,
        };

        assert!(completed_index_outcome(outcome(true)).is_err());
        assert!(completed_index_outcome(outcome(false)).is_ok());
    }

    #[test]
    fn deferred_index_upgrade_does_not_reuse_finished_v3_builds() {
        use sha2::{Digest as _, Sha256};

        let mut old = Sha256::new();
        old.update(b"aos-registry-index-build-v3\0");
        old.update(7_i64.to_be_bytes());
        old.update(3_i64.to_be_bytes());
        old.update(11_i64.to_be_bytes());
        old.update([1]);
        old.update(b"publication-a");

        assert_ne!(
            registry_index_build_id(7, 3, Some("publication-a"), 11),
            hex::encode(old.finalize())
        );
    }

    #[test]
    fn identity_coalesces_duplicates_and_tracks_every_input_version() {
        let original = registry_index_build_id(7, 3, Some("publication-a"), 11);
        assert_eq!(
            original,
            registry_index_build_id(7, 3, Some("publication-a"), 11)
        );
        assert_ne!(
            original,
            registry_index_build_id(7, 4, Some("publication-a"), 11)
        );
        assert_ne!(
            original,
            registry_index_build_id(7, 3, Some("publication-b"), 11)
        );
        assert_ne!(original, registry_index_build_id(7, 3, None, 11));
        assert_ne!(
            original,
            registry_index_build_id(7, 3, Some("publication-a"), 12)
        );
    }

    #[test]
    fn release_browser_upgrade_does_not_reuse_finished_v2_builds() {
        use sha2::{Digest as _, Sha256};

        let mut old = Sha256::new();
        old.update(b"aos-registry-index-build-v2\0");
        old.update(7_i64.to_be_bytes());
        old.update(3_i64.to_be_bytes());
        old.update(11_i64.to_be_bytes());
        old.update([1]);
        old.update(b"publication-a");

        assert_ne!(
            registry_index_build_id(7, 3, Some("publication-a"), 11),
            hex::encode(old.finalize())
        );
    }

    #[test]
    fn sharding_modes_preserve_the_read_only_cutover_for_oci_methods() {
        for method in ["GET", "HEAD"] {
            let route = crate::requestshard::classify_oci_repository(
                method,
                "registry-00000000000000000000000000000001",
                &aos_oci_types::RepositoryName::parse("team/aos").unwrap(),
            );
            assert!(!RequestShardingMode::Off.allows(route.read_only));
            assert!(RequestShardingMode::ReadOnly.allows(route.read_only));
            assert!(RequestShardingMode::On.allows(route.read_only));
        }

        for method in ["POST", "PATCH", "PUT", "DELETE"] {
            let route = crate::requestshard::classify_oci_repository(
                method,
                "registry-00000000000000000000000000000001",
                &aos_oci_types::RepositoryName::parse("team/aos").unwrap(),
            );
            assert!(!RequestShardingMode::Off.allows(route.read_only));
            assert!(!RequestShardingMode::ReadOnly.allows(route.read_only));
            assert!(RequestShardingMode::On.allows(route.read_only));
        }
    }

    #[test]
    fn worker_oci_defaults_enable_capabilities_but_reject_invalid_values() {
        assert_eq!(parse_oci_capability(None), Some(true));
        assert_eq!(parse_oci_capability(Some("true")), Some(true));
        assert_eq!(parse_oci_capability(Some("false")), Some(false));
        assert_eq!(parse_oci_capability(Some("invalid")), None);
        assert_eq!(parse_oci_capability(Some("")), None);
    }

    #[test]
    fn worker_maintenance_never_schedules_provider_gc_while_rollout_is_disabled() {
        use aos_hub_service::jobs::Job;

        let disabled = aos_hub_service::container_rollout::ContainerRollout::all_disabled();
        let disabled_jobs = scheduled_maintenance_jobs(disabled);
        assert!(!disabled_jobs.iter().any(|job| matches!(
            job,
            Job::InventoryOciProviders | Job::ProbeOciConditionalDeletes | Job::RunOciGc
        )));

        let enabled_jobs =
            scheduled_maintenance_jobs(aos_hub_service::container_rollout::ContainerRollout {
                garbage_collection: true,
                ..disabled
            });
        assert!(
            enabled_jobs
                .iter()
                .any(|job| matches!(job, Job::InventoryOciProviders))
        );
        assert!(
            enabled_jobs
                .iter()
                .any(|job| matches!(job, Job::ProbeOciConditionalDeletes))
        );
        assert!(enabled_jobs.iter().any(|job| matches!(job, Job::RunOciGc)));
    }

    #[test]
    fn registry_deletion_follow_ups_rerun_topology_passes_within_a_bound() {
        use aos_hub_service::jobs::Job;
        use aos_hub_service::jobs::JobEnvelope;

        let root = JobEnvelope::new(Job::RunTopologyProbes);
        assert!(registry_deletion_follow_up(&root, false).unwrap().is_none());

        let first = registry_deletion_follow_up(&root, true).unwrap().unwrap();
        let replay = registry_deletion_follow_up(&root, true).unwrap().unwrap();
        assert_eq!(
            first, replay,
            "a redelivered parent must not fork the chain"
        );
        assert_eq!(first.job, Job::RunTopologyProbes);
        assert_eq!(first.continuation.as_ref().unwrap().sequence, 1);

        let mut last = first;
        for _ in 1..MAX_REGISTRY_DELETION_FOLLOW_UPS {
            last = registry_deletion_follow_up(&last, true).unwrap().unwrap();
        }
        assert_eq!(
            last.continuation.as_ref().unwrap().sequence,
            MAX_REGISTRY_DELETION_FOLLOW_UPS
        );
        assert!(
            registry_deletion_follow_up(&last, true).unwrap().is_none(),
            "a waiting deletion falls back to the scheduled topology tick"
        );
    }

    #[test]
    fn inventory_continuations_are_deterministic_bounded_queue_children() {
        use aos_hub_service::jobs::Job;
        use aos_hub_service::jobs::JobEnvelope;

        let root = JobEnvelope::new(Job::InventoryOciProviders);
        let cursor = "oci-provider-inventory-v1:generation:claim".to_string();
        let first = oci_inventory_follow_up(&root, Some(cursor.clone()))
            .unwrap()
            .unwrap();
        let replay = oci_inventory_follow_up(&root, Some(cursor))
            .unwrap()
            .unwrap();
        assert_eq!(first, replay);
        assert_eq!(first.job, Job::InventoryOciProviders);
        assert_eq!(first.continuation.as_ref().unwrap().sequence, 1);
        assert!(oci_inventory_follow_up(&first, None).unwrap().is_none());

        let maximum = "x".repeat(2_048);
        assert!(oci_inventory_follow_up(&root, Some(maximum)).is_ok());
        let oversized = "x".repeat(2_049);
        assert!(oci_inventory_follow_up(&root, Some(oversized)).is_err());
    }
}

#[cfg(all(target_arch = "wasm32", feature = "worker-only"))]
mod entry;

#[cfg(all(target_arch = "wasm32", not(feature = "worker-only")))]
mod hybrid_entry;
