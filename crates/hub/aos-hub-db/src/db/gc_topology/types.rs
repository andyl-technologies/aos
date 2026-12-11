//! Record types, input structs, validators, and shared SQL builders for cache GC topology.

use anyhow::{Result, bail};
use sha2::{Digest as _, Sha256};

use crate::backend::{CheckedStatement, Statement};
use crate::value::Row;

/// Minimum interval between persisted access observations for one object.
pub(super) const ACCESS_OBSERVATION_DEBOUNCE_SECS: i64 = 3_600;
// Match the provider inventory freshness used by reviewed OCI deletion.
pub(super) const DELETE_CAPABILITY_MAX_AGE_SECS: i64 = 15 * 60;

/// One cache's concurrency fence for retention and garbage collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcStateRecord {
    /// Owning binary-cache database id.
    pub cache_id: i64,
    /// Single cache-wide mutation epoch.
    pub epoch: i64,
    /// Token of the mutation that most recently advanced `epoch`.
    pub epoch_owner_token: String,
    /// Root-set generation.
    pub root_generation: i64,
    /// Logical object-graph generation.
    pub object_graph_generation: i64,
    /// Last complete cache-wide placement inventory generation.
    pub inventory_generation: i64,
    /// Placement and policy topology generation.
    pub topology_generation: i64,
    /// Last complete immutable mark generation.
    pub current_mark_generation_id: Option<String>,
    /// Whether reviewed destructive apply is enabled.
    pub destructive_enabled: bool,
    /// Optimistic concurrency version.
    pub resource_version: i64,
}

/// Durable identity fence for one cache backend write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheWriteTicketRecord {
    /// Stable ticket echoed by multipart clients.
    pub ticket_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Placement-relative immutable object key.
    pub object_key: String,
    /// Client-declared final object size reserved against quota.
    pub declared_size: i64,
    /// Backend-observed final size after direct or multipart completion.
    pub observed_final_size: Option<i64>,
    /// Strong byte identity present at the target before admission.
    pub prior_object: Option<WriteObjectIdentity>,
    /// Expected SHA-256 of a proxied request body, when known.
    pub intended_object_hash: Option<String>,
    /// Multipart bytes durably admitted against the declaration.
    pub uploaded_size: i64,
    /// `single` or `multipart`.
    pub upload_kind: String,
    /// Exact selected placement.
    pub placement_id: i64,
    /// Placement version at authorization.
    pub placement_resource_version: i64,
    /// Placement write-spec version at authorization.
    pub placement_write_spec_version: i64,
    /// Exact binding.
    pub binding_id: i64,
    /// Mutable binding row version pinned by this write.
    pub binding_resource_version: i64,
    /// Immutable reconciled binding-write revision.
    pub binding_write_revision: i64,
    /// Credential purpose pinned by the revision.
    pub write_credential_purpose: String,
    /// Immutable credential generation.
    pub write_credential_generation: i64,
    /// Presign credential purpose for a direct-origin upload.
    pub presign_credential_purpose: Option<String>,
    /// Immutable presign credential generation for a direct-origin upload.
    pub presign_credential_generation: Option<i64>,
    /// Published inventory when the write began.
    pub starting_inventory_generation: i64,
    /// First complete inventory generation that covers the finished write.
    pub covered_inventory_generation: Option<i64>,
    /// Backend multipart identity, once attached.
    pub backend_upload_id: Option<String>,
    /// Ticket lifecycle.
    pub state: String,
    /// Exclusive completion deadline.
    pub expires_at: i64,
    /// Optimistic version.
    pub resource_version: i64,
}

/// One durable multipart-part admission owned by a write ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTicketPartRecord {
    /// One-based multipart part number.
    pub part_number: u32,
    /// Maximum bytes that may have reached the backend for this part identity.
    pub admitted_size: i64,
    /// Lowercase SHA-256 digest of the exact admitted request body.
    pub body_digest: String,
    /// `admitted`, `ambiguous`, or `confirmed`.
    pub state: String,
    /// Backend completion identity, present only after confirmed upload.
    pub etag: Option<String>,
}

/// Strong placement-scoped object identity captured at write admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteObjectIdentity {
    /// Exact object length.
    pub size: i64,
    /// Lowercase SHA-256 of the observed bytes.
    pub sha256: String,
    /// Backend-issued strong entity tag, when available.
    pub strong_etag: Option<String>,
}

/// Source provenance attached to an active replication write ticket (`CACHE-31`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CacheReplicationCopyContext {
    /// Originating placement-copy topology operation ID.
    pub operation_id: String,
    /// Source placement ID supplying the replicated bytes.
    pub source_placement_id: i64,
    /// Optional reviewed source strong ETag.
    pub source_expected_etag: Option<String>,
}

/// Durable active replication-copy record coupled to an active write ticket
/// (`CACHE-31`, `CACHE-36`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CacheReplicationCopyRecord {
    /// Active replication write ticket ID (`repl:...`).
    pub ticket_id: String,
    /// Owning binary cache ID.
    pub cache_id: i64,
    /// Source placement ID.
    pub source_placement_id: i64,
    /// Destination placement ID.
    pub destination_placement_id: i64,
    /// Object key being replicated.
    pub object_key: String,
    /// Originating topology operation ID.
    pub operation_id: String,
    /// Expected byte length from the source.
    pub declared_size: i64,
    /// Optional expected SHA-256 hex digest from the source.
    pub intended_object_hash: Option<String>,
    /// Optional reviewed source strong ETag.
    pub source_expected_etag: Option<String>,
    /// Unix timestamp when the copy attempt began.
    pub started_at: i64,
}

/// Default orphan-archive retention grace before reclamation (`CACHE-25`: 7 days).
pub const CACHE_ORPHAN_ARCHIVE_GRACE_SECS: i64 = 7 * 86_400;

/// One observed binary-cache archive (`nar/...`) not named by any catalogued
/// `.narinfo` object (`CACHE-25`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CacheOrphanArchiveRecord {
    /// Placement where the orphan archive was observed.
    pub placement_id: i64,
    /// Placement-relative archive key (`nar/...`).
    pub object_key: String,
    /// Earliest publication timestamp when this archive was observed orphaned.
    pub first_seen_at: i64,
    /// Most recent publication timestamp when this archive was still observed orphaned.
    pub last_seen_at: i64,
    /// Most recently observed SHA-256 hex digest.
    pub observed_sha256: String,
    /// Most recently observed byte length.
    pub observed_size: i64,
    /// Strong provider ETag when available.
    pub etag: Option<String>,
    /// Provider upload/object version when available.
    pub provider_version: Option<String>,
}

/// Returns the `instance_config` key storing the active copy record for a replication ticket.
pub(super) fn cache_replication_copy_config_key(ticket_id: &str) -> String {
    format!("cache_replication_copy:{ticket_id}")
}

/// Returns the `instance_config` key storing the attempt number that began one inventory generation.
pub(super) fn cache_inventory_gen_attempt_config_key(cache_id: i64, generation: i64) -> String {
    format!("cache_inventory_gen_attempt:{cache_id}:{generation}")
}

/// Returns the `instance_config` key storing the cache inventory attempt counter when a ticket completed.
pub(super) fn cache_ticket_completed_attempt_config_key(ticket_id: &str) -> String {
    format!("cache_ticket_completed_attempt:{ticket_id}")
}

/// Returns the `instance_config` key storing frozen staged-release root object IDs for a mark generation.
pub(super) fn cache_gc_gen_staged_roots_config_key(cache_id: i64, generation_id: &str) -> String {
    format!("cache_gc_gen_staged_roots:{cache_id}:{generation_id}")
}

/// Returns the `instance_config` key storing observed orphan archives for a binary cache.
pub(super) fn cache_orphan_archives_config_key(cache_id: i64) -> String {
    format!("cache_orphan_archives:{cache_id}")
}

/// One active logical Nix cache object projected from the normalized object graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheObjectRecord {
    /// Database identity used by graph and GC records.
    pub id: i64,
    /// Owning binary cache.
    pub cache_id: i64,
    /// Nix store-path hash.
    pub store_hash: String,
    /// Nix store-path basename.
    pub store_name: String,
    /// Logical narinfo surface object.
    pub narinfo_surface_object_id: i64,
    /// Logical shared-NAR surface object.
    pub nar_surface_object_id: i64,
    /// Placement-relative NAR key.
    pub nar_url: String,
    /// Uncompressed NAR hash.
    pub nar_hash: String,
    /// Uncompressed NAR size.
    pub nar_size: i64,
    /// Stored-file hash.
    pub file_hash: String,
    /// Stored-file size.
    pub file_size: i64,
    /// Compression encoding.
    pub compression: String,
    /// Optional derivation path.
    pub deriver: Option<String>,
    /// Sorted, deduplicated referenced store hashes.
    pub references: Vec<String>,
    /// Optional newline-separated signatures.
    pub signature: Option<String>,
    /// Optional content address.
    pub content_address: Option<String>,
    /// Publication time in Unix seconds.
    pub published_at: i64,
    /// Last observed access time.
    pub last_access_observed_at: Option<i64>,
    /// Optimistic-concurrency version.
    pub resource_version: i64,
}

/// One cache-object tombstone that passed the bounded reaper preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReapableCacheObjectTombstone {
    /// Owning binary cache.
    pub cache_id: i64,
    /// Tombstoned logical cache-object identity.
    pub cache_object_id: i64,
    /// Optimistic object version used by the reap mutation.
    pub resource_version: i64,
}

/// Aggregate logical usage for one binary cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheUsage {
    /// Sum of stored NAR file sizes across active logical objects.
    pub used_bytes: i64,
    /// Number of active logical objects.
    pub object_count: i64,
    /// Most recent active-object publication time, or zero for an empty cache.
    pub updated_at: i64,
}

/// Instance-wide binary-cache and garbage-collection metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheMetrics {
    /// Number of live binary caches.
    pub cache_count: i64,
    /// Number of active logical cache objects in live caches.
    pub object_count: i64,
    /// Stored bytes represented by active logical cache objects.
    pub used_bytes: i64,
    /// Number of successful cache-GC operations.
    pub gc_runs_ok: i64,
    /// Number of failed cache-GC operations.
    pub gc_runs_failed: i64,
    /// Bytes confirmed reclaimed by successful physical deletion jobs.
    pub gc_freed_bytes: i64,
}

/// Cache-global sweep mechanics, excluding registry retention selectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPolicyRecord {
    /// Owning cache.
    pub cache_id: i64,
    /// Minimum time an unrooted object remains protected.
    pub unreferenced_grace_secs: i64,
    /// Optional target capacity.
    pub soft_max_bytes: Option<i64>,
    /// Optional target object count.
    pub soft_max_objects: Option<i64>,
    /// Optional automatic planning interval.
    pub schedule_secs: Option<i64>,
    /// Maximum concurrent placement deletions.
    pub deletion_concurrency: i64,
    /// Initial retry delay.
    pub retry_initial_secs: i64,
    /// Maximum retry delay.
    pub retry_max_secs: i64,
    /// Maximum worker attempts.
    pub retry_max_attempts: i64,
    /// Minimum terminal tombstone retention.
    pub tombstone_retention_secs: i64,
    /// Optimistic concurrency version.
    pub resource_version: i64,
}

/// A registry-derived retention selector owned by one binary cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRetentionSubscriptionRecord {
    /// Database identity.
    pub id: i64,
    /// Cache protected by the selected registry artifacts.
    pub cache_id: i64,
    /// Registry supplying verified artifact provenance.
    pub registry_id: i64,
    /// Canonical typed selector document.
    pub selector_json: String,
    /// Digest of the exact canonical selector document.
    pub selector_digest: String,
    /// Grace interval for the replaced refresh generation.
    pub removal_grace_secs: i64,
    /// Explicit acknowledgement for public exposure, when required.
    pub exposure_acknowledged_at: Option<i64>,
    /// Whether new refreshes and the current generation are active.
    pub enabled: bool,
    /// Last registry revision activated successfully.
    pub last_successful_revision: Option<String>,
    /// Last terminal refresh time.
    pub last_refresh_at: Option<i64>,
    /// Current complete immutable refresh generation.
    pub current_refresh_id: Option<String>,
    /// `fresh`, `stale`, `refreshing`, or `failed`.
    pub refresh_state: String,
    /// Sanitized failure detail for the latest failed refresh.
    pub refresh_error: Option<String>,
    /// Logical retirement time.
    pub retired_at: Option<i64>,
    /// Optimistic concurrency version.
    pub resource_version: i64,
    /// Creation time.
    pub created_at: i64,
    /// Last configuration or refresh transition time.
    pub updated_at: i64,
}

/// Inputs for creating or replacing one cache retention subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCacheRetentionSubscriptionTopology {
    /// Destination cache.
    pub cache_id: i64,
    /// Artifact-source registry.
    pub registry_id: i64,
    /// Canonical typed selector document.
    pub selector_json: String,
    /// Digest of `selector_json`.
    pub selector_digest: String,
    /// Grace interval for replaced refresh generations.
    pub removal_grace_secs: i64,
    /// Explicit public-exposure acknowledgement time.
    pub exposure_acknowledged_at: Option<i64>,
    /// Whether refresh and root evaluation are enabled.
    pub enabled: bool,
    /// Expected subscription version, or `None` to create.
    pub expected_resource_version: Option<i64>,
    /// Expected cache mutation epoch.
    pub expected_cache_epoch: i64,
    /// Stable cache mutation token.
    pub mutation_id: String,
    /// Mutation time.
    pub now: i64,
}

/// A stable operator-created retention root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualRetentionRootRecord {
    /// Stable public root id.
    pub id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Root store hash.
    pub store_hash: String,
    /// `indefinite` or `leased`.
    pub protection_kind: String,
    /// Exact current lease head for a leased root.
    pub current_lease_id: Option<String>,
    /// Human reason.
    pub reason: String,
    /// Stable creating-principal kind.
    pub owner_kind: String,
    /// Stable creating-principal database identity.
    pub owner_id: i64,
    /// Creating principal.
    pub created_by: String,
    /// Creation time.
    pub created_at: i64,
    /// Logical deletion time.
    pub deleted_at: Option<i64>,
    /// Optimistic concurrency version.
    pub resource_version: i64,
}

/// One immutable lease-history row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionLeaseRecord {
    /// Stable lease id.
    pub id: String,
    /// Stable root id.
    pub manual_retention_root_id: String,
    /// Inclusive lease start.
    pub begins_at: i64,
    /// Exclusive lease end.
    pub expires_at: i64,
    /// Prior chain head.
    pub renewed_from_lease_id: Option<String>,
    /// `active`, `superseded`, or `revoked`.
    pub state: String,
    /// Principal that issued this generation.
    pub renewed_by: String,
    /// Issue time.
    pub renewed_at: i64,
    /// Revoking principal.
    pub revoked_by: Option<String>,
    /// Revocation time.
    pub revoked_at: Option<i64>,
    /// Optimistic concurrency version.
    pub resource_version: i64,
}

/// One provenance-bearing reason that can seed a mark generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRootReasonRecord {
    /// Stable reason id.
    pub id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Supplying registry, when registry-derived.
    pub registry_id: Option<i64>,
    /// Root store hash.
    pub store_hash: String,
    /// Stable source-local reason identity.
    pub reason_key: String,
    /// `manual`, `lease`, `registry_catalog`, `release`, or `channel`.
    pub source_kind: String,
    /// Refresh generation, when registry-derived.
    pub refresh_id: Option<String>,
    /// Retention subscription, when registry-derived.
    pub retention_subscription_id: Option<i64>,
    /// Manual root, when operator-derived.
    pub manual_retention_root_id: Option<String>,
    /// Exact lease head, for a leased root.
    pub retention_lease_id: Option<String>,
    /// Verified release identity.
    pub release_id: Option<i64>,
    /// Complete immutable artifact snapshot.
    pub release_snapshot_id: Option<String>,
    /// Channel identity for partition reasons.
    pub channel_id: Option<i64>,
    /// Channel partition bucket.
    pub partition_bucket: Option<i64>,
    /// Source-specific human-readable reference.
    pub source_ref: String,
    /// Immutable source revision.
    pub source_revision: String,
    /// Optional reason expiry.
    pub expires_at: Option<i64>,
    /// Materialization time.
    pub refreshed_at: i64,
}

/// Input for an indefinite or lease-governed manual root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateManualRetentionRoot {
    /// Stable root identity.
    pub root_id: String,
    /// Stable reason-row identity.
    pub reason_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Store hash to protect.
    pub store_hash: String,
    /// Human reason.
    pub reason: String,
    /// Creating principal.
    pub actor: String,
    /// Stable creating-principal kind.
    pub actor_kind: String,
    /// Stable creating-principal database identity.
    pub actor_id: i64,
    /// Optional first lease id.
    pub lease_id: Option<String>,
    /// Optional exclusive lease end.
    pub lease_expires_at: Option<i64>,
    /// Expected cache epoch.
    pub expected_epoch: i64,
    /// Mutation token used as the new epoch owner.
    pub mutation_id: String,
    /// Mutation time and inclusive lease start.
    pub now: i64,
}

/// Input for an immutable successor lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRetentionLease {
    /// Stable root id.
    pub root_id: String,
    /// Stable successor lease id.
    pub lease_id: String,
    /// Stable successor reason id.
    pub reason_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Expected root resource version.
    pub expected_root_version: i64,
    /// Exclusive successor expiry.
    pub expires_at: i64,
    /// Acting principal.
    pub actor: String,
    /// Expected cache epoch.
    pub expected_epoch: i64,
    /// Mutation token.
    pub mutation_id: String,
    /// Mutation time and inclusive lease start.
    pub now: i64,
}

/// Immutable inputs captured when a retention refresh begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginRetentionRefresh {
    /// Stable refresh id.
    pub refresh_id: String,
    /// Retention subscription database id.
    pub subscription_id: i64,
    /// Expected subscription resource version.
    pub expected_subscription_version: i64,
    /// Expected cache epoch.
    pub expected_cache_epoch: i64,
    /// Canonical selector digest.
    pub selector_digest: String,
    /// Exact indexed registry revision.
    pub registry_source_revision: String,
    /// Exact immutable registry-index generation.
    pub registry_index_generation: i64,
    /// Exact immutable registry-index content digest.
    pub registry_index_digest: String,
    /// Exact number of staged root reasons expected.
    pub expected_reason_count: i64,
    /// Refresh start time.
    pub started_at: i64,
}

/// One registry-derived reason staged under an unreachable refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionRefreshReason {
    /// Stable reason id.
    pub reason_id: String,
    /// Stable source-local identity.
    pub reason_key: String,
    /// Root store hash.
    pub store_hash: String,
    /// `registry_catalog`, `release`, or `channel`.
    pub source_kind: String,
    /// Verified release identity for release/channel reasons.
    pub release_id: Option<i64>,
    /// Complete immutable artifact snapshot for release/channel reasons.
    pub release_snapshot_id: Option<String>,
    /// Channel identity for channel reasons.
    pub channel_id: Option<i64>,
    /// Partition bucket for channel reasons.
    pub partition_bucket: Option<i64>,
    /// Source-specific human-readable reference.
    pub source_ref: String,
    /// Optional source-defined expiry.
    pub expires_at: Option<i64>,
    /// Materialization time.
    pub refreshed_at: i64,
}

/// One persisted placement-scoped deletion job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDeletionJobRecord {
    /// Stable job id.
    pub job_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Logical GC or eviction operation.
    pub operation_id: String,
    /// Physical object identity.
    pub surface_object_id: i64,
    /// Physical placement identity.
    pub placement_id: i64,
    /// `narinfo` or `nar` deletion phase.
    pub phase: String,
    /// Job lifecycle.
    pub state: String,
    /// Number of claimed attempts.
    pub attempt_count: i64,
    /// Maximum attempts before reviewed abandonment.
    pub max_attempts: i64,
    /// Earliest retry time.
    pub next_attempt_at: Option<i64>,
    /// Stable failure class.
    pub error_class: Option<String>,
    /// Sanitized failure detail.
    pub error: Option<String>,
    /// Bytes confirmed absent by a successful exact delete.
    pub confirmed_reclaimed_bytes: i64,
    /// Possible bytes deliberately abandoned.
    pub leaked_bytes: i64,
    /// Optimistic concurrency version.
    pub resource_version: i64,
    /// Provider upload incarnation frozen by the reviewed action.
    pub expected_provider_version: Option<String>,
    /// Durable worker lease owner token while `state = 'running'`.
    pub lease_owner: Option<String>,
    /// Exclusive Unix-second lease deadline while `state = 'running'`.
    pub lease_expires_at: Option<i64>,
    /// Monotonic claim counter incremented on every worker claim and takeover.
    pub claim_epoch: i64,
    /// Upper bound on total claims before a repeatedly crashing job exits.
    pub max_claims: i64,
}

/// Request fields and recorded backend response for one physical deletion attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionAttempt {
    /// Stable idempotency key sent to the physical deletion controller.
    pub request_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Deletion job.
    pub job_id: String,
    /// One-based attempt number.
    pub attempt_number: i64,
    /// Exact physical placement.
    pub placement_id: i64,
    /// Exact physical object.
    pub surface_object_id: i64,
    /// Placement-relative backend key.
    pub object_key: String,
    /// Exact entity tag captured by the inventory.
    pub expected_etag: Option<String>,
    /// Provider upload incarnation captured by the complete inventory.
    pub expected_provider_version: Option<String>,
    /// Exact content hash captured by the inventory.
    pub expected_hash: Option<String>,
    /// Exact byte size captured by the inventory.
    pub expected_size: Option<i64>,
    /// Complete inventory generation that supplied the expected values.
    pub expected_inventory_generation: i64,
    /// Exact binding captured by inventory.
    pub binding_id: i64,
    /// Exact mutable binding row version/location.
    pub binding_resource_version: i64,
    /// Exact immutable delete credential generation.
    pub delete_credential_generation: i64,
    /// `requested`, `responded`, or `finalized`.
    pub state: String,
    /// Stable backend outcome, once responded.
    pub outcome: Option<String>,
    /// Entity tag returned by the backend, when any.
    pub response_etag: Option<String>,
    /// Content hash returned by the backend, when any.
    pub response_hash: Option<String>,
    /// Size returned by the backend, when any.
    pub response_size: Option<i64>,
    /// Stable failure class.
    pub error_class: Option<String>,
    /// Sanitized backend response detail.
    pub response_detail: Option<String>,
    /// Time the durable request was created.
    pub requested_at: i64,
    /// Time the durable response was recorded.
    pub responded_at: Option<i64>,
    /// Time the response was applied to the job.
    pub finalized_at: Option<i64>,
    /// Earliest Unix time after which an unanswered or ambiguous delete request
    /// can no longer land at the provider.
    pub settlement_expires_at: Option<i64>,
    /// Time the request was confirmed settled (either by definitive provider
    /// reply or after `settlement_expires_at` elapsed).
    pub settled_at: Option<i64>,
}

/// One open per-location leak record written when a deletion job dies or a
/// multipart abort cannot be confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcLeakRecord {
    /// Owning binary cache.
    pub cache_id: i64,
    /// Placement holding potentially leaked bytes.
    pub placement_id: i64,
    /// Placement-relative object key.
    pub object_key: String,
    /// Owning organization whose quota holds the residual charge, if any.
    pub org_id: Option<i64>,
    /// Originating deletion job or multipart ticket identifier.
    pub job_id: String,
    /// Bytes recorded as potentially still stored at this location.
    pub leaked_bytes: i64,
    /// Stable failure or abandonment reason.
    pub reason: String,
    /// Unix timestamp when the leak record was recorded or last replaced.
    pub recorded_at: i64,
}

/// One per-location committed quota charge entry for a binary-cache object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheLocationQuotaChargeRecord {
    /// Owning binary cache.
    pub cache_id: i64,
    /// Placement storing the charged bytes.
    pub placement_id: i64,
    /// Placement-relative object key.
    pub object_key: String,
    /// Organization charged for this location.
    pub org_id: i64,
    /// Exact bytes currently charged for this location.
    pub charged_bytes: i64,
    /// Last update timestamp in Unix seconds.
    pub updated_at: i64,
}

/// Dedicated lifecycle row tracking a binary-cache multipart upload beside its
/// write ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheMultipartUploadRecord {
    /// Write ticket identifier shared with `cache_write_tickets`.
    pub ticket_id: String,
    /// Owning binary cache.
    pub cache_id: i64,
    /// Target write placement.
    pub placement_id: i64,
    /// Placement-relative object key.
    pub object_key: String,
    /// Lifecycle state: `creating`, `ready`, `completing`, `aborting`,
    /// `completed`, `aborted`, or `leaked`.
    pub state: String,
    /// Provider multipart upload session identifier once attached.
    pub backend_upload_id: Option<String>,
    /// Exclusive create-request ownership token while create is in flight.
    pub create_token: Option<String>,
    /// Unix time the provider `create_multipart` request was dispatched.
    pub create_dispatched_at: Option<i64>,
    /// Exclusive Unix expiry of the signed `create_multipart` request.
    pub create_expires_at: Option<i64>,
    /// Unix time the `create_multipart` request was closed.
    pub create_closed_at: Option<i64>,
    /// Optional completion ownership token.
    pub complete_token: Option<String>,
    /// Unix time the provider `complete_multipart` request was dispatched.
    pub complete_dispatched_at: Option<i64>,
    /// Exclusive Unix expiry of the signed `complete_multipart` request.
    pub complete_expires_at: Option<i64>,
    /// Unix time the `complete_multipart` request was closed.
    pub complete_closed_at: Option<i64>,
    /// Total object size declared by the owning ticket.
    pub declared_size: i64,
    /// Count of declared/admitted parts.
    pub declared_parts_count: i64,
    /// Cumulative declared bytes across admitted parts (bounded by `declared_size`).
    pub declared_parts_bytes: i64,
    /// Bytes recorded as leaked when `state = 'leaked'`.
    pub leaked_bytes: i64,
    /// Optimistic concurrency version.
    pub resource_version: i64,
    /// Creation time in Unix seconds.
    pub created_at: i64,
    /// Settlement time in Unix seconds once `state` is terminal.
    pub settled_at: Option<i64>,
}

/// Exact response persisted before a deletion job can become terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordObjectDeletionAttemptResponse {
    /// Stable request identity.
    pub request_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Deletion job.
    pub job_id: String,
    /// Backend outcome.
    pub outcome: String,
    /// Entity tag returned by the backend, when any.
    pub response_etag: Option<String>,
    /// Hash returned by the backend, when any.
    pub response_hash: Option<String>,
    /// Size returned by the backend, when any.
    pub response_size: Option<i64>,
    /// Stable failure class for failed outcomes.
    pub error_class: Option<String>,
    /// Sanitized failure detail for failed outcomes.
    pub response_detail: Option<String>,
    /// Backend response time.
    pub responded_at: i64,
}

/// Inputs that must exactly match an immutable GC plan at apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyCacheGcPlan {
    /// Stable reviewed plan id.
    pub plan_id: String,
    /// Stable claim/epoch-owner token.
    pub claim_id: String,
    /// Deterministic resulting operation id.
    pub operation_id: String,
    /// Exact actor and scope digest from the plan.
    pub actor_scope_digest: String,
    /// Exact confirmation hash shown during review.
    pub confirmation_hash: String,
    /// Apply time.
    pub now: i64,
}

/// A complete normalized logical cache object ready for activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivateCacheObject {
    /// Client-assigned database identity.
    pub object_id: i64,
    /// Owning cache.
    pub cache_id: i64,
    /// Store-path hash.
    pub store_hash: String,
    /// Store-path name.
    pub store_name: String,
    /// Distinct `<store-hash>.narinfo` surface object.
    pub narinfo_surface_object_id: i64,
    /// Shared NAR surface object.
    pub nar_surface_object_id: i64,
    /// Uncompressed NAR hash.
    pub nar_hash: String,
    /// Uncompressed NAR size.
    pub nar_size: i64,
    /// Stored file hash.
    pub file_hash: String,
    /// Stored file size.
    pub file_size: i64,
    /// Compression encoding.
    pub compression: String,
    /// Optional deriver.
    pub deriver: Option<String>,
    /// Optional signature.
    pub signature: Option<String>,
    /// Optional content address.
    pub content_address: Option<String>,
    /// Normalized referenced store hashes.
    pub references: Vec<String>,
    /// Active upload/population/replication/repair operation fencing the hash.
    pub mutation_fence_operation_id: String,
    /// Expected active-fence resource version.
    pub expected_fence_version: i64,
    /// Expected cache epoch.
    pub expected_epoch: i64,
    /// Mutation/epoch-owner token.
    pub mutation_id: String,
    /// Publication time.
    pub published_at: i64,
}

/// One placement observation staged into a cache inventory generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheObjectPresenceObservation {
    /// Owning cache.
    pub cache_id: i64,
    /// Surface-relative object key staged for this placement and generation.
    pub object_key: String,
    /// Cache placement.
    pub placement_id: i64,
    /// `present`, `copying`, `missing`, `corrupt`, or `deleting`.
    pub state: String,
    /// Observed content hash.
    pub observed_hash: Option<String>,
    /// Observed bytes.
    pub observed_size: Option<i64>,
    /// Origin version token.
    pub etag: Option<String>,
    /// Provider upload incarnation from the same byte observation.
    pub provider_version: Option<String>,
    /// Building cache-wide inventory generation.
    pub inventory_generation: i64,
    /// Observation time.
    pub observed_at: i64,
}

/// One provider listing identity staged without retaining object bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInventoryListedObject {
    /// Surface-relative object key.
    pub object_key: String,
    /// Lowercase hexadecimal SHA-256 derived or safely reused for the bytes.
    pub observed_sha256: String,
    /// Observed representation size.
    pub observed_size: i64,
    /// Provider-issued strong version identifier, when available.
    pub etag: Option<String>,
    /// Provider upload incarnation bound to the observed digest.
    pub provider_version: Option<String>,
}

/// Maximum listing identities persisted by one inventory transaction.
pub const MAX_CACHE_INVENTORY_LISTED_OBJECT_BATCH: usize = 256;

/// Normalized narinfo metadata staged under one unpublished inventory generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInventoryNarinfoCandidate {
    /// Owning cache.
    pub cache_id: i64,
    /// Unpublished inventory generation.
    pub generation: i64,
    /// Placement that supplied matching narinfo and NAR evidence.
    pub placement_id: i64,
    /// Nix store-path hash.
    pub store_hash: String,
    /// Nix store-path basename.
    pub store_name: String,
    /// Digest of all normalized immutable metadata.
    pub identity_digest: String,
    /// Staged narinfo object key.
    pub narinfo_object_key: String,
    /// Staged NAR object key.
    pub nar_object_key: String,
    /// Uncompressed NAR hash.
    pub nar_hash: String,
    /// Uncompressed NAR size.
    pub nar_size: i64,
    /// Stored-file hash.
    pub file_hash: String,
    /// Stored-file size.
    pub file_size: i64,
    /// Compression encoding.
    pub compression: String,
    /// Optional derivation path.
    pub deriver: Option<String>,
    /// Optional signatures.
    pub signature: Option<String>,
    /// Optional content address.
    pub content_address: Option<String>,
    /// Sorted, deduplicated referenced store hashes.
    pub references: Vec<String>,
    /// Observation time.
    pub published_at: i64,
}

/// Captured inputs for an immutable closure-mark generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginCacheGcGeneration {
    /// Stable generation id.
    pub generation_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Wall-clock cutoff used for leases, grace, and eligibility.
    pub cutoff_at: i64,
    /// Expected cache epoch.
    pub expected_epoch: i64,
    /// Generation creation time.
    pub created_at: i64,
}

/// One explicit mark coverage failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcCoverageError {
    /// Stable error id.
    pub error_id: String,
    /// `missing_root`, `missing_reference`, or `stale_inventory`.
    pub kind: String,
    /// Missing root or source object.
    pub store_hash: Option<String>,
    /// Missing referenced object.
    pub referenced_store_hash: Option<String>,
    /// Human-readable diagnostic.
    pub detail: String,
}

/// One logical candidate in an immutable reviewed GC plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPlanObjectInput {
    /// Cache-object database id.
    pub cache_object_id: i64,
    /// Immutable store-path hash snapshot.
    pub store_hash: String,
    /// Exact resource version.
    pub expected_object_version: i64,
    /// Exact first-unreferenced time.
    pub expected_unreferenced_since: i64,
    /// `ttl`, `byte_cap`, or `object_cap`.
    pub eligibility_reason: String,
    /// Logical file bytes used in the plan summary.
    pub logical_bytes: i64,
}

/// One exact placement-scoped physical action in a GC plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPlanActionInput {
    /// Stable action id; also the default deletion-job id.
    pub action_id: String,
    /// Narinfo or shared-NAR surface object.
    pub surface_object_id: i64,
    /// Exact placement.
    pub placement_id: i64,
    /// `narinfo` or `nar`.
    pub phase: String,
    /// Exact origin version token.
    pub expected_etag: Option<String>,
    /// Exact provider upload incarnation from the complete inventory.
    pub expected_provider_version: Option<String>,
    /// Exact observed hash.
    pub expected_hash: Option<String>,
    /// Exact observed bytes.
    pub expected_size: Option<i64>,
    /// Complete inventory generation supplying the evidence.
    pub expected_inventory_generation: i64,
    /// Exact binding selected by inventory.
    pub binding_id: i64,
    /// Exact binding row version selected by inventory.
    pub binding_resource_version: i64,
    /// Validated delete credential generation reviewed by the plan.
    pub delete_credential_generation: i64,
    /// Estimated unique reclaimable bytes.
    pub estimated_reclaimable_bytes: i64,
}

/// Relates a logical candidate to one shared physical action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPlanObjectActionInput {
    /// Candidate cache-object id.
    pub cache_object_id: i64,
    /// Physical action id.
    pub action_id: String,
}

/// Orders a shared NAR delete after an exact narinfo delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcActionDependencyInput {
    /// Dependent NAR action.
    pub action_id: String,
    /// Prerequisite narinfo action.
    pub prerequisite_action_id: String,
}

/// Complete immutable relational GC plan manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCacheGcPlan {
    /// Stable reviewed plan id.
    pub plan_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Complete mark generation.
    pub generation_id: String,
    /// Expected cache epoch.
    pub expected_epoch: i64,
    /// Digest of every captured input version.
    pub input_versions_digest: String,
    /// Digest of the ordered relational manifest.
    pub manifest_digest: String,
    /// Exact actor/scope authorization digest.
    pub actor_scope_digest: String,
    /// User-visible confirmation hash.
    pub confirmation_hash: String,
    /// Creating principal.
    pub created_by: String,
    /// Caller-supplied retry identity for plan creation.
    pub request_idempotency_key: String,
    /// Canonical request digest used to reject key reuse.
    pub request_digest: String,
    /// Creation time.
    pub created_at: i64,
    /// Expiration time.
    pub expires_at: i64,
    /// Ordered logical candidates.
    pub objects: Vec<CacheGcPlanObjectInput>,
    /// Ordered unique physical actions.
    pub actions: Vec<CacheGcPlanActionInput>,
    /// Candidate/action fan-out.
    pub object_actions: Vec<CacheGcPlanObjectActionInput>,
    /// Narinfo-before-NAR dependencies.
    pub dependencies: Vec<CacheGcActionDependencyInput>,
}

/// A complete GC plan projection for API and controller reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPlanView {
    /// Stable plan identity.
    pub plan_id: String,
    /// Owning cache.
    pub cache_id: i64,
    /// Source mark generation.
    pub generation_id: String,
    /// Captured cache epoch.
    pub expected_epoch: i64,
    /// Captured policy version.
    pub policy_version: i64,
    /// Captured root-set version.
    pub root_generation: i64,
    /// Captured object-graph version.
    pub object_graph_generation: i64,
    /// Captured topology version.
    pub topology_generation: i64,
    /// Candidate manifest digest.
    pub manifest_digest: String,
    /// Review confirmation hash.
    pub confirmation_hash: String,
    /// Plan expiry.
    pub expires_at: i64,
    /// Logical candidates.
    pub objects: Vec<CacheGcPlanObjectView>,
    /// Physical actions, repeated for every associated store object.
    pub actions: Vec<CacheGcPlanActionView>,
}

/// One logical candidate in a persisted GC plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPlanObjectView {
    /// Cache-object identity.
    pub cache_object_id: i64,
    /// Store-path hash.
    pub store_hash: String,
    /// Planned logical bytes.
    pub logical_bytes: i64,
    /// Eligibility class.
    pub eligibility_reason: String,
}

/// One placement action associated with one plan candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGcPlanActionView {
    /// Stable action identity.
    pub action_id: String,
    /// Associated store-path hash.
    pub store_hash: String,
    /// Physical placement identity.
    pub placement_id: i64,
    /// `narinfo` or `nar`.
    pub phase: String,
    /// Captured inventory generation.
    pub inventory_generation: i64,
    /// Provider upload incarnation included in the reviewed manifest.
    pub expected_provider_version: Option<String>,
}

pub(super) fn validate_stable_key(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > 64 || value.bytes().any(|b| b.is_ascii_control()) {
        bail!("{label} must contain 1 through 64 non-control UTF-8 bytes");
    }
    Ok(())
}

pub(super) fn validate_store_hash(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        bail!("store hash must be 1 through 64 lowercase ASCII alphanumeric bytes");
    }
    Ok(())
}

pub(super) fn validate_optional_provider_version(version: Option<&str>) -> Result<()> {
    if version.is_some_and(|value| !crate::storage_work::valid_provider_version(value)) {
        bail!("cache provider upload version is malformed");
    }
    Ok(())
}

pub(super) fn validate_gc_policy(policy: &CacheGcPolicyRecord) -> Result<()> {
    if policy.cache_id <= 0
        || policy.unreferenced_grace_secs < 0
        || policy.soft_max_bytes.is_some_and(|value| value < 0)
        || policy.soft_max_objects.is_some_and(|value| value < 0)
        || policy.schedule_secs.is_some_and(|value| value <= 0)
        || policy.deletion_concurrency <= 0
        || policy.retry_initial_secs <= 0
        || policy.retry_max_secs < policy.retry_initial_secs
        || policy.retry_max_attempts <= 0
        || policy.tombstone_retention_secs < 0
    {
        bail!("cache GC policy values are outside their valid ranges");
    }
    Ok(())
}

pub(super) fn digest_text(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub(super) fn cache_gc_manifest_digest(input: &CreateCacheGcPlan) -> Result<String> {
    let objects = input
        .objects
        .iter()
        .map(|object| {
            serde_json::json!({
                "cache_object_id": object.cache_object_id,
                "store_hash": object.store_hash,
                "expected_object_version": object.expected_object_version,
                "expected_unreferenced_since": object.expected_unreferenced_since,
                "eligibility_reason": object.eligibility_reason,
                "logical_bytes": object.logical_bytes,
            })
        })
        .collect::<Vec<_>>();
    let actions = input
        .actions
        .iter()
        .map(|action| {
            let mut identity = serde_json::json!({
                "action_id": action.action_id,
                "surface_object_id": action.surface_object_id,
                "placement_id": action.placement_id,
                "phase": action.phase,
                "expected_etag": action.expected_etag,
                "expected_hash": action.expected_hash,
                "expected_size": action.expected_size,
                "expected_inventory_generation": action.expected_inventory_generation,
                "binding_id": action.binding_id,
                "binding_resource_version": action.binding_resource_version,
                "delete_credential_generation": action.delete_credential_generation,
                "estimated_reclaimable_bytes": action.estimated_reclaimable_bytes,
            });
            // Optional-version backends retain their existing reviewed digest.
            if let Some(version) = &action.expected_provider_version {
                identity["expected_provider_version"] = serde_json::json!(version);
            }
            identity
        })
        .collect::<Vec<_>>();
    let object_actions = input
        .object_actions
        .iter()
        .map(|link| serde_json::json!([link.cache_object_id, link.action_id]))
        .collect::<Vec<_>>();
    let dependencies = input
        .dependencies
        .iter()
        .map(|dependency| {
            serde_json::json!([dependency.action_id, dependency.prerequisite_action_id])
        })
        .collect::<Vec<_>>();
    Ok(digest_text(&serde_json::to_string(&serde_json::json!({
        "objects": objects,
        "actions": actions,
        "object_actions": object_actions,
        "dependencies": dependencies,
    }))?))
}

pub(super) fn epoch_update_statement(
    cache_id: i64,
    expected_epoch: i64,
    mutation_id: &str,
    generation_update: &str,
) -> CheckedStatement {
    Statement::new(
        format!(
            "UPDATE cache_gc_state SET epoch = epoch + 1,
             epoch_owner_token = ?3, {generation_update},
             resource_version = resource_version + 1
             WHERE cache_id = ?1 AND epoch = ?2"
        ),
        vals![cache_id, expected_epoch, mutation_id],
    )
    .expecting(1)
}

pub(super) fn epoch_assertion_statement(
    mutation_id: &str,
    cache_id: i64,
    expected_epoch: i64,
    mutation_kind: &str,
    now: i64,
    domain_predicate: &str,
) -> CheckedStatement {
    Statement::new(
        format!(
            "INSERT INTO cache_gc_epoch_assertions
             (mutation_id, cache_id, expected_epoch, resulting_epoch,
              epoch_owner_token, mutation_kind, ok, asserted_at)
             VALUES (?1, ?2, ?3, ?3 + 1, ?1, ?4,
               CASE WHEN EXISTS (SELECT 1 FROM cache_gc_state
                 WHERE cache_id = ?2 AND epoch = ?3 + 1
                   AND epoch_owner_token = ?1) AND ({domain_predicate})
                 THEN 1 ELSE 0 END, ?5)"
        ),
        vals![mutation_id, cache_id, expected_epoch, mutation_kind, now],
    )
    .expecting(1)
}

pub(super) fn sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

pub(super) const CACHE_OBJECT_RECORD_COLUMNS: &str = "object.id, object.cache_id, \
    object.store_hash, object.store_name, object.narinfo_surface_object_id, \
    object.nar_surface_object_id, nar.object_key, object.nar_hash, \
    object.nar_size, object.file_hash, object.file_size, object.compression, \
    object.deriver, object.signature, object.content_address, \
    object.published_at, object.last_access_observed_at, object.resource_version";

pub(super) fn row_to_cache_gc_state(row: &Row) -> Result<CacheGcStateRecord> {
    Ok(CacheGcStateRecord {
        cache_id: row.get(0)?,
        epoch: row.get(1)?,
        epoch_owner_token: row.get(2)?,
        root_generation: row.get(3)?,
        object_graph_generation: row.get(4)?,
        inventory_generation: row.get(5)?,
        topology_generation: row.get(6)?,
        current_mark_generation_id: row.get(7)?,
        destructive_enabled: row.get(8)?,
        resource_version: row.get(9)?,
    })
}

/// Builds the quota half of an atomic quota-reservation/write-ticket batch.
///
/// Every organization gets an `org_usage` row at creation. Keeping this update
/// in the same checked batch as the ticket insert means a crash leaves either
/// both absent or both present, never charged usage without its durable
/// recovery owner.
pub(super) fn quota_reservation_statements(
    org_id: Option<i64>,
    delta_bytes: i64,
    delta_objects: i64,
    now: i64,
) -> Vec<CheckedStatement> {
    let Some(org_id) = org_id else {
        return Vec::new();
    };
    vec![
        Statement::new(
            "UPDATE org_usage
         SET used_bytes = CASE WHEN used_bytes + ?2 < 0 THEN 0
               ELSE used_bytes + ?2 END,
             object_count = CASE WHEN object_count + ?3 < 0 THEN 0
               ELSE object_count + ?3 END,
             updated_at = ?4
         WHERE org_id = ?1
           AND ((SELECT max_bytes FROM org_quotas WHERE org_id = ?1) IS NULL
             OR (CASE WHEN used_bytes + ?2 < 0 THEN 0 ELSE used_bytes + ?2 END)
               <= (SELECT max_bytes FROM org_quotas WHERE org_id = ?1))
           AND ((SELECT max_objects FROM org_quotas WHERE org_id = ?1) IS NULL
             OR (CASE WHEN object_count + ?3 < 0 THEN 0 ELSE object_count + ?3 END)
               <= (SELECT max_objects FROM org_quotas WHERE org_id = ?1))",
            vals![org_id, delta_bytes, delta_objects, now],
        )
        .expecting(1),
    ]
}

/// Rechecks staged roots and their dependency closure inside a deletion fence.
///
/// Cache identities can be shared by registries. A stage therefore retains its
/// store hash in every cache holding that identity, including retired revisions
/// until their grace deadline. The expressions are fixed SQL supplied by callers.
pub(super) fn staged_store_closure(cache_expression: &str, now_expression: &str) -> String {
    format!(
        "WITH RECURSIVE retained(cache_object_id) AS (
           {seeds}
           UNION
           SELECT edge.referenced_cache_object_id
           FROM retained reachable
           JOIN cache_object_references edge
             ON edge.cache_object_id = reachable.cache_object_id
            AND edge.cache_id = {cache_expression}
         )",
        seeds = staged_cache_seeds(cache_expression, now_expression),
    )
}

/// Includes partial inventories before a complete store-root list is available.
pub(super) fn staged_cache_seeds(cache_expression: &str, now_expression: &str) -> String {
    format!(
        "SELECT object.id AS cache_object_id
         FROM staged_release_store_roots root
         JOIN staged_release_revisions revision
           ON revision.registry_id = root.registry_id
          AND revision.stage_id = root.stage_id
          AND revision.revision = root.revision
         JOIN cache_objects object
           ON object.store_hash = root.store_hash AND object.cache_id = {cache_expression}
         WHERE revision.retire_after IS NULL OR revision.retire_after > {now_expression}
         UNION
         SELECT object.id AS cache_object_id
         FROM staged_release_objects inventory
         JOIN staged_release_revisions revision
           ON revision.registry_id = inventory.registry_id
          AND revision.stage_id = inventory.stage_id
          AND revision.revision = inventory.revision
         JOIN surface_objects physical ON physical.object_key = inventory.object_key
         JOIN cache_objects object
           ON object.cache_id = physical.cache_id
          AND (object.nar_surface_object_id = physical.id
            OR object.narinfo_surface_object_id = physical.id)
         WHERE object.cache_id = {cache_expression}
           AND (inventory.object_key LIKE 'nar/%' OR inventory.object_key LIKE '%.narinfo')
           AND (revision.retire_after IS NULL OR revision.retire_after > {now_expression})"
    )
}
