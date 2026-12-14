//! Binary-cache retention, object-presence, and garbage-collection persistence.
//!
//! This module is the database boundary for the destructive cache
//! lifecycle. It deliberately separates four kinds of evidence:
//!
//! - logical cache objects and normalized closure edges ([`objects`], [`tombstones`]);
//! - placement-scoped narinfo and NAR presence ([`inventory`]);
//! - provenance-bearing retention roots and immutable mark generations ([`retention`], [`plans`]); and
//! - reviewed plans whose relational action manifests authorize deletion jobs ([`deletion_jobs`]).
//!
//! Write admission and recovery live in [`write_tickets`], aggregate usage and
//! plan accounting live in [`accounting`], and shared record/SQL helpers live
//! in [`types`].
//!
//! Every mutation that can change GC eligibility advances the cache epoch in
//! the same checked atomic batch as its domain rows. A zero-row compare-and-
//! swap is an error, not a successful no-op. Logical tombstones and physical
//! deletion jobs are separate: a failed or abandoned physical delete never
//! becomes confirmed reclaimed capacity.

mod accounting;
mod deletion_jobs;
mod inventory;
mod objects;
mod plans;
mod retention;
#[cfg(any(test, feature = "test-fixtures", feature = "do-e2e-test-support"))]
mod test_fixtures;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
mod tombstones;
mod types;
mod write_tickets;

pub use deletion_jobs::{
    CACHE_GC_CLOCK_SKEW_SECS, CACHE_GC_DELETE_ARRIVAL_BOUND_SECS,
    CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS, CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS,
};
pub use retention::CACHE_RETENTION_REFRESH_LEASE_TIMEOUT_SECS;
#[cfg(any(test, feature = "test-fixtures", feature = "do-e2e-test-support"))]
pub use test_fixtures::TestWriteTicketSettlement;
pub use types::{
    ActivateCacheObject, ApplyCacheGcPlan, BeginCacheGcGeneration, BeginRetentionRefresh,
    CACHE_ORPHAN_ARCHIVE_GRACE_SECS, CacheGcActionDependencyInput, CacheGcCoverageError,
    CacheGcLeakRecord, CacheGcPlanActionInput, CacheGcPlanActionView, CacheGcPlanObjectActionInput,
    CacheGcPlanObjectInput, CacheGcPlanObjectView, CacheGcPlanView, CacheGcPolicyRecord,
    CacheGcStateRecord, CacheInventoryListedObject, CacheInventoryNarinfoCandidate,
    CacheLocationQuotaChargeRecord, CacheMetrics, CacheMultipartUploadRecord,
    CacheObjectPresenceObservation, CacheObjectRecord, CacheOrphanArchiveRecord,
    CacheReplicationCopyContext, CacheReplicationCopyRecord, CacheRetentionSubscriptionRecord,
    CacheRootReasonRecord, CacheUsage, CacheWriteTicketRecord, CreateCacheGcPlan,
    CreateManualRetentionRoot, DeletionAttempt, MAX_CACHE_INVENTORY_LISTED_OBJECT_BATCH,
    ManualRetentionRootRecord, ObjectDeletionJobRecord, ReapableCacheObjectTombstone,
    RecordObjectDeletionAttemptResponse, RenewRetentionLease, RetentionLeaseRecord,
    RetentionRefreshReason, SetCacheRetentionSubscriptionTopology, WriteObjectIdentity,
    WriteTicketPartRecord,
};
pub(in crate::db) use write_tickets::row_to_cache_write_ticket;
pub use write_tickets::{
    CACHE_MULTIPART_REQUEST_TTL_SECS, CACHE_REPLICATION_WRITE_TICKET_PREFIX,
    is_replication_cache_write_ticket_id,
};
