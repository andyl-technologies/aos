//! Canonical identity and bound tests for campaign GC plan headers.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::sync::{
    Arc, Mutex, MutexGuard,
    mpsc::{self, Sender, TryRecvError},
};
use std::thread;
use std::time::Duration;

use crucible_campaign::{
    AssignmentId, AttemptId, AttemptResourceLimits, BudgetGrant, CampaignCommandId,
    CampaignControlAction, CampaignLineage, CampaignLineageId, CampaignMode, CampaignName,
    CampaignPolicy, CampaignRecordKind, CampaignRepository, CampaignSeed, CampaignSnapshotId,
    CancelAttemptExecutionDisposition, CancelAttemptExecutionRequest,
    CheckpointAttemptExecutionDisposition, CheckpointAttemptExecutionRequest, ConfigurationId,
    ControlRequest, CoverageProjection, DaemonEpoch, ExecutionId, ExecutionRetentionIntent,
    ExecutorCompatibilityProfile, ExecutorControlService, ExecutorStatusService, ExplorerPolicy,
    FairnessPolicy, FindingCandidateBundle, FindingCandidateBundleId, FindingCandidateCore,
    FindingExactPins, FindingExactRetention, FindingExactRetentionDisposition,
    FindingExactRetentionIncomplete, FindingId, FindingKind, FindingMinimizationAttempt,
    FindingMinimizationEvidence, FindingSignature, FindingSignatureMinimizationEvidence,
    FindingTarget, GetAttemptExecutionDisposition, GetAttemptExecutionRequest, MeasurementSet,
    MerkleMap, Observation, ObservationCandidate, ObservationId, PropertyVerdictSet,
    RetentionPolicy, ScenarioDefId, StopOutcome, SubmitAttemptRequest,
};
use crucible_engine::ContentHash;
use crucible_store::content_envelope::{ContentChild, ContentEnvelope};
use crucible_store::content_store::{
    BlobHandle, BlobInventoryFence, BlobInventoryRecord, BlobInventorySummary, BlobStoreAdmin,
    ContentId, DirectoryBlobBackend, DirectoryRefBackend, ImmutableBlobBackend, MemoryBlobBackend,
    MemoryRefBackend, MutableRefBackend, ObjectKind, PackedBlobBackend, PhysicalStorageIdentity,
    PlannedDeleteDisposition, RefBackendCapabilities, RefCasOutcome, RefName, RefPublicationGuard,
    RefScanPage, StoreEncryptionKey, StoreEncryptionKeyId, StoreError, StoreGraph,
    StoreGraphConfig, StoreGraphKeyring, StoreGraphPhysicalRetention, StoreNodeId, StoreNodeSpec,
    StoreTierPolicy,
};
use crucible_store::content_store::{RefInventoryFence, RefStoreAdmin};

use super::apply::CampaignGcApplySources;
use super::*;
use super::{
    apply_single_host_campaign_gc_with_physical as apply_single_host_campaign_gc,
    plan_single_host_campaign_gc_with_physical as plan_single_host_campaign_gc,
};
use crate::{
    AssignmentLedger, AssignmentRetentionAdmin, AssignmentRetentionFence,
    AssignmentRetentionGeneration, AssignmentRetentionInventoryError, AssignmentRetentionRoot,
    AssignmentRetentionSummary, AssignmentRetentionVisitorError, AttemptExecutionKey,
    AttemptExecutionOrigin, AttemptRuntimeState, AttemptStateCas, CompletedFindingCandidate,
    DirectoryAssignmentLedger, FindingCandidateRetentionOutcome, HotCheckpointFallback,
    HotCheckpointFallbackRecord, HotCheckpointFallbackRetentionCas,
    HotCheckpointFallbackRetentionStore, HotCheckpointFallbackSlot, HotCheckpointPoolKey,
    MemoryAssignmentLedger, MemoryHotCheckpointFallbackRetentionStore, RepositoryAttemptAdmission,
    acknowledge_incorporated_finding_candidate, incorporate_and_acknowledge_finding_candidate,
    reconcile_pending_finding_candidates,
};
use crate::{
    CampaignTransferJournalError, CampaignTransferRetentionAdmin, CampaignTransferRetentionFence,
    CampaignTransferRetentionGeneration, CampaignTransferRetentionRoot,
    CampaignTransferRetentionSummary, CompletionValidationFailure, ExecutorCapacity,
    LocalExecutorError, LocalExecutorSupervisor,
};

mod physical_quota;
mod s3;

mod apply_and_restart;
mod cache_and_policy;
mod external_journal;
mod fixtures;
mod pending_finding;
mod plan_and_manifest;
mod write_back_and_hot_roots;

pub(super) use fixtures::publish_retained_finding_fixture;
use fixtures::*;
