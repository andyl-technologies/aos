//! Savepoint capture cursors, pending-capture pages, and mutation result types.

use crate::repository::*;

/// Maximum accounting entries consumed by one pending-capture projection page.
pub const MAX_SAVEPOINT_CAPTURE_SCAN_PAGE_ITEMS: usize = 10_000;

/// Opaque continuation for one pending savepoint-capture scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavepointCaptureCursor {
    pub(super) snapshot: CampaignSnapshotId,
    pub(super) accounting_after: CampaignHash,
}

impl SavepointCaptureCursor {
    /// Returns the immutable campaign snapshot that owns this cursor.
    #[must_use]
    pub const fn snapshot(self) -> CampaignSnapshotId {
        self.snapshot
    }

    pub(in crate::repository) fn after_request(
        snapshot: CampaignSnapshotId,
        request: CampaignFactId,
    ) -> Self {
        Self {
            snapshot,
            accounting_after: savepoint_capture_request_key(request),
        }
    }

    pub(in crate::repository) const fn rebase(self, snapshot: CampaignSnapshotId) -> Self {
        Self {
            snapshot,
            accounting_after: self.accounting_after,
        }
    }
}

/// One immutable capture request awaiting a terminal coordinator disposition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSavepointCapture {
    pub(super) request: CampaignFactId,
    pub(super) capture: SavepointCaptureRequest,
}

impl PendingSavepointCapture {
    /// Returns the immutable fact that owns this capture's operational scope.
    #[must_use]
    pub const fn request(&self) -> CampaignFactId {
        self.request
    }

    /// Returns the authenticated immutable capture description.
    #[must_use]
    pub const fn capture(&self) -> &SavepointCaptureRequest {
        &self.capture
    }
}

/// One bounded page of unresolved operational savepoint captures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSavepointCapturePage {
    pub(super) snapshot: CampaignSnapshotId,
    pub(super) captures: Vec<PendingSavepointCapture>,
    pub(super) next: Option<SavepointCaptureCursor>,
}

impl PendingSavepointCapturePage {
    /// Returns the exact immutable snapshot projected by this page.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns unresolved capture requests in canonical accounting-key order.
    #[must_use]
    pub fn captures(&self) -> &[PendingSavepointCapture] {
        &self.captures
    }

    /// Returns the exclusive cursor for the next bounded page.
    #[must_use]
    pub const fn next(&self) -> Option<SavepointCaptureCursor> {
        self.next
    }
}

/// Stable result of accepting or replaying one savepoint capture request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavepointCaptureResult {
    /// Snapshot named by the accepted request's precondition.
    pub prior_snapshot: CampaignSnapshotId,
    /// Snapshot first produced by the accepted request.
    pub new_snapshot: CampaignSnapshotId,
    /// Exact immutable attempt whose stop boundary is captured.
    pub attempt: AttemptId,
    /// Immutable campaign fact that owns the operational capture scope.
    pub request: CampaignFactId,
    /// Exact configuration artifact bound to the capture.
    pub configuration: ConfigurationArtifactId,
    /// Whether this call observed a previously committed request.
    pub replayed: bool,
}

/// Stable result of resolving one operational savepoint capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavepointCaptureResolutionResult {
    /// Snapshot named by the accepted resolution's precondition.
    pub prior_snapshot: CampaignSnapshotId,
    /// Snapshot first produced by the accepted resolution.
    pub new_snapshot: CampaignSnapshotId,
    /// Immutable capture request fact that reached a terminal outcome.
    pub request: CampaignFactId,
    /// Authenticated operational outcome recorded by the coordinator.
    pub outcome: SavepointCaptureOutcome,
    /// Whether this call observed a previously committed resolution.
    pub replayed: bool,
}

/// Stable result of selecting a ready savepoint as a semantic continuation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavepointContinuationResult {
    /// Snapshot named by the accepted command's precondition.
    pub prior_snapshot: CampaignSnapshotId,
    /// Snapshot first produced by accepting this cause.
    pub new_snapshot: CampaignSnapshotId,
    /// Semantic continuation admitted or reused by this cause.
    pub continuation: AttemptId,
    /// Immutable execution-basis admission shared by every duplicate cause.
    pub admission: AttemptAdmissionId,
    /// Exact cause fact accepted by this command.
    pub selection: CampaignFactId,
    /// First immutable physical-source preference for the continuation.
    pub source: CampaignFactId,
    /// Whether this call observed a previously committed command.
    pub replayed: bool,
}

/// First immutable physical-source preference for one semantic continuation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavepointContinuationSource {
    pub(super) snapshot: CampaignSnapshotId,
    pub(super) selection: CampaignFactId,
    pub(super) provenance: SavepointContinuationSelection,
}

impl SavepointContinuationSource {
    /// Returns the immutable snapshot that first installed this source mapping.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the immutable selection fact identity.
    #[must_use]
    pub const fn selection(&self) -> CampaignFactId {
        self.selection
    }

    /// Returns the authenticated capture and Ready provenance.
    #[must_use]
    pub const fn provenance(&self) -> &SavepointContinuationSelection {
        &self.provenance
    }
}
