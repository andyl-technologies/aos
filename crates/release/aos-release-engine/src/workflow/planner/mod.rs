//! Pure next-step computation for `advance`, `status`, and `explain`.
//!
//! The planner never reads the filesystem or the network. [`ReleaseFacts`]
//! and [`DestinationFacts`] describe what the journal and the work directory
//! already hold; [`next`] returns the single next thing that must happen for
//! one destination: a leaf step to run, a human step to wait for, or the
//! destination's end state.
//!
//! The order is the release checklist's:
//!
//! ```text
//! build -> finalize-image (each planned Linux cell)
//!       -> prepare-registry -> [transaction review] -> finalize-registry
//!       -> finalize-cache -> assemble -> finalize -> verify
//! per destination:
//!   [after] -> [first release: the surface's signed bootstrap]
//!   -> [production: staging qualification: collect, review, admit]
//!   -> [fitness]
//!   -> [first destination on its surface: [production: record] -> tuf
//!       -> timestamp refresh -> compose-surface]
//!   -> publish -> [first destination on its surface: timestamp publish]
//!   -> per ring: [observation of the previous ring]
//!                -> [rollout qualification when the profile has rollout cases]
//!                -> channel advance
//!   -> [qualified claims: soak -> complete qualification -> approvals
//!       -> channel complete]
//! ```
//!
//! Profiles without `qualified` claims complete automatically inside the
//! final ring's channel advance, so their destinations end after the last
//! ring.
//!
//! The first destination published on a surface carries the surface's TUF
//! metadata for the release (and, on the production surface, the public
//! release record). `step publish` uploads the immutable part of the composed
//! surface; `step timestamp publish` then moves the surface's timestamp
//! pointer to the new snapshot by compare-and-swap, so readers never follow a
//! timestamp to metadata that is not yet served. A refreshed timestamp that
//! is expired or about to expire before it is published is retired and
//! signed again. A later destination on the same surface reuses the
//! publication and carries no metadata of its own.

mod destination;
mod release;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use aos_release_format::plan::SurfaceRole;
use aos_release_format::platform::Platform;
use aos_release_format::state::ReleaseState;

use super::workdir::Phase;

pub(super) use self::release::{next_release_step, overlap_registry_steps};

/// Remaining validity below which an unpublished refreshed timestamp is re-signed.
///
/// Composition and publication verify the timestamp's freshness; a pointer
/// that expires mid-publication would fail closed after the upload.
pub(super) const TIMESTAMP_RENEWAL_MARGIN: Duration = Duration::from_secs(60 * 60);

/// One planned Linux image cell scheduled for finalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct FinalizeImageTarget {
    /// Planned system variant.
    pub(super) system_variant: String,
    /// Linux platform.
    pub(super) platform: Platform,
}

/// One planned OCI container image scheduled for `sign-exchange-v1` finalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct FinalizeContainerTarget {
    /// Target OCI repository within the release registry.
    pub(super) repository: String,
    /// Logical container image name.
    pub(super) image: String,
}

/// A leaf operation the driver runs next.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Step {
    /// `step build`.
    Build,
    /// `step finalize-image` for one or more independent planned Linux cells.
    FinalizeImages(Vec<FinalizeImageTarget>),
    /// Sign and finalize one or more planned OCI container bundles via `sign-exchange-v1`.
    FinalizeContainers(Vec<FinalizeContainerTarget>),
    /// Build and sign the multi-platform OCI container bundle into `inputs/container/`.
    PrepareContainer,
    /// `step prepare-registry`.
    PrepareRegistry,
    /// Record the operator's acceptance of the reviewed transaction.
    AcceptTransaction,
    /// `step finalize-registry`.
    FinalizeRegistry,
    /// `step finalize-cache`.
    FinalizeCache,
    /// Generate `inputs/advisory-disposition.json` from repository advisory policy.
    GenerateAdvisoryDisposition,
    /// `step assemble`.
    Assemble,
    /// `step finalize --prepare-only` for multi-party manifest signing.
    PrepareFinalizeSigning,
    /// `step finalize`.
    Finalize,
    /// `step verify`, recorded in `verification.json`.
    Verify,
    /// Move a rejected report or stale admission aside so it can be recollected.
    Retire(Phase),
    /// `step qualify-run --prepare-only`.
    Collect(Phase),
    /// `step qualify-run --report-input` with the collected reviews.
    Admit(Phase),
    /// `step record` for the first production destination on its surface.
    Record,
    /// `step tuf --prepare-only` (round 1: targets and delegated requests).
    PrepareTufSigning,
    /// `step tuf --prepare-only` (round 2: snapshot request over signed targets and delegated).
    PrepareTufSnapshotSigning,
    /// `step tuf` at the destination surface's next metadata versions.
    Tuf,
    /// `step timestamp refresh --prepare-only` for multi-party timestamp signing.
    PrepareTimestampSigning,
    /// `step timestamp refresh` naming the new snapshot.
    RefreshTimestamp,
    /// Move an expiring unpublished timestamp and its composed surface aside.
    RetireTimestamp,
    /// `step compose-surface` and the immutable overlay `step publish` uploads.
    ComposeSurface,
    /// `step publish`.
    Publish,
    /// `step timestamp publish` after the destination's publication.
    PublishTimestamp,
    /// `step channel advance --ring`.
    AdvanceRing(u16),
    /// `step channel complete`.
    Complete,
}

impl Step {
    /// Returns the step's name as used in progress lines and error prefixes.
    pub(super) fn describe(&self, destination: &str) -> String {
        match self {
            Self::Build => "build".to_owned(),
            Self::FinalizeImages(targets) => match targets.as_slice() {
                [only] => format!("finalize-image {} {}", only.system_variant, only.platform),
                many => {
                    let listing = many
                        .iter()
                        .map(|target| format!("{} {}", target.system_variant, target.platform))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("finalize-image ({listing})")
                }
            },
            Self::FinalizeContainers(targets) => match targets.as_slice() {
                [only] => format!("finalize-container {}/{}", only.repository, only.image),
                many => {
                    let listing = many
                        .iter()
                        .map(|target| format!("{}/{}", target.repository, target.image))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("finalize-container ({listing})")
                }
            },
            Self::PrepareContainer => "build and sign OCI container".to_owned(),
            Self::PrepareRegistry => "prepare-registry".to_owned(),
            Self::AcceptTransaction => "accept registry transaction".to_owned(),
            Self::FinalizeRegistry => "finalize-registry".to_owned(),
            Self::FinalizeCache => "finalize-cache".to_owned(),
            Self::GenerateAdvisoryDisposition => "generate advisory disposition".to_owned(),
            Self::Assemble => "assemble".to_owned(),
            Self::PrepareFinalizeSigning => "prepare manifest signing request".to_owned(),
            Self::Finalize => "finalize".to_owned(),
            Self::Verify => "verify".to_owned(),
            Self::Retire(phase) => {
                format!("retire rejected or stale {phase} qualification of {destination}")
            }
            Self::Collect(phase) => format!("qualify-run {destination} {phase} (collect)"),
            Self::Admit(phase) => format!("qualify-run {destination} {phase} (sign)"),
            Self::Record => format!("record {destination}"),
            Self::PrepareTufSigning => format!("prepare TUF signing requests for {destination}"),
            Self::PrepareTufSnapshotSigning => {
                format!("prepare TUF snapshot signing request for {destination}")
            }
            Self::Tuf => format!("tuf {destination}"),
            Self::PrepareTimestampSigning => {
                format!("prepare timestamp signing request for {destination}")
            }
            Self::RefreshTimestamp => format!("timestamp refresh {destination}"),
            Self::RetireTimestamp => format!("retire expiring timestamp of {destination}"),
            Self::ComposeSurface => format!("compose-surface {destination}"),
            Self::Publish => format!("publish {destination}"),
            Self::PublishTimestamp => format!("timestamp publish {destination}"),
            Self::AdvanceRing(ring) => format!("channel advance {destination} ring {ring}"),
            Self::Complete => format!("channel complete {destination}"),
        }
    }
}

/// The planner's decision for one destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Next {
    /// Run this leaf step.
    Run(Step),
    /// A person must act first; the text is the single `Waiting:` instruction.
    Wait(String),
    /// Nothing remains for this invocation; the text states why.
    Done(String),
}

/// State of an output directory a leaf installs atomically via sibling tempdir staging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Output {
    /// Nothing committed yet (any orphaned `.tmp-*` staging dir is cleaned on resume).
    Absent,
    /// The complete immutable output exists.
    Complete,
}

/// One planned Linux image cell and its finalization output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ImageFact {
    /// Planned system variant.
    pub(super) system_variant: String,
    /// Linux platform.
    pub(super) platform: Platform,
    /// Finalization output state.
    pub(super) output: Output,
}

/// One planned OCI container and its `sign-exchange-v1` finalization output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ContainerFact {
    /// Target OCI repository within the release registry.
    pub(super) repository: String,
    /// Logical container image name.
    pub(super) image: String,
    /// Finalization output state.
    pub(super) output: Output,
}

/// Multi-party threshold signing progress for one signing request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ThresholdSigningFacts {
    /// Whether multi-party mode is active (configured or triggered by a prepared request).
    pub(super) multiparty: bool,
    /// Whether the canonical signing request file has been prepared.
    pub(super) prepared: bool,
    /// Distinct verified signature shares collected for the prepared request.
    pub(super) collected_shares: u16,
    /// Minimum distinct signature shares required by role policy.
    pub(super) threshold: u16,
}

/// Release-wide facts gathered from the journal and the work directory.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ReleaseFacts {
    /// Global journal state; `None` before the build journal exists.
    pub(super) global: Option<ReleaseState>,
    /// Planned Linux image cells.
    pub(super) images: Vec<ImageFact>,
    /// First-class planned OCI container targets.
    pub(super) containers: Vec<ContainerFact>,
    /// Whether a legacy plan without `plan.containers` requires an OCI bundle.
    pub(super) container_required: bool,
    /// Whether legacy `inputs/container/` exists.
    pub(super) container_input: bool,
    /// Whether `inputs/container/` can be built and signed automatically via
    /// the configured [`aos_release_format::signing::SignerRole::Container`] signer.
    pub(super) container_auto_signable: bool,
    /// Whether `inputs/source-registry/` exists.
    pub(super) source_registry_input: bool,
    /// Whether the transaction and prepared registry exist.
    pub(super) registry_prepared: bool,
    /// Whether any planned destination's profile requires transaction review.
    pub(super) transaction_review_required: bool,
    /// Whether the operator's acceptance is recorded.
    pub(super) transaction_accepted: bool,
    /// Whether `registry/result.json` exists.
    pub(super) registry_finalized: bool,
    /// Whether the signed cache exists.
    pub(super) cache: bool,
    /// Whether `inputs/advisory-disposition.json` exists.
    pub(super) advisory_input: bool,
    /// Whether the assembled payload exists.
    pub(super) assembled: bool,
    /// Multi-party signing state for manifest finalization (`finalized/signing/`).
    pub(super) finalize_signing: ThresholdSigningFacts,
    /// Whether `verification.json` exists.
    pub(super) verified: bool,
}

/// Facts about one qualification hold point of a destination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PhaseFacts {
    /// Whether the destination's profile selects any case at this phase.
    pub(super) has_cases: bool,
    /// Whether the collected report exists.
    pub(super) prepared: bool,
    /// Distinct accepting reviews of the collected report.
    pub(super) accepted_reviews: u16,
    /// Whether any review rejected the collected report.
    pub(super) rejected: bool,
    /// Whether the signed decision exists.
    pub(super) signed: bool,
    /// Whether the signed decision binds a journal the release has moved past.
    pub(super) stale: bool,
}

/// Progress of the surface metadata a destination's publication carries.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct SurfaceMetadataFacts {
    /// Whether the publication carries the public release record.
    pub(super) record_required: bool,
    /// Whether the release record exists.
    pub(super) record: bool,
    /// Whether the immutable TUF metadata set exists.
    pub(super) tuf: bool,
    /// Whether multi-party threshold signing is configured for this release.
    pub(super) multiparty: bool,
    /// Multi-party signing state for top-level TUF targets.
    pub(super) tuf_targets_signing: ThresholdSigningFacts,
    /// Multi-party signing state for release-class delegated TUF targets.
    pub(super) tuf_delegated_signing: ThresholdSigningFacts,
    /// Multi-party signing state for TUF snapshot (round 2).
    pub(super) tuf_snapshot_signing: ThresholdSigningFacts,
    /// Multi-party signing state for TUF timestamp.
    pub(super) timestamp_signing: ThresholdSigningFacts,
    /// Expiry of a pending multi-party timestamp signing request, if prepared.
    pub(super) pending_timestamp_expires: Option<SystemTime>,
    /// Expiry of the refreshed timestamp, once one exists.
    pub(super) timestamp_expires: Option<SystemTime>,
    /// Whether the composed surface and its publication overlay exist.
    pub(super) composed: bool,
    /// Whether the timestamp publication evidence exists.
    pub(super) timestamp_published: bool,
    /// Maintainer configuration key the TUF steps need but lack, if any.
    pub(super) missing_config: Option<String>,
}

/// One advanced ring and when its channel receipt was committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AdvancedRing {
    /// One-based ring number.
    pub(super) ring: u16,
    /// Channel receipt commit time.
    pub(super) committed_at: SystemTime,
}

/// An active unpublished `--stop-after-upload` candidate under `publish/<slug>/uploaded/`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct UploadedCandidate {
    /// Revision from `stage.json`, when readable.
    pub(super) revision: Option<u64>,
    /// Diagnostic when `uploaded/` exists but `stage.json` is missing or unreadable.
    pub(super) diagnostic: Option<String>,
}

/// Destination facts gathered from the plan, journal, and work directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DestinationFacts {
    /// Destination name, such as `production/stable`.
    pub(super) name: String,
    /// Surface role of the destination.
    pub(super) surface: SurfaceRole,
    /// Whether the destination's contract cell requires a preceding staging publication.
    pub(super) requires_staging: bool,
    /// Journal state; `None` while unpublished.
    pub(super) state: Option<ReleaseState>,
    /// Active rollout halt reason blocking further publication or ring expansion.
    pub(super) halt_blocker: Option<String>,
    /// Active unpublished `--stop-after-upload` candidate, if any.
    pub(super) uploaded_candidate: Option<UploadedCandidate>,
    /// Why the destination may not be published yet (`after`), if blocked.
    pub(super) after_blocker: Option<String>,
    /// The `step bootstrap` instruction while a first release's base is not
    /// yet installed on the destination's surface.
    pub(super) bootstrap_blocker: Option<String>,
    /// Why required fitness is not satisfied, if it is not.
    pub(super) fitness_blocker: Option<String>,
    /// Surface metadata this destination publishes; `None` when it reuses a
    /// publication another destination placed on the same surface.
    pub(super) surface_metadata: Option<SurfaceMetadataFacts>,
    /// Distinct reviews each report of this destination requires.
    pub(super) review_threshold: u16,
    /// Hold points and their evidence.
    pub(super) phases: BTreeMap<Phase, PhaseFacts>,
    /// Observation window of each planned ring, in ring order.
    pub(super) ring_observations: Vec<u64>,
    /// Rings already advanced.
    pub(super) advanced: Vec<AdvancedRing>,
    /// When the destination was published.
    pub(super) published_at: Option<SystemTime>,
    /// Soak in force for the destination.
    pub(super) soak_seconds: u64,
    /// Whether completion needs a complete-phase decision and approvals.
    pub(super) requires_completion: bool,
    /// Release-evidence approvals completion requires.
    pub(super) completion_threshold: u16,
    /// Distinct completion approvals present.
    pub(super) completion_approvals: u16,
}

/// Operator options of one `advance` invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Options {
    /// `--accept-transaction`.
    pub(super) accept_transaction: bool,
    /// `--ring N`: stop after ring N.
    pub(super) ring_limit: Option<u16>,
    /// Whether this invocation is explicitly authorized to act on an uploaded
    /// candidate (`release publish` or `release advance --stop-after-upload`).
    pub(super) allow_uploaded_candidate: bool,
    /// Decision time.
    pub(super) now: SystemTime,
}

/// Computes the next step toward `destination`.
///
/// # Errors
/// Returns an error for a failed journal, a retained incomplete output that
/// must be inspected before retrying, or journal state that contradicts the
/// plan (such as a rolling destination whose final ring should have
/// completed it).
pub(super) fn next(
    release: &ReleaseFacts,
    destination: &DestinationFacts,
    options: &Options,
) -> Result<Next> {
    if let Some(next) = next_release_step(release, options)? {
        return Ok(next);
    }
    destination::next_destination_step(destination, options)
}

/// Formats a time as RFC 3339 UTC with second precision.
pub(super) fn format_time(time: SystemTime) -> String {
    humantime::format_rfc3339_seconds(time).to_string()
}

#[cfg(test)]
#[path = "../planner_tests.rs"]
mod tests;
