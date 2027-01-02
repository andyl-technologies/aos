//! Connects public discovery, durable waves and server-owned visibility barriers.
//!
//! The same coordinator and provider pool serve publication, cache and OCI
//! adapters. Private staging may finish before the authoritative graph allows
//! final promotion. Only actual Committed replies permit a caller's release
//! visibility step; Freezing, CompletingStaging and StagedVerified remain pending.

mod background;
mod barrier;
mod inline;
mod metadata;
mod resume;
mod staging;

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aos_hub_api::direct_upload::*;
use aos_transfer::direct_upload::{
    AdmittedSource, DirectCheckpointStore as _, DirectClientError, DirectUploadControl,
    DirectUploadObject, ProviderOptions, ProviderTransport, SourceWaveBudget,
    SqliteDirectCheckpoints, upload_direct_batch,
};
use sha2::{Digest as _, Sha256};

use super::{super::HubClient, DirectHubControl};

pub use inline::{DirectInlineFile, DirectInlineOutcome};

/// Default multipart part size for objects below [`LARGE_OBJECT_PART_THRESHOLD_BYTES`].
const DEFAULT_PART_BYTES: u64 = 8 * 1024 * 1024;

/// Object size at or above which [`DirectUploadCoordinator::part_size_for`]
/// switches to [`LARGE_OBJECT_PART_BYTES`] to cut part grants and reports by 4x.
const LARGE_OBJECT_PART_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;

/// Preferred multipart part size for objects at or above [`LARGE_OBJECT_PART_THRESHOLD_BYTES`].
const LARGE_OBJECT_PART_BYTES: u64 = 32 * 1024 * 1024;

/// One original admitted descriptor to stage under its canonical logical owner.
#[derive(Debug)]
pub struct DirectStageFile {
    /// Cache path, publication object identity or retained OCI upload identity.
    pub target: DirectUploadTarget,
    /// Original full/part hash catalogue and position-independent descriptor.
    pub source: AdmittedSource,
    /// Conservative client hint; Native independently derives final authority.
    pub phase: DirectDependencyPhase,
}

/// One exact object identity already verified on the server for this run.
///
/// Recording server-verified objects lets completion barriers skip stale or
/// expired local checkpoint rows from earlier interrupted runs while keeping
/// exact target, digest, and byte-size binding intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectVerifiedObject {
    /// Publication, cache, or OCI target owned by the authenticated discovery.
    pub target: DirectUploadTarget,
    /// Lowercase hexadecimal SHA-256 verified by the server.
    pub sha256: String,
    /// Exact object byte length verified by the server.
    pub byte_size: u64,
}

/// Reuses private retry custody and one provider pool across packed file waves.
pub struct DirectUploadCoordinator {
    control: super::refresh::RefreshingControl,
    store: SqliteDirectCheckpoints,
    provider: ProviderTransport,
    capabilities: DirectUploadCapabilities,
    metrics: std::sync::Arc<aos_transfer::direct_upload::DirectTransferMetrics>,
    started: std::time::Instant,
    stage_millis: std::sync::atomic::AtomicU64,
    barrier_millis: std::sync::atomic::AtomicU64,
    inline_committed: std::sync::atomic::AtomicU64,
    background: background::BackgroundCompletion,
    /// Canonical `(target_json, sha256, byte_size)` tuples already verified on
    /// the server or committed inline in this coordinator.
    verified_objects: Mutex<BTreeSet<(String, String, u64)>>,
}

impl fmt::Debug for DirectUploadCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectUploadCoordinator")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl DirectUploadCoordinator {
    /// Opens an explicit private run using already-authenticated direct discovery.
    ///
    /// The fixed namespace commits the canonical Hub, stable deployment and
    /// principal IDs, and canonical resource owner. The caller selects a local
    /// journal pathname in an admitted mode0700 directory. An existing file is
    /// resumed exactly; it is never truncated, migrated or silently reset.
    /// Settled (`Committed`) and confirmed-terminal (`Aborted`) session records
    /// are pruned automatically while unresolved server fences are preserved.
    /// No provider body is sent by this constructor.
    ///
    /// # Errors
    /// Refuses legacy/expired discovery, invalid actor identity, unsafe provider
    /// policy, changed private journal identity or file custody failures.
    pub async fn open(
        hub: &HubClient,
        capabilities: DirectUploadCapabilities,
        checkpoint: &Path,
        options: ProviderOptions,
    ) -> Result<Self, DirectClientError> {
        Self::open_with_authentication(hub, capabilities, checkpoint, options, None).await
    }

    /// Opens a run with its original, origin-pinned renewable credentials.
    ///
    /// # Errors
    /// Refuses the same custody and discovery failures as [`Self::open`].
    pub async fn open_with_authentication(
        hub: &HubClient,
        capabilities: DirectUploadCapabilities,
        checkpoint: &Path,
        options: ProviderOptions,
        authentication: Option<std::sync::Arc<dyn super::DirectHubAuthentication>>,
    ) -> Result<Self, DirectClientError> {
        Self::open_with_metrics(
            hub,
            capabilities,
            checkpoint,
            options,
            authentication,
            std::sync::Arc::new(aos_transfer::direct_upload::DirectTransferMetrics::default()),
        )
        .await
    }

    pub(super) async fn open_with_metrics(
        hub: &HubClient,
        capabilities: DirectUploadCapabilities,
        checkpoint: &Path,
        options: ProviderOptions,
        authentication: Option<std::sync::Arc<dyn super::DirectHubAuthentication>>,
        metrics: std::sync::Arc<aos_transfer::direct_upload::DirectTransferMetrics>,
    ) -> Result<Self, DirectClientError> {
        capabilities
            .validate_at_for(&discovery_target(&capabilities), now()?)
            .map_err(|_| DirectClientError::Invalid)?;
        if capabilities.transfer_mode != DirectAdvertisedTransferMode::DirectRequired {
            return Err(DirectClientError::Invalid);
        }
        let namespace = checkpoint_namespace(hub, &capabilities)?;
        let create = match std::fs::symlink_metadata(checkpoint) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => return Err(DirectClientError::Checkpoint),
        };
        let store = SqliteDirectCheckpoints::open(checkpoint, &namespace, create).await?;
        let provider = ProviderTransport::new(capabilities.profiles.clone(), options)
            .map_err(|_| DirectClientError::Invalid)?
            .with_metrics(metrics.clone());
        Ok(Self {
            control: super::refresh::RefreshingControl::new(
                hub,
                capabilities.clone(),
                authentication,
                metrics.clone(),
            )?,
            store,
            provider,
            capabilities,
            metrics,
            started: std::time::Instant::now(),
            stage_millis: std::sync::atomic::AtomicU64::new(0),
            barrier_millis: std::sync::atomic::AtomicU64::new(0),
            inline_committed: std::sync::atomic::AtomicU64::new(0),
            background: background::BackgroundCompletion::default(),
            verified_objects: Mutex::new(BTreeSet::new()),
        })
    }

    /// Records objects the server has already verified for this authenticated
    /// owner so completion barriers skip stale local checkpoint entries for
    /// those exact `(target, sha256, byte_size)` identities.
    ///
    /// # Errors
    /// Returns [`DirectClientError::Invalid`] when any target belongs to a
    /// different owner or carries a malformed SHA-256 digest.
    pub fn record_verified_objects(
        &self,
        verified: impl IntoIterator<Item = DirectVerifiedObject>,
    ) -> Result<(), DirectClientError> {
        let mut keys = Vec::new();
        for object in verified {
            if !target_matches(&object.target, &self.capabilities.target)
                || !valid_direct_digest(&object.sha256)
            {
                return Err(DirectClientError::Invalid);
            }
            let target_json = encode_direct_control(&object.target)
                .map_err(|_| DirectClientError::Invalid)
                .and_then(|bytes| {
                    String::from_utf8(bytes).map_err(|_| DirectClientError::Invalid)
                })?;
            keys.push((target_json, object.sha256, object.byte_size));
        }
        let mut guard = self
            .verified_objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extend(keys);
        Ok(())
    }

    pub(super) fn record_verified_intent(&self, intent: &DirectUploadIntent) {
        if let Ok(bytes) = encode_direct_control(&intent.target)
            && let Ok(target_json) = String::from_utf8(bytes)
        {
            let mut guard = self
                .verified_objects
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert((
                target_json,
                intent.expected_sha256.clone(),
                intent.byte_size.get(),
            ));
        }
    }

    pub(super) fn is_verified_intent(&self, intent: &DirectUploadIntent) -> bool {
        let Ok(bytes) = encode_direct_control(&intent.target) else {
            return false;
        };
        let Ok(target_json) = String::from_utf8(bytes) else {
            return false;
        };
        let guard = self
            .verified_objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains(&(
            target_json,
            intent.expected_sha256.clone(),
            intent.byte_size.get(),
        ))
    }

    /// Returns a compact value-free diagnostic observation, including failures.
    ///
    /// This is client instrumentation only; provider/Native logs must separately
    /// prove effects, byte confinement and throughput for the actual workload.
    pub fn diagnostic_summary(&self) -> String {
        use std::sync::atomic::Ordering;
        let summary = self.metrics.snapshot();
        format!(
            "{} wall_ms={} stage_ms={} barrier_ms={} background_commits={} inline={} inline_committed={}",
            summary,
            self.started.elapsed().as_millis(),
            self.stage_millis.load(Ordering::Relaxed),
            self.barrier_millis.load(Ordering::Relaxed),
            self.background.commits(),
            summary.control_attempts(aos_transfer::direct_upload::DirectControlKind::Inline),
            self.inline_committed.load(Ordering::Relaxed)
        )
    }

    /// Returns conservative baseline geometry admitted by the current owner policy.
    ///
    /// Prefer [`Self::part_size_for`] when the object's exact byte size is known
    /// so large objects benefit from 32 MiB parts.
    pub fn part_size(&self) -> u64 {
        self.part_size_for(0)
    }

    /// Returns adaptive multipart part geometry admitted by the current owner
    /// policy for an object of `byte_size` bytes.
    ///
    /// Objects below 256 MiB keep 8 MiB parts; objects of 256 MiB or larger use
    /// 32 MiB parts so multi-GiB files take 4x fewer parts and grant/report
    /// round trips. Both sizes are clamped to the server-advertised
    /// `[minimum_part_bytes, maximum_part_bytes]` bounds.
    pub fn part_size_for(&self, byte_size: u64) -> u64 {
        let preferred = if byte_size >= LARGE_OBJECT_PART_THRESHOLD_BYTES {
            LARGE_OBJECT_PART_BYTES
        } else {
            DEFAULT_PART_BYTES
        };
        preferred
            .max(self.capabilities.minimum_part_bytes.get())
            .min(self.capabilities.maximum_part_bytes.get())
    }

    /// Returns the authenticated canonical owner, including resolved cache ID.
    pub fn target(&self) -> &DirectCapabilitiesTarget {
        &self.capabilities.target
    }

    /// Stages at most64 admitted files in count/byte packed before-effect waves.
    ///
    /// A pending freeze, verification or verified stage allows independent waves
    /// to proceed. Call [`Self::finish`] after all files have been staged before
    /// any public root/channel/tag commit. No request uses a proxy body fallback.
    /// Batches of single-part files, Content or metadata, share the same
    /// provider pool while progressing in bounded parallel waves; batches with a
    /// multipart file stage one at a time. The admitted descriptor budget stays
    /// unchanged.
    ///
    /// While the wave stages, retained completions of earlier waves are resent
    /// in the background so their commits overlap later uploads, and new batch
    /// admission pauses whenever the uncommitted window is full until commits
    /// drain slots. Background work stops and drains before this returns; a
    /// non-transient background failure wakes backpressured admissions and
    /// fails closed.
    ///
    /// # Errors
    /// Refuses changed source/owner/geometry, stale discovery, persistence,
    /// provider control fences, malformed replies, non-transient background
    /// completion failures or exhausted bounded retries.
    pub async fn stage(&self, files: Vec<DirectStageFile>) -> Result<(), DirectClientError> {
        self.with_background_completion(self.stage_with_parallelism(
            files,
            staging::MAX_PARALLEL_BATCHES,
            None,
        ))
        .await
    }

    /// Stages one wave with at most `parallelism` single-part batches in flight.
    ///
    /// Lazily admitted batches pass one and a pre-acquired [`WindowPermit`], so
    /// their control-byte splits stay serial and nested scheduling cannot
    /// multiply in-flight batches or double-reserve window capacity.
    async fn stage_with_parallelism(
        &self,
        files: Vec<DirectStageFile>,
        parallelism: usize,
        mut permit: Option<background::WindowPermit<'_>>,
    ) -> Result<(), DirectClientError> {
        let _phase_clock = PhaseClock {
            started: std::time::Instant::now(),
            total: &self.stage_millis,
        };
        if files.is_empty() || files.len() > MAX_DIRECT_BATCH_ITEMS {
            return Err(DirectClientError::Invalid);
        }
        let mut budget = SourceWaveBudget::default();
        for file in &files {
            if !budget
                .reserve(file.source.byte_size(), file.source.part_size())
                .map_err(|_| DirectClientError::Invalid)?
            {
                return Err(DirectClientError::Invalid);
            }
        }
        let discovery = self.control.snapshot().await?;
        let mut objects = Vec::with_capacity(files.len());
        let mut identities = std::collections::BTreeSet::new();
        let run_id = self.store.run_id();
        for file in files {
            let target =
                encode_direct_control(&file.target).map_err(|_| DirectClientError::Invalid)?;
            let base_intent = DirectUploadIntent {
                version: 1,
                client_operation_id: commitment(
                    "object-operation",
                    &[run_id.as_bytes(), &target],
                ),
                target: file.target,
                expected_sha256: file.source.sha256().to_owned(),
                byte_size: WireInteger::new(file.source.byte_size()),
                part_size: WireInteger::new(file.source.part_size()),
                dependency_phase: file.phase,
                transfer_mode: DirectTransferMode::DirectRequired,
            };
            base_intent
                .validate()
                .map_err(|_| DirectClientError::Invalid)?;
            let intent = self.store.active_attempt_intent(&base_intent).await?;
            intent.validate().map_err(|_| DirectClientError::Invalid)?;
            if !identities.insert(intent.client_operation_id.clone())
                || !target_matches(&intent.target, &self.capabilities.target)
                || intent.byte_size.get() < self.capabilities.minimum_object_bytes.get()
                || intent.byte_size.get() > self.capabilities.maximum_object_bytes.get()
                || intent.part_size.get() != self.part_size_for(intent.byte_size.get())
            {
                return Err(DirectClientError::Invalid);
            }
            objects.push(DirectUploadObject {
                intent,
                source: file.source,
                placements: Vec::new(),
                discovery: discovery.clone(),
            });
        }
        let original_intents: Vec<_> = objects.iter().map(|object| object.intent.clone()).collect();
        let completions = self.store.retained_completions(&original_intents).await?;
        if completions.len() != objects.len() {
            return Err(DirectClientError::Checkpoint);
        }
        let mut single_part = std::collections::VecDeque::with_capacity(objects.len());
        let mut multipart = std::collections::VecDeque::new();
        let mut resumed_pairs = Vec::new();
        for (object, completion) in objects.into_iter().zip(completions) {
            if let Some(completion) = completion {
                let placements: Vec<_> = completion
                    .request
                    .manifests
                    .iter()
                    .map(|manifest| manifest.placement.clone())
                    .collect();
                discovery
                    .validate_placements_for(&discovery_target(&discovery), &placements, now()?)
                    .map_err(|_| DirectClientError::Invalid)?;
                resumed_pairs.push((object, completion));
            } else if object.intent.byte_size.get() <= object.intent.part_size.get() {
                single_part.push_back(object);
            } else {
                multipart.push_back(object);
            }
        }
        // Probe resumed completions before discarding open sources so any
        // session that expired or was aborted on the server rotates to its
        // next attempt generation and re-uploads cleanly.
        let resumed = if resumed_pairs.is_empty() {
            Vec::new()
        } else {
            let reconciled = self.reconcile_resumed(resumed_pairs).await?;
            if !reconciled.confirmed.is_empty() {
                self.background
                    .record_committed_sessions(&reconciled.confirmed);
            }
            for object in reconciled.rotated {
                if object.intent.byte_size.get() <= object.intent.part_size.get() {
                    single_part.push_back(object);
                } else {
                    multipart.push_back(object);
                }
            }
            reconciled.pending
        };
        // A live resumed original needs no new staging effect; its pending
        // completion may already be re-driven while this wave stages.
        if let Some(permit) = permit.as_mut() {
            let resumed_permit = permit.split(resumed.len());
            self.background
                .record_staged(Vec::new(), Vec::new(), resumed, resumed_permit);
        } else {
            self.background.enqueue(resumed);
        }

        // Dependency ordering does not determine transfer geometry. Multipart
        // objects retain serial batch admission and their original bulk
        // limits; single-part batches of any phase overlap.
        let parallelism = if single_part
            .iter()
            .any(|object| object.intent.dependency_phase == DirectDependencyPhase::Content)
        {
            parallelism.min(staging::MAX_PARALLEL_CONTENT_BATCHES)
        } else {
            parallelism
        };
        let mut batches = self.pack_batches(multipart, staging::Lane::Serial)?;
        batches.extend(self.pack_batches(single_part, staging::Lane::Parallel)?);

        if let Some(mut permit) = permit {
            let batches: Vec<_> = batches
                .into_iter()
                .map(|(lane, wave)| {
                    let wave_permit = permit.split(wave.len());
                    (lane, (wave, wave_permit))
                })
                .collect();
            drop(permit);
            staging::run_lanes(batches, parallelism, |(wave, wave_permit)| async move {
                self.background.check_terminal_error()?;
                self.stage_and_note_batch(wave, wave_permit).await
            })
            .await
        } else {
            staging::run_lanes_admitted(
                batches,
                parallelism,
                |wave| self.background.acquire_capacity(wave.len()),
                |wave, wave_permit| self.stage_and_note_batch(wave, wave_permit),
            )
            .await
        }
    }

    async fn stage_and_note_batch(
        &self,
        wave: Vec<DirectUploadObject>,
        permit: background::WindowPermit<'_>,
    ) -> Result<(), DirectClientError> {
        let statuses = self.stage_batch(wave).await?;
        if statuses.iter().any(|status| {
            !matches!(
                status.state,
                DirectSessionState::Freezing
                    | DirectSessionState::CompletingStaging
                    | DirectSessionState::StagedVerified
                    | DirectSessionState::Promoting
                    | DirectSessionState::Committed
            )
        }) {
            return Err(DirectClientError::Blocked);
        }
        self.note_staged(&statuses, permit).await;
        Ok(())
    }

    /// Stages one packed batch, resuming it in place after unanswered controls.
    ///
    /// The engine already replays one unanswered control a few times. When a
    /// longer outage still leaves a control unanswered, the same originals are
    /// staged again from the journal: Begin replays its exact operation, a
    /// status wave re-reads the authoritative session state, and only parts
    /// the server has not observed are granted again. This is the resume a
    /// restarted process performs, without abandoning the publication.
    ///
    /// # Errors
    /// Returns the engine's error, including `ControlUnavailable` once the
    /// bounded replays are spent.
    async fn stage_batch(
        &self,
        wave: Vec<DirectUploadObject>,
    ) -> Result<Vec<DirectSessionStatus>, DirectClientError> {
        let mut replays = 0;
        loop {
            let mut objects = wave.clone();
            for object in &mut objects {
                object.intent = self.store.active_attempt_intent(&object.intent).await?;
            }
            // Acquire discovery after local SQLite lookups so checkpoint
            // queueing under parallel batches cannot age the snapshot before
            // entering `upload_direct_batch`.
            let discovery = self.control.snapshot().await?;
            for object in &mut objects {
                object.discovery = discovery.clone();
            }

            match upload_direct_batch(&self.control, &self.store, &self.provider, objects).await {
                Err(DirectClientError::ControlUnavailable) if replays < MAX_BATCH_REPLAYS => {
                    replays += 1;
                    tokio::time::sleep(batch_replay_delay(replays)).await;
                }
                result => return result,
            }
        }
    }

    /// Packs objects in order into batches within the advertised item and
    /// control-byte limits.
    ///
    /// # Errors
    /// Refuses an object whose Begin alone exceeds the control-byte limit.
    fn pack_batches(
        &self,
        mut objects: std::collections::VecDeque<DirectUploadObject>,
        lane: staging::Lane,
    ) -> Result<Vec<(staging::Lane, Vec<DirectUploadObject>)>, DirectClientError> {
        let mut batches = Vec::new();
        while !objects.is_empty() {
            let mut wave = Vec::new();
            while wave.len() < self.capabilities.maximum_batch_items as usize {
                let Some(next) = objects.front() else {
                    break;
                };
                let mut intents: Vec<_> = wave
                    .iter()
                    .map(|object: &DirectUploadObject| object.intent.clone())
                    .collect();
                intents.push(next.intent.clone());
                let request = DirectBeginBatch {
                    operation_id: "00".repeat(32),
                    items: intents,
                };
                let bytes =
                    encode_direct_control(&request).map_err(|_| DirectClientError::Invalid)?;
                if bytes.len() > self.capabilities.maximum_control_bytes as usize {
                    break;
                }
                wave.push(objects.pop_front().ok_or(DirectClientError::Invalid)?);
            }
            if wave.is_empty() {
                return Err(DirectClientError::Invalid);
            }
            batches.push((lane, wave));
        }

        Ok(batches)
    }

    /// Replays all original completions until actual server-owned final commit.
    ///
    /// Callers stop adding files before invoking this barrier. Each compact
    /// request keeps its original operation, manifest and expected resource
    /// version even after logical progress. A timeout preserves the journal;
    /// it neither aborts nor authorizes an alternative provider effect.
    ///
    /// # Errors
    /// Refuses stale/changed discovery, source/placement mismatches, unknown or
    /// refused control state, unexpected responses, journal failures or timeout.
    pub async fn finish(&self, timeout: Duration) -> Result<(), DirectClientError> {
        self.finish_phase(timeout, None).await
    }

    /// Completes retained content while leaving visibility requests in the journal.
    ///
    /// Stage-only publication uses the same sealed manifest and durable run as
    /// ordinary publication. This barrier selects only original Content intents,
    /// pruning settled Content sessions as they confirm `Committed` while
    /// preserving any unresolved Visibility requests for a later [`Self::finish`].
    ///
    /// # Errors
    /// Refuses stale discovery, invalid retained content, mismatched completion
    /// replies, blocked state, an empty content journal or the original timeout.
    pub async fn finish_staged_content(&self, timeout: Duration) -> Result<(), DirectClientError> {
        self.finish_phase(timeout, Some(DirectDependencyPhase::Content))
            .await
    }
}

/// Commits authenticated source identity for a selected local retry journal.
///
/// # Errors
/// Refuses malformed/stale capability metadata or unsafe configured Hub URLs.
pub fn checkpoint_namespace(
    hub: &HubClient,
    capabilities: &DirectUploadCapabilities,
) -> Result<String, DirectClientError> {
    capabilities
        .validate_at_for(&discovery_target(capabilities), now()?)
        .map_err(|_| DirectClientError::Invalid)?;
    let _ = DirectHubControl::new(hub)?;
    let owner =
        encode_direct_control(&capabilities.target).map_err(|_| DirectClientError::Invalid)?;
    Ok(commitment(
        "journal-namespace",
        &[
            hub.base.as_bytes(),
            capabilities.deployment_id.as_bytes(),
            capabilities.principal_id.as_bytes(),
            &owner,
        ],
    ))
}

fn target_matches(target: &DirectUploadTarget, owner: &DirectCapabilitiesTarget) -> bool {
    match (target, owner) {
        (
            DirectUploadTarget::CacheObject { cache_id, .. },
            DirectCapabilitiesTarget::Cache { cache_id: expected },
        ) => cache_id == expected,
        (
            DirectUploadTarget::PublicationObject { publication_id, .. },
            DirectCapabilitiesTarget::Publication {
                publication_id: expected,
            },
        ) => publication_id == expected,
        (DirectUploadTarget::OciBlob { .. }, DirectCapabilitiesTarget::OciRepository { .. }) => {
            true
        }
        _ => false,
    }
}

fn commitment(domain: &str, members: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"aos.direct.adapter-operation.v1\0");
    for member in std::iter::once(domain.as_bytes()).chain(members.iter().copied()) {
        hash.update((member.len() as u64).to_be_bytes());
        hash.update(member);
    }
    hex::encode(hash.finalize())
}

fn now() -> Result<u64, DirectClientError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().saturating_add(10))
        .map_err(|_| DirectClientError::Invalid)
}

/// First pause before replaying an unavailable Complete; later pauses double.
const RETRY_INITIAL_DELAY: Duration = Duration::from_millis(250);

/// Cap on one pause between replays of the same Complete.
const RETRY_MAXIMUM_DELAY: Duration = Duration::from_secs(2);

/// Returns the pause before replay `attempt`, counting the first replay as 1.
fn retry_delay(attempt: u32) -> Duration {
    aos_core::retry::ExponentialBackoff::new(RETRY_INITIAL_DELAY, RETRY_MAXIMUM_DELAY)
        .delay_for_attempt(attempt.saturating_sub(1))
}

/// Whole-batch resumes after the engine's own control replays are spent.
const MAX_BATCH_REPLAYS: u32 = 3;

/// Returns the pause before whole-batch resume `replay`, counting from 1.
///
/// These follow an outage that already outlasted the engine's control
/// replays, so they start at one second and double to four.
fn batch_replay_delay(replay: u32) -> Duration {
    aos_core::retry::ExponentialBackoff::new(Duration::from_secs(1), Duration::from_secs(4))
        .delay_for_attempt(replay.saturating_sub(1))
}

/// Sends one retained Complete page, replaying it while only unavailable.
///
/// A reply whose refusals include `BlockedUnknown` returns as is, so the
/// caller keeps every other original of the page progressing; denied and
/// malformed refusals stay fatal for the page.
async fn execute_retry(
    control: &impl DirectUploadControl,
    request: &DirectUploadRequest,
) -> Result<DirectUploadResponse, DirectClientError> {
    let DirectUploadRequest::CompleteBatch(batch) = request else {
        return Err(DirectClientError::Invalid);
    };
    for attempt in 0..3 {
        // An unavailable control or item rarely recovers within milliseconds;
        // pause so the replay does not land in the same overloaded window.
        if attempt > 0 {
            tokio::time::sleep(retry_delay(attempt)).await;
        }
        let response = match control.execute(request).await {
            Err(DirectClientError::ControlUnavailable) if attempt < 2 => continue,
            result => result?,
        };
        response
            .validate()
            .map_err(|_| DirectClientError::Invalid)?;
        if response.operation_id != batch.operation_id {
            return Err(DirectClientError::Invalid);
        }
        // An HTTP success can still report a temporarily unavailable control.
        // Replay only this same retained Complete; any non-retryable item ends
        // the batch without dispatching another attempt or provider operation.
        if response.errors.is_empty() {
            return Ok(response);
        }
        if response
            .errors
            .iter()
            .any(|error| error.code == DirectItemErrorCode::Denied)
        {
            return Err(DirectClientError::Denied);
        }
        if response
            .errors
            .iter()
            .any(|error| error.code == DirectItemErrorCode::Expired)
        {
            return Err(DirectClientError::Blocked);
        }
        if !response.errors.iter().all(|error| {
            matches!(
                error.code,
                DirectItemErrorCode::Unavailable | DirectItemErrorCode::BlockedUnknown
            )
        }) {
            return Err(DirectClientError::Invalid);
        }
        // An unknown effect cannot settle within milliseconds, and the same
        // reply may already commit its neighbors. Return it for per-original
        // handling instead of replaying the whole page at once.
        if response
            .errors
            .iter()
            .any(|error| error.code == DirectItemErrorCode::BlockedUnknown)
        {
            return Ok(response);
        }
        if attempt < 2 {
            continue;
        }
        return Err(DirectClientError::ControlUnavailable);
    }
    Err(DirectClientError::ControlUnavailable)
}

#[cfg(test)]
mod retry_tests;

async fn before_deadline<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = Result<T, DirectClientError>>,
) -> Result<T, DirectClientError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(DirectClientError::ControlUnavailable);
    }
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| DirectClientError::ControlUnavailable)?
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[tokio::test]
    async fn held_snapshot_and_page_futures_end_at_original_finish_deadline() {
        for _ in 0..2 {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(20);
            let held = std::future::pending::<Result<(), DirectClientError>>();
            let result =
                tokio::time::timeout(Duration::from_secs(1), before_deadline(deadline, held))
                    .await
                    .unwrap();
            assert_eq!(result, Err(DirectClientError::ControlUnavailable));
        }
    }

    #[tokio::test]
    async fn elapsed_deadline_never_polls_a_new_control_effect() {
        let expired = tokio::time::Instant::now() - Duration::from_millis(1);
        let late = std::future::poll_fn(|_| -> std::task::Poll<Result<(), DirectClientError>> {
            panic!("expired finish dispatched a new control effect");
        });
        assert_eq!(
            before_deadline(expired, late).await,
            Err(DirectClientError::ControlUnavailable)
        );
    }
}

#[cfg(test)]
mod pending_restart_tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn restarted_pending_wave_sends_no_begin_or_provider_body_and_finishes_original() {
        let directory =
            std::env::temp_dir().join(format!("aos-direct-pending-test-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source_path = directory.join("source.nar");
        std::fs::write(&source_path, b"abc").unwrap();
        let checkpoint = directory.join("direct.sqlite");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let hub = HubClient::connect_with_token(&origin, "original-owned-bearer").unwrap();
        let profile = DirectProviderProfile {
            placement_id: WireInteger::new(1),
            placement_resource_version: WireInteger::new(1),
            write_spec_version: WireInteger::new(1),
            binding_id: WireInteger::new(1),
            binding_resource_version: WireInteger::new(1),
            binding_write_revision: WireInteger::new(1),
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            provider_origin: "https://provider.invalid".into(),
            profile_fingerprint: "af".repeat(32),
            private_policy_digest: "fe".repeat(32),
        };
        let capabilities = DirectUploadCapabilities {
            target: DirectCapabilitiesTarget::Cache {
                cache_id: "cache-1".into(),
            },
            requested_delivery_url: None,
            deployment_id: "deployment".into(),
            principal_id: "de".repeat(32),
            version: 1,
            capability: DIRECT_UPLOAD_CAPABILITY.into(),
            transfer_mode: DirectAdvertisedTransferMode::DirectRequired,
            config_generation: WireInteger::new(1),
            valid_until: WireInteger::new(now().unwrap() + 600),
            maximum_control_bytes: MAX_DIRECT_CONTROL_BYTES as u32,
            maximum_batch_items: 64,
            maximum_batch_parts: 64,
            maximum_inline_items: 0,
            maximum_inline_object_bytes: WireInteger::new(0),
            maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
            minimum_object_bytes: WireInteger::new(0),
            minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
            maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
            profiles: vec![profile.clone()],
        };
        let target = DirectUploadTarget::CacheObject {
            cache_id: "cache-1".into(),
            path: "nar/source.nar".into(),
        };
        let first = DirectUploadCoordinator::open(
            &hub,
            capabilities.clone(),
            &checkpoint,
            ProviderOptions::default(),
        )
        .await
        .unwrap();
        let target_bytes = encode_direct_control(&target).unwrap();
        let intent = DirectUploadIntent {
            version: 1,
            client_operation_id: commitment(
                "object-operation",
                &[first.store.run_id().as_bytes(), &target_bytes],
            ),
            target: target.clone(),
            expected_sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                .into(),
            byte_size: WireInteger::new(3),
            part_size: WireInteger::new(first.part_size()),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        };
        let placement = DirectPlacementRef {
            placement_id: profile.placement_id,
            placement_fingerprint: "ab".repeat(32),
            placement_resource_version: profile.placement_resource_version,
            write_spec_version: profile.write_spec_version,
            binding_id: profile.binding_id,
            binding_resource_version: profile.binding_resource_version,
            binding_write_revision: profile.binding_write_revision,
            profile_fingerprint: profile.profile_fingerprint,
            private_policy_digest: profile.private_policy_digest,
            checksum_algorithm: profile.checksum_algorithm,
        };
        let session = DirectSessionRef {
            session_id: "original-session-abc".into(),
            logical_fingerprint: intent.fingerprint().unwrap(),
        };
        let original_status = DirectSessionStatus {
            session: session.clone(),
            resource_version: WireInteger::new(1),
            intent: intent.clone(),
            placements: vec![placement.clone()],
            state: DirectSessionState::Active,
            parts: Vec::new(),
            next_cursor: None,
            outstanding_grants: false,
        };
        first.store.admit_intent(&intent).await.unwrap();
        first.store.admit_session(&original_status).await.unwrap();
        let observed = DirectManifestPart {
            part: DirectPart {
                part_number: 1,
                offset: WireInteger::new(0),
                byte_size: WireInteger::new(3),
                sha256: intent.expected_sha256.clone(),
                checksum: DirectPartChecksum {
                    algorithm: DirectChecksumAlgorithm::Sha256,
                    value: intent.expected_sha256.clone(),
                },
            },
            etag: "\"original-etag\"".into(),
        };
        first
            .store
            .record_server_part(&session, &placement, &observed)
            .await
            .unwrap();
        let manifest_digest = canonical_manifest_digest(&intent, &placement, &[observed]).unwrap();
        let manifests = vec![DirectManifestCommitment {
            placement,
            manifest_digest,
            part_count: 1,
        }];
        let manifest_bytes = encode_direct_control(&manifests).unwrap();
        let manifest_commitment = hex::encode(Sha256::digest(&manifest_bytes));
        let original_complete = DirectCompleteRequest {
            session: session.clone(),
            operation_id: commitment(
                "complete",
                &[
                    session.session_id.as_bytes(),
                    session.logical_fingerprint.as_bytes(),
                    manifest_commitment.as_bytes(),
                ],
            ),
            expected_resource_version: WireInteger::new(1),
            manifests,
        };
        first
            .store
            .admit_complete(&original_complete)
            .await
            .unwrap();
        drop(first);

        let second = DirectUploadCoordinator::open(
            &hub,
            capabilities,
            &checkpoint,
            ProviderOptions::default(),
        )
        .await
        .unwrap();
        // Only the original Complete request may reach the Hub: logical freeze,
        // queued verification, then commit. No Begin/grant/body path.
        let worker = std::thread::spawn(move || {
            let expected_batch = DirectBatch {
                operation_id: commitment(
                    "completion-barrier-wave",
                    &[original_complete.operation_id.as_bytes()],
                ),
                items: vec![original_complete.clone()],
            };
            let expected_body = encode_direct_control(&expected_batch).unwrap();
            let mut captured = Vec::new();
            for state in [
                DirectSessionState::Freezing,
                DirectSessionState::CompletingStaging,
                DirectSessionState::Committed,
            ] {
                let started = std::time::Instant::now();
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(started.elapsed() < Duration::from_secs(5));
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("local HTTP accept failed: {error}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let count = stream.read(&mut chunk).unwrap();
                    assert!(count > 0);
                    request.extend_from_slice(&chunk[..count]);
                    assert!(request.len() <= MAX_DIRECT_CONTROL_BYTES);
                    let Some(headers_end) =
                        request.windows(4).position(|bytes| bytes == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let headers = std::str::from_utf8(&request[..headers_end]).unwrap();
                    let lengths: Vec<_> = headers
                        .lines()
                        .filter_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .collect();
                    assert_eq!(lengths, vec![expected_body.len()]);
                    assert!(
                        headers
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .all(|(name, _)| !name.eq_ignore_ascii_case("transfer-encoding"))
                    );
                    let length = lengths[0];
                    if request.len() >= headers_end + 4 + length {
                        assert_eq!(request.len(), headers_end + 4 + length);
                        let request_body = &request[headers_end + 4..];
                        // Metadata identifiers can match payload substrings. Exact framing and the
                        // canonical control exclude provider data without guessing substrings.
                        assert_eq!(request_body, expected_body.as_slice());
                        let body: DirectBatch<DirectCompleteRequest> =
                            decode_direct_control(request_body).unwrap();
                        assert_eq!(body.items, vec![original_complete.clone()]);
                        assert!(
                            headers
                                .starts_with("POST /aos.hub.v1.DirectUploadService/CompleteBatch ")
                        );
                        captured.push(body.clone());
                        let response = DirectUploadResponse {
                            operation_id: body.operation_id,
                            sessions: vec![DirectSessionStatus {
                                state,
                                resource_version: WireInteger::new(2),
                                ..original_status.clone()
                            }],
                            grants: Vec::new(),
                            errors: Vec::new(),
                        };
                        let bytes = encode_direct_control(&response).unwrap();
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
                        stream.write_all(&bytes).unwrap();
                        break;
                    }
                }
            }
            captured
        });

        second
            .stage_paths(vec![super::super::DirectStagePath {
                source: source_path,
                expected_sha256: Some(intent.expected_sha256.clone()),
                target,
                phase: DirectDependencyPhase::Content,
            }])
            .await
            .unwrap();
        second.finish(Duration::from_secs(5)).await.unwrap();
        let captured = worker.join().unwrap();
        assert_eq!(captured.len(), 3);
        assert!(captured.iter().all(|request| request == &captured[0]));
        drop(second);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

pub(super) fn discovery_target(
    capabilities: &DirectUploadCapabilities,
) -> DirectCapabilitiesTarget {
    capabilities.requested_delivery_url.as_ref().map_or_else(
        || capabilities.target.clone(),
        |delivery_url| DirectCapabilitiesTarget::CacheDelivery {
            delivery_url: delivery_url.clone(),
        },
    )
}

impl DirectUploadCoordinator {
    /// Commits original OCI logical allocation custody before a bodyless POST.
    ///
    /// # Errors
    /// Refuses a non-OCI authenticated owner, changed source or journal failure.
    pub async fn prepare_oci_allocation(
        &self,
        sha256: &str,
        byte_size: u64,
    ) -> Result<aos_transfer::direct_upload::DirectOciAllocation, DirectClientError> {
        self.control.snapshot().await?;
        if !matches!(
            self.target(),
            DirectCapabilitiesTarget::OciRepository { .. }
        ) || byte_size < self.capabilities.minimum_object_bytes.get()
            || byte_size > self.capabilities.maximum_object_bytes.get()
        {
            return Err(DirectClientError::Invalid);
        }
        self.store.prepare_oci_allocation(sha256, byte_size).await
    }

    /// Retains a logical OCI owner after exact original allocation URI replay.
    ///
    /// # Errors
    /// Refuses changed original operation/source/owner or private custody failure.
    pub async fn retain_oci_allocation(
        &self,
        original: &aos_transfer::direct_upload::DirectOciAllocation,
        upload_id: &str,
    ) -> Result<aos_transfer::direct_upload::DirectOciAllocation, DirectClientError> {
        if !matches!(
            self.target(),
            DirectCapabilitiesTarget::OciRepository { .. }
        ) {
            return Err(DirectClientError::Invalid);
        }
        self.store.retain_oci_allocation(original, upload_id).await
    }

    /// Prunes a logical OCI allocation once server-side blob reuse is verified.
    ///
    /// # Errors
    /// Refuses a non-OCI owner, mismatched allocation record, or custody failure.
    pub async fn prune_oci_allocation(
        &self,
        original: &aos_transfer::direct_upload::DirectOciAllocation,
    ) -> Result<bool, DirectClientError> {
        if !matches!(
            self.target(),
            DirectCapabilitiesTarget::OciRepository { .. }
        ) {
            return Err(DirectClientError::Invalid);
        }
        self.store.prune_oci_allocation(original).await
    }
}

// Whole-call clocks include failed and cancelled work; no per-part hot-loop
// timestamps or object labels are retained.
struct PhaseClock<'a> {
    started: std::time::Instant,
    total: &'a std::sync::atomic::AtomicU64,
}

impl Drop for PhaseClock<'_> {
    fn drop(&mut self) {
        let millis = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = self.total.fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |old| Some(old.saturating_add(millis)),
        );
    }
}

#[cfg(test)]
mod part_size_tests {
    use super::completion_tests::{Fixture, fixture};
    use super::*;

    #[tokio::test]
    async fn adaptive_part_size_uses_8_mib_below_threshold_and_32_mib_for_large_objects() {
        let Fixture {
            directory,
            checkpoint,
            hub,
            capabilities,
            ..
        } = fixture();
        let coordinator = DirectUploadCoordinator::open(
            &hub,
            capabilities,
            &checkpoint,
            ProviderOptions::default(),
        )
        .await
        .unwrap();

        assert_eq!(coordinator.part_size(), 8 * 1024 * 1024);
        assert_eq!(coordinator.part_size_for(0), 8 * 1024 * 1024);
        assert_eq!(
            coordinator.part_size_for(LARGE_OBJECT_PART_THRESHOLD_BYTES - 1),
            8 * 1024 * 1024
        );
        assert_eq!(
            coordinator.part_size_for(LARGE_OBJECT_PART_THRESHOLD_BYTES),
            32 * 1024 * 1024
        );
        assert_eq!(
            coordinator.part_size_for(4 * 1024 * 1024 * 1024),
            32 * 1024 * 1024
        );

        drop(coordinator);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn adaptive_part_size_clamps_to_advertised_minimum_and_maximum_bounds() {
        let Fixture {
            directory,
            checkpoint,
            hub,
            mut capabilities,
            ..
        } = fixture();
        capabilities.minimum_part_bytes = WireInteger::new(16 * 1024 * 1024);
        capabilities.maximum_part_bytes = WireInteger::new(24 * 1024 * 1024);

        let coordinator = DirectUploadCoordinator::open(
            &hub,
            capabilities,
            &checkpoint,
            ProviderOptions::default(),
        )
        .await
        .unwrap();

        assert_eq!(coordinator.part_size(), 16 * 1024 * 1024);
        assert_eq!(coordinator.part_size_for(1024), 16 * 1024 * 1024);
        assert_eq!(
            coordinator.part_size_for(LARGE_OBJECT_PART_THRESHOLD_BYTES),
            24 * 1024 * 1024
        );

        drop(coordinator);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod completion_tests;

#[cfg(test)]
mod pipeline_tests;
