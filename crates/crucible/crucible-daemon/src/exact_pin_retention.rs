//! Durable exact-pin materialization selection for single-host retention.
//!
//! Semantic campaign pins deliberately do not choose an operational QEMU
//! checkpoint. This module owns that separate daemon-side choice and binds it
//! to the exact current pin fact:
//!
//! ```text
//! <root>/writer.lock
//! <root>/records/<key-prefix>/<selection-key>
//! ```
//!
//! A record is a bounded canonical value containing the campaign name,
//! configuration, latest accepted pin fact, and authenticated exact-checkpoint
//! root. The record key is derived from campaign name plus configuration.
//! Replacement is atomic and directory-synced. A lifetime writer lock excludes
//! a second cooperating daemon, while [`ExactPinRetentionFence`] excludes
//! mutation in the owning process during GC plan/apply inventory.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_campaign::{
    CampaignCodecError, CampaignFactId, CampaignHash, CampaignName, CampaignRepository,
    CampaignRepositoryError, CampaignSnapshotId, ConfigurationId, ExactCheckpointId, PinRetention,
};
use crucible_control_api::lifecycle::LifecycleApiError;
use rustix::fs::{FlockOperation, flock};
use thiserror::Error;

use crate::crucible_artifact::decode_crucible_configuration_artifact_from_repository;
use crate::{
    CrucibleArtifactError, ExactCheckpointStore, ExactCheckpointStoreError,
    LoadedProductionExactCheckpoint, decode_crucible_scenario_artifact,
    exact_checkpoint_restore::authenticate_production_exact_checkpoint_replay_oracle_promotion,
};

/// Maximum durable selection records in one single-host owner journal.
pub const MAX_EXACT_PIN_MATERIALIZATION_SELECTIONS: u64 = 64_000_000;
/// Canonical sibling directory of the packaged assignment ledger.
pub const EXACT_PIN_MATERIALIZATION_DIRECTORY: &str = "exact-pin-materializations";

const SELECTION_MAGIC: &[u8] = b"crucible.executor.exact-pin-materialization-selection.v1\0";
const SELECTION_KEY_DOMAIN: &str = "crucible.executor.exact-pin-materialization-selection-key.v1";
const SELECTION_CHECKSUM_DOMAIN: &str = "crucible.executor.exact-pin-materialization-selection.v1";
const MAX_SELECTION_RECORD_BYTES: u64 = 4 * 1024;
const RECORDS_DIRECTORY: &str = "records";
const WRITER_LOCK: &str = "writer.lock";

static STAGING_ORDINAL: AtomicU64 = AtomicU64::new(1);

/// One authenticated operational materialization selected for a semantic pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactPinMaterializationSelection {
    campaign: CampaignName,
    configuration: ConfigurationId,
    pin_fact: CampaignFactId,
    checkpoint: ExactCheckpointId,
}

/// Durable replay proof paired with one exact-pin selection awaiting publication.
pub struct PreparedExactPinMaterializationSelection {
    selection: ExactPinMaterializationSelection,
}

impl std::fmt::Debug for PreparedExactPinMaterializationSelection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedExactPinMaterializationSelection")
            .field("selection", &self.selection)
            .finish_non_exhaustive()
    }
}

impl ExactPinMaterializationSelection {
    /// Authenticates one exact checkpoint against a current semantic exact pin.
    ///
    /// This read-only preparation intentionally occurs before the selection
    /// journal is mutably borrowed. A composition can therefore follow the GC
    /// lock order (`campaign ref` before `selection journal`) without holding a
    /// journal mutex across repository or checkpoint-store I/O. If the pin
    /// changes before the prepared value is stored, later GC treats the record
    /// as stale rather than rooting it.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError::PinNotExact`] if the configuration is
    /// not currently projected as an exact pin,
    /// [`ExactPinRetentionError::CheckpointConfigurationMismatch`] if the
    /// checkpoint materializes another configuration, or a campaign or
    /// checkpoint-store authentication error.
    pub fn prepare(
        repository: &CampaignRepository,
        checkpoints: &ExactCheckpointStore,
        campaign: &CampaignName,
        configuration: ConfigurationId,
        checkpoint: ExactCheckpointId,
    ) -> Result<Self, ExactPinRetentionError> {
        Self::prepare_with_checkpoint(repository, checkpoints, campaign, configuration, checkpoint)
            .map(|(selection, _loaded)| selection)
    }

    /// Authenticates an imported exact pin and resume-ready production checkpoint.
    ///
    /// The pin is read from `snapshot` rather than a mutable campaign ref, so
    /// an archive importer can validate the complete destination closure before
    /// publishing `campaign`. The production checkpoint then undergoes the
    /// same scenario-aware scheduler and replay-oracle validation as a live
    /// resume admission. Import derives authority from durable closure proof;
    /// the selection journal supplies the one-shot campaign/configuration key.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] when the snapshot does not contain
    /// the exact declared pin, replay artifacts cannot be decoded through their
    /// authenticated selections, the checkpoint is not a production closure,
    /// or its complete resume basis is invalid or lacks matching replay proof.
    pub(crate) fn prepare_at_snapshot(
        repository: &CampaignRepository,
        checkpoints: &ExactCheckpointStore,
        campaign: &CampaignName,
        snapshot: CampaignSnapshotId,
        configuration: ConfigurationId,
        pin_fact: CampaignFactId,
        checkpoint: ExactCheckpointId,
    ) -> Result<PreparedExactPinMaterializationSelection, ExactPinRetentionError> {
        authenticate_archive_checkpoint(
            repository,
            checkpoints,
            snapshot,
            configuration,
            pin_fact,
            checkpoint,
        )?;
        Ok(PreparedExactPinMaterializationSelection {
            selection: Self {
                campaign: campaign.clone(),
                configuration,
                pin_fact,
                checkpoint,
            },
        })
    }

    /// Reauthenticates this durable selection against the current exact pin.
    ///
    /// The returned checkpoint has a fully authenticated single-node child set
    /// or production manifest/index closure. A restore owner must still retain
    /// its campaign resume precondition while turning the immutable selection
    /// into a live execution, and must explicitly select the matching root
    /// representation.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] if the current semantic pin is
    /// absent or changed, the checkpoint materializes another configuration,
    /// or campaign/checkpoint authentication fails.
    pub(crate) fn authenticate_current(
        &self,
        repository: &CampaignRepository,
        checkpoints: &ExactCheckpointStore,
    ) -> Result<LoadedProductionExactCheckpoint, ExactPinRetentionError> {
        let current = current_exact_pin_fact(repository, &self.campaign, self.configuration)?;
        if current != self.pin_fact {
            return Err(ExactPinRetentionError::StaleSelection {
                recorded: self.pin_fact,
                current,
            });
        }
        load_checkpoint_for_configuration(checkpoints, self.checkpoint, self.configuration)
    }

    fn prepare_with_checkpoint(
        repository: &CampaignRepository,
        checkpoints: &ExactCheckpointStore,
        campaign: &CampaignName,
        configuration: ConfigurationId,
        checkpoint: ExactCheckpointId,
    ) -> Result<(Self, LoadedProductionExactCheckpoint), ExactPinRetentionError> {
        let pin_fact = current_exact_pin_fact(repository, campaign, configuration)?;
        let loaded = load_checkpoint_for_configuration(checkpoints, checkpoint, configuration)?;
        Ok((
            Self {
                campaign: campaign.clone(),
                configuration,
                pin_fact,
                checkpoint,
            },
            loaded,
        ))
    }

    /// Returns the campaign whose current pin projection owns the selection.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the exact modeled configuration retained by the checkpoint.
    #[must_use]
    pub const fn configuration(&self) -> ConfigurationId {
        self.configuration
    }

    /// Returns the latest accepted exact-pin fact authorizing the selection.
    #[must_use]
    pub const fn pin_fact(&self) -> CampaignFactId {
        self.pin_fact
    }

    /// Returns the complete authenticated exact-checkpoint closure root.
    #[must_use]
    pub const fn checkpoint(&self) -> ExactCheckpointId {
        self.checkpoint
    }
}

pub(crate) fn authenticate_archive_checkpoint(
    repository: &CampaignRepository,
    checkpoints: &ExactCheckpointStore,
    snapshot: CampaignSnapshotId,
    configuration: ConfigurationId,
    pin_fact: CampaignFactId,
    checkpoint: ExactCheckpointId,
) -> Result<(), ExactPinRetentionError> {
    let mut pin = None;
    repository.visit_pin_retention_roots_at(snapshot, &mut |record| {
        if record.request().change.configuration() == configuration {
            pin = Some(record);
        }
    })?;
    let pin = pin.ok_or(ExactPinRetentionError::PinNotExactAtSnapshot {
        snapshot,
        configuration,
    })?;
    if pin.retention() != PinRetention::Exact || pin.fact() != pin_fact {
        return Err(ExactPinRetentionError::PinFactMismatch {
            expected: pin_fact,
            actual: pin.fact(),
        });
    }

    let loaded = load_checkpoint_for_configuration(checkpoints, checkpoint, configuration)?;
    let production = &loaded;

    let scenario_artifact = repository.load_scenario_artifact(pin.scenario_artifact())?;
    let scenario = decode_crucible_scenario_artifact(&scenario_artifact)?;
    let configuration_artifact =
        repository.load_configuration_artifact(pin.configuration_artifact())?;
    let decoded = decode_crucible_configuration_artifact_from_repository(
        &scenario,
        &scenario_artifact,
        &configuration_artifact,
        repository,
    )?;
    if ConfigurationId::from_hash(CampaignHash::from_bytes(decoded.id().bytes)) != configuration {
        return Err(ExactPinRetentionError::CheckpointConfigurationMismatch {
            expected: configuration,
            actual: ConfigurationId::from_hash(CampaignHash::from_bytes(decoded.id().bytes)),
        });
    }

    if production.scenario() != scenario.scenario_def().id() {
        return Err(ExactPinRetentionError::CheckpointScenarioMismatch { checkpoint });
    }
    let raw = production
        .promotion_source()
        .ok_or(ExactPinRetentionError::CheckpointReplayOracleNotReady { checkpoint })?;
    // A destination store starts without process-local live promotion claims.
    // The imported immutable raw/promoted pair must prove its own relationship.
    authenticate_production_exact_checkpoint_replay_oracle_promotion(
        checkpoints,
        raw,
        checkpoint,
        &scenario,
        &crate::ExecutionCancellation::default(),
    )
    .map(|_| ())
    .map_err(|_| ExactPinRetentionError::CheckpointReplayOracleNotReady { checkpoint })
}

fn current_exact_pin_fact(
    repository: &CampaignRepository,
    campaign: &CampaignName,
    configuration: ConfigurationId,
) -> Result<CampaignFactId, ExactPinRetentionError> {
    let mut pin_fact = None;
    repository.visit_pin_retention_roots(campaign.as_str(), &mut |record| {
        if record.request().change.configuration() == configuration
            && record.retention() == PinRetention::Exact
        {
            pin_fact = Some(record.fact());
        }
    })?;
    pin_fact.ok_or_else(|| ExactPinRetentionError::PinNotExact {
        campaign: campaign.clone(),
        configuration,
    })
}

/// Loads a production checkpoint and checks its pinned configuration.
///
/// # Errors
///
/// Returns an error if the root is incomplete or names another configuration.
pub(crate) fn load_checkpoint_for_configuration(
    checkpoints: &ExactCheckpointStore,
    checkpoint: ExactCheckpointId,
    configuration: ConfigurationId,
) -> Result<LoadedProductionExactCheckpoint, ExactPinRetentionError> {
    let loaded = checkpoints.load_attempt_checkpoint(checkpoint)?;
    let checkpoint_configuration =
        ConfigurationId::from_hash(CampaignHash::from_bytes(loaded.configuration().bytes));
    if checkpoint_configuration != configuration {
        return Err(ExactPinRetentionError::CheckpointConfigurationMismatch {
            expected: configuration,
            actual: checkpoint_configuration,
        });
    }
    Ok(loaded)
}

/// Result of one idempotent exact-pin materialization selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExactPinSelectionDisposition {
    /// No record existed and this call durably stored the selection.
    Stored,
    /// A prior selection existed and this call durably replaced it.
    Replaced,
    /// The exact same selection was already durable.
    Existing,
}

/// Result of removing one stale or no-longer-required selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExactPinSelectionClearDisposition {
    /// One durable selection was removed.
    Removed,
    /// No selection existed for the exact campaign/configuration key.
    Absent,
}

/// Exclusive read authority over one stable exact-pin selection inventory.
pub trait ExactPinRetentionFence {
    /// Loads one exact selection by its semantic campaign/configuration key.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] when the record is unreadable,
    /// malformed, corrupt, or stored under a key other than its canonical key.
    fn selection(
        &mut self,
        campaign: &CampaignName,
        configuration: ConfigurationId,
    ) -> Result<Option<ExactPinMaterializationSelection>, ExactPinRetentionError>;
}

/// Separate maintenance capability for exact-pin checkpoint selections.
pub trait ExactPinRetentionAdmin {
    /// Acquires exclusive selection-inventory authority.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] when stable inventory authority cannot
    /// be established.
    fn acquire_exact_pin_retention_fence(
        &mut self,
    ) -> Result<Box<dyn ExactPinRetentionFence + '_>, ExactPinRetentionError>;
}

/// Restart-safe single-writer exact-pin materialization journal.
pub struct DirectoryExactPinMaterializationStore {
    root: PathBuf,
    selection_records: u64,
    writer_lock: File,
}

impl Drop for DirectoryExactPinMaterializationStore {
    fn drop(&mut self) {
        // A fork can retain this open-file description until exec closes it.
        // Release ownership with the journal owner so an inherited or
        // duplicated descriptor cannot extend the writer lease.
        let _ = flock(&self.writer_lock, FlockOperation::Unlock);
    }
}

impl DirectoryExactPinMaterializationStore {
    /// Opens a durable journal and acquires its lifetime single-writer lock.
    ///
    /// The directory must live outside every blob leaf inventoried by campaign
    /// GC. Selection records are operational owner state, not immutable campaign
    /// objects.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] when the directory or lock cannot be
    /// created, synchronized, or exclusively acquired.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, ExactPinRetentionError> {
        let root = root.into();
        create_directory_durable(&root, "create-selection-root")?;
        create_directory_durable(&root.join(RECORDS_DIRECTORY), "create-selection-records")?;
        let lock_path = root.join(WRITER_LOCK);
        let writer_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| io_error("open-selection-writer-lock", &lock_path, source))?;
        flock(&writer_lock, FlockOperation::NonBlockingLockExclusive).map_err(|source| {
            io_error(
                "lock-selection-writer",
                &lock_path,
                std::io::Error::from_raw_os_error(source.raw_os_error()),
            )
        })?;
        sync_directory(&root, "sync-selection-root-on-open")?;
        let selection_records = count_selection_records(&root.join(RECORDS_DIRECTORY))?;
        Ok(Self {
            root,
            selection_records,
            writer_lock,
        })
    }

    /// Returns the physical operational journal root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Durably stores one previously authenticated exact-pin selection.
    ///
    /// Callers construct `selection` with
    /// [`ExactPinMaterializationSelection::prepare`] before acquiring mutable
    /// journal authority. That split avoids holding the journal lock across
    /// repository or checkpoint-store I/O and preserves the global GC lock
    /// order. Exact replay is read-only except for re-syncing the containing
    /// directory after a prior commit-indeterminate replacement.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] for a record limit, corruption, or
    /// durable persistence failure.
    pub fn select(
        &mut self,
        selection: ExactPinMaterializationSelection,
    ) -> Result<ExactPinSelectionDisposition, ExactPinRetentionError> {
        self.select_inner(&selection)
    }

    fn select_inner(
        &mut self,
        selection: &ExactPinMaterializationSelection,
    ) -> Result<ExactPinSelectionDisposition, ExactPinRetentionError> {
        let path = self.selection_path(&selection.campaign, selection.configuration);
        if let Some(existing) = read_selection(&path, &selection.campaign, selection.configuration)?
        {
            if existing == *selection {
                sync_record_parent(&path)?;
                return Ok(ExactPinSelectionDisposition::Existing);
            }
            replace_record(&path, &encode_selection(selection))?;
            return Ok(ExactPinSelectionDisposition::Replaced);
        }

        if self.selection_records >= MAX_EXACT_PIN_MATERIALIZATION_SELECTIONS {
            return Err(ExactPinRetentionError::SelectionLimit);
        }
        if let Err(source) = replace_record(&path, &encode_selection(selection)) {
            self.selection_records = count_selection_records(&self.root.join(RECORDS_DIRECTORY))?;
            return Err(source);
        }
        self.selection_records = self
            .selection_records
            .checked_add(1)
            .ok_or(ExactPinRetentionError::SelectionLimit)?;
        Ok(ExactPinSelectionDisposition::Stored)
    }

    /// Durably installs an imported selection without replacing another owner.
    ///
    /// An identical record is idempotent. A different record for the same
    /// campaign/configuration key fails before mutation, so a campaign import
    /// that later loses its head compare-and-swap cannot overwrite retention
    /// selected by a preexisting campaign.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError::SelectionConflict`] for a different
    /// existing record, or the same persistence and bounds failures as
    /// [`Self::select`].
    pub(crate) fn select_import_if_absent(
        &mut self,
        prepared: PreparedExactPinMaterializationSelection,
    ) -> Result<ExactPinSelectionDisposition, ExactPinRetentionError> {
        let PreparedExactPinMaterializationSelection { selection, .. } = prepared;
        self.select_import_if_absent_inner(&selection)
    }

    fn select_import_if_absent_inner(
        &mut self,
        selection: &ExactPinMaterializationSelection,
    ) -> Result<ExactPinSelectionDisposition, ExactPinRetentionError> {
        let path = self.selection_path(&selection.campaign, selection.configuration);
        if let Some(existing) = read_selection(&path, &selection.campaign, selection.configuration)?
        {
            if existing == *selection {
                sync_record_parent(&path)?;
                return Ok(ExactPinSelectionDisposition::Existing);
            }
            return Err(ExactPinRetentionError::SelectionConflict {
                campaign: selection.campaign.clone(),
                configuration: selection.configuration,
            });
        }

        if self.selection_records >= MAX_EXACT_PIN_MATERIALIZATION_SELECTIONS {
            return Err(ExactPinRetentionError::SelectionLimit);
        }
        if let Err(source) = replace_record(&path, &encode_selection(selection)) {
            self.selection_records = count_selection_records(&self.root.join(RECORDS_DIRECTORY))?;
            return Err(source);
        }
        self.selection_records = self
            .selection_records
            .checked_add(1)
            .ok_or(ExactPinRetentionError::SelectionLimit)?;
        Ok(ExactPinSelectionDisposition::Stored)
    }

    /// Removes one operational selection without mutating campaign semantics.
    ///
    /// GC already ignores records whose pin fact is not current. This operation
    /// reclaims bounded journal namespace after unpin or replacement workflows.
    ///
    /// # Errors
    ///
    /// Returns [`ExactPinRetentionError`] when an existing record is malformed
    /// or its durable removal cannot be synchronized.
    pub fn clear(
        &mut self,
        campaign: &CampaignName,
        configuration: ConfigurationId,
    ) -> Result<ExactPinSelectionClearDisposition, ExactPinRetentionError> {
        let path = self.selection_path(campaign, configuration);
        if read_selection(&path, campaign, configuration)?.is_none() {
            sync_record_parent(&path)?;
            return Ok(ExactPinSelectionClearDisposition::Absent);
        }
        fs::remove_file(&path)
            .map_err(|source| io_error("remove-selection-record", &path, source))?;
        self.selection_records = self
            .selection_records
            .checked_sub(1)
            .ok_or_else(|| corrupt("selection-record-count-underflow"))?;
        sync_record_parent(&path)?;
        Ok(ExactPinSelectionClearDisposition::Removed)
    }

    fn selection_path(&self, campaign: &CampaignName, configuration: ConfigurationId) -> PathBuf {
        selection_path(&self.root, campaign, configuration)
    }
}

impl ExactPinRetentionAdmin for DirectoryExactPinMaterializationStore {
    fn acquire_exact_pin_retention_fence(
        &mut self,
    ) -> Result<Box<dyn ExactPinRetentionFence + '_>, ExactPinRetentionError> {
        Ok(Box::new(DirectoryExactPinRetentionFence { store: self }))
    }
}

struct DirectoryExactPinRetentionFence<'a> {
    store: &'a DirectoryExactPinMaterializationStore,
}

impl ExactPinRetentionFence for DirectoryExactPinRetentionFence<'_> {
    fn selection(
        &mut self,
        campaign: &CampaignName,
        configuration: ConfigurationId,
    ) -> Result<Option<ExactPinMaterializationSelection>, ExactPinRetentionError> {
        let path = self.store.selection_path(campaign, configuration);
        read_selection(&path, campaign, configuration)
    }
}

/// Failure to authenticate, persist, or inventory exact-pin materialization.
#[derive(Debug, Error)]
pub enum ExactPinRetentionError {
    /// The current semantic projection does not contain the requested exact pin.
    #[error("campaign {campaign:?} configuration {configuration} is not currently exact-pinned")]
    PinNotExact {
        /// Exact campaign name requested by the maintenance owner.
        campaign: CampaignName,
        /// Exact modeled configuration requested by the maintenance owner.
        configuration: ConfigurationId,
    },
    /// The imported source snapshot does not project the requested configuration.
    #[error("campaign snapshot {snapshot} does not contain exact pin {configuration}")]
    PinNotExactAtSnapshot {
        /// Exact imported campaign snapshot being authenticated.
        snapshot: CampaignSnapshotId,
        /// Requested modeled configuration.
        configuration: ConfigurationId,
    },
    /// The archive declaration does not name the snapshot's exact pin fact.
    #[error("archive exact-pin fact mismatch: expected {expected}, got {actual}")]
    PinFactMismatch {
        /// Exact fact declared by the archive manifest.
        expected: CampaignFactId,
        /// Current projected fact authenticated from the imported snapshot.
        actual: CampaignFactId,
    },
    /// The checkpoint materializes a different modeled configuration.
    #[error("exact checkpoint configuration mismatch: expected {expected}, got {actual}")]
    CheckpointConfigurationMismatch {
        /// Exact semantic pin target.
        expected: ConfigurationId,
        /// Configuration authenticated from checkpoint metadata.
        actual: ConfigurationId,
    },
    /// The imported checkpoint names another execution-model scenario.
    #[error("exact checkpoint {checkpoint} does not match the pinned scenario")]
    CheckpointScenarioMismatch {
        /// Imported exact-checkpoint root.
        checkpoint: ExactCheckpointId,
    },
    /// The production closure lacks matching source-bound replay-oracle evidence.
    #[error("exact checkpoint {checkpoint} is not replay-oracle ready")]
    CheckpointReplayOracleNotReady {
        /// Imported exact-checkpoint root.
        checkpoint: ExactCheckpointId,
    },
    /// A durable materialization selection names an earlier exact-pin fact.
    #[error("exact-pin materialization selection is stale: recorded {recorded}, current {current}")]
    StaleSelection {
        /// Pin fact authenticated when the selection was stored.
        recorded: CampaignFactId,
        /// Latest exact-pin fact for the same configuration.
        current: CampaignFactId,
    },
    /// Another operational selection already owns this campaign/configuration key.
    #[error("exact-pin import conflicts with campaign {campaign:?} configuration {configuration}")]
    SelectionConflict {
        /// Destination campaign whose record was preserved.
        campaign: CampaignName,
        /// Semantic configuration whose record was preserved.
        configuration: ConfigurationId,
    },
    /// The bounded operational journal has no capacity for another key.
    #[error("exact-pin materialization selection limit exceeded")]
    SelectionLimit,
    /// One durable record or journal path violated its canonical contract.
    #[error("exact-pin materialization journal is corrupt: {reason}")]
    Corrupt {
        /// Stable corruption category.
        reason: &'static str,
    },
    /// Campaign semantic-pin authentication failed.
    #[error(transparent)]
    Campaign(#[from] CampaignRepositoryError),
    /// Crucible scenario or configuration artifact authentication failed.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// Complete production checkpoint resume-basis authentication failed.
    #[error(transparent)]
    Lifecycle(#[from] LifecycleApiError),
    /// Exact-checkpoint root or metadata authentication failed.
    #[error(transparent)]
    Checkpoint(#[from] ExactCheckpointStoreError),
    /// A typed campaign identity in a durable record was malformed.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// A durable filesystem operation failed.
    #[error("exact-pin materialization {operation} failed for {}: {source}", path.display())]
    Io {
        /// Stable operation category.
        operation: &'static str,
        /// Exact affected path.
        path: PathBuf,
        /// Underlying filesystem failure.
        #[source]
        source: std::io::Error,
    },
}

fn selection_path(root: &Path, campaign: &CampaignName, configuration: ConfigurationId) -> PathBuf {
    let key = selection_key(campaign, configuration).to_hex();
    root.join(RECORDS_DIRECTORY).join(&key[..2]).join(key)
}

fn selection_key(campaign: &CampaignName, configuration: ConfigurationId) -> CampaignHash {
    let campaign = campaign.as_str().as_bytes();
    let mut material = Vec::with_capacity(2 + campaign.len() + 32);
    material.extend_from_slice(&(campaign.len() as u16).to_be_bytes());
    material.extend_from_slice(campaign);
    material.extend_from_slice(&configuration.as_hash().as_bytes());
    CampaignHash::derive(SELECTION_KEY_DOMAIN, &material)
}

fn encode_selection(selection: &ExactPinMaterializationSelection) -> Vec<u8> {
    let campaign = selection.campaign.as_str().as_bytes();
    let fact = selection.pin_fact.to_text();
    let checkpoint = selection.checkpoint.to_text();
    let mut bytes = Vec::with_capacity(
        SELECTION_MAGIC.len() + campaign.len() + fact.len() + checkpoint.len() + 104,
    );
    bytes.extend_from_slice(SELECTION_MAGIC);
    push_bounded_string(&mut bytes, campaign);
    bytes.extend_from_slice(&selection.configuration.as_hash().as_bytes());
    push_bounded_string(&mut bytes, fact.as_bytes());
    push_bounded_string(&mut bytes, checkpoint.as_bytes());
    let checksum = CampaignHash::derive(SELECTION_CHECKSUM_DOMAIN, &bytes);
    bytes.extend_from_slice(&checksum.as_bytes());
    bytes
}

fn decode_selection(
    bytes: &[u8],
) -> Result<ExactPinMaterializationSelection, ExactPinRetentionError> {
    if bytes.len() as u64 > MAX_SELECTION_RECORD_BYTES
        || bytes.len() < SELECTION_MAGIC.len() + 2 + 32 + 2 + 2 + 32
        || !bytes.starts_with(SELECTION_MAGIC)
    {
        return Err(corrupt("selection-record-shape"));
    }
    let (body, checksum) = bytes.split_at(bytes.len() - 32);
    if CampaignHash::derive(SELECTION_CHECKSUM_DOMAIN, body).as_bytes() != checksum {
        return Err(corrupt("selection-record-checksum"));
    }
    let mut cursor = SelectionCursor::new(&body[SELECTION_MAGIC.len()..]);
    let campaign = CampaignName::new(cursor.string()?)?;
    let configuration = ConfigurationId::from_hash(CampaignHash::from_bytes(cursor.fixed()?));
    let pin_fact = CampaignFactId::parse(&cursor.string()?)?;
    let checkpoint = ExactCheckpointId::parse(&cursor.string()?)?;
    if !cursor.is_empty() {
        return Err(corrupt("selection-record-trailing-bytes"));
    }
    Ok(ExactPinMaterializationSelection {
        campaign,
        configuration,
        pin_fact,
        checkpoint,
    })
}

fn read_selection(
    path: &Path,
    campaign: &CampaignName,
    configuration: ConfigurationId,
) -> Result<Option<ExactPinMaterializationSelection>, ExactPinRetentionError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => metadata,
        Ok(_) => return Err(corrupt("selection-record-is-not-file")),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error("stat-selection-record", path, source)),
    };
    if metadata.len() > MAX_SELECTION_RECORD_BYTES {
        return Err(corrupt("selection-record-size"));
    }
    let bytes = crate::anchored_fs::read_bounded_file(path, MAX_SELECTION_RECORD_BYTES).map_err(
        |error| match error {
            crate::anchored_fs::BoundedReadFileError::TooLarge => {
                corrupt("selection-record-length-changed")
            }
            crate::anchored_fs::BoundedReadFileError::Io { stage, source } => {
                let operation = match stage {
                    crate::anchored_fs::BoundedReadStage::Open => "open-selection-record",
                    crate::anchored_fs::BoundedReadStage::Stat => "stat-selection-record",
                    crate::anchored_fs::BoundedReadStage::Read => "read-selection-record",
                };
                io_error(operation, path, source)
            }
        },
    )?;
    if bytes.len() as u64 != metadata.len() {
        return Err(corrupt("selection-record-length-changed"));
    }
    let selection = decode_selection(&bytes)?;
    if selection.campaign != *campaign
        || selection.configuration != configuration
        || selection_path(
            path.parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .ok_or_else(|| corrupt("selection-record-path-depth"))?,
            campaign,
            configuration,
        ) != path
    {
        return Err(corrupt("selection-record-path-identity"));
    }
    Ok(Some(selection))
}

fn replace_record(path: &Path, bytes: &[u8]) -> Result<(), ExactPinRetentionError> {
    if bytes.len() as u64 > MAX_SELECTION_RECORD_BYTES {
        return Err(corrupt("selection-record-size"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| corrupt("selection-record-parent"))?;
    create_directory_durable(parent, "create-selection-record-shard")?;
    let ordinal = STAGING_ORDINAL.fetch_add(1, Ordering::Relaxed);
    let staging = parent.join(format!(".staging-{}-{ordinal}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|source| io_error("create-selection-staging", &staging, source))?;
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&staging);
        return Err(io_error("write-selection-staging", &staging, source));
    }
    fs::rename(&staging, path).map_err(|source| {
        let _ = fs::remove_file(&staging);
        io_error("publish-selection-record", path, source)
    })?;
    sync_directory(parent, "sync-selection-record-parent")
}

fn count_selection_records(root: &Path) -> Result<u64, ExactPinRetentionError> {
    let mut count = 0_u64;
    let shards = fs::read_dir(root)
        .map_err(|source| io_error("read-selection-record-root", root, source))?;
    for shard in shards {
        let shard = shard.map_err(|source| io_error("read-selection-shard", root, source))?;
        let shard_path = shard.path();
        let shard_name = shard
            .file_name()
            .into_string()
            .map_err(|_| corrupt("selection-shard-name"))?;
        if !is_lower_hex(&shard_name, 2)
            || !shard
                .file_type()
                .map_err(|source| io_error("stat-selection-shard", &shard_path, source))?
                .is_dir()
        {
            return Err(corrupt("selection-shard-shape"));
        }
        for record in fs::read_dir(&shard_path)
            .map_err(|source| io_error("read-selection-shard-records", &shard_path, source))?
        {
            let record = record
                .map_err(|source| io_error("read-selection-record-entry", &shard_path, source))?;
            let name = record
                .file_name()
                .into_string()
                .map_err(|_| corrupt("selection-record-name"))?;
            if is_staging_name(&name)
                && record
                    .file_type()
                    .map_err(|source| io_error("stat-selection-staging", &record.path(), source))?
                    .is_file()
            {
                count = count
                    .checked_add(1)
                    .ok_or(ExactPinRetentionError::SelectionLimit)?;
                if count > MAX_EXACT_PIN_MATERIALIZATION_SELECTIONS {
                    return Err(ExactPinRetentionError::SelectionLimit);
                }
                continue;
            }
            if !is_lower_hex(&name, 64)
                || !name.starts_with(&shard_name)
                || !record
                    .file_type()
                    .map_err(|source| io_error("stat-selection-record", &record.path(), source))?
                    .is_file()
            {
                return Err(corrupt("selection-record-entry-shape"));
            }
            count = count
                .checked_add(1)
                .ok_or(ExactPinRetentionError::SelectionLimit)?;
            if count > MAX_EXACT_PIN_MATERIALIZATION_SELECTIONS {
                return Err(ExactPinRetentionError::SelectionLimit);
            }
        }
    }
    Ok(count)
}

fn is_staging_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(".staging-") else {
        return false;
    };
    let Some((process, ordinal)) = suffix.split_once('-') else {
        return false;
    };
    !process.is_empty()
        && process.bytes().all(|byte| byte.is_ascii_digit())
        && !ordinal.is_empty()
        && ordinal.bytes().all(|byte| byte.is_ascii_digit())
}

fn push_bounded_string(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
    bytes.extend_from_slice(value);
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn create_directory_durable(
    path: &Path,
    operation: &'static str,
) -> Result<(), ExactPinRetentionError> {
    fs::create_dir_all(path).map_err(|source| io_error(operation, path, source))?;
    sync_directory(path, operation)?;
    if let Some(parent) = path.parent() {
        sync_directory(parent, operation)?;
    }
    Ok(())
}

fn sync_record_parent(path: &Path) -> Result<(), ExactPinRetentionError> {
    let parent = path
        .parent()
        .ok_or_else(|| corrupt("selection-record-parent"))?;
    sync_directory(parent, "sync-existing-selection-record-parent")
}

fn sync_directory(path: &Path, operation: &'static str) -> Result<(), ExactPinRetentionError> {
    crate::anchored_fs::sync_directory(path).map_err(|source| io_error(operation, path, source))
}

fn io_error(
    operation: &'static str,
    path: &Path,
    source: std::io::Error,
) -> ExactPinRetentionError {
    ExactPinRetentionError::Io {
        operation,
        path: path.to_owned(),
        source,
    }
}

const fn corrupt(reason: &'static str) -> ExactPinRetentionError {
    ExactPinRetentionError::Corrupt { reason }
}

struct SelectionCursor<'a> {
    remaining: &'a [u8],
}

impl<'a> SelectionCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ExactPinRetentionError> {
        if self.remaining.len() < N {
            return Err(corrupt("selection-record-truncated"));
        }
        let mut value = [0_u8; N];
        value.copy_from_slice(&self.remaining[..N]);
        self.remaining = &self.remaining[N..];
        Ok(value)
    }

    fn string(&mut self) -> Result<String, ExactPinRetentionError> {
        let length = usize::from(u16::from_be_bytes(self.fixed()?));
        if self.remaining.len() < length {
            return Err(corrupt("selection-record-truncated-string"));
        }
        let value = std::str::from_utf8(&self.remaining[..length])
            .map_err(|_| corrupt("selection-record-string-utf8"))?
            .to_owned();
        self.remaining = &self.remaining[length..];
        Ok(value)
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

#[cfg(test)]
mod tests;
