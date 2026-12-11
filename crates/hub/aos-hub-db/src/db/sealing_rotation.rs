//! Durable sealing-key rotation state machine and backup-archive retention
//! catalogue (`LIFE-9`, `LIFE-19`, `LIFE-22`).
//!
//! Both records are persisted as closed JSON documents in `instance_config`
//! with atomic compare-and-swap transitions so they work uniformly across
//! SQLite, PostgreSQL, MySQL, and Worker SqlDO without adding a schema
//! migration:
//!
//! ```text
//! instance_config keys:
//!   sealing_key_rotation_state    closed JSON SealingKeyRotationRecord
//!   backup_retention_catalogue    closed JSON BackupRetentionCatalogue
//! ```
//!
//! # Sealing-key rotation lifecycle (`LIFE-9`, `LIFE-19`)
//!
//! ```text
//! Stable(active=K1)
//!   -- announce(K2) --> Announced(active=K1, pending=K2)
//!   -- [every registered replica acks holding {K1, K2} at current generation]
//!   -- begin_reseal --> Resealing(active=K2, retiring+={K1})
//!   -- [all live rows in org_idp_configs / draft_signing_key / invitations resealed to K2]
//!   -- complete_reseal --> Stable(active=K2, retiring+={K1})
//!   -- [zero live rows AND zero retained backup archives reference K1]
//!   -- retire(K1) --> Stable(active=K2, retired+={K1})
//!   -- [no registered replica still holds K1 in its keyring]
//!   -- forget_retired(K1) --> Stable(active=K2)
//! ```
//!
//! Re-registering an existing replica clears its keyring acknowledgement
//! because a restarted process may come back with a smaller keyring.
//!
//! # Backup retention coverage (`LIFE-19`, `LIFE-22`)
//!
//! [`BackupRetentionCatalogue`] records retained backup archives, their schema
//! generation, whether they have been restore-drilled, the sealing `key_id`s
//! referenced by their encrypted rows, and their retention deadline.
//! [`Database::remove_retained_backup_archive`] refuses to prune any archive
//! still inside its retention horizon or any archive whose deletion would leave
//! zero drilled, in-range restorable backups.
//! [`Database::check_release_schema_range_narrowing`] refuses adopting a
//! narrower restorable generation window until a drilled archive exists inside
//! that new window.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail, ensure};
use aos_hub_model::auth::seal::{DEFAULT_KEY_ID, sealed_key_id, validate_key_id};
use serde::{Deserialize, Serialize};

use crate::backend::Statement;

use super::{Database, validate_key_bytes};

/// `instance_config` key storing the durable sealing-key rotation record
/// (`LIFE-9`, `LIFE-19`).
pub const SEALING_KEY_ROTATION_STATE_CONFIG_KEY: &str = "sealing_key_rotation_state";

/// `instance_config` key storing the durable retained backup-archive catalogue
/// (`LIFE-19`, `LIFE-22`).
pub const BACKUP_RETENTION_CATALOGUE_CONFIG_KEY: &str = "backup_retention_catalogue";

/// Default backup retention coverage horizon (30 days in seconds).
pub const DEFAULT_BACKUP_RETENTION_HORIZON_SECS: u64 = 30 * 24 * 60 * 60;

/// Maximum identifier length for a replica or backup archive identifier.
const MAX_IDENTIFIER_BYTES: usize = 128;

/// Monotonic phase of the durable sealing-key rotation state machine (`LIFE-9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealingKeyRotationPhase {
    /// Steady state with one active writing key and no pending rollout.
    Stable,
    /// A successor key has been announced; waiting for all serving replicas to
    /// acknowledge holding both the current active key and the pending key.
    Announced,
    /// All serving replicas hold both keys; writers seal under the new active
    /// key while background resealing drains rows sealed under retiring keys.
    Resealing,
}

/// Durable keyring acknowledgement recorded for one serving replica (`LIFE-9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaKeyringAck {
    /// Sealing key IDs currently loaded in this replica's keyring.
    pub held_key_ids: BTreeSet<String>,
    /// Rotation generation at which `held_key_ids` was acknowledged (`0` when
    /// freshly joined or re-joined without acknowledgement).
    pub acknowledged_generation: u64,
    /// Unix timestamp (seconds) of the last registration or acknowledgement.
    pub updated_at: i64,
}

/// Durable sealing-key rotation state machine persisted in `instance_config`
/// (`LIFE-9`, `LIFE-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealingKeyRotationRecord {
    /// Strictly monotonic rotation state generation (starts at `1`).
    pub generation: u64,
    /// Current state-machine phase.
    pub phase: SealingKeyRotationPhase,
    /// Sealing key ID currently used to seal new writes.
    pub active_key_id: String,
    /// Announced successor key ID during [`SealingKeyRotationPhase::Announced`].
    pub pending_key_id: Option<String>,
    /// Superseded keys that must stay on keyrings until zero live rows and zero
    /// retained backups reference them.
    pub retiring_key_ids: BTreeSet<String>,
    /// Keys verified to seal zero live rows and zero retained backups, awaiting
    /// removal from every replica's keyring before their record is forgotten.
    pub retired_key_ids: BTreeSet<String>,
    /// Serving replicas and their current keyring acknowledgements.
    pub replicas: BTreeMap<String, ReplicaKeyringAck>,
    /// Unix timestamp (seconds) of the latest transition.
    pub updated_at: i64,
}

impl SealingKeyRotationRecord {
    /// Validates internal invariants of a persisted rotation record.
    ///
    /// # Errors
    ///
    /// Returns an error if generation, key identifiers, phase invariants, or
    /// replica acknowledgements are malformed or inconsistent.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.generation >= 1,
            "sealing key rotation generation must be positive"
        );
        ensure!(
            self.updated_at >= 0,
            "sealing key rotation timestamp must be non-negative"
        );
        validate_key_id(&self.active_key_id)?;

        match self.phase {
            SealingKeyRotationPhase::Stable | SealingKeyRotationPhase::Resealing => {
                ensure!(
                    self.pending_key_id.is_none(),
                    "pending_key_id must be absent outside the announced rotation phase"
                );
            }
            SealingKeyRotationPhase::Announced => {
                let pending = self.pending_key_id.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("announced sealing key rotation requires pending_key_id")
                })?;
                validate_key_id(pending)?;
                ensure!(
                    pending != self.active_key_id,
                    "announced pending_key_id must differ from active_key_id"
                );
            }
        }

        for key_id in &self.retiring_key_ids {
            validate_key_id(key_id)?;
            ensure!(
                key_id != &self.active_key_id,
                "active sealing key '{key_id}' cannot also be retiring"
            );
            ensure!(
                !self.retired_key_ids.contains(key_id),
                "sealing key '{key_id}' cannot be both retiring and retired"
            );
        }
        for key_id in &self.retired_key_ids {
            validate_key_id(key_id)?;
            ensure!(
                key_id != &self.active_key_id,
                "active sealing key '{key_id}' cannot also be retired"
            );
        }
        if let Some(pending) = &self.pending_key_id {
            ensure!(
                !self.retiring_key_ids.contains(pending) && !self.retired_key_ids.contains(pending),
                "pending sealing key '{pending}' cannot reuse a retiring or retired key ID"
            );
        }

        for (replica_id, ack) in &self.replicas {
            validate_key_bytes(
                replica_id,
                "sealing replica identifier",
                MAX_IDENTIFIER_BYTES,
            )?;
            ensure!(
                ack.updated_at >= 0,
                "replica acknowledgement timestamp must be non-negative"
            );
            ensure!(
                ack.acknowledged_generation <= self.generation,
                "replica '{replica_id}' acknowledgement generation exceeds rotation generation"
            );
            for key_id in &ack.held_key_ids {
                validate_key_id(key_id)?;
            }
        }

        Ok(())
    }

    /// Returns `true` when every registered serving replica has acknowledged
    /// holding every key in `required_keys` at the current rotation generation.
    #[must_use]
    pub fn all_replicas_acknowledged(&self, required_keys: &[&str]) -> bool {
        self.replicas.values().all(|ack| {
            ack.acknowledged_generation == self.generation
                && required_keys
                    .iter()
                    .all(|key| ack.held_key_ids.contains(*key))
        })
    }
}

/// One retained backup archive tracked for sealing-key and schema-range
/// coverage (`LIFE-19`, `LIFE-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedBackupArchive {
    /// Stable archive identifier (e.g. manifest digest or archive ID).
    pub archive_id: String,
    /// Unix timestamp (seconds) when the archive was captured.
    pub created_at: i64,
    /// Schema migration generation contained in the archive.
    pub generation: usize,
    /// Whether this archive has passed a restore verification drill.
    pub drilled: bool,
    /// Sealing `key_id`s referenced by encrypted rows in this archive.
    pub sealing_key_ids: BTreeSet<String>,
    /// Earliest Unix timestamp (seconds) when age-based pruning may consider
    /// deleting this archive.
    pub retained_until: i64,
}

impl RetainedBackupArchive {
    /// Validates all fields of a retained backup archive entry.
    ///
    /// # Errors
    ///
    /// Returns an error if identifiers, timestamps, schema generation, or key
    /// IDs are malformed.
    pub fn validate(&self) -> Result<()> {
        validate_key_bytes(
            &self.archive_id,
            "backup archive identifier",
            MAX_IDENTIFIER_BYTES,
        )?;
        ensure!(
            self.created_at >= 0,
            "backup archive created_at must be non-negative"
        );
        ensure!(
            self.retained_until >= self.created_at,
            "backup archive retained_until cannot precede created_at"
        );
        ensure!(
            self.generation >= 1,
            "backup archive schema generation must be positive"
        );
        for key_id in &self.sealing_key_ids {
            validate_key_id(key_id)?;
        }
        Ok(())
    }
}

/// Durable catalogue of retained backup archives and retention coverage policy
/// persisted in `instance_config` (`LIFE-19`, `LIFE-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRetentionCatalogue {
    /// Configured minimum retention coverage horizon in seconds.
    pub retention_horizon_secs: u64,
    /// Retained backup archives ordered by `archive_id`.
    pub archives: Vec<RetainedBackupArchive>,
}

impl Default for BackupRetentionCatalogue {
    fn default() -> Self {
        Self {
            retention_horizon_secs: DEFAULT_BACKUP_RETENTION_HORIZON_SECS,
            archives: Vec::new(),
        }
    }
}

impl BackupRetentionCatalogue {
    /// Validates the retention catalogue and enforces unique archive IDs.
    ///
    /// # Errors
    ///
    /// Returns an error if the horizon is zero, any entry is invalid, or
    /// duplicate `archive_id` values appear.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.retention_horizon_secs > 0,
            "backup retention horizon must be positive"
        );
        let mut seen = BTreeSet::new();
        for archive in &self.archives {
            archive.validate()?;
            ensure!(
                seen.insert(archive.archive_id.as_str()),
                "duplicate backup archive identifier '{}'",
                archive.archive_id
            );
        }
        Ok(())
    }

    /// Returns all archive identifiers in the catalogue that still require
    /// `key_id` for decryption (either directly retained or still within the
    /// configured retention horizon at `now`).
    #[must_use]
    pub fn archives_requiring_key(&self, key_id: &str, now: i64) -> Vec<String> {
        let horizon = i64::try_from(self.retention_horizon_secs).unwrap_or(i64::MAX);
        self.archives
            .iter()
            .filter(|archive| {
                if !archive.sealing_key_ids.contains(key_id) {
                    return false;
                }
                let horizon_end = archive.created_at.saturating_add(horizon);
                // Any archive still retained in the catalogue (whether expired
                // or within the configured horizon) blocks dropping its key so
                // a retained backup can never be stranded.
                let _within_horizon = now < archive.retained_until || now < horizon_end;
                true
            })
            .map(|archive| archive.archive_id.clone())
            .collect()
    }

    /// Returns the number of drilled archives whose schema generation falls
    /// within `min_generation..=max_generation`.
    #[must_use]
    pub fn drilled_in_range_count(&self, min_generation: usize, max_generation: usize) -> usize {
        self.archives
            .iter()
            .filter(|archive| {
                archive.drilled && (min_generation..=max_generation).contains(&archive.generation)
            })
            .count()
    }
}

impl Database {
    /// Loads the durable sealing-key rotation record from `instance_config`, if
    /// initialized (`LIFE-9`).
    ///
    /// # Errors
    ///
    /// Returns an error if the stored JSON is malformed or violates invariants,
    /// or on database failure.
    pub async fn sealing_key_rotation_record(&self) -> Result<Option<SealingKeyRotationRecord>> {
        let Some(raw) = self
            .instance_config_get(SEALING_KEY_ROTATION_STATE_CONFIG_KEY)
            .await?
        else {
            return Ok(None);
        };
        let record: SealingKeyRotationRecord = serde_json::from_str(&raw)
            .context("decoding instance_config sealing_key_rotation_state")?;
        record.validate()?;
        Ok(Some(record))
    }

    /// Initializes the durable sealing-key rotation state machine in
    /// [`SealingKeyRotationPhase::Stable`] if absent (`LIFE-9`).
    ///
    /// When a record already exists, verifies that its `active_key_id` matches
    /// `active_key_id` (or fails closed when mismatched).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid key ID, conflicting existing record,
    /// concurrent mutation, or database failure.
    pub async fn init_sealing_key_rotation(
        &self,
        active_key_id: &str,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_id(active_key_id)?;
        ensure!(now >= 0, "rotation timestamp must be non-negative");

        if let Some(existing) = self.sealing_key_rotation_record().await? {
            ensure!(
                existing.active_key_id == active_key_id,
                "sealing key rotation record already initialized with active key '{}', cannot re-initialize with '{}'",
                existing.active_key_id,
                active_key_id
            );
            return Ok(existing);
        }

        let record = SealingKeyRotationRecord {
            generation: 1,
            phase: SealingKeyRotationPhase::Stable,
            active_key_id: active_key_id.to_owned(),
            pending_key_id: None,
            retiring_key_ids: BTreeSet::new(),
            retired_key_ids: BTreeSet::new(),
            replicas: BTreeMap::new(),
            updated_at: now,
        };
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            None,
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Registers or re-joins a serving replica in the durable rotation record
    /// (`LIFE-9`).
    ///
    /// Re-joining clears any previous keyring acknowledgement because a
    /// restarted process may have loaded a smaller keyring.
    ///
    /// # Errors
    ///
    /// Returns an error if the rotation record is uninitialized, the replica ID
    /// is invalid, a concurrent update conflicts, or persistence fails.
    pub async fn register_sealing_replica(
        &self,
        replica_id: &str,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_bytes(
            replica_id,
            "sealing replica identifier",
            MAX_IDENTIFIER_BYTES,
        )?;
        ensure!(
            now >= 0,
            "replica registration timestamp must be non-negative"
        );

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        record.replicas.insert(
            replica_id.to_owned(),
            ReplicaKeyringAck {
                held_key_ids: BTreeSet::new(),
                acknowledged_generation: 0,
                updated_at: now,
            },
        );
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Removes a stopped serving replica from the durable rotation record.
    ///
    /// # Errors
    ///
    /// Returns an error if the rotation record is uninitialized, the replica ID
    /// is invalid, a concurrent update conflicts, or persistence fails.
    pub async fn deregister_sealing_replica(
        &self,
        replica_id: &str,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_bytes(
            replica_id,
            "sealing replica identifier",
            MAX_IDENTIFIER_BYTES,
        )?;
        ensure!(
            now >= 0,
            "replica deregistration timestamp must be non-negative"
        );

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        record.replicas.remove(replica_id);
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Records the set of sealing key IDs currently loaded by `replica_id` at
    /// the current rotation generation (`LIFE-9`).
    ///
    /// # Errors
    ///
    /// Returns an error if the rotation record is uninitialized, `replica_id`
    /// is not registered, any key ID is invalid, a concurrent update conflicts,
    /// or persistence fails.
    pub async fn acknowledge_sealing_replica_keyring(
        &self,
        replica_id: &str,
        held_key_ids: &BTreeSet<String>,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_bytes(
            replica_id,
            "sealing replica identifier",
            MAX_IDENTIFIER_BYTES,
        )?;
        ensure!(now >= 0, "acknowledgement timestamp must be non-negative");
        for key_id in held_key_ids {
            validate_key_id(key_id)?;
        }

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        let Some(entry) = record.replicas.get_mut(replica_id) else {
            bail!("sealing replica '{replica_id}' is not registered");
        };
        entry.held_key_ids = held_key_ids.clone();
        entry.acknowledged_generation = record.generation;
        entry.updated_at = now;
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Announces a successor sealing key (`Stable -> Announced`, bumping
    /// `generation` monotonically) (`LIFE-9`).
    ///
    /// # Errors
    ///
    /// Returns an error if the record is not [`SealingKeyRotationPhase::Stable`],
    /// if `new_key_id` is invalid or reuses an active/retiring/retired key ID,
    /// if a concurrent update conflicts, or on database failure.
    pub async fn announce_sealing_key_rotation(
        &self,
        new_key_id: &str,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_id(new_key_id)?;
        ensure!(now >= 0, "rotation announce timestamp must be non-negative");

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        ensure!(
            record.phase == SealingKeyRotationPhase::Stable,
            "cannot announce sealing key rotation from phase {:?}",
            record.phase
        );
        ensure!(
            new_key_id != record.active_key_id
                && !record.retiring_key_ids.contains(new_key_id)
                && !record.retired_key_ids.contains(new_key_id),
            "announced sealing key '{new_key_id}' must be fresh"
        );
        record.generation = record
            .generation
            .checked_add(1)
            .context("sealing key rotation generation overflowed")?;
        record.phase = SealingKeyRotationPhase::Announced;
        record.pending_key_id = Some(new_key_id.to_owned());
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Transitions `Announced -> Resealing` after verifying that every
    /// registered serving replica acknowledged holding both the outgoing
    /// `active_key_id` and the announced `pending_key_id` at the current
    /// generation (`LIFE-9`).
    ///
    /// Promotes `pending_key_id` to `active_key_id` and moves the outgoing key
    /// into `retiring_key_ids`.
    ///
    /// # Errors
    ///
    /// Returns an error if the record is not in
    /// [`SealingKeyRotationPhase::Announced`], if any registered replica has not
    /// acknowledged holding both keys at the current generation, if a concurrent
    /// update conflicts, or on database failure.
    pub async fn begin_sealing_key_reseal(&self, now: i64) -> Result<SealingKeyRotationRecord> {
        ensure!(now >= 0, "reseal start timestamp must be non-negative");

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        ensure!(
            record.phase == SealingKeyRotationPhase::Announced,
            "cannot begin sealing key reseal from phase {:?}",
            record.phase
        );
        let pending_key_id = record
            .pending_key_id
            .clone()
            .ok_or_else(|| anyhow::anyhow!("announced rotation missing pending_key_id"))?;
        let required = [record.active_key_id.as_str(), pending_key_id.as_str()];
        let missing_replicas: Vec<String> = record
            .replicas
            .iter()
            .filter(|(_, ack)| {
                ack.acknowledged_generation != record.generation
                    || !required.iter().all(|key| ack.held_key_ids.contains(*key))
            })
            .map(|(replica_id, _)| replica_id.clone())
            .collect();
        ensure!(
            missing_replicas.is_empty(),
            "refusing to begin resealing before all replicas acknowledge holding keys {:?}: unacknowledged replicas {:?}",
            required,
            missing_replicas
        );

        let outgoing = std::mem::replace(&mut record.active_key_id, pending_key_id);
        record.retiring_key_ids.insert(outgoing);
        record.pending_key_id = None;
        record.phase = SealingKeyRotationPhase::Resealing;
        record.generation = record
            .generation
            .checked_add(1)
            .context("sealing key rotation generation overflowed")?;
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Transitions `Resealing -> Stable` only after verifying in SQL that no
    /// live sealed row remains encrypted under any retiring key (`LIFE-9`).
    ///
    /// Superseded keys remain in `retiring_key_ids` until
    /// [`Self::retire_sealing_key`] also confirms that no retained backup
    /// archive requires them (`LIFE-19`).
    ///
    /// # Errors
    ///
    /// Returns an error if the record is not in
    /// [`SealingKeyRotationPhase::Resealing`], if any live database row is still
    /// sealed under a retiring key or a key other than `active_key_id`, if a
    /// concurrent update conflicts, or on database failure.
    pub async fn complete_sealing_key_reseal(&self, now: i64) -> Result<SealingKeyRotationRecord> {
        ensure!(now >= 0, "reseal completion timestamp must be non-negative");

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        ensure!(
            record.phase == SealingKeyRotationPhase::Resealing,
            "cannot complete sealing key reseal from phase {:?}",
            record.phase
        );
        let live_keys = self.live_sealed_key_ids().await?;
        let lingering: Vec<String> = live_keys
            .iter()
            .filter(|key_id| key_id.as_str() != record.active_key_id.as_str())
            .cloned()
            .collect();
        ensure!(
            lingering.is_empty(),
            "refusing to complete sealing key reseal while live database rows remain sealed under {:?}",
            lingering
        );

        record.phase = SealingKeyRotationPhase::Stable;
        record.generation = record
            .generation
            .checked_add(1)
            .context("sealing key rotation generation overflowed")?;
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Retires a superseded sealing key (`retiring_key_ids -> retired_key_ids`)
    /// only when zero live database rows AND zero retained backup archives
    /// reference `key_id` (`LIFE-9`, `LIFE-19`, `LIFE-22`).
    ///
    /// # Errors
    ///
    /// Returns an error if `key_id` is active, pending, or not retiring, if any
    /// live row is still sealed under `key_id`, if any retained backup archive
    /// references `key_id`, if a concurrent update conflicts, or on database
    /// failure.
    pub async fn retire_sealing_key(
        &self,
        key_id: &str,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_id(key_id)?;
        ensure!(now >= 0, "retire timestamp must be non-negative");

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        ensure!(
            record.active_key_id != key_id && record.pending_key_id.as_deref() != Some(key_id),
            "cannot retire active or pending sealing key '{key_id}'"
        );
        ensure!(
            record.retiring_key_ids.contains(key_id),
            "sealing key '{key_id}' is not in retiring state"
        );

        let live_keys = self.live_sealed_key_ids().await?;
        ensure!(
            !live_keys.contains(key_id),
            "refusing to retire sealing key '{key_id}' while live database rows remain sealed under it"
        );

        let catalogue = self.backup_retention_catalogue().await?;
        let blocking_archives = catalogue.archives_requiring_key(key_id, now);
        ensure!(
            blocking_archives.is_empty(),
            "refusing to retire sealing key '{key_id}' while retained backup archive(s) {:?} still reference it",
            blocking_archives
        );

        record.retiring_key_ids.remove(key_id);
        record.retired_key_ids.insert(key_id.to_owned());
        record.generation = record
            .generation
            .checked_add(1)
            .context("sealing key rotation generation overflowed")?;
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Forgets a retired sealing key record only after every registered serving
    /// replica has acknowledged dropping `key_id` from its keyring (`LIFE-19`).
    ///
    /// # Errors
    ///
    /// Returns an error if `key_id` is not retired, if any registered replica
    /// still holds `key_id` or has not acknowledged at the current generation,
    /// if a concurrent update conflicts, or on database failure.
    pub async fn forget_retired_sealing_key(
        &self,
        key_id: &str,
        now: i64,
    ) -> Result<SealingKeyRotationRecord> {
        validate_key_id(key_id)?;
        ensure!(now >= 0, "forget timestamp must be non-negative");

        let (raw, mut record) = self.require_sealing_key_rotation_raw().await?;
        ensure!(
            record.retired_key_ids.contains(key_id),
            "sealing key '{key_id}' is not in retired state"
        );
        let still_holding: Vec<String> = record
            .replicas
            .iter()
            .filter(|(_, ack)| {
                ack.acknowledged_generation != record.generation
                    || ack.held_key_ids.contains(key_id)
            })
            .map(|(replica_id, _)| replica_id.clone())
            .collect();
        ensure!(
            still_holding.is_empty(),
            "refusing to forget retired sealing key '{key_id}' before all replicas drop it from their keyrings: {:?}",
            still_holding
        );

        record.retired_key_ids.remove(key_id);
        record.generation = record
            .generation
            .checked_add(1)
            .context("sealing key rotation generation overflowed")?;
        record.updated_at = now;
        record.validate()?;
        self.write_instance_config_cas(
            SEALING_KEY_ROTATION_STATE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&record)?,
        )
        .await?;
        Ok(record)
    }

    /// Inspects all three sealed database surfaces and returns the sorted set
    /// of sealing `key_id`s currently encrypting live rows (`LIFE-9`, `LIFE-19`).
    ///
    /// Legacy unversioned ciphertexts without a `v1:<key_id>:` header are
    /// attributed to [`DEFAULT_KEY_ID`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn live_sealed_key_ids(&self) -> Result<BTreeSet<String>> {
        let mut keys = BTreeSet::new();
        for (_, sealed, _) in self.list_sealed_idp_secrets().await? {
            keys.insert(sealed_key_id(&sealed).unwrap_or(DEFAULT_KEY_ID).to_owned());
        }
        if let Some(sealed) = self.sealed_draft_signing_key().await? {
            keys.insert(sealed_key_id(&sealed).unwrap_or(DEFAULT_KEY_ID).to_owned());
        }
        for (_, sealed) in self.list_sealed_invitation_secrets().await? {
            keys.insert(sealed_key_id(&sealed).unwrap_or(DEFAULT_KEY_ID).to_owned());
        }
        Ok(keys)
    }

    /// Loads the persisted backup-archive retention catalogue, returning an
    /// empty default catalogue if none has been written yet (`LIFE-19`,
    /// `LIFE-22`).
    ///
    /// # Errors
    ///
    /// Returns an error if the stored JSON is malformed or invalid, or on
    /// database failure.
    pub async fn backup_retention_catalogue(&self) -> Result<BackupRetentionCatalogue> {
        let Some(raw) = self
            .instance_config_get(BACKUP_RETENTION_CATALOGUE_CONFIG_KEY)
            .await?
        else {
            return Ok(BackupRetentionCatalogue::default());
        };
        let catalogue: BackupRetentionCatalogue = serde_json::from_str(&raw)
            .context("decoding instance_config backup_retention_catalogue")?;
        catalogue.validate()?;
        Ok(catalogue)
    }

    /// Updates the configured backup retention coverage horizon (`LIFE-22`).
    ///
    /// # Errors
    ///
    /// Returns an error if `retention_horizon_secs` is zero, a concurrent
    /// update conflicts, or persistence fails.
    pub async fn set_backup_retention_horizon(
        &self,
        retention_horizon_secs: u64,
    ) -> Result<BackupRetentionCatalogue> {
        ensure!(
            retention_horizon_secs > 0,
            "backup retention horizon must be positive"
        );
        let raw = self
            .instance_config_get(BACKUP_RETENTION_CATALOGUE_CONFIG_KEY)
            .await?;
        let mut catalogue = match &raw {
            Some(text) => {
                let parsed: BackupRetentionCatalogue = serde_json::from_str(text)
                    .context("decoding instance_config backup_retention_catalogue")?;
                parsed.validate()?;
                parsed
            }
            None => BackupRetentionCatalogue::default(),
        };
        catalogue.retention_horizon_secs = retention_horizon_secs;
        catalogue.validate()?;
        self.write_instance_config_cas(
            BACKUP_RETENTION_CATALOGUE_CONFIG_KEY,
            raw.as_deref(),
            &serde_json::to_string(&catalogue)?,
        )
        .await?;
        Ok(catalogue)
    }

    /// Registers or updates a retained backup archive in the durable catalogue
    /// (`LIFE-19`, `LIFE-22`).
    ///
    /// # Errors
    ///
    /// Returns an error if `archive` fails validation, a concurrent update
    /// conflicts, or persistence fails.
    pub async fn register_retained_backup_archive(
        &self,
        archive: RetainedBackupArchive,
    ) -> Result<BackupRetentionCatalogue> {
        archive.validate()?;
        let raw = self
            .instance_config_get(BACKUP_RETENTION_CATALOGUE_CONFIG_KEY)
            .await?;
        let mut catalogue = match &raw {
            Some(text) => {
                let parsed: BackupRetentionCatalogue = serde_json::from_str(text)
                    .context("decoding instance_config backup_retention_catalogue")?;
                parsed.validate()?;
                parsed
            }
            None => BackupRetentionCatalogue::default(),
        };
        if let Some(existing) = catalogue
            .archives
            .iter_mut()
            .find(|entry| entry.archive_id == archive.archive_id)
        {
            *existing = archive;
        } else {
            catalogue.archives.push(archive);
            catalogue
                .archives
                .sort_by(|left, right| left.archive_id.cmp(&right.archive_id));
        }
        catalogue.validate()?;
        self.write_instance_config_cas(
            BACKUP_RETENTION_CATALOGUE_CONFIG_KEY,
            raw.as_deref(),
            &serde_json::to_string(&catalogue)?,
        )
        .await?;
        Ok(catalogue)
    }

    /// Removes an expired retained backup archive from the catalogue while
    /// enforcing both the retention-horizon guard and the last-restorable
    /// drilled-archive coverage guard (`LIFE-22`).
    ///
    /// Refuses removal if:
    /// - `archive_id` is still inside its configured retention coverage horizon
    ///   (`now < archive.retained_until` or
    ///   `now < archive.created_at + retention_horizon_secs`); OR
    /// - deleting `archive_id` would leave zero drilled archives within
    ///   `binary_min_migrable_generation..=binary_max_generation`.
    ///
    /// # Errors
    ///
    /// Returns an error if the archive is missing, still within retention
    /// coverage, is the last drilled in-range archive, a concurrent update
    /// conflicts, or persistence fails.
    pub async fn remove_retained_backup_archive(
        &self,
        archive_id: &str,
        binary_min_migrable_generation: usize,
        binary_max_generation: usize,
        now: i64,
    ) -> Result<BackupRetentionCatalogue> {
        validate_key_bytes(
            archive_id,
            "backup archive identifier",
            MAX_IDENTIFIER_BYTES,
        )?;
        ensure!(
            binary_min_migrable_generation >= 1
                && binary_min_migrable_generation <= binary_max_generation,
            "binary restorable schema range is invalid"
        );
        ensure!(now >= 0, "sweep timestamp must be non-negative");

        let Some(raw) = self
            .instance_config_get(BACKUP_RETENTION_CATALOGUE_CONFIG_KEY)
            .await?
        else {
            bail!("backup archive '{archive_id}' is not in the retention catalogue");
        };
        let mut catalogue: BackupRetentionCatalogue = serde_json::from_str(&raw)
            .context("decoding instance_config backup_retention_catalogue")?;
        catalogue.validate()?;

        let Some(position) = catalogue
            .archives
            .iter()
            .position(|entry| entry.archive_id == archive_id)
        else {
            bail!("backup archive '{archive_id}' is not in the retention catalogue");
        };

        let target = &catalogue.archives[position];
        let horizon = i64::try_from(catalogue.retention_horizon_secs).unwrap_or(i64::MAX);
        let coverage_end = target
            .retained_until
            .max(target.created_at.saturating_add(horizon));
        ensure!(
            now >= coverage_end,
            "refusing to delete backup archive '{archive_id}' before retention coverage horizon {coverage_end}"
        );

        let target_covers_range = target.drilled
            && (binary_min_migrable_generation..=binary_max_generation)
                .contains(&target.generation);
        if target_covers_range {
            let remaining_in_range = catalogue
                .drilled_in_range_count(binary_min_migrable_generation, binary_max_generation)
                .saturating_sub(1);
            ensure!(
                remaining_in_range >= 1,
                "refusing to delete last drilled restorable backup archive '{archive_id}' covering schema range {binary_min_migrable_generation}..={binary_max_generation}"
            );
        }

        catalogue.archives.remove(position);
        catalogue.validate()?;
        self.write_instance_config_cas(
            BACKUP_RETENTION_CATALOGUE_CONFIG_KEY,
            Some(&raw),
            &serde_json::to_string(&catalogue)?,
        )
        .await?;
        Ok(catalogue)
    }

    /// Checks whether adopting a release whose restorable schema window narrows
    /// to `next_min_migrable_generation..=next_max_generation` is covered by at
    /// least one drilled retained backup archive (`LIFE-22`).
    ///
    /// # Errors
    ///
    /// Returns an error if the generation range is invalid, if no drilled
    /// archive exists in the new range, or on database failure.
    pub async fn check_release_schema_range_narrowing(
        &self,
        next_min_migrable_generation: usize,
        next_max_generation: usize,
    ) -> Result<()> {
        ensure!(
            next_min_migrable_generation >= 1
                && next_min_migrable_generation <= next_max_generation,
            "next restorable schema range is invalid"
        );
        let catalogue = self.backup_retention_catalogue().await?;
        let covered =
            catalogue.drilled_in_range_count(next_min_migrable_generation, next_max_generation);
        ensure!(
            covered >= 1,
            "refusing release narrowing restorable schema range to {next_min_migrable_generation}..={next_max_generation} without a drilled backup archive inside that range"
        );
        Ok(())
    }

    async fn require_sealing_key_rotation_raw(&self) -> Result<(String, SealingKeyRotationRecord)> {
        let raw = self
            .instance_config_get(SEALING_KEY_ROTATION_STATE_CONFIG_KEY)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("sealing key rotation record has not been initialized")
            })?;
        let record: SealingKeyRotationRecord = serde_json::from_str(&raw)
            .context("decoding instance_config sealing_key_rotation_state")?;
        record.validate()?;
        Ok((raw, record))
    }

    async fn write_instance_config_cas(
        &self,
        key: &str,
        expected_previous: Option<&str>,
        next_value: &str,
    ) -> Result<()> {
        let statement = match expected_previous {
            None => Statement::new(
                "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)",
                vals![key, next_value],
            )
            .expecting(1),
            Some(previous) => Statement::new(
                "UPDATE instance_config SET value = ?2 WHERE config_key = ?1 AND value = ?3",
                vals![key, next_value, previous],
            )
            .expecting(1),
        };
        self.backend
            .checked_batch(&[statement])
            .await
            .with_context(|| format!("atomic update of instance_config key '{key}' failed"))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use aos_hub_model::auth::seal::{AesGcmSealer, SecretSealer as _};

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[tokio::test]
    async fn sealing_key_rotation_enforces_replica_acks_rejoin_clear_and_live_row_verification() {
        let db = Database::open_in_memory().await.unwrap();
        let k1 = AesGcmSealer::with_key_id("k1", &[0x11; 32]).unwrap();
        let k2 = AesGcmSealer::with_key_id("k2", &[0x22; 32]).unwrap();

        // Seed a live sealed secret encrypted under k1.
        let sealed_k1 = k1.seal("draft-key-material").unwrap();
        db.instance_config_set("draft_signing_key", &sealed_k1)
            .await
            .unwrap();

        // Initialize stable state under k1 and register two serving replicas.
        let state = db.init_sealing_key_rotation("k1", 100).await.unwrap();
        assert_eq!(state.generation, 1);
        assert_eq!(state.phase, SealingKeyRotationPhase::Stable);
        db.register_sealing_replica("replica-a", 101).await.unwrap();
        db.register_sealing_replica("replica-b", 101).await.unwrap();

        // Announce k2 -> generation advances monotonically to 2.
        let announced = db.announce_sealing_key_rotation("k2", 102).await.unwrap();
        assert_eq!(announced.generation, 2);
        assert_eq!(announced.phase, SealingKeyRotationPhase::Announced);
        assert_eq!(announced.pending_key_id.as_deref(), Some("k2"));

        // Cannot begin resealing before EVERY replica acknowledges holding BOTH k1 and k2.
        assert!(db.begin_sealing_key_reseal(103).await.is_err());
        db.acknowledge_sealing_replica_keyring("replica-a", &set(&["k1", "k2"]), 103)
            .await
            .unwrap();
        assert!(db.begin_sealing_key_reseal(104).await.is_err());
        db.acknowledge_sealing_replica_keyring("replica-b", &set(&["k1"]), 104)
            .await
            .unwrap();
        assert!(db.begin_sealing_key_reseal(105).await.is_err());
        db.acknowledge_sealing_replica_keyring("replica-b", &set(&["k1", "k2"]), 105)
            .await
            .unwrap();

        // Rejoining replica-a clears its acknowledgement (stale ack cleared on rejoin).
        db.register_sealing_replica("replica-a", 106).await.unwrap();
        assert!(db.begin_sealing_key_reseal(107).await.is_err());

        // Re-acknowledge replica-a with both keys, then begin resealing.
        db.acknowledge_sealing_replica_keyring("replica-a", &set(&["k1", "k2"]), 108)
            .await
            .unwrap();
        let resealing = db.begin_sealing_key_reseal(109).await.unwrap();
        assert_eq!(resealing.generation, 3);
        assert_eq!(resealing.phase, SealingKeyRotationPhase::Resealing);
        assert_eq!(resealing.active_key_id, "k2");
        assert!(resealing.retiring_key_ids.contains("k1"));

        // Cannot complete resealing while live draft_signing_key is still sealed under k1.
        assert!(db.complete_sealing_key_reseal(110).await.is_err());
        // Cannot retire k1 while live row is still sealed under k1.
        assert!(db.retire_sealing_key("k1", 110).await.is_err());

        // Reseal live row to k2; now complete_sealing_key_reseal succeeds.
        let sealed_k2 = k2.seal("draft-key-material").unwrap();
        assert!(
            db.reseal_draft_signing_key(&sealed_k1, &sealed_k2)
                .await
                .unwrap()
        );
        let settled = db.complete_sealing_key_reseal(111).await.unwrap();
        assert_eq!(settled.generation, 4);
        assert_eq!(settled.phase, SealingKeyRotationPhase::Stable);
        assert!(settled.retiring_key_ids.contains("k1"));

        // Cannot re-announce while key is still retiring/active.
        assert!(db.announce_sealing_key_rotation("k1", 112).await.is_err());
        assert!(db.announce_sealing_key_rotation("k2", 112).await.is_err());
    }

    #[tokio::test]
    async fn backup_retention_blocks_key_retirement_last_restorable_sweep_and_uncovered_narrowing()
    {
        let db = Database::open_in_memory().await.unwrap();
        db.set_backup_retention_horizon(1_000).await.unwrap();

        db.init_sealing_key_rotation("k1", 100).await.unwrap();
        db.register_sealing_replica("replica-a", 100).await.unwrap();
        db.announce_sealing_key_rotation("k2", 101).await.unwrap();
        db.acknowledge_sealing_replica_keyring("replica-a", &set(&["k1", "k2"]), 102)
            .await
            .unwrap();
        db.begin_sealing_key_reseal(103).await.unwrap();
        db.complete_sealing_key_reseal(104).await.unwrap();

        // Register a drilled backup archive sealed under k1 at generation 28.
        db.register_retained_backup_archive(RetainedBackupArchive {
            archive_id: "backup-gen28-k1".into(),
            created_at: 1_000,
            generation: 28,
            drilled: true,
            sealing_key_ids: set(&["k1"]),
            retained_until: 2_000,
        })
        .await
        .unwrap();

        // LIFE-19: cannot retire k1 while backup-gen28-k1 is retained.
        assert!(db.retire_sealing_key("k1", 1_500).await.is_err());
        assert!(db.retire_sealing_key("k1", 5_000).await.is_err());

        // LIFE-22: cannot sweep backup-gen28-k1 before retention horizon.
        assert!(
            db.remove_retained_backup_archive("backup-gen28-k1", 8, 32, 1_500)
                .await
                .is_err()
        );
        // LIFE-22: even AFTER expiry, age-only sweep refuses to delete the last
        // drilled in-range archive!
        assert!(
            db.remove_retained_backup_archive("backup-gen28-k1", 8, 32, 5_000)
                .await
                .is_err()
        );

        // LIFE-22: narrowing restorable range to 30..=32 is refused while only
        // a generation-28 archive exists.
        assert!(
            db.check_release_schema_range_narrowing(30, 32)
                .await
                .is_err()
        );

        // Take and drill a newer backup at generation 32 sealed under k2.
        db.register_retained_backup_archive(RetainedBackupArchive {
            archive_id: "backup-gen32-k2".into(),
            created_at: 3_000,
            generation: 32,
            drilled: true,
            sealing_key_ids: set(&["k2"]),
            retained_until: 4_000,
        })
        .await
        .unwrap();

        // Now narrowing range to 30..=32 is covered by backup-gen32-k2.
        db.check_release_schema_range_narrowing(30, 32)
            .await
            .unwrap();

        // Now expired backup-gen28-k1 can be pruned safely because backup-gen32-k2
        // preserves drilled coverage.
        db.remove_retained_backup_archive("backup-gen28-k1", 8, 32, 5_000)
            .await
            .unwrap();

        // Now k1 can be retired (zero live rows + zero retained backups reference k1).
        let retired = db.retire_sealing_key("k1", 5_001).await.unwrap();
        assert!(!retired.retiring_key_ids.contains("k1"));
        assert!(retired.retired_key_ids.contains("k1"));

        // LIFE-19: cannot forget retired k1 while replica-a still holds k1.
        assert!(db.forget_retired_sealing_key("k1", 5_002).await.is_err());

        // Once replica-a drops k1 and acknowledges holding only k2 at the new
        // generation, forgetting the retired k1 record succeeds.
        db.acknowledge_sealing_replica_keyring("replica-a", &set(&["k2"]), 5_003)
            .await
            .unwrap();
        let forgotten = db.forget_retired_sealing_key("k1", 5_004).await.unwrap();
        assert!(!forgotten.retired_key_ids.contains("k1"));
    }
}
