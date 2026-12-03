//! Committed-versus-visible 9p namespace and object state.

use super::*;

/// Visibility scope for a committed object update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NinepVisibilityScope {
    /// All sessions advance together.
    Global,
    /// Each session advances in its own request order.
    PerSession,
    /// The writer sees its update immediately; other sessions wait.
    WriterImmediate,
}

/// Complete namespace/data visibility policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NinepVisibilityPolicy {
    /// Visibility scope.
    pub scope: NinepVisibilityScope,
    /// Whether metadata and data advance atomically.
    pub atomic_metadata_and_data: bool,
    /// Whether deleted objects remain readable before visibility advances.
    pub retain_deleted_objects: bool,
}

/// Release condition for one committed update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NinepVisibilityRelease {
    /// Becomes visible at this absolute virtual-nanosecond boundary.
    AtNanos(u64),
    /// Becomes visible at this exact simulation tick.
    AtTicks(u64),
    /// Becomes visible after this signal event identity is observed.
    OnEvent([u8; 32]),
}

/// One committed object update retained in checkpoint state.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NinepVisibilityUpdate {
    /// Stable authored update identity.
    pub update_id: [u8; 32],
    /// Monotone committed sequence.
    pub sequence: u64,
    /// Immutable object version.
    pub object: NinepObjectVersion,
    /// Scope and atomicity policy.
    pub policy: NinepVisibilityPolicy,
    /// Exact release condition.
    pub release: NinepVisibilityRelease,
    /// Session that authored the update for writer-immediate semantics.
    pub writer_session: u64,
    /// Additional delay between metadata and data visibility.
    pub data_lag_nanos: u64,
}

/// Folded per-path residue for committed updates strictly below the compaction floor.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompactedPathResidue {
    /// Newest committed object version folded below the compaction floor.
    pub latest: NinepObjectVersion,
    /// Newest non-deleted data bytes folded below the compaction floor.
    pub latest_live_data: Vec<u8>,
}

/// Checkpointed committed-versus-visible 9p object continuation.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NinepVisibilityState {
    next_sequence: u64,
    session_metadata_frontiers: BTreeMap<u64, u64>,
    session_data_frontiers: BTreeMap<u64, u64>,
    updates: BTreeMap<u64, NinepVisibilityUpdate>,
    identities: BTreeMap<[u8; 32], u64>,
    #[serde(default)]
    compaction_floor: u64,
    #[serde(default)]
    compacted_residue: BTreeMap<String, CompactedPathResidue>,
    #[serde(default)]
    compacted_identities: BTreeMap<u64, [u8; 32]>,
}

/// Layered visibility result for one canonical absolute path.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NinepVisibilityLookup {
    /// No visible update overrides the immutable base tree.
    Base,
    /// A committed policy hides the path or a visible tombstone deletes it.
    Deleted,
    /// This exact object version overrides the immutable base tree.
    Object(NinepObjectVersion),
}

impl NinepVisibilityState {
    /// Returns the number of retained session-frontier pairs.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.session_metadata_frontiers.len()
    }

    /// Returns whether one session already owns retained visibility state.
    #[must_use]
    pub fn contains_session(&self, session: u64) -> bool {
        self.session_metadata_frontiers.contains_key(&session)
    }

    /// Returns the number of live (uncompacted) committed object versions.
    #[must_use]
    pub fn object_version_count(&self) -> usize {
        self.updates.len()
    }

    /// Returns the exclusive sequence floor below which updates have been
    /// folded into per-path residue.
    #[must_use]
    pub const fn compaction_floor(&self) -> u64 {
        self.compaction_floor
    }

    /// Retires all retained session frontiers other than `active_session`.
    pub fn retire_sessions_except(&mut self, active_session: u64) {
        self.session_metadata_frontiers
            .retain(|session, _| *session == active_session);
        self.session_data_frontiers
            .retain(|session, _| *session == active_session);
    }

    /// Folds universally visible updates strictly below every retained session's
    /// data frontier into bounded per-path residue, returning the number of
    /// updates compacted.
    pub fn compact(&mut self) -> usize {
        let Some(&min_data_frontier) = self.session_data_frontiers.values().min() else {
            return 0;
        };
        if min_data_frontier <= self.compaction_floor {
            return 0;
        }
        let mut target_floor = self.compaction_floor;
        for seq in self.compaction_floor..min_data_frontier {
            let Some(update) = self.updates.get(&seq) else {
                break;
            };
            let writer_immediate = update.policy.scope == NinepVisibilityScope::WriterImmediate;
            let lagged_event = matches!(update.release, NinepVisibilityRelease::OnEvent(_))
                && update.data_lag_nanos > 0;
            if writer_immediate || lagged_event {
                break;
            }
            target_floor = seq.saturating_add(1);
        }
        if target_floor <= self.compaction_floor {
            return 0;
        }
        let mut compacted = 0usize;
        for seq in self.compaction_floor..target_floor {
            if let Some(update) = self.updates.remove(&seq) {
                self.compacted_identities
                    .insert(seq, visibility_update_digest(&update));
                let entry = self
                    .compacted_residue
                    .entry(update.object.path.clone())
                    .or_insert_with(|| CompactedPathResidue {
                        latest: update.object.clone(),
                        latest_live_data: Vec::new(),
                    });
                if !update.object.deleted {
                    entry.latest_live_data = update.object.data.clone();
                }
                entry.latest = update.object;
                compacted += 1;
            }
        }
        self.compaction_floor = target_floor;
        compacted
    }

    /// Returns whether an authenticated update identity is already committed.
    #[must_use]
    pub fn contains_update(&self, update_id: &[u8; 32]) -> bool {
        self.identities.contains_key(update_id)
    }

    /// Returns collection sizes needed for bounded checkpoint admission.
    pub(crate) fn checkpoint_collection_counts(&self) -> [usize; 4] {
        [
            self.session_metadata_frontiers.len(),
            self.session_data_frontiers.len(),
            self.updates.len(),
            self.identities.len(),
        ]
    }

    /// Returns every session's metadata and data frontiers in session order.
    #[must_use]
    pub fn session_frontiers(&self) -> Vec<(u64, u64, u64)> {
        self.session_metadata_frontiers
            .iter()
            .map(|(session, metadata)| {
                (
                    *session,
                    *metadata,
                    self.session_data_frontiers
                        .get(session)
                        .copied()
                        .unwrap_or_default(),
                )
            })
            .collect()
    }

    /// Validates all checkpoint indexes, bounds, frontiers, and object records.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError`] when retained state is non-canonical or internally
    /// inconsistent.
    pub fn validate(&self) -> Result<(), DeviceError> {
        let expected_live = self
            .next_sequence
            .checked_sub(self.compaction_floor)
            .ok_or(DeviceError::InvalidNinepFaultDirective {
                reason: "9p visibility compaction floor exceeds next sequence",
            })?;
        if self.updates.len() > HARD_NINEP_OBJECT_VERSIONS
            || u64::try_from(self.updates.len()).unwrap_or(u64::MAX) != expected_live
            || u64::try_from(self.identities.len()).unwrap_or(u64::MAX) != self.next_sequence
            || u64::try_from(self.compacted_identities.len()).unwrap_or(u64::MAX)
                != self.compaction_floor
            || self
                .updates
                .keys()
                .copied()
                .ne(self.compaction_floor..self.next_sequence)
        {
            return Err(DeviceError::InvalidNinepFaultDirective {
                reason: "9p visibility checkpoint indexes are inconsistent",
            });
        }
        for (path, residue) in &self.compacted_residue {
            residue.latest.validate()?;
            if residue.latest.path != *path {
                return Err(DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility compacted residue path mismatch",
                });
            }
        }
        for (sequence, update) in &self.updates {
            update.object.validate()?;
            if *sequence != update.sequence
                || self.identities.get(&update.update_id) != Some(sequence)
                || update.policy.atomic_metadata_and_data != (update.data_lag_nanos == 0)
            {
                return Err(DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility checkpoint update is inconsistent",
                });
            }
        }
        for (session, metadata) in &self.session_metadata_frontiers {
            let data = self.session_data_frontiers.get(session).copied().ok_or(
                DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility checkpoint lacks a data frontier",
                },
            )?;
            if data > *metadata || *metadata > self.next_sequence {
                return Err(DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility checkpoint frontier is invalid",
                });
            }
        }
        if self.session_data_frontiers.len() != self.session_metadata_frontiers.len() {
            return Err(DeviceError::InvalidNinepFaultDirective {
                reason: "9p visibility checkpoint session indexes differ",
            });
        }
        Ok(())
    }

    /// Commits one authenticated update exactly once.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError`] for malformed objects, conflicting identities,
    /// sequence overflow, or the hard retained-version bound.
    pub fn commit(
        &mut self,
        update_id: [u8; 32],
        object: NinepObjectVersion,
        policy: NinepVisibilityPolicy,
        release: NinepVisibilityRelease,
        writer_session: u64,
        data_lag_nanos: u64,
    ) -> Result<u64, DeviceError> {
        object.validate()?;
        if policy.atomic_metadata_and_data != (data_lag_nanos == 0) {
            return Err(DeviceError::InvalidNinepFaultDirective {
                reason: "9p metadata/data atomicity disagrees with data lag",
            });
        }
        if let Some(sequence) = self.identities.get(&update_id).copied() {
            if let Some(existing) = self.updates.get(&sequence) {
                if existing.object == object
                    && existing.policy == policy
                    && existing.release == release
                    && existing.writer_session == writer_session
                    && existing.data_lag_nanos == data_lag_nanos
                {
                    return Ok(sequence);
                }
                return Err(DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility update identity was reused",
                });
            }
            if let Some(&expected_digest) = self.compacted_identities.get(&sequence) {
                let candidate = NinepVisibilityUpdate {
                    update_id,
                    sequence,
                    object,
                    policy,
                    release,
                    writer_session,
                    data_lag_nanos,
                };
                if visibility_update_digest(&candidate) == expected_digest {
                    return Ok(sequence);
                }
                return Err(DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility update identity was reused",
                });
            }
            return Err(DeviceError::InvalidNinepFaultDirective {
                reason: "9p visibility identity index is inconsistent",
            });
        }
        if self.updates.len() == HARD_NINEP_OBJECT_VERSIONS {
            return Err(DeviceError::NinepFaultStateLimit {
                field: "ninep_object_versions",
                hard: HARD_NINEP_OBJECT_VERSIONS,
            });
        }
        let sequence = self.next_sequence;
        self.next_sequence =
            self.next_sequence
                .checked_add(1)
                .ok_or(DeviceError::InvalidNinepFaultDirective {
                    reason: "9p visibility sequence overflow",
                })?;
        self.identities.insert(update_id, sequence);
        self.updates.insert(
            sequence,
            NinepVisibilityUpdate {
                update_id,
                sequence,
                object,
                policy,
                release,
                writer_session,
                data_lag_nanos,
            },
        );
        self.session_metadata_frontiers
            .entry(writer_session)
            .or_default();
        self.session_data_frontiers
            .entry(writer_session)
            .or_default();
        Ok(sequence)
    }

    /// Advances the contiguous visible frontier at an exact simulation tick.
    /// Observed event coordinates are exact ticks; absolute nanosecond release
    /// boundaries and data-lag durations are scaled before comparison.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError`] if checkpoint state is inconsistent or a release
    /// deadline exceeds the simulation tick range.
    pub fn advance_visibility(
        &mut self,
        session: u64,
        now_tick: u64,
        observed_events: &BTreeMap<[u8; 32], u64>,
    ) -> Result<(u64, u64), DeviceError> {
        // Fold updates strictly below the previously observed data frontiers so
        // callers reading `updates_between(before, after)` still see every
        // transition produced by this call while resident history stays bounded.
        let _ = self.compact();
        let mut metadata = self
            .session_metadata_frontiers
            .get(&session)
            .copied()
            .unwrap_or(self.compaction_floor)
            .max(self.compaction_floor);
        while metadata < self.next_sequence {
            let update =
                self.updates
                    .get(&metadata)
                    .ok_or(DeviceError::InvalidNinepFaultDirective {
                        reason: "9p visibility frontier references a missing update",
                    })?;
            let ready = update.policy.scope == NinepVisibilityScope::WriterImmediate
                && update.writer_session == session
                || release_coordinate(update.release, observed_events)?
                    .is_some_and(|coordinate| now_tick >= coordinate);
            if !ready {
                break;
            }
            metadata += 1;
        }
        self.session_metadata_frontiers.insert(session, metadata);
        let mut data = self
            .session_data_frontiers
            .get(&session)
            .copied()
            .unwrap_or(self.compaction_floor)
            .max(self.compaction_floor);
        while data < self.next_sequence {
            let update =
                self.updates
                    .get(&data)
                    .ok_or(DeviceError::InvalidNinepFaultDirective {
                        reason: "9p data frontier references a missing update",
                    })?;
            let ready = if update.policy.scope == NinepVisibilityScope::WriterImmediate
                && update.writer_session == session
            {
                true
            } else if let Some(coordinate) = release_coordinate(update.release, observed_events)? {
                let lag_ticks = update
                    .data_lag_nanos
                    .checked_mul(crucible_qemu_shmem::TICKS_PER_NS)
                    .ok_or(DeviceError::InvalidNinepFaultDirective {
                        reason: "9p data visibility lag exceeds simulation tick range",
                    })?;
                let deadline = coordinate.checked_add(lag_ticks).ok_or(
                    DeviceError::InvalidNinepFaultDirective {
                        reason: "9p data visibility deadline overflow",
                    },
                )?;
                now_tick >= deadline
            } else {
                false
            };
            if !ready {
                break;
            }
            data += 1;
        }
        self.session_data_frontiers.insert(session, data);
        Ok((metadata, data))
    }

    /// Resolves one path against the visibility overlay without losing deletion
    /// information needed to suppress immutable-base fallback.
    #[must_use]
    pub fn lookup_object(&self, session: u64, path: &str) -> NinepVisibilityLookup {
        let metadata_frontier = self
            .session_metadata_frontiers
            .get(&session)
            .copied()
            .unwrap_or_default();
        let newest_committed = self
            .updates
            .values()
            .rev()
            .find(|update| update.object.path == path);
        if newest_committed.is_some_and(|update| {
            update.object.deleted
                && !update.policy.retain_deleted_objects
                && update.sequence >= metadata_frontier
        }) {
            return NinepVisibilityLookup::Deleted;
        }
        let live_metadata = self
            .updates
            .range(..metadata_frontier)
            .rev()
            .find_map(|(_, update)| (update.object.path == path).then_some(&update.object));
        let residue = (metadata_frontier >= self.compaction_floor)
            .then(|| self.compacted_residue.get(path))
            .flatten();
        let Some(metadata) = live_metadata.or_else(|| residue.map(|entry| &entry.latest)) else {
            return NinepVisibilityLookup::Base;
        };
        if metadata.deleted {
            return NinepVisibilityLookup::Deleted;
        }
        let data_frontier = self
            .session_data_frontiers
            .get(&session)
            .copied()
            .unwrap_or_default();
        let live_data = self
            .updates
            .range(..data_frontier)
            .rev()
            .find_map(|(_, update)| {
                (update.object.path == path && !update.object.deleted)
                    .then_some(update.object.data.clone())
            });
        let data = live_data
            .or_else(|| {
                (data_frontier >= self.compaction_floor)
                    .then(|| self.compacted_residue.get(path))
                    .flatten()
                    .map(|entry| entry.latest_live_data.clone())
            })
            .unwrap_or_default();
        let mut visible = metadata.clone();
        visible.data = data;
        NinepVisibilityLookup::Object(visible)
    }

    /// Returns the newest visible object, excluding base-tree and deleted paths.
    #[must_use]
    pub fn visible_object(&self, session: u64, path: &str) -> Option<NinepObjectVersion> {
        match self.lookup_object(session, path) {
            NinepVisibilityLookup::Object(object) => Some(object),
            NinepVisibilityLookup::Base | NinepVisibilityLookup::Deleted => None,
        }
    }

    /// Returns the committed frontier.
    #[must_use]
    pub const fn committed_frontier(&self) -> u64 {
        self.next_sequence
    }

    /// Returns the globally visible frontier.
    #[must_use]
    pub fn visible_frontier(&self, session: u64) -> (u64, u64) {
        (
            self.session_metadata_frontiers
                .get(&session)
                .copied()
                .unwrap_or_default(),
            self.session_data_frontiers
                .get(&session)
                .copied()
                .unwrap_or_default(),
        )
    }

    /// Returns committed updates in the half-open sequence interval.
    #[must_use]
    pub fn updates_between(&self, start: u64, end: u64) -> Vec<NinepVisibilityUpdate> {
        self.updates
            .range(start..end)
            .map(|(_sequence, update)| update.clone())
            .collect()
    }
}

fn release_coordinate(
    release: NinepVisibilityRelease,
    observed_events: &BTreeMap<[u8; 32], u64>,
) -> Result<Option<u64>, DeviceError> {
    match release {
        NinepVisibilityRelease::AtNanos(deadline) => Ok(Some(crate::ns_to_tick(deadline)?)),
        NinepVisibilityRelease::AtTicks(deadline) => Ok(Some(deadline)),
        NinepVisibilityRelease::OnEvent(event) => Ok(observed_events.get(&event).copied()),
    }
}

fn visibility_update_digest(update: &NinepVisibilityUpdate) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.ninep.visibility-update.v1\0");
    hasher.update(&update.update_id);
    hasher.update(&update.sequence.to_be_bytes());
    hasher.update(&(update.object.path.len() as u64).to_be_bytes());
    hasher.update(update.object.path.as_bytes());
    hasher.update(&(update.object.data.len() as u64).to_be_bytes());
    hasher.update(&update.object.data);
    hasher.update(&[u8::from(update.object.deleted)]);
    hasher.update(&update.object.mode.to_be_bytes());
    hasher.update(&update.object.version.to_be_bytes());
    hasher.update(&[
        match update.policy.scope {
            NinepVisibilityScope::Global => 0,
            NinepVisibilityScope::PerSession => 1,
            NinepVisibilityScope::WriterImmediate => 2,
        },
        u8::from(update.policy.atomic_metadata_and_data),
        u8::from(update.policy.retain_deleted_objects),
    ]);
    match update.release {
        NinepVisibilityRelease::AtNanos(v) => {
            hasher.update(&[0]);
            hasher.update(&v.to_be_bytes());
        }
        NinepVisibilityRelease::AtTicks(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_be_bytes());
        }
        NinepVisibilityRelease::OnEvent(id) => {
            hasher.update(&[2]);
            hasher.update(&id);
        }
    }
    hasher.update(&update.writer_session.to_be_bytes());
    hasher.update(&update.data_lag_nanos.to_be_bytes());
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn object(path: &str, data: &[u8], deleted: bool, version: u32) -> NinepObjectVersion {
        NinepObjectVersion {
            path: path.to_owned(),
            data: data.to_vec(),
            deleted,
            mode: 0o100_644,
            version,
        }
    }

    fn global_policy() -> NinepVisibilityPolicy {
        NinepVisibilityPolicy {
            scope: NinepVisibilityScope::Global,
            atomic_metadata_and_data: true,
            retain_deleted_objects: true,
        }
    }

    #[test]
    fn compaction_folds_visible_prefix_and_preserves_lookup_and_idempotency() {
        let mut state = NinepVisibilityState::default();
        let u0 = [0x10; 32];
        let u1 = [0x11; 32];
        let u2 = [0x12; 32];
        state
            .commit(
                u0,
                object("/cfg", b"v1", false, 1),
                global_policy(),
                NinepVisibilityRelease::AtTicks(10),
                1,
                0,
            )
            .expect("commit u0");
        state
            .commit(
                u1,
                object("/cfg", b"v2", false, 2),
                global_policy(),
                NinepVisibilityRelease::AtTicks(20),
                1,
                0,
            )
            .expect("commit u1");
        state
            .commit(
                u2,
                object("/other", b"ok", false, 1),
                global_policy(),
                NinepVisibilityRelease::AtTicks(100),
                1,
                0,
            )
            .expect("commit u2");

        assert_eq!(
            state.advance_visibility(1, 25, &BTreeMap::new()),
            Ok((2, 2))
        );
        assert_eq!(state.object_version_count(), 3);

        // Next advance folds the previously observed prefix [0..2) into residue.
        assert_eq!(
            state.advance_visibility(1, 25, &BTreeMap::new()),
            Ok((2, 2))
        );
        assert_eq!(state.compaction_floor(), 2);
        assert_eq!(state.object_version_count(), 1);
        state.validate().expect("valid compacted state");

        assert_eq!(
            state.lookup_object(1, "/cfg"),
            NinepVisibilityLookup::Object(object("/cfg", b"v2", false, 2))
        );
        assert_eq!(
            state.lookup_object(1, "/other"),
            NinepVisibilityLookup::Base
        );

        // Re-committing a compacted update_id stays idempotent; reusing it with
        // different bytes fails closed.
        assert_eq!(
            state
                .commit(
                    u0,
                    object("/cfg", b"v1", false, 1),
                    global_policy(),
                    NinepVisibilityRelease::AtTicks(10),
                    1,
                    0,
                )
                .expect("idempotent compacted recommit"),
            0
        );
        assert!(
            state
                .commit(
                    u0,
                    object("/cfg", b"tampered", false, 1),
                    global_policy(),
                    NinepVisibilityRelease::AtTicks(10),
                    1,
                    0,
                )
                .is_err()
        );

        // Retiring dead sessions allows compaction to advance when only active session moves.
        state.retire_sessions_except(1);
        assert_eq!(
            state.advance_visibility(1, 100, &BTreeMap::new()),
            Ok((3, 3))
        );
        assert_eq!(state.compact(), 1);
        assert_eq!(state.compaction_floor(), 3);
        assert_eq!(state.object_version_count(), 0);
        assert_eq!(
            state.lookup_object(1, "/other"),
            NinepVisibilityLookup::Object(object("/other", b"ok", false, 1))
        );
    }
}
