//! Deterministic repacking, storage accounting, and abandoned-pack cleanup.
//!
//! This module implements generation-bound accounting, repack planning and
//! idempotent replacement publication, root-pack validation, and reclamation
//! of unreferenced or abandoned staging packs for [`PackedBlobBackend`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use aos_fs::LockMode;

use super::btree_index::{
    BTreeRootState, build_compacted, cleanup_stale_page_files, for_each_entry, root_digest,
};
use super::format::{new_repack_plan, pack_fixed_header_length};
use super::pack_io::{decode_hex, fs_io_error, io_error, is_pack_temporary_name, remove_temporary};
use super::planning::{PackedRepackPlan, PackedRepackReport, PackedStorageAccounting};
use super::{
    IndexEntry, MAX_PACK_ENTRIES, MAX_PACKS, PACK_SUFFIX, PackCandidate, PackId, PackedBlobBackend,
};
use crate::content_store::{ContentId, StoreError};

#[cfg(feature = "destructive-recovery-faults")]
const DESTRUCTIVE_RECOVERY_TRIGGER_ENVIRONMENT: &str = "CRUCIBLE_DESTRUCTIVE_RECOVERY_TRIGGER";
#[cfg(feature = "destructive-recovery-faults")]
const PACK_INDEX_INTERRUPTION_TRIGGER: &str =
    "crucible.destructive-recovery.pack-index-interruption";
#[cfg(feature = "destructive-recovery-faults")]
const PACK_INDEX_INTERRUPTION_EXIT_CODE: i32 = 91;

/// Terminal report from reclaiming material outside an authenticated pack index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedIncompleteCleanupReport {
    index_generation: u64,
    removed_unreferenced_packs: u64,
    removed_staging_packs: u64,
}

impl PackedIncompleteCleanupReport {
    /// Returns the authenticated index generation that authorized cleanup.
    #[must_use]
    pub const fn index_generation(self) -> u64 {
        self.index_generation
    }

    /// Returns the number of complete pack files absent from that index.
    #[must_use]
    pub const fn removed_unreferenced_packs(self) -> u64 {
        self.removed_unreferenced_packs
    }

    /// Returns the number of abandoned staging pack files removed.
    #[must_use]
    pub const fn removed_staging_packs(self) -> u64 {
        self.removed_staging_packs
    }
}

impl PackedBlobBackend {
    /// Returns generation-bound logical and referenced-physical accounting.
    ///
    /// # Errors
    ///
    /// Returns an error when the index or a referenced pack cannot be
    /// authenticated and measured completely.
    pub fn accounting(&self) -> Result<PackedStorageAccounting, StoreError> {
        let _lifecycle = self.lock_lifecycle(LockMode::Shared)?;
        let _state = self.lock_state()?;
        let root = self.load_root()?;
        self.validate_root_packs(&root)?;
        self.accounting_for(&root)
    }

    /// Plans a deterministic replacement of the exact current index generation.
    ///
    /// Planning is read-only. Any intervening put, delete, or successful repack
    /// makes the returned plan stale and causes [`Self::apply_repack`] to fail
    /// closed.
    ///
    /// # Errors
    ///
    /// Returns an error when the current index or one of its packs cannot be
    /// authenticated and measured completely.
    pub fn plan_repack(&self) -> Result<PackedRepackPlan, StoreError> {
        let _lifecycle = self.lock_lifecycle(LockMode::Shared)?;
        let _state = self.lock_state()?;
        let root = self.load_root()?;
        self.validate_root_packs(&root)?;
        let before = self.accounting_for(&root)?;
        let index_digest = root_digest(&root, self.configuration);
        self.emit_compaction_observation("staging", root.generation, true);
        Ok(new_repack_plan(
            self.configuration,
            root.instance,
            root.generation,
            index_digest,
            before,
        ))
    }

    /// Applies one exact-generation replacement-pack plan.
    ///
    /// Existing readers keep pinned old pack inodes. New readers observe the
    /// replacement generation only after every replacement pack is durable.
    /// Superseded pack names are removed only after the index switch. Retrying
    /// the same plan after an indeterminate index publication or cleanup error
    /// is idempotent while no later logical mutation has committed.
    ///
    /// # Errors
    ///
    /// Returns an error when the plan names another backend incarnation or a
    /// stale index generation, or for corrupt logical bytes, pack or index
    /// publication failure, generation overflow, or a resource bound.
    pub fn apply_repack(&self, plan: &PackedRepackPlan) -> Result<PackedRepackReport, StoreError> {
        let _lifecycle = self.lock_lifecycle(LockMode::Exclusive)?;
        let _state = self.lock_state()?;
        let root = self.load_root()?;
        self.validate_root_packs(&root)?;

        if plan.configuration != self.configuration || plan.instance != root.instance {
            return Err(StoreError::Incompatible);
        }
        if root.last_repack_plan == Some(plan.id) {
            let expected_generation = plan
                .generation
                .checked_add(1)
                .ok_or(StoreError::Incompatible)?;
            if root.generation != expected_generation {
                return Err(StoreError::Incompatible);
            }
            self.cleanup_staging_packs()?;
            let removed_before = self.cleanup_unreferenced_packs(&root)?;
            cleanup_stale_page_files(&self.admin, root.btree_file_generation)?;
            let after = self.accounting_for(&root)?;
            return Ok(PackedRepackReport {
                plan: plan.id,
                before: plan.before,
                after,
                removed_packs: removed_before,
                replayed: true,
            });
        }

        let before = self.accounting_for(&root)?;
        if root.generation != plan.generation
            || before != plan.before
            || root_digest(&root, self.configuration) != plan.index_digest
        {
            return Err(StoreError::Incompatible);
        }
        self.cleanup_staging_packs()?;
        let removed_before = self.cleanup_unreferenced_packs(&root)?;

        let old_packs = self.pack_ids_for(&root)?;
        let groups = self.repack_groups(&root)?;
        let mut candidates = Vec::with_capacity(groups.len());
        for group in groups {
            let mut sources = Vec::with_capacity(group.len());
            for (id, entry) in group {
                sources.push((id, self.open_entry(id, &entry)?));
            }
            candidates.push(self.build_pack(&sources)?);
        }

        for candidate in &candidates {
            self.publish_pack(candidate)?;
        }
        if !candidates.is_empty() {
            #[cfg(feature = "destructive-recovery-faults")]
            inject_pack_index_interruption();

            for candidate in &candidates {
                remove_temporary(&candidate.temporary, true)?;
            }
            aos_fs::sync_directory(&self.packs)
                .map_err(|error| fs_io_error("sync packed directory", &self.packs, error))?;
        }

        let next_generation = root.generation.checked_add(1).ok_or(StoreError::Quota)?;
        let next_file_generation = root
            .btree_file_generation
            .checked_add(1)
            .ok_or(StoreError::Quota)?;
        let next = build_compacted(
            &self.admin,
            root.instance,
            next_generation,
            Some(plan.id),
            next_file_generation,
            candidates.iter().flat_map(PackCandidate::entries_with_pack),
        )?;
        self.emit_compaction_observation("pages_synced", next.generation, true);
        self.publish_root_reconciled(&next)?;
        self.emit_compaction_observation("swapped", next.generation, true);
        cleanup_stale_page_files(&self.admin, next.btree_file_generation)?;

        let retained = self.pack_ids_for(&next)?;
        let mut removed_packs = removed_before;
        for pack in old_packs.difference(&retained) {
            if self.remove_pack(*pack)? {
                removed_packs = removed_packs.checked_add(1).ok_or(StoreError::Quota)?;
            }
        }
        let after = self.accounting_for(&next)?;
        Ok(PackedRepackReport {
            plan: plan.id,
            before,
            after,
            removed_packs,
            replayed: false,
        })
    }

    /// Reclaims complete and staging packs absent from the authenticated index.
    ///
    /// The current index and every retained pack authenticate before deletion.
    /// An exclusive lifecycle lock excludes puts, deletes, and repacks for the
    /// whole operation. Each removed path is outside the retained generation,
    /// so interruption is idempotently recoverable by repeating this method.
    ///
    /// # Errors
    ///
    /// Returns an error when the retained index or one of its packs fails
    /// authentication, an unexpected pack-directory entry is present, or a
    /// removal cannot be made durable.
    pub fn cleanup_incomplete_packs(&self) -> Result<PackedIncompleteCleanupReport, StoreError> {
        let _lifecycle = self.lock_lifecycle(LockMode::Exclusive)?;
        let _state = self.lock_state()?;
        let root = self.load_root()?;
        self.validate_root_packs(&root)?;

        let removed_unreferenced_packs = self.cleanup_unreferenced_packs(&root)?;
        let removed_staging_packs = self.cleanup_staging_packs()?;
        cleanup_stale_page_files(&self.admin, root.btree_file_generation)?;
        Ok(PackedIncompleteCleanupReport {
            index_generation: root.generation,
            removed_unreferenced_packs,
            removed_staging_packs,
        })
    }

    fn pack_ids_for(&self, root: &BTreeRootState) -> Result<BTreeSet<PackId>, StoreError> {
        let mut packs = BTreeSet::new();
        for_each_entry(&self.admin, root, &mut |_id, entry| {
            packs.insert(entry.pack);
            Ok(())
        })?;
        Ok(packs)
    }

    fn accounting_for(&self, root: &BTreeRootState) -> Result<PackedStorageAccounting, StoreError> {
        let packs = self.pack_ids_for(root)?;
        let physical_bytes = packs.iter().try_fold(0_u64, |total, pack| {
            let path = self.pack_path(*pack);
            let length = fs::metadata(&path)
                .map_err(|source| io_error("measure referenced pack", &path, source))?
                .len();
            total.checked_add(length).ok_or(StoreError::Quota)
        })?;
        Ok(PackedStorageAccounting {
            generation: root.generation,
            logical_objects: root.entry_count,
            logical_bytes: root.logical_bytes,
            packs: u64::try_from(packs.len()).map_err(|_| StoreError::Quota)?,
            physical_bytes,
        })
    }

    pub(super) fn validate_root_packs(&self, root: &BTreeRootState) -> Result<(), StoreError> {
        let packs = self.pack_ids_for(root)?;
        let mut manifests = BTreeMap::new();
        for pack in packs {
            let entries = self.load_pack_manifest(pack)?;
            manifests.insert(
                pack,
                entries
                    .into_iter()
                    .map(|entry| (entry.id, entry))
                    .collect::<BTreeMap<_, _>>(),
            );
        }
        for_each_entry(&self.admin, root, &mut |id, entry| {
            let manifest = manifests
                .get(&entry.pack)
                .and_then(|manifest| manifest.get(&id))
                .ok_or(StoreError::Incompatible)?;
            if manifest.offset != entry.offset || manifest.length != entry.length {
                return Err(StoreError::Incompatible);
            }
            Ok(())
        })
    }

    fn repack_groups(
        &self,
        root: &BTreeRootState,
    ) -> Result<Vec<Vec<(ContentId, IndexEntry)>>, StoreError> {
        let mut groups = Vec::new();
        let mut current = Vec::new();
        let mut current_bytes = pack_fixed_header_length();
        for_each_entry(&self.admin, root, &mut |id, entry| {
            let entry_bytes = 2_u64
                .checked_add(id.to_string().len() as u64)
                .and_then(|value| value.checked_add(16))
                .and_then(|value| value.checked_add(entry.length))
                .ok_or(StoreError::Quota)?;
            let exceeds_target = !current.is_empty()
                && current_bytes
                    .checked_add(entry_bytes)
                    .is_none_or(|total| total > self.target_pack_bytes);
            if exceeds_target || current.len() == MAX_PACK_ENTRIES {
                groups.push(std::mem::take(&mut current));
                current_bytes = pack_fixed_header_length();
            }
            current.push((id, entry));
            current_bytes = current_bytes
                .checked_add(entry_bytes)
                .ok_or(StoreError::Quota)?;
            Ok(())
        })?;
        if !current.is_empty() {
            groups.push(current);
        }
        Ok(groups)
    }

    pub(super) fn cleanup_unreferenced_packs(
        &self,
        root: &BTreeRootState,
    ) -> Result<u64, StoreError> {
        let retained = self.pack_ids_for(root)?;
        let mut observed = 0_usize;
        let mut removed = 0_u64;
        for entry in fs::read_dir(&self.packs)
            .map_err(|source| io_error("list immutable packs", &self.packs, source))?
        {
            let entry = entry
                .map_err(|source| io_error("read immutable pack entry", &self.packs, source))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| StoreError::Incompatible)?;
            if name.starts_with('.') {
                continue;
            }
            observed = observed.checked_add(1).ok_or(StoreError::Quota)?;
            if observed > MAX_PACKS.saturating_mul(2) {
                return Err(StoreError::Quota);
            }
            let digest = name
                .strip_suffix(PACK_SUFFIX)
                .and_then(decode_hex)
                .ok_or(StoreError::Incompatible)?;
            let pack = PackId(digest);
            if !retained.contains(&pack) && self.remove_pack(pack)? {
                removed = removed.checked_add(1).ok_or(StoreError::Quota)?;
            }
        }
        Ok(removed)
    }

    // The caller holds lifecycle exclusively after authenticating the retained generation.
    fn cleanup_staging_packs(&self) -> Result<u64, StoreError> {
        let mut removed = 0_u64;
        for entry in fs::read_dir(&self.packs)
            .map_err(|source| io_error("list packed staging files", &self.packs, source))?
        {
            let entry = entry
                .map_err(|source| io_error("read packed staging entry", &self.packs, source))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| StoreError::Incompatible)?;
            if !is_pack_temporary_name(&name) {
                continue;
            }
            let file_type = entry.file_type().map_err(|source| {
                io_error("inspect packed staging entry", &entry.path(), source)
            })?;
            if !file_type.is_file() {
                return Err(StoreError::InvalidComposition {
                    reason: "packed staging path is not a regular file",
                });
            }
            fs::remove_file(entry.path()).map_err(|source| {
                io_error(
                    "remove abandoned packed staging file",
                    &entry.path(),
                    source,
                )
            })?;
            removed = removed.checked_add(1).ok_or(StoreError::Quota)?;
        }
        if removed != 0 {
            aos_fs::sync_directory(&self.packs)
                .map_err(|error| fs_io_error("sync packed directory", &self.packs, error))?;
        }
        Ok(removed)
    }
}

#[cfg(feature = "destructive-recovery-faults")]
fn inject_pack_index_interruption() {
    let requested = std::env::var_os(DESTRUCTIVE_RECOVERY_TRIGGER_ENVIRONMENT);
    if requested.as_deref() == Some(std::ffi::OsStr::new(PACK_INDEX_INTERRUPTION_TRIGGER)) {
        std::process::exit(PACK_INDEX_INTERRUPTION_EXIT_CODE);
    }
}
