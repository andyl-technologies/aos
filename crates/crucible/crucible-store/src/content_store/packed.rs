//! Crash-safe immutable physical packs with a generation-bound logical index.
//!
//! A packed leaf stores canonical logical bytes in immutable pack files while
//! one checksummed, atomically replaced index maps each [`ContentId`] to a
//! pinned byte range. Logical identity never includes pack geometry. Ordinary
//! puts publish a valid one-object pack. [`PackedBlobBackend::plan_repack`]
//! captures one exact index generation, and [`PackedBlobBackend::apply_repack`]
//! rewrites that logical set into deterministic bounded multi-object packs,
//! switches the index generation, and only then removes superseded pack names.
//! Readers that opened the old generation retain their file inode until EOF.
//!
//! ```text
//! root/
//!   packs/<pack-id>.pack
//!   .packed-admin/index-v1
//!   .packed-admin/lifecycle.lock
//!   .packed-admin/state.lock
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};

use crate::decode_budget::DecodeBudget;

mod btree_index;
mod format;

use btree_index::{
    BTREE_ROOT_MAGIC, BTreeRootState, build_compacted, cleanup_stale_page_files,
    decode_root_superblock, for_each_entry, insert_cow, lookup, maybe_compact,
    publish_root_superblock, remove_cow, root_digest,
};
use format::{
    decode_legacy_v1_index, decode_repack_plan, encode_pack_manifest, encode_repack_plan,
    new_repack_plan, pack_fixed_header_length, pack_id, read_pack_header, write_pack_header,
};

use super::admin::{
    InventoryCounter, PhysicalRepairAuthority, persistent_inventory_generation,
    physical_storage_identity,
};
use super::directory::create_dir_all_durable;
use super::{
    BackendCapabilities, BlobHandle, BlobInventoryFence, BlobInventoryRecord, BlobInventorySummary,
    BlobSource, BlobStoreAdmin, ByteRange, ContentId, ImmutableBlobBackend, PlacementReceipt,
    PlannedDeleteDisposition, PutReceipt, StoreError, content_hasher, copy_source,
};

const PACK_MAGIC: &[u8] = b"crucible.content-store.pack.v1\0";
const INDEX_MAGIC: &[u8] = b"crucible.content-store.pack-index.v1\0";
const PACK_ID_DOMAIN: &[u8] = b"crucible.content-store.pack-id.v1";
const PACK_MANIFEST_DOMAIN: &[u8] = b"crucible.content-store.pack-manifest.v1";
const INDEX_CHECKSUM_DOMAIN: &[u8] = b"crucible.content-store.pack-index.v1";
const INDEX_DIGEST_DOMAIN: &[u8] = b"crucible.content-store.pack-index-digest.v1";
const REPACK_PLAN_MAGIC: &[u8] = b"crucible.content-store.pack-repack-plan.v1\0";
const REPACK_PLAN_CHECKSUM_DOMAIN: &[u8] = b"crucible.content-store.pack-repack-plan.v1";
const REPACK_PLAN_ID_DOMAIN: &[u8] = b"crucible.content-store.pack-repack-plan-id.v1";
const CONFIGURATION_DOMAIN: &[u8] = b"crucible.content-store.packed-configuration.v1";
const INSTANCE_DOMAIN: &[u8] = b"crucible.content-store.packed-instance.v1";
const ADMIN_DIRECTORY: &str = ".packed-admin";
const PACK_DIRECTORY: &str = "packs";
const INDEX_FILE: &str = "index-v1";
const LIFECYCLE_LOCK_FILE: &str = "lifecycle.lock";
const STATE_LOCK_FILE: &str = "state.lock";
const PACK_SUFFIX: &str = ".pack";
const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LOGICAL_OBJECTS: usize = 16_777_216;
const MAX_PACKS: usize = 16_777_216;
const MAX_PACK_ENTRIES: usize = 4_096;
const MAX_PACK_BYTES: u64 = 128 * 1024 * 1024;
const MIN_TARGET_PACK_BYTES: u64 = 64 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static INSTANCE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "destructive-recovery-faults")]
const DESTRUCTIVE_RECOVERY_TRIGGER_ENVIRONMENT: &str = "CRUCIBLE_DESTRUCTIVE_RECOVERY_TRIGGER";
#[cfg(feature = "destructive-recovery-faults")]
const PACK_INDEX_INTERRUPTION_TRIGGER: &str =
    "crucible.destructive-recovery.pack-index-interruption";
#[cfg(feature = "destructive-recovery-faults")]
const PACK_INDEX_INTERRUPTION_EXIT_CODE: i32 = 91;

mod planning;

pub use planning::{
    PackedRepackPlan, PackedRepackPlanId, PackedRepackReport, PackedStorageAccounting,
};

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

/// Observation record emitted when a packed store crosses a compaction or repack phase.
///
/// Serializes to the `crucible.formal-oracle.v1` `"store_compaction_transition"` JSON
/// wire format via [`Self::to_formal_trace_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedCompactionObservation {
    /// Stable identifier of the packed backend instance.
    pub store_id: String,
    /// Canonical compaction phase label (`"staging"`, `"pages_synced"`, or `"swapped"`).
    pub phase: &'static str,
    /// Monotonic index or B-tree compaction epoch number.
    pub epoch: u64,
    /// `true` when crash-safety invariants (durable publish before cleanup) held.
    pub crash_safe: bool,
}

impl PackedCompactionObservation {
    /// Encodes this observation as one `crucible.formal-oracle.v1` JSON object
    /// tagged with `"kind": "store_compaction_transition"`.
    #[must_use]
    pub fn to_formal_trace_json(&self) -> String {
        let mut out = String::from("{\"kind\":\"store_compaction_transition\",\"store_id\":");
        push_json_escaped_str(&mut out, &self.store_id);
        out.push_str(",\"phase\":");
        push_json_escaped_str(&mut out, self.phase);
        out.push_str(&format!(
            ",\"epoch\":{},\"crash_safe\":{}}}",
            self.epoch, self.crash_safe
        ));
        out
    }
}

fn push_json_escaped_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Optional panic-isolated observer notified on packed-store compaction transitions.
pub type PackedCompactionObserver = Arc<dyn Fn(PackedCompactionObservation) + Send + Sync>;

/// Durable immutable-pack blob backend.
pub struct PackedBlobBackend {
    name: String,
    root: PathBuf,
    packs: PathBuf,
    admin: PathBuf,
    target_pack_bytes: u64,
    configuration: [u8; 32],
    compaction_observer: Option<PackedCompactionObserver>,
}

impl PackedBlobBackend {
    /// Opens or initializes one packed backend at `root`.
    ///
    /// `target_pack_bytes` controls deterministic repack grouping and must be
    /// between 64 KiB and 128 MiB inclusive. Existing roots are bound to the
    /// exact backend name, path bytes, and target size.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds, incompatible or corrupt index
    /// state, or a filesystem durability failure.
    pub fn open(
        name: impl Into<String>,
        root: impl Into<PathBuf>,
        target_pack_bytes: u64,
    ) -> Result<Self, StoreError> {
        if !(MIN_TARGET_PACK_BYTES..=MAX_PACK_BYTES).contains(&target_pack_bytes) {
            return Err(StoreError::InvalidComposition {
                reason: "packed target size is outside the admitted bounds",
            });
        }
        let name = name.into();
        let root = root.into();
        let packs = root.join(PACK_DIRECTORY);
        let admin = root.join(ADMIN_DIRECTORY);
        create_dir_all_durable(&packs)?;
        create_dir_all_durable(&admin)?;
        let configuration = configuration_binding(&name, &root, target_pack_bytes);
        let backend = Self {
            name,
            root,
            packs,
            admin,
            target_pack_bytes,
            configuration,
            compaction_observer: None,
        };
        backend.initialize()?;
        Ok(backend)
    }

    /// Attaches an observation-only callback notified on compaction and repack transitions.
    ///
    /// When absent, packed store operations perform zero observer allocations and
    /// zero perturbation. Any observer panic is isolated via `catch_unwind`.
    #[must_use]
    pub fn with_compaction_observer(mut self, observer: PackedCompactionObserver) -> Self {
        self.compaction_observer = Some(observer);
        self
    }

    /// Replaces or clears the optional observation-only compaction callback.
    pub fn set_compaction_observer(&mut self, observer: Option<PackedCompactionObserver>) {
        self.compaction_observer = observer;
    }

    fn emit_compaction_observation(&self, phase: &'static str, epoch: u64, crash_safe: bool) {
        let Some(observer) = &self.compaction_observer else {
            return;
        };
        let observation = PackedCompactionObservation {
            store_id: self.name.clone(),
            phase,
            epoch,
            crash_safe,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observer(observation);
        }));
    }

    /// Returns generation-bound logical and referenced-physical accounting.
    ///
    /// # Errors
    ///
    /// Returns an error when the index or a referenced pack cannot be
    /// authenticated and measured completely.
    pub fn accounting(&self) -> Result<PackedStorageAccounting, StoreError> {
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockShared)?;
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
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockShared)?;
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
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockExclusive)?;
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
            sync_directory(&self.packs)?;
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
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockExclusive)?;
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

    fn initialize(&self) -> Result<(), StoreError> {
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockExclusive)?;
        let _state = self.lock_state()?;
        let path = self.index_path();
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                let root = self.load_root()?;
                self.validate_root_packs(&root)?;
            }
            Ok(_) => {
                return Err(StoreError::InvalidComposition {
                    reason: "packed index path is not a regular file",
                });
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let initial = BTreeRootState {
                    instance: new_instance(&self.root)?,
                    generation: 0,
                    last_repack_plan: None,
                    btree_file_generation: 0,
                    root_page_id: None,
                    root_page_digest: [0_u8; 32],
                    tree_height: 0,
                    entry_count: 0,
                    logical_bytes: 0,
                };
                self.publish_root(&initial)?;
            }
            Err(source) => return Err(io_error("inspect packed index", &path, source)),
        }
        Ok(())
    }

    fn index_path(&self) -> PathBuf {
        self.admin.join(INDEX_FILE)
    }

    fn lock_lifecycle(&self, operation: FlockOperation) -> Result<File, StoreError> {
        self.lock_file(LIFECYCLE_LOCK_FILE, operation)
    }

    fn lock_state(&self) -> Result<File, StoreError> {
        self.lock_file(STATE_LOCK_FILE, FlockOperation::LockExclusive)
    }

    fn lock_file(&self, name: &str, operation: FlockOperation) -> Result<File, StoreError> {
        let path = self.admin.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|source| io_error("open packed lock", &path, source))?;
        flock(&file, operation)
            .map_err(|source| io_error("lock packed backend", &path, source.into()))?;
        Ok(file)
    }

    fn load_root(&self) -> Result<BTreeRootState, StoreError> {
        let path = self.index_path();
        let bytes = read_bounded_file(&path, MAX_INDEX_BYTES, "read packed index")?;
        let root = if bytes.starts_with(BTREE_ROOT_MAGIC) {
            decode_root_superblock(&bytes, self.configuration)?
        } else if bytes.starts_with(INDEX_MAGIC) {
            let legacy = decode_legacy_v1_index(&bytes, self.configuration)?;
            let upgraded = build_compacted(
                &self.admin,
                legacy.instance,
                legacy.generation,
                legacy.last_repack_plan,
                1,
                legacy.entries,
            )?;
            self.publish_root(&upgraded)?;
            upgraded
        } else {
            return Err(StoreError::Incompatible);
        };
        sync_directory(&self.admin)?;
        Ok(root)
    }

    fn publish_root(&self, root: &BTreeRootState) -> Result<(), StoreError> {
        let (temporary, output) = self.create_temporary(&self.admin, "index")?;
        publish_root_superblock(&self.admin, self.configuration, root, &temporary, output)
    }

    fn publish_root_reconciled(&self, root: &BTreeRootState) -> Result<(), StoreError> {
        match self.publish_root(root) {
            Ok(()) => Ok(()),
            Err(error) => match self.load_root() {
                Ok(current) if current == *root => Ok(()),
                Ok(_) | Err(_) => Err(error),
            },
        }
    }

    /// Compacts the B-tree page file if dead CoW pages exceed the compaction
    /// threshold, atomically publishes the updated root, and removes superseded
    /// `.pages` files once publication succeeds.
    fn commit_btree_root(&self, next: BTreeRootState) -> Result<BTreeRootState, StoreError> {
        let (next, compacted) = maybe_compact(&self.admin, next)?;
        if compacted {
            self.emit_compaction_observation("staging", next.btree_file_generation, true);
            self.emit_compaction_observation("pages_synced", next.btree_file_generation, true);
        }
        self.publish_root_reconciled(&next)?;
        if compacted {
            self.emit_compaction_observation("swapped", next.btree_file_generation, true);
            cleanup_stale_page_files(&self.admin, next.btree_file_generation)?;
        }
        Ok(next)
    }

    fn create_temporary(
        &self,
        directory: &Path,
        label: &str,
    ) -> Result<(PathBuf, File), StoreError> {
        for _ in 0..1_024 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!(".{label}.tmp-{}-{sequence}", std::process::id()));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
                Err(source) => return Err(io_error("create packed staging file", &path, source)),
            }
        }
        Err(StoreError::Quota)
    }

    fn pack_path(&self, pack: PackId) -> PathBuf {
        self.packs
            .join(format!("{}{}", encode_hex(pack.0), PACK_SUFFIX))
    }

    fn build_pack(&self, sources: &[(ContentId, BlobHandle)]) -> Result<PackCandidate, StoreError> {
        if sources.is_empty() || sources.len() > MAX_PACK_ENTRIES {
            return Err(StoreError::Quota);
        }
        let mut ordered = sources.iter().collect::<Vec<_>>();
        ordered.sort_by_key(|(id, _source)| *id);
        if ordered.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(StoreError::InvalidComposition {
                reason: "packed batch contains duplicate logical IDs",
            });
        }

        let manifest_length = ordered.iter().try_fold(0_u64, |total, (id, _source)| {
            total
                .checked_add(2)
                .and_then(|value| value.checked_add(id.to_string().len() as u64))
                .and_then(|value| value.checked_add(16))
                .ok_or(StoreError::Quota)
        })?;
        let header_length = u64::try_from(PACK_MAGIC.len())
            .map_err(|_| StoreError::Quota)?
            .checked_add(32 + 4 + 4)
            .and_then(|value| value.checked_add(manifest_length))
            .and_then(|value| value.checked_add(32))
            .ok_or(StoreError::Quota)?;
        let mut offset = header_length;
        let mut entries = Vec::with_capacity(ordered.len());
        for (id, source) in &ordered {
            let length = source.logical_length();
            offset = offset.checked_add(length).ok_or(StoreError::Quota)?;
            entries.push(PackManifestEntry {
                id: *id,
                offset: offset - length,
                length,
            });
        }
        if offset > MAX_PACK_BYTES {
            return Err(StoreError::Quota);
        }

        let manifest = encode_pack_manifest(&entries)?;
        let pack = pack_id(self.configuration, &manifest);
        let (temporary, mut output) = self.create_temporary(&self.packs, "pack")?;
        let result = (|| {
            write_pack_header(&mut output, self.configuration, &entries, &manifest)?;
            for (id, source) in ordered {
                copy_source(*id, source, &mut output)?;
            }
            output
                .sync_all()
                .map_err(|source| io_error("sync packed candidate", &temporary, source))?;
            Ok(())
        })();
        if let Err(error) = result {
            remove_temporary(&temporary, true)?;
            return Err(error);
        }
        Ok(PackCandidate {
            id: pack,
            temporary,
            entries,
        })
    }

    fn publish_pack(&self, candidate: &PackCandidate) -> Result<(), StoreError> {
        let path = self.pack_path(candidate.id);
        match fs::hard_link(&candidate.temporary, &path) {
            Ok(()) => sync_directory(&self.packs),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                let manifest = self.load_pack_manifest(candidate.id)?;
                if manifest != candidate.entries
                    || !files_equal(&candidate.temporary, &path, MAX_PACK_BYTES)?
                {
                    return Err(StoreError::Incompatible);
                }
                sync_directory(&self.packs)
            }
            Err(source) => Err(io_error("publish immutable pack", &path, source)),
        }
    }

    fn load_pack_manifest(&self, pack: PackId) -> Result<Vec<PackManifestEntry>, StoreError> {
        let path = self.pack_path(pack);
        let mut file = open_regular_file(&path, "open immutable pack").map_err(|error| {
            if matches!(error, StoreError::Io { ref source, .. } if source.kind() == io::ErrorKind::NotFound)
            {
                StoreError::Incompatible
            } else {
                error
            }
        })?;
        let entries = read_pack_header(&mut file, self.configuration)?;
        let manifest = encode_pack_manifest(&entries)?;
        if pack_id(self.configuration, &manifest) != pack {
            return Err(StoreError::Incompatible);
        }
        let length = file
            .metadata()
            .map_err(|source| io_error("inspect immutable pack", &path, source))?
            .len();
        let header_end = file
            .stream_position()
            .map_err(|source| io_error("inspect immutable pack position", &path, source))?;
        let expected = entries
            .last()
            .map_or(header_end, |entry| entry.offset + entry.length);
        if length != expected || length > MAX_PACK_BYTES {
            return Err(StoreError::Incompatible);
        }
        Ok(entries)
    }

    fn open_entry(&self, id: ContentId, entry: &IndexEntry) -> Result<BlobHandle, StoreError> {
        let path = self.pack_path(entry.pack);
        let file = Arc::new(open_regular_file(&path, "open indexed pack").map_err(|error| {
            if matches!(error, StoreError::Io { ref source, .. } if source.kind() == io::ErrorKind::NotFound)
            {
                StoreError::Corrupt { id }
            } else {
                error
            }
        })?);
        let mut header = file
            .try_clone()
            .map_err(|source| io_error("clone indexed pack", &path, source))?;
        let manifest = read_pack_header(&mut header, self.configuration)?;
        let encoded = encode_pack_manifest(&manifest)?;
        if pack_id(self.configuration, &encoded) != entry.pack
            || !manifest.iter().any(|candidate| {
                candidate.id == id
                    && candidate.offset == entry.offset
                    && candidate.length == entry.length
            })
        {
            return Err(StoreError::Corrupt { id });
        }
        let file_length = file
            .metadata()
            .map_err(|source| io_error("inspect indexed pack", &path, source))?
            .len();
        let expected_length = manifest
            .last()
            .and_then(|entry| entry.offset.checked_add(entry.length))
            .ok_or(StoreError::Corrupt { id })?;
        if entry
            .offset
            .checked_add(entry.length)
            .is_none_or(|end| end > file_length)
            || file_length != expected_length
            || file_length > MAX_PACK_BYTES
        {
            return Err(StoreError::Corrupt { id });
        }
        Ok(BlobHandle::integrity_checked(
            id,
            Arc::new(PackedBlobSource {
                file,
                id,
                offset: entry.offset,
                logical_length: entry.length,
            }),
        ))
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

    fn validate_root_packs(&self, root: &BTreeRootState) -> Result<(), StoreError> {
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

    fn remove_pack(&self, pack: PackId) -> Result<bool, StoreError> {
        let path = self.pack_path(pack);
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_directory(&self.packs)?;
                Ok(true)
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(io_error("remove superseded pack", &path, source)),
        }
    }

    fn cleanup_unreferenced_packs(&self, root: &BTreeRootState) -> Result<u64, StoreError> {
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
            sync_directory(&self.packs)?;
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

impl ImmutableBlobBackend for PackedBlobBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            durable: true,
            deferred_write: false,
            range_read: true,
            streaming_read: true,
            conditional_create: true,
            streaming_put: true,
            repair_inventory: true,
            planned_delete: true,
        }
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        let handle = match self.read(id, None) {
            Ok(handle) => handle,
            Err(StoreError::NotFound { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        handle.copy_to(&mut io::sink())?;
        Ok(true)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockShared)?;
        let _state = self.lock_state()?;
        let root = self.load_root()?;
        let mut budget = DecodeBudget::for_packed_index();
        let entry =
            lookup(&self.admin, &root, id, &mut budget)?.ok_or(StoreError::NotFound { id })?;
        self.open_entry(id, &entry)?.slice(range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        // Keep staging protected so exclusive cleanup cannot unlink an in-flight put.
        let _lifecycle = self.lock_lifecycle(FlockOperation::LockShared)?;
        {
            let _state = self.lock_state()?;
            let root = self.load_root()?;
            let mut budget = DecodeBudget::for_packed_index();
            if let Some(entry) = lookup(&self.admin, &root, id, &mut budget)? {
                self.open_entry(id, &entry)?.copy_to(&mut io::sink())?;
                source.verified_as(id)?;
                return Ok(packed_receipt(&self.name, id, source.logical_length()));
            }
            if root.entry_count >= MAX_LOGICAL_OBJECTS as u64 {
                return Err(StoreError::Quota);
            }
        }

        let candidate = self.build_pack(&[(id, source.clone())])?;
        let result = (|| {
            let _state = self.lock_state()?;
            let root = self.load_root()?;
            let mut budget = DecodeBudget::for_packed_index();
            if let Some(existing) = lookup(&self.admin, &root, id, &mut budget)? {
                if existing.length != source.logical_length() {
                    return Err(StoreError::Incompatible);
                }
                self.open_entry(id, &existing)?.copy_to(&mut io::sink())?;
                return Ok(packed_receipt(&self.name, id, source.logical_length()));
            }
            if root.entry_count >= MAX_LOGICAL_OBJECTS as u64 {
                return Err(StoreError::Quota);
            }
            self.publish_pack(&candidate)?;
            let entry = candidate
                .entries
                .first()
                .ok_or(StoreError::Incompatible)?
                .to_index_entry(candidate.id);
            let next = insert_cow(&self.admin, &root, id, entry)?;
            let _ = self.commit_btree_root(next)?;
            Ok(packed_receipt(&self.name, id, source.logical_length()))
        })();
        remove_temporary(&candidate.temporary, result.is_ok())?;
        result
    }
}

impl BlobStoreAdmin for PackedBlobBackend {
    fn acquire_inventory_fence(&self) -> Result<Box<dyn BlobInventoryFence + '_>, StoreError> {
        let lifecycle = self.lock_lifecycle(FlockOperation::LockExclusive)?;
        let state_lock = self.lock_state()?;
        let root = self.load_root()?;
        self.validate_root_packs(&root)?;
        self.cleanup_unreferenced_packs(&root)?;
        Ok(Box::new(PackedInventoryFence {
            backend: self,
            _lifecycle: lifecycle,
            _state_lock: state_lock,
            root,
        }))
    }
}

struct PackedInventoryFence<'a> {
    backend: &'a PackedBlobBackend,
    _lifecycle: File,
    _state_lock: File,
    root: BTreeRootState,
}

impl BlobInventoryFence for PackedInventoryFence<'_> {
    fn visit_inventory(
        &mut self,
        visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    ) -> Result<BlobInventorySummary, StoreError> {
        let generation = persistent_inventory_generation(
            &self.backend.name,
            self.root.instance,
            self.root.generation,
        )?;
        let mut inventory =
            InventoryCounter::new(physical_storage_identity(self.root.instance), generation);
        for_each_entry(&self.backend.admin, &self.root, &mut |id, entry| {
            let record = BlobInventoryRecord::new(id, entry.length);
            visitor(record)?;
            inventory.push(record)
        })?;
        Ok(inventory.finish(self.backend.name.clone()))
    }

    fn delete_candidate(&mut self, id: ContentId) -> Result<PlannedDeleteDisposition, StoreError> {
        let Some((removed, next)) = remove_cow(&self.backend.admin, &self.root, id)? else {
            self.backend.cleanup_unreferenced_packs(&self.root)?;
            return Ok(PlannedDeleteDisposition::AlreadyAbsent);
        };
        let next = self.backend.commit_btree_root(next)?;
        self.root = next;
        let mut still_referenced = false;
        for_each_entry(&self.backend.admin, &self.root, &mut |_id, entry| {
            if entry.pack == removed.pack {
                still_referenced = true;
            }
            Ok(())
        })?;
        if !still_referenced {
            self.backend.remove_pack(removed.pack)?;
        }
        Ok(PlannedDeleteDisposition::Deleted)
    }

    fn repair_put_if_absent(
        &mut self,
        _authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
    ) -> Result<PutReceipt, StoreError> {
        let mut budget = DecodeBudget::for_packed_index();
        if let Some(existing) = lookup(&self.backend.admin, &self.root, id, &mut budget)? {
            self.backend
                .open_entry(id, &existing)?
                .copy_to(&mut io::sink())?;
            source.verified_as(id)?;
            return Ok(packed_receipt(
                &self.backend.name,
                id,
                source.logical_length(),
            ));
        }
        if self.root.entry_count >= MAX_LOGICAL_OBJECTS as u64 {
            return Err(StoreError::Quota);
        }

        let candidate = self.backend.build_pack(&[(id, source.clone())])?;
        let result = (|| {
            self.backend.publish_pack(&candidate)?;
            let entry = candidate
                .entries
                .first()
                .ok_or(StoreError::Incompatible)?
                .to_index_entry(candidate.id);
            let next = insert_cow(&self.backend.admin, &self.root, id, entry)?;
            let next = self.backend.commit_btree_root(next)?;
            self.root = next;
            Ok(packed_receipt(
                &self.backend.name,
                id,
                source.logical_length(),
            ))
        })();
        remove_temporary(&candidate.temporary, result.is_ok())?;
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PackId([u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IndexEntry {
    pack: PackId,
    offset: u64,
    length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PackManifestEntry {
    id: ContentId,
    offset: u64,
    length: u64,
}

impl PackManifestEntry {
    const fn to_index_entry(&self, pack: PackId) -> IndexEntry {
        IndexEntry {
            pack,
            offset: self.offset,
            length: self.length,
        }
    }
}

struct PackCandidate {
    id: PackId,
    temporary: PathBuf,
    entries: Vec<PackManifestEntry>,
}

impl PackCandidate {
    fn entries_with_pack(&self) -> impl Iterator<Item = (ContentId, IndexEntry)> + '_ {
        self.entries.iter().map(|entry| {
            (
                entry.id,
                IndexEntry {
                    pack: self.id,
                    offset: entry.offset,
                    length: entry.length,
                },
            )
        })
    }
}

impl Drop for PackCandidate {
    fn drop(&mut self) {
        let _ignored = fs::remove_file(&self.temporary);
    }
}

#[derive(Clone, PartialEq, Eq)]
struct LegacyIndexState {
    instance: [u8; 32],
    generation: u64,
    last_repack_plan: Option<PackedRepackPlanId>,
    entries: BTreeMap<ContentId, IndexEntry>,
}

struct PackedBlobSource {
    file: Arc<File>,
    id: ContentId,
    offset: u64,
    logical_length: u64,
}

impl BlobSource for PackedBlobSource {
    fn logical_length(&self) -> u64 {
        self.logical_length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        Ok(Box::new(PackedAuthenticatingReader {
            file: Arc::clone(&self.file),
            id: self.id,
            offset: self.offset,
            logical_length: self.logical_length,
            position: 0,
            hasher: content_hasher(
                self.id.kind(),
                self.id.schema_version(),
                self.logical_length,
            ),
            finalized: false,
        }))
    }
}

struct PackedAuthenticatingReader {
    file: Arc<File>,
    id: ContentId,
    offset: u64,
    logical_length: u64,
    position: u64,
    hasher: blake3::Hasher,
    finalized: bool,
}

impl Read for PackedAuthenticatingReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.finalized {
            return Ok(0);
        }
        if self.position < self.logical_length {
            let remaining = self.logical_length - self.position;
            let limit = usize::try_from(remaining.min(output.len() as u64))
                .map_err(|_| invalid_pack_data())?;
            let read = read_at_retry(
                &self.file,
                &mut output[..limit],
                self.offset + self.position,
            )?;
            if read == 0 {
                return Err(invalid_pack_data());
            }
            self.hasher.update(&output[..read]);
            self.position += read as u64;
            return Ok(read);
        }
        if *self.hasher.finalize().as_bytes() != self.id.digest() {
            return Err(invalid_pack_data());
        }
        self.finalized = true;
        Ok(0)
    }
}

fn configuration_binding(name: &str, root: &Path, target_pack_bytes: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CONFIGURATION_DOMAIN);
    hasher.update(&(name.len() as u64).to_be_bytes());
    hasher.update(name.as_bytes());
    hasher.update(&(root.as_os_str().as_bytes().len() as u64).to_be_bytes());
    hasher.update(root.as_os_str().as_bytes());
    hasher.update(&target_pack_bytes.to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn new_instance(root: &Path) -> Result<[u8; 32], StoreError> {
    let random_path = Path::new("/dev/urandom");
    let mut random = [0_u8; 32];
    File::open(random_path)
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|source| io_error("read packed instance randomness", random_path, source))?;
    let ordinal = INSTANCE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = blake3::Hasher::new();
    hasher.update(INSTANCE_DOMAIN);
    hasher.update(root.as_os_str().as_bytes());
    hasher.update(&std::process::id().to_be_bytes());
    hasher.update(&ordinal.to_be_bytes());
    hasher.update(&random);
    Ok(*hasher.finalize().as_bytes())
}

fn packed_receipt(name: &str, id: ContentId, logical_length: u64) -> PutReceipt {
    PutReceipt::one(
        id,
        PlacementReceipt {
            backend: name.to_owned(),
            durable: true,
            logical_length,
        },
    )
}

fn read_bounded_file(
    path: &Path,
    maximum: u64,
    operation: &'static str,
) -> Result<Vec<u8>, StoreError> {
    let file = open_regular_file(path, operation)?;
    let length = file
        .metadata()
        .map_err(|source| io_error(operation, path, source))?
        .len();
    if length > maximum {
        return Err(StoreError::Quota);
    }
    let capacity = usize::try_from(length).map_err(|_| StoreError::Quota)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| StoreError::Quota)?;
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(operation, path, source))?;
    if bytes.len() as u64 != length {
        return Err(StoreError::Incompatible);
    }
    Ok(bytes)
}

fn files_equal(left: &Path, right: &Path, maximum: u64) -> Result<bool, StoreError> {
    let mut left_file = open_regular_file(left, "open packed collision candidate")?;
    let mut right_file = open_regular_file(right, "open packed collision target")?;
    let left_length = left_file
        .metadata()
        .map_err(|source| io_error("inspect packed collision candidate", left, source))?
        .len();
    let right_length = right_file
        .metadata()
        .map_err(|source| io_error("inspect packed collision target", right, source))?
        .len();
    if left_length != right_length || left_length > maximum {
        return Ok(false);
    }
    let mut left_buffer = [0_u8; 64 * 1024];
    let mut right_buffer = [0_u8; 64 * 1024];
    loop {
        let left_read = read_retry(&mut left_file, &mut left_buffer)
            .map_err(|source| io_error("read packed collision candidate", left, source))?;
        let right_read = read_retry(&mut right_file, &mut right_buffer)
            .map_err(|source| io_error("read packed collision target", right, source))?;
        if left_read != right_read || left_buffer[..left_read] != right_buffer[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

fn open_regular_file(path: &Path, operation: &'static str) -> Result<File, StoreError> {
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|source| io_error(operation, path, source.into()))?;
    let file = File::from(descriptor);
    let metadata = file
        .metadata()
        .map_err(|source| io_error(operation, path, source))?;
    if !metadata.file_type().is_file() {
        return Err(StoreError::InvalidComposition {
            reason: "packed path is not a regular file",
        });
    }
    Ok(file)
}

fn remove_temporary(path: &Path, required: bool) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) if !required => Ok(()),
        Err(source) => Err(io_error("remove packed staging file", path, source)),
    }
}

fn is_pack_temporary_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(".pack.tmp-") else {
        return false;
    };
    let Some((process, sequence)) = suffix.split_once('-') else {
        return false;
    };

    is_canonical_decimal(process)
        && process.parse::<u32>().is_ok()
        && is_canonical_decimal(sequence)
        && sequence.parse::<u64>().is_ok()
}

fn is_canonical_decimal(value: &str) -> bool {
    !value.is_empty()
        && (value.len() == 1 || !value.starts_with('0'))
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn sync_directory(path: &Path) -> Result<(), StoreError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io_error("sync packed directory", path, source))
}

fn read_at_retry(file: &File, output: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match file.read_at(output, offset) {
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn read_retry(reader: &mut dyn Read, output: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(output) {
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn invalid_pack_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "packed logical object is corrupt",
    )
}

fn encode_hex(bytes: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn decode_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        digest[index] = (high << 4) | low;
    }
    Some(digest)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}
