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

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_crypto::nonce::try_random_bytes;
use aos_fs::{FileLock, LockMode};

use crate::decode_budget::DecodeBudget;

mod btree_index;
mod format;
mod inventory;
mod pack_io;
mod planning;
mod reader;
mod repack;

use btree_index::{
    BTREE_ROOT_MAGIC, BTreeRootState, build_compacted, cleanup_stale_page_files,
    decode_root_superblock, insert_cow, lookup, maybe_compact, publish_root_superblock,
};
use format::{decode_legacy_v1_index, decode_repack_plan, encode_repack_plan};
use inventory::PackedInventoryFence;
use pack_io::{fs_io_error, io_error, open_regular_file, read_bounded_file, remove_temporary};
pub use planning::{
    PackedRepackPlan, PackedRepackPlanId, PackedRepackReport, PackedStorageAccounting,
};
pub use repack::PackedIncompleteCleanupReport;

use super::directory::create_dir_all_durable;
use super::{
    BackendCapabilities, BlobHandle, BlobInventoryFence, BlobStoreAdmin, ByteRange, ContentId,
    ImmutableBlobBackend, PlacementReceipt, PutReceipt, StoreError, read_at_retry,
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
static INSTANCE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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

    pub(super) fn emit_compaction_observation(
        &self,
        phase: &'static str,
        epoch: u64,
        crash_safe: bool,
    ) {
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

    fn initialize(&self) -> Result<(), StoreError> {
        let _lifecycle = self.lock_lifecycle(LockMode::Exclusive)?;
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

    fn lock_lifecycle(&self, mode: LockMode) -> Result<FileLock, StoreError> {
        self.lock_file(LIFECYCLE_LOCK_FILE, mode)
    }

    fn lock_state(&self) -> Result<FileLock, StoreError> {
        self.lock_file(STATE_LOCK_FILE, LockMode::Exclusive)
    }

    fn lock_file(&self, name: &str, mode: LockMode) -> Result<FileLock, StoreError> {
        let path = self.admin.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|source| io_error("open packed lock", &path, source))?;
        let lock = match mode {
            LockMode::Exclusive => FileLock::lock_exclusive(file),
            LockMode::Shared => FileLock::lock_shared(file),
            _ => unreachable!("packed backend only uses blocking exclusive or shared locks"),
        };
        lock.map_err(|error| fs_io_error("lock packed backend", &path, error))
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
        aos_fs::sync_directory(&self.admin)
            .map_err(|error| fs_io_error("sync packed directory", &self.admin, error))?;
        Ok(root)
    }

    fn publish_root(&self, root: &BTreeRootState) -> Result<(), StoreError> {
        publish_root_superblock(&self.admin, self.configuration, root)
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
        let _lifecycle = self.lock_lifecycle(LockMode::Shared)?;
        let _state = self.lock_state()?;
        let root = self.load_root()?;
        let mut budget = DecodeBudget::for_packed_index();
        let entry =
            lookup(&self.admin, &root, id, &mut budget)?.ok_or(StoreError::NotFound { id })?;
        self.open_entry(id, &entry)?.slice(range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        // Keep staging protected so exclusive cleanup cannot unlink an in-flight put.
        let _lifecycle = self.lock_lifecycle(LockMode::Shared)?;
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
        let lifecycle = self.lock_lifecycle(LockMode::Exclusive)?;
        let state_lock = self.lock_state()?;
        let root = self.load_root()?;
        self.validate_root_packs(&root)?;
        self.cleanup_unreferenced_packs(&root)?;
        Ok(Box::new(PackedInventoryFence::new(
            self, lifecycle, state_lock, root,
        )))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PackId(pub(super) [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IndexEntry {
    pub(super) pack: PackId,
    pub(super) offset: u64,
    pub(super) length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PackManifestEntry {
    pub(super) id: ContentId,
    pub(super) offset: u64,
    pub(super) length: u64,
}

impl PackManifestEntry {
    pub(super) const fn to_index_entry(&self, pack: PackId) -> IndexEntry {
        IndexEntry {
            pack,
            offset: self.offset,
            length: self.length,
        }
    }
}

pub(super) struct PackCandidate {
    pub(super) id: PackId,
    pub(super) temporary: PathBuf,
    pub(super) entries: Vec<PackManifestEntry>,
}

impl PackCandidate {
    pub(super) fn entries_with_pack(&self) -> impl Iterator<Item = (ContentId, IndexEntry)> + '_ {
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
pub(super) struct LegacyIndexState {
    pub(super) instance: [u8; 32],
    pub(super) generation: u64,
    pub(super) last_repack_plan: Option<PackedRepackPlanId>,
    pub(super) entries: BTreeMap<ContentId, IndexEntry>,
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
    let random = try_random_bytes::<32>().map_err(|error| StoreError::StreamIo {
        operation: "read packed instance randomness",
        source: io::Error::other(error),
    })?;
    let ordinal = INSTANCE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = blake3::Hasher::new();
    hasher.update(INSTANCE_DOMAIN);
    hasher.update(root.as_os_str().as_bytes());
    hasher.update(&std::process::id().to_be_bytes());
    hasher.update(&ordinal.to_be_bytes());
    hasher.update(&random);
    Ok(*hasher.finalize().as_bytes())
}

pub(super) fn packed_receipt(name: &str, id: ContentId, logical_length: u64) -> PutReceipt {
    PutReceipt::one(
        id,
        PlacementReceipt {
            backend: name.to_owned(),
            durable: true,
            logical_length,
        },
    )
}
