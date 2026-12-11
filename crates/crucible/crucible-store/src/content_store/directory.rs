//! Crash-safe directory leaves for immutable objects and authoritative refs.
//!
//! Loose objects and administrative inventory state use this on-disk layout:
//!
//! ```text
//! <blob-root>/objects/<digest-prefix>/<kind>.<schema-version>.<digest>
//! <blob-root>/.inventory-admin/lock
//! <blob-root>/.inventory-admin/state-v1
//! <ref-root>/refs/<validated RefName>
//! <ref-root>/.ref-admin/lock
//! <ref-root>/.ref-admin/publication-lock
//! <ref-root>/.ref-admin/state-v1
//! ```
//!
//! `state-v1` is canonical UTF-8 text. It contains `version`, a persistent
//! random backend `instance`, a monotonic `generation`, and a BLAKE3 checksum
//! over the preceding fields under the
//! `crucible.content-store.directory-inventory-state.v1` domain. Ref inventory
//! state uses the same field grammar under the registered
//! `crucible.content-store.directory-ref-inventory-state.v1` domain.
//! Cooperating object puts, ref replacements, and administrative enumeration
//! serialize on their corresponding lock. Repository transactions also retain
//! a shared `publication-lock` from before their first immutable child write
//! through their final ref comparison; ref inventory takes the exclusive side.
//! Neither root may be mutated by an uncooperating process. State readers reject
//! input larger than 256 bytes before retaining more input.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "destructive-recovery-faults")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{FlockOperation, flock};

use super::admin::{
    InventoryCounter, PhysicalRepairAuthority, persistent_inventory_generation,
    physical_storage_identity,
};
use super::*;

mod ref_admin;

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);
static INVENTORY_INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "destructive-recovery-faults")]
const DESTRUCTIVE_RECOVERY_TRIGGER_ENVIRONMENT: &str = "CRUCIBLE_DESTRUCTIVE_RECOVERY_TRIGGER";
#[cfg(feature = "destructive-recovery-faults")]
const CORRUPT_TIER_COPY_TRIGGER: &str = "crucible.destructive-recovery.corrupt-tier-copy";
#[cfg(feature = "destructive-recovery-faults")]
static CORRUPT_TIER_COPY_TRIGGERED: AtomicBool = AtomicBool::new(false);

const INVENTORY_ADMIN_DIRECTORY: &str = ".inventory-admin";
const OBJECT_DIRECTORY: &str = "objects";
const INVENTORY_LOCK_FILE: &str = "lock";
const INVENTORY_STATE_FILE: &str = "state-v1";
const INVENTORY_STATE_DOMAIN: &str = "crucible.content-store.directory-inventory-state.v1";
const MAX_INVENTORY_STATE_BYTES: u64 = 256;
const MAX_REF_RECORD_BYTES: u64 = 256;

/// Durable loose-object directory backend.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DirectoryBlobBackend {
    name: String,
    root: PathBuf,
}

impl DirectoryBlobBackend {
    /// Creates a directory backend rooted at `root`.
    #[must_use]
    pub fn new(name: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            root: root.into(),
        }
    }

    /// Returns the physical loose-object root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn object_path(&self, id: ContentId) -> PathBuf {
        // Share one bounded shard fanout across kinds and schemas. The full ID
        // filename keeps distinct logical objects separate within each shard.
        let digest = encode_digest(id.digest());
        self.root
            .join(OBJECT_DIRECTORY)
            .join(&digest[..2])
            .join(id.encode())
    }

    fn read_handle(
        &self,
        id: ContentId,
        range: Option<ByteRange>,
    ) -> Result<BlobHandle, StoreError> {
        let path = self.object_path(id);
        #[cfg(feature = "destructive-recovery-faults")]
        // Persist the bad tier copy before pinning it so restart observes the same corruption.
        inject_corrupt_tier_copy(&path)?;
        let (file, logical_length) = open_pinned_object(&path, id)?;
        let range = range.unwrap_or(ByteRange {
            offset: 0,
            length: logical_length,
        });
        validate_range(logical_length, range)?;
        let source: Arc<dyn BlobSource> = Arc::new(DirectoryBlobSource {
            file,
            id,
            logical_length,
            range,
        });
        if range.offset == 0 && range.length == logical_length {
            Ok(BlobHandle::authenticated(id, source))
        } else {
            Ok(BlobHandle::integrity_checked(id, source))
        }
    }

    pub(super) fn create_staging(&self, directory: &Path) -> Result<(PathBuf, File), StoreError> {
        loop {
            let ordinal = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!(".staging-{}-{ordinal}", std::process::id()));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((path, file)),
                Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(StoreError::Io {
                        operation: "create-object-staging",
                        path,
                        source,
                    });
                }
            }
        }
    }

    fn inventory_admin_directory(&self) -> PathBuf {
        self.root.join(INVENTORY_ADMIN_DIRECTORY)
    }

    pub(super) fn acquire_inventory_lock(&self) -> Result<File, StoreError> {
        let directory = self.inventory_admin_directory();
        create_dir_all_durable(&directory)?;
        let path = directory.join(INVENTORY_LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| StoreError::Io {
                operation: "open-inventory-lock",
                path: path.clone(),
                source,
            })?;
        flock(&file, FlockOperation::LockExclusive).map_err(|source| StoreError::Io {
            operation: "lock-inventory",
            path,
            source: io::Error::from_raw_os_error(source.raw_os_error()),
        })?;
        Ok(file)
    }

    pub(super) fn load_or_create_inventory_state(
        &self,
    ) -> Result<DirectoryInventoryState, StoreError> {
        let directory = self.inventory_admin_directory();
        let path = directory.join(INVENTORY_STATE_FILE);
        match File::open(&path) {
            Ok(file) => read_inventory_state(file, &path),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let state = DirectoryInventoryState {
                    instance: new_inventory_instance(&self.root)?,
                    generation: 1,
                };
                persist_inventory_state(&directory, &path, state)?;
                Ok(state)
            }
            Err(source) => Err(StoreError::Io {
                operation: "read-inventory-state",
                path,
                source,
            }),
        }
    }

    pub(super) fn advance_inventory_state(
        &self,
        state: &mut DirectoryInventoryState,
    ) -> Result<(), StoreError> {
        state.generation = state.generation.checked_add(1).ok_or(StoreError::Quota)?;
        let directory = self.inventory_admin_directory();
        let path = directory.join(INVENTORY_STATE_FILE);
        persist_inventory_state(&directory, &path, *state)
    }
}

#[cfg(feature = "destructive-recovery-faults")]
fn inject_corrupt_tier_copy(path: &Path) -> Result<(), StoreError> {
    let requested = std::env::var_os(DESTRUCTIVE_RECOVERY_TRIGGER_ENVIRONMENT);
    if requested.as_deref() != Some(std::ffi::OsStr::new(CORRUPT_TIER_COPY_TRIGGER))
        || CORRUPT_TIER_COPY_TRIGGERED.load(Ordering::Acquire)
    {
        return Ok(());
    }

    let descriptor = match rustix::fs::open(
        path,
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(source) if source == rustix::io::Errno::NOENT => return Ok(()),
        Err(source) => {
            return Err(StoreError::Io {
                operation: "open-tier-copy-for-fault-injection",
                path: path.to_path_buf(),
                source: io::Error::from_raw_os_error(source.raw_os_error()),
            });
        }
    };
    let file = File::from(descriptor);
    let metadata = file.metadata().map_err(|source| StoreError::Io {
        operation: "inspect-tier-copy-for-fault-injection",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.file_type().is_file() {
        return Err(StoreError::InvalidComposition {
            reason: "fault-injected tier copy is not a regular file",
        });
    }

    let mut first = [0_u8; 1];
    let read = read_at_retry(&file, &mut first, 0).map_err(|source| StoreError::Io {
        operation: "read-tier-copy-for-fault-injection",
        path: path.to_path_buf(),
        source,
    })?;
    if read == 0 || CORRUPT_TIER_COPY_TRIGGERED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }

    first[0] ^= 0xff;
    file.write_all_at(&first, 0)
        .map_err(|source| StoreError::Io {
            operation: "corrupt-tier-copy-for-fault-injection",
            path: path.to_path_buf(),
            source,
        })?;
    file.sync_all().map_err(|source| StoreError::Io {
        operation: "sync-corrupt-tier-copy-for-fault-injection",
        path: path.to_path_buf(),
        source,
    })
}

impl ImmutableBlobBackend for DirectoryBlobBackend {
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
            repair_inventory: false,
            planned_delete: false,
        }
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        match self.read_handle(id, None) {
            Ok(handle) => {
                validate_source(id, &handle)?;
                Ok(true)
            }
            Err(StoreError::NotFound { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.read_handle(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        let _inventory_lock = self.acquire_inventory_lock()?;
        let mut inventory_state = self.load_or_create_inventory_state()?;
        let path = self.object_path(id);
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "object path has no containing directory",
        })?;
        create_dir_all_durable(directory)?;

        if path.exists() {
            // The authenticated loose file is the inventory membership here;
            // state-v1 records only its generation, not a separate object map.
            source.verified_as(id)?;
            if !self.contains(id)? {
                return Err(StoreError::NotFound { id });
            }
            // Complete a prior publisher's interrupted link-before-sync window
            // before returning a durable receipt for the existing object.
            sync_directory(directory)?;
            return Ok(directory_receipt(&self.name, id, source.logical_length()));
        }

        // Only a new object changes the inventory; persist its generation
        // before publishing the link so interrupted puts remain detectable.
        self.advance_inventory_state(&mut inventory_state)?;

        let (staging_path, mut staging) = self.create_staging(directory)?;
        let publish_result = (|| {
            let authenticated_length = copy_source(id, source, &mut staging)?;
            staging.sync_all().map_err(|source| StoreError::Io {
                operation: "sync-object-staging",
                path: staging_path.clone(),
                source,
            })?;

            match fs::hard_link(&staging_path, &path) {
                Ok(()) => {}
                Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                    if !self.contains(id)? {
                        return Err(StoreError::NotFound { id });
                    }
                }
                Err(source) => {
                    return Err(StoreError::Io {
                        operation: "publish-object",
                        path: path.clone(),
                        source,
                    });
                }
            }
            sync_directory(directory)?;
            Ok(authenticated_length)
        })();

        let remove_result = fs::remove_file(&staging_path);
        if let Err(source) = remove_result
            && source.kind() != io::ErrorKind::NotFound
            && publish_result.is_ok()
        {
            return Err(StoreError::Io {
                operation: "remove-object-staging",
                path: staging_path,
                source,
            });
        }
        let authenticated_length = publish_result?;
        Ok(directory_receipt(&self.name, id, authenticated_length))
    }

    fn put_many_if_absent(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<Vec<PutReceipt>, StoreError> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }

        // Authenticate every input source before acquiring the inventory fence
        // or mutating on-disk state so a corrupt batch fails closed cleanly
        // and cannot deadlock when a source reads from this backend.
        for (id, source) in objects {
            source.verified_as(*id)?;
        }

        let _inventory_lock = self.acquire_inventory_lock()?;
        let mut inventory_state = self.load_or_create_inventory_state()?;

        let mut seen = BTreeSet::new();
        let mut dirs_to_sync = BTreeSet::new();
        let mut to_publish: Vec<(ContentId, &BlobHandle, PathBuf, PathBuf)> = Vec::new();

        for (id, source) in objects {
            if !seen.insert(*id) {
                continue;
            }
            let path = self.object_path(*id);
            let directory = path
                .parent()
                .ok_or(StoreError::InvalidComposition {
                    reason: "object path has no containing directory",
                })?
                .to_path_buf();

            if path.exists() {
                // Authenticate existing objects before advancing inventory
                // generation or publishing any new blobs in this batch.
                if !self.contains(*id)? {
                    return Err(StoreError::NotFound { id: *id });
                }
                // Complete any prior publisher's interrupted link-before-sync
                // window once per unique shard directory.
                dirs_to_sync.insert(directory);
            } else {
                to_publish.push((*id, source, path, directory));
            }
        }

        if !to_publish.is_empty() {
            // Ensure all target shard directories exist durably before
            // advancing inventory state and publishing hard links.
            let mut ensured_dirs = BTreeSet::new();
            for (_, _, _, directory) in &to_publish {
                if ensured_dirs.insert(directory.clone()) {
                    create_dir_all_durable(directory)?;
                }
            }

            // Advance and persist inventory generation once before any new
            // link becomes visible so interrupted batch puts remain detectable.
            self.advance_inventory_state(&mut inventory_state)?;

            for (id, source, path, directory) in to_publish {
                let (staging_path, mut staging) = self.create_staging(&directory)?;
                let publish_result = (|| {
                    copy_source(id, source, &mut staging)?;
                    staging.sync_all().map_err(|source| StoreError::Io {
                        operation: "sync-object-staging",
                        path: staging_path.clone(),
                        source,
                    })?;

                    match fs::hard_link(&staging_path, &path) {
                        Ok(()) => {}
                        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                            if !self.contains(id)? {
                                return Err(StoreError::NotFound { id });
                            }
                        }
                        Err(source) => {
                            return Err(StoreError::Io {
                                operation: "publish-object",
                                path: path.clone(),
                                source,
                            });
                        }
                    }
                    Ok(())
                })();

                let remove_result = fs::remove_file(&staging_path);
                if let Err(source) = remove_result
                    && source.kind() != io::ErrorKind::NotFound
                    && publish_result.is_ok()
                {
                    return Err(StoreError::Io {
                        operation: "remove-object-staging",
                        path: staging_path,
                        source,
                    });
                }
                publish_result?;
                dirs_to_sync.insert(directory);
            }
        }

        for directory in &dirs_to_sync {
            sync_directory(directory)?;
        }

        Ok(objects
            .iter()
            .map(|(id, source)| directory_receipt(&self.name, *id, source.logical_length()))
            .collect())
    }
}

impl BlobStoreAdmin for DirectoryBlobBackend {
    fn acquire_inventory_fence(&self) -> Result<Box<dyn BlobInventoryFence + '_>, StoreError> {
        let lock = self.acquire_inventory_lock()?;
        let state = self.load_or_create_inventory_state()?;
        Ok(Box::new(DirectoryBlobInventoryFence {
            backend: self,
            _lock: lock,
            state,
        }))
    }
}

#[derive(Clone, Copy)]
pub(super) struct DirectoryInventoryState {
    pub(super) instance: [u8; 32],
    pub(super) generation: u64,
}

struct DirectoryBlobInventoryFence<'a> {
    backend: &'a DirectoryBlobBackend,
    _lock: File,
    state: DirectoryInventoryState,
}

impl BlobInventoryFence for DirectoryBlobInventoryFence<'_> {
    fn visit_inventory(
        &mut self,
        visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    ) -> Result<BlobInventorySummary, StoreError> {
        let generation = persistent_inventory_generation(
            &self.backend.name,
            self.state.instance,
            self.state.generation,
        )?;
        let mut inventory =
            InventoryCounter::new(physical_storage_identity(self.state.instance), generation);
        visit_directory_inventory(&self.backend.root, visitor, &mut inventory)?;
        Ok(inventory.finish(self.backend.name.clone()))
    }

    fn delete_candidate(&mut self, id: ContentId) -> Result<PlannedDeleteDisposition, StoreError> {
        self.backend.advance_inventory_state(&mut self.state)?;
        let path = self.backend.object_path(id);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => {
                return Err(StoreError::InvalidComposition {
                    reason: "planned loose-object candidate is not a regular file",
                });
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(PlannedDeleteDisposition::AlreadyAbsent);
            }
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "inspect-delete-candidate",
                    path,
                    source,
                });
            }
        }
        fs::remove_file(&path).map_err(|source| StoreError::Io {
            operation: "remove-planned-object",
            path: path.clone(),
            source,
        })?;
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "planned loose-object candidate has no parent directory",
        })?;
        sync_directory(directory)?;
        Ok(PlannedDeleteDisposition::Deleted)
    }

    fn repair_put_if_absent(
        &mut self,
        _authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
    ) -> Result<PutReceipt, StoreError> {
        self.backend.advance_inventory_state(&mut self.state)?;
        let path = self.backend.object_path(id);
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "repair object path has no containing directory",
        })?;
        create_dir_all_durable(directory)?;

        if path.exists() {
            source.verified_as(id)?;
            self.backend
                .read_handle(id, None)?
                .copy_to(&mut io::sink())?;
            sync_directory(directory)?;
            return Ok(directory_receipt(
                &self.backend.name,
                id,
                source.logical_length(),
            ));
        }

        let (staging_path, mut staging) = self.backend.create_staging(directory)?;
        let publish_result = (|| {
            let authenticated_length = copy_source(id, source, &mut staging)?;
            staging.sync_all().map_err(|source| StoreError::Io {
                operation: "sync-repair-object-staging",
                path: staging_path.clone(),
                source,
            })?;
            fs::hard_link(&staging_path, &path).map_err(|source| StoreError::Io {
                operation: "publish-repair-object",
                path: path.clone(),
                source,
            })?;
            sync_directory(directory)?;
            Ok(authenticated_length)
        })();
        let remove_result = fs::remove_file(&staging_path);
        if let Err(source) = remove_result
            && source.kind() != io::ErrorKind::NotFound
            && publish_result.is_ok()
        {
            return Err(StoreError::Io {
                operation: "remove-repair-object-staging",
                path: staging_path,
                source,
            });
        }
        let authenticated_length = publish_result?;
        Ok(directory_receipt(
            &self.backend.name,
            id,
            authenticated_length,
        ))
    }
}

fn visit_directory_inventory(
    root: &Path,
    visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    inventory: &mut InventoryCounter,
) -> Result<(), StoreError> {
    visit_directory_objects(root, &mut |object_path, id| {
        let metadata = fs::symlink_metadata(object_path).map_err(|source| StoreError::Io {
            operation: "inspect-inventory-object",
            path: object_path.to_path_buf(),
            source,
        })?;
        if !metadata.file_type().is_file() {
            return Err(StoreError::InvalidComposition {
                reason: "inventory object is not a regular file",
            });
        }
        let record = BlobInventoryRecord::new(id, metadata.len());
        inventory.push(record)?;
        visitor(record)
    })
}

pub(super) fn visit_directory_objects(
    root: &Path,
    visitor: &mut dyn FnMut(&Path, ContentId) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    for root_entry in read_directory_entries(root, "read-inventory-root")? {
        let root_entry = inventory_directory_entry(root_entry, root, "read-inventory-root")?;
        let root_path = root_entry.path();
        match path_name(&root_path)? {
            INVENTORY_ADMIN_DIRECTORY => {
                require_directory(&root_path)?;
            }
            OBJECT_DIRECTORY => {
                require_directory(&root_path)?;
                for prefix_entry in read_directory_entries(&root_path, "read-inventory-objects")? {
                    let prefix_entry = inventory_directory_entry(
                        prefix_entry,
                        &root_path,
                        "read-inventory-objects",
                    )?;
                    let prefix_path = prefix_entry.path();
                    require_directory(&prefix_path)?;
                    let prefix = path_name(&prefix_path)?;
                    if prefix.len() != 2 || !prefix.bytes().all(is_lower_hex) {
                        return Err(StoreError::InvalidComposition {
                            reason: "inventory contains a noncanonical digest-prefix directory",
                        });
                    }
                    for object_entry in
                        read_directory_entries(&prefix_path, "read-inventory-prefix")?
                    {
                        let object_entry = inventory_directory_entry(
                            object_entry,
                            &prefix_path,
                            "read-inventory-prefix",
                        )?;
                        let object_path = object_entry.path();
                        let id = ContentId::parse(path_name(&object_path)?)?;
                        if !encode_digest(id.digest()).starts_with(prefix) {
                            return Err(StoreError::InvalidComposition {
                                reason: "inventory object is in the wrong digest-prefix directory",
                            });
                        }
                        visitor(&object_path, id)?;
                    }
                }
            }
            _ => {
                return Err(StoreError::InvalidComposition {
                    reason: "inventory contains an unknown root directory",
                });
            }
        }
    }
    Ok(())
}

pub(super) fn inventory_directory_entry(
    entry: io::Result<fs::DirEntry>,
    directory: &Path,
    operation: &'static str,
) -> Result<fs::DirEntry, StoreError> {
    entry.map_err(|source| StoreError::Io {
        operation,
        path: directory.to_path_buf(),
        source,
    })
}

pub(super) fn read_directory_entries(
    path: &Path,
    operation: &'static str,
) -> Result<fs::ReadDir, StoreError> {
    fs::read_dir(path).map_err(|source| StoreError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    })
}

pub(super) fn require_directory(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        operation: "inspect-inventory-directory",
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_dir() {
        Ok(())
    } else {
        Err(StoreError::InvalidComposition {
            reason: "inventory path component is not a directory",
        })
    }
}

pub(super) fn path_name(path: &Path) -> Result<&str, StoreError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or(StoreError::InvalidComposition {
            reason: "inventory path component is not canonical UTF-8",
        })
}

pub(super) fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
}

fn new_inventory_instance(root: &Path) -> Result<[u8; 32], StoreError> {
    let ordinal = INVENTORY_INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let random_path = Path::new("/dev/urandom");
    let mut random = [0_u8; 32];
    File::open(random_path)
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|source| StoreError::Io {
            operation: "read-inventory-instance-randomness",
            path: random_path.to_path_buf(),
            source,
        })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.content-store.directory-inventory-instance.v1");
    hasher.update(root.as_os_str().as_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&ordinal.to_le_bytes());
    hasher.update(&random);
    Ok(*hasher.finalize().as_bytes())
}

fn inventory_state_material(state: DirectoryInventoryState) -> String {
    format!(
        "version=1\ninstance={}\ngeneration={}\n",
        encode_digest(state.instance),
        state.generation
    )
}

fn inventory_state_bytes(state: DirectoryInventoryState) -> Vec<u8> {
    let material = inventory_state_material(state);
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVENTORY_STATE_DOMAIN.as_bytes());
    hasher.update(material.as_bytes());
    format!(
        "{material}checksum={}\n",
        encode_digest(*hasher.finalize().as_bytes())
    )
    .into_bytes()
}

fn read_inventory_state(file: File, path: &Path) -> Result<DirectoryInventoryState, StoreError> {
    let mut bytes = Vec::new();
    file.take(MAX_INVENTORY_STATE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| StoreError::Io {
            operation: "read-inventory-state",
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).map_err(|_| StoreError::Quota)? > MAX_INVENTORY_STATE_BYTES {
        return Err(StoreError::InvalidComposition {
            reason: "directory inventory state exceeds its byte limit",
        });
    }
    parse_inventory_state(&bytes)
}

fn parse_inventory_state(bytes: &[u8]) -> Result<DirectoryInventoryState, StoreError> {
    let text = std::str::from_utf8(bytes).map_err(|_| StoreError::InvalidComposition {
        reason: "directory inventory state is not UTF-8",
    })?;
    let mut lines = text.lines();
    if lines.next() != Some("version=1") {
        return Err(StoreError::InvalidComposition {
            reason: "directory inventory state has the wrong version",
        });
    }
    let instance = lines
        .next()
        .and_then(|line| line.strip_prefix("instance="))
        .and_then(decode_digest)
        .ok_or(StoreError::InvalidComposition {
            reason: "directory inventory state has an invalid instance",
        })?;
    let generation = lines
        .next()
        .and_then(|line| line.strip_prefix("generation="))
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(StoreError::InvalidComposition {
            reason: "directory inventory state has an invalid generation",
        })?;
    let checksum = lines
        .next()
        .and_then(|line| line.strip_prefix("checksum="))
        .and_then(decode_digest)
        .ok_or(StoreError::InvalidComposition {
            reason: "directory inventory state has an invalid checksum",
        })?;
    if lines.next().is_some() {
        return Err(StoreError::InvalidComposition {
            reason: "directory inventory state has trailing fields",
        });
    }
    let state = DirectoryInventoryState {
        instance,
        generation,
    };
    let material = inventory_state_material(state);
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVENTORY_STATE_DOMAIN.as_bytes());
    hasher.update(material.as_bytes());
    if checksum != *hasher.finalize().as_bytes() {
        return Err(StoreError::InvalidComposition {
            reason: "directory inventory state checksum does not match",
        });
    }
    if bytes != inventory_state_bytes(state) {
        return Err(StoreError::InvalidComposition {
            reason: "directory inventory state is not canonical",
        });
    }
    Ok(state)
}

fn persist_inventory_state(
    directory: &Path,
    path: &Path,
    state: DirectoryInventoryState,
) -> Result<(), StoreError> {
    let bytes = inventory_state_bytes(state);
    let (staging_path, mut staging) = loop {
        let ordinal = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let staging_path = directory.join(format!(
            ".inventory-state-staging-{}-{ordinal}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging_path)
        {
            Ok(staging) => break (staging_path, staging),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "create-inventory-state-staging",
                    path: staging_path,
                    source,
                });
            }
        }
    };
    let result = (|| {
        staging
            .write_all(&bytes)
            .and_then(|()| staging.sync_all())
            .map_err(|source| StoreError::Io {
                operation: "write-inventory-state-staging",
                path: staging_path.clone(),
                source,
            })?;
        fs::rename(&staging_path, path).map_err(|source| StoreError::Io {
            operation: "publish-inventory-state",
            path: path.to_path_buf(),
            source,
        })?;
        sync_directory(directory)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staging_path);
    }
    result
}

struct DirectoryBlobSource {
    file: Arc<File>,
    id: ContentId,
    logical_length: u64,
    range: ByteRange,
}

impl BlobSource for DirectoryBlobSource {
    fn logical_length(&self) -> u64 {
        self.range.length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        Ok(Box::new(AuthenticatingFileReader::new(
            self.file.clone(),
            self.id,
            self.logical_length,
            self.range,
        )))
    }
}

struct AuthenticatingFileReader {
    file: Arc<File>,
    id: ContentId,
    logical_length: u64,
    range: ByteRange,
    scan_offset: u64,
    output_offset: u64,
    hasher: blake3::Hasher,
    finalized: bool,
}

impl AuthenticatingFileReader {
    fn new(file: Arc<File>, id: ContentId, logical_length: u64, range: ByteRange) -> Self {
        Self {
            file,
            id,
            logical_length,
            range,
            scan_offset: 0,
            output_offset: 0,
            hasher: content_hasher(id.kind(), id.schema_version(), logical_length),
            finalized: false,
        }
    }

    fn scan_until(&mut self, target: u64) -> io::Result<()> {
        let mut buffer = [0_u8; 64 * 1024];
        while self.scan_offset < target {
            let remaining = target - self.scan_offset;
            let limit = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| invalid_object_data())?;
            let read = read_at_retry(&self.file, &mut buffer[..limit], self.scan_offset)?;
            if read == 0 {
                return Err(invalid_object_data());
            }
            self.hasher.update(&buffer[..read]);
            self.scan_offset += read as u64;
        }
        Ok(())
    }

    fn finalize(&mut self) -> io::Result<()> {
        self.scan_until(self.logical_length)?;
        let mut extra = [0_u8; 1];
        if read_at_retry(&self.file, &mut extra, self.logical_length)? != 0
            || *self.hasher.finalize().as_bytes() != self.id.digest()
        {
            return Err(invalid_object_data());
        }
        self.finalized = true;
        Ok(())
    }
}

impl Read for AuthenticatingFileReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.finalized {
            return Ok(0);
        }
        self.scan_until(self.range.offset)?;
        if self.output_offset < self.range.length {
            let remaining = self.range.length - self.output_offset;
            let limit = usize::try_from(remaining.min(output.len() as u64))
                .map_err(|_| invalid_object_data())?;
            let read = read_at_retry(
                &self.file,
                &mut output[..limit],
                self.range.offset + self.output_offset,
            )?;
            if read == 0 {
                return Err(invalid_object_data());
            }
            self.hasher.update(&output[..read]);
            self.scan_offset += read as u64;
            self.output_offset += read as u64;
            return Ok(read);
        }
        self.finalize()?;
        Ok(0)
    }
}

fn read_at_retry(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match file.read_at(buffer, offset) {
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn invalid_object_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "content authentication failed")
}

mod refs;

pub use refs::DirectoryRefBackend;
pub(super) use refs::{create_dir_all_durable, directory_receipt, sync_directory};
use refs::{encode_digest, open_pinned_object};

#[cfg(test)]
mod tests {
    // crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts.
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn put_many_if_absent_handles_mixed_new_existing_and_duplicates_with_single_generation_bump() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let batch_root = temp.path().join("batch");
        let seq_root = temp.path().join("sequential");
        let batch_store = DirectoryBlobBackend::new("dir-batch", &batch_root);
        let seq_store = DirectoryBlobBackend::new("dir-batch", &seq_root);

        let existing_bytes = b"already-present object";
        let existing_id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, existing_bytes);
        batch_store
            .put_if_absent(existing_id, &BlobHandle::from_bytes(existing_bytes))
            .expect("seed batch store");
        seq_store
            .put_if_absent(existing_id, &BlobHandle::from_bytes(existing_bytes))
            .expect("seed sequential store");

        let gen_before = batch_store
            .load_or_create_inventory_state()
            .expect("state before batch")
            .generation;

        let new_a_bytes = b"batch object alpha";
        let new_b_bytes = b"batch object beta";
        let new_c_bytes = b"batch object gamma";
        let new_a = ContentId::for_bytes(ObjectKind::Observation, 1, new_a_bytes);
        let new_b = ContentId::for_bytes(ObjectKind::Observation, 1, new_b_bytes);
        let new_c = ContentId::for_bytes(ObjectKind::Trace, 1, new_c_bytes);

        let inputs = vec![
            (existing_id, BlobHandle::from_bytes(existing_bytes)),
            (new_a, BlobHandle::from_bytes(new_a_bytes)),
            (new_b, BlobHandle::from_bytes(new_b_bytes)),
            (new_a, BlobHandle::from_bytes(new_a_bytes)),
            (new_c, BlobHandle::from_bytes(new_c_bytes)),
            (existing_id, BlobHandle::from_bytes(existing_bytes)),
        ];

        let batch_receipts = batch_store
            .put_many_if_absent(&inputs)
            .expect("batched put_many_if_absent");
        let seq_receipts: Vec<PutReceipt> = inputs
            .iter()
            .map(|(id, handle)| seq_store.put_if_absent(*id, handle))
            .collect::<Result<_, _>>()
            .expect("sequential put_if_absent");
        assert_eq!(batch_receipts, seq_receipts);

        let gen_after_new = batch_store
            .load_or_create_inventory_state()
            .expect("state after new batch")
            .generation;
        assert_eq!(
            gen_after_new,
            gen_before + 1,
            "batched put of multiple new objects must advance inventory generation once"
        );

        // Replaying an all-existing batch must not advance inventory generation.
        let replay_receipts = batch_store
            .put_many_if_absent(&inputs)
            .expect("replay batch");
        assert_eq!(replay_receipts, batch_receipts);
        let gen_after_replay = batch_store
            .load_or_create_inventory_state()
            .expect("state after replay")
            .generation;
        assert_eq!(gen_after_replay, gen_after_new);

        // Rejecting a batch with a corrupt input fails closed before writing any new object
        // and without advancing inventory generation.
        let untouched_bytes = b"must not be written on corrupt batch";
        let untouched_id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, untouched_bytes);
        let corrupt_id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, b"expected bytes");
        let rejected = vec![
            (untouched_id, BlobHandle::from_bytes(untouched_bytes)),
            (corrupt_id, BlobHandle::from_bytes(b"mismatched bytes")),
        ];
        assert!(matches!(
            batch_store.put_many_if_absent(&rejected),
            Err(StoreError::Corrupt { id }) if id == corrupt_id
        ));
        assert!(
            !batch_store
                .contains(untouched_id)
                .expect("untouched absent")
        );
        assert_eq!(
            batch_store
                .load_or_create_inventory_state()
                .expect("state after rejected batch")
                .generation,
            gen_after_new
        );

        // Cold reopen verifies every object is durable and authentic.
        let reopened = DirectoryBlobBackend::new("dir-batch", &batch_root);
        for (id, expected) in [
            (existing_id, existing_bytes.as_slice()),
            (new_a, new_a_bytes.as_slice()),
            (new_b, new_b_bytes.as_slice()),
            (new_c, new_c_bytes.as_slice()),
        ] {
            let actual = reopened
                .read(id, None)
                .expect("read reopened object")
                .read_all(1024)
                .expect("authenticated bytes");
            assert_eq!(actual, expected);
        }

        let mut fence = reopened.acquire_inventory_fence().expect("inventory fence");
        let summary = fence.visit_inventory(&mut |_| Ok(())).expect("inventory");
        assert_eq!(summary.objects(), 4);
    }
}
