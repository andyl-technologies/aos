//! Durable filesystem-backed mutable references and shared directory durability helpers.

use aos_fs::{
    AtomicWriteOptions, FileLock, LockMode, sync_directory as fs_sync_directory, write_atomic,
};

use super::*;

/// Durable authoritative ref backend using flock and atomic replacement.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DirectoryRefBackend {
    pub(super) root: PathBuf,
}

impl DirectoryRefBackend {
    /// Creates a ref backend rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the authoritative ref root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn ref_path(&self, name: &RefName) -> PathBuf {
        self.root.join("refs").join(name.as_str())
    }

    pub(super) fn lock_path(&self, name: &RefName) -> PathBuf {
        let digest = blake3::hash(name.as_str().as_bytes()).to_hex();
        self.root.join("locks").join(digest.as_str())
    }

    fn acquire_lock(&self, name: &RefName, mode: LockMode) -> Result<FileLock, StoreError> {
        let path = self.lock_path(name);
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "ref lock has no containing directory",
        })?;
        create_dir_all_durable(directory)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| StoreError::Io {
                operation: "open-ref-lock",
                path: path.clone(),
                source,
            })?;
        ref_admin::lock_file_with_mode(file, mode, "lock-ref", path)
    }

    pub(super) fn read_unlocked(&self, name: &RefName) -> Result<Option<ContentId>, StoreError> {
        let path = self.ref_path(name);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "read-ref",
                    path,
                    source,
                });
            }
        };
        let mut bytes = Vec::new();
        file.take(MAX_REF_RECORD_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|source| StoreError::Io {
                operation: "read-ref",
                path,
                source,
            })?;
        if u64::try_from(bytes.len()).map_err(|_| StoreError::Quota)? > MAX_REF_RECORD_BYTES {
            return Err(StoreError::InvalidId);
        }
        let value = std::str::from_utf8(&bytes).map_err(|_| StoreError::InvalidId)?;
        let record = value.strip_suffix('\n').ok_or(StoreError::InvalidId)?;
        if record.bytes().any(|byte| matches!(byte, b'\r' | b'\n')) {
            return Err(StoreError::InvalidId);
        }
        ContentId::parse(record).map(Some)
    }

    fn publish_ref(&self, name: &RefName, next: ContentId) -> Result<(), StoreError> {
        let path = self.ref_path(name);
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "ref path has no containing directory",
        })?;
        create_dir_all_durable(directory)?;
        let record = format!("{}\n", next.encode());
        write_atomic(
            &path,
            record.as_bytes(),
            AtomicWriteOptions::new().mode(0o644),
        )
        .map_err(|error| StoreError::Io {
            operation: "publish-ref",
            path,
            source: fs_error_to_io(error),
        })
    }
}

impl MutableRefBackend for DirectoryRefBackend {
    fn capabilities(&self) -> RefBackendCapabilities {
        RefBackendCapabilities { durable: true }
    }

    fn acquire_publication_guard(&self) -> Result<Box<dyn RefPublicationGuard + '_>, StoreError> {
        let lock = self.acquire_ref_publication_lock(LockMode::Shared)?;
        Ok(Box::new(DirectoryRefPublicationGuard { _lock: lock }))
    }

    fn read_ref(&self, name: &RefName) -> Result<Option<ContentId>, StoreError> {
        let _inventory_lock = self.acquire_ref_inventory_lock(LockMode::Shared)?;
        let _lock = self.acquire_lock(name, LockMode::Shared)?;
        self.read_unlocked(name)
    }

    fn scan_refs(
        &self,
        namespace: &RefName,
        after: Option<&RefName>,
        limit: usize,
    ) -> Result<RefScanPage, StoreError> {
        let _inventory_lock = self.acquire_ref_inventory_lock(LockMode::Shared)?;
        ref_admin::scan_ref_namespace(self, namespace, after, limit)
    }

    fn compare_exchange(
        &self,
        name: &RefName,
        expected: Option<ContentId>,
        next: ContentId,
    ) -> Result<RefCasOutcome, StoreError> {
        let _inventory_lock = self.acquire_ref_inventory_lock(LockMode::Exclusive)?;
        let mut inventory_state = self.load_or_create_ref_inventory_state()?;
        let _lock = self.acquire_lock(name, LockMode::Exclusive)?;
        let current = self.read_unlocked(name)?;
        if current != expected {
            return Ok(RefCasOutcome::Conflict { expected, current });
        }
        self.advance_ref_inventory_state(&mut inventory_state)?;
        self.publish_ref(name, next)?;
        Ok(RefCasOutcome::Advanced { next })
    }
}

struct DirectoryRefPublicationGuard {
    _lock: FileLock,
}

impl RefPublicationGuard for DirectoryRefPublicationGuard {}

pub(in crate::content_store) fn directory_receipt(
    name: &str,
    id: ContentId,
    logical_length: u64,
) -> PutReceipt {
    PutReceipt::one(
        id,
        PlacementReceipt {
            backend: name.to_owned(),
            durable: true,
            logical_length,
        },
    )
}

pub(super) fn open_pinned_object(
    path: &Path,
    id: ContentId,
) -> Result<(Arc<File>, u64), StoreError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(StoreError::NotFound { id });
        }
        Err(source) => {
            return Err(StoreError::Io {
                operation: "open-object",
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let logical_length = file
        .metadata()
        .map_err(|source| StoreError::Io {
            operation: "inspect-object",
            path: path.to_path_buf(),
            source,
        })?
        .len();
    Ok((Arc::new(file), logical_length))
}

pub(in crate::content_store) fn sync_directory(path: &Path) -> Result<(), StoreError> {
    fs_sync_directory(path).map_err(|error| StoreError::Io {
        operation: "sync-directory",
        path: path.to_path_buf(),
        source: fs_error_to_io(error),
    })
}

pub(in crate::content_store) fn create_dir_all_durable(path: &Path) -> Result<(), StoreError> {
    let mut missing = Vec::new();
    let mut existing = path;
    loop {
        match fs::metadata(existing) {
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => {
                return Err(StoreError::Io {
                    operation: "create-directory",
                    path: existing.to_path_buf(),
                    source: io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "path component is not a directory",
                    ),
                });
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                missing.push(existing.to_path_buf());
                existing = existing
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
            }
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "inspect-directory",
                    path: existing.to_path_buf(),
                    source,
                });
            }
        }
    }

    if missing.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(path).map_err(|source| StoreError::Io {
        operation: "create-directory",
        path: path.to_path_buf(),
        source,
    })?;
    for directory in &missing {
        sync_directory(directory)?;
    }
    sync_directory(existing)
}

pub(super) fn encode_digest(digest: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}
