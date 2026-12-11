//! Durable SQLite leaf for immutable, authenticated campaign objects.
//!
//! ```text
//! <root>/objects.sqlite3       SQLite database in WAL mode
//! <root>/objects.sqlite3-wal   SQLite's durable transaction log when present
//! <root>/inventory.lock        Interprocess put and inventory fence
//! ```
//!
//! Each successful put or planned delete commits with `synchronous=FULL` before
//! returning. The lock spans administrative inventory and deletion, including
//! the separate commits needed to make each deletion independently durable.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aos_crypto::nonce::try_random_bytes;
use aos_fs::sqlite::{
    SqliteError, SqliteProfile, configure as configure_sqlite, open as open_sqlite,
    open_unconfigured as open_sqlite_unconfigured,
};
use aos_fs::{FileLock, FsError, sync_directory};
use rusqlite::blob::ZeroBlob;
use rusqlite::{Connection, DatabaseName, OptionalExtension, params};
use rustix::fs::OFlags;

use super::admin::{
    InventoryCounter, PhysicalRepairAuthority, persistent_inventory_generation,
    physical_storage_identity,
};
use super::sqlite_heap::{SqliteHeapPolicy, shrink_connection_and_release};
use super::*;

const DATABASE_FILE: &str = "objects.sqlite3";
const LOCK_FILE: &str = "inventory.lock";
const METADATA_DOMAIN: &[u8] = b"crucible.content-store.sqlite-metadata.v1";
const MAX_CHUNK_BYTES: usize = 64 * 1024;
const MAX_BATCH_OBJECTS: usize = 64;
const MAX_BATCH_BYTES: u64 = 4 * 1024 * 1024;
const READ_STATEMENT_CACHE_CAPACITY: usize = 3;
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// SQLite-backed durable immutable object leaf.
///
/// The constructor initializes one database and an interprocess inventory
/// lock. Clones share the same connection while separate processes coordinate
/// their writes and administrative scans through the lock file.
#[derive(Clone)]
pub struct SqliteBlobBackend {
    name: String,
    root: PathBuf,
    // Drop the read-only connection before the writer so SQLite can cleanly
    // checkpoint the WAL when the last backend handle closes.
    read_connection: Arc<Mutex<Connection>>,
    connection: Arc<Mutex<Connection>>,
}

impl SqliteBlobBackend {
    /// Opens or creates a durable SQLite object database at `root` using the
    /// default [`SqliteHeapPolicy`].
    ///
    /// # Errors
    ///
    /// Returns an I/O, SQLite, or metadata error if the database cannot be
    /// initialized or its persisted inventory identity is malformed.
    pub fn open(name: impl Into<String>, root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Self::open_with_heap_policy(name, root, SqliteHeapPolicy::default())
    }

    /// Opens or creates a durable SQLite object database at `root` with an
    /// explicit [`SqliteHeapPolicy`] bounding the process-wide SQLite heap and
    /// per-connection page caches.
    ///
    /// # Errors
    ///
    /// Returns an I/O, SQLite, or metadata error if heap limits cannot be
    /// installed, the database cannot be initialized, or its persisted
    /// inventory identity is malformed.
    pub fn open_with_heap_policy(
        name: impl Into<String>,
        root: impl Into<PathBuf>,
        heap_policy: SqliteHeapPolicy,
    ) -> Result<Self, StoreError> {
        let _ = heap_policy.install_process_limits()?;
        let root = root.into();
        super::directory::create_dir_all_durable(&root)?;

        let database_path = root.join(DATABASE_FILE);
        for name in [
            DATABASE_FILE.to_owned(),
            format!("{DATABASE_FILE}-wal"),
            format!("{DATABASE_FILE}-shm"),
            format!("{DATABASE_FILE}-journal"),
            LOCK_FILE.to_owned(),
        ] {
            reject_nonregular_existing(&root.join(name))?;
        }
        let connection = open_sqlite_unconfigured(&database_path, true)
            .map_err(|source| sqlite_hardening_error("open-sqlite-blob-database", source))?;
        connection
            .execute_batch("PRAGMA auto_vacuum=FULL;")
            .map_err(|source| database_error("configure-sqlite-auto-vacuum", source))?;
        configure_sqlite(
            &connection,
            SqliteProfile::DurableWal {
                busy_timeout: SQLITE_BUSY_TIMEOUT,
            },
        )
        .map_err(|source| sqlite_hardening_error("configure-sqlite-blob-database", source))?;
        heap_policy.configure_connection(&connection)?;
        let auto_vacuum: i64 = connection
            .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
            .map_err(|source| database_error("read-sqlite-auto-vacuum-mode", source))?;
        if auto_vacuum != 1 {
            return Err(StoreError::InvalidComposition {
                reason: "SQLite blob database requires FULL auto-vacuum",
            });
        }

        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS objects (
                     id TEXT PRIMARY KEY NOT NULL,
                     body BLOB NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS metadata (
                     singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                     instance BLOB NOT NULL,
                     generation INTEGER NOT NULL,
                     checksum BLOB NOT NULL
                 );",
            )
            .map_err(|source| database_error("initialize-sqlite-blob-schema", source))?;

        let instance = random_instance()?;
        let checksum = metadata_checksum(instance, 1);
        connection
            .execute(
                "INSERT OR IGNORE INTO metadata (singleton, instance, generation, checksum)
                 VALUES (1, ?1, 1, ?2)",
                params![instance.as_slice(), checksum.as_slice()],
            )
            .map_err(|source| database_error("initialize-sqlite-blob-metadata", source))?;
        load_metadata(&connection)?;

        // SQLite syncs its database and WAL; the containing directory must
        // also persist the initial database and lock names before publication.
        let lock_path = root.join(LOCK_FILE);
        open_inventory_lock(&lock_path, true)?;
        sync_directory(&root).map_err(|error| StoreError::Io {
            operation: "sync-sqlite-blob-root",
            path: root.clone(),
            source: fs_error_to_io(error),
        })?;

        // A source handle may be read while the writer holds its connection
        // through a conditional put or fenced repair. WAL readers need a
        // separate connection so that same-store publication cannot deadlock.
        let read_connection = open_sqlite(
            &database_path,
            SqliteProfile::ReadOnly {
                busy_timeout: SQLITE_BUSY_TIMEOUT,
            },
        )
        .map_err(|source| sqlite_hardening_error("open-sqlite-blob-reader", source))?;
        heap_policy.configure_connection(&read_connection)?;
        // Retain only the three read query plans (inline full read, length
        // lookup for ranged reads, and chunked streaming read). Every execution
        // still reads current rows and authenticates their bytes; no object
        // data is cached.
        read_connection.set_prepared_statement_cache_capacity(READ_STATEMENT_CACHE_CAPACITY);

        Ok(Self {
            name: name.into(),
            root,
            connection: Arc::new(Mutex::new(connection)),
            read_connection: Arc::new(Mutex::new(read_connection)),
        })
    }

    /// Shrinks both connections' SQLite page caches and asks the native SQLite
    /// allocator to release reclaimable memory.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Poisoned`] if either connection lock is poisoned.
    pub fn release_cached_memory(&self) -> Result<i32, StoreError> {
        let write_connection = self.lock_connection()?;
        let write_released = shrink_connection_and_release(&write_connection);
        drop(write_connection);

        let read_connection = self
            .read_connection
            .lock()
            .map_err(|_| StoreError::Poisoned {
                operation: "lock-sqlite-blob-reader",
            })?;
        let read_released = shrink_connection_and_release(&read_connection);
        Ok(write_released.saturating_add(read_released))
    }

    /// Returns the physical SQLite database directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn lock_connection(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.connection.lock().map_err(|_| StoreError::Poisoned {
            operation: "lock-sqlite-blob-connection",
        })
    }

    fn acquire_inventory_lock(&self) -> Result<FileLock, StoreError> {
        let path = self.root.join(LOCK_FILE);
        let file = open_inventory_lock(&path, false)?;
        FileLock::lock_exclusive(file).map_err(|error| StoreError::Io {
            operation: "lock-sqlite-inventory",
            path,
            source: fs_error_to_io(error),
        })
    }

    fn read_handle(
        &self,
        id: ContentId,
        range: Option<ByteRange>,
    ) -> Result<(BlobHandle, bool), StoreError> {
        let connection = self
            .read_connection
            .lock()
            .map_err(|_| StoreError::Poisoned {
                operation: "lock-sqlite-blob-reader",
            })?;

        // Fetch length and inline body in a single query for whole-object reads
        // up to 256 KiB, avoiding a second lock acquisition and SQL round-trip
        // on the hot path while preserving bounded streaming for larger blobs.
        let (logical_length, inline_body) = if range.is_none() {
            let mut statement = connection
                .prepare_cached(
                    "SELECT length(body), CASE WHEN length(body) <= 262144 THEN body ELSE NULL END \
                     FROM objects WHERE id = ?1",
                )
                .map_err(|source| database_error("read-sqlite-blob-inline", source))?;
            let row: Option<(i64, Option<Vec<u8>>)> = statement
                .query_row([id.encode()], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()
                .map_err(|source| database_error("read-sqlite-blob-inline", source))?;
            let (length, body) = row.ok_or(StoreError::NotFound { id })?;
            let logical_length = u64::try_from(length).map_err(|_| StoreError::Corrupt { id })?;
            (logical_length, body)
        } else {
            let mut statement = connection
                .prepare_cached("SELECT length(body) FROM objects WHERE id = ?1")
                .map_err(|source| database_error("read-sqlite-blob-length", source))?;
            let length: Option<i64> = statement
                .query_row([id.encode()], |row| row.get(0))
                .optional()
                .map_err(|source| database_error("read-sqlite-blob-length", source))?;
            let length = length.ok_or(StoreError::NotFound { id })?;
            let logical_length = u64::try_from(length).map_err(|_| StoreError::Corrupt { id })?;
            (logical_length, None)
        };
        drop(connection);

        if let Some(bytes) = inline_body {
            if bytes.len() as u64 != logical_length {
                return Err(StoreError::Corrupt { id });
            }
            validate_bytes(id, &bytes)?;
            return Ok((
                BlobHandle::from_authenticated_bytes(id, Arc::from(bytes)),
                true,
            ));
        }

        let range = range.unwrap_or(ByteRange {
            offset: 0,
            length: logical_length,
        });
        validate_range(logical_length, range)?;

        let source: Arc<dyn BlobSource> = Arc::new(SqliteBlobSource {
            connection: self.read_connection.clone(),
            id,
            logical_length,
            range,
        });
        let handle = if range.offset == 0 && range.length == logical_length {
            BlobHandle::authenticated(id, source)
        } else {
            BlobHandle::integrity_checked(id, source)
        };
        Ok((handle, false))
    }
}

fn open_inventory_lock(path: &Path, create: bool) -> Result<File, StoreError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|source| StoreError::Io {
            operation: "open-sqlite-inventory-lock",
            path: path.to_path_buf(),
            source,
        })?;
    let metadata = file.metadata().map_err(|source| StoreError::Io {
        operation: "inspect-sqlite-inventory-lock",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.file_type().is_file() {
        return Err(StoreError::InvalidComposition {
            reason: "SQLite inventory lock is not a regular file",
        });
    }
    Ok(file)
}

fn reject_nonregular_existing(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Ok(_) => Err(StoreError::InvalidComposition {
            reason: "SQLite blob root contains a non-regular storage entry",
        }),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StoreError::Io {
            operation: "inspect-sqlite-blob-entry",
            path: path.to_path_buf(),
            source,
        }),
    }
}

impl ImmutableBlobBackend for SqliteBlobBackend {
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
        match self.read_handle(id, None) {
            Ok((handle, already_authenticated)) => {
                if !already_authenticated {
                    validate_source(id, &handle)?;
                }
                Ok(true)
            }
            Err(StoreError::NotFound { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.read_handle(id, range).map(|(handle, _)| handle)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        let _inventory_lock = self.acquire_inventory_lock()?;
        let logical_length = source.logical_length();
        let blob_length = i32::try_from(logical_length).map_err(|_| StoreError::Quota)?;

        {
            let connection = self.lock_connection()?;
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM objects WHERE id = ?1)",
                    [id.encode()],
                    |row| row.get(0),
                )
                .map_err(|source| database_error("test-sqlite-blob-presence", source))?;
            if exists {
                drop(connection);
                source.verified_as(id)?;
                if !self.contains(id)? {
                    return Err(StoreError::NotFound { id });
                }
                return Ok(sqlite_receipt(&self.name, id, logical_length));
            }
        }

        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction()
            .map_err(|source| database_error("begin-sqlite-blob-put", source))?;
        transaction
            .execute(
                "INSERT INTO objects (id, body) VALUES (?1, ?2)",
                params![id.encode(), ZeroBlob(blob_length)],
            )
            .map_err(|source| database_error("stage-sqlite-blob", source))?;
        let row_id = transaction.last_insert_rowid();
        {
            let mut blob = transaction
                .blob_open(DatabaseName::Main, "objects", "body", row_id, false)
                .map_err(|source| database_error("open-sqlite-blob-staging", source))?;
            copy_source(id, source, &mut blob)?;
        }
        advance_metadata(&transaction)?;
        transaction
            .commit()
            .map_err(|source| database_error("commit-sqlite-blob-put", source))?;
        Ok(sqlite_receipt(&self.name, id, logical_length))
    }

    fn put_many_if_absent(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<Vec<PutReceipt>, StoreError> {
        if objects.len() > MAX_BATCH_OBJECTS {
            return Err(StoreError::Quota);
        }

        // Authentication must finish before taking the connection lock: a
        // source may itself read through this backend's SQLite connection.
        let mut total_bytes = 0_u64;
        let mut staged = Vec::new();
        staged
            .try_reserve_exact(objects.len())
            .map_err(|_| StoreError::Quota)?;
        for (id, source) in objects {
            let length = source.logical_length();
            total_bytes = total_bytes.checked_add(length).ok_or(StoreError::Quota)?;
            if total_bytes > MAX_BATCH_BYTES {
                return Err(StoreError::Quota);
            }
            let bytes = source
                .read_all(MAX_BATCH_BYTES)
                .map_err(|error| match error {
                    StoreError::InvalidSourceLength { .. } => StoreError::Corrupt { id: *id },
                    other => other,
                })?;
            validate_bytes(*id, &bytes)?;
            staged.push((*id, bytes));
        }

        let _inventory_lock = self.acquire_inventory_lock()?;
        let mut connection = self.lock_connection()?;
        let transaction = connection
            .transaction()
            .map_err(|source| database_error("begin-sqlite-blob-batch", source))?;
        let mut inserted = false;
        for (id, bytes) in &staged {
            let exists: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM objects WHERE id = ?1)",
                    [id.encode()],
                    |row| row.get(0),
                )
                .map_err(|source| database_error("test-sqlite-batch-presence", source))?;
            if exists {
                authenticate_stored(&transaction, *id)?;
                continue;
            }
            transaction
                .execute(
                    "INSERT INTO objects (id, body) VALUES (?1, ?2)",
                    params![id.encode(), bytes],
                )
                .map_err(|source| database_error("stage-sqlite-batch-object", source))?;
            inserted = true;
        }
        if inserted {
            advance_metadata(&transaction)?;
        }
        transaction
            .commit()
            .map_err(|source| database_error("commit-sqlite-blob-batch", source))?;

        Ok(staged
            .into_iter()
            .map(|(id, bytes)| sqlite_receipt(&self.name, id, bytes.len() as u64))
            .collect())
    }
}

impl BlobStoreAdmin for SqliteBlobBackend {
    fn acquire_inventory_fence(&self) -> Result<Box<dyn BlobInventoryFence + '_>, StoreError> {
        let lock = self.acquire_inventory_lock()?;
        let connection = self.lock_connection()?;
        let (instance, generation) = load_metadata(&connection)?;
        Ok(Box::new(SqliteInventoryFence {
            backend: self,
            connection,
            _lock: lock,
            instance,
            generation,
        }))
    }
}

struct SqliteInventoryFence<'a> {
    backend: &'a SqliteBlobBackend,
    connection: MutexGuard<'a, Connection>,
    _lock: FileLock,
    instance: [u8; 32],
    generation: u64,
}

impl BlobInventoryFence for SqliteInventoryFence<'_> {
    fn visit_inventory(
        &mut self,
        visitor: &mut dyn FnMut(BlobInventoryRecord) -> Result<(), StoreError>,
    ) -> Result<BlobInventorySummary, StoreError> {
        let generation =
            persistent_inventory_generation(&self.backend.name, self.instance, self.generation)?;
        let mut inventory =
            InventoryCounter::new(physical_storage_identity(self.instance), generation);
        let mut statement = self
            .connection
            .prepare("SELECT id, length(body) FROM objects ORDER BY id")
            .map_err(|source| database_error("prepare-sqlite-blob-inventory", source))?;
        let mut rows = statement
            .query([])
            .map_err(|source| database_error("query-sqlite-blob-inventory", source))?;
        while let Some(row) = rows
            .next()
            .map_err(|source| database_error("visit-sqlite-blob-inventory", source))?
        {
            let id_text: String = row
                .get(0)
                .map_err(|source| database_error("decode-sqlite-blob-id", source))?;
            let id = ContentId::parse(&id_text)?;
            let length: i64 = row
                .get(1)
                .map_err(|source| database_error("decode-sqlite-blob-length", source))?;
            let logical_length = u64::try_from(length).map_err(|_| StoreError::Corrupt { id })?;
            let record = BlobInventoryRecord::new(id, logical_length);
            visitor(record)?;
            inventory.push(record)?;
        }
        Ok(inventory.finish(self.backend.name.clone()))
    }

    fn delete_candidate(&mut self, id: ContentId) -> Result<PlannedDeleteDisposition, StoreError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(|source| database_error("begin-sqlite-blob-delete", source))?;
        let removed = transaction
            .execute("DELETE FROM objects WHERE id = ?1", [id.encode()])
            .map_err(|source| database_error("delete-sqlite-blob-candidate", source))?;
        if removed == 0 {
            drop(transaction);
            checkpoint_reclaimed_pages(&self.connection)?;
            return Ok(PlannedDeleteDisposition::AlreadyAbsent);
        }
        advance_metadata(&transaction)?;
        transaction
            .commit()
            .map_err(|source| database_error("commit-sqlite-blob-delete", source))?;
        self.generation = self.generation.checked_add(1).ok_or(StoreError::Quota)?;
        checkpoint_reclaimed_pages(&self.connection)?;
        let _ = shrink_connection_and_release(&self.connection);
        Ok(PlannedDeleteDisposition::Deleted)
    }

    fn repair_put_if_absent(
        &mut self,
        _authority: &PhysicalRepairAuthority,
        id: ContentId,
        source: &BlobHandle,
    ) -> Result<PutReceipt, StoreError> {
        source.verified_as(id)?;
        let logical_length = source.logical_length();
        let blob_length = i32::try_from(logical_length).map_err(|_| StoreError::Quota)?;
        let transaction = self
            .connection
            .transaction()
            .map_err(|source| database_error("begin-sqlite-blob-repair", source))?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE id = ?1)",
                [id.encode()],
                |row| row.get(0),
            )
            .map_err(|source| database_error("test-sqlite-repair-presence", source))?;
        if exists {
            authenticate_stored(&transaction, id)?;
            return Ok(sqlite_receipt(&self.backend.name, id, logical_length));
        }

        transaction
            .execute(
                "INSERT INTO objects (id, body) VALUES (?1, ?2)",
                params![id.encode(), ZeroBlob(blob_length)],
            )
            .map_err(|source| database_error("stage-sqlite-blob-repair", source))?;
        let row_id = transaction.last_insert_rowid();
        {
            let mut blob = transaction
                .blob_open(DatabaseName::Main, "objects", "body", row_id, false)
                .map_err(|source| database_error("open-sqlite-blob-repair", source))?;
            copy_source(id, source, &mut blob)?;
        }
        advance_metadata(&transaction)?;
        transaction
            .commit()
            .map_err(|source| database_error("commit-sqlite-blob-repair", source))?;
        self.generation = self.generation.checked_add(1).ok_or(StoreError::Quota)?;
        Ok(sqlite_receipt(&self.backend.name, id, logical_length))
    }
}

struct SqliteBlobSource {
    connection: Arc<Mutex<Connection>>,
    id: ContentId,
    logical_length: u64,
    range: ByteRange,
}

impl BlobSource for SqliteBlobSource {
    fn logical_length(&self) -> u64 {
        self.range.length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        Ok(Box::new(AuthenticatingSqliteReader {
            connection: self.connection.clone(),
            id: self.id,
            logical_length: self.logical_length,
            range: self.range,
            scan_offset: 0,
            output_offset: 0,
            hasher: content_hasher(
                self.id.kind(),
                self.id.schema_version(),
                self.logical_length,
            ),
            finalized: false,
        }))
    }
}

struct AuthenticatingSqliteReader {
    connection: Arc<Mutex<Connection>>,
    id: ContentId,
    logical_length: u64,
    range: ByteRange,
    scan_offset: u64,
    output_offset: u64,
    hasher: blake3::Hasher,
    finalized: bool,
}

impl AuthenticatingSqliteReader {
    fn read_chunk(&self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        let offset = i64::try_from(offset)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(invalid_object_data)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| io::Error::other("SQLite blob connection lock poisoned"))?;
        let mut statement = connection
            .prepare_cached("SELECT substr(body, ?2, ?3) FROM objects WHERE id = ?1")
            .map_err(io::Error::other)?;
        let bytes: Option<Vec<u8>> = statement
            .query_row(params![self.id.encode(), offset, length as i64], |row| {
                row.get(0)
            })
            .optional()
            .map_err(io::Error::other)?;
        let bytes = bytes.ok_or_else(invalid_object_data)?;
        if bytes.len() != length {
            return Err(invalid_object_data());
        }
        Ok(bytes)
    }

    fn scan_until(&mut self, target: u64) -> io::Result<()> {
        while self.scan_offset < target {
            let length = usize::try_from((target - self.scan_offset).min(MAX_CHUNK_BYTES as u64))
                .map_err(|_| invalid_object_data())?;
            let bytes = self.read_chunk(self.scan_offset, length)?;
            self.hasher.update(&bytes);
            self.scan_offset += length as u64;
        }
        Ok(())
    }
}

impl Read for AuthenticatingSqliteReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.finalized {
            return Ok(0);
        }
        self.scan_until(self.range.offset)?;
        if self.output_offset < self.range.length {
            let length = usize::try_from(
                (self.range.length - self.output_offset)
                    .min(output.len() as u64)
                    .min(MAX_CHUNK_BYTES as u64),
            )
            .map_err(|_| invalid_object_data())?;
            let bytes = self.read_chunk(self.scan_offset, length)?;
            output[..length].copy_from_slice(&bytes);
            self.hasher.update(&bytes);
            self.scan_offset += length as u64;
            self.output_offset += length as u64;
            return Ok(length);
        }

        self.scan_until(self.logical_length)?;
        if *self.hasher.finalize().as_bytes() != self.id.digest() {
            return Err(invalid_object_data());
        }
        self.finalized = true;
        Ok(0)
    }
}

fn authenticate_stored(connection: &Connection, id: ContentId) -> Result<(), StoreError> {
    let length: Option<i64> = connection
        .query_row(
            "SELECT length(body) FROM objects WHERE id = ?1",
            [id.encode()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|source| database_error("read-sqlite-repair-length", source))?;
    let length = length.ok_or(StoreError::NotFound { id })?;
    let logical_length = u64::try_from(length).map_err(|_| StoreError::Corrupt { id })?;
    let mut hasher = content_hasher(id.kind(), id.schema_version(), logical_length);
    let mut offset = 0_u64;
    while offset < logical_length {
        let chunk_length = usize::try_from((logical_length - offset).min(MAX_CHUNK_BYTES as u64))
            .map_err(|_| StoreError::Quota)?;
        let sqlite_offset = i64::try_from(offset + 1).map_err(|_| StoreError::Quota)?;
        let chunk: Vec<u8> = connection
            .query_row(
                "SELECT substr(body, ?2, ?3) FROM objects WHERE id = ?1",
                params![id.encode(), sqlite_offset, chunk_length as i64],
                |row| row.get(0),
            )
            .map_err(|source| database_error("read-sqlite-repair-body", source))?;
        if chunk.len() != chunk_length {
            return Err(StoreError::Corrupt { id });
        }
        hasher.update(&chunk);
        offset += chunk_length as u64;
    }
    if *hasher.finalize().as_bytes() != id.digest() {
        return Err(StoreError::Corrupt { id });
    }
    Ok(())
}

fn load_metadata(connection: &Connection) -> Result<([u8; 32], u64), StoreError> {
    let (instance, generation, checksum): (Vec<u8>, i64, Vec<u8>) = connection
        .query_row(
            "SELECT instance, generation, checksum FROM metadata WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|source| database_error("read-sqlite-blob-metadata", source))?;
    let instance: [u8; 32] = instance.try_into().map_err(|_| invalid_metadata())?;
    let generation = u64::try_from(generation).map_err(|_| invalid_metadata())?;
    if generation == 0 || checksum != metadata_checksum(instance, generation) {
        return Err(invalid_metadata());
    }
    Ok((instance, generation))
}

fn advance_metadata(connection: &Connection) -> Result<(), StoreError> {
    let (instance, generation) = load_metadata(connection)?;
    let next = generation.checked_add(1).ok_or(StoreError::Quota)?;
    let next_sql = i64::try_from(next).map_err(|_| StoreError::Quota)?;
    let checksum = metadata_checksum(instance, next);
    connection
        .execute(
            "UPDATE metadata SET generation = ?1, checksum = ?2 WHERE singleton = 1",
            params![next_sql, checksum.as_slice()],
        )
        .map_err(|source| database_error("advance-sqlite-blob-generation", source))?;
    Ok(())
}

fn checkpoint_reclaimed_pages(connection: &Connection) -> Result<(), StoreError> {
    // A long-running WAL connection otherwise retains deleted bytes until a
    // later checkpoint. Retry of an already absent candidate can finish a
    // checkpoint that was busy after the durable delete committed.
    let blocked: i64 = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .map_err(|source| database_error("checkpoint-sqlite-blob-delete", source))?;
    if blocked != 0 {
        return Err(StoreError::StreamIo {
            operation: "checkpoint-sqlite-blob-delete",
            source: io::Error::new(io::ErrorKind::WouldBlock, "SQLite checkpoint is busy"),
        });
    }
    Ok(())
}

fn metadata_checksum(instance: [u8; 32], generation: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(METADATA_DOMAIN);
    hasher.update(&instance);
    hasher.update(&generation.to_le_bytes());
    *hasher.finalize().as_bytes()
}

fn random_instance() -> Result<[u8; 32], StoreError> {
    try_random_bytes::<32>().map_err(|error| StoreError::StreamIo {
        operation: "read-sqlite-blob-instance-randomness",
        source: io::Error::other(error),
    })
}

fn sqlite_receipt(name: &str, id: ContentId, logical_length: u64) -> PutReceipt {
    PutReceipt::one(
        id,
        PlacementReceipt {
            backend: name.to_owned(),
            durable: true,
            logical_length,
        },
    )
}

fn database_error(operation: &'static str, source: rusqlite::Error) -> StoreError {
    StoreError::StreamIo {
        operation,
        source: io::Error::other(source),
    }
}

fn sqlite_hardening_error(operation: &'static str, source: SqliteError) -> StoreError {
    StoreError::StreamIo {
        operation,
        source: io::Error::other(source),
    }
}

fn fs_error_to_io(error: FsError) -> io::Error {
    match error {
        FsError::Io { source, .. } => source,
        other => io::Error::other(other),
    }
}

fn invalid_metadata() -> StoreError {
    StoreError::InvalidComposition {
        reason: "SQLite blob inventory metadata is malformed",
    }
}

fn invalid_object_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "SQLite blob bytes failed authentication",
    )
}

#[cfg(test)]
mod tests;
