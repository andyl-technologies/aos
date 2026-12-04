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

use rusqlite::blob::ZeroBlob;
use rusqlite::{Connection, DatabaseName, OpenFlags, OptionalExtension, params};
use rustix::fs::{FlockOperation, OFlags, flock};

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
        let connection = Connection::open_with_flags(
            &database_path,
            OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|source| database_error("open-sqlite-blob-database", source))?;
        connection
            .execute_batch("PRAGMA auto_vacuum=FULL;")
            .map_err(|source| database_error("configure-sqlite-auto-vacuum", source))?;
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
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA foreign_keys=ON;
                 CREATE TABLE IF NOT EXISTS objects (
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
        File::open(&root)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| StoreError::Io {
                operation: "sync-sqlite-blob-root",
                path: root.clone(),
                source,
            })?;

        // A source handle may be read while the writer holds its connection
        // through a conditional put or fenced repair. WAL readers need a
        // separate connection so that same-store publication cannot deadlock.
        let read_connection = Connection::open_with_flags(
            &database_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|source| database_error("open-sqlite-blob-reader", source))?;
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

    fn acquire_inventory_lock(&self) -> Result<File, StoreError> {
        let path = self.root.join(LOCK_FILE);
        let file = open_inventory_lock(&path, false)?;
        flock(&file, FlockOperation::LockExclusive).map_err(|source| StoreError::Io {
            operation: "lock-sqlite-inventory",
            path,
            source: io::Error::from_raw_os_error(source.raw_os_error()),
        })?;
        Ok(file)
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
    _lock: File,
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
    let path = PathBuf::from("/dev/urandom");
    let mut random = [0_u8; 32];
    File::open(&path)
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|source| StoreError::Io {
            operation: "read-sqlite-blob-instance-randomness",
            path,
            source,
        })?;
    Ok(random)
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
mod tests {
    // crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
    #![allow(clippy::expect_used)]

    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::sync::{Arc, Barrier};

    use super::*;

    fn sqlite_file_census(root: &Path) -> (u64, u64) {
        let mut allocated_blocks = 0;
        let mut conservative_bytes = 0;
        for entry in std::fs::read_dir(root).expect("read SQLite root") {
            let entry = entry.expect("SQLite root entry");
            File::open(entry.path())
                .expect("open SQLite file")
                .sync_all()
                .expect("sync SQLite file before census");
            let metadata = entry.metadata().expect("SQLite file metadata");
            let blocks = metadata.blocks() * 512;
            allocated_blocks += blocks;
            conservative_bytes += blocks.max(metadata.len());
        }
        File::open(root)
            .expect("open SQLite root")
            .sync_all()
            .expect("sync SQLite root before census");
        (allocated_blocks, conservative_bytes)
    }

    #[test]
    fn durable_put_reopens_with_authenticated_range_and_stable_inventory() {
        let root = tempfile::tempdir().expect("temporary database root");
        let bytes = b"authenticated SQLite campaign object";
        let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        assert!(backend.capabilities().repair_inventory);
        assert!(backend.capabilities().planned_delete);

        let receipt = backend
            .put_if_absent(id, &BlobHandle::from_bytes(bytes))
            .expect("durable put");
        assert!(receipt.is_durable());
        let mut fence = backend.acquire_inventory_fence().expect("inventory fence");
        let before = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("complete inventory");
        assert_eq!(before.objects(), 1);
        drop(fence);
        drop(backend);

        let reopened = SqliteBlobBackend::open("sqlite-test", root.path()).expect("cold reopen");
        assert_eq!(
            reopened
                .read(id, None)
                .expect("whole-object handle")
                .read_all(1024)
                .expect("authenticated whole object"),
            bytes
        );
        assert_eq!(
            reopened
                .read(
                    id,
                    Some(ByteRange {
                        offset: 14,
                        length: 6,
                    }),
                )
                .expect("range handle")
                .read_all(6)
                .expect("authenticated range"),
            &bytes[14..20]
        );
        let mut fence = reopened
            .acquire_inventory_fence()
            .expect("cold inventory fence");
        let after = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("cold complete inventory");
        assert_eq!(after.generation(), before.generation());
        assert_eq!(after.storage_identity(), before.storage_identity());
        drop(fence);

        let other_schema = ContentId::parse(&format!(
            "{}.{}.{}",
            id.kind().as_str(),
            id.schema_version() + 1,
            id.encode().rsplit('.').next().expect("digest field"),
        ))
        .expect("same digest with different schema");
        assert!(!reopened.contains(other_schema).expect("distinct ID absent"));
    }

    #[test]
    fn same_backend_source_can_publish_another_schema_and_fenced_repair() {
        let root = tempfile::tempdir().expect("temporary database root");
        let bytes = b"same bytes, distinct authenticated schemas";
        let original = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
        let republished = ContentId::for_bytes(ObjectKind::CampaignFact, 2, bytes);
        let repaired = ContentId::for_bytes(ObjectKind::CampaignFact, 3, bytes);
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        backend
            .put_if_absent(original, &BlobHandle::from_bytes(bytes))
            .expect("publish source object");

        let source = backend.read(original, None).expect("same-backend source");
        backend
            .put_if_absent(republished, &source)
            .expect("re-key same-backend source");
        let mut fence = backend.acquire_inventory_fence().expect("repair fence");
        fence
            .repair_put_if_absent(&PhysicalRepairAuthority::new(), repaired, &source)
            .expect("repair from same-backend source");
        drop(fence);

        for id in [original, republished, repaired] {
            assert_eq!(
                backend
                    .read(id, None)
                    .expect("published object handle")
                    .read_all(1024)
                    .expect("authenticated bytes"),
                bytes
            );
        }
    }

    #[test]
    fn batch_rekeys_same_backend_source_and_reopens_atomically() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
        let first_bytes = b"first committed source";
        let first = ContentId::for_bytes(ObjectKind::CampaignFact, 1, first_bytes);
        backend
            .put_if_absent(first, &BlobHandle::from_bytes(first_bytes))
            .expect("publish source");

        let rekeyed = ContentId::for_bytes(ObjectKind::Trace, 1, first_bytes);
        let second_bytes = b"second batch object";
        let second = ContentId::for_bytes(ObjectKind::CampaignFact, 1, second_bytes);
        let objects = [
            (
                rekeyed,
                backend.read(first, None).expect("same-backend source"),
            ),
            (second, BlobHandle::from_bytes(second_bytes)),
        ];
        let receipts = backend
            .put_many_if_absent(&objects)
            .expect("durable batch publication");
        assert_eq!(receipts.len(), 2);
        assert!(receipts.iter().all(PutReceipt::is_durable));
        assert_eq!(receipts[0].id, rekeyed);
        assert_eq!(receipts[1].id, second);

        let invalid = ContentId::for_bytes(ObjectKind::Trace, 1, b"different bytes");
        let rejected = [
            (
                ContentId::for_bytes(ObjectKind::Trace, 1, b"would be orphaned"),
                BlobHandle::from_bytes(b"would be orphaned"),
            ),
            (invalid, BlobHandle::from_bytes(b"wrong bytes")),
        ];
        assert!(matches!(
            backend.put_many_if_absent(&rejected),
            Err(StoreError::Corrupt { id }) if id == invalid
        ));
        assert!(!backend.contains(rejected[0].0).expect("no partial batch"));
        drop(backend);

        let reopened = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("cold reopen");
        for (id, expected) in [
            (rekeyed, first_bytes.as_slice()),
            (second, second_bytes.as_slice()),
        ] {
            assert_eq!(
                reopened
                    .read(id, None)
                    .expect("reopened batch object")
                    .read_all(1024)
                    .expect("authenticated body"),
                expected
            );
        }
    }

    #[test]
    fn graph_forwards_admitted_batch_as_one_durable_mutation() {
        let root = tempfile::tempdir().expect("temporary graph root");
        let leaf = StoreNodeId::new("sqlite-batch-leaf").expect("leaf ID");
        let database_root = root.path().join("blobs");
        let (graph, _) = StoreGraph::build_with_admin(StoreGraphConfig {
            root: leaf.clone(),
            admitted_kinds: BTreeSet::from([ObjectKind::CampaignFact]),
            nodes: BTreeMap::from([(
                leaf,
                StoreNodeSpec::Sqlite {
                    root: database_root.clone(),
                },
            )]),
        })
        .expect("build SQLite graph");
        let first_bytes = b"first graph object";
        let second_bytes = b"second graph object";
        let first = ContentId::for_bytes(ObjectKind::CampaignFact, 1, first_bytes);
        let second = ContentId::for_bytes(ObjectKind::CampaignFact, 1, second_bytes);
        let rejected = ContentId::for_bytes(ObjectKind::Trace, 1, b"rejected kind");
        let objects = [
            (first, BlobHandle::from_bytes(first_bytes)),
            (second, BlobHandle::from_bytes(second_bytes)),
        ];

        assert!(
            graph
                .put_many_if_absent(&[
                    objects[0].clone(),
                    (rejected, BlobHandle::from_bytes(b"rejected kind")),
                ])
                .is_err()
        );
        assert!(
            !graph
                .contains(first)
                .expect("rejected batch left no object")
        );

        let before = {
            let connection = Connection::open(database_root.join(DATABASE_FILE))
                .expect("inspect database generation");
            load_metadata(&connection).expect("valid metadata").1
        };
        let receipts = graph
            .put_many_if_absent(&objects)
            .expect("publish graph batch");
        assert_eq!(receipts.len(), objects.len());
        assert!(receipts.iter().all(PutReceipt::is_durable));
        let after = {
            let connection = Connection::open(database_root.join(DATABASE_FILE))
                .expect("inspect committed generation");
            load_metadata(&connection)
                .expect("valid committed metadata")
                .1
        };
        assert_eq!(after, before + 1);

        drop(graph);
        let reopened = SqliteBlobBackend::open("sqlite-batch-leaf", &database_root)
            .expect("cold reopen batch");
        for (id, expected) in [
            (first, first_bytes.as_slice()),
            (second, second_bytes.as_slice()),
        ] {
            assert_eq!(
                reopened
                    .read(id, None)
                    .expect("batch object")
                    .read_all(1024)
                    .expect("authenticated batch object"),
                expected
            );
        }
    }

    #[test]
    fn duplicate_id_within_one_batch_has_one_durable_placement() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
        let bytes = b"one object listed twice";
        let id = ContentId::for_bytes(ObjectKind::Trace, 1, bytes);
        let source = BlobHandle::from_bytes(bytes);
        let objects = [(id, source.clone()), (id, source)];

        let receipts = backend
            .put_many_if_absent(&objects)
            .expect("publish duplicate ID batch");
        assert_eq!(receipts.len(), 2);
        assert!(receipts.iter().all(PutReceipt::is_durable));
        let mut fence = backend.acquire_inventory_fence().expect("inventory fence");
        assert_eq!(
            fence
                .visit_inventory(&mut |_| Ok(()))
                .expect("inventory after batch")
                .objects(),
            1
        );
    }

    #[test]
    fn failed_batch_commit_rolls_back_every_staged_object() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
        let fault = Connection::open(root.path().join(DATABASE_FILE)).expect("open fault writer");
        fault
            .execute_batch(
                "CREATE TABLE required_parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE deferred_child (
                     parent INTEGER REFERENCES required_parent(id)
                         DEFERRABLE INITIALLY DEFERRED
                 );
                 CREATE TRIGGER fail_object_commit AFTER INSERT ON objects BEGIN
                     INSERT INTO deferred_child(parent) VALUES (1);
                 END;",
            )
            .expect("install deferred commit failure");
        drop(fault);

        let objects = (0..MAX_BATCH_OBJECTS)
            .map(|index| {
                let bytes = format!("staged object {index}").into_bytes();
                (
                    ContentId::for_bytes(ObjectKind::Trace, 1, &bytes),
                    BlobHandle::from_bytes(bytes),
                )
            })
            .collect::<Vec<_>>();
        assert!(backend.put_many_if_absent(&objects).is_err());
        assert!(
            backend
                .lock_connection()
                .expect("writer lock")
                .is_autocommit()
        );
        for (id, _) in &objects {
            assert!(!backend.contains(*id).expect("failed commit is invisible"));
        }
        drop(backend);

        let reopened = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("cold reopen");
        for (id, _) in &objects {
            assert!(!reopened.contains(*id).expect("failed commit stayed absent"));
        }
    }

    #[test]
    fn concurrent_reader_sees_entire_batch_or_none() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
        let reader = Connection::open_with_flags(
            root.path().join(DATABASE_FILE),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open independent reader");
        let objects = (0..MAX_BATCH_OBJECTS)
            .map(|index| {
                let bytes = vec![index as u8; MAX_CHUNK_BYTES];
                let id = ContentId::for_bytes(ObjectKind::Trace, 1, &bytes);
                (id, BlobHandle::from_bytes(bytes))
            })
            .collect::<Vec<_>>();
        let ready = Arc::new(Barrier::new(2));
        let writer_ready = ready.clone();
        let writer_backend = backend.clone();
        let writer = std::thread::spawn(move || {
            writer_ready.wait();
            writer_backend.put_many_if_absent(&objects)
        });

        let count = || -> i64 {
            reader
                .query_row("SELECT count(*) FROM objects", [], |row| row.get(0))
                .expect("read committed object count")
        };
        assert_eq!(count(), 0);
        ready.wait();
        while !writer.is_finished() {
            let observed = count();
            assert!(observed == 0 || observed == MAX_BATCH_OBJECTS as i64);
            std::thread::yield_now();
        }
        let receipts = writer
            .join()
            .expect("writer thread")
            .expect("durable batch");
        assert_eq!(receipts.len(), MAX_BATCH_OBJECTS);
        assert_eq!(count(), MAX_BATCH_OBJECTS as i64);
    }

    #[test]
    fn batch_rolls_back_new_objects_when_an_existing_id_is_corrupt() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
        let existing_bytes = b"existing immutable object";
        let existing = ContentId::for_bytes(ObjectKind::Trace, 1, existing_bytes);
        backend
            .put_if_absent(existing, &BlobHandle::from_bytes(existing_bytes))
            .expect("publish existing object");

        let fault = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
        fault
            .execute(
                "UPDATE objects SET body = ?1 WHERE id = ?2",
                params![b"corrupt", existing.encode()],
            )
            .expect("inject corrupt existing object");
        drop(fault);

        let new_bytes = b"new object before corruption check";
        let new = ContentId::for_bytes(ObjectKind::Trace, 1, new_bytes);
        let objects = [
            (new, BlobHandle::from_bytes(new_bytes)),
            (existing, BlobHandle::from_bytes(existing_bytes)),
        ];
        assert!(matches!(
            backend.put_many_if_absent(&objects),
            Err(StoreError::Corrupt { id }) if id == existing
        ));
        assert!(!backend.contains(new).expect("first insert rolled back"));
        drop(backend);

        let reopened = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("cold reopen");
        assert!(!reopened.contains(new).expect("rollback remains durable"));
    }

    #[test]
    fn warmed_read_statements_observe_external_corruption_delete_and_repair() {
        let root = tempfile::tempdir().expect("temporary database root");
        let bytes = b"immutable campaign object";
        let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        backend
            .put_if_absent(id, &BlobHandle::from_bytes(bytes))
            .expect("durable put");
        assert!(backend.contains(id).expect("warm authenticated reader"));

        // A separate writer changes the same-length body after both cached
        // statements have run. Cached query plans must never cache row data.
        let connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
        connection
            .execute(
                "UPDATE objects SET body = ?1 WHERE id = ?2",
                params![vec![b'x'; bytes.len()], id.encode()],
            )
            .expect("inject same-length corruption");
        assert!(matches!(
            backend.contains(id),
            Err(StoreError::Corrupt { .. })
        ));

        connection
            .execute("DELETE FROM objects WHERE id = ?1", [id.encode()])
            .expect("remove corrupt object");
        assert!(!backend.contains(id).expect("observe external deletion"));
        assert!(matches!(
            backend.read(id, None),
            Err(StoreError::NotFound { .. })
        ));

        connection
            .execute(
                "INSERT INTO objects (id, body) VALUES (?1, ?2)",
                params![id.encode(), bytes],
            )
            .expect("restore authentic bytes");
        assert_eq!(
            backend
                .read(id, None)
                .expect("restored handle")
                .read_all(1024)
                .expect("restored bytes"),
            bytes
        );
    }

    #[test]
    fn corruption_fails_closed_and_planned_delete_survives_reopen() {
        let root = tempfile::tempdir().expect("temporary database root");
        let bytes = b"immutable campaign object";
        let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        backend
            .put_if_absent(id, &BlobHandle::from_bytes(bytes))
            .expect("durable put");
        drop(backend);

        let connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
        connection
            .execute(
                "UPDATE objects SET body = ?1 WHERE id = ?2",
                params![b"broken", id.encode()],
            )
            .expect("inject corrupt object");
        drop(connection);

        let reopened = SqliteBlobBackend::open("sqlite-test", root.path()).expect("cold reopen");
        assert!(matches!(
            reopened.contains(id),
            Err(StoreError::Corrupt { .. })
        ));
        let mut fence = reopened.acquire_inventory_fence().expect("inventory fence");
        let summary = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("inventory reads placement metadata");
        assert_eq!(summary.objects(), 1);
        let initial_generation = summary.generation();
        assert!(matches!(
            fence.repair_put_if_absent(
                &PhysicalRepairAuthority::new(),
                id,
                &BlobHandle::from_bytes(bytes),
            ),
            Err(StoreError::Corrupt { .. })
        ));
        assert_eq!(
            fence.delete_candidate(id).expect("durable planned delete"),
            PlannedDeleteDisposition::Deleted
        );
        let deleted = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("inventory after delete");
        assert_eq!(deleted.objects(), 0);
        assert_ne!(deleted.generation(), initial_generation);
        let repair = fence
            .repair_put_if_absent(
                &PhysicalRepairAuthority::new(),
                id,
                &BlobHandle::from_bytes(bytes),
            )
            .expect("fenced absent-object repair");
        assert!(repair.is_durable());
        let repaired = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("inventory after repair");
        assert_eq!(repaired.objects(), 1);
        assert_ne!(repaired.generation(), deleted.generation());
        drop(fence);
        assert!(reopened.contains(id).expect("repair authenticates"));
        drop(reopened);

        let reopened = SqliteBlobBackend::open("sqlite-test", root.path())
            .expect("reopen after fenced repair");
        let mut fence = reopened
            .acquire_inventory_fence()
            .expect("repaired inventory fence");
        let cold_repaired = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("cold repaired inventory");
        assert_eq!(cold_repaired.generation(), repaired.generation());
        drop(fence);
        assert!(reopened.contains(id).expect("cold repair authenticates"));

        let mut fence = reopened.acquire_inventory_fence().expect("delete fence");
        assert_eq!(
            fence.delete_candidate(id).expect("durable planned delete"),
            PlannedDeleteDisposition::Deleted
        );
        let final_generation = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("inventory after final delete")
            .generation();
        drop(fence);
        drop(reopened);

        let final_backend =
            SqliteBlobBackend::open("sqlite-test", root.path()).expect("reopen after delete");
        assert!(!final_backend.contains(id).expect("candidate absent"));
        let mut fence = final_backend
            .acquire_inventory_fence()
            .expect("final inventory fence");
        let final_inventory = fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("complete final inventory");
        assert_eq!(final_inventory.objects(), 0);
        assert_eq!(final_inventory.generation(), final_generation);
    }

    #[test]
    fn uncommitted_object_is_not_visible_after_connection_reopen() {
        let root = tempfile::tempdir().expect("temporary database root");
        let bytes = b"uncommitted campaign object";
        let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        drop(backend);

        let mut connection =
            Connection::open(root.path().join(DATABASE_FILE)).expect("open writer");
        let transaction = connection.transaction().expect("begin interrupted write");
        transaction
            .execute(
                "INSERT INTO objects (id, body) VALUES (?1, ?2)",
                params![id.encode(), bytes],
            )
            .expect("stage uncommitted object");
        drop(transaction);
        drop(connection);

        let reopened = SqliteBlobBackend::open("sqlite-test", root.path()).expect("cold reopen");
        assert!(!reopened.contains(id).expect("uncommitted object absent"));
    }

    #[test]
    fn corrupt_inventory_generation_fails_closed_on_cold_reopen() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        drop(backend);

        let connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
        connection
            .execute("UPDATE metadata SET generation = generation + 1", [])
            .expect("inject metadata corruption");
        drop(connection);

        assert!(matches!(
            SqliteBlobBackend::open("sqlite-test", root.path()),
            Err(StoreError::InvalidComposition { .. })
        ));
    }

    #[test]
    fn non_reclaiming_database_layout_fails_closed_on_reopen() {
        let root = tempfile::tempdir().expect("temporary database root");
        let connection = Connection::open(root.path().join(DATABASE_FILE))
            .expect("create non-reclaiming database");
        connection
            .execute_batch("PRAGMA auto_vacuum=NONE; CREATE TABLE legacy (id INTEGER);")
            .expect("persist non-reclaiming layout");
        drop(connection);

        assert!(matches!(
            SqliteBlobBackend::open("sqlite-test", root.path()),
            Err(StoreError::InvalidComposition { .. })
        ));
    }

    #[test]
    fn symlinked_database_sidecar_lock_and_root_fail_closed() {
        let root = tempfile::tempdir().expect("temporary database root");
        let external = tempfile::tempdir().expect("external sentinel root");
        let sentinel = external.path().join("sentinel");
        std::fs::write(&sentinel, b"unchanged").expect("write sentinel");

        let database = root.path().join(DATABASE_FILE);
        symlink(&sentinel, &database).expect("symlink database");
        assert!(SqliteBlobBackend::open("sqlite-test", root.path()).is_err());
        std::fs::remove_file(&database).expect("remove database symlink");

        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = root.path().join(format!("{DATABASE_FILE}{suffix}"));
            symlink(&sentinel, &sidecar).expect("symlink sidecar");
            assert!(SqliteBlobBackend::open("sqlite-test", root.path()).is_err());
            std::fs::remove_file(sidecar).expect("remove sidecar symlink");
        }

        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        let lock = root.path().join(LOCK_FILE);
        std::fs::remove_file(&lock).expect("remove inventory lock");
        symlink(&sentinel, &lock).expect("symlink inventory lock");
        assert!(backend.acquire_inventory_fence().is_err());
        assert!(SqliteBlobBackend::open("sqlite-test", root.path()).is_err());
        drop(backend);
        std::fs::remove_file(&lock).expect("remove inventory lock symlink");

        let alias = external.path().join("aliased-root");
        symlink(root.path(), &alias).expect("symlink database root");
        assert!(SqliteBlobBackend::open("sqlite-test", &alias).is_err());
        assert_eq!(
            std::fs::read(sentinel).expect("read sentinel"),
            b"unchanged"
        );
    }

    #[test]
    fn planned_deletes_reclaim_database_pages_after_cold_reopen() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
        let mut ids = Vec::new();
        for ordinal in 0_u64..128 {
            let mut bytes = vec![0_u8; 64 * 1024];
            let mut hasher = blake3::Hasher::new();
            hasher.update(&ordinal.to_le_bytes());
            hasher.finalize_xof().fill(&mut bytes);
            let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, &bytes);
            backend
                .put_if_absent(id, &BlobHandle::from_bytes(bytes))
                .expect("seed durable object");
            ids.push(id);
        }
        drop(backend);
        let seeded_database_bytes = std::fs::metadata(root.path().join(DATABASE_FILE))
            .expect("seeded database metadata")
            .len();
        let (seeded_cold_blocks, seeded_cold_conservative) = sqlite_file_census(root.path());

        let reopened =
            SqliteBlobBackend::open("sqlite-test", root.path()).expect("reopen seeded database");
        let (before_live_blocks, before_live_conservative) = sqlite_file_census(root.path());
        let mut fence = reopened.acquire_inventory_fence().expect("delete fence");
        for id in ids {
            assert_eq!(
                fence.delete_candidate(id).expect("planned delete"),
                PlannedDeleteDisposition::Deleted
            );
        }
        assert_eq!(
            fence
                .visit_inventory(&mut |_| Ok(()))
                .expect("empty inventory")
                .objects(),
            0
        );
        let after_live_database_bytes = std::fs::metadata(root.path().join(DATABASE_FILE))
            .expect("database metadata after planned deletes")
            .len();
        let after_live_wal_bytes =
            std::fs::metadata(root.path().join(format!("{DATABASE_FILE}-wal")))
                .expect("WAL metadata after truncate checkpoint")
                .len();
        let (after_live_blocks, after_live_conservative) = sqlite_file_census(root.path());
        drop(fence);
        drop(reopened);

        let after_cold_database_bytes = std::fs::metadata(root.path().join(DATABASE_FILE))
            .expect("cold database metadata")
            .len();
        let (after_cold_blocks, after_cold_conservative) = sqlite_file_census(root.path());
        println!(
            "sqlite_gc_reclaim seeded_database_bytes={seeded_database_bytes} after_live_database_bytes={after_live_database_bytes} after_live_wal_bytes={after_live_wal_bytes} after_cold_database_bytes={after_cold_database_bytes} seeded_cold_blocks={seeded_cold_blocks} seeded_cold_conservative={seeded_cold_conservative} before_live_blocks={before_live_blocks} before_live_conservative={before_live_conservative} after_live_blocks={after_live_blocks} after_live_conservative={after_live_conservative} after_cold_blocks={after_cold_blocks} after_cold_conservative={after_cold_conservative}"
        );
        assert!(seeded_database_bytes > 8 * 1024 * 1024);
        assert!(after_live_database_bytes < seeded_database_bytes / 2);
        assert_eq!(after_live_wal_bytes, 0);
        assert_eq!(after_cold_database_bytes, after_live_database_bytes);
    }

    #[test]
    fn single_query_inline_and_streaming_threshold_reads_authenticate_identically() {
        let root = tempfile::tempdir().expect("temporary database root");
        let backend = SqliteBlobBackend::open("sqlite-inline", root.path()).expect("open database");

        let empty_bytes: Vec<u8> = Vec::new();
        let boundary_bytes = vec![0xA5_u8; 262_144];
        let streaming_bytes = vec![0x5A_u8; 262_145];

        let empty_id = ContentId::for_bytes(ObjectKind::Trace, 1, &empty_bytes);
        let boundary_id = ContentId::for_bytes(ObjectKind::Trace, 1, &boundary_bytes);
        let streaming_id = ContentId::for_bytes(ObjectKind::Trace, 1, &streaming_bytes);

        for (id, bytes) in [
            (empty_id, &empty_bytes),
            (boundary_id, &boundary_bytes),
            (streaming_id, &streaming_bytes),
        ] {
            backend
                .put_if_absent(id, &BlobHandle::from_bytes(bytes.clone()))
                .expect("put object");
            assert!(backend.contains(id).expect("contains authentic"));
            assert_eq!(
                backend
                    .read(id, None)
                    .expect("read whole")
                    .read_all(300_000)
                    .expect("read all"),
                *bytes
            );
        }

        // Range read on boundary object uses ranged streaming path cleanly.
        assert_eq!(
            backend
                .read(
                    boundary_id,
                    Some(ByteRange {
                        offset: 100,
                        length: 32,
                    }),
                )
                .expect("range read")
                .read_all(32)
                .expect("range bytes"),
            &boundary_bytes[100..132]
        );

        // Corrupt both an inline object and a streaming object and verify both fail closed.
        let fault = Connection::open(root.path().join(DATABASE_FILE)).expect("open fault writer");
        let mut corrupt_boundary = boundary_bytes.clone();
        corrupt_boundary[1234] ^= 0x01;
        fault
            .execute(
                "UPDATE objects SET body = ?1 WHERE id = ?2",
                params![corrupt_boundary, boundary_id.encode()],
            )
            .expect("corrupt boundary object");
        let mut corrupt_streaming = streaming_bytes.clone();
        corrupt_streaming[200_000] ^= 0x01;
        fault
            .execute(
                "UPDATE objects SET body = ?1 WHERE id = ?2",
                params![corrupt_streaming, streaming_id.encode()],
            )
            .expect("corrupt streaming object");
        drop(fault);

        assert!(matches!(
            backend.read(boundary_id, None),
            Err(StoreError::Corrupt { id }) if id == boundary_id
        ));
        assert!(matches!(
            backend.contains(boundary_id),
            Err(StoreError::Corrupt { id }) if id == boundary_id
        ));
        assert!(matches!(
            backend
                .read(streaming_id, None)
                .and_then(|handle| handle.read_all(300_000)),
            Err(StoreError::Corrupt { id }) if id == streaming_id
        ));
        assert!(matches!(
            backend.contains(streaming_id),
            Err(StoreError::Corrupt { id }) if id == streaming_id
        ));
    }
}
