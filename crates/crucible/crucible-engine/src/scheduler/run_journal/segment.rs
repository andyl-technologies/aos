//! Canonical Run Journal segment codec, unified `ContentId(Trace, _)` identity,
//! seal receipts, and durable segment stores.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crucible_store::content_store::{ContentId, ObjectKind};
use serde::{Deserialize, Serialize};

use super::RunJournalError;
use crate::scheduler::SchedulerEventLogEntry;

/// Schema version for canonical Run Journal segments stored under `ObjectKind::Trace`.
pub const RUN_JOURNAL_SEGMENT_SCHEMA_VERSION: u32 = 1;

/// Target byte ceiling that triggers size-based sealing (8 MiB).
pub const RUN_JOURNAL_SEAL_TARGET_BYTES: usize = 8 * 1024 * 1024;

/// Hard maximum encoded size of one sealed journal segment (16 MiB).
pub const RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of sealed segments permitted in one journal manifest.
pub const MAX_RUN_JOURNAL_SEALED_SEGMENTS: usize = 4_095;

/// Default per-attempt operational storage quota for sealed journal segments (4 GiB).
pub const DEFAULT_MAXIMUM_EVENT_LOG_BYTES: u64 = 4 * 1024 * 1024 * 1024;

const SEGMENT_MAGIC: &[u8; 24] = b"CRUCIBLE-RUN-JOURNAL-V1\0";

#[derive(Serialize, Deserialize)]
struct SegmentWire {
    schema_version: u32,
    first_sequence: u64,
    entries: Vec<SchedulerEventLogEntry>,
}

#[derive(Serialize)]
struct SegmentWireRef<'a> {
    schema_version: u32,
    first_sequence: u64,
    entries: &'a [SchedulerEventLogEntry],
}

mod serde_content_id {
    use crucible_store::content_store::ContentId;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(
        id: &ContentId,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&id.to_string())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ContentId, D::Error> {
        let text = String::deserialize(deserializer)?;
        ContentId::parse(&text).map_err(D::Error::custom)
    }
}

/// Durable seal receipt returned after a segment is synchronized to storage.
///
/// L2 persistence and L3 publication trust this receipt rather than re-hashing
/// or re-reading segments already present at the destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SealReceipt {
    /// Unified `ContentId(ObjectKind::Trace, RUN_JOURNAL_SEGMENT_SCHEMA_VERSION, bytes)`.
    #[serde(with = "serde_content_id")]
    pub id: ContentId,
    /// Exact encoded segment byte length authenticated by `id`.
    pub encoded_bytes: u64,
}

/// Metadata reference to one immutable sealed journal segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RunJournalSegmentRef {
    /// Unified content identity under `ObjectKind::Trace`.
    #[serde(with = "serde_content_id")]
    pub id: ContentId,
    /// First dense sequence number in the segment.
    pub first_sequence: u64,
    /// Number of dense entries contained in the segment.
    pub entry_count: u64,
    /// Exact encoded byte length of the canonical segment payload.
    pub encoded_bytes: u64,
}

impl RunJournalSegmentRef {
    /// Returns the exclusive end sequence number (`first_sequence + entry_count`).
    #[must_use]
    pub const fn end_sequence(self) -> u64 {
        self.first_sequence.saturating_add(self.entry_count)
    }

    /// Returns the trusted seal receipt corresponding to this segment reference.
    #[must_use]
    pub const fn receipt(self) -> SealReceipt {
        SealReceipt {
            id: self.id,
            encoded_bytes: self.encoded_bytes,
        }
    }
}

/// Computes the unified `ContentId(ObjectKind::Trace, 1, bytes)` for canonical segment bytes.
#[must_use]
pub fn segment_content_id(bytes: &[u8]) -> ContentId {
    ContentId::for_bytes(ObjectKind::Trace, RUN_JOURNAL_SEGMENT_SCHEMA_VERSION, bytes)
}

/// Encodes one dense non-empty entry slice into canonical Run Journal segment bytes.
///
/// # Errors
///
/// Returns [`RunJournalError`] when `entries` is empty, sequences are not dense,
/// serialization fails, or the encoded segment exceeds [`RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES`].
pub fn encode_segment(entries: &[SchedulerEventLogEntry]) -> Result<Vec<u8>, RunJournalError> {
    let first = entries.first().ok_or(RunJournalError::EmptySegment)?;
    let first_sequence = first.sequence();
    for (offset, entry) in entries.iter().enumerate() {
        let offset_u64 = u64::try_from(offset).map_err(|_| RunJournalError::SequenceOverflow)?;
        let expected = first_sequence
            .checked_add(offset_u64)
            .ok_or(RunJournalError::SequenceOverflow)?;
        if entry.sequence() != expected {
            return Err(RunJournalError::NonDenseSequence {
                expected,
                actual: entry.sequence(),
            });
        }
    }

    let wire = SegmentWire {
        schema_version: RUN_JOURNAL_SEGMENT_SCHEMA_VERSION,
        first_sequence,
        entries: entries.to_vec(),
    };
    let mut bytes = Vec::with_capacity(SEGMENT_MAGIC.len() + entries.len().saturating_mul(128));
    bytes.extend_from_slice(SEGMENT_MAGIC);
    ciborium::into_writer(&wire, &mut bytes).map_err(|error| RunJournalError::Codec {
        message: format!("encode run journal segment: {error}"),
    })?;
    if bytes.len() > RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES {
        return Err(RunJournalError::SegmentExceedsHardLimit {
            encoded_bytes: bytes.len(),
            maximum_bytes: RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES,
        });
    }
    Ok(bytes)
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Measures the exact canonical encoded segment byte length without allocating
/// an intermediate buffer or cloning `entries`.
///
/// # Errors
///
/// Returns [`RunJournalError`] when `entries` is empty, sequences are not dense,
/// serialization fails, or the encoded segment exceeds [`RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES`].
pub(crate) fn encoded_segment_size(
    entries: &[SchedulerEventLogEntry],
) -> Result<usize, RunJournalError> {
    let first = entries.first().ok_or(RunJournalError::EmptySegment)?;
    let first_sequence = first.sequence();
    for (offset, entry) in entries.iter().enumerate() {
        let offset_u64 = u64::try_from(offset).map_err(|_| RunJournalError::SequenceOverflow)?;
        let expected = first_sequence
            .checked_add(offset_u64)
            .ok_or(RunJournalError::SequenceOverflow)?;
        if entry.sequence() != expected {
            return Err(RunJournalError::NonDenseSequence {
                expected,
                actual: entry.sequence(),
            });
        }
    }

    let wire = SegmentWireRef {
        schema_version: RUN_JOURNAL_SEGMENT_SCHEMA_VERSION,
        first_sequence,
        entries,
    };
    let mut counter = CountingWriter(SEGMENT_MAGIC.len());
    ciborium::into_writer(&wire, &mut counter).map_err(|error| RunJournalError::Codec {
        message: format!("measure run journal segment: {error}"),
    })?;
    if counter.0 > RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES {
        return Err(RunJournalError::SegmentExceedsHardLimit {
            encoded_bytes: counter.0,
            maximum_bytes: RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES,
        });
    }
    Ok(counter.0)
}

/// Encodes one individual entry to measure its incremental framing footprint.
///
/// # Errors
///
/// Returns [`RunJournalError::Codec`] if canonical CBOR encoding fails.
pub(crate) fn encoded_entry_size(entry: &SchedulerEventLogEntry) -> Result<usize, RunJournalError> {
    let mut counter = CountingWriter(0);
    ciborium::into_writer(entry, &mut counter).map_err(|error| RunJournalError::Codec {
        message: format!("measure run journal entry: {error}"),
    })?;
    Ok(counter.0)
}

/// Decodes and authenticates one canonical Run Journal segment against `expected_id`.
///
/// # Errors
///
/// Returns [`RunJournalError`] if the bytes exceed the hard ceiling, fail
/// content-identity authentication, carry an unknown magic/version, or violate
/// dense sequence ordering.
pub fn decode_segment(
    expected_id: ContentId,
    bytes: &[u8],
) -> Result<Vec<SchedulerEventLogEntry>, RunJournalError> {
    if bytes.len() > RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES {
        return Err(RunJournalError::SegmentExceedsHardLimit {
            encoded_bytes: bytes.len(),
            maximum_bytes: RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES,
        });
    }
    let actual_id = segment_content_id(bytes);
    if actual_id != expected_id {
        return Err(RunJournalError::SegmentIdentityMismatch {
            expected: expected_id,
            actual: actual_id,
        });
    }
    let Some(body) = bytes.strip_prefix(SEGMENT_MAGIC) else {
        return Err(RunJournalError::Codec {
            message: String::from("run journal segment magic mismatch"),
        });
    };
    let wire: SegmentWire =
        ciborium::from_reader(body).map_err(|error| RunJournalError::Codec {
            message: format!("decode run journal segment: {error}"),
        })?;
    if wire.schema_version != RUN_JOURNAL_SEGMENT_SCHEMA_VERSION {
        return Err(RunJournalError::Codec {
            message: format!(
                "unsupported run journal segment schema version {}",
                wire.schema_version
            ),
        });
    }
    if wire.entries.is_empty() {
        return Err(RunJournalError::EmptySegment);
    }
    for (offset, entry) in wire.entries.iter().enumerate() {
        let offset_u64 = u64::try_from(offset).map_err(|_| RunJournalError::SequenceOverflow)?;
        let expected = wire
            .first_sequence
            .checked_add(offset_u64)
            .ok_or(RunJournalError::SequenceOverflow)?;
        if entry.sequence() != expected {
            return Err(RunJournalError::NonDenseSequence {
                expected,
                actual: entry.sequence(),
            });
        }
    }
    Ok(wire.entries)
}

/// Content-addressed storage backend for sealed Run Journal segments.
pub trait RunJournalSegmentStore: Send + Sync {
    /// Durably writes canonical segment bytes, synchronizes storage, charges
    /// distinct segments once against quota, and returns a trusted seal receipt.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] when the segment exceeds limits, quota is
    /// exhausted, or durable persistence fails.
    fn seal_segment(&self, bytes: &[u8]) -> Result<SealReceipt, RunJournalError>;

    /// Reads raw segment bytes by unified `ContentId`.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError::SegmentNotFound`] when absent or an I/O error
    /// when storage cannot be read.
    fn get_segment(&self, id: ContentId) -> Result<Vec<u8>, RunJournalError>;

    /// Reports whether `id` is already present in this segment store.
    fn contains_segment(&self, id: ContentId) -> bool;

    /// Returns the total quota-charged bytes across distinct stored segments.
    fn charged_bytes(&self) -> u64;
}

/// Thread-safe in-memory [`RunJournalSegmentStore`] enforcing operational byte quota.
#[derive(Debug)]
pub struct MemoryRunJournalSegmentStore {
    maximum_bytes: u64,
    inner: Mutex<MemorySegmentState>,
}

#[derive(Debug, Default)]
struct MemorySegmentState {
    segments: BTreeMap<ContentId, Vec<u8>>,
    charged_bytes: u64,
}

impl MemoryRunJournalSegmentStore {
    /// Creates an in-memory segment store with the default 4 GiB quota.
    #[must_use]
    pub fn new() -> Self {
        Self::with_maximum_bytes(DEFAULT_MAXIMUM_EVENT_LOG_BYTES)
    }

    /// Creates an in-memory segment store with an explicit byte quota.
    #[must_use]
    pub fn with_maximum_bytes(maximum_bytes: u64) -> Self {
        Self {
            maximum_bytes,
            inner: Mutex::new(MemorySegmentState::default()),
        }
    }
}

impl Default for MemoryRunJournalSegmentStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RunJournalSegmentStore for MemoryRunJournalSegmentStore {
    fn seal_segment(&self, bytes: &[u8]) -> Result<SealReceipt, RunJournalError> {
        if bytes.len() > RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES {
            return Err(RunJournalError::SegmentExceedsHardLimit {
                encoded_bytes: bytes.len(),
                maximum_bytes: RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES,
            });
        }
        let id = segment_content_id(bytes);
        let encoded_bytes =
            u64::try_from(bytes.len()).map_err(|_| RunJournalError::SequenceOverflow)?;
        let mut state = self.inner.lock().map_err(|_| RunJournalError::Store {
            message: String::from("memory run journal store lock poisoned"),
        })?;
        if let Some(existing) = state.segments.get(&id) {
            return Ok(SealReceipt {
                id,
                encoded_bytes: u64::try_from(existing.len()).unwrap_or(encoded_bytes),
            });
        }
        let next_total = state.charged_bytes.checked_add(encoded_bytes).ok_or(
            RunJournalError::QuotaExceeded {
                charged_bytes: state.charged_bytes,
                requested_bytes: encoded_bytes,
                maximum_bytes: self.maximum_bytes,
            },
        )?;
        if next_total > self.maximum_bytes {
            return Err(RunJournalError::QuotaExceeded {
                charged_bytes: state.charged_bytes,
                requested_bytes: encoded_bytes,
                maximum_bytes: self.maximum_bytes,
            });
        }
        state.segments.insert(id, bytes.to_vec());
        state.charged_bytes = next_total;
        Ok(SealReceipt { id, encoded_bytes })
    }

    fn get_segment(&self, id: ContentId) -> Result<Vec<u8>, RunJournalError> {
        let state = self.inner.lock().map_err(|_| RunJournalError::Store {
            message: String::from("memory run journal store lock poisoned"),
        })?;
        state
            .segments
            .get(&id)
            .cloned()
            .ok_or(RunJournalError::SegmentNotFound { id })
    }

    fn contains_segment(&self, id: ContentId) -> bool {
        self.inner
            .lock()
            .map(|state| state.segments.contains_key(&id))
            .unwrap_or(false)
    }

    fn charged_bytes(&self) -> u64 {
        self.inner
            .lock()
            .map(|state| state.charged_bytes)
            .unwrap_or(0)
    }
}

/// Durable filesystem-backed [`RunJournalSegmentStore`] with synchronized seal receipts.
#[derive(Debug)]
pub struct DirectoryRunJournalSegmentStore {
    root: PathBuf,
    maximum_bytes: u64,
    inner: Mutex<DirectorySegmentAccounting>,
}

#[derive(Debug, Default)]
struct DirectorySegmentAccounting {
    initialized: bool,
    present: BTreeSet<ContentId>,
    charged_bytes: u64,
}

impl DirectoryRunJournalSegmentStore {
    /// Opens or creates a synchronized directory segment store with `maximum_bytes` quota.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError::Store`] when the directory cannot be created
    /// or synchronized.
    pub fn open(root: impl Into<PathBuf>, maximum_bytes: u64) -> Result<Self, RunJournalError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|error| RunJournalError::Store {
            message: format!("create segment store {}: {error}", root.display()),
        })?;
        sync_dir(&root)?;
        Ok(Self {
            root,
            maximum_bytes,
            inner: Mutex::new(DirectorySegmentAccounting {
                initialized: true,
                present: BTreeSet::new(),
                charged_bytes: 0,
            }),
        })
    }

    /// Creates a directory segment store that defers directory creation and
    /// synchronization until the first [`RunJournalSegmentStore::seal_segment`] call.
    ///
    /// Short runs and hot-fork children whose open tail never reaches the seal
    /// target incur zero filesystem I/O, while long runs spill every sealed
    /// segment to disk under `root`.
    #[must_use]
    pub fn open_lazy(root: impl Into<PathBuf>, maximum_bytes: u64) -> Self {
        Self {
            root: root.into(),
            maximum_bytes,
            inner: Mutex::new(DirectorySegmentAccounting::default()),
        }
    }

    fn segment_path(&self, id: ContentId) -> PathBuf {
        let digest_hex = encode_hex(&id.digest());
        self.root.join(format!("{digest_hex}.seg"))
    }
}

impl RunJournalSegmentStore for DirectoryRunJournalSegmentStore {
    fn seal_segment(&self, bytes: &[u8]) -> Result<SealReceipt, RunJournalError> {
        if bytes.len() > RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES {
            return Err(RunJournalError::SegmentExceedsHardLimit {
                encoded_bytes: bytes.len(),
                maximum_bytes: RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES,
            });
        }
        let id = segment_content_id(bytes);
        let encoded_bytes =
            u64::try_from(bytes.len()).map_err(|_| RunJournalError::SequenceOverflow)?;
        let mut accounting = self.inner.lock().map_err(|_| RunJournalError::Store {
            message: String::from("directory run journal store lock poisoned"),
        })?;
        let path = self.segment_path(id);
        if accounting.present.contains(&id) || path.is_file() {
            accounting.present.insert(id);
            return Ok(SealReceipt { id, encoded_bytes });
        }
        let next_total = accounting.charged_bytes.checked_add(encoded_bytes).ok_or(
            RunJournalError::QuotaExceeded {
                charged_bytes: accounting.charged_bytes,
                requested_bytes: encoded_bytes,
                maximum_bytes: self.maximum_bytes,
            },
        )?;
        if next_total > self.maximum_bytes {
            return Err(RunJournalError::QuotaExceeded {
                charged_bytes: accounting.charged_bytes,
                requested_bytes: encoded_bytes,
                maximum_bytes: self.maximum_bytes,
            });
        }
        if !accounting.initialized {
            fs::create_dir_all(&self.root).map_err(|error| RunJournalError::Store {
                message: format!("create segment store {}: {error}", self.root.display()),
            })?;
            sync_dir(&self.root)?;
            accounting.initialized = true;
        }
        let staging = path.with_extension("seg.next");
        let mut file = File::create(&staging).map_err(|error| RunJournalError::Store {
            message: format!("create staging segment {}: {error}", staging.display()),
        })?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| RunJournalError::Store {
                message: format!("write staging segment {}: {error}", staging.display()),
            })?;
        drop(file);
        fs::rename(&staging, &path).map_err(|error| RunJournalError::Store {
            message: format!("commit segment {}: {error}", path.display()),
        })?;
        sync_dir(&self.root)?;
        accounting.present.insert(id);
        accounting.charged_bytes = next_total;
        Ok(SealReceipt { id, encoded_bytes })
    }

    fn get_segment(&self, id: ContentId) -> Result<Vec<u8>, RunJournalError> {
        let path = self.segment_path(id);
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(RunJournalError::SegmentNotFound { id })
            }
            Err(error) => Err(RunJournalError::Store {
                message: format!("read segment {}: {error}", path.display()),
            }),
        }
    }

    fn contains_segment(&self, id: ContentId) -> bool {
        self.segment_path(id).is_file()
    }

    fn charged_bytes(&self) -> u64 {
        self.inner
            .lock()
            .map(|state| state.charged_bytes)
            .unwrap_or(0)
    }
}

fn sync_dir(path: &Path) -> Result<(), RunJournalError> {
    let dir = File::open(path).map_err(|error| RunJournalError::Store {
        message: format!("open directory {}: {error}", path.display()),
    })?;
    dir.sync_all().map_err(|error| RunJournalError::Store {
        message: format!("sync directory {}: {error}", path.display()),
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
