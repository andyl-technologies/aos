//! Reopenable streaming blob handles, range views, and authenticated stream helpers.

use std::io::{self, Cursor, Read, Write};
use std::sync::Arc;

use super::error::StoreError;
use super::types::{ByteRange, ContentId, ObjectKind, content_hasher};

/// Reopenable source of a finite logical byte stream.
///
/// Reopenability lets composition layers retry or mirror a put without
/// buffering an exact-checkpoint extent in RAM. Every successful complete read
/// must produce the same bytes and exactly [`BlobSource::logical_length`]
/// bytes; a source may fail instead. Immutable backends independently
/// authenticate each stream against its [`ContentId`].
pub trait BlobSource: Send + Sync {
    /// Returns the exact number of logical bytes produced by each stream.
    fn logical_length(&self) -> u64;

    /// Opens a new stream positioned at its first logical byte.
    ///
    /// # Errors
    ///
    /// Returns a stable store error when the source cannot be reopened.
    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError>;
}

/// Cloneable handle to a reopenable finite logical byte stream.
///
/// A handle returned by an immutable backend authenticates a complete read as
/// it reaches EOF. Callers using [`BlobHandle::open`] directly must therefore
/// drain the reader and observe its final result before publishing or executing
/// the bytes. [`BlobHandle::copy_to`] and [`BlobHandle::read_all`] enforce that
/// completion rule for common consumers.
#[derive(Clone)]
pub struct BlobHandle {
    source: Arc<dyn BlobSource>,
    logical_length: u64,
    authenticated_id: Option<ContentId>,
    integrity_id: Option<ContentId>,
    self_authenticating: bool,
}

impl BlobHandle {
    /// Wraps a reopenable source.
    #[must_use]
    pub fn new(source: Arc<dyn BlobSource>) -> Self {
        let logical_length = source.logical_length();
        Self {
            source,
            logical_length,
            authenticated_id: None,
            integrity_id: None,
            self_authenticating: false,
        }
    }

    /// Creates an in-memory source from owned bytes.
    #[must_use]
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::new(Arc::new(BytesBlobSource::new(bytes.into())))
    }

    pub(crate) fn from_authenticated_bytes(id: ContentId, bytes: Arc<[u8]>) -> Self {
        Self::authenticated(id, Arc::new(BytesBlobSource { bytes }))
    }

    pub(crate) fn authenticated(id: ContentId, source: Arc<dyn BlobSource>) -> Self {
        let logical_length = source.logical_length();
        Self {
            source,
            logical_length,
            authenticated_id: Some(id),
            integrity_id: Some(id),
            self_authenticating: true,
        }
    }

    pub(crate) fn integrity_checked(id: ContentId, source: Arc<dyn BlobSource>) -> Self {
        let logical_length = source.logical_length();
        Self {
            source,
            logical_length,
            authenticated_id: None,
            integrity_id: Some(id),
            self_authenticating: true,
        }
    }

    /// Replaces the stream source while preserving this handle's integrity state.
    ///
    /// Composition layers use this only for transparent observation wrappers
    /// whose declared length and bytes are identical to the wrapped handle.
    pub(crate) fn with_observed_source(self, source: Arc<dyn BlobSource>) -> Self {
        debug_assert_eq!(source.logical_length(), self.logical_length);
        Self {
            source,
            logical_length: self.logical_length,
            authenticated_id: self.authenticated_id,
            integrity_id: self.integrity_id,
            self_authenticating: self.self_authenticating,
        }
    }

    /// Returns the source's declared logical length.
    #[must_use]
    pub fn logical_length(&self) -> u64 {
        self.logical_length
    }

    /// Opens a new stream positioned at its first logical byte.
    ///
    /// A backend handle may defer whole-object authentication until EOF. A
    /// caller that stops early has consumed bytes, but has not completed an
    /// authenticated read.
    ///
    /// # Errors
    ///
    /// Returns a stable store error when the source cannot be reopened.
    pub fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        self.source.open()
    }

    /// Copies the complete stream to a destination without full-size buffering.
    ///
    /// The destination may contain unauthenticated bytes before this method
    /// returns. A caller that needs atomic publication must write to staging
    /// storage and publish it only after this method succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidSourceLength`] when the source does not
    /// produce exactly its declared length, [`StoreError::Corrupt`] when a
    /// backend handle fails deferred authentication, or a source or destination
    /// I/O error.
    pub fn copy_to(&self, destination: &mut dyn Write) -> Result<u64, StoreError> {
        copy_handle(self, destination)
    }

    /// Returns a reopenable bounded view of this source.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRange`] when the requested range exceeds
    /// this source's declared length.
    pub fn slice(&self, range: Option<ByteRange>) -> Result<Self, StoreError> {
        let Some(range) = range else {
            return Ok(self.clone());
        };
        validate_range(self.logical_length(), range)?;
        let mut sliced = Self::new(Arc::new(RangeBlobSource {
            source: self.clone(),
            range,
        }));
        sliced.integrity_id = self.integrity_id;
        sliced.self_authenticating = self.self_authenticating;
        Ok(sliced)
    }

    /// Reads the complete stream into memory under an explicit byte limit.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Quota`] when the declared length exceeds
    /// `max_bytes`, [`StoreError::InvalidSourceLength`] when the actual length
    /// differs, or a source I/O error.
    pub fn read_all(&self, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
        read_handle_all(self, max_bytes)
    }

    /// Reads the complete stream into memory while charging a [`crate::DecodeBudget`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Quota`] if the remaining byte budget is exceeded,
    /// [`StoreError::InvalidSourceLength`] when the actual stream length
    /// differs from the declared length, or a source I/O error.
    pub fn read_all_budgeted(
        &self,
        budget: &mut crate::decode_budget::DecodeBudget,
    ) -> Result<Vec<u8>, StoreError> {
        let declared = self.logical_length();
        budget
            .charge_bytes(declared)
            .map_err(|_| StoreError::Quota)?;
        read_handle_all(self, declared)
    }

    pub(crate) fn verified_as(&self, id: ContentId) -> Result<Self, StoreError> {
        if self.authenticated_id == Some(id) {
            return Ok(self.clone());
        }
        validate_source(id, self)?;
        let mut verified = self.clone();
        verified.authenticated_id = Some(id);
        verified.integrity_id = Some(id);
        verified.self_authenticating = false;
        Ok(verified)
    }
}

impl BlobSource for BlobHandle {
    fn logical_length(&self) -> u64 {
        self.logical_length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        self.open()
    }
}

struct BytesBlobSource {
    bytes: Arc<[u8]>,
}

impl BytesBlobSource {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Arc::from(bytes),
        }
    }
}

impl BlobSource for BytesBlobSource {
    fn logical_length(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        Ok(Box::new(Cursor::new(self.bytes.clone())))
    }
}

struct RangeBlobSource {
    source: BlobHandle,
    range: ByteRange,
}

impl BlobSource for RangeBlobSource {
    fn logical_length(&self) -> u64 {
        self.range.length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        let mut reader = self.source.open()?;
        discard_exact(&mut reader, self.range.offset)?;
        Ok(Box::new(RangeReader {
            reader,
            output_remaining: self.range.length,
            trailing_remaining: self.source.logical_length()
                - self.range.offset
                - self.range.length,
            finalized: false,
        }))
    }
}

struct RangeReader {
    reader: Box<dyn Read + Send>,
    output_remaining: u64,
    trailing_remaining: u64,
    finalized: bool,
}

impl Read for RangeReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.finalized {
            return Ok(0);
        }
        if self.output_remaining != 0 {
            let limit = usize::try_from(self.output_remaining.min(output.len() as u64))
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            let read = read_retry(&mut self.reader, &mut output[..limit])?;
            if read == 0 {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            self.output_remaining -= read as u64;
            return Ok(read);
        }
        discard_io_exact(&mut self.reader, self.trailing_remaining)?;
        let mut extra = [0_u8; 1];
        if read_retry(&mut self.reader, &mut extra)? != 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        self.finalized = true;
        Ok(0)
    }
}

pub(crate) fn validate_bytes(id: ContentId, bytes: &[u8]) -> Result<(), StoreError> {
    if id.authenticates(bytes) {
        Ok(())
    } else {
        Err(StoreError::Corrupt { id })
    }
}

pub(crate) fn validate_source(id: ContentId, source: &dyn BlobSource) -> Result<(), StoreError> {
    match ContentId::for_source(id.kind(), id.schema_version(), source) {
        Ok(actual) if actual == id => Ok(()),
        Ok(_) | Err(StoreError::InvalidSourceLength { .. }) => Err(StoreError::Corrupt { id }),
        Err(StoreError::StreamIo { source, .. }) if source.kind() == io::ErrorKind::InvalidData => {
            Err(StoreError::Corrupt { id })
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn read_handle_all(source: &BlobHandle, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
    let logical_length = source.logical_length();
    if logical_length > max_bytes {
        return Err(StoreError::Quota);
    }
    let capacity = usize::try_from(logical_length).map_err(|_| StoreError::Quota)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| StoreError::Quota)?;
    let mut reader = source.open()?;
    reader
        .by_ref()
        .take(logical_length)
        .read_to_end(&mut bytes)
        .map_err(|error| map_stream_error("read-blob-source", source.integrity_id, error))?;
    let observed = bytes.len() as u64;
    let mut extra = [0_u8; 1];
    let has_extra = read_retry(&mut reader, &mut extra).map_err(|error| {
        map_stream_error("verify-blob-source-length", source.integrity_id, error)
    })? != 0;
    if observed != logical_length || has_extra {
        return Err(StoreError::InvalidSourceLength {
            declared: logical_length,
            observed: observed.saturating_add(u64::from(has_extra)),
        });
    }
    Ok(bytes)
}

fn copy_handle(source: &BlobHandle, destination: &mut dyn Write) -> Result<u64, StoreError> {
    let logical_length = source.logical_length();
    let mut reader = source.open()?;
    let mut remaining = logical_length;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let limit =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| StoreError::Quota)?;
        let read = read_retry(&mut reader, &mut buffer[..limit])
            .map_err(|error| map_stream_error("read-blob-source", source.integrity_id, error))?;
        if read == 0 {
            return Err(StoreError::InvalidSourceLength {
                declared: logical_length,
                observed: logical_length - remaining,
            });
        }
        destination
            .write_all(&buffer[..read])
            .map_err(|source| StoreError::StreamIo {
                operation: "write-blob-destination",
                source,
            })?;
        remaining -= read as u64;
    }

    let mut extra = [0_u8; 1];
    let has_extra = read_retry(&mut reader, &mut extra).map_err(|error| {
        map_stream_error("verify-blob-source-length", source.integrity_id, error)
    })? != 0;
    if has_extra {
        return Err(StoreError::InvalidSourceLength {
            declared: logical_length,
            observed: logical_length.saturating_add(1),
        });
    }
    Ok(logical_length)
}

pub(crate) fn copy_source(
    id: ContentId,
    source: &BlobHandle,
    destination: &mut dyn Write,
) -> Result<u64, StoreError> {
    let logical_length = source.logical_length();
    let mut hasher = (!source.self_authenticating || source.authenticated_id != Some(id))
        .then(|| content_hasher(id.kind(), id.schema_version(), logical_length));
    let mut reader = source.open()?;
    let mut remaining = logical_length;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let limit =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| StoreError::Quota)?;
        let read = read_retry(&mut reader, &mut buffer[..limit])
            .map_err(|error| map_stream_error("read-blob-source", Some(id), error))?;
        if read == 0 {
            return Err(StoreError::Corrupt { id });
        }
        destination
            .write_all(&buffer[..read])
            .map_err(|source| StoreError::StreamIo {
                operation: "write-blob-destination",
                source,
            })?;
        if let Some(hasher) = &mut hasher {
            hasher.update(&buffer[..read]);
        }
        remaining -= read as u64;
    }
    let mut extra = [0_u8; 1];
    if read_retry(&mut reader, &mut extra)
        .map_err(|error| map_stream_error("verify-blob-source-length", Some(id), error))?
        != 0
        || hasher
            .map(|hasher| *hasher.finalize().as_bytes() != id.digest())
            .unwrap_or(false)
    {
        return Err(StoreError::Corrupt { id });
    }
    Ok(logical_length)
}

pub(crate) fn validate_range(logical_length: u64, range: ByteRange) -> Result<(), StoreError> {
    let end = range
        .offset
        .checked_add(range.length)
        .ok_or(StoreError::InvalidRange {
            offset: range.offset,
            length: range.length,
        })?;
    if end > logical_length {
        return Err(StoreError::InvalidRange {
            offset: range.offset,
            length: range.length,
        });
    }
    Ok(())
}

pub(super) fn digest_source(
    kind: ObjectKind,
    schema_version: u32,
    source: &dyn BlobSource,
) -> Result<[u8; 32], StoreError> {
    let logical_length = source.logical_length();
    let mut reader = source.open()?;
    digest_reader(kind, schema_version, logical_length, &mut reader)
}

fn digest_reader(
    kind: ObjectKind,
    schema_version: u32,
    logical_length: u64,
    reader: &mut dyn Read,
) -> Result<[u8; 32], StoreError> {
    let mut hasher = content_hasher(kind, schema_version, logical_length);
    let mut remaining = logical_length;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let limit =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| StoreError::Quota)?;
        let read =
            read_retry(reader, &mut buffer[..limit]).map_err(|source| StoreError::StreamIo {
                operation: "hash-blob-source",
                source,
            })?;
        if read == 0 {
            return Err(StoreError::InvalidSourceLength {
                declared: logical_length,
                observed: logical_length - remaining,
            });
        }
        hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }
    let mut extra = [0_u8; 1];
    if read_retry(reader, &mut extra).map_err(|source| StoreError::StreamIo {
        operation: "verify-blob-source-length",
        source,
    })? != 0
    {
        return Err(StoreError::InvalidSourceLength {
            declared: logical_length,
            observed: logical_length.saturating_add(1),
        });
    }
    Ok(*hasher.finalize().as_bytes())
}

fn discard_exact(reader: &mut dyn Read, remaining: u64) -> Result<(), StoreError> {
    discard_io_exact(reader, remaining).map_err(|source| StoreError::StreamIo {
        operation: "seek-blob-range",
        source,
    })
}

fn discard_io_exact(reader: &mut dyn Read, mut remaining: u64) -> io::Result<()> {
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let limit = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let read = read_retry(reader, &mut buffer[..limit])?;
        if read == 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        remaining -= read as u64;
    }
    Ok(())
}

pub(crate) fn read_retry(reader: &mut dyn Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn map_stream_error(
    operation: &'static str,
    id: Option<ContentId>,
    error: io::Error,
) -> StoreError {
    if error.kind() == io::ErrorKind::InvalidData
        && let Some(id) = id
    {
        StoreError::Corrupt { id }
    } else {
        StoreError::StreamIo {
            operation,
            source: error,
        }
    }
}
