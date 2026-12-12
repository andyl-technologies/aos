//! Linux filesystem storage for durable journal frames.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::frame::{
    FrameCursor, HEADER_LENGTH, JournalError, JournalLimits, JournalPayload, JournalRecord,
    MAGIC_LENGTH, RecoveryReport, encode,
};
use rustix::fs::{Mode, OFlags};

/// A newly opened journal together with its verified recovery report.
#[derive(Debug)]
pub struct JournalOpenResult<T> {
    /// The journal positioned for the next append.
    pub journal: FileJournal<T>,
    /// The verified records and torn-tail repair details.
    pub recovery: RecoveryReport<T>,
}

/// A read-only verified journal prefix and any incomplete final frame.
///
/// A corrupt complete frame is returned as [`JournalError::Corrupt`] instead
/// of being represented here. The snapshot does not create, truncate,
/// synchronize, or otherwise modify the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalSnapshot<T> {
    records: Vec<JournalRecord<T>>,
    verified_bytes: u64,
    incomplete_tail_bytes: u64,
}

impl<T> JournalSnapshot<T> {
    /// Returns the complete checksum-verified record prefix.
    #[must_use]
    pub fn records(&self) -> &[JournalRecord<T>] {
        &self.records
    }

    /// Consumes the snapshot and returns its complete verified record prefix.
    #[must_use]
    pub fn into_records(self) -> Vec<JournalRecord<T>> {
        self.records
    }

    /// Returns the byte length of the complete verified prefix.
    #[must_use]
    pub const fn verified_bytes(&self) -> u64 {
        self.verified_bytes
    }

    /// Returns bytes belonging to an incomplete final header or body.
    #[must_use]
    pub const fn incomplete_tail_bytes(&self) -> u64 {
        self.incomplete_tail_bytes
    }
}

/// Holds a verified read-only prefix and its shared filesystem lock.
///
/// Retaining this guard prevents a writer from changing the journal while a
/// caller reads related state protected by the same journal ownership order.
pub struct JournalReader<T> {
    _file: aos_fs::FileLock,
    snapshot: JournalSnapshot<T>,
}

impl<T> JournalReader<T> {
    /// Returns the verified prefix while retaining the shared lock.
    #[must_use]
    pub fn snapshot(&self) -> &JournalSnapshot<T> {
        &self.snapshot
    }

    /// Releases the shared lock and returns the verified prefix.
    #[must_use]
    pub fn into_snapshot(self) -> JournalSnapshot<T> {
        self.snapshot
    }
}

/// A single-writer durable journal stored in one append-only file.
///
/// Opening holds a nonblocking exclusive filesystem lock for this value's
/// lifetime. The containing directory must be a trusted controller-owned
/// location; final-component `NOFOLLOW` does not protect an untrusted parent
/// directory from replacement.
///
/// A successful append synchronizes the file before returning. Creation and
/// torn-tail repair also synchronize the containing directory or file as
/// required by their filesystem boundary.
pub struct FileJournal<T> {
    path: PathBuf,
    file: aos_fs::FileLock,
    limits: JournalLimits,
    next_sequence: u64,
    requires_recovery: bool,
    marker: PhantomData<fn() -> T>,
}

impl<T> std::fmt::Debug for FileJournal<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileJournal")
            .field("path", &self.path)
            .field("limits", &self.limits)
            .field("next_sequence", &self.next_sequence)
            .field("requires_recovery", &self.requires_recovery)
            .finish_non_exhaustive()
    }
}

impl<T> FileJournal<T>
where
    T: JournalPayload,
{
    /// Reads a verified prefix under a shared lock held by the returned reader.
    ///
    /// The existing path is opened read-only with `NOFOLLOW` and a nonblocking
    /// shared lock. An active writer's exclusive lock therefore makes the read
    /// fail instead of racing the writer. A partial final frame is reported
    /// through [`JournalSnapshot::incomplete_tail_bytes`] and remains
    /// untouched. Retain the [`JournalReader`] while reading related state
    /// protected by the same journal ownership order; call
    /// [`JournalReader::into_snapshot`] when only the records are needed.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is absent, insecure, unavailable for a
    /// shared lock, exceeds configured limits, or contains a corrupt complete
    /// frame or invalid record body. No bytes are changed.
    pub fn read_locked(
        path: impl AsRef<Path>,
        limits: JournalLimits,
    ) -> Result<JournalReader<T>, JournalError> {
        let path = path.as_ref();
        read_locked_file(open_read_only(path)?, path, limits)
    }

    /// Reads a bounded verified prefix without a lock while a writer may remain active.
    ///
    /// The existing private regular file is opened read-only with `NOFOLLOW`.
    /// Decoding stops at the length captured from that descriptor, so later
    /// appends cannot extend this read. An incomplete final frame is reported
    /// without repair; every complete frame receives the same checks as a
    /// locked read.
    ///
    /// This is an observation of checksummed bytes, not evidence that the
    /// writer's synchronization completed. It must not replace
    /// [`FileJournal::read_locked`] when establishing retained execution
    /// authority or reading related files.
    ///
    /// # Errors
    ///
    /// Returns an error for absent or insecure files, exceeded limits, corrupt
    /// complete frames, invalid bodies, or truncation during the read.
    pub fn read_unlocked(
        path: impl AsRef<Path>,
        limits: JournalLimits,
    ) -> Result<JournalSnapshot<T>, JournalError> {
        let path = path.as_ref();
        let mut file = open_read_only(path)?;
        validate_private_regular_file(&file, path)?;
        let RecoveryReport {
            records,
            valid_bytes,
            discarded_torn_bytes,
        } = recover::<T>(&mut file, path, limits)?;

        // A concurrent controller may repair an incomplete suffix. If that
        // truncation happens during this read, reject the raced cut instead of
        // implying a stable endpoint. A later read can observe the new cut.
        let captured_length = valid_bytes + discarded_torn_bytes;
        let current_length = file
            .metadata()
            .map_err(|source| io_error("read observation metadata", path, source))?
            .len();
        if current_length < captured_length {
            return Err(io_error(
                "read observed prefix",
                path,
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "journal was truncated during observation",
                ),
            ));
        }

        Ok(JournalSnapshot {
            records,
            verified_bytes: valid_bytes,
            incomplete_tail_bytes: discarded_torn_bytes,
        })
    }

    /// Opens a journal, verifies its complete prefix, and repairs a torn tail.
    ///
    /// A partial final frame is truncated only after every preceding frame has
    /// passed sequence, header-checksum, body-checksum, canonical-encoding,
    /// limits, and schema checks. A complete invalid frame is left untouched.
    /// A journal in an earlier on-disk format is rejected with
    /// [`JournalError::UnsupportedFormat`] and left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error when the path cannot be opened or synchronized, a
    /// complete frame is corrupt, or the record schema cannot be decoded.
    pub fn open(
        path: impl AsRef<Path>,
        limits: JournalLimits,
    ) -> Result<JournalOpenResult<T>, JournalError> {
        let path = path.as_ref().to_path_buf();
        let (file, created) = open_private(&path)?;
        let mut file = aos_fs::FileLock::try_lock_exclusive(file)
            .map_err(|error| fs_io_error("acquire exclusive lock", &path, error))?;
        validate_private_regular_file(file.file(), &path)?;

        if created {
            file.file()
                .sync_all()
                .map_err(|source| io_error("sync newly created file", &path, source))?;
        }
        // Sync after the lock on every open. This closes the race where a
        // second opener observes a newly created entry before its creator has
        // made the containing directory durable.
        sync_parent(&path)?;

        let recovery = recover::<T>(file.file_mut(), &path, limits)?;
        if recovery.discarded_torn_bytes() != 0 {
            file.file()
                .set_len(recovery.valid_bytes())
                .map_err(|source| io_error("truncate torn tail", &path, source))?;
            file.file()
                .sync_all()
                .map_err(|source| io_error("sync torn-tail repair", &path, source))?;
        }
        file.file_mut()
            .seek(SeekFrom::Start(recovery.valid_bytes()))
            .map_err(|source| io_error("seek to append position", &path, source))?;

        let next_sequence = match recovery.records().last() {
            Some(record) => record.sequence().checked_add(1).ok_or_else(|| {
                JournalError::Limit("journal sequence number exhausted".to_string())
            })?,
            None => 1,
        };

        Ok(JournalOpenResult {
            journal: Self {
                path,
                file,
                limits,
                next_sequence,
                requires_recovery: false,
                marker: PhantomData,
            },
            recovery,
        })
    }
}

impl<T> FileJournal<T>
where
    T: JournalPayload,
{
    /// Verifies conservative configured capacity for future maximum-size frames.
    ///
    /// The journal's exclusive writer lock ensures another controller cannot
    /// consume this configured capacity between this check and subsequent
    /// appends through the same value. This does not predict filesystem
    /// `ENOSPC`; an I/O failure after external dispatch remains indeterminate.
    ///
    /// # Errors
    ///
    /// Returns an error when the requested record count or its conservative
    /// maximum encoded bytes would exceed the configured journal limits.
    pub fn ensure_capacity(&mut self, additional_records: usize) -> Result<(), JournalError> {
        let current_records =
            usize::try_from(self.next_sequence.saturating_sub(1)).unwrap_or(usize::MAX);
        let resulting_records = current_records
            .checked_add(additional_records)
            .ok_or_else(|| JournalError::Limit("journal record capacity overflow".to_string()))?;
        if resulting_records > self.limits.max_records {
            return Err(JournalError::Limit(format!(
                "reservation would exceed the {} record journal limit",
                self.limits.max_records
            )));
        }

        let maximum_frame_bytes = HEADER_LENGTH
            .checked_add(self.limits.max_body_bytes)
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or_else(|| JournalError::Limit("journal frame capacity overflow".to_string()))?;
        let reserved_bytes = maximum_frame_bytes
            .checked_mul(u64::try_from(additional_records).unwrap_or(u64::MAX))
            .ok_or_else(|| JournalError::Limit("journal byte capacity overflow".to_string()))?;
        let current_length = self
            .file
            .file_mut()
            .stream_position()
            .map_err(|source| io_error("read capacity position", &self.path, source))?;
        let resulting_length = current_length
            .checked_add(reserved_bytes)
            .ok_or_else(|| JournalError::Limit("journal file capacity overflow".to_string()))?;
        if resulting_length > self.limits.max_file_bytes {
            return Err(JournalError::Limit(format!(
                "reservation would exceed the {} byte journal limit",
                self.limits.max_file_bytes
            )));
        }
        Ok(())
    }

    /// Appends and durably synchronizes one canonical record.
    ///
    /// The journal enters a recovery-required state before issuing the write.
    /// It becomes appendable again only after the whole frame and `sync_all`
    /// succeed. This prevents a caller from appending past an uncertain tail.
    ///
    /// # Errors
    ///
    /// Returns an error when encoding exceeds a limit, canonical encoding
    /// fails, the write is uncertain, or durable synchronization fails.
    pub fn append(&mut self, body: &T) -> Result<JournalRecord<()>, JournalError> {
        if self.requires_recovery {
            return Err(JournalError::RequiresRecovery);
        }

        let encoded = encode(body, self.next_sequence, self.limits)?;
        let encoded_length = u64::try_from(encoded.len()).map_err(|_| {
            JournalError::Limit("encoded frame length is not representable as u64".to_string())
        })?;
        let current_length = self
            .file
            .file_mut()
            .stream_position()
            .map_err(|source| io_error("read append position", &self.path, source))?;
        let resulting_length = current_length
            .checked_add(encoded_length)
            .ok_or_else(|| JournalError::Limit("journal file length overflow".to_string()))?;
        if resulting_length > self.limits.max_file_bytes {
            return Err(JournalError::Limit(format!(
                "append would exceed the {} byte journal limit",
                self.limits.max_file_bytes
            )));
        }
        if self.next_sequence > u64::try_from(self.limits.max_records).unwrap_or(u64::MAX) {
            return Err(JournalError::Limit(format!(
                "append would exceed the {} record journal limit",
                self.limits.max_records
            )));
        }
        self.requires_recovery = true;
        self.file
            .file_mut()
            .write_all(&encoded)
            .map_err(|source| io_error("append", &self.path, source))?;
        self.file
            .file()
            .sync_all()
            .map_err(|source| io_error("sync append", &self.path, source))?;

        let record = JournalRecord {
            sequence: self.next_sequence,
            body: (),
        };
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| JournalError::Limit("journal sequence number exhausted".to_string()))?;
        self.requires_recovery = false;

        Ok(record)
    }
}

/// Locks and verifies an opened descriptor; `path` is diagnostic only.
fn read_locked_file<T>(
    file: File,
    path: &Path,
    limits: JournalLimits,
) -> Result<JournalReader<T>, JournalError>
where
    T: JournalPayload,
{
    let mut file = aos_fs::FileLock::try_lock_shared(file)
        .map_err(|error| fs_io_error("acquire shared lock", path, error))?;
    validate_private_regular_file(file.file(), path)?;
    let RecoveryReport {
        records,
        valid_bytes,
        discarded_torn_bytes,
    } = recover::<T>(file.file_mut(), path, limits)?;

    Ok(JournalReader {
        _file: file,
        snapshot: JournalSnapshot {
            records,
            verified_bytes: valid_bytes,
            incomplete_tail_bytes: discarded_torn_bytes,
        },
    })
}

fn recover<T>(
    file: &mut File,
    path: &Path,
    limits: JournalLimits,
) -> Result<RecoveryReport<T>, JournalError>
where
    T: JournalPayload,
{
    file.seek(SeekFrom::Start(0))
        .map_err(|source| io_error("seek for recovery", path, source))?;
    let file_length = file
        .metadata()
        .map_err(|source| io_error("read metadata", path, source))?
        .len();
    read_verified_prefix::<T>(file, path, limits, file_length)
}

fn read_verified_prefix<T>(
    reader: &mut impl Read,
    path: &Path,
    limits: JournalLimits,
    file_length: u64,
) -> Result<RecoveryReport<T>, JournalError>
where
    T: JournalPayload,
{
    if file_length > limits.max_file_bytes {
        return Err(JournalError::Limit(format!(
            "journal has {file_length} bytes, limit is {}",
            limits.max_file_bytes
        )));
    }

    // Bound both observation and recovery to one descriptor-captured cut.
    // In particular, an unlocked observer must not chase an appending writer.
    let mut reader = reader.take(file_length);
    let mut records = Vec::new();
    let mut cursor = FrameCursor::new();

    loop {
        if records.len() == limits.max_records {
            if cursor.offset() == file_length {
                break;
            }
            return Err(JournalError::Limit(format!(
                "journal exceeds the {} record limit",
                limits.max_records
            )));
        }

        // Every short read below exhausts the captured cut, so it can only be
        // a torn final frame. A foreign format is rejected before that rule
        // applies, so recovery never truncates an older journal.
        let mut header = [0_u8; HEADER_LENGTH];
        let header_bytes = read_to_end_of_buffer(&mut reader, &mut header)
            .map_err(|source| io_error("read frame header", path, source))?;
        if header_bytes >= MAGIC_LENGTH {
            cursor.check_magic(&header[..MAGIC_LENGTH])?;
        }
        if header_bytes < HEADER_LENGTH {
            break;
        }

        let parsed = cursor.read_header(&header, limits)?;
        let mut body = vec![0_u8; parsed.body_length()];
        let body_bytes = read_to_end_of_buffer(&mut reader, &mut body)
            .map_err(|source| io_error("read frame body", path, source))?;
        if body_bytes < parsed.body_length() {
            break;
        }

        records.push(cursor.accept(&parsed, &body, limits)?);
    }

    if reader.limit() != 0 {
        return Err(io_error(
            "read captured prefix",
            path,
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "journal ended before its captured length",
            ),
        ));
    }

    Ok(RecoveryReport {
        records,
        valid_bytes: cursor.offset(),
        discarded_torn_bytes: file_length.saturating_sub(cursor.offset()),
    })
}

fn read_to_end_of_buffer(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let bytes = reader.read(&mut buffer[filled..])?;
        if bytes == 0 {
            break;
        }
        filled += bytes;
    }
    Ok(filled)
}

fn open_private(path: &Path) -> Result<(File, bool), JournalError> {
    let common = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mode = Mode::RUSR | Mode::WUSR;
    let created = match rustix::fs::open(path, common | OFlags::CREATE | OFlags::EXCL, mode) {
        Ok(file) => {
            rustix::fs::fchmod(&file, mode)
                .map_err(|source| io_error("set private permissions", path, source.into()))?;
            return Ok((File::from(file), true));
        }
        Err(error) if error == rustix::io::Errno::EXIST => false,
        Err(source) => return Err(io_error("create", path, source.into())),
    };

    let file = rustix::fs::open(path, common, Mode::empty())
        .map_err(|source| io_error("open", path, source.into()))?;
    Ok((File::from(file), created))
}

fn open_read_only(path: &Path) -> Result<File, JournalError> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = rustix::fs::open(path, flags, Mode::empty())
        .map_err(|source| io_error("open read-only", path, source.into()))?;
    Ok(File::from(file))
}

fn validate_private_regular_file(file: &File, path: &Path) -> Result<(), JournalError> {
    let metadata = file
        .metadata()
        .map_err(|source| io_error("read metadata", path, source))?;
    if !metadata.file_type().is_file() {
        return Err(JournalError::Limit(format!(
            "journal path {} is not a regular file",
            path.display()
        )));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(JournalError::Limit(format!(
            "journal path {} grants group or other permissions",
            path.display()
        )));
    }
    Ok(())
}

fn sync_parent(path: &Path) -> Result<(), JournalError> {
    let parent = path.parent().ok_or_else(|| {
        JournalError::Limit(format!("journal path {} has no parent", path.display()))
    })?;
    aos_fs::sync_parent(path)
        .map_err(|error| fs_io_error("sync containing directory", parent, error))
}

fn fs_io_error(operation: &'static str, path: &Path, error: aos_fs::FsError) -> JournalError {
    match error {
        aos_fs::FsError::Io { source, .. } => io_error(operation, path, source),
        other => JournalError::Limit(format!("{operation} {}: {other}", path.display())),
    }
}

fn io_error(operation: &'static str, path: &Path, source: std::io::Error) -> JournalError {
    JournalError::Io {
        operation,
        path: path.display().to_string(),
        source,
    }
}

#[cfg(test)]
mod observation_tests;

#[cfg(test)]
mod tests;
