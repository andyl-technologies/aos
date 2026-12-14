//! Physical pack file staging, publication, manifest inspection, and I/O helpers.
//!
//! This module owns temporary staging creation, deterministic pack assembly,
//! collision-checked hard-link publication, regular-file validation, and
//! manifest verification for [`PackedBlobBackend`].

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_fs::FsError;
use rustix::fs::{Mode, OFlags, open};

use super::format::{encode_pack_manifest, pack_id, read_pack_header, write_pack_header};
use super::reader::PackedBlobSource;
use super::{
    IndexEntry, MAX_PACK_BYTES, MAX_PACK_ENTRIES, PACK_MAGIC, PACK_SUFFIX, PackCandidate, PackId,
    PackManifestEntry, PackedBlobBackend,
};
use crate::content_store::{BlobHandle, ContentId, StoreError, copy_source, read_retry};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl PackedBlobBackend {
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

    pub(super) fn pack_path(&self, pack: PackId) -> PathBuf {
        self.packs
            .join(format!("{}{}", encode_hex(pack.0), PACK_SUFFIX))
    }

    pub(super) fn build_pack(
        &self,
        sources: &[(ContentId, BlobHandle)],
    ) -> Result<PackCandidate, StoreError> {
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

    pub(super) fn publish_pack(&self, candidate: &PackCandidate) -> Result<(), StoreError> {
        let path = self.pack_path(candidate.id);
        match fs::hard_link(&candidate.temporary, &path) {
            Ok(()) => aos_fs::sync_directory(&self.packs)
                .map_err(|error| fs_io_error("sync packed directory", &self.packs, error)),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                let manifest = self.load_pack_manifest(candidate.id)?;
                if manifest != candidate.entries
                    || !files_equal(&candidate.temporary, &path, MAX_PACK_BYTES)?
                {
                    return Err(StoreError::Incompatible);
                }
                aos_fs::sync_directory(&self.packs)
                    .map_err(|error| fs_io_error("sync packed directory", &self.packs, error))
            }
            Err(source) => Err(io_error("publish immutable pack", &path, source)),
        }
    }

    pub(super) fn load_pack_manifest(
        &self,
        pack: PackId,
    ) -> Result<Vec<PackManifestEntry>, StoreError> {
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

    pub(super) fn open_entry(
        &self,
        id: ContentId,
        entry: &IndexEntry,
    ) -> Result<BlobHandle, StoreError> {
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
            Arc::new(PackedBlobSource::new(file, id, entry.offset, entry.length)),
        ))
    }

    pub(super) fn remove_pack(&self, pack: PackId) -> Result<bool, StoreError> {
        let path = self.pack_path(pack);
        match fs::remove_file(&path) {
            Ok(()) => {
                aos_fs::sync_directory(&self.packs)
                    .map_err(|error| fs_io_error("sync packed directory", &self.packs, error))?;
                Ok(true)
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(io_error("remove superseded pack", &path, source)),
        }
    }
}

pub(super) fn fs_io_error(operation: &'static str, path: &Path, error: FsError) -> StoreError {
    let source = match error {
        FsError::Io { source, .. } => source,
        other => io::Error::other(other),
    };
    io_error(operation, path, source)
}

pub(super) fn read_bounded_file(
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

pub(super) fn open_regular_file(path: &Path, operation: &'static str) -> Result<File, StoreError> {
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

pub(super) fn remove_temporary(path: &Path, required: bool) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) if !required => Ok(()),
        Err(source) => Err(io_error("remove packed staging file", path, source)),
    }
}

pub(super) fn is_pack_temporary_name(name: &str) -> bool {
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

pub(super) fn invalid_pack_data() -> io::Error {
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

pub(super) fn decode_hex(value: &str) -> Option<[u8; 32]> {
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

pub(super) fn io_error(operation: &'static str, path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}
