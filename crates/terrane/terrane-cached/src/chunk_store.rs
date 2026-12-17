//! Verified on-disk chunk/manifest store (`chunks/<aa>/<hex>`), quarantine
//! movement (`quarantine/<hex>-<qid>`), and two-phase chunk deletion.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RawDir, fchmod, fstat, fsync, mkdirat, openat, renameat,
    unlinkat,
};
use rustix::io::Errno;
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{hex_decode, hex_encode, object_id};
use terrane_host_model::recover::valid_sealed_hex;
use terrane_host_model::seal::{CHUNK_MODE, Dir};

use crate::error::CacheDaemonError;

const DIR_READ_BUF_LEN: usize = 8 * 1024;

/// Result of reading and re-verifying a chunk or manifest from `chunks/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkReadOutcome {
    /// Entry existed and verified against `object_id(kind, bytes)`.
    Hit(Vec<u8>),
    /// Entry was not present on disk.
    Miss,
    /// Entry existed on disk but its bytes failed cryptographic verification.
    Corrupted {
        /// Byte size of the corrupted file on disk.
        size: u64,
        /// Device ID (`st_dev`) of the opened corrupted descriptor.
        dev: u64,
        /// Inode number (`st_ino`) of the opened corrupted descriptor.
        ino: u64,
    },
}

/// Surviving chunks and quarantined entries discovered during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkRecoveryReport {
    /// Surviving `(digest, byte_size)` pairs under `chunks/`.
    pub chunks: Vec<(Digest, u64)>,
    /// Existing `(quarantine_id, digest, byte_size)` records under `quarantine/`.
    pub quarantined: Vec<(u64, Digest, u64)>,
}

/// Pinned `*at` store for `chunks/<00..ff>` and `quarantine/`.
#[derive(Debug)]
pub struct ChunkStore {
    chunk_buckets: [OwnedFd; 256],
    quarantine_fd: OwnedFd,
    nonce_seq: AtomicU64,
}

impl ChunkStore {
    /// Opens (creating if missing) `chunks/<00..ff>` and `quarantine/` under `root`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if any directory cannot be opened.
    pub fn open(root: &Path) -> Result<Self, CacheDaemonError> {
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root_fd =
            openat(CWD, root, dir_flags, Mode::empty()).map_err(|errno| CacheDaemonError::Io {
                operation: "open cache root for chunk store",
                source: errno.into(),
            })?;
        let chunks_fd = open_or_create_dir(root_fd.as_fd(), Dir::Chunks.name(), 0o700)?;
        let quarantine_fd = open_or_create_dir(root_fd.as_fd(), Dir::Quarantine.name(), 0o700)?;

        let mut buckets = Vec::with_capacity(256);
        for byte in 0u8..=255 {
            let sub = format!("{byte:02x}");
            buckets.push(open_or_create_dir(chunks_fd.as_fd(), &sub, 0o700)?);
        }
        let chunk_buckets: [OwnedFd; 256] =
            buckets.try_into().map_err(|_| CacheDaemonError::Io {
                operation: "initialize 256 chunk fan-out buckets",
                source: std::io::Error::other("unexpected bucket count"),
            })?;

        Ok(Self {
            chunk_buckets,
            quarantine_fd,
            nonce_seq: AtomicU64::new(1),
        })
    }

    fn bucket(&self, id: &Digest) -> BorrowedFd<'_> {
        self.chunk_buckets[usize::from(id.as_bytes()[0])].as_fd()
    }

    /// Atomically writes verified `bytes` to `chunks/<aa>/<hex>` via
    /// `<hex>.<nonce>.tmp` + `fchmod(0o400)` + `fsync` + `rename` + `fsync(dir)`.
    ///
    /// Returns the written byte length.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::IntegrityFailed`] if `object_id(kind, bytes) != id`,
    /// or [`CacheDaemonError::Io`] on filesystem failure.
    pub fn put_verified(
        &self,
        kind: Kind,
        id: Digest,
        bytes: &[u8],
    ) -> Result<u64, CacheDaemonError> {
        if object_id(kind, bytes) != id {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: format!("refused to admit unverified {kind:?} object {id}"),
            });
        }

        let hex_id = hex_encode(id.as_bytes());
        let bucket = self.bucket(&id);
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{hex_id}.{}.{seq:016x}.tmp", std::process::id());

        let fd = openat(
            bucket,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|errno| CacheDaemonError::Io {
            operation: "create temporary chunk file",
            source: errno.into(),
        })?;

        let write_res = (|| -> Result<(), CacheDaemonError> {
            let mut file = File::from(fd);
            file.write_all(bytes)
                .map_err(|source| CacheDaemonError::Io {
                    operation: "write temporary chunk file",
                    source,
                })?;
            fchmod(&file, Mode::from_raw_mode(CHUNK_MODE)).map_err(|errno| {
                CacheDaemonError::Io {
                    operation: "fchmod chunk mode",
                    source: errno.into(),
                }
            })?;
            fsync(&file).map_err(|errno| CacheDaemonError::Io {
                operation: "fsync temporary chunk file",
                source: errno.into(),
            })?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = unlinkat(bucket, &tmp_name, AtFlags::empty());
            return Err(err);
        }

        if let Err(errno) = renameat(bucket, &tmp_name, bucket, &hex_id) {
            let _ = unlinkat(bucket, &tmp_name, AtFlags::empty());
            return Err(CacheDaemonError::Io {
                operation: "rename temporary chunk into place",
                source: errno.into(),
            });
        }

        fsync(bucket).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync chunk bucket directory",
            source: errno.into(),
        })?;

        Ok(bytes.len() as u64)
    }

    /// Reads and cryptographically re-verifies `chunks/<aa>/<hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on unexpected filesystem error.
    pub fn get_verified(
        &self,
        kind: Kind,
        id: Digest,
    ) -> Result<ChunkReadOutcome, CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let bucket = self.bucket(&id);
        let fd = match openat(
            bucket,
            &hex_id,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(ChunkReadOutcome::Miss),
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "open chunk file",
                    source: errno.into(),
                });
            }
        };

        let st = fstat(&fd).map_err(|errno| CacheDaemonError::Io {
            operation: "fstat chunk file",
            source: errno.into(),
        })?;
        let mut file = File::from(fd);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| CacheDaemonError::Io {
                operation: "read chunk file",
                source,
            })?;

        if object_id(kind, &bytes) == id {
            Ok(ChunkReadOutcome::Hit(bytes))
        } else {
            Ok(ChunkReadOutcome::Corrupted {
                size: bytes.len() as u64,
                dev: st.st_dev,
                ino: st.st_ino,
            })
        }
    }

    /// Opens an existing verified chunk file `chunks/<aa>/<hex>` read-only
    /// without duplicating it into a temporary staging file.
    ///
    /// Returns `Ok(None)` if the chunk was concurrently evicted.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on unexpected filesystem error.
    pub fn open_readonly(&self, id: Digest) -> Result<Option<OwnedFd>, CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let bucket = self.bucket(&id);
        match openat(
            bucket,
            &hex_id,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::NOENT) => Ok(None),
            Err(errno) => Err(CacheDaemonError::Io {
                operation: "open chunk file read-only",
                source: errno.into(),
            }),
        }
    }

    /// Moves a corrupted chunk from `chunks/<aa>/<hex>` to
    /// `quarantine/<hex>-<qid>` only if the currently linked file still has the
    /// exact `(expected_dev, expected_ino)` observed during verification.
    ///
    /// Returns `Ok(true)` if the corrupted file was moved into `quarantine/`,
    /// or `Ok(false)` if the slot was already removed or replaced by a new
    /// inode (preventing quarantine of a freshly admitted valid chunk and
    /// preventing phantom quarantine quota charges).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on stat, rename, or fsync failure.
    pub fn quarantine_if_same_inode(
        &self,
        id: Digest,
        qid: u64,
        expected_dev: u64,
        expected_ino: u64,
    ) -> Result<bool, CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let bucket = self.bucket(&id);
        let fd = match openat(
            bucket,
            &hex_id,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(false),
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "open chunk before quarantine",
                    source: errno.into(),
                });
            }
        };
        let st = fstat(&fd).map_err(|errno| CacheDaemonError::Io {
            operation: "fstat chunk before quarantine",
            source: errno.into(),
        })?;
        drop(fd);

        if st.st_dev != expected_dev || st.st_ino != expected_ino {
            return Ok(false);
        }

        let target = format!("{hex_id}-{qid}");
        match renameat(bucket, &hex_id, self.quarantine_fd.as_fd(), &target) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Ok(false),
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "rename corrupted chunk to quarantine",
                    source: errno.into(),
                });
            }
        }
        fsync(self.quarantine_fd.as_fd()).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync quarantine directory",
            source: errno.into(),
        })?;
        fsync(bucket).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync chunk bucket after quarantine",
            source: errno.into(),
        })?;
        Ok(true)
    }

    /// Moves a corrupted chunk from `chunks/<aa>/<hex>` to
    /// `quarantine/<hex>-<qid>` so the active key slot is freed immediately.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on rename or fsync failure.
    pub fn quarantine(&self, id: Digest, qid: u64) -> Result<(), CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let bucket = self.bucket(&id);
        let target = format!("{hex_id}-{qid}");
        match renameat(bucket, &hex_id, self.quarantine_fd.as_fd(), &target) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "rename corrupted chunk to quarantine",
                    source: errno.into(),
                });
            }
        }
        fsync(self.quarantine_fd.as_fd()).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync quarantine directory",
            source: errno.into(),
        })?;
        fsync(bucket).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync chunk bucket after quarantine",
            source: errno.into(),
        })?;
        Ok(())
    }

    /// Purges a quarantined object `quarantine/<hex>-<qid>` from disk and
    /// fsyncs `quarantine/`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on unlink or fsync failure.
    pub fn purge_quarantined(&self, id: Digest, qid: u64) -> Result<(), CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let target = format!("{hex_id}-{qid}");
        match unlinkat(self.quarantine_fd.as_fd(), &target, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "unlink quarantined object",
                    source: errno.into(),
                });
            }
        }
        fsync(self.quarantine_fd.as_fd()).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync quarantine directory after purge",
            source: errno.into(),
        })?;
        Ok(())
    }

    /// First phase of chunk delete: renames `chunks/<aa>/<hex>` to
    /// `chunks/<aa>/<hex>.pending`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on rename or fsync failure.
    pub fn retire_to_pending(&self, id: Digest) -> Result<(), CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let pending_name = format!("{hex_id}.pending");
        let bucket = self.bucket(&id);
        match renameat(bucket, &hex_id, bucket, &pending_name) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "rename chunk to pending",
                    source: errno.into(),
                });
            }
        }
        fsync(bucket).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync chunk bucket after retire",
            source: errno.into(),
        })?;
        Ok(())
    }

    /// Second phase of chunk delete: unlinks `chunks/<aa>/<hex>.pending`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on unlink or fsync failure.
    pub fn unlink_pending(&self, id: Digest) -> Result<(), CacheDaemonError> {
        let hex_id = hex_encode(id.as_bytes());
        let pending_name = format!("{hex_id}.pending");
        let bucket = self.bucket(&id);
        match unlinkat(bucket, &pending_name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "unlink pending chunk",
                    source: errno.into(),
                });
            }
        }
        fsync(bucket).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync chunk bucket after unlink",
            source: errno.into(),
        })?;
        Ok(())
    }

    /// Startup recovery of `chunks/`: unlinks `*.tmp`, `*.pending`, and invalid
    /// names, and returns surviving `(digest, byte_size)` pairs plus existing
    /// quarantine entries `(qid, digest, byte_size)`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] on directory traversal or unlink failure.
    pub fn recover_on_startup(&self) -> Result<ChunkRecoveryReport, CacheDaemonError> {
        let mut chunks = Vec::new();

        for byte in 0u8..=255 {
            let prefix = format!("{byte:02x}");
            let bucket = self.chunk_buckets[usize::from(byte)].as_fd();
            let mut modified = false;

            for raw_name in list_dir_entries(bucket)? {
                let os_name = OsStr::from_bytes(&raw_name);
                let Ok(name) = std::str::from_utf8(&raw_name) else {
                    let _ = unlinkat(bucket, os_name, AtFlags::empty());
                    modified = true;
                    continue;
                };
                if name.ends_with(".tmp")
                    || name.ends_with(".pending")
                    || !valid_sealed_hex(name)
                    || !name.starts_with(&prefix)
                {
                    let _ = unlinkat(bucket, os_name, AtFlags::empty());
                    modified = true;
                    continue;
                }
                let Ok(raw) = hex_decode(name) else {
                    let _ = unlinkat(bucket, os_name, AtFlags::empty());
                    modified = true;
                    continue;
                };
                let Ok(id) = Digest::try_from(raw.as_slice()) else {
                    let _ = unlinkat(bucket, os_name, AtFlags::empty());
                    modified = true;
                    continue;
                };
                match openat(
                    bucket,
                    os_name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => {
                        let st = fstat(&fd).map_err(|errno| CacheDaemonError::Io {
                            operation: "fstat chunk during recovery",
                            source: errno.into(),
                        })?;
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            let _ = unlinkat(bucket, os_name, AtFlags::empty());
                            modified = true;
                            continue;
                        }
                        let size = u64::try_from(st.st_size).unwrap_or(0);
                        chunks.push((id, size));
                    }
                    Err(_) => {
                        let _ = unlinkat(bucket, os_name, AtFlags::empty());
                        modified = true;
                    }
                }
            }

            if modified {
                fsync(bucket).map_err(|errno| CacheDaemonError::Io {
                    operation: "fsync chunk bucket after recovery",
                    source: errno.into(),
                })?;
            }
        }

        let mut quarantined = Vec::new();
        for raw_name in list_dir_entries(self.quarantine_fd.as_fd())? {
            let Ok(name) = std::str::from_utf8(&raw_name) else {
                continue;
            };
            if let Some((hex_part, qid_part)) = name.split_once('-')
                && valid_sealed_hex(hex_part)
                && let Ok(qid) = qid_part.parse::<u64>()
                && let Ok(raw) = hex_decode(hex_part)
                && let Ok(id) = Digest::try_from(raw.as_slice())
                && let Ok(fd) = openat(
                    self.quarantine_fd.as_fd(),
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                && let Ok(st) = fstat(&fd)
                && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            {
                let size = u64::try_from(st.st_size).unwrap_or(0);
                quarantined.push((qid, id, size));
            }
        }

        chunks.sort_by_key(|(id, _)| *id);
        quarantined.sort_by_key(|(qid, _, _)| *qid);
        Ok(ChunkRecoveryReport {
            chunks,
            quarantined,
        })
    }
}

fn open_or_create_dir(
    parent: BorrowedFd<'_>,
    name: &str,
    mode: u32,
) -> Result<OwnedFd, CacheDaemonError> {
    match mkdirat(parent, name, Mode::from_raw_mode(mode)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(errno) => {
            return Err(CacheDaemonError::Io {
                operation: "mkdirat chunk store directory",
                source: errno.into(),
            });
        }
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(parent, name, flags, Mode::empty()).map_err(|errno| CacheDaemonError::Io {
        operation: "openat chunk store directory",
        source: errno.into(),
    })
}

fn list_dir_entries(dir_fd: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, CacheDaemonError> {
    let iter_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| CacheDaemonError::Io {
        operation: "open directory for iteration",
        source: errno.into(),
    })?;
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); DIR_READ_BUF_LEN];
    let mut raw_dir = RawDir::new(&iter_fd, &mut buf);
    let mut names = Vec::new();
    while let Some(entry_res) = raw_dir.next() {
        let entry = entry_res.map_err(|errno| CacheDaemonError::Io {
            operation: "read directory entries",
            source: errno.into(),
        })?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        names.push(raw_name.to_vec());
    }
    names.sort();
    Ok(names)
}
