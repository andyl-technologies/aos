//! Durable canonical-CBOR persistence and incremental append-only journal for
//! `state/leases`, anchored to the Linux kernel boot ID
//! (`/proc/sys/kernel/random/boot_id`).
//!
//! # On-disk format
//!
//! ```text
//! state/leases = [version(uint = 3), boot_id(text), [lease, ...]]
//! lease        = [id(uint), [key(bytes32), ...], expiry(uint), released(uint 0|1), owner_uid([] | [uint])]
//!
//! state/leases.journal:
//!   header  = "TRNLJRNL" (8B) || version(u32 LE = 1) || base_hash(32B)
//!             || boot_id_len(u32 LE) || boot_id(UTF-8) || blake3(header_body)(32B)
//!   frame*  = payload_len(u32 LE) || blake3(payload)(32B) || canonical_cbor(op)
//!     op 1 (Acquire) = [1, id, [key...], expiry, owner_uid_opt]
//!     op 2 (Renew)   = [2, id, [key...], expiry, replace_keys(0|1)]
//!     op 3 (Release) = [3, id, grace_expiry]
//! ```
//!
//! Schema v3 requires an explicit `owner_uid` on every persisted lease. Legacy
//! v1 (lacking `boot_id`) and v2 (ownerless 4-field) files are discarded on
//! load so no ownerless leases can survive upgrades.
//!
//! Lease expiries are `CLOCK_BOOTTIME` timestamps which reset to zero across
//! host reboots. Persisting the kernel boot ID alongside both the base
//! snapshot and the journal header allows startup recovery to discard leases
//! recorded on a previous boot so stale expiries can never wedge eviction.
//!
//! Incremental operations append a single checksummed CBOR frame to
//! `state/leases.journal` followed by a single `fdatasync(2)`. Once the journal
//! reaches [`DEFAULT_JOURNAL_COMPACT_OPS`] operations or
//! [`DEFAULT_JOURNAL_COMPACT_BYTES`] bytes, [`LeaseStore::append_op`] compacts
//! the live lease table into a fresh atomic `state/leases` snapshot and unlinks
//! the old journal.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RawDir, fdatasync, fsync, ftruncate, mkdirat, openat, renameat,
    unlinkat,
};
use rustix::io::Errno;
use terrane_cbor::{CborValue, decode, encode};
use terrane_core::base::Digest;
use terrane_host_model::cache::Lease;
use terrane_host_model::seal::Dir;

use crate::error::CacheDaemonError;

const LEASE_SCHEMA_VERSION_LEGACY: u64 = 1;
const LEASE_SCHEMA_VERSION_V2: u64 = 2;
const LEASE_SCHEMA_VERSION: u64 = 3;
const LEASE_FILE_NAME: &str = "leases";
const LEASE_JOURNAL_FILE_NAME: &str = "leases.journal";
const JOURNAL_MAGIC: &[u8; 8] = b"TRNLJRNL";
const JOURNAL_VERSION: u32 = 1;
const JOURNAL_OP_ACQUIRE: u64 = 1;
const JOURNAL_OP_RENEW: u64 = 2;
const JOURNAL_OP_RELEASE: u64 = 3;
const PROC_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const DIR_READ_BUF_LEN: usize = 8 * 1024;

/// Default number of journaled lease mutations before automatic snapshot
/// compaction into `state/leases`.
pub const DEFAULT_JOURNAL_COMPACT_OPS: usize = 256;

/// Default journal byte size before automatic snapshot compaction (4 MiB).
pub const DEFAULT_JOURNAL_COMPACT_BYTES: u64 = 4 * 1024 * 1024;

/// Reads the current Linux kernel boot UUID from
/// `/proc/sys/kernel/random/boot_id`.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] if `/proc/sys/kernel/random/boot_id`
/// cannot be read or is empty.
pub fn read_host_boot_id() -> Result<String, CacheDaemonError> {
    let raw = fs::read_to_string(PROC_BOOT_ID_PATH).map_err(|source| CacheDaemonError::Io {
        operation: "read /proc/sys/kernel/random/boot_id",
        source,
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CacheDaemonError::Io {
            operation: "read /proc/sys/kernel/random/boot_id",
            source: std::io::Error::other("kernel boot_id is empty"),
        });
    }
    Ok(trimmed.to_owned())
}

/// A persisted lease paired with its optional owning peer UID (`SO_PEERCRED`).
pub type OwnedLease = (Lease<Digest>, Option<u32>);

/// Incremental lease mutation appended to `state/leases.journal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseJournalOp {
    /// Records creation of a new live lease.
    Acquire {
        /// Unique lease identifier.
        id: u64,
        /// Initial pinned content keys.
        keys: Vec<Digest>,
        /// Expiration timestamp (`CLOCK_BOOTTIME` seconds).
        expiry: u64,
        /// Owning peer UID (`SO_PEERCRED`).
        owner_uid: Option<u32>,
    },
    /// Records renewal/extension/replacement of an existing lease's keys/expiry.
    Renew {
        /// Existing lease identifier.
        id: u64,
        /// Delta keys (when `replace_keys == false`) or complete replacement key set.
        keys: Vec<Digest>,
        /// Updated expiration timestamp (`CLOCK_BOOTTIME` seconds).
        expiry: u64,
        /// Whether `keys` replaces rather than extends the prior key set.
        replace_keys: bool,
    },
    /// Records explicit release of a live lease into its grace window.
    Release {
        /// Released lease identifier.
        id: u64,
        /// Grace expiration timestamp (`CLOCK_BOOTTIME` seconds).
        grace_expiry: u64,
    },
}

#[derive(Debug, Default)]
struct JournalState {
    file: Option<File>,
    base_hash: [u8; 32],
    ops: usize,
    bytes: u64,
}

/// Atomic durable store with incremental append-only journaling for the host
/// cache lease table (`state/leases` + `state/leases.journal`).
#[derive(Debug)]
pub struct LeaseStore {
    state_dir: OwnedFd,
    boot_id: String,
    temp_seq: AtomicU64,
    compact_ops: usize,
    compact_bytes: u64,
    journal: Mutex<JournalState>,
}

impl LeaseStore {
    /// Opens (creating if needed) the `state/` directory under `root`,
    /// anchoring leases to the live kernel boot ID from
    /// `/proc/sys/kernel/random/boot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if the boot ID cannot be read or
    /// `state/` cannot be opened.
    pub fn open(root: &Path) -> Result<Self, CacheDaemonError> {
        let boot_id = read_host_boot_id()?;
        Self::open_with_boot_id(root, boot_id)
    }

    /// Opens `state/` under `root` anchored to an explicit `boot_id` (for
    /// deterministic reboot-handling tests).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if `state/` cannot be opened.
    pub fn open_with_boot_id(root: &Path, boot_id: String) -> Result<Self, CacheDaemonError> {
        Self::open_with_compaction_thresholds(
            root,
            boot_id,
            DEFAULT_JOURNAL_COMPACT_OPS,
            DEFAULT_JOURNAL_COMPACT_BYTES,
        )
    }

    /// Opens `state/` under `root` with custom compaction thresholds (useful
    /// for deterministic compaction and crash-recovery tests).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if `state/` cannot be opened.
    pub fn open_with_compaction_thresholds(
        root: &Path,
        boot_id: String,
        compact_ops: usize,
        compact_bytes: u64,
    ) -> Result<Self, CacheDaemonError> {
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root_fd =
            openat(CWD, root, dir_flags, Mode::empty()).map_err(|errno| CacheDaemonError::Io {
                operation: "open cache root for lease store",
                source: errno.into(),
            })?;
        match mkdirat(&root_fd, Dir::State.name(), Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "create state directory",
                    source: errno.into(),
                });
            }
        }
        let state_dir =
            openat(&root_fd, Dir::State.name(), dir_flags, Mode::empty()).map_err(|errno| {
                CacheDaemonError::Io {
                    operation: "open state directory",
                    source: errno.into(),
                }
            })?;
        Ok(Self {
            state_dir,
            boot_id,
            temp_seq: AtomicU64::new(1),
            compact_ops: compact_ops.max(1),
            compact_bytes: compact_bytes.max(1),
            journal: Mutex::new(JournalState::default()),
        })
    }

    /// Returns the boot ID this store anchors persisted leases to.
    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Unlinks any stale `leases.*.tmp` temporary files left behind in `state/`
    /// by a prior crash and fsyncs `state/` if any were removed.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if directory traversal or fsync fails.
    pub fn sweep_stale_temps(&self) -> Result<(), CacheDaemonError> {
        let iter_fd = openat(
            self.state_dir.as_fd(),
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| CacheDaemonError::Io {
            operation: "open state directory for temp sweep",
            source: errno.into(),
        })?;

        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); DIR_READ_BUF_LEN];
        let mut raw_dir = RawDir::new(&iter_fd, &mut buf);
        let mut stale_names: Vec<Vec<u8>> = Vec::new();
        while let Some(entry_res) = raw_dir.next() {
            let entry = entry_res.map_err(|errno| CacheDaemonError::Io {
                operation: "read state directory entries",
                source: errno.into(),
            })?;
            let raw_name = entry.file_name().to_bytes();
            if let Ok(name) = std::str::from_utf8(raw_name)
                && name.starts_with("leases.")
                && name.ends_with(".tmp")
            {
                stale_names.push(raw_name.to_vec());
            }
        }

        if !stale_names.is_empty() {
            for raw_name in &stale_names {
                let _ = unlinkat(
                    self.state_dir.as_fd(),
                    OsStr::from_bytes(raw_name),
                    AtFlags::empty(),
                );
            }
            fsync(self.state_dir.as_fd()).map_err(|errno| CacheDaemonError::Io {
                operation: "fsync state directory after temp sweep",
                source: errno.into(),
            })?;
        }
        Ok(())
    }

    /// Loads the durable lease table from `state/leases` plus any matching
    /// `state/leases.journal`, sweeping stale `leases.*.tmp` files first and
    /// returning an empty vector if no lease state exists yet or if persisted
    /// leases belong to a different kernel boot.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`], [`CacheDaemonError::Cbor`], or
    /// [`CacheDaemonError::IntegrityFailed`] if the snapshot exists but is
    /// unreadable or malformed.
    pub fn load(&self) -> Result<Vec<Lease<Digest>>, CacheDaemonError> {
        Ok(self
            .load_with_owners()?
            .into_iter()
            .map(|(lease, _)| lease)
            .collect())
    }

    /// Loads the durable lease table together with per-lease `owner_uid`
    /// metadata from `state/leases` and replays any valid frames from
    /// `state/leases.journal`.
    ///
    /// Truncates any torn tail frame in `state/leases.journal` and discards
    /// journals anchored to a previous host boot or superseded base snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`], [`CacheDaemonError::Cbor`], or
    /// [`CacheDaemonError::IntegrityFailed`] if sweeping, reading, or decoding
    /// the base snapshot fails.
    pub fn load_with_owners(&self) -> Result<Vec<OwnedLease>, CacheDaemonError> {
        self.sweep_stale_temps()?;

        let (base_hash, base_leases) = match openat(
            self.state_dir.as_fd(),
            LEASE_FILE_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let mut file = File::from(fd);
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .map_err(|source| CacheDaemonError::Io {
                        operation: "read state/leases",
                        source,
                    })?;
                let hash = *blake3::hash(&bytes).as_bytes();
                let (stored_boot_id, leases) = decode_leases(&bytes)?;
                match stored_boot_id {
                    Some(ref bid) if bid == &self.boot_id => (hash, leases),
                    Some(old_bid) => {
                        tracing::info!(
                            previous_boot_id = %old_bid,
                            current_boot_id = %self.boot_id,
                            discarded = leases.len(),
                            "discarding state/leases from prior host boot"
                        );
                        let _ = unlinkat(
                            self.state_dir.as_fd(),
                            LEASE_JOURNAL_FILE_NAME,
                            AtFlags::empty(),
                        );
                        self.reset_journal_state([0u8; 32]);
                        return Ok(Vec::new());
                    }
                    None => {
                        tracing::warn!(
                            current_boot_id = %self.boot_id,
                            discarded = leases.len(),
                            "discarding legacy v1/v2 state/leases lacking boot_id or owner_uid"
                        );
                        let _ = unlinkat(
                            self.state_dir.as_fd(),
                            LEASE_JOURNAL_FILE_NAME,
                            AtFlags::empty(),
                        );
                        self.reset_journal_state([0u8; 32]);
                        return Ok(Vec::new());
                    }
                }
            }
            Err(Errno::NOENT) => ([0u8; 32], Vec::new()),
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "open state/leases",
                    source: errno.into(),
                });
            }
        };

        let mut table: BTreeMap<u64, OwnedLease> = BTreeMap::new();
        for (lease, owner) in base_leases {
            table.insert(lease.id, (lease, owner));
        }

        let (replayed_ops, valid_bytes) = self.replay_journal_if_present(base_hash, &mut table)?;
        if let Ok(mut guard) = self.journal.lock() {
            guard.file = None;
            guard.base_hash = base_hash;
            guard.ops = replayed_ops;
            guard.bytes = valid_bytes;
        }

        Ok(table.into_values().collect())
    }

    /// Appends one incremental lease operation to `state/leases.journal` with
    /// a single `fdatasync(2)`, automatically compacting into a fresh
    /// `state/leases` snapshot once journal thresholds are reached.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if encoding, appending, syncing, or
    /// compacting fails.
    pub fn append_op<F>(
        &self,
        op: &LeaseJournalOp,
        snapshot_for_compaction: F,
    ) -> Result<(), CacheDaemonError>
    where
        F: FnOnce() -> Vec<OwnedLease>,
    {
        let frame = encode_journal_frame(op)?;
        let should_compact = {
            let guard = self.journal.lock().map_err(|_| CacheDaemonError::Io {
                operation: "lock lease journal state",
                source: std::io::Error::other("lease journal mutex poisoned"),
            })?;
            guard.ops >= self.compact_ops
                || guard.bytes.saturating_add(frame.len() as u64) >= self.compact_bytes
        };

        if should_compact {
            let snapshot = snapshot_for_compaction();
            return self.save_with_owners(&snapshot);
        }

        let mut guard = self.journal.lock().map_err(|_| CacheDaemonError::Io {
            operation: "lock lease journal state",
            source: std::io::Error::other("lease journal mutex poisoned"),
        })?;

        if guard.file.is_none() {
            let (file, initial_bytes) = self.open_or_create_journal_locked(guard.base_hash)?;
            guard.file = Some(file);
            guard.bytes = initial_bytes;
        }

        let Some(ref mut file) = guard.file else {
            return Err(CacheDaemonError::Io {
                operation: "open lease journal file",
                source: std::io::Error::other("journal handle unavailable"),
            });
        };
        file.write_all(&frame)
            .map_err(|source| CacheDaemonError::Io {
                operation: "append lease journal frame",
                source,
            })?;
        fdatasync(file).map_err(|errno| CacheDaemonError::Io {
            operation: "fdatasync lease journal",
            source: errno.into(),
        })?;
        guard.ops = guard.ops.saturating_add(1);
        guard.bytes = guard.bytes.saturating_add(frame.len() as u64);
        Ok(())
    }

    /// Atomically persists `leases` anchored to `self.boot_id` into
    /// `state/leases` (`temp` + `fsync` + `rename` + `fsync(state/)`), assigning
    /// root UID `0` as the explicit owner, and removes any superseded journal.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if CBOR encoding, writing, fsyncing, or
    /// renaming fails.
    pub fn save(&self, leases: &[Lease<Digest>]) -> Result<(), CacheDaemonError> {
        let pairs: Vec<OwnedLease> = leases.iter().cloned().map(|l| (l, Some(0))).collect();
        self.save_with_owners(&pairs)
    }

    /// Atomically persists `(lease, owner_uid)` records anchored to
    /// `self.boot_id` into `state/leases` and clears `state/leases.journal`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if CBOR encoding, writing, fsyncing, or
    /// renaming fails.
    pub fn save_with_owners(&self, leases: &[OwnedLease]) -> Result<(), CacheDaemonError> {
        let encoded = encode_leases(&self.boot_id, leases)?;
        let new_hash = *blake3::hash(&encoded).as_bytes();
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("leases.{}.{seq:016x}.tmp", std::process::id());

        let fd = openat(
            self.state_dir.as_fd(),
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|errno| CacheDaemonError::Io {
            operation: "create temporary leases file",
            source: errno.into(),
        })?;

        let write_result = (|| -> Result<(), CacheDaemonError> {
            let mut file = File::from(fd);
            file.write_all(&encoded)
                .map_err(|source| CacheDaemonError::Io {
                    operation: "write temporary leases file",
                    source,
                })?;
            fsync(&file).map_err(|errno| CacheDaemonError::Io {
                operation: "fsync temporary leases file",
                source: errno.into(),
            })?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = unlinkat(self.state_dir.as_fd(), &tmp_name, AtFlags::empty());
            return Err(err);
        }

        if let Err(errno) = renameat(
            self.state_dir.as_fd(),
            &tmp_name,
            self.state_dir.as_fd(),
            LEASE_FILE_NAME,
        ) {
            let _ = unlinkat(self.state_dir.as_fd(), &tmp_name, AtFlags::empty());
            return Err(CacheDaemonError::Io {
                operation: "rename temporary leases file over state/leases",
                source: errno.into(),
            });
        }

        // Unlink any superseded journal now that the new snapshot is live.
        let _ = unlinkat(
            self.state_dir.as_fd(),
            LEASE_JOURNAL_FILE_NAME,
            AtFlags::empty(),
        );
        fsync(self.state_dir.as_fd()).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync state directory",
            source: errno.into(),
        })?;

        self.reset_journal_state(new_hash);
        Ok(())
    }

    fn reset_journal_state(&self, base_hash: [u8; 32]) {
        if let Ok(mut guard) = self.journal.lock() {
            guard.file = None;
            guard.base_hash = base_hash;
            guard.ops = 0;
            guard.bytes = 0;
        }
    }

    fn open_or_create_journal_locked(
        &self,
        base_hash: [u8; 32],
    ) -> Result<(File, u64), CacheDaemonError> {
        // Try opening an existing journal first (e.g. immediately after crash recovery).
        match openat(
            self.state_dir.as_fd(),
            LEASE_JOURNAL_FILE_NAME,
            OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let mut file = File::from(fd);
                let len = file
                    .seek(SeekFrom::End(0))
                    .map_err(|source| CacheDaemonError::Io {
                        operation: "seek end of existing lease journal",
                        source,
                    })?;
                if len > 0 {
                    return Ok((file, len));
                }
                // Empty journal file: rewrite header cleanly.
                let header = encode_journal_header(&self.boot_id, base_hash)?;
                file.write_all(&header)
                    .map_err(|source| CacheDaemonError::Io {
                        operation: "write lease journal header",
                        source,
                    })?;
                fdatasync(&file).map_err(|errno| CacheDaemonError::Io {
                    operation: "fdatasync lease journal header",
                    source: errno.into(),
                })?;
                return Ok((file, header.len() as u64));
            }
            Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "open existing lease journal",
                    source: errno.into(),
                });
            }
        }

        let fd = openat(
            self.state_dir.as_fd(),
            LEASE_JOURNAL_FILE_NAME,
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::APPEND
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|errno| CacheDaemonError::Io {
            operation: "create lease journal",
            source: errno.into(),
        })?;
        let mut file = File::from(fd);
        let header = encode_journal_header(&self.boot_id, base_hash)?;
        file.write_all(&header)
            .map_err(|source| CacheDaemonError::Io {
                operation: "write lease journal header",
                source,
            })?;
        fsync(&file).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync new lease journal header",
            source: errno.into(),
        })?;
        fsync(self.state_dir.as_fd()).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync state directory for new lease journal",
            source: errno.into(),
        })?;
        Ok((file, header.len() as u64))
    }

    fn replay_journal_if_present(
        &self,
        expected_base_hash: [u8; 32],
        table: &mut BTreeMap<u64, OwnedLease>,
    ) -> Result<(usize, u64), CacheDaemonError> {
        let fd = match openat(
            self.state_dir.as_fd(),
            LEASE_JOURNAL_FILE_NAME,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok((0, 0)),
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "open state/leases.journal",
                    source: errno.into(),
                });
            }
        };

        let mut file = File::from(fd);
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .map_err(|source| CacheDaemonError::Io {
                operation: "read state/leases.journal",
                source,
            })?;

        let Some((header_boot_id, header_base_hash, header_len)) = decode_journal_header(&raw)
        else {
            tracing::warn!("discarding corrupt or incomplete state/leases.journal header");
            drop(file);
            let _ = unlinkat(
                self.state_dir.as_fd(),
                LEASE_JOURNAL_FILE_NAME,
                AtFlags::empty(),
            );
            return Ok((0, 0));
        };

        if header_boot_id != self.boot_id || header_base_hash != expected_base_hash {
            tracing::info!(
                journal_boot_id = %header_boot_id,
                current_boot_id = %self.boot_id,
                "discarding stale state/leases.journal from prior boot or superseded snapshot"
            );
            drop(file);
            let _ = unlinkat(
                self.state_dir.as_fd(),
                LEASE_JOURNAL_FILE_NAME,
                AtFlags::empty(),
            );
            return Ok((0, 0));
        }

        let mut offset = header_len;
        let mut replayed = 0usize;
        while offset < raw.len() {
            let Some((op, next_offset)) = decode_journal_frame(&raw, offset) else {
                tracing::warn!(
                    offset,
                    total_bytes = raw.len(),
                    "truncating torn tail in state/leases.journal during recovery"
                );
                let _ = ftruncate(&file, offset as u64);
                let _ = fdatasync(&file);
                break;
            };
            apply_journal_op(table, op);
            replayed += 1;
            offset = next_offset;
        }

        Ok((replayed, offset as u64))
    }
}

fn apply_journal_op(table: &mut BTreeMap<u64, OwnedLease>, op: LeaseJournalOp) {
    match op {
        LeaseJournalOp::Acquire {
            id,
            keys,
            expiry,
            owner_uid,
        } => {
            // Preserve fail-closed owner requirement matching v3 snapshot decoding.
            let Some(uid) = owner_uid else {
                return;
            };
            table.insert(
                id,
                (
                    Lease {
                        id,
                        keys,
                        expiry,
                        released: false,
                    },
                    Some(uid),
                ),
            );
        }
        LeaseJournalOp::Renew {
            id,
            keys,
            expiry,
            replace_keys,
        } => {
            if let Some((lease, _)) = table.get_mut(&id) {
                let mut set: BTreeSet<Digest> = if replace_keys {
                    BTreeSet::new()
                } else {
                    lease.keys.iter().copied().collect()
                };
                for key in keys {
                    set.insert(key);
                }
                lease.keys = set.into_iter().collect();
                lease.expiry = expiry;
            }
        }
        LeaseJournalOp::Release { id, grace_expiry } => {
            if let Some((lease, _)) = table.get_mut(&id) {
                lease.released = true;
                lease.expiry = grace_expiry;
            }
        }
    }
}

fn encode_journal_header(boot_id: &str, base_hash: [u8; 32]) -> Result<Vec<u8>, CacheDaemonError> {
    let bid_bytes = boot_id.as_bytes();
    let bid_len =
        u32::try_from(bid_bytes.len()).map_err(|_| CacheDaemonError::InvalidArgument {
            detail: "boot_id exceeds u32 length".to_owned(),
        })?;
    let mut out = Vec::with_capacity(8 + 4 + 32 + 4 + bid_bytes.len() + 32);
    out.extend_from_slice(JOURNAL_MAGIC);
    out.extend_from_slice(&JOURNAL_VERSION.to_le_bytes());
    out.extend_from_slice(&base_hash);
    out.extend_from_slice(&bid_len.to_le_bytes());
    out.extend_from_slice(bid_bytes);
    let mac = blake3::hash(&out);
    out.extend_from_slice(mac.as_bytes());
    Ok(out)
}

fn decode_journal_header(raw: &[u8]) -> Option<(String, [u8; 32], usize)> {
    // 8 (magic) + 4 (version) + 32 (base_hash) + 4 (boot_id_len) + 32 (mac) = 80 min.
    if raw.len() < 80 || &raw[0..8] != JOURNAL_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(raw[8..12].try_into().ok()?);
    if version != JOURNAL_VERSION {
        return None;
    }
    let mut base_hash = [0u8; 32];
    base_hash.copy_from_slice(&raw[12..44]);
    let bid_len = usize::try_from(u32::from_le_bytes(raw[44..48].try_into().ok()?)).ok()?;
    let body_end = 48usize.checked_add(bid_len)?;
    let total_len = body_end.checked_add(32)?;
    if raw.len() < total_len {
        return None;
    }
    let expected_mac = blake3::hash(&raw[..body_end]);
    if expected_mac.as_bytes() != &raw[body_end..total_len] {
        return None;
    }
    let boot_id = std::str::from_utf8(&raw[48..body_end]).ok()?.to_owned();
    Some((boot_id, base_hash, total_len))
}

fn encode_journal_frame(op: &LeaseJournalOp) -> Result<Vec<u8>, CacheDaemonError> {
    let val = match op {
        LeaseJournalOp::Acquire {
            id,
            keys,
            expiry,
            owner_uid,
        } => {
            let encoded_keys = keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            let owner_val = match owner_uid {
                Some(uid) => CborValue::Array(vec![CborValue::Uint(u64::from(*uid))]),
                None => CborValue::Array(Vec::new()),
            };
            CborValue::Array(vec![
                CborValue::Uint(JOURNAL_OP_ACQUIRE),
                CborValue::Uint(*id),
                CborValue::Array(encoded_keys),
                CborValue::Uint(*expiry),
                owner_val,
            ])
        }
        LeaseJournalOp::Renew {
            id,
            keys,
            expiry,
            replace_keys,
        } => {
            let encoded_keys = keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            CborValue::Array(vec![
                CborValue::Uint(JOURNAL_OP_RENEW),
                CborValue::Uint(*id),
                CborValue::Array(encoded_keys),
                CborValue::Uint(*expiry),
                CborValue::Uint(u64::from(*replace_keys)),
            ])
        }
        LeaseJournalOp::Release { id, grace_expiry } => CborValue::Array(vec![
            CborValue::Uint(JOURNAL_OP_RELEASE),
            CborValue::Uint(*id),
            CborValue::Uint(*grace_expiry),
        ]),
    };
    let payload = encode(&val)?;
    let len_u32 = u32::try_from(payload.len()).map_err(|_| CacheDaemonError::InvalidArgument {
        detail: "lease journal frame exceeds u32 length".to_owned(),
    })?;
    let checksum = blake3::hash(&payload);
    let mut frame = Vec::with_capacity(4 + 32 + payload.len());
    frame.extend_from_slice(&len_u32.to_le_bytes());
    frame.extend_from_slice(checksum.as_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn decode_journal_frame(raw: &[u8], offset: usize) -> Option<(LeaseJournalOp, usize)> {
    let hdr_end = offset.checked_add(36)?;
    if raw.len() < hdr_end {
        return None;
    }
    let payload_len =
        usize::try_from(u32::from_le_bytes(raw[offset..offset + 4].try_into().ok()?)).ok()?;
    let frame_end = hdr_end.checked_add(payload_len)?;
    if raw.len() < frame_end {
        return None;
    }
    let expected_hash = &raw[offset + 4..hdr_end];
    let payload = &raw[hdr_end..frame_end];
    if blake3::hash(payload).as_bytes() != expected_hash {
        return None;
    }

    let val = decode(payload).ok()?;
    let arr = val.as_array()?;
    let tag = arr.first()?.as_uint()?;
    let op = match tag {
        JOURNAL_OP_ACQUIRE => {
            if arr.len() != 5 {
                return None;
            }
            let id = arr[1].as_uint()?;
            let keys = decode_digest_array(&arr[2])?;
            let expiry = arr[3].as_uint()?;
            let owner_uid = match arr[4].as_array()? {
                [] => None,
                [v] => Some(u32::try_from(v.as_uint()?).ok()?),
                _ => return None,
            };
            LeaseJournalOp::Acquire {
                id,
                keys,
                expiry,
                owner_uid,
            }
        }
        JOURNAL_OP_RENEW => {
            if arr.len() != 5 {
                return None;
            }
            let id = arr[1].as_uint()?;
            let keys = decode_digest_array(&arr[2])?;
            let expiry = arr[3].as_uint()?;
            let replace_keys = match arr[4].as_uint()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            LeaseJournalOp::Renew {
                id,
                keys,
                expiry,
                replace_keys,
            }
        }
        JOURNAL_OP_RELEASE => {
            if arr.len() != 3 {
                return None;
            }
            let id = arr[1].as_uint()?;
            let grace_expiry = arr[2].as_uint()?;
            LeaseJournalOp::Release { id, grace_expiry }
        }
        _ => return None,
    };
    Some((op, frame_end))
}

fn decode_digest_array(val: &CborValue) -> Option<Vec<Digest>> {
    let raw_keys = val.as_array()?;
    let mut keys = Vec::with_capacity(raw_keys.len());
    for raw_key in raw_keys {
        let bytes = raw_key.as_bytes()?;
        keys.push(Digest::try_from(bytes).ok()?);
    }
    Some(keys)
}

fn encode_leases(boot_id: &str, leases: &[OwnedLease]) -> Result<Vec<u8>, CacheDaemonError> {
    let encoded_items = leases
        .iter()
        .map(|(lease, owner_uid)| {
            let keys = lease
                .keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            let owner_val = match owner_uid {
                Some(uid) => CborValue::Array(vec![CborValue::Uint(u64::from(*uid))]),
                None => CborValue::Array(Vec::new()),
            };
            CborValue::Array(vec![
                CborValue::Uint(lease.id),
                CborValue::Array(keys),
                CborValue::Uint(lease.expiry),
                CborValue::Uint(u64::from(lease.released)),
                owner_val,
            ])
        })
        .collect();
    let root = CborValue::Array(vec![
        CborValue::Uint(LEASE_SCHEMA_VERSION),
        CborValue::Text(boot_id.as_bytes().to_vec()),
        CborValue::Array(encoded_items),
    ]);
    Ok(encode(&root)?)
}

fn decode_leases(bytes: &[u8]) -> Result<(Option<String>, Vec<OwnedLease>), CacheDaemonError> {
    let value = decode(bytes)?;
    let top = value
        .as_array()
        .ok_or_else(|| CacheDaemonError::IntegrityFailed {
            detail: "state/leases root must be a CBOR array".to_owned(),
        })?;
    let version = top.first().and_then(CborValue::as_uint).ok_or_else(|| {
        CacheDaemonError::IntegrityFailed {
            detail: "state/leases missing schema version".to_owned(),
        }
    })?;
    let (boot_id, items_val) = match (version, top.len()) {
        (LEASE_SCHEMA_VERSION, 3) => {
            let bid = top[1].read_utf8_text().map(str::to_owned).map_err(|_| {
                CacheDaemonError::IntegrityFailed {
                    detail: "state/leases boot_id must be valid UTF-8 text".to_owned(),
                }
            })?;
            (Some(bid), &top[2])
        }
        (LEASE_SCHEMA_VERSION_V2, 3) => {
            // Legacy v2 lease records lacked owner_uid; discard fail-closed.
            return Ok((None, Vec::new()));
        }
        (LEASE_SCHEMA_VERSION_LEGACY, 2) => return Ok((None, Vec::new())),
        _ => {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: "unsupported state/leases schema version or shape".to_owned(),
            });
        }
    };
    let items = items_val
        .as_array()
        .ok_or_else(|| CacheDaemonError::IntegrityFailed {
            detail: "state/leases entries must be a CBOR array".to_owned(),
        })?;

    let expected_fields = 5;
    let mut leases = Vec::with_capacity(items.len());
    for item in items {
        let fields = item
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease record must be a CBOR array".to_owned(),
            })?;
        if fields.len() != expected_fields {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: format!("lease record must have exactly {expected_fields} fields"),
            });
        }
        let id = fields[0]
            .as_uint()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease id must be uint".to_owned(),
            })?;
        let raw_keys = fields[1]
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease keys must be array".to_owned(),
            })?;
        let mut keys = Vec::with_capacity(raw_keys.len());
        for raw_key in raw_keys {
            let key_bytes =
                raw_key
                    .as_bytes()
                    .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                        detail: "lease key must be bytes".to_owned(),
                    })?;
            let digest =
                Digest::try_from(key_bytes).map_err(|_| CacheDaemonError::IntegrityFailed {
                    detail: "lease key must be 32 bytes".to_owned(),
                })?;
            keys.push(digest);
        }
        let expiry = fields[2]
            .as_uint()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease expiry must be uint".to_owned(),
            })?;
        let released = match fields[3].as_uint() {
            Some(0) => false,
            Some(1) => true,
            _ => {
                return Err(CacheDaemonError::IntegrityFailed {
                    detail: "lease released flag must be 0 or 1".to_owned(),
                });
            }
        };
        let opt_arr = fields[4]
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease owner_uid must be a 0- or 1-element CBOR array".to_owned(),
            })?;
        let owner_uid = match opt_arr {
            // Drop legacy ownerless v3 records fail-closed instead of granting
            // wildcard access to every authorized reader UID.
            [] => continue,
            [val] => {
                let raw = val
                    .as_uint()
                    .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                        detail: "lease owner_uid element must be uint".to_owned(),
                    })?;
                let uid = u32::try_from(raw).map_err(|_| CacheDaemonError::IntegrityFailed {
                    detail: "lease owner_uid exceeds u32".to_owned(),
                })?;
                Some(uid)
            }
            _ => {
                return Err(CacheDaemonError::IntegrityFailed {
                    detail: "lease owner_uid must be a 0- or 1-element CBOR array".to_owned(),
                });
            }
        };
        leases.push((
            Lease {
                id,
                keys,
                expiry,
                released,
            },
            owner_uid,
        ));
    }
    Ok((boot_id, leases))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_store_round_trips_atomically_and_discards_prior_boot() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_boot_id(dir.path(), "boot-a".to_owned())
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert!(
            store
                .load()
                .unwrap_or_else(|e| panic!("load empty: {e}"))
                .is_empty()
        );

        let leases = vec![
            Lease {
                id: 1,
                keys: vec![Digest::new([0x11; 32]), Digest::new([0x22; 32])],
                expiry: 500,
                released: false,
            },
            Lease {
                id: 2,
                keys: vec![Digest::new([0x33; 32])],
                expiry: 250,
                released: true,
            },
        ];
        store.save(&leases).unwrap_or_else(|e| panic!("save: {e}"));
        let loaded = store.load().unwrap_or_else(|e| panic!("load: {e}"));
        assert_eq!(loaded, leases);

        // After host reboot (new kernel boot_id), stale CLOCK_BOOTTIME leases are discarded.
        let after_reboot = LeaseStore::open_with_boot_id(dir.path(), "boot-b".to_owned())
            .unwrap_or_else(|e| panic!("open after reboot: {e}"));
        let reloaded = after_reboot
            .load()
            .unwrap_or_else(|e| panic!("load after reboot: {e}"));
        assert!(reloaded.is_empty());
    }

    #[test]
    fn lease_store_sweeps_stale_tmp_files_and_persists_owner_uid() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_boot_id(dir.path(), "boot-x".to_owned())
            .unwrap_or_else(|e| panic!("open: {e}"));
        let stale_tmp = dir.path().join("state/leases.9999.0000000000000001.tmp");
        assert!(fs::write(&stale_tmp, b"partial-write").is_ok());
        assert!(stale_tmp.exists());

        let owned = vec![(
            Lease {
                id: 7,
                keys: vec![Digest::new([0x44; 32])],
                expiry: 900,
                released: false,
            },
            Some(1000u32),
        )];
        store
            .save_with_owners(&owned)
            .unwrap_or_else(|e| panic!("save_with_owners: {e}"));

        let loaded = store
            .load_with_owners()
            .unwrap_or_else(|e| panic!("load_with_owners: {e}"));
        assert_eq!(loaded, owned);
        assert!(
            !stale_tmp.exists(),
            "stale leases.*.tmp must be swept on load"
        );
    }

    #[test]
    fn lease_store_discards_legacy_v2_and_ownerless_v3_records() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_boot_id(dir.path(), "boot-z".to_owned())
            .unwrap_or_else(|e| panic!("open: {e}"));

        // Legacy v2 file (no owner_uid field) must be discarded fail-closed.
        let v2 = CborValue::Array(vec![
            CborValue::Uint(LEASE_SCHEMA_VERSION_V2),
            CborValue::Text(b"boot-z".to_vec()),
            CborValue::Array(vec![CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Array(vec![CborValue::Bytes(vec![0x55; 32])]),
                CborValue::Uint(999),
                CborValue::Uint(0),
            ])]),
        ]);
        let v2_bytes = encode(&v2).unwrap_or_else(|e| panic!("encode v2: {e}"));
        fs::write(dir.path().join("state/leases"), v2_bytes)
            .unwrap_or_else(|e| panic!("write v2: {e}"));
        assert!(
            store
                .load_with_owners()
                .unwrap_or_else(|e| panic!("load v2: {e}"))
                .is_empty()
        );

        // v3 file containing one ownerless record and one owned record keeps
        // only the owned record.
        let owned = vec![
            (
                Lease {
                    id: 10,
                    keys: vec![Digest::new([0x66; 32])],
                    expiry: 500,
                    released: false,
                },
                None,
            ),
            (
                Lease {
                    id: 11,
                    keys: vec![Digest::new([0x77; 32])],
                    expiry: 500,
                    released: false,
                },
                Some(424u32),
            ),
        ];
        store
            .save_with_owners(&owned)
            .unwrap_or_else(|e| panic!("save mixed: {e}"));
        let loaded = store
            .load_with_owners()
            .unwrap_or_else(|e| panic!("load mixed: {e}"));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0.id, 11);
        assert_eq!(loaded[0].1, Some(424));
    }

    #[test]
    fn journal_appends_replays_recovers_torn_tail_and_compacts() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_compaction_thresholds(
            dir.path(),
            "boot-j".to_owned(),
            3,
            1024 * 1024,
        )
        .unwrap_or_else(|e| panic!("open: {e}"));

        let k1 = Digest::new([0x11; 32]);
        let k2 = Digest::new([0x22; 32]);
        let op1 = LeaseJournalOp::Acquire {
            id: 1,
            keys: vec![k1],
            expiry: 100,
            owner_uid: Some(424),
        };
        store
            .append_op(&op1, Vec::new)
            .unwrap_or_else(|e| panic!("append acquire: {e}"));

        let op2 = LeaseJournalOp::Renew {
            id: 1,
            keys: vec![k2],
            expiry: 200,
            replace_keys: false,
        };
        store
            .append_op(&op2, Vec::new)
            .unwrap_or_else(|e| panic!("append renew: {e}"));

        let op3 = LeaseJournalOp::Release {
            id: 1,
            grace_expiry: 230,
        };
        store
            .append_op(&op3, Vec::new)
            .unwrap_or_else(|e| panic!("append release: {e}"));

        // Append torn trailing bytes to simulate a crash mid-frame.
        let journal_path = dir.path().join("state/leases.journal");
        assert!(journal_path.exists());
        let mut jf = fs::OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .unwrap_or_else(|e| panic!("open journal: {e}"));
        jf.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x01])
            .unwrap_or_else(|e| panic!("write torn tail: {e}"));
        drop(jf);

        // Re-open and replay: all 3 valid frames survive, torn tail is truncated.
        let recovered = LeaseStore::open_with_compaction_thresholds(
            dir.path(),
            "boot-j".to_owned(),
            3,
            1024 * 1024,
        )
        .unwrap_or_else(|e| panic!("reopen: {e}"));
        let loaded = recovered
            .load_with_owners()
            .unwrap_or_else(|e| panic!("load: {e}"));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0.id, 1);
        assert_eq!(loaded[0].0.keys, vec![k1, k2]);
        assert_eq!(loaded[0].0.expiry, 230);
        assert!(loaded[0].0.released);
        assert_eq!(loaded[0].1, Some(424));

        // 4th op hits compact_ops == 3 and compacts into state/leases, removing journal.
        let op4 = LeaseJournalOp::Acquire {
            id: 2,
            keys: vec![k2],
            expiry: 500,
            owner_uid: Some(424),
        };
        let compacted_snapshot = vec![
            loaded[0].clone(),
            (
                Lease {
                    id: 2,
                    keys: vec![k2],
                    expiry: 500,
                    released: false,
                },
                Some(424),
            ),
        ];
        recovered
            .append_op(&op4, || compacted_snapshot.clone())
            .unwrap_or_else(|e| panic!("compact op4: {e}"));
        assert!(
            !journal_path.exists(),
            "compaction must unlink superseded leases.journal"
        );
        let after_compact = recovered
            .load_with_owners()
            .unwrap_or_else(|e| panic!("load compacted: {e}"));
        assert_eq!(after_compact, compacted_snapshot);

        // New boot discards both snapshot and any journal.
        let new_boot = LeaseStore::open_with_boot_id(dir.path(), "boot-next".to_owned())
            .unwrap_or_else(|e| panic!("new boot: {e}"));
        assert!(
            new_boot
                .load_with_owners()
                .unwrap_or_else(|e| panic!("load new boot: {e}"))
                .is_empty()
        );
    }
}
