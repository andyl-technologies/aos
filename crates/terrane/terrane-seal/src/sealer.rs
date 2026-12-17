//! Pinned `*at` directory descriptors and the 9-step sealing & startup-recovery
//! engine (`Terrane.Host.Seal`, `Terrane.Host.Recover`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, RwLock};

use aos_linux_fsverity::{FsVerityConfig, enable_verity, is_verity_enabled, measure_verity};
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RawDir, fchmod, fstat, fsync, linkat, mkdirat, openat,
    renameat, unlinkat,
};
use rustix::io::Errno;
use terrane_core::base::Digest;
use terrane_core::ident::{FILE_DOMAIN, hex_decode, hex_encode, sha256_hash};
use terrane_host_ipc::RecoveredEntry;
use terrane_host_model::recover::{Reason, valid_sealed_hex};
use terrane_host_model::seal::{Dir, SEALED_DIR_MODE, SEALED_MODE, STAGING_DIR_MODE, STAGING_MODE};

use crate::error::SealError;

const COPY_BUF_LEN: usize = 64 * 1024;
const DIR_READ_BUF_LEN: usize = 8 * 1024;
/// Maximum number of entries returned in a single `SyncRecoverPage` response so
/// each canonical CBOR frame stays well below the 1 MiB IPC frame limit.
pub const MAX_RECOVER_PAGE_LIMIT: u32 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerityMode {
    /// Production mode: ALWAYS invokes kernel `FS_IOC_ENABLE_VERITY`,
    /// `FS_IOC_MEASURE_VERITY`, and `FS_IOC_GETFLAGS` (`FS_VERITY_FL`).
    Enforced,
    /// Test-only mode for non-verity filesystems (such as tmpfs in unit tests):
    /// executes every staging, copy, close, reopen+inode check, chmod, fsync,
    /// BLAKE3 read-back measurement, linkat, dir fsync, and unlink step, while
    /// substituting a deterministic SHA-256 digest for the kernel verity ioctl.
    SimulatedForTests,
}

/// Result of one successful 9-step seal operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealOutcome {
    /// Kernel SHA-256 fs-verity digest of the sealed file.
    pub verity_sha256: [u8; 32],
    /// On-disk allocated byte count (in 512-byte `st_blocks` units, or logical
    /// size when the filesystem reports 0 blocks).
    pub allocated_bytes: u64,
}

/// One entry removed during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedItem {
    /// Directory the entry was removed from (`"staging"`, `"pending"`, or `"sealed"`).
    pub from: &'static str,
    /// Entry filename.
    pub name: String,
    /// Classification of why recovery unlinked the entry.
    pub reason: Reason,
}

/// Summary returned by [`Sealer::recover_on_startup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Surviving sealed entries, sorted deterministically by content id.
    pub entries: Vec<RecoveredEntry>,
    /// Entries unlinked during recovery.
    pub removed: Vec<RemovedItem>,
}

/// Pinned directory descriptors owned by `terrane-seal`.
///
/// Holds open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` descriptors for `staging/`,
/// `sealed/`, all 256 fan-out subdirectories `sealed/00`..`sealed/ff`, and
/// `pending/`. Every filesystem mutation operates strictly relative to these
/// descriptors (`*at` syscalls), eliminating path-traversal and symlink races.
#[derive(Debug)]
pub struct SealerDir {
    staging_fd: OwnedFd,
    sealed_fd: OwnedFd,
    sealed_buckets: [OwnedFd; 256],
    pending_fd: OwnedFd,
}

impl SealerDir {
    /// Opens (and creates if missing) the sealer-owned directories under `root`
    /// and pins their descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] if any directory cannot be created or opened.
    pub fn open(root: &Path) -> Result<Self, SealError> {
        Self::open_with_mode_policy(root, true)
    }

    fn open_with_mode_policy(root: &Path, enforce_setgid: bool) -> Result<Self, SealError> {
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root_fd =
            openat(CWD, root, dir_flags, Mode::empty()).map_err(|errno| SealError::Io {
                operation: "open cache root",
                source: errno.into(),
            })?;

        // On Linux, `linkat(2)` links an existing inode without modifying its
        // `st_gid`. `staging/` MUST therefore carry mode `0o2700` (setgid) and
        // group `terrane-cache` (configured by `setup_domain_cache_root`) so
        // staged files inherit group `terrane-cache` at creation time before
        // `linkat` into `sealed/<aa>/<hex>`.
        let staging_fd = open_or_create_dir(
            root_fd.as_fd(),
            Dir::Staging.name(),
            Mode::from_raw_mode(STAGING_DIR_MODE),
            enforce_setgid,
        )?;
        let pending_fd = open_or_create_dir(
            root_fd.as_fd(),
            Dir::Pending.name(),
            Mode::from_raw_mode(0o700),
            enforce_setgid,
        )?;
        let sealed_fd = open_or_create_dir(
            root_fd.as_fd(),
            Dir::Sealed.name(),
            Mode::from_raw_mode(SEALED_DIR_MODE),
            enforce_setgid,
        )?;

        let mut buckets = Vec::with_capacity(256);
        for byte in 0u8..=255 {
            let name = format!("{byte:02x}");
            let bucket_fd = open_or_create_dir(
                sealed_fd.as_fd(),
                &name,
                Mode::from_raw_mode(SEALED_DIR_MODE),
                enforce_setgid,
            )?;
            buckets.push(bucket_fd);
        }
        let sealed_buckets: [OwnedFd; 256] = buckets.try_into().map_err(|_| SealError::Io {
            operation: "initialize 256 sealed fan-out buckets",
            source: io::Error::other("unexpected bucket count"),
        })?;

        Ok(Self {
            staging_fd,
            sealed_fd,
            sealed_buckets,
            pending_fd,
        })
    }

    /// Returns the pinned `staging/` directory descriptor.
    #[must_use]
    pub fn staging_fd(&self) -> BorrowedFd<'_> {
        self.staging_fd.as_fd()
    }

    /// Returns the pinned `sealed/` directory descriptor.
    #[must_use]
    pub fn sealed_fd(&self) -> BorrowedFd<'_> {
        self.sealed_fd.as_fd()
    }

    /// Returns the pinned `pending/` directory descriptor.
    #[must_use]
    pub fn pending_fd(&self) -> BorrowedFd<'_> {
        self.pending_fd.as_fd()
    }

    /// Returns the pinned `sealed/<aa>/` bucket descriptor for the first byte
    /// of a digest.
    #[must_use]
    pub fn bucket_fd(&self, first_byte: u8) -> BorrowedFd<'_> {
        self.sealed_buckets[usize::from(first_byte)].as_fd()
    }
}

fn open_or_create_dir(
    parent: BorrowedFd<'_>,
    name: &str,
    mode: Mode,
    enforce_setgid: bool,
) -> Result<OwnedFd, SealError> {
    match mkdirat(parent, name, mode) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(errno) => {
            return Err(SealError::Io {
                operation: "mkdirat sealer subdirectory",
                source: errno.into(),
            });
        }
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(parent, name, flags, Mode::empty()).map_err(|errno| SealError::Io {
        operation: "openat sealer subdirectory",
        source: errno.into(),
    })?;
    // Enforce explicit mode bits (including setgid 0o2700 on staging/ and
    // 0o2750 on sealed/ buckets) so process umask never strips them. Skip the
    // syscall when the directory already carries the exact target mode (as set
    // up by `terrane-cache-setup`). In single-user test sandboxes where the
    // user namespace rejects S_ISGID (`EPERM`), test mode falls back to the
    // non-setgid permission bits while production (`enforce_setgid = true`)
    // always fails closed.
    let st = fstat(&fd).map_err(|errno| SealError::Io {
        operation: "fstat sealer subdirectory",
        source: errno.into(),
    })?;
    if (st.st_mode & 0o7777) != mode.bits() {
        match fchmod(&fd, mode) {
            Ok(()) => {}
            Err(Errno::PERM) if !enforce_setgid && (mode.bits() & 0o2000) != 0 => {
                let fallback = Mode::from_raw_mode(mode.bits() & !0o2000);
                if (st.st_mode & 0o7777) != fallback.bits() {
                    fchmod(&fd, fallback).map_err(|errno| SealError::Io {
                        operation: "fchmod sealer subdirectory",
                        source: errno.into(),
                    })?;
                }
            }
            Err(errno) => {
                return Err(SealError::Io {
                    operation: "fchmod sealer subdirectory",
                    source: errno.into(),
                });
            }
        }
    }
    Ok(fd)
}

/// RAII cleanup guard ensuring any staging file is unlinked if an error occurs
/// before step 9 completes.
struct StagingGuard<'a> {
    staging_fd: BorrowedFd<'a>,
    name: String,
    armed: bool,
}

impl<'a> StagingGuard<'a> {
    fn new(staging_fd: BorrowedFd<'a>, name: String) -> Self {
        Self {
            staging_fd,
            name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat(self.staging_fd, &self.name, AtFlags::empty());
        }
    }
}

/// Per-digest serialization table preventing concurrent mutations of the same
/// sealed or pending `file_id` while allowing distinct files to seal in
/// parallel across worker threads.
#[derive(Debug, Default)]
struct DigestLockTable {
    active: Mutex<BTreeSet<Digest>>,
    ready: Condvar,
}

struct DigestLockGuard<'a> {
    table: &'a DigestLockTable,
    id: Digest,
}

impl DigestLockTable {
    fn acquire(&self, id: Digest) -> Result<DigestLockGuard<'_>, SealError> {
        let mut active = self.active.lock().map_err(|_| SealError::Io {
            operation: "lock per-digest serialization table",
            source: io::Error::other("per-digest serialization lock poisoned"),
        })?;
        while !active.insert(id) {
            active = self.ready.wait(active).map_err(|_| SealError::Io {
                operation: "wait for per-digest serialization lock",
                source: io::Error::other("per-digest serialization lock poisoned"),
            })?;
        }
        Ok(DigestLockGuard { table: self, id })
    }
}

impl Drop for DigestLockGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.table.active.lock() {
            active.remove(&self.id);
            self.table.ready.notify_all();
        }
    }
}

/// Synchronous file sealer executing the 9-step sealing procedure and startup
/// recovery over [`SealerDir`].
#[derive(Debug)]
pub struct Sealer {
    dirs: SealerDir,
    verity_mode: VerityMode,
    nonce_counter: AtomicU64,
    digest_locks: DigestLockTable,
    /// Reader/writer gate preventing live `SyncRecover`/`SyncRecoverPage`
    /// (`clean_transient_dirs`, exclusive write lock) from unlinking active
    /// `staging/` or `pending/` files while concurrent `seal`/`rename_to_pending`/
    /// `unlink_pending` calls (shared read locks) are in flight.
    recovery_gate: RwLock<()>,
}

impl Sealer {
    /// Opens a production [`Sealer`] under `root` with mandatory kernel
    /// fs-verity enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] if the sealer directory layout cannot be opened.
    pub fn open(root: &Path) -> Result<Self, SealError> {
        Ok(Self {
            dirs: SealerDir::open(root)?,
            verity_mode: VerityMode::Enforced,
            nonce_counter: AtomicU64::new(1),
            digest_locks: DigestLockTable::default(),
            recovery_gate: RwLock::new(()),
        })
    }

    /// Opens a [`Sealer`] for integration tests running on filesystems without
    /// Linux fs-verity (such as tmpfs).
    ///
    /// Production binaries MUST use [`Sealer::open`]. This constructor executes
    /// every staging, copy, close, reopen+inode check, chmod, fsync, BLAKE3
    /// measurement, hard-link, directory fsync, and unlink step, while
    /// bypassing only the kernel fs-verity ioctl.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] if the sealer directory layout cannot be opened.
    pub fn open_for_tests_without_kernel_verity(root: &Path) -> Result<Self, SealError> {
        Ok(Self {
            dirs: SealerDir::open_with_mode_policy(root, false)?,
            verity_mode: VerityMode::SimulatedForTests,
            nonce_counter: AtomicU64::new(1),
            digest_locks: DigestLockTable::default(),
            recovery_gate: RwLock::new(()),
        })
    }

    /// Returns a reference to the pinned [`SealerDir`].
    #[must_use]
    pub const fn dirs(&self) -> &SealerDir {
        &self.dirs
    }

    fn next_staging_name(&self) -> String {
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        format!("seal-{pid}-{seq:016x}")
    }

    /// Runs the exact 9-step sealing procedure (`Terrane.Host.Seal.procedure`).
    ///
    /// Copies strictly `claim_len` bytes from `source_fd` (refusing short EOF
    /// and oversized inputs), closes the writable descriptor, reopens read-only
    /// checking `(st_dev, st_ino)`, enables fs-verity, `fchmod(0o440)`,
    /// `fsync`, re-reads to verify BLAKE3 `file_id == claim_id`, `linkat`s into
    /// `sealed/<aa>/<hex>`, `fsync`s the bucket directory, and unlinks the
    /// staging file.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if any copy bound, identity check, fs-verity
    /// ioctl, content measurement, or filesystem operation fails.
    pub fn seal(
        &self,
        source_fd: BorrowedFd<'_>,
        claim_id: Digest,
        claim_len: u64,
    ) -> Result<SealOutcome, SealError> {
        let src_stat = fstat(source_fd).map_err(|errno| SealError::Io {
            operation: "fstat source descriptor",
            source: errno.into(),
        })?;
        if FileType::from_raw_mode(src_stat.st_mode) != FileType::RegularFile {
            return Err(SealError::InvalidRequest {
                detail: "source descriptor must be a regular file",
            });
        }

        // Hold a shared recovery gate across the entire staging/seal lifecycle
        // so live `SyncRecover`/`SyncRecoverPage` cannot unlink our active
        // staging file mid-seal.
        let _recovery_guard = self.recovery_gate.read().map_err(|_| SealError::Io {
            operation: "acquire shared recovery gate for seal",
            source: io::Error::other("sealer recovery gate poisoned"),
        })?;

        // Serialize concurrent seals/deletes targeting the same `claim_id` while
        // allowing distinct files to seal concurrently across worker threads.
        let _digest_guard = self.digest_locks.acquire(claim_id)?;

        let staging_name = self.next_staging_name();

        // Step 1: create fresh file in staging/ with mode STAGING_MODE (0o600).
        let write_fd = openat(
            self.dirs.staging_fd(),
            &staging_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(STAGING_MODE),
        )
        .map_err(|errno| SealError::Io {
            operation: "create staging file",
            source: errno.into(),
        })?;
        let mut guard = StagingGuard::new(self.dirs.staging_fd(), staging_name.clone());

        let created_stat = fstat(&write_fd).map_err(|errno| SealError::Io {
            operation: "fstat staging file",
            source: errno.into(),
        })?;

        // Step 2: copy strictly `claim_len` bytes from source_fd into our
        // private staging file while streaming BLAKE3 over the exact private
        // buffer written to disk. Reject short EOF, excess bytes, and claim
        // mismatches before enabling fs-verity or fsyncing.
        let compute_sim_verity = self.verity_mode == VerityMode::SimulatedForTests;
        let (measured_id, simulated_verity) = copy_exact_bounded_and_hash(
            source_fd,
            write_fd.as_fd(),
            claim_len,
            compute_sim_verity,
        )?;
        if measured_id != claim_id {
            return Err(SealError::ClaimMismatch);
        }

        // Step 3: close writable descriptor before enabling fs-verity.
        drop(write_fd);

        // Step 4: reopen O_RDONLY | O_NOFOLLOW, verify (st_dev, st_ino), enable fs-verity.
        let ro_fd = openat(
            self.dirs.staging_fd(),
            &staging_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| SealError::Io {
            operation: "reopen staging file read-only",
            source: errno.into(),
        })?;
        let reopened_stat = fstat(&ro_fd).map_err(|errno| SealError::Io {
            operation: "fstat reopened staging file",
            source: errno.into(),
        })?;
        if reopened_stat.st_dev != created_stat.st_dev
            || reopened_stat.st_ino != created_stat.st_ino
            || u64::try_from(reopened_stat.st_size).unwrap_or(u64::MAX) != claim_len
        {
            return Err(SealError::StagingIdentityChanged);
        }

        if self.verity_mode == VerityMode::Enforced {
            enable_verity(ro_fd.as_fd(), FsVerityConfig::default())?;
        }

        // Step 5: set mode SEALED_MODE (0o440).
        fchmod(&ro_fd, Mode::from_raw_mode(SEALED_MODE)).map_err(|errno| SealError::Io {
            operation: "fchmod sealed mode",
            source: errno.into(),
        })?;

        // Step 6: fsync the file before linking.
        fsync(&ro_fd).map_err(|errno| SealError::Io {
            operation: "fsync staging file",
            source: errno.into(),
        })?;

        // Step 7: re-read the finalized, fsynced, fs-verity-enabled inode to
        // verify BLAKE3 `file_id == claim_id` and `measured_len == claim_len`
        // (matching `Terrane.Host.Seal.procedure`), measure kernel fs-verity
        // digest, then hard-link into sealed/<aa>/<hex>.
        let (verified_id, verified_len, _) = measure_file_id(ro_fd.as_fd(), false)?;
        if verified_id != claim_id || verified_len != claim_len {
            return Err(SealError::ClaimMismatch);
        }

        let verity_sha256 = match self.verity_mode {
            VerityMode::Enforced => *measure_verity(ro_fd.as_fd())?.as_bytes(),
            VerityMode::SimulatedForTests => simulated_verity,
        };

        let final_stat = fstat(&ro_fd).map_err(|errno| SealError::Io {
            operation: "fstat finalized sealed file",
            source: errno.into(),
        })?;
        let allocated_bytes = stat_allocated_bytes(&final_stat);
        drop(ro_fd);

        let hex_id = hex_encode(claim_id.as_bytes());
        let bucket_fd = self.dirs.bucket_fd(claim_id.as_bytes()[0]);
        match linkat(
            self.dirs.staging_fd(),
            &staging_name,
            bucket_fd,
            &hex_id,
            AtFlags::empty(),
        ) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => {
                return Err(SealError::Io {
                    operation: "linkat sealed file",
                    source: errno.into(),
                });
            }
        }

        // Step 8: fsync sealed/<aa> directory BEFORE reporting success.
        fsync(bucket_fd).map_err(|errno| SealError::Io {
            operation: "fsync sealed bucket directory",
            source: errno.into(),
        })?;
        // Sealed entry is now durably committed in sealed/<aa>/<hex>.
        guard.disarm();

        // Step 9: unlink staging name. Failure here is non-fatal because the
        // sealed entry is already durable and startup recovery cleans staging/.
        if let Err(errno) = unlinkat(self.dirs.staging_fd(), &staging_name, AtFlags::empty()) {
            tracing::warn!(
                staging_name = %staging_name,
                error = %errno,
                "non-fatal failure unlinking staging file after durable seal commit"
            );
        }

        Ok(SealOutcome {
            verity_sha256,
            allocated_bytes,
        })
    }

    /// Atomically renames `sealed/<aa>/<hex>` to `pending/<hex>` and fsyncs
    /// both directories (`Terrane.Host.System.SealerVerb.renameToPending`).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::NotFound`] if the sealed entry does not exist, or
    /// [`SealError::Io`] on filesystem failure.
    pub fn rename_to_pending(&self, id: Digest) -> Result<(), SealError> {
        let _recovery_guard = self.recovery_gate.read().map_err(|_| SealError::Io {
            operation: "acquire shared recovery gate for rename_to_pending",
            source: io::Error::other("sealer recovery gate poisoned"),
        })?;
        let _digest_guard = self.digest_locks.acquire(id)?;
        let hex_id = hex_encode(id.as_bytes());
        let bucket_fd = self.dirs.bucket_fd(id.as_bytes()[0]);
        match renameat(bucket_fd, &hex_id, self.dirs.pending_fd(), &hex_id) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Err(SealError::NotFound),
            Err(errno) => {
                return Err(SealError::Io {
                    operation: "renameat sealed to pending",
                    source: errno.into(),
                });
            }
        }
        fsync(self.dirs.pending_fd()).map_err(|errno| SealError::Io {
            operation: "fsync pending directory",
            source: errno.into(),
        })?;
        fsync(bucket_fd).map_err(|errno| SealError::Io {
            operation: "fsync sealed bucket directory after rename",
            source: errno.into(),
        })?;
        Ok(())
    }

    /// Unlinks `pending/<hex>` and fsyncs `pending/`
    /// (`Terrane.Host.System.SealerVerb.unlinkPending`).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::NotFound`] if the pending entry does not exist, or
    /// [`SealError::Io`] on filesystem failure.
    pub fn unlink_pending(&self, id: Digest) -> Result<(), SealError> {
        let _recovery_guard = self.recovery_gate.read().map_err(|_| SealError::Io {
            operation: "acquire shared recovery gate for unlink_pending",
            source: io::Error::other("sealer recovery gate poisoned"),
        })?;
        let _digest_guard = self.digest_locks.acquire(id)?;
        let hex_id = hex_encode(id.as_bytes());
        match unlinkat(self.dirs.pending_fd(), &hex_id, AtFlags::empty()) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Err(SealError::NotFound),
            Err(errno) => {
                return Err(SealError::Io {
                    operation: "unlinkat pending file",
                    source: errno.into(),
                });
            }
        }
        fsync(self.dirs.pending_fd()).map_err(|errno| SealError::Io {
            operation: "fsync pending directory after unlink",
            source: errno.into(),
        })?;
        Ok(())
    }

    /// Runs startup recovery across `staging/`, `pending/`, and `sealed/`
    /// (`Terrane.Host.Recover.recoverFs` / `fullAuditFs`).
    ///
    /// - When `verify_full == false`, performs O(N) metadata verification
    ///   without reading or re-hashing sealed file bytes.
    /// - When `verify_full == true`, additionally streams every sealed file
    ///   and verifies its BLAKE3 `file_id` matches its filename.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] if directory traversal or fsync fails, or
    /// [`SealError::FsVerity`] if kernel verity inspection returns an
    /// unexpected I/O or permission error.
    pub fn recover_on_startup(&self, verify_full: bool) -> Result<RecoveryReport, SealError> {
        let mut removed = Vec::new();
        let mut entries = Vec::new();

        self.clean_transient_dirs(&mut removed)?;

        // 3. Validate all 256 sealed/<aa>/ fan-out buckets.
        for byte in 0u8..=255 {
            let expected_prefix = format!("{byte:02x}");
            let bucket_fd = self.dirs.bucket_fd(byte);
            let mut bucket_modified = false;

            for raw_name in list_dir_entries(bucket_fd)? {
                match self.inspect_sealed_entry(
                    bucket_fd,
                    &expected_prefix,
                    &raw_name,
                    verify_full,
                )? {
                    Ok(entry) => entries.push(entry),
                    Err(reason) => {
                        unlink_entry_any(bucket_fd, &raw_name)?;
                        bucket_modified = true;
                        removed.push(RemovedItem {
                            from: Dir::Sealed.name(),
                            name: String::from_utf8_lossy(&raw_name).into_owned(),
                            reason,
                        });
                    }
                }
            }

            if bucket_modified {
                fsync(bucket_fd).map_err(|errno| SealError::Io {
                    operation: "fsync sealed bucket after recovery",
                    source: errno.into(),
                })?;
            }
        }

        entries.sort_by_key(|e| e.id);
        Ok(RecoveryReport { entries, removed })
    }

    /// Runs paginated startup recovery returning at most `limit` surviving
    /// sealed entries strictly greater than `cursor` (64-hex lowercase digest).
    ///
    /// When `cursor` is `None`, cleans `staging/` and `pending/` before
    /// scanning `sealed/00..ff`. Returns `(entries, next_cursor)` where
    /// `next_cursor` is `None` once bucket `ff` has been completely audited.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidRequest`] if `cursor` is malformed,
    /// [`SealError::Io`] on filesystem failure, or [`SealError::FsVerity`] on
    /// unexpected kernel verity check failure.
    pub fn recover_page(
        &self,
        verify_full: bool,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<RecoveredEntry>, Option<String>), SealError> {
        let effective_limit = limit.clamp(1, MAX_RECOVER_PAGE_LIMIT) as usize;
        let mut removed = Vec::new();

        let (start_bucket, cursor_bytes): (u8, Option<&[u8]>) = match cursor {
            None => {
                self.clean_transient_dirs(&mut removed)?;
                (0u8, None)
            }
            Some(c) => {
                if !valid_sealed_hex(c) {
                    return Err(SealError::InvalidRequest {
                        detail: "SyncRecoverPage cursor must be 64 lowercase hex characters",
                    });
                }
                let raw = hex_decode(c).map_err(|_| SealError::InvalidRequest {
                    detail: "SyncRecoverPage cursor hex decode failed",
                })?;
                let first_byte = *raw.first().ok_or(SealError::InvalidRequest {
                    detail: "SyncRecoverPage cursor empty",
                })?;
                (first_byte, Some(c.as_bytes()))
            }
        };

        let mut entries = Vec::with_capacity(effective_limit.min(256));
        let mut next_cursor: Option<String> = None;

        'buckets: for byte in start_bucket..=255 {
            let expected_prefix = format!("{byte:02x}");
            let bucket_fd = self.dirs.bucket_fd(byte);
            let mut bucket_modified = false;

            for raw_name in list_dir_entries(bucket_fd)? {
                if let Some(cur) = cursor_bytes
                    && byte == start_bucket
                    && raw_name.as_slice() <= cur
                {
                    continue;
                }

                match self.inspect_sealed_entry(
                    bucket_fd,
                    &expected_prefix,
                    &raw_name,
                    verify_full,
                )? {
                    Ok(entry) => {
                        let entry_hex = hex_encode(entry.id.as_bytes());
                        entries.push(entry);
                        if entries.len() >= effective_limit {
                            next_cursor = Some(entry_hex);
                            if bucket_modified {
                                fsync(bucket_fd).map_err(|errno| SealError::Io {
                                    operation: "fsync sealed bucket after paginated recovery",
                                    source: errno.into(),
                                })?;
                            }
                            break 'buckets;
                        }
                    }
                    Err(reason) => {
                        unlink_entry_any(bucket_fd, &raw_name)?;
                        bucket_modified = true;
                        removed.push(RemovedItem {
                            from: Dir::Sealed.name(),
                            name: String::from_utf8_lossy(&raw_name).into_owned(),
                            reason,
                        });
                    }
                }
            }

            if bucket_modified {
                fsync(bucket_fd).map_err(|errno| SealError::Io {
                    operation: "fsync sealed bucket after paginated recovery",
                    source: errno.into(),
                })?;
            }
        }

        if !removed.is_empty() {
            tracing::info!(
                removed = removed.len(),
                returned = entries.len(),
                has_more = next_cursor.is_some(),
                "terrane-seal paginated recovery page complete"
            );
        }

        Ok((entries, next_cursor))
    }

    fn clean_transient_dirs(&self, removed: &mut Vec<RemovedItem>) -> Result<(), SealError> {
        // Exclusive recovery gate ensures zero concurrent `seal`,
        // `rename_to_pending`, or `unlink_pending` operations have active
        // entries in `staging/` or `pending/` while recovery sweeps them.
        let _recovery_guard = self.recovery_gate.write().map_err(|_| SealError::Io {
            operation: "acquire exclusive recovery gate for transient cleanup",
            source: io::Error::other("sealer recovery gate poisoned"),
        })?;

        // 1. Clean staging/ residue.
        for raw_name in list_dir_entries(self.dirs.staging_fd())? {
            unlink_entry_any(self.dirs.staging_fd(), &raw_name)?;
            removed.push(RemovedItem {
                from: Dir::Staging.name(),
                name: String::from_utf8_lossy(&raw_name).into_owned(),
                reason: Reason::StagingResidue,
            });
        }
        fsync(self.dirs.staging_fd()).map_err(|errno| SealError::Io {
            operation: "fsync staging directory after recovery",
            source: errno.into(),
        })?;

        // 2. Clean pending/ residue.
        for raw_name in list_dir_entries(self.dirs.pending_fd())? {
            unlink_entry_any(self.dirs.pending_fd(), &raw_name)?;
            removed.push(RemovedItem {
                from: Dir::Pending.name(),
                name: String::from_utf8_lossy(&raw_name).into_owned(),
                reason: Reason::PendingResidue,
            });
        }
        fsync(self.dirs.pending_fd()).map_err(|errno| SealError::Io {
            operation: "fsync pending directory after recovery",
            source: errno.into(),
        })?;

        Ok(())
    }

    fn inspect_sealed_entry(
        &self,
        bucket_fd: BorrowedFd<'_>,
        expected_prefix: &str,
        raw_name: &[u8],
        verify_full: bool,
    ) -> Result<Result<RecoveredEntry, Reason>, SealError> {
        let Ok(name) = std::str::from_utf8(raw_name) else {
            return Ok(Err(Reason::InvalidName));
        };
        if !valid_sealed_hex(name) || !name.starts_with(expected_prefix) {
            return Ok(Err(Reason::InvalidName));
        }

        let raw_bytes = match hex_decode(name) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(Err(Reason::InvalidName)),
        };
        let Ok(id) = Digest::try_from(raw_bytes.as_slice()) else {
            return Ok(Err(Reason::InvalidName));
        };

        let fd = match openat(
            bucket_fd,
            OsStr::from_bytes(raw_name),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => return Ok(Err(Reason::Unreadable)),
        };

        let stat = match fstat(&fd) {
            Ok(st) => st,
            Err(_) => return Ok(Err(Reason::Unreadable)),
        };

        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Ok(Err(Reason::Unreadable));
        }

        if self.verity_mode == VerityMode::Enforced {
            match is_verity_enabled(fd.as_fd()) {
                Ok(true) => {}
                Ok(false) => return Ok(Err(Reason::VerityMissing)),
                // Fail closed by propagating unexpected kernel I/O or EPERM errors
                // instead of wiping the sealed/ directory.
                Err(err) => return Err(SealError::FsVerity(err)),
            }
        }

        if (stat.st_mode & 0o7777) != SEALED_MODE {
            return Ok(Err(Reason::WrongMode));
        }

        if verify_full {
            let (measured_id, _, _) = measure_file_id(fd.as_fd(), false)?;
            if measured_id != id {
                return Ok(Err(Reason::MeasurementMismatch));
            }
        }

        let size = u64::try_from(stat.st_size).unwrap_or(0);
        let allocated_bytes = stat_allocated_bytes(&stat);
        Ok(Ok(RecoveredEntry {
            id,
            size,
            allocated_bytes,
        }))
    }
}

fn stat_allocated_bytes(stat: &rustix::fs::Stat) -> u64 {
    let blocks = u64::try_from(stat.st_blocks).unwrap_or(0);
    if blocks > 0 {
        blocks.saturating_mul(512)
    } else {
        u64::try_from(stat.st_size).unwrap_or(0)
    }
}

fn copy_exact_bounded_and_hash(
    source: BorrowedFd<'_>,
    dest: BorrowedFd<'_>,
    claim_len: u64,
    compute_sim_verity: bool,
) -> Result<(Digest, [u8; 32]), SealError> {
    let mut src_file = dup_as_file(source, "dup source descriptor")?;
    src_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| SealError::Io {
            operation: "seek source descriptor to start",
            source,
        })?;
    let mut dst_file = dup_as_file(dest, "dup staging descriptor")?;
    let mut buf = vec![0u8; COPY_BUF_LEN];
    let mut copied = 0u64;

    let mut hasher = blake3::Hasher::new();
    hasher.update(FILE_DOMAIN.as_bytes());
    hasher.update(&[0x00]);
    let mut sim_hash_input = Vec::new();

    while copied < claim_len {
        let remaining = claim_len - copied;
        let to_read = usize::try_from(remaining)
            .unwrap_or(COPY_BUF_LEN)
            .min(COPY_BUF_LEN);
        let n = loop {
            match src_file.read(&mut buf[..to_read]) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(SealError::Io {
                        operation: "read source descriptor",
                        source,
                    });
                }
            }
        };
        if n == 0 {
            return Err(SealError::ShortRead {
                expected: claim_len,
                actual: copied,
            });
        }
        let chunk = &buf[..n];
        dst_file.write_all(chunk).map_err(|source| SealError::Io {
            operation: "write staging file",
            source,
        })?;
        hasher.update(chunk);
        if compute_sim_verity && sim_hash_input.len() < 1024 * 1024 {
            let take = (1024 * 1024 - sim_hash_input.len()).min(n);
            sim_hash_input.extend_from_slice(&chunk[..take]);
        }
        copied = copied.saturating_add(n as u64);
    }

    // Probe one extra byte: refuse oversized sources rather than silently truncating.
    let mut probe = [0u8; 1];
    let extra = loop {
        match src_file.read(&mut probe) {
            Ok(n) => break n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(SealError::Io {
                    operation: "probe source descriptor EOF",
                    source,
                });
            }
        }
    };
    if extra > 0 {
        return Err(SealError::OversizedInput { claimed: claim_len });
    }

    let id = Digest::new(*hasher.finalize().as_bytes());
    let simulated_verity = if compute_sim_verity {
        sha256_hash(&sim_hash_input)
    } else {
        [0u8; 32]
    };
    Ok((id, simulated_verity))
}

fn measure_file_id(
    fd: BorrowedFd<'_>,
    compute_sim_verity: bool,
) -> Result<(Digest, u64, [u8; 32]), SealError> {
    let mut file = dup_as_file(fd, "dup read-only staging file")?;
    file.seek(SeekFrom::Start(0))
        .map_err(|source| SealError::Io {
            operation: "seek staging file to start",
            source,
        })?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(FILE_DOMAIN.as_bytes());
    hasher.update(&[0x00]);

    let mut buf = vec![0u8; COPY_BUF_LEN];
    let mut total = 0u64;
    let mut sim_hash_input = Vec::new();

    loop {
        let n = loop {
            match file.read(&mut buf) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(SealError::Io {
                        operation: "read staging file for BLAKE3 measurement",
                        source,
                    });
                }
            }
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if compute_sim_verity && sim_hash_input.len() < 1024 * 1024 {
            let take = (1024 * 1024 - sim_hash_input.len()).min(n);
            sim_hash_input.extend_from_slice(&buf[..take]);
        }
        total = total.saturating_add(n as u64);
    }

    let id = Digest::new(*hasher.finalize().as_bytes());
    let simulated_verity = if compute_sim_verity {
        sha256_hash(&sim_hash_input)
    } else {
        [0u8; 32]
    };
    Ok((id, total, simulated_verity))
}

fn dup_as_file(fd: BorrowedFd<'_>, operation: &'static str) -> Result<File, SealError> {
    let duped = rustix::io::fcntl_dupfd_cloexec(fd, 0).map_err(|errno| SealError::Io {
        operation,
        source: errno.into(),
    })?;
    Ok(File::from(duped))
}

fn list_dir_entries(dir_fd: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, SealError> {
    // Reopen "." relative to dir_fd so RawDir reads from offset 0 without
    // mutating the shared directory fd's seek position across concurrent calls.
    let iter_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| SealError::Io {
        operation: "open directory for iteration",
        source: errno.into(),
    })?;

    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); DIR_READ_BUF_LEN];
    let mut raw_dir = RawDir::new(&iter_fd, &mut buf);
    let mut names = Vec::new();
    while let Some(entry_res) = raw_dir.next() {
        let entry = entry_res.map_err(|errno| SealError::Io {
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

fn unlink_entry_any(dir_fd: BorrowedFd<'_>, raw_name: &[u8]) -> Result<(), SealError> {
    let name = OsStr::from_bytes(raw_name);
    match unlinkat(dir_fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(Errno::ISDIR) => match unlinkat(dir_fd, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(SealError::Io {
                operation: "unlinkat directory residue",
                source: errno.into(),
            }),
        },
        Err(errno) => Err(SealError::Io {
            operation: "unlinkat residue",
            source: errno.into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use terrane_core::ident::file_id;
    use terrane_host_model::seal::sealed_path_of;

    use super::*;

    fn temp_source_fd(bytes: &[u8]) -> File {
        let mut f = tempfile::tempfile().unwrap_or_else(|e| panic!("tempfile: {e}"));
        f.write_all(bytes).unwrap_or_else(|e| panic!("write: {e}"));
        f.seek(SeekFrom::Start(0))
            .unwrap_or_else(|e| panic!("seek: {e}"));
        f
    }

    #[test]
    fn nine_step_seal_enforces_exact_length_claim_and_idempotence() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));

        let payload = b"authentic-sealed-file-body";
        let id = file_id(payload);

        // False claim id must be refused and leave staging/ & sealed/ clean.
        let bad_src = temp_source_fd(payload);
        let wrong_id = file_id(b"different");
        assert!(matches!(
            sealer.seal(bad_src.as_fd(), wrong_id, payload.len() as u64),
            Err(SealError::ClaimMismatch)
        ));
        assert!(
            list_dir_entries(sealer.dirs().staging_fd())
                .unwrap_or_else(|e| panic!("list staging: {e}"))
                .is_empty()
        );

        // Short EOF must be refused.
        let short_src = temp_source_fd(payload);
        assert!(matches!(
            sealer.seal(short_src.as_fd(), id, payload.len() as u64 + 1),
            Err(SealError::ShortRead { .. })
        ));

        // Oversized input must be refused.
        let over_src = temp_source_fd(b"authentic-sealed-file-body-extra");
        assert!(matches!(
            sealer.seal(over_src.as_fd(), id, payload.len() as u64),
            Err(SealError::OversizedInput { .. })
        ));

        // Honest seal succeeds and creates sealed/<aa>/<hex> with mode 0o440.
        let good_src = temp_source_fd(payload);
        let out1 = sealer
            .seal(good_src.as_fd(), id, payload.len() as u64)
            .unwrap_or_else(|e| panic!("honest seal: {e}"));
        assert!(out1.allocated_bytes > 0);

        let sealed_rel = sealed_path_of(payload);
        let full_path = dir.path().join(&sealed_rel);
        let meta = fs::metadata(&full_path).unwrap_or_else(|e| panic!("stat sealed: {e}"));
        assert_eq!(meta.permissions().mode() & 0o7777, SEALED_MODE);

        // Second seal of identical content succeeds idempotently.
        let dup_src = temp_source_fd(payload);
        let out2 = sealer
            .seal(dup_src.as_fd(), id, payload.len() as u64)
            .unwrap_or_else(|e| panic!("idempotent seal: {e}"));
        assert_eq!(out2.verity_sha256, out1.verity_sha256);

        // Two-phase delete: rename_to_pending -> unlink_pending.
        sealer
            .rename_to_pending(id)
            .unwrap_or_else(|e| panic!("rename_to_pending: {e}"));
        assert!(!full_path.exists());
        sealer
            .unlink_pending(id)
            .unwrap_or_else(|e| panic!("unlink_pending: {e}"));
    }

    #[test]
    fn startup_recovery_cleans_residue_and_supports_fast_and_full_modes() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));

        let payload = b"valid-sealed-payload";
        let id = file_id(payload);
        let src = temp_source_fd(payload);
        sealer
            .seal(src.as_fd(), id, payload.len() as u64)
            .unwrap_or_else(|e| panic!("seal: {e}"));

        // Plant staging residue, pending residue, bad filename, wrong mode, and corrupted content.
        fs::write(dir.path().join("staging/leftover"), b"partial")
            .unwrap_or_else(|e| panic!("write staging: {e}"));
        fs::write(dir.path().join("pending/old-delete"), b"gone")
            .unwrap_or_else(|e| panic!("write pending: {e}"));
        fs::write(dir.path().join("sealed/00/not-valid-hex"), b"junk")
            .unwrap_or_else(|e| panic!("write bad name: {e}"));

        let wrong_mode_hex = format!("00{}", "a".repeat(62));
        let wrong_mode_path = dir.path().join("sealed/00").join(&wrong_mode_hex);
        fs::write(&wrong_mode_path, b"mode-0600")
            .unwrap_or_else(|e| panic!("write wrong mode: {e}"));
        fs::set_permissions(&wrong_mode_path, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod: {e}"));

        let mismatched_id = file_id(b"expected-content");
        let mismatched_hex = hex_encode(mismatched_id.as_bytes());
        let mismatched_path = dir
            .path()
            .join("sealed")
            .join(&mismatched_hex[..2])
            .join(&mismatched_hex);
        fs::write(&mismatched_path, b"wrong-bytes")
            .unwrap_or_else(|e| panic!("write mismatched: {e}"));
        fs::set_permissions(&mismatched_path, fs::Permissions::from_mode(SEALED_MODE))
            .unwrap_or_else(|e| panic!("chmod mismatched: {e}"));

        // Fast recovery keeps the valid metadata entries (including mismatched content, since fast skips hashing).
        let fast = sealer
            .recover_on_startup(false)
            .unwrap_or_else(|e| panic!("fast recover: {e}"));
        assert_eq!(fast.entries.len(), 2);
        assert!(
            fast.removed
                .iter()
                .any(|r| r.reason == Reason::StagingResidue)
        );
        assert!(
            fast.removed
                .iter()
                .any(|r| r.reason == Reason::PendingResidue)
        );
        assert!(fast.removed.iter().any(|r| r.reason == Reason::InvalidName));
        assert!(fast.removed.iter().any(|r| r.reason == Reason::WrongMode));

        // Full audit catches and unlinks the measurement mismatch.
        let full = sealer
            .recover_on_startup(true)
            .unwrap_or_else(|e| panic!("full audit: {e}"));
        assert_eq!(full.entries.len(), 1);
        assert_eq!(full.entries[0].id, id);
        assert!(
            full.removed
                .iter()
                .any(|r| r.reason == Reason::MeasurementMismatch)
        );
    }

    #[test]
    fn staging_setgid_non_utf8_cleanup_source_seek_and_pagination() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));

        // Verify staging/ has 0o2700 (or 0o0700 in user namespaces that forbid
        // S_ISGID) and sealed/ has 0o2750 (or 0o0750).
        let staging_meta = fs::metadata(dir.path().join("staging"))
            .unwrap_or_else(|e| panic!("stat staging: {e}"));
        let staging_mode = staging_meta.permissions().mode() & 0o7777;
        assert!(
            staging_mode == STAGING_DIR_MODE || staging_mode == (STAGING_DIR_MODE & !0o2000),
            "unexpected staging mode: {staging_mode:04o}"
        );
        let sealed_meta =
            fs::metadata(dir.path().join("sealed")).unwrap_or_else(|e| panic!("stat sealed: {e}"));
        let sealed_mode = sealed_meta.permissions().mode() & 0o7777;
        assert!(
            sealed_mode == SEALED_DIR_MODE || sealed_mode == (SEALED_DIR_MODE & !0o2000),
            "unexpected sealed mode: {sealed_mode:04o}"
        );

        // Plant non-UTF-8 residue in staging/ and sealed/00/ when the underlying
        // filesystem permits non-UTF-8 filenames (ZFS utf8only=on returns EILSEQ).
        let bad_name = OsStr::from_bytes(b"bad-\xff-name");
        let planted_non_utf8 = match fs::write(dir.path().join("staging").join(bad_name), b"x") {
            Ok(()) => {
                fs::write(dir.path().join("sealed/00").join(bad_name), b"y")
                    .unwrap_or_else(|e| panic!("write non-utf8 sealed: {e}"));
                true
            }
            Err(err) if err.raw_os_error() == Some(84) => false,
            Err(err) => panic!("write non-utf8 staging: {err}"),
        };

        // Passing a non-regular file (directory fd) must fail with InvalidRequest.
        assert!(matches!(
            sealer.seal(sealer.dirs().staging_fd(), file_id(b""), 0),
            Err(SealError::InvalidRequest { .. })
        ));

        // Passing a file whose offset is at EOF must still succeed because seal seeks to 0.
        let mut ids = Vec::new();
        for idx in 0u8..5 {
            let body = format!("paginated-file-content-{idx}");
            let id = file_id(body.as_bytes());
            let mut f = tempfile::tempfile().unwrap_or_else(|e| panic!("tempfile: {e}"));
            f.write_all(body.as_bytes())
                .unwrap_or_else(|e| panic!("write: {e}"));
            // Intentionally leave cursor at EOF!
            sealer
                .seal(f.as_fd(), id, body.len() as u64)
                .unwrap_or_else(|e| panic!("seal {idx}: {e}"));
            ids.push(id);
        }
        ids.sort();

        // Paginate with limit = 2 across all 5 files and verify non-UTF-8 cleanup too.
        let mut cursor: Option<String> = None;
        let mut collected = Vec::new();
        let mut pages = 0usize;
        loop {
            let (page, next) = sealer
                .recover_page(true, cursor.as_deref(), 2)
                .unwrap_or_else(|e| panic!("recover_page: {e}"));
            collected.extend(page);
            pages += 1;
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert!(pages >= 3);
        let got_ids: Vec<Digest> = collected.iter().map(|e| e.id).collect();
        assert_eq!(got_ids, ids);
        assert!(
            list_dir_entries(sealer.dirs().staging_fd())
                .unwrap_or_else(|e| panic!("list staging: {e}"))
                .is_empty()
        );
        if planted_non_utf8 {
            assert!(!dir.path().join("sealed/00").join(bad_name).exists());
        }
    }
}
