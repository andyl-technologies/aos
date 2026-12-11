//! Pinned current disk contents distinct from architecture-keyed boot assets.
//!
//! The source root contains guest writes. Its digest is taken only after the
//! native seal has made it read-only. The original boot image and parentless
//! VMState inode remain separately owned through child file staging.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crucible_engine::ContentHash;
use sha2::{Digest as _, Sha256};

use super::hot_fork_boundary_error;
use crucible_engine::SchedulerError;

/// Maximum number of immutable read-only file digests retained in process memory.
const IMMUTABLE_DIGEST_CACHE_MAX_ENTRIES: usize = 256;

/// Size threshold above which an already-authenticated immutable file is
/// re-verified through its POSIX metadata fingerprint instead of re-reading
/// every byte on the hot-fork critical path.
///
/// Files at or below 1 MiB (including small qcow2 overlays and unit-test
/// fixtures) are always full-hashed so even same-tick, same-length overwrites
/// on coarse-clock filesystems are caught immediately.
pub(in crate::vm_lifecycle) const IMMUTABLE_STAT_FAST_PATH_MIN_BYTES: u64 = 1024 * 1024;

/// POSIX regular-file identity and metadata fingerprint for a pinned file.
///
/// On Linux/POSIX, userspace cannot restore `st_ctim` (even via `futimens`), so
/// any in-place write, truncate, permission change, or path replacement
/// invalidates `(dev, ino, len, mtime, mtime_nsec, ctime, ctime_nsec)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::vm_lifecycle) struct FileStatFingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedImmutableDigests {
    sha256_hex: String,
    blake3: ContentHash,
}

#[derive(Default)]
struct ImmutableDigestCache {
    entries: HashMap<FileStatFingerprint, CachedImmutableDigests>,
    order: VecDeque<FileStatFingerprint>,
}

static IMMUTABLE_DIGEST_CACHE: OnceLock<Mutex<ImmutableDigestCache>> = OnceLock::new();

#[cfg(test)]
static IMMUTABLE_DIGEST_CACHE_HITS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
static IMMUTABLE_DIGEST_CACHE_STORES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn is_immutable_read_only(metadata: &std::fs::Metadata) -> bool {
    metadata.is_file() && (metadata.mode() & 0o222 == 0)
}

fn lookup_immutable_digest(stat: FileStatFingerprint) -> Option<CachedImmutableDigests> {
    let cache = IMMUTABLE_DIGEST_CACHE.get_or_init(|| Mutex::new(ImmutableDigestCache::default()));
    let guard = cache.lock().ok()?;
    let hit = guard.entries.get(&stat).cloned();
    #[cfg(test)]
    if hit.is_some() {
        IMMUTABLE_DIGEST_CACHE_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    hit
}

fn store_immutable_digest(stat: FileStatFingerprint, digests: CachedImmutableDigests) {
    let cache = IMMUTABLE_DIGEST_CACHE.get_or_init(|| Mutex::new(ImmutableDigestCache::default()));
    let Ok(mut guard) = cache.lock() else {
        return;
    };
    if guard.entries.contains_key(&stat) {
        return;
    }
    if guard.order.len() >= IMMUTABLE_DIGEST_CACHE_MAX_ENTRIES
        && let Some(evicted) = guard.order.pop_front()
    {
        guard.entries.remove(&evicted);
    }
    guard.entries.insert(stat, digests);
    guard.order.push_back(stat);
    #[cfg(test)]
    IMMUTABLE_DIGEST_CACHE_STORES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

fn format_sha256_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

impl FileStatFingerprint {
    /// Extracts a fingerprint from regular-file metadata.
    pub(in crate::vm_lifecycle) fn from_metadata(metadata: &std::fs::Metadata) -> Option<Self> {
        metadata.is_file().then(|| Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        })
    }

    /// Returns the `(st_dev, st_ino)` inode identity pair.
    pub(in crate::vm_lifecycle) const fn identity(self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// Returns whether this file is large enough to use O(1) metadata
    /// re-verification once its full contents have been authenticated.
    pub(in crate::vm_lifecycle) const fn eligible_for_stat_fast_path(self) -> bool {
        self.len > IMMUTABLE_STAT_FAST_PATH_MIN_BYTES
    }

    /// Checks that both the open descriptor and the named path still resolve
    /// (without following symlinks) to this exact regular-file fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when either metadata lookup fails.
    pub(in crate::vm_lifecycle) fn matches_open_and_named(
        self,
        file: &File,
        path: &Path,
        purpose: &str,
    ) -> Result<bool, SchedulerError> {
        let descriptor = file.metadata().map_err(|error| {
            hot_fork_boundary_error(format!("inspect {purpose} descriptor: {error}"))
        })?;
        let named = std::fs::symlink_metadata(path)
            .map_err(|error| hot_fork_boundary_error(format!("inspect {purpose} path: {error}")))?;
        Ok(Self::from_metadata(&descriptor) == Some(self)
            && Self::from_metadata(&named) == Some(self))
    }

    /// Checks that `path` resolves (without following symlinks) to a regular
    /// file matching this exact metadata fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] when `symlink_metadata` fails.
    pub(in crate::vm_lifecycle) fn matches_path(self, path: &Path) -> Result<bool, std::io::Error> {
        let named = std::fs::symlink_metadata(path)?;
        Ok(Self::from_metadata(&named) == Some(self))
    }
}

/// One independently admitted immutable ancestor in the complete backing chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::vm_lifecycle) struct ImmutableHotForkBackingFile {
    pub(super) path: PathBuf,
    pub(super) identity: (u64, u64),
    pub(super) stat: Option<FileStatFingerprint>,
    pub(super) content: ContentHash,
}

/// Process-neutral whole disk basis carried with a child continuation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::vm_lifecycle) struct ProductionVmHotForkDiskBasis {
    pub(super) source_pid: i64,
    pub(super) seal_generation: u64,
    pub(super) backend_id: u64,
    pub(super) snapshot_path: PathBuf,
    pub(super) snapshot_identity: (u64, u64),
    pub(super) snapshot_stat: Option<FileStatFingerprint>,
    pub(super) snapshot_content: ContentHash,
    pub(super) boot_path: PathBuf,
    pub(super) boot_identity: (u64, u64),
    pub(super) boot_stat: Option<FileStatFingerprint>,
    pub(super) boot_content: ContentHash,
    pub(super) vmstate_path: PathBuf,
    pub(super) vmstate_identity: (u64, u64),
    pub(super) vmstate_content: ContentHash,
    pub(super) detached_path: PathBuf,
    pub(super) detached_identity: (u64, u64),
    pub(super) detached_content: ContentHash,
    pub(super) backing_files: Vec<ImmutableHotForkBackingFile>,
}

impl ProductionVmHotForkDiskBasis {
    /// Returns the authenticated BLAKE3 digest of the authored boot image.
    pub(in crate::vm_lifecycle) const fn boot_content(&self) -> ContentHash {
        self.boot_content
    }

    /// Reports whether `path` is the exact large boot image already
    /// authenticated by this basis and unchanged on disk.
    pub(in crate::vm_lifecycle) fn matches_large_boot_image_path(&self, path: &Path) -> bool {
        let Some(stat) = self.boot_stat else {
            return false;
        };
        self.boot_path == path
            && stat.eligible_for_stat_fast_path()
            && stat.identity() == self.boot_identity
            && stat.matches_path(path).unwrap_or(false)
    }

    /// Returns the immutable source ancestors admitted for an actual child.
    pub(in crate::vm_lifecycle) fn immutable_backing_chain(
        &self,
    ) -> Vec<ImmutableHotForkBackingFile> {
        let mut backings = vec![ImmutableHotForkBackingFile {
            path: self.snapshot_path.clone(),
            identity: self.snapshot_identity,
            stat: self.snapshot_stat,
            content: self.snapshot_content,
        }];
        backings.extend(self.backing_files.iter().cloned());
        backings
    }

    pub(in crate::vm_lifecycle) fn reopen_current(
        &self,
        expected_boot: ContentHash,
    ) -> Result<Vec<File>, SchedulerError> {
        if self.source_pid <= 0
            || self.seal_generation == 0
            || self.backend_id == 0
            || self.boot_content != expected_boot
        {
            return Err(hot_fork_boundary_error(
                "child disk basis differs from the authored boot image or native seal",
            ));
        }
        let immutable = [
            (
                &self.snapshot_path,
                self.snapshot_identity,
                self.snapshot_stat,
                self.snapshot_content,
            ),
            (
                &self.boot_path,
                self.boot_identity,
                self.boot_stat,
                self.boot_content,
            ),
        ];
        let mut files = Vec::with_capacity(4 + self.backing_files.len());
        for (path, identity, stat, content) in immutable {
            let file = File::open(path).map_err(|error| {
                hot_fork_boundary_error(format!(
                    "reopen retained hot-fork disk {}: {error}",
                    path.display(),
                ))
            })?;
            if !verify_immutable_file(
                &file,
                path,
                stat,
                identity,
                content,
                "retained hot-fork disk",
            )? {
                return Err(hot_fork_boundary_error(format!(
                    "retained hot-fork disk {} changed before child construction",
                    path.display(),
                )));
            }
            files.push(file);
        }

        for backing in &self.backing_files {
            let file = File::open(&backing.path).map_err(|error| {
                hot_fork_boundary_error(format!("reopen immutable backing: {error}"))
            })?;
            if !verify_immutable_file(
                &file,
                &backing.path,
                backing.stat,
                backing.identity,
                backing.content,
                "immutable backing",
            )? {
                return Err(hot_fork_boundary_error(
                    "immutable ancestor changed before child construction",
                ));
            }
            files.push(file);
        }

        // VMState and the detached overlay are writable transaction files.
        // Their fork-time contents belong to the native private-file plan;
        // retaining their original inodes does not claim immutable bytes.
        for (path, identity) in [
            (&self.vmstate_path, self.vmstate_identity),
            (&self.detached_path, self.detached_identity),
        ] {
            let file = File::open(path).map_err(|error| {
                hot_fork_boundary_error(format!(
                    "reopen mutable hot-fork file {}: {error}",
                    path.display(),
                ))
            })?;
            if !pinned_identity_current(&file, path, identity)? {
                return Err(hot_fork_boundary_error(format!(
                    "mutable hot-fork file {} no longer names its original inode",
                    path.display(),
                )));
            }
            files.push(file);
        }
        Ok(files)
    }
}

/// Identity copied only from an authenticated seal by the native adapter.
pub(super) struct NativeDiskSealIdentity {
    pub(super) source_pid: i64,
    pub(super) generation: u64,
    pub(super) backend_id: u64,
    pub(super) snapshot_identity: (u64, u64),
}

/// Original open inodes retained by the prepared source world.
pub(super) struct PinnedHotForkDiskFiles {
    basis: ProductionVmHotForkDiskBasis,
    snapshot: File,
    boot: File,
    vmstate: File,
    detached: File,
    backings: Vec<(File, ImmutableHotForkBackingFile)>,
}

impl PinnedHotForkDiskFiles {
    /// Authenticates the original files against the native seal and boot asset.
    ///
    /// # Errors
    ///
    /// Returns an error when inode custody, file contents, or the admitted boot
    /// image differs, or when a file changes while it is being hashed.
    pub(super) fn capture(
        seal: NativeDiskSealIdentity,
        snapshot: (File, &Path),
        boot: (File, &Path),
        expected_boot: ContentHash,
        vmstate: (File, &Path),
        detached: (File, &Path),
    ) -> Result<Self, SchedulerError> {
        let (snapshot, snapshot_path) = snapshot;
        let (boot, boot_path) = boot;
        let (vmstate, vmstate_path) = vmstate;
        let (detached, detached_path) = detached;

        let (snapshot_stat, snapshot_content) =
            hash_owned_file(&snapshot, snapshot_path, "sealed current root")?;
        let snapshot_identity = snapshot_stat.identity();
        if snapshot_identity != seal.snapshot_identity {
            return Err(hot_fork_boundary_error(
                "sealed root inode differs from the native open current file",
            ));
        }
        let (boot_stat, boot_content) = hash_owned_file(&boot, boot_path, "authored boot image")?;
        let boot_identity = boot_stat.identity();
        if boot_content != expected_boot {
            return Err(hot_fork_boundary_error(
                "authored boot image changed since production admission",
            ));
        }
        reject_external_qcow2_backing(&boot)?;

        let (vmstate_stat, vmstate_content) =
            hash_owned_file(&vmstate, vmstate_path, "parentless VMState container")?;
        let (detached_stat, detached_content) =
            hash_owned_file(&detached, detached_path, "new empty root overlay")?;
        let basis = ProductionVmHotForkDiskBasis {
            source_pid: seal.source_pid,
            seal_generation: seal.generation,
            backend_id: seal.backend_id,
            snapshot_path: snapshot_path.to_owned(),
            snapshot_identity,
            snapshot_stat: Some(snapshot_stat),
            snapshot_content,
            boot_path: boot_path.to_owned(),
            boot_identity,
            boot_stat: Some(boot_stat),
            boot_content,
            vmstate_path: vmstate_path.to_owned(),
            vmstate_identity: vmstate_stat.identity(),
            vmstate_content,
            detached_path: detached_path.to_owned(),
            detached_identity: detached_stat.identity(),
            detached_content,
            backing_files: Vec::new(),
        };
        Ok(Self {
            basis,
            snapshot,
            boot,
            vmstate,
            detached,
            backings: Vec::new(),
        })
    }

    /// Duplicates the actual current writable overlay retained by the source.
    ///
    /// # Errors
    ///
    /// Returns an error when original inode custody is no longer current.
    pub(super) fn open_current_overlay(&self) -> Result<File, SchedulerError> {
        if !pinned_identity_current(
            &self.detached,
            &self.basis.detached_path,
            self.basis.detached_identity,
        )? {
            return Err(hot_fork_boundary_error(
                "current writable overlay lost original inode custody",
            ));
        }
        self.detached.try_clone().map_err(|error| {
            hot_fork_boundary_error(format!("duplicate current writable overlay: {error}"))
        })
    }

    /// Retains every prior immutable snapshot when a new writable root is sealed.
    ///
    /// # Errors
    ///
    /// Returns an error when an original ancestor changed or cannot be retained.
    pub(super) fn retain_prior_backings(&mut self, prior: &Self) -> Result<(), SchedulerError> {
        let snapshot = ImmutableHotForkBackingFile {
            path: prior.basis.snapshot_path.clone(),
            identity: prior.basis.snapshot_identity,
            stat: prior.basis.snapshot_stat,
            content: prior.basis.snapshot_content,
        };
        for (file, backing) in std::iter::once((&prior.snapshot, &snapshot))
            .chain(prior.backings.iter().map(|(file, backing)| (file, backing)))
        {
            let (observed_stat, observed_content) =
                hash_owned_file(file, &backing.path, "retained immutable ancestor")?;
            if observed_stat.identity() != backing.identity
                || observed_content != backing.content
                || backing.stat.is_some_and(|stat| stat != observed_stat)
            {
                return Err(hot_fork_boundary_error(
                    "retained immutable ancestor changed before reacquisition",
                ));
            }
            let retained = file.try_clone().map_err(|error| {
                hot_fork_boundary_error(format!("retain immutable ancestor: {error}"))
            })?;
            let mut updated = backing.clone();
            updated.stat = Some(observed_stat);
            self.basis.backing_files.push(updated.clone());
            self.backings.push((retained, updated));
        }
        Ok(())
    }

    /// Retains immutable ancestors admitted during actual child adoption.
    ///
    /// # Errors
    ///
    /// Returns an error on replacement, mutation or unavailable original files.
    pub(super) fn retain_adopted_backings(
        &mut self,
        backings: &[ImmutableHotForkBackingFile],
    ) -> Result<(), SchedulerError> {
        for backing in backings {
            let file = File::open(&backing.path).map_err(|error| {
                hot_fork_boundary_error(format!("open admitted child backing: {error}"))
            })?;
            let (observed_stat, observed_content) =
                hash_owned_file(&file, &backing.path, "admitted child backing")?;
            if observed_stat.identity() != backing.identity
                || observed_content != backing.content
                || backing.stat.is_some_and(|stat| stat != observed_stat)
            {
                return Err(hot_fork_boundary_error(
                    "admitted child backing changed before descendant capture",
                ));
            }
            let mut updated = backing.clone();
            updated.stat = Some(observed_stat);
            self.basis.backing_files.push(updated.clone());
            self.backings.push((file, updated));
        }
        Ok(())
    }

    /// Returns the independently authenticated continuation disk basis.
    pub(super) fn basis(&self) -> &ProductionVmHotForkDiskBasis {
        &self.basis
    }

    /// Captures current regular-file metadata fingerprints for the frozen
    /// VMState and detached overlay files.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when either file can no longer be inspected
    /// or no longer resolves to its pinned regular inode.
    pub(super) fn mutable_file_stats(
        &self,
    ) -> Result<(FileStatFingerprint, FileStatFingerprint), SchedulerError> {
        let vmstate = capture_open_and_named_stat(
            &self.vmstate,
            &self.basis.vmstate_path,
            self.basis.vmstate_identity,
            "pinned parentless VMState",
        )?;
        let detached = capture_open_and_named_stat(
            &self.detached,
            &self.basis.detached_path,
            self.basis.detached_identity,
            "pinned detached root overlay",
        )?;
        Ok((vmstate, detached))
    }

    /// Checks whether the frozen VMState and detached overlay files still
    /// match the metadata fingerprints recorded after graph authentication.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when metadata inspection fails.
    pub(super) fn mutable_file_stats_match(
        &self,
        expected: (FileStatFingerprint, FileStatFingerprint),
    ) -> Result<bool, SchedulerError> {
        let (vmstate_stat, detached_stat) = expected;
        Ok(vmstate_stat.matches_open_and_named(
            &self.vmstate,
            &self.basis.vmstate_path,
            "pinned parentless VMState",
        )? && detached_stat.matches_open_and_named(
            &self.detached,
            &self.basis.detached_path,
            "pinned detached root overlay",
        )?)
    }

    /// Independently authenticates every native graph file against admitted custody.
    ///
    /// The roster includes shared file visits. Each must bind one of the exact
    /// admitted inodes, and every admitted file must occur in the complete graph.
    ///
    /// # Errors
    ///
    /// Returns an error on missing or foreign files, changed size or content,
    /// or mutation while reading the retained descriptor.
    pub(super) fn authenticate_graph_files(
        &self,
        members: &[((u64, u64), u64, &str, bool)],
    ) -> Result<(), SchedulerError> {
        use std::os::unix::fs::FileExt;

        let mut admitted = vec![
            (&self.snapshot, self.basis.snapshot_identity, false),
            (&self.boot, self.basis.boot_identity, false),
            (&self.vmstate, self.basis.vmstate_identity, true),
            (&self.detached, self.basis.detached_identity, true),
        ];
        admitted.extend(
            self.backings
                .iter()
                .map(|(file, backing)| (file, backing.identity, false)),
        );
        let mut seen = std::collections::BTreeMap::new();
        for &(identity, size, digest, originally_writable) in members {
            if let Some(prior) = seen.insert(identity, (size, digest, originally_writable))
                && prior != (size, digest, originally_writable)
            {
                return Err(hot_fork_boundary_error("shared graph file visits disagree"));
            }
            if !admitted.iter().any(|(_, admitted, writable)| {
                *admitted == identity && *writable == originally_writable
            }) {
                return Err(hot_fork_boundary_error(
                    "native graph contains a file outside independently admitted custody",
                ));
            }
        }
        let mut buffer = Vec::new();
        for (file, identity, originally_writable) in admitted {
            let &(size, digest, _) = seen.get(&identity).ok_or_else(|| {
                hot_fork_boundary_error("complete native graph omitted an admitted file")
            })?;
            let before = file
                .metadata()
                .map_err(|error| hot_fork_boundary_error(format!("inspect graph file: {error}")))?;
            let Some(before_stat) = FileStatFingerprint::from_metadata(&before) else {
                return Err(hot_fork_boundary_error(
                    "native graph differs from the admitted regular inode and size",
                ));
            };
            if before_stat.identity() != identity || before_stat.len != size {
                return Err(hot_fork_boundary_error(
                    "native graph differs from the admitted regular inode and size",
                ));
            }
            let can_cache = !originally_writable && is_immutable_read_only(&before);
            if can_cache && let Some(cached) = lookup_immutable_digest(before_stat) {
                let after = file.metadata().map_err(|error| {
                    hot_fork_boundary_error(format!("reinspect graph file: {error}"))
                })?;
                if cached.sha256_hex != digest
                    || FileStatFingerprint::from_metadata(&after) != Some(before_stat)
                    || !is_immutable_read_only(&after)
                {
                    return Err(hot_fork_boundary_error(
                        "native complete-file digest differs from independently held bytes",
                    ));
                }
                continue;
            }
            if buffer.is_empty() {
                buffer.resize(64 * 1024, 0_u8);
            }
            let mut sha256 = Sha256::new();
            let mut blake3_hasher = can_cache.then(blake3::Hasher::new);
            let mut offset = 0_u64;
            while offset < size {
                let limit =
                    usize::try_from((size - offset).min(buffer.len() as u64)).map_err(|error| {
                        hot_fork_boundary_error(format!("bound graph file read: {error}"))
                    })?;
                let count = file
                    .read_at(&mut buffer[..limit], offset)
                    .map_err(|error| {
                        hot_fork_boundary_error(format!("hash retained graph file: {error}"))
                    })?;
                if count == 0 {
                    return Err(hot_fork_boundary_error(
                        "graph file became shorter during authentication",
                    ));
                }
                sha256.update(&buffer[..count]);
                if let Some(hasher) = blake3_hasher.as_mut() {
                    hasher.update(&buffer[..count]);
                }
                offset += count as u64;
            }
            let actual = format_sha256_hex(&sha256.finalize());
            let after = file.metadata().map_err(|error| {
                hot_fork_boundary_error(format!("reinspect graph file: {error}"))
            })?;
            if FileStatFingerprint::from_metadata(&after) != Some(before_stat) {
                return Err(hot_fork_boundary_error(
                    "native complete-file digest differs from independently held bytes",
                ));
            }
            if can_cache
                && is_immutable_read_only(&after)
                && let Some(hasher) = blake3_hasher
            {
                store_immutable_digest(
                    before_stat,
                    CachedImmutableDigests {
                        sha256_hex: actual.clone(),
                        blake3: ContentHash {
                            bytes: *hasher.finalize().as_bytes(),
                        },
                    },
                );
            }
            if actual != digest {
                return Err(hot_fork_boundary_error(
                    "native complete-file digest differs from independently held bytes",
                ));
            }
        }
        Ok(())
    }

    /// Rechecks immutable files and all retained file identities.
    ///
    /// Large already-authenticated immutable files (`> 1 MiB`) are verified in
    /// O(1) against their pinned [`FileStatFingerprint`]; smaller files are
    /// always full-hashed.
    ///
    /// # Errors
    ///
    /// Returns an error when an original file cannot be inspected or changes
    /// during full content authentication.
    pub(super) fn current(&self) -> Result<bool, SchedulerError> {
        let immutable = [
            (
                &self.snapshot,
                self.basis.snapshot_path.as_path(),
                self.basis.snapshot_stat,
                self.basis.snapshot_identity,
                self.basis.snapshot_content,
            ),
            (
                &self.boot,
                self.basis.boot_path.as_path(),
                self.basis.boot_stat,
                self.basis.boot_identity,
                self.basis.boot_content,
            ),
        ];
        for (file, path, stat, identity, content) in immutable {
            if !verify_immutable_file(
                file,
                path,
                stat,
                identity,
                content,
                "retained hot-fork disk file",
            )? {
                return Ok(false);
            }
        }
        for (file, backing) in &self.backings {
            if !verify_immutable_file(
                file,
                &backing.path,
                backing.stat,
                backing.identity,
                backing.content,
                "retained immutable ancestor",
            )? {
                return Ok(false);
            }
        }
        Ok(pinned_identity_current(
            &self.vmstate,
            &self.basis.vmstate_path,
            self.basis.vmstate_identity,
        )? && pinned_identity_current(
            &self.detached,
            &self.basis.detached_path,
            self.basis.detached_identity,
        )?)
    }
}

fn verify_immutable_file(
    file: &File,
    path: &Path,
    expected_stat: Option<FileStatFingerprint>,
    expected_identity: (u64, u64),
    expected_content: ContentHash,
    purpose: &str,
) -> Result<bool, SchedulerError> {
    if let Some(stat) = expected_stat
        && stat.eligible_for_stat_fast_path()
    {
        if stat.identity() != expected_identity {
            return Ok(false);
        }
        return stat.matches_open_and_named(file, path, purpose);
    }
    let (observed_stat, observed_content) = hash_owned_file(file, path, purpose)?;
    if let Some(stat) = expected_stat
        && observed_stat != stat
    {
        return Ok(false);
    }
    Ok(observed_stat.identity() == expected_identity && observed_content == expected_content)
}

fn capture_open_and_named_stat(
    file: &File,
    path: &Path,
    expected_identity: (u64, u64),
    purpose: &str,
) -> Result<FileStatFingerprint, SchedulerError> {
    let descriptor = file.metadata().map_err(|error| {
        hot_fork_boundary_error(format!("inspect {purpose} descriptor: {error}"))
    })?;
    let named = std::fs::symlink_metadata(path)
        .map_err(|error| hot_fork_boundary_error(format!("inspect {purpose} path: {error}")))?;
    let Some(descriptor_stat) = FileStatFingerprint::from_metadata(&descriptor) else {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} descriptor is no longer a regular file",
        )));
    };
    let Some(named_stat) = FileStatFingerprint::from_metadata(&named) else {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} path is no longer a regular file",
        )));
    };
    if descriptor_stat != named_stat || descriptor_stat.identity() != expected_identity {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} path no longer names its pinned regular inode",
        )));
    }
    Ok(descriptor_stat)
}

fn hash_owned_file(
    file: &File,
    path: &Path,
    purpose: &str,
) -> Result<(FileStatFingerprint, ContentHash), SchedulerError> {
    let mut reader = file.try_clone().map_err(|error| {
        hot_fork_boundary_error(format!("duplicate {purpose} descriptor: {error}",))
    })?;
    let before = reader.metadata().map_err(|error| {
        hot_fork_boundary_error(format!("inspect {purpose} descriptor: {error}",))
    })?;
    let named = std::fs::symlink_metadata(path)
        .map_err(|error| hot_fork_boundary_error(format!("inspect {purpose} path: {error}",)))?;
    let (Some(before_stat), Some(named_stat)) = (
        FileStatFingerprint::from_metadata(&before),
        FileStatFingerprint::from_metadata(&named),
    ) else {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} path no longer names its pinned regular inode",
        )));
    };
    if before_stat.identity() != named_stat.identity() {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} path no longer names its pinned regular inode",
        )));
    }
    if before_stat != named_stat {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} changed while its contents were authenticated",
        )));
    }
    let can_cache = is_immutable_read_only(&before);
    if can_cache && let Some(cached) = lookup_immutable_digest(before_stat) {
        let after = reader
            .metadata()
            .map_err(|error| hot_fork_boundary_error(format!("reinspect {purpose}: {error}",)))?;
        if FileStatFingerprint::from_metadata(&after) != Some(before_stat)
            || !is_immutable_read_only(&after)
        {
            return Err(hot_fork_boundary_error(format!(
                "{purpose} changed while its contents were authenticated",
            )));
        }
        return Ok((before_stat, cached.blake3));
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| hot_fork_boundary_error(format!("seek {purpose}: {error}",)))?;
    // Hashing runs on scheduler threads whose stacks also hold lifecycle state.
    // Keep the large streaming buffer on the heap without weakening full-file
    // authentication at any admission boundary.
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut hasher = blake3::Hasher::new();
    let mut sha256 = can_cache.then(Sha256::new);
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| hot_fork_boundary_error(format!("hash {purpose}: {error}",)))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        if let Some(sha_hasher) = sha256.as_mut() {
            sha_hasher.update(&buffer[..count]);
        }
    }
    let after = reader
        .metadata()
        .map_err(|error| hot_fork_boundary_error(format!("reinspect {purpose}: {error}",)))?;
    if FileStatFingerprint::from_metadata(&after) != Some(before_stat) {
        return Err(hot_fork_boundary_error(format!(
            "{purpose} changed while its contents were authenticated",
        )));
    }
    let blake3 = ContentHash {
        bytes: *hasher.finalize().as_bytes(),
    };
    if can_cache
        && is_immutable_read_only(&after)
        && let Some(sha_hasher) = sha256
    {
        store_immutable_digest(
            before_stat,
            CachedImmutableDigests {
                sha256_hex: format_sha256_hex(&sha_hasher.finalize()),
                blake3,
            },
        );
    }
    Ok((before_stat, blake3))
}

fn pinned_identity_current(
    file: &File,
    path: &Path,
    identity: (u64, u64),
) -> Result<bool, SchedulerError> {
    let descriptor = file.metadata().map_err(|error| {
        hot_fork_boundary_error(format!("inspect pinned file {}: {error}", path.display(),))
    })?;
    let named = std::fs::symlink_metadata(path).map_err(|error| {
        hot_fork_boundary_error(format!("inspect named file {}: {error}", path.display(),))
    })?;
    Ok(descriptor.is_file()
        && named.is_file()
        && (descriptor.dev(), descriptor.ino()) == identity
        && (named.dev(), named.ino()) == identity)
}

fn reject_external_qcow2_backing(file: &File) -> Result<(), SchedulerError> {
    let mut reader = file.try_clone().map_err(|error| {
        hot_fork_boundary_error(format!("duplicate boot image header: {error}",))
    })?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| hot_fork_boundary_error(format!("seek boot image header: {error}",)))?;
    let mut header = [0_u8; 80];
    let count = reader
        .read(&mut header)
        .map_err(|error| hot_fork_boundary_error(format!("read boot image header: {error}",)))?;
    if count < 4 || &header[..4] != b"QFI\xfb" {
        return Ok(());
    }
    if count < 80 {
        return Err(hot_fork_boundary_error(
            "qcow2 boot image header is truncated",
        ));
    }
    let version = u32::from_be_bytes(
        header[4..8]
            .try_into()
            .map_err(|_error| hot_fork_boundary_error("qcow2 version header is truncated"))?,
    );
    let backing_offset = u64::from_be_bytes(
        header[8..16]
            .try_into()
            .map_err(|_error| hot_fork_boundary_error("qcow2 backing header is truncated"))?,
    );
    let backing_length = u32::from_be_bytes(
        header[16..20]
            .try_into()
            .map_err(|_error| hot_fork_boundary_error("qcow2 backing length is truncated"))?,
    );
    let incompatible = u64::from_be_bytes(
        header[72..80]
            .try_into()
            .map_err(|_error| hot_fork_boundary_error("qcow2 feature header is truncated"))?,
    );
    if !matches!(version, 2 | 3)
        || backing_offset != 0
        || backing_length != 0
        || (version == 3 && incompatible != 0)
    {
        return Err(hot_fork_boundary_error(
            "authored qcow2 boot image has an external backing or unsupported feature",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    // crucible-lint: allow panic-shortcut -- failed filesystem fixtures must fail the custody test.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn native_graph_files_require_full_independent_bytes_and_every_owned_inode()
    -> Result<(), Box<dyn std::error::Error>> {
        use sha2::{Digest, Sha256};
        let directory = tempfile::tempdir()?;
        let paths =
            ["snapshot", "boot", "vmstate", "detached"].map(|name| directory.path().join(name));
        for (index, path) in paths.iter().enumerate() {
            std::fs::write(path, [index as u8; 16])?;
        }
        let snapshot = File::open(&paths[0])?;
        let metadata = snapshot.metadata()?;
        let files = PinnedHotForkDiskFiles::capture(
            NativeDiskSealIdentity {
                source_pid: 451,
                generation: 1,
                backend_id: 2,
                snapshot_identity: (metadata.dev(), metadata.ino()),
            },
            (snapshot, &paths[0]),
            (File::open(&paths[1])?, &paths[1]),
            ContentHash::from_bytes(&[1_u8; 16]),
            (File::open(&paths[2])?, &paths[2]),
            (File::open(&paths[3])?, &paths[3]),
        )?;
        let digests = paths.each_ref().map(|path| {
            Sha256::digest(std::fs::read(path).unwrap())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        });
        let mut members = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            let metadata = std::fs::metadata(path)?;
            members.push((
                (metadata.dev(), metadata.ino()),
                metadata.len(),
                digests[index].as_str(),
                index >= 2,
            ));
        }
        files.authenticate_graph_files(&members)?;
        assert!(files.authenticate_graph_files(&members[..3]).is_err());
        let mut foreign = members.clone();
        foreign[0].0.1 += 1;
        assert!(files.authenticate_graph_files(&foreign).is_err());
        let mut size = members.clone();
        size[2].1 += 1;
        assert!(files.authenticate_graph_files(&size).is_err());
        let mut disposition = members.clone();
        disposition[2].3 = false;
        assert!(files.authenticate_graph_files(&disposition).is_err());

        let modified = std::fs::metadata(&paths[2])?.modified()?;
        std::fs::write(&paths[2], [9_u8; 16])?;
        File::options()
            .write(true)
            .open(&paths[2])?
            .set_times(std::fs::FileTimes::new().set_modified(modified))?;
        assert!(files.authenticate_graph_files(&members).is_err());
        std::fs::write(&paths[2], [2_u8; 16])?;
        files.authenticate_graph_files(&members)?;

        let fresh_path = directory.path().join("fresh-overlay");
        std::fs::write(&fresh_path, [4_u8; 16])?;
        let current_root = files.open_current_overlay()?;
        let current = current_root.metadata()?;
        let mut reacquired = PinnedHotForkDiskFiles::capture(
            NativeDiskSealIdentity {
                source_pid: 451,
                generation: 2,
                backend_id: 2,
                snapshot_identity: (current.dev(), current.ino()),
            },
            (current_root, &paths[3]),
            (File::open(&paths[1])?, &paths[1]),
            ContentHash::from_bytes(&[1_u8; 16]),
            (File::open(&paths[2])?, &paths[2]),
            (File::open(&fresh_path)?, &fresh_path),
        )?;
        reacquired.retain_prior_backings(&files)?;
        assert_eq!(reacquired.basis().backing_files.len(), 1);
        assert_eq!(
            reacquired
                .basis()
                .reopen_current(ContentHash::from_bytes(&[1_u8; 16]))?
                .len(),
            5
        );
        std::fs::write(&paths[0], [9_u8; 16])?;
        assert!(!reacquired.current()?);
        assert!(
            reacquired
                .basis()
                .reopen_current(ContentHash::from_bytes(&[1_u8; 16]))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pinned_content_rejects_mutation_and_path_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("root.qcow2");
        std::fs::write(&path, b"first rooted content").unwrap();
        let file = File::open(&path).unwrap();
        let original = hash_owned_file(&file, &path, "root").unwrap();
        assert_eq!(original.1, ContentHash::from_bytes(b"first rooted content"));

        std::fs::write(&path, b"changed rooted content").unwrap();
        assert_ne!(hash_owned_file(&file, &path, "root").unwrap(), original);

        std::fs::rename(&path, directory.path().join("old-root.qcow2")).unwrap();
        std::fs::write(&path, b"replacement rooted content").unwrap();
        assert!(hash_owned_file(&file, &path, "root").is_err());
    }

    #[test]
    fn pinned_content_rejects_symlinked_name_and_external_boot_backing() {
        let directory = tempfile::tempdir().unwrap();
        let actual = directory.path().join("actual.qcow2");
        let alias = directory.path().join("alias.qcow2");
        std::fs::write(&actual, b"content").unwrap();
        symlink(&actual, &alias).unwrap();
        assert!(hash_owned_file(&File::open(&alias).unwrap(), &alias, "root").is_err());

        let mut header = [0_u8; 80];
        header[..4].copy_from_slice(b"QFI\xfb");
        header[4..8].copy_from_slice(&3_u32.to_be_bytes());
        header[8..16].copy_from_slice(&80_u64.to_be_bytes());
        header[16..20].copy_from_slice(&4_u32.to_be_bytes());
        std::fs::write(&actual, header).unwrap();
        assert!(reject_external_qcow2_backing(&File::open(&actual).unwrap()).is_err());
    }

    #[test]
    fn child_reopens_exact_sealed_basis_and_refuses_swapped_vmstate() {
        let directory = tempfile::tempdir().unwrap();
        let paths =
            ["source", "boot", "vmstate", "detached"].map(|name| directory.path().join(name));
        let bytes = [b"source".as_slice(), b"boot", b"vmstate", b"detached"];
        for (path, content) in paths.iter().zip(bytes) {
            std::fs::write(path, content).unwrap();
        }
        let identities = paths
            .each_ref()
            .map(|path| hash_owned_file(&File::open(path).unwrap(), path, "test basis").unwrap());
        let basis = ProductionVmHotForkDiskBasis {
            source_pid: 1,
            seal_generation: 1,
            backend_id: 1,
            snapshot_path: paths[0].clone(),
            snapshot_identity: identities[0].0.identity(),
            snapshot_stat: Some(identities[0].0),
            snapshot_content: identities[0].1,
            boot_path: paths[1].clone(),
            boot_identity: identities[1].0.identity(),
            boot_stat: Some(identities[1].0),
            boot_content: identities[1].1,
            vmstate_path: paths[2].clone(),
            vmstate_identity: identities[2].0.identity(),
            vmstate_content: identities[2].1,
            detached_path: paths[3].clone(),
            detached_identity: identities[3].0.identity(),
            detached_content: identities[3].1,
            backing_files: Vec::new(),
        };
        assert_eq!(basis.reopen_current(identities[1].1).unwrap().len(), 4);
        assert!(
            basis
                .reopen_current(ContentHash::from_bytes(b"wrong boot"))
                .is_err()
        );

        // A VMState write is permitted; replacing its pinned inode is not.
        std::fs::write(&paths[2], b"different vmstate").unwrap();
        assert_eq!(basis.reopen_current(identities[1].1).unwrap().len(), 4);
        std::fs::rename(&paths[2], directory.path().join("old-vmstate")).unwrap();
        std::fs::write(&paths[2], b"replacement vmstate").unwrap();
        assert!(basis.reopen_current(identities[1].1).is_err());
    }

    #[test]
    fn large_immutable_boot_stat_fast_path_accepts_unchanged_and_rejects_mutations()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let paths = ["snapshot", "boot.ext4", "vmstate", "detached"]
            .map(|name| directory.path().join(name));
        std::fs::write(&paths[0], b"snapshot-overlay")?;
        let large_len = (IMMUTABLE_STAT_FAST_PATH_MIN_BYTES as usize) + 4096;
        let large_boot = vec![0x5a_u8; large_len];
        std::fs::write(&paths[1], &large_boot)?;
        std::fs::write(&paths[2], b"vmstate")?;
        std::fs::write(&paths[3], b"detached")?;

        let snapshot = File::open(&paths[0])?;
        let snapshot_meta = snapshot.metadata()?;
        let expected_boot = ContentHash::from_bytes(&large_boot);
        let files = PinnedHotForkDiskFiles::capture(
            NativeDiskSealIdentity {
                source_pid: 901,
                generation: 1,
                backend_id: 3,
                snapshot_identity: (snapshot_meta.dev(), snapshot_meta.ino()),
            },
            (snapshot, &paths[0]),
            (File::open(&paths[1])?, &paths[1]),
            expected_boot,
            (File::open(&paths[2])?, &paths[2]),
            (File::open(&paths[3])?, &paths[3]),
        )?;

        assert!(
            files
                .basis()
                .boot_stat
                .is_some_and(FileStatFingerprint::eligible_for_stat_fast_path)
        );
        assert!(files.basis().matches_large_boot_image_path(&paths[1]));
        assert!(files.current()?);
        assert_eq!(files.basis().reopen_current(expected_boot)?.len(), 4);

        // Truncating the large boot image by one byte must fail closed.
        File::options()
            .write(true)
            .open(&paths[1])?
            .set_len((large_len - 1) as u64)?;
        assert!(!files.basis().matches_large_boot_image_path(&paths[1]));
        assert!(!files.current()?);
        assert!(files.basis().reopen_current(expected_boot).is_err());

        // Replacing the large boot image with a symlink to an identical copy
        // must also fail closed.
        let symlink_dir = tempfile::tempdir()?;
        let symlink_paths = ["snapshot", "boot.ext4", "vmstate", "detached"]
            .map(|name| symlink_dir.path().join(name));
        std::fs::write(&symlink_paths[0], b"snapshot-overlay")?;
        std::fs::write(&symlink_paths[1], &large_boot)?;
        std::fs::write(&symlink_paths[2], b"vmstate")?;
        std::fs::write(&symlink_paths[3], b"detached")?;
        let snapshot2 = File::open(&symlink_paths[0])?;
        let snapshot2_meta = snapshot2.metadata()?;
        let files2 = PinnedHotForkDiskFiles::capture(
            NativeDiskSealIdentity {
                source_pid: 902,
                generation: 1,
                backend_id: 3,
                snapshot_identity: (snapshot2_meta.dev(), snapshot2_meta.ino()),
            },
            (snapshot2, &symlink_paths[0]),
            (File::open(&symlink_paths[1])?, &symlink_paths[1]),
            expected_boot,
            (File::open(&symlink_paths[2])?, &symlink_paths[2]),
            (File::open(&symlink_paths[3])?, &symlink_paths[3]),
        )?;
        let copy = symlink_dir.path().join("boot-copy.ext4");
        std::fs::write(&copy, &large_boot)?;
        std::fs::rename(&symlink_paths[1], symlink_dir.path().join("boot-orig.ext4"))?;
        symlink(&copy, &symlink_paths[1])?;
        assert!(
            !files2
                .basis()
                .matches_large_boot_image_path(&symlink_paths[1])
        );
        assert!(!files2.current()?);
        assert!(files2.basis().reopen_current(expected_boot).is_err());
        Ok(())
    }

    #[test]
    fn immutable_read_only_digest_cache_hits_and_misses_on_metadata_change()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let directory = tempfile::tempdir()?;
        let paths =
            ["snapshot", "boot", "vmstate", "detached"].map(|name| directory.path().join(name));
        let contents = [
            b"sealed-snapshot-bytes-01".as_slice(),
            b"authored-boot-bytes-0002",
            b"mutable-vmstate-bytes-03",
            b"mutable-detached-bytes-4",
        ];
        for (path, bytes) in paths.iter().zip(contents) {
            std::fs::write(path, bytes)?;
        }
        // Make snapshot and boot read-only (`mode & 0o222 == 0`); keep vmstate
        // and detached writable.
        std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o444))?;
        std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o444))?;

        let snapshot = File::open(&paths[0])?;
        let snapshot_meta = snapshot.metadata()?;
        let expected_boot = ContentHash::from_bytes(contents[1]);
        let stores_before = IMMUTABLE_DIGEST_CACHE_STORES.load(Ordering::Relaxed);
        let files = PinnedHotForkDiskFiles::capture(
            NativeDiskSealIdentity {
                source_pid: 701,
                generation: 1,
                backend_id: 4,
                snapshot_identity: (snapshot_meta.dev(), snapshot_meta.ino()),
            },
            (snapshot, &paths[0]),
            (File::open(&paths[1])?, &paths[1]),
            expected_boot,
            (File::open(&paths[2])?, &paths[2]),
            (File::open(&paths[3])?, &paths[3]),
        )?;
        // Exactly snapshot and boot populated the read-only digest cache.
        assert!(IMMUTABLE_DIGEST_CACHE_STORES.load(Ordering::Relaxed) >= stores_before + 2);

        let digests = paths
            .each_ref()
            .map(|path| format_sha256_hex(&Sha256::digest(std::fs::read(path).unwrap())));
        let mut members = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            let metadata = std::fs::metadata(path)?;
            members.push((
                (metadata.dev(), metadata.ino()),
                metadata.len(),
                digests[index].as_str(),
                index >= 2,
            ));
        }

        // authenticate_graph_files hits the cache for snapshot & boot.
        let hits_before = IMMUTABLE_DIGEST_CACHE_HITS.load(Ordering::Relaxed);
        files.authenticate_graph_files(&members)?;
        assert!(IMMUTABLE_DIGEST_CACHE_HITS.load(Ordering::Relaxed) >= hits_before + 2);

        // current() and reopen_current() also hit the cache for small read-only files.
        let hits_before_current = IMMUTABLE_DIGEST_CACHE_HITS.load(Ordering::Relaxed);
        assert!(files.current()?);
        assert!(IMMUTABLE_DIGEST_CACHE_HITS.load(Ordering::Relaxed) >= hits_before_current + 2);

        let hits_before_reopen = IMMUTABLE_DIGEST_CACHE_HITS.load(Ordering::Relaxed);
        assert_eq!(files.basis().reopen_current(expected_boot)?.len(), 4);
        assert!(IMMUTABLE_DIGEST_CACHE_HITS.load(Ordering::Relaxed) >= hits_before_reopen + 2);

        // Mutating boot (even restoring the exact original mtime and mode 0o444)
        // changes ctime, invalidating the cache and failing closed.
        let orig_mtime = std::fs::metadata(&paths[1])?.modified()?;
        std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o644))?;
        std::fs::write(&paths[1], b"tampered-boot-bytes-0002")?;
        File::options()
            .write(true)
            .open(&paths[1])?
            .set_times(std::fs::FileTimes::new().set_modified(orig_mtime))?;
        std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o444))?;

        assert!(!files.current()?);
        assert!(files.basis().reopen_current(expected_boot).is_err());
        assert!(files.authenticate_graph_files(&members).is_err());

        // Restore write permissions before tempdir drop so cleanup succeeds.
        std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o644))?;
        std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o644))?;
        Ok(())
    }
}
